package app_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"execution-substrate/es/admission"
	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
)

func digestOf(content []byte) string {
	return controlstate.DigestText(sha256.Sum256(content))
}

// A running ES records what it answers to every :prepare and :submit of a
// caller it serves, and to nothing else: whole requests over mTLS, then the
// record as `es state decisions` prints it once ES has stopped.
func TestARunningESRecordsItsAnswersToPrepareAndSubmit(t *testing.T) {
	stack := startStack(t, stackOptions{})
	prepare := buildPrepareRequestBody(t, stack)
	unknown := buildPrepareRequest(t, stack, func(request *admission.PrepareRequest) { request.Invocation.OutputID = "another" })
	malformed := []byte(`{"schema_version":"v1"`)
	unknownField := []byte(`{"schema_version":"v1","CANARY_9f3e":true}`)
	tooLong := bytes.Repeat([]byte(" "), int(admission.MaxRunRequestBytes)+1)
	const caller = "spiffe://execution.internal/operator/local"

	type answer struct {
		status  int
		code    string
		message string
	}
	type sent struct {
		caller, method, path string
		body                 []byte
		want                 answer
		// recorded is the entry this request leaves, or nil for none.
		recorded *controlstate.Decision
	}
	refused := func(operation, stage string, digest string, want answer) *controlstate.Decision {
		return &controlstate.Decision{Operation: operation, Outcome: "refuse", Stage: stage, Caller: caller,
			Request: controlstate.DecisionRequest{Digest: digest},
			Answer:  &controlstate.DecisionAnswer{Status: want.status, Code: want.code, Message: want.message}}
	}
	invalidBody := answer{http.StatusBadRequest, "invalid_request", "invalid request body"}
	long := answer{http.StatusRequestEntityTooLarge, "request_too_large",
		fmt.Sprintf("the run request is longer than the %d bytes ES reads of one; pass large inputs in the artifact payload or a mount, not in argv, env or annotations", admission.MaxRunRequestBytes)}
	otherOutput := answer{http.StatusBadRequest, "invalid_request", "output_id does not match artifact evidence"}
	noRuntime := answer{http.StatusServiceUnavailable, "execution_runtime_unavailable", "execution runtime is unavailable"}
	requests := []sent{
		{"operator/local", http.MethodPost, "/v1/executions:prepare", prepare, answer{status: http.StatusOK},
			&controlstate.Decision{Operation: "prepare", Outcome: "admit", Caller: caller, Request: controlstate.DecisionRequest{Digest: digestOf(prepare)}, RuntimeProfile: "static-script/default"}},
		{"operator/local", http.MethodPost, "/v1/executions:prepare", unknown, otherOutput, refused("prepare", "artifact", digestOf(unknown), otherOutput)},
		{"operator/local", http.MethodPost, "/v1/executions:submit", prepare, noRuntime, refused("submit", "runtime", digestOf(prepare), noRuntime)},
		{"operator/local", http.MethodPost, "/v1/executions:prepare", malformed, invalidBody, refused("prepare", "request", digestOf(malformed), invalidBody)},
		{"operator/local", http.MethodPost, "/v1/executions:submit", unknownField, invalidBody, refused("submit", "request", digestOf(unknownField), invalidBody)},
		{"operator/local", http.MethodPost, "/v1/executions:submit", tooLong, long, refused("submit", "request", "", long)},
		{"service/not-allowed", http.MethodPost, "/v1/executions:prepare", prepare, answer{status: http.StatusForbidden}, nil},
		{"service/not-allowed", http.MethodPost, "/v1/executions:submit", malformed, answer{status: http.StatusForbidden}, nil},
		{"operator/local", http.MethodGet, "/v1/executions:prepare", nil, answer{status: http.StatusMethodNotAllowed}, nil},
		{"operator/local", http.MethodGet, "/v1/executions/run-0123456789abcdef/status", nil, answer{status: http.StatusServiceUnavailable}, nil},
		{"operator/local", http.MethodPost, "/v1/executions/run-0123456789abcdef:cancel", nil, answer{status: http.StatusServiceUnavailable}, nil},
	}
	var want []controlstate.Decision
	for i, request := range requests {
		trace := fmt.Sprintf("%032x", i+1)
		response := doRequestWithHeaders(t, stack.es.Addr(), request.method, request.path, stack.fixture.clientTLSConfig(t, request.caller, false), request.body,
			map[string]string{"traceparent": "00-" + trace + "-1111111111111111-01"})
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != request.want.status {
			t.Fatalf("request %d: status %d, body %s, %v; want %d", i, response.StatusCode, body, err, request.want.status)
		}
		if request.want.code != "" {
			var refusal admission.ErrorResponse
			if err := json.Unmarshal(body, &refusal); err != nil || refusal.Code != request.want.code || refusal.Error != request.want.message {
				t.Fatalf("request %d: %s, %v; want %+v", i, body, err, request.want)
			}
		}
		if request.recorded != nil {
			entry := *request.recorded
			entry.Request.TraceID = trace
			want = append(want, entry)
		}
	}
	if _, err := esapp.PrintDecisions(context.Background(), stack.esConfig, 0, io.Discard); !errors.Is(err, controlstate.ErrHeld) || !strings.HasSuffix(err.Error(), ": stop ES first") {
		t.Fatalf("the record was read while ES runs: %v", err)
	}
	stack.shutdownAll(t)

	var printed bytes.Buffer
	line, err := esapp.PrintDecisions(context.Background(), stack.esConfig, 0, &printed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(printed.Bytes(), []byte("CANARY")) {
		t.Errorf("the record holds the caller's text:\n%s", printed.String())
	}
	lines := strings.Split(strings.TrimSuffix(printed.String(), "\n"), "\n")
	if len(lines) != len(want) {
		t.Fatalf("ES recorded %d entries, want %d:\n%s", len(lines), len(want), printed.String())
	}
	for i, text := range lines {
		var got controlstate.Decision
		if err := json.Unmarshal([]byte(text), &got); err != nil {
			t.Fatal(err)
		}
		// What the entry says about the artifact and the trust is checked in
		// es/admission, against fixtures that fix each value.
		if got.Outcome == "admit" {
			if want := (&controlstate.DecisionPolicy{Revision: 1, Digest: digestOf(installedOwnerPolicy(t, stack.esConfig.State.Dir)), Permits: []controlstate.DecisionPermit{{Effect: "run", Rules: []string{"everything"}}}}); !reflect.DeepEqual(got.Policy, want) {
				t.Errorf("entry %d names the owner policy %+v, want %+v", i+1, got.Policy, want)
			}
			got.Policy = nil
		}
		if (got.Trust != nil) != (got.Artifact != nil) || (got.Artifact != nil) != (got.Outcome == "admit" || got.Stage == "artifact") {
			t.Errorf("entry %d: %s", i+1, text)
		}
		got.Artifact, got.Trust = nil, nil
		if !reflect.DeepEqual(got, want[i]) {
			t.Errorf("entry %d: %+v\nwant %+v", i+1, got, want[i])
		}
	}
	if ending := fmt.Sprintf("the record has entries 1 to %d and each names the one before it; printed %d; entry %d has the hash %s", len(want), len(want), len(want), digestOf([]byte(lines[len(lines)-1]))); !strings.HasSuffix(line, ending) {
		t.Errorf("the command says %q, want %q at the end", line, ending)
	}
}

// installedOwnerPolicy is the policy document of the newest revision in dir.
func installedOwnerPolicy(t *testing.T, dir string) []byte {
	t.Helper()
	database, err := controlstate.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	chain, err := controlstate.OwnerPolicyChain(context.Background(), database)
	if err != nil {
		t.Fatal(err)
	}
	_, document, _ := chain.Current()
	return document
}

// decisionStateDir is an es.json whose installation database holds count
// refusals, and the hash of each.
func decisionStateDir(t *testing.T, count int) (configPath string, entries []controlstate.StoredDecision) {
	t.Helper()
	configPath, dir := exampleConfigWithStateDir(t)
	if _, _, err := controlstate.Init(context.Background(), dir, 0); err != nil {
		t.Fatal(err)
	}
	record, err := controlstate.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer record.Close()
	for range count {
		stored, _, err := record.AppendDecision(context.Background(), controlstate.Decision{Operation: "prepare", Outcome: "refuse", Stage: "request",
			Answer: &controlstate.DecisionAnswer{Status: 400, Code: "invalid_request", Message: "invalid request body"}})
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, stored)
	}
	return configPath, entries
}

func runState(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := esapp.RunState(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func entryLines(entries []controlstate.StoredDecision) string {
	var lines strings.Builder
	for _, entry := range entries {
		lines.Write(entry.Entry)
		lines.WriteString("\n")
	}
	return lines.String()
}

// `es state decisions` prints the entries as stored on stdout, so that
// sha256sum of a line gives the hash the next entry names, and what it says
// about the record on stderr.
func TestRunStatePrintsTheRecord(t *testing.T) {
	configPath, entries := decisionStateDir(t, 3)
	newest := controlstate.DigestText(entries[2].Hash)
	for after, first := range map[string]int{"": 0, "0": 0, "1": 1, "2": 2, "3": 3} {
		args := []string{"decisions", "-config", configPath}
		if after != "" {
			args = append(args, "-after", after)
		}
		code, stdout, stderr := runState(args...)
		if code != 0 || stdout != entryLines(entries[first:]) {
			t.Fatalf("-after %q: exit %d, stdout %q, stderr %q", after, code, stdout, stderr)
		}
		want := fmt.Sprintf(", epoch 1: the record has entries 1 to 3 and each names the one before it; printed %d; entry 3 has the hash %s\n", 3-first, newest)
		if !strings.HasPrefix(stderr, "es state decisions: installation ") || !strings.HasSuffix(stderr, want) {
			t.Fatalf("-after %q: stderr %q, want %q", after, stderr, want)
		}
	}
	// An entry that was read once and is gone is an error, not an empty list.
	code, stdout, stderr := runState("decisions", "-config", configPath, "-after", "4")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "es state decisions: the record ends at entry 3, before entry 4: if you have read entry 4 of installation ") {
		t.Fatalf("-after 4: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	empty, _ := decisionStateDir(t, 0)
	if code, stdout, stderr := runState("decisions", "-config", empty); code != 0 || stdout != "" || !strings.HasSuffix(stderr, ", epoch 1: the record has no entry\n") {
		t.Fatalf("an empty record: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, fmt.Errorf("no space left") }

// Entries that did not reach their file are not reported as printed.
func TestRunStateSaysWhenTheEntriesCouldNotBeWritten(t *testing.T) {
	configPath, _ := decisionStateDir(t, 1)
	var stderr bytes.Buffer
	if code := esapp.RunState([]string{"decisions", "-config", configPath}, fullDisk{}, &stderr); code != 1 || stderr.String() != "es state decisions: write the entries: no space left\n" {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
}

// `es state trim-decisions` removes the oldest entries up to the one whose
// number and hash it is given, and only then.
func TestRunStateTrimsTheRecordUpToAnEntryItIsShown(t *testing.T) {
	configPath, entries := decisionStateDir(t, 4)
	hash := func(i int) string { return controlstate.DigestText(entries[i-1].Hash) }
	for _, refused := range []struct {
		through, hash string
		code          int
		says          string
	}{
		{"2", hash(3), 1, "the record has no such entry: entry 2 has the hash " + hash(2) + "; nothing was removed"},
		{"9", hash(2), 1, "the record has no such entry: no entry 9; nothing was removed"},
		{"4", hash(4), 1, "entry 4 is the newest, and the next entry names it; nothing was removed"},
		{"", hash(2), 2, `-through "" is not the number of an entry: give a whole number from 1`},
		{"0", hash(2), 2, `-through "0" is not the number of an entry: give a whole number from 1`},
		{"02", hash(2), 2, `-through "02" is not the number of an entry: give a whole number from 1`},
		{"2", "", 2, `-hash: "" is not a digest written as sha256: and 64 lowercase hexadecimal digits`},
		{"2", strings.TrimPrefix(hash(2), "sha256:"), 2, "is not a digest written as sha256: and 64 lowercase hexadecimal digits"},
	} {
		code, stdout, stderr := runState("trim-decisions", "-config", configPath, "-through", refused.through, "-hash", refused.hash)
		if code != refused.code || stdout != "" || !strings.HasPrefix(stderr, "es state trim-decisions: ") || !strings.HasSuffix(stderr, refused.says+"\n") {
			t.Fatalf("-through %q -hash %q: exit %d, stdout %q, stderr %q, want %d %q", refused.through, refused.hash, code, stdout, stderr, refused.code, refused.says)
		}
	}
	if code, stdout, _ := runState("decisions", "-config", configPath); code != 0 || stdout != entryLines(entries) {
		t.Fatalf("a refused trim changed the record: exit %d\n%s", code, stdout)
	}
	code, stdout, stderr := runState("trim-decisions", "-config", configPath, "-through", "2", "-hash", hash(2))
	if code != 0 || stderr != "" || stdout != "es state trim-decisions: removed entries 1 to 2; the record has entries 3 to 4 and room for 999998 more\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, stderr = runState("decisions", "-config", configPath, "-after", "1")
	if code != 0 || stdout != entryLines(entries[2:]) || !strings.Contains(stderr, "the record has entries 3 to 4 ") {
		t.Fatalf("after the trim: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestTheRecordCommandsNeedAnInstallationDatabase(t *testing.T) {
	ctx := context.Background()
	_, dir := exampleConfigWithStateDir(t)
	for name, run := range map[string]func(esconfig.Config) error{
		"decisions": func(cfg esconfig.Config) error { _, err := esapp.PrintDecisions(ctx, cfg, 0, io.Discard); return err },
		"trim":      func(cfg esconfig.Config) error { _, err := esapp.TrimDecisions(ctx, cfg, 1, [32]byte{}); return err },
	} {
		if err := run(esconfig.Config{AdmissionPolicy: nil}); err == nil || !strings.Contains(err.Error(), "state.dir is not set in the config") {
			t.Errorf("%s without state.dir: %v", name, err)
		}
		if err := run(esconfig.Config{State: esconfig.StateConfig{Dir: dir}, AdmissionPolicy: nil}); err == nil || err.Error() != "open the installation database in "+dir+": the installation database does not exist" {
			t.Errorf("%s without a database: %v", name, err)
		}
	}
}

// The usage line and a flag that is not one of a command's own.
func TestRunStateTakesOnlyEachCommandsFlags(t *testing.T) {
	for _, args := range [][]string{
		{"decisions", "-trust-floor", "1"},
		{"trim-decisions", "-after", "1"},
		{"init", "-after", "1"},
		{"decisions", "-after", "-1"},
		{"decisions", "-after", "+1"},
		{"decisions", "extra"},
	} {
		if code, stdout, stderr := runState(args...); code != 2 || stdout != "" || stderr == "" {
			t.Errorf("es state %q: exit %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
}
