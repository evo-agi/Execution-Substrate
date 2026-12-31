package app_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"reflect"
	"regexp"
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
// record as `es decisions export` prints it once ES has stopped.
func TestARunningESRecordsItsAnswersToPrepareAndSubmit(t *testing.T) {
	stack := startStack(t, stackOptions{})
	// The digest is of the bytes as sent, white space around the JSON too.
	prepare := []byte("\n " + string(buildPrepareRequestBody(t, stack)) + " \n")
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
			&controlstate.Decision{Operation: "prepare", Outcome: "admit", Caller: caller, Request: controlstate.DecisionRequest{Digest: digestOf(prepare)}, RuntimeProfile: "static-script/default",
				Limits: &controlstate.DecisionLimits{CPUMHz: 10, MemoryMB: 128}}},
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
	// Go's HTTP server answers these itself, before ES's code sees them, so they
	// leave no entry.
	for header, status := range map[string]int{
		"Expect: other":            http.StatusExpectationFailed,
		"Transfer-Encoding: other": http.StatusNotImplemented,
		"X-Long: " + strings.Repeat("a", http.DefaultMaxHeaderBytes+4<<10): http.StatusRequestHeaderFieldsTooLarge,
	} {
		conn, err := tls.Dial("tcp", stack.es.Addr(), stack.fixture.clientTLSConfig(t, "operator/local", false))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintf(conn, "POST /v1/executions:prepare HTTP/1.1\r\nHost: %s\r\n%s\r\n\r\n", stack.es.Addr(), header); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil || response.StatusCode != status {
			t.Fatalf("%.30s: %+v, %v; want %d", header, response, err, status)
		}
	}
	if _, err := esapp.ExportDecisions(context.Background(), stack.esConfig, 0, io.Discard); !errors.Is(err, controlstate.ErrHeld) || !strings.HasSuffix(err.Error(), ": stop ES first") {
		t.Fatalf("the record was read while ES runs: %v", err)
	}
	stack.shutdownAll(t)

	var printed bytes.Buffer
	line, err := esapp.ExportDecisions(context.Background(), stack.esConfig, 0, &printed)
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
		// A test binary names a release only when it was built with git
		// information.
		got.Release = nil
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

// A command of `es state`, `es decisions` or `es policy` runs until it is done.
// Each but init reads the whole record, es state mark-restored twice, which
// takes minutes for a full one on a slow disk: with a limit of one minute
// mark-restored failed, each time that the file was not in memory.
func TestNoCommandHasATimeLimit(t *testing.T) {
	background := 0
	for _, name := range []string{"commands.go", "decisions.go", "policy.go", "state.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if selector, ok := node.(*ast.SelectorExpr); ok {
				switch used := selector.Sel.Name; {
				case strings.HasPrefix(used, "WithTimeout"), strings.HasPrefix(used, "WithDeadline"), used == "AfterFunc", used == "NewTimer":
					t.Errorf("%s uses %s", name, used)
				case used == "Background":
					background++
				}
			}
			return true
		})
	}
	if background != 1 {
		t.Errorf("control: the commands make %d contexts, want the one that runCommand hands each command", background)
	}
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

func runDecisions(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := esapp.RunDecisions(args, &stdout, &stderr)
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

// `es decisions export` prints the entries as stored on stdout, so that
// sha256sum of a line gives the hash the next entry names, and what it says
// about the record on stderr.
func TestDecisionsExportPrintsTheRecord(t *testing.T) {
	configPath, entries := decisionStateDir(t, 3)
	newest := controlstate.DigestText(entries[2].Hash)
	for after, first := range map[string]int{"": 0, "0": 0, "1": 1, "2": 2, "3": 3} {
		args := []string{"export", "-config", configPath}
		if after != "" {
			args = append(args, "-after", after)
		}
		code, stdout, stderr := runDecisions(args...)
		if code != 0 || stdout != entryLines(entries[first:]) {
			t.Fatalf("-after %q: exit %d, stdout %q, stderr %q", after, code, stdout, stderr)
		}
		want := fmt.Sprintf("es decisions export: installation %s, epoch 1: the record has entries 1 to 3 and each names the one before it; printed %d; entry 3 has the hash %s\n", installationIn(t, entries[0]), 3-first, newest)
		if stderr != want {
			t.Fatalf("-after %q: stderr %q, want %q", after, stderr, want)
		}
	}
	// An entry that was read once and is gone is an error, not an empty list.
	for _, after := range []string{"4", "10"} {
		want := fmt.Sprintf("es decisions export: the record ends at entry 3, before entry %s: if you have read entry %s of installation %s, entries were taken away since\n", after, after, installationIn(t, entries[0]))
		if code, stdout, stderr := runDecisions("export", "-config", configPath, "-after", after); code != 1 || stdout != "" || stderr != want {
			t.Fatalf("-after %s: exit %d, stdout %q, stderr %q", after, code, stdout, stderr)
		}
	}

	empty, _ := decisionStateDir(t, 0)
	if code, stdout, stderr := runDecisions("export", "-config", empty); code != 0 || stdout != "" || !regexp.MustCompile(`^es decisions export: installation [0-9a-f]{16}, epoch 1: the record has no entry\n$`).MatchString(stderr) {
		t.Fatalf("an empty record: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// installationIn returns the start of the installation ID in an entry, as the
// commands print it.
func installationIn(t *testing.T, stored controlstate.StoredDecision) string {
	t.Helper()
	var entry struct {
		Installation struct{ ID string }
	}
	if err := json.Unmarshal(stored.Entry, &entry); err != nil || len(entry.Installation.ID) != 64 {
		t.Fatalf("read the installation of %s: %v", stored.Entry, err)
	}
	return entry.Installation.ID[:16]
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, fmt.Errorf("no space left") }

// Entries that did not reach their file are not reported as printed.
func TestDecisionsExportSaysWhenTheEntriesCouldNotBeWritten(t *testing.T) {
	configPath, _ := decisionStateDir(t, 1)
	var stderr bytes.Buffer
	if code := esapp.RunDecisions([]string{"export", "-config", configPath}, fullDisk{}, &stderr); code != 1 || stderr.String() != "es decisions export: write the entries: no space left\n" {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
}

// `es decisions trim` removes the oldest entries up to the one whose
// number and hash it is given, and only then.
func TestDecisionsTrimRemovesTheEntriesUpToTheOneItIsShown(t *testing.T) {
	configPath, entries := decisionStateDir(t, 4)
	hash := func(i int) string { return controlstate.DigestText(entries[i-1].Hash) }
	for _, refused := range []struct {
		through, hash string
		code          int
		says          string
	}{
		{"2", hash(3), 1, "trim the record: the record has no such entry: entry 2 has the hash " + hash(2) + "; nothing was removed"},
		{"9", hash(2), 1, "trim the record: the record has no such entry: no entry 9; nothing was removed"},
		{"4", hash(4), 1, "trim the record: the record has no such entry that a trim can remove: entry 4 is the newest, and the next entry names it; nothing was removed"},
		{"", hash(2), 2, `-through "" is not the number of an entry: give a whole number from 1`},
		{"0", hash(2), 2, `-through "0" is not the number of an entry: give a whole number from 1`},
		{"02", hash(2), 2, `-through "02" is not the number of an entry: give a whole number from 1`},
		{"2", "", 2, `-hash: "" is not a digest written as sha256: and 64 lowercase hexadecimal digits`},
		{"2", strings.TrimPrefix(hash(2), "sha256:"), 2, fmt.Sprintf("-hash: %q is not a digest written as sha256: and 64 lowercase hexadecimal digits", strings.TrimPrefix(hash(2), "sha256:"))},
	} {
		code, stdout, stderr := runDecisions("trim", "-config", configPath, "-through", refused.through, "-hash", refused.hash)
		if code != refused.code || stdout != "" || stderr != "es decisions trim: "+refused.says+"\n" {
			t.Fatalf("-through %q -hash %q: exit %d, stdout %q, stderr %q, want %d %q", refused.through, refused.hash, code, stdout, stderr, refused.code, refused.says)
		}
	}
	if code, stdout, _ := runDecisions("export", "-config", configPath); code != 0 || stdout != entryLines(entries) {
		t.Fatalf("a refused trim changed the record: exit %d\n%s", code, stdout)
	}
	code, stdout, stderr := runDecisions("trim", "-config", configPath, "-through", "2", "-hash", hash(2))
	if code != 0 || stderr != "" || stdout != "es decisions trim: removed entries 1 to 2; the record has entries 3 to 4 and room for 999998 more\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, stderr = runDecisions("export", "-config", configPath, "-after", "1")
	if code != 0 || stdout != entryLines(entries[2:]) || !strings.Contains(stderr, "the record has entries 3 to 4 ") {
		t.Fatalf("after the trim: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// A record that holds more than its limit has no room, also when a trim
// removes fewer entries than it holds too many.
func TestATrimNamesNoNegativeRoom(t *testing.T) {
	for last, room := range map[int64]string{
		controlstate.MaxDecisions:     "1",
		controlstate.MaxDecisions + 1: "0",
		controlstate.MaxDecisions + 5: "0",
	} {
		want := fmt.Sprintf("es decisions trim: removed entries 1 to 1; the record has entries 2 to %d and room for %s more", last, room)
		if got := esapp.TrimmedMessage(1, 1, controlstate.DecisionRange{First: 2, Last: last}); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}

func TestTheRecordCommandsNeedAnInstallationDatabase(t *testing.T) {
	ctx := context.Background()
	_, dir := exampleConfigWithStateDir(t)
	for name, run := range map[string]func(esconfig.Config) error{
		"export": func(cfg esconfig.Config) error { _, err := esapp.ExportDecisions(ctx, cfg, 0, io.Discard); return err },
		"trim":   func(cfg esconfig.Config) error { _, err := esapp.TrimDecisions(ctx, cfg, 1, [32]byte{}); return err },
	} {
		if err := run(esconfig.Config{AdmissionPolicy: nil}); err == nil || err.Error() != "state.dir is not set in the config: set it to the folder of ES's installation database" {
			t.Errorf("%s without state.dir: %v", name, err)
		}
		if err := run(esconfig.Config{State: esconfig.StateConfig{Dir: dir}, AdmissionPolicy: nil}); err == nil || err.Error() != "open the installation database in "+dir+": the installation database does not exist" {
			t.Errorf("%s without a database: %v", name, err)
		}
	}
}

// While ES holds the database, the commands say to stop it.
func TestTheRecordCommandsSayToStopES(t *testing.T) {
	configPath, entries := decisionStateDir(t, 2)
	cfg, err := esconfig.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	running, err := controlstate.Open(context.Background(), cfg.State.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer running.Close()
	for _, args := range [][]string{
		{"export", "-config", configPath},
		{"trim", "-config", configPath, "-through", "1", "-hash", controlstate.DigestText(entries[0].Hash)},
	} {
		code, stdout, stderr := runDecisions(args...)
		if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "es decisions "+args[0]+": open the installation database in "+cfg.State.Dir+": ") || !strings.HasSuffix(stderr, ": stop ES first\n") {
			t.Errorf("es decisions %s beside a running ES: exit %d, stdout %q, stderr %q", args[0], code, stdout, stderr)
		}
	}
}

const decisionsUsage = "usage: es decisions export -config <es.json> [-after <n>]\n" +
	"       es decisions trim -config <es.json> -through <n> -hash <sha256:...>\n"

// A command takes only its own flags, and says what is wrong with a value.
func TestDecisionsTakesOnlyEachCommandsFlags(t *testing.T) {
	for _, test := range []struct {
		args []string
		says string
	}{
		{[]string{"export", "-hash", "1"}, "flag provided but not defined: -hash\n"},
		{[]string{"trim", "-after", "1"}, "flag provided but not defined: -after\n"},
		{[]string{"export", "-after", "-1"}, "es decisions export: -after \"-1\" is not the number of an entry: give a whole number from 0\n"},
		{[]string{"export", "-after", "+1"}, "es decisions export: -after \"+1\" is not the number of an entry: give a whole number from 0\n"},
		{[]string{"export", "extra"}, decisionsUsage},
		{[]string{"init"}, decisionsUsage},
		{nil, decisionsUsage},
	} {
		if code, stdout, stderr := runDecisions(test.args...); code != 2 || stdout != "" || !strings.HasPrefix(stderr, test.says) {
			t.Errorf("es decisions %q: exit %d, stdout %q, stderr %q, want %q", test.args, code, stdout, stderr, test.says)
		}
	}
	if code, stdout, stderr := runDecisions("export"); code != 1 || stdout != "" || !strings.HasPrefix(stderr, "es decisions export: load config: ") {
		t.Errorf("es decisions export without a config: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}
