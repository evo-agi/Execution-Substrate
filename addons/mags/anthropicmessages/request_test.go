package anthropicmessages

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// agentBody has every part of the bodies that Claude Code 2.1.353 sent in a
// measurement, and the two kinds of block with thinking, which a real answer
// adds to the next request.
const agentBody = `{
	"model": "claude-sonnet-5-5",
	"messages": [
		{"role": "user", "content": [{"type": "text", "text": "List the files.", "cache_control": {"type": "ephemeral"}}]},
		{"role": "system", "content": "A note of the agent.", "output_config": {"effort": "medium"}},
		{"role": "assistant", "content": [
			{"type": "thinking", "thinking": "", "signature": "c2lnbmF0dXJl"},
			{"type": "redacted_thinking", "data": "aGlkZGVu"},
			{"type": "text", "text": "I run ls."},
			{"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "ls", "nested": {"type": "image", "source": [1, 2]}}}
		]},
		{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "is_error": false, "content": "README.md", "cache_control": {"type": "ephemeral"}}]},
		{"role": "assistant", "content": []}
	],
	"system": [{"type": "text", "text": "You are an agent."}, {"type": "text", "text": "More.", "cache_control": {"type": "ephemeral"}}],
	"tools": [{"name": "Bash", "description": "Runs a command.", "input_schema": {"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "properties": {"command": {"type": "string"}}}}],
	"metadata": {"user_id": "user"},
	"max_tokens": 128000,
	"thinking": {"type": "adaptive", "display": "updates"},
	"context_management": {"edits": [{"type": "clear_thinking_20251015", "keep": "all"}]},
	"output_config": {"effort": "medium"},
	"stream": true
}`

// agentHeaders are the headers of the same requests, and the two that the
// agent sends when it works with others.
var agentHeaders = map[string]string{
	"Accept":                                    "application/json",
	"Content-Type":                              "application/json",
	"User-Agent":                                "claude-cli/2.1.353 (external, sdk-cli)",
	"X-Claude-Code-Session-Id":                  "00000000-0000-4000-8000-000000000000",
	"X-Claude-Code-Agent-Id":                    "00000000-0000-4000-8000-000000000001",
	"X-Claude-Code-Parent-Agent-Id":             "00000000-0000-4000-8000-000000000002",
	"X-Stainless-Arch":                          "x64",
	"X-Stainless-Lang":                          "js",
	"X-Stainless-OS":                            "Linux",
	"X-Stainless-Package-Version":               "0.128.0",
	"X-Stainless-Retry-Count":                   "0",
	"X-Stainless-Runtime":                       "node",
	"X-Stainless-Runtime-Version":               "v26.12.1",
	"X-Stainless-Timeout":                       "600",
	"anthropic-beta":                            "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,per-turn-control-2026-07-01,thinking-token-count-2026-05-13,effort-2025-11-24,thinking-display-updates-2026-08-18",
	"anthropic-dangerous-direct-browser-access": "true",
	"anthropic-version":                         "2023-06-01",
	"x-api-key":                                 "the run identity",
	"x-app":                                     "cli",
	"Connection":                                "keep-alive",
	"Accept-Encoding":                           "gzip, deflate, br, zstd",
	"Content-Length":                            "4320",
}

func agentRequest() *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/messages?beta=true", nil)
	for name, value := range agentHeaders {
		r.Header.Set(name, value)
	}
	return r
}

func TestTheRequestsOfTheFirstAgentAreOnTheList(t *testing.T) {
	t.Parallel()

	r := agentRequest()
	if path, err := api.OnList(r); err != nil || path != "/v1/messages" {
		t.Fatal(path, err)
	}
	request, err := api.Check(r, []byte(agentBody))
	if err != nil {
		t.Fatal(err)
	}
	if request.URL != "https://api.anthropic.com/v1/messages?beta=true" || request.Model != "claude-sonnet-5-5" || request.MaxOutputTokens != 128_000 || !request.Tools || request.TextBytes < int64(len(agentBody)) {
		t.Fatalf("request = %+v", request)
	}
	// What goes on is every header but the run identity and those about the
	// connection.
	passed := map[string]string{}
	for name, value := range agentHeaders {
		switch name {
		case "x-api-key", "Connection", "Accept-Encoding", "Content-Length":
		default:
			passed[http.CanonicalHeaderKey(name)] = value
		}
	}
	for name, values := range request.Header {
		if len(values) != 1 || passed[name] != values[0] {
			t.Errorf("header %s: %q goes on, want %q", name, values, passed[name])
		}
		delete(passed, name)
	}
	if len(passed) != 0 {
		t.Errorf("headers that do not go on: %v", passed)
	}
}

// What the vendor can make of a text counts for every model, up to the longest
// input that one of them takes.
func TestTheSizeOfARequestCountsWhatItCanGrowBy(t *testing.T) {
	t.Parallel()

	body := `{"model":"m","messages":[{"role":"user","content":"` + strings.Repeat("\ufdfa", 1_000) + `"}],"stream":true}`
	request, err := api.Check(agentRequest(), []byte(body))
	if want := int64(len(body) + 1_000*30); err != nil || request.TextBytes != want {
		t.Errorf("the request counts %d bytes, want %d, %v", request.TextBytes, want, err)
	}
	for _, row := range priceTable {
		if row.ContextTokens > mostContextTokens() {
			t.Errorf("a request to %s may count for more than %d tokens", row.Model, mostContextTokens())
		}
	}
}

func TestTheSmallestRequest(t *testing.T) {
	t.Parallel()

	r := httptest.NewRequest(http.MethodPost, "/v1/messages?beta=true", nil)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Anthropic-Version", "2023-06-01")
	r.Header.Set("Authorization", "Bearer token")
	request, err := api.Check(r, []byte(`{"model":"m","messages":[],"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if request.MaxOutputTokens != 0 || request.Tools || len(request.Header) != 2 {
		t.Fatalf("request = %+v", request)
	}
}

func TestOnlyOneMethodAndTargetAreOnTheList(t *testing.T) {
	t.Parallel()

	for _, target := range []string{
		"GET /v1/messages?beta=true", "PUT /v1/messages?beta=true", "post /v1/messages?beta=true",
		"POST /v1/messages", "POST /v1/messages?", "POST /v1/messages?beta=false", "POST /v1/messages?beta=true&beta=true",
		"POST /v1/messages?beta=tru%65", "POST /v1/messages?beta=true&x=1", "POST /v1/messages/?beta=true", "POST //v1/messages?beta=true",
		"POST /v1/%6dessages?beta=true", "POST /v1/../v1/messages?beta=true", "POST /v1/messages/count_tokens?beta=true",
		"POST /v1/messages/batches?beta=true", "POST /v1/complete?beta=true", "POST /v1/files?beta=true",
		"POST http://api.anthropic.com/v1/messages?beta=true",
	} {
		method, path, _ := strings.Cut(target, " ")
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Method, r.RequestURI = method, path
		if _, err := api.OnList(r); err == nil {
			t.Errorf("%s is on the list", target)
		}
	}
}

func TestHeadersThatAreNotOnTheList(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(http.Header){
		"a new header":          func(h http.Header) { h.Set("X-New", "1") },
		"a cookie":              func(h http.Header) { h.Set("Cookie", "a=b") },
		"a forwarding header":   func(h http.Header) { h.Set("X-Forwarded-For", "10.0.0.1") },
		"an upgrade":            func(h http.Header) { h.Set("Upgrade", "websocket") },
		"another stainless one": func(h http.Header) { h.Set("X-Stainless-Helper", "1") },
		"the account header":    func(h http.Header) { h.Set("Anthropic-Workspace-Id", "w") },
		"accept twice":          func(h http.Header) { h.Add("Accept", "text/plain") },
		"no version":            func(h http.Header) { h.Del("Anthropic-Version") },
		"another version":       func(h http.Header) { h.Set("Anthropic-Version", "2027-01-01") },
		"version twice":         func(h http.Header) { h.Add("Anthropic-Version", "2023-06-01") },
		"no content type":       func(h http.Header) { h.Del("Content-Type") },
		"another content type":  func(h http.Header) { h.Set("Content-Type", "multipart/form-data") },
		"a character set":       func(h http.Header) { h.Set("Content-Type", "application/json; charset=utf-7") },
		"a new beta value":      func(h http.Header) { h.Set("Anthropic-Beta", "effort-2025-11-24,files-api-2025-04-14") },
		"an empty beta value":   func(h http.Header) { h.Set("Anthropic-Beta", "effort-2025-11-24,") },
		"beta twice":            func(h http.Header) { h.Add("Anthropic-Beta", "effort-2025-11-24") },
		"tool changes":          func(h http.Header) { h.Set("Anthropic-Beta", "mid-conversation-tool-changes-2026-07-01") },
		"advanced tool use":     func(h http.Header) { h.Set("Anthropic-Beta", "advanced-tool-use-2025-11-20") },
		"a one-hour cache":      func(h http.Header) { h.Set("Anthropic-Beta", "extended-cache-ttl-2025-04-11") },
	} {
		r := agentRequest()
		change(r.Header)
		if _, err := api.Check(r, []byte(agentBody)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	r := agentRequest()
	r.Trailer = http.Header{"X-Late": nil}
	if _, err := api.Check(r, []byte(agentBody)); err == nil {
		t.Error("a trailer: accepted")
	}

	// Each beta value of the list alone, and with the space that HTTP allows.
	for _, value := range append(betaValues, strings.Join(betaValues, ", ")) {
		r := agentRequest()
		r.Header.Set("Anthropic-Beta", value)
		if _, err := api.Check(r, []byte(agentBody)); err != nil {
			t.Errorf("beta %s: %v", value, err)
		}
	}
}

// Every part of a body is taken away once, and every object gets a field that
// nobody knows once.
func TestTheListIsClosedAtEveryDepth(t *testing.T) {
	t.Parallel()

	content := strings.NewReplacer(
		`"name": "Bash", "input"`, `"cache_control": {"type": "ephemeral"}, "name": "Bash", "input"`,
	).Replace(agentBody)
	var root map[string]any
	if err := json.Unmarshal([]byte(content), &root); err != nil {
		t.Fatal(err)
	}
	accepted := func() bool {
		changed, err := json.Marshal(root)
		if err != nil {
			t.Fatal(err)
		}
		_, err = api.Check(agentRequest(), changed)
		return err == nil
	}
	if !accepted() {
		t.Fatal("the whole body is refused")
	}

	// A path names each object of a list by its type or role.
	leftOut := map[string]bool{}
	var walk func(path string, part any, free bool)
	walk = func(path string, part any, free bool) {
		switch part := part.(type) {
		case []any:
			for _, element := range part {
				walk(path, element, free)
			}
		case map[string]any:
			for _, name := range []string{"role", "type"} {
				if text, ok := part[name].(string); ok && path != "" && !free {
					path += "=" + text
				}
			}
			part["unknown"] = 1
			if accepted() != free {
				t.Errorf("%s: a field that nobody knows is accepted: %v", path, !free)
			}
			delete(part, "unknown")
			for name, value := range maps.Clone(part) {
				place := strings.TrimPrefix(path+"/"+name, "/")
				if !free {
					delete(part, name)
					if accepted() {
						leftOut[place] = true
					}
					part[name] = value
				}
				walk(place, value, free || name == "input" || name == "input_schema")
			}
		}
	}
	walk("", root, false)
	want := []string{
		"context_management",
		"context_management/edits",
		"max_tokens",
		"messages=assistant/content=tool_use/cache_control",
		"messages=system/output_config",
		"messages=system/output_config/effort",
		"messages=user/content=text/cache_control",
		"messages=user/content=tool_result/cache_control",
		"messages=user/content=tool_result/content",
		"messages=user/content=tool_result/is_error",
		"metadata",
		"metadata/user_id",
		"output_config",
		"output_config/effort",
		"system",
		"system=text/cache_control",
		"thinking",
		"thinking=adaptive/display",
		"tools",
		"tools/description",
	}
	if got := slices.Sorted(maps.Keys(leftOut)); !slices.Equal(got, want) {
		t.Errorf("a request may leave out\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestTheHighestOutputLimit(t *testing.T) {
	t.Parallel()

	for limit, want := range map[string]int64{"1": 1, "1000000": 1_000_000, "1000001": 0} {
		request, err := api.Check(agentRequest(), []byte(strings.Replace(agentBody, "128000", limit, 1)))
		if (err == nil) != (want != 0) || request.MaxOutputTokens != want {
			t.Errorf("%s: %+v, %v", limit, request, err)
		}
	}
}

// Each change adds something that the vendor's API knows and the list does
// not hold, or takes away what MAGS needs.
func TestBodiesThatAreNotOnTheList(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]struct{ old, new string }{
		"a price tier":          {`"stream": true`, `"stream": true, "service_tier": "auto"`},
		"a region":              {`"stream": true`, `"stream": true, "inference_geo": "us"`},
		"fast mode":             {`"stream": true`, `"stream": true, "speed": "fast"`},
		"other models":          {`"stream": true`, `"stream": true, "fallbacks": [{"model": "claude-opus-5-6"}]`},
		"tool servers":          {`"stream": true`, `"stream": true, "mcp_servers": []`},
		"a container":           {`"stream": true`, `"stream": true, "container": "c"`},
		"a kept conversation":   {`"stream": true`, `"stream": true, "thread": {}`},
		"a cache for the whole": {`"stream": true`, `"stream": true, "cache_control": {"type": "ephemeral"}`},
		"a choice of tool":      {`"stream": true`, `"stream": true, "tool_choice": {"type": "auto"}`},
		"no stream":             {`"stream": true`, `"stream": false`},
		"stream left out": {`,
	"stream": true`, ``},
		"model left out":                {`"model": "claude-sonnet-5-5",`, ``},
		"messages left out":             {`"messages": [`, `"tools": [], "x": [`},
		"another letter case":           {`"stream": true`, `"stream": true, "Stream": true`},
		"a repeated key":                {`"stream": true`, `"stream": true, "model": "claude-opus-5-6"`},
		"a repeated key in a free part": {`"command": "ls"`, `"command": "ls", "command": "rm"`},
		"an output limit of 0":          {`128000`, `0`},
		"a broken output limit":         {`128000`, `1.5`},
		"a one-hour cache":              {`{"type": "ephemeral"}`, `{"type": "ephemeral", "ttl": "1h"}`},
		"a cache of another type":       {`{"type": "ephemeral"}`, `{"type": "persistent"}`},
		"a tool of the vendor":          {`{"name": "Bash", "description"`, `{"type": "web_search_20260318", "name": "Bash", "description"`},
		"a tool of the custom type":     {`{"name": "Bash", "description"`, `{"type": "custom", "name": "Bash", "description"`},
		"a deferred tool":               {`{"name": "Bash", "description"`, `{"defer_loading": true, "name": "Bash", "description"`},
		"a tool without a schema":       {`"input_schema"`, `"inputs"`},
		"an image":                      {`{"type": "text", "text": "I run ls."}`, `{"type": "image", "source": {"type": "url", "url": "https://example.com"}}`},
		"a document":                    {`{"type": "text", "text": "I run ls."}`, `{"type": "document", "source": {"type": "file", "file_id": "f"}}`},
		"a cache mark on thinking":      {`"signature": "c2lnbmF0dXJl"`, `"signature": "c2lnbmF0dXJl", "cache_control": {"type": "ephemeral"}`},
		"a cache mark on data":          {`"data": "aGlkZGVu"`, `"data": "aGlkZGVu", "cache_control": {"type": "ephemeral"}`},
		"half of a Unicode pair":        {`"I run ls."`, `"I run ls. \ud83d"`},
		"citations":                     {`"text": "I run ls."`, `"text": "I run ls.", "citations": []`},
		"thinking without its proof":    {`, "signature": "c2lnbmF0dXJl"`, ``},
		"a list as tool result":         {`"content": "README.md"`, `"content": [{"type": "text", "text": "README.md"}]`},
		"a caller of a tool":            {`"name": "Bash", "input"`, `"name": "Bash", "caller": {"type": "direct"}, "input"`},
		"another role":                  {`"role": "system"`, `"role": "tool"`},
		"an effort nobody knows":        {`"output_config": {"effort": "medium"},`, `"output_config": {"effort": "ultra"},`},
		"an output format":              {`"output_config": {"effort": "medium"},`, `"output_config": {"effort": "medium", "format": {}},`},
		"a thinking budget":             {`{"type": "adaptive", "display": "updates"}`, `{"type": "enabled", "budget_tokens": 1024}`},
		"thinking in summary":           {`"display": "updates"`, `"display": "summarized"`},
		"compaction":                    {`"clear_thinking_20251015", "keep": "all"`, `"compact_20260112"`},
		"another number of turns":       {`"keep": "all"`, `"keep": {"type": "thinking_turns", "value": 1}`},
		"an edit without keep":          {`, "keep": "all"`, ``},
		"more metadata":                 {`{"user_id": "user"}`, `{"user_id": "user", "team": "x"}`},
		"system as a string":            {`"system": [{"type": "text", "text": "You are an agent."}, {"type": "text", "text": "More.", "cache_control": {"type": "ephemeral"}}]`, `"system": "You are an agent."`},
	} {
		if !strings.Contains(agentBody, change.old) {
			t.Fatalf("%s: the body has no %s", name, change.old)
		}
		body := strings.Replace(agentBody, change.old, change.new, 1)
		if _, err := api.Check(agentRequest(), []byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// More effort writes more, but never more than max_tokens.
func TestEveryLevelOfEffortIsOnTheList(t *testing.T) {
	t.Parallel()

	for _, effort := range []string{"low", "medium", "high", "xhigh", "max"} {
		if _, err := api.Check(agentRequest(), []byte(strings.ReplaceAll(agentBody, `"effort": "medium"`, `"effort": "`+effort+`"`))); err != nil {
			t.Errorf("%s: %v", effort, err)
		}
	}
}

func TestOnlyAKeyForTheAPIIsAKey(t *testing.T) {
	t.Parallel()

	const good = "sk-ant-api03-stand-in-key-for-tests"
	if err := api.CheckKey(good); err != nil {
		t.Error(err)
	}
	for name, key := range map[string]string{
		"nothing": "", "a subscription login": "sk-ant-oat01-stand-in-key-for-tests", "an admin key": "sk-ant-admin01-stand-in-key-for-tests",
		"a line break after it": good + "\n", "a line break before it": "\n" + good, "a second line": good + "\n" + good, "a space": good + " x",
		"too short": "sk-ant-api03-short", "too long": "sk-ant-api" + strings.Repeat("x", 257), "JSON": `{"key":"` + good + `"}`,
	} {
		err := api.CheckKey(key)
		if err == nil {
			t.Errorf("%s: it is a key", name)
		} else if key != "" && strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "stand-in") {
			t.Errorf("%s: the error shows it: %v", name, err)
		}
	}
}

func TestTheRunIdentityIsInExactlyOneHeader(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		header http.Header
		want   string
		ok     bool
	}{
		"as a key":           {http.Header{"X-Api-Key": {"t"}}, "t", true},
		"as a bearer":        {http.Header{"Authorization": {"Bearer t"}}, "t", true},
		"nowhere":            {http.Header{}, "", false},
		"in both":            {http.Header{"X-Api-Key": {"t"}, "Authorization": {"Bearer t"}}, "", false},
		"twice as a key":     {http.Header{"X-Api-Key": {"t", "t"}}, "", false},
		"twice as a bearer":  {http.Header{"Authorization": {"Bearer t", "Bearer t"}}, "", false},
		"key and two bearer": {http.Header{"X-Api-Key": {"t"}, "Authorization": {"Bearer t", "Bearer t"}}, "", false},
	} {
		if got, ok := api.Identity(test.header); ok != test.ok || got != test.want {
			t.Errorf("%s: %q, %v", name, got, ok)
		}
	}
	if token, ok := api.Identity(http.Header{"Authorization": {"Basic t"}}); ok {
		t.Errorf("another scheme gives %q", token)
	}
}

func TestTheVendorKeyTakesThePlaceOfTheIdentity(t *testing.T) {
	t.Parallel()

	r := agentRequest()
	r.Header.Del("X-Api-Key")
	r.Header.Set("Authorization", "Bearer the run identity")
	request, err := api.Check(r, []byte(agentBody))
	if err != nil {
		t.Fatal(err)
	}
	header := request.Header
	api.SetKey(header, "the vendor key")
	if got := header.Values("X-Api-Key"); len(got) != 1 || got[0] != "the vendor key" || header.Get("Authorization") != "" {
		t.Fatalf("header = %v", header)
	}
	if r.Header.Get("X-Api-Key") != "" {
		t.Fatal("the vendor key is in the run's own request")
	}
}

func TestOnlyFourHeadersOfAnAnswerGoBack(t *testing.T) {
	t.Parallel()

	got := api.AnswerHeader(http.Header{
		"Content-Type": {"text/event-stream"}, "Request-Id": {"req_1"}, "Retry-After": {"3"}, "X-Should-Retry": {"true"},
		"Set-Cookie": {"a=b"}, "Anthropic-Organization-Id": {"org"}, "Location": {"https://example.com"}, "Content-Length": {"3"},
		"Anthropic-Ratelimit-Requests-Remaining": {"7"},
	})
	want := http.Header{"Content-Type": {"text/event-stream"}, "Request-Id": {"req_1"}, "Retry-After": {"3"}, "X-Should-Retry": {"true"}}
	if len(got) != len(want) {
		t.Errorf("header = %v", got)
	}
	for name := range want {
		if got.Get(name) != want.Get(name) {
			t.Errorf("%s = %q", name, got.Get(name))
		}
	}
	if got := api.AnswerHeader(http.Header{"Content-Type": {"a"}}); len(got) != 1 {
		t.Errorf("missing headers appear: %v", got)
	}
}

func TestAnErrorHasTheVendorsForm(t *testing.T) {
	t.Parallel()

	for status, kind := range map[int]string{
		400: "invalid_request_error", 403: "permission_error", 413: "request_too_large", 429: "rate_limit_error", 502: "api_error", 503: "api_error",
	} {
		recorder := httptest.NewRecorder()
		api.WriteError(recorder, status, `code: "quoted"`)
		var body struct {
			Type  string `json:"type"`
			Error struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if recorder.Code != status || recorder.Header().Get("Content-Type") != "application/json" ||
			body.Type != "error" || body.Error.Type != kind || body.Error.Message != `code: "quoted"` {
			t.Errorf("%d: %d %s", status, recorder.Code, recorder.Body)
		}
	}
}
