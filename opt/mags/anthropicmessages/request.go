// Package anthropicmessages is what MAGS knows about the model API
// anthropic-messages: its closed list of requests and answer headers, where
// the vendor is, how the vendor counts tokens in an answer, and the form of an
// error (.docs/system_overview/egress_lanes.md, sections 8 to 10).
package anthropicmessages

import (
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"slices"
	"strings"

	"execution-substrate/opt/mags/closedlist"
	"execution-substrate/opt/mags/modelapi"
)

const (
	// Path is the one path of the closed list.
	Path = "/v1/messages"
	// target is the whole request target of the closed list. It is compared
	// before anything decodes it, so there is one spelling of it.
	target = Path + "?beta=true"
	// VendorURL is where MAGS sends every request. Nothing changes it.
	VendorURL = "https://api.anthropic.com" + target
	// version is the format version that this list was written for.
	version = "2023-06-01"
)

// maxOutputTokens bounds max_tokens for every model. The price table holds the
// limit of each one.
const maxOutputTokens = 1_000_000

var (
	cacheControl = closedlist.Object{
		Fields:   map[string]closedlist.Shape{"type": closedlist.OneOf{"ephemeral"}},
		Required: []string{"type"},
	}
	outputConfig = closedlist.Object{
		Fields: map[string]closedlist.Shape{"effort": closedlist.OneOf{"medium"}},
	}
	contentBlock = closedlist.Tagged{
		Fields: map[string]closedlist.Shape{
			"cache_control": cacheControl,
			"text":          closedlist.Text{},
			"thinking":      closedlist.Text{},
			"signature":     closedlist.Text{},
			"id":            closedlist.Text{},
			"name":          closedlist.Text{},
			"input":         closedlist.Free{},
			"tool_use_id":   closedlist.Text{},
			"is_error":      closedlist.Bool{},
			"content":       closedlist.Text{},
		},
		Types: map[string]closedlist.Variant{
			"text":        {Required: []string{"text"}, Optional: []string{"cache_control"}},
			"thinking":    {Required: []string{"thinking", "signature"}, Optional: []string{"cache_control"}},
			"tool_use":    {Required: []string{"id", "name", "input"}, Optional: []string{"cache_control"}},
			"tool_result": {Required: []string{"tool_use_id"}, Optional: []string{"content", "is_error", "cache_control"}},
		},
	}
	systemBlock = closedlist.Tagged{
		Fields: map[string]closedlist.Shape{"text": closedlist.Text{}, "cache_control": cacheControl},
		Types:  map[string]closedlist.Variant{"text": {Required: []string{"text"}, Optional: []string{"cache_control"}}},
	}
	// A tool with a type is one that the vendor defines, and may run.
	tool = closedlist.Object{
		Fields: map[string]closedlist.Shape{
			"name":         closedlist.JSONText{},
			"description":  closedlist.JSONText{},
			"input_schema": closedlist.Free{},
		},
		Required: []string{"name", "input_schema"},
	}
	message = closedlist.Object{
		Fields: map[string]closedlist.Shape{
			"role":          closedlist.OneOf{"user", "assistant", "system"},
			"content":       closedlist.TextOr{Other: closedlist.List{Of: contentBlock}},
			"output_config": outputConfig,
		},
		Required: []string{"role", "content"},
	}
	contextEdit = closedlist.Tagged{
		Fields: map[string]closedlist.Shape{"keep": closedlist.OneOf{"all"}},
		Types:  map[string]closedlist.Variant{"clear_thinking_20251015": {Required: []string{"keep"}}},
	}
	body = closedlist.Object{
		Fields: map[string]closedlist.Shape{
			"model":      closedlist.Remembered("model"),
			"messages":   closedlist.List{Of: message},
			"system":     closedlist.List{Of: systemBlock},
			"tools":      closedlist.List{Of: tool},
			"metadata":   closedlist.Object{Fields: map[string]closedlist.Shape{"user_id": closedlist.Text{}}},
			"max_tokens": closedlist.Count{Max: maxOutputTokens, RememberAs: "max_tokens"},
			"thinking": closedlist.Tagged{
				Fields: map[string]closedlist.Shape{"display": closedlist.OneOf{"updates"}},
				Types:  map[string]closedlist.Variant{"adaptive": {Optional: []string{"display"}}},
			},
			"context_management": closedlist.Object{
				Fields: map[string]closedlist.Shape{"edits": closedlist.List{Of: contextEdit}},
			},
			"output_config": outputConfig,
			"stream":        closedlist.True{},
		},
		// MAGS reads the vendor's counts from a stream only.
		Required: []string{"model", "messages", "stream"},
	}
)

// betaValues are the values of anthropic-beta on the closed list. What each
// one turns on, and where the vendor says so, is on the contract page.
var betaValues = []string{
	"claude-code-20250219",
	"context-management-2025-06-27",
	"effort-2025-11-24",
	"interleaved-thinking-2025-05-14",
	"per-turn-control-2026-07-01",
	"thinking-display-updates-2026-08-18",
	"thinking-token-count-2026-05-13",
}

func anyValue(string) error { return nil }

func only(want string) func(string) error {
	return func(got string) error {
		if got != want {
			return fmt.Errorf("must be %q", want)
		}
		return nil
	}
}

func onlyBetaValues(header string) error {
	for value := range strings.SplitSeq(header, ",") {
		if !slices.Contains(betaValues, strings.Trim(value, " \t")) {
			return errors.New("has a value that is not on the closed list")
		}
	}
	return nil
}

// passedHeaders are the headers that go on to the vendor, with the check of
// their value.
var passedHeaders = map[string]func(string) error{
	"accept":            anyValue,
	"content-type":      only("application/json"),
	"user-agent":        anyValue,
	"anthropic-version": only(version),
	"anthropic-beta":    onlyBetaValues,
	"anthropic-dangerous-direct-browser-access": anyValue,
	"x-app":                       anyValue,
	"x-claude-code-session-id":    anyValue,
	"x-stainless-arch":            anyValue,
	"x-stainless-lang":            anyValue,
	"x-stainless-os":              anyValue,
	"x-stainless-package-version": anyValue,
	"x-stainless-retry-count":     anyValue,
	"x-stainless-runtime":         anyValue,
	"x-stainless-runtime-version": anyValue,
	"x-stainless-timeout":         anyValue,
}

// droppedHeaders are accepted and not passed on: those that carry the run
// token, and those about the connection itself.
var droppedHeaders = []string{"x-api-key", "authorization", "accept-encoding", "connection", "content-length"}

// answerHeaders are the headers of the vendor's answer that go back to the
// run.
var answerHeaders = []string{"content-type", "request-id", "retry-after", "x-should-retry"}

// RunToken returns the token of a request. The vendor accepts a key in two
// headers, and the token must be in exactly one of them, once.
func RunToken(header http.Header) (string, bool) {
	keys, bearers := header.Values("x-api-key"), header.Values("authorization")
	switch {
	case len(keys) == 1 && len(bearers) == 0:
		return keys[0], true
	case len(keys) == 0 && len(bearers) == 1:
		return strings.CutPrefix(bearers[0], "Bearer ")
	default:
		return "", false
	}
}

// OnList reports whether the closed list holds the method and the target.
func OnList(r *http.Request) error {
	if r.Method != http.MethodPost || r.RequestURI != target {
		return fmt.Errorf("the only request on the closed list is POST %s", target)
	}
	return nil
}

// Request is a request that the closed list holds.
type Request struct {
	Model string
	// MaxOutputTokens is the request's own limit, or 0 when it has none.
	MaxOutputTokens int64
	Tools           bool
	// TextBytes bounds the tokens of what the run sent.
	TextBytes int64
	// Header is what goes on to the vendor, without the vendor key.
	Header http.Header
}

// Check holds the headers and the body of a request to the closed list. An
// error says in one line what the list does not hold.
func Check(r *http.Request, content []byte) (Request, error) {
	facts, err := closedlist.Check(content, body)
	if err != nil {
		return Request{}, err
	}
	if len(r.Trailer) > 0 {
		return Request{}, errors.New("a request with trailers is not on the closed list")
	}
	passed := http.Header{}
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if slices.Contains(droppedHeaders, lower) {
			continue
		}
		check, listed := passedHeaders[lower]
		if !listed {
			return Request{}, fmt.Errorf("the header %.64q is not on the closed list", lower)
		}
		if len(values) != 1 {
			return Request{}, fmt.Errorf("the header %s must be there once", lower)
		}
		if err := check(values[0]); err != nil {
			return Request{}, fmt.Errorf("the header %s %w", lower, err)
		}
		passed[textproto.CanonicalMIMEHeaderKey(lower)] = values
	}
	for _, name := range []string{"content-type", "anthropic-version"} {
		if passed.Get(name) == "" {
			return Request{}, fmt.Errorf("the header %s is missing", name)
		}
	}
	return Request{
		Model:           facts.Texts["model"],
		MaxOutputTokens: facts.Counts["max_tokens"],
		Tools:           slices.Contains(facts.Fields, "tools"),
		TextBytes:       facts.TextBytes,
		Header:          passed,
	}, nil
}

// WithVendorKey adds the vendor key to the headers of a request.
func WithVendorKey(header http.Header, key string) http.Header {
	header.Set("x-api-key", key)
	return header
}

// AnswerHeader is the part of the vendor's headers that goes back to the run.
func AnswerHeader(vendor http.Header) http.Header {
	passed := http.Header{}
	for _, name := range answerHeaders {
		if value := vendor.Get(name); value != "" {
			passed.Set(name, value)
		}
	}
	return passed
}

// API is the name of this model API.
const API = modelapi.AnthropicMessages
