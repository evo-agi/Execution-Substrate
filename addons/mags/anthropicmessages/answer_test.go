package anthropicmessages

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"execution-substrate/addons/mags/modelapi"
)

const testModel = "claude-sonnet-5-5"

var api API

// event writes one event the way the vendor does.
func event(kind, data string) string { return "event: " + kind + "\ndata: " + data + "\n\n" }

// The events of an answer, with every field that the vendor's own libraries
// know (version 1.25.0 of the one for TypeScript, read on 2027-01-02).
var (
	startEvent = event("message_start", `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-5-5","content":[],"incomplete_content":[],"stop_reason":null,"stop_sequence":null,"stop_details":null,"container":null,"context_management":null,"diagnostics":null,"input_transformations":null,"usage":{"input_tokens":25,"cache_creation_input_tokens":300,"cache_read_input_tokens":4000,"cache_creation":{"ephemeral_5m_input_tokens":300,"ephemeral_1h_input_tokens":0},"output_tokens":1,"output_tokens_details":null,"server_tool_use":null,"fallback_credit":null,"iterations":null,"service_tier":"standard","inference_geo":"global","speed":"standard"}}}`)
	pingEvent  = event("ping", `{"type": "ping"}`)
	textEvents = event("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`) +
		event("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"x","estimated_tokens":900}}`) +
		event("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"Eq=="}}`) +
		event("content_block_stop", `{"type":"content_block_stop","index":0,"incomplete":false}`) +
		event("content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"text","text":"","citations":null}}`) +
		pingEvent +
		event("content_block_delta", `{"type":"content_block_delta","index":1,"replayed":false,"delta":{"type":"text_delta","text":"data: {\"type\":\"message_stop\",\"output_tokens\":7}\n\n"}   }`) +
		event("content_block_stop", `{"type":"content_block_stop","index":1}`) +
		event("content_block_start", `{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash","input":{},"caller":{"type":"direct"}}}`) +
		event("content_block_delta", `{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"usage\": 1}"}}`) +
		event("content_block_stop", `{"type":"content_block_stop","index":2}`) +
		event("content_block_start", `{"type":"content_block_start","index":3,"content_block":{"type":"redacted_thinking","data":"Eq=="}}`) +
		event("content_block_stop", `{"type":"content_block_stop","index":3}`)
	deltaEvent = event("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null,"stop_details":{"type":"end_turn","resumption":null},"container":null},"usage":{"input_tokens":25,"cache_creation_input_tokens":300,"cache_read_input_tokens":4000,"output_tokens":15,"output_tokens_details":{"thinking_tokens":4},"server_tool_use":{"web_search_requests":0,"web_fetch_requests":0},"fallback_credit":null,"iterations":[{"type":"message","model":"claude-sonnet-5-5-20261001","input_tokens":25,"output_tokens":15,"cache_read_input_tokens":4000,"cache_creation_input_tokens":300,"cache_creation":{"ephemeral_5m_input_tokens":300,"ephemeral_1h_input_tokens":0}}]},"context_management":{"applied_edits":[{"type":"clear_thinking_20251015","cleared_thinking_turns":1,"cleared_input_tokens":90000}]},"input_transformations":null}`)
	stopEvent  = event("message_stop", `{"type":"message_stop"}`)
	answer     = startEvent + textEvents + deltaEvent + stopEvent

	noCounts    = modelapi.TokenCounts{}
	startCounts = modelapi.TokenCounts{Input: 25, CacheWrite5m: 300, CacheRead: 4000, Output: 1}
	lastCounts  = modelapi.TokenCounts{Input: 25, CacheWrite5m: 300, CacheRead: 4000, Output: 15}
)

// swap replaces the one place of old in text.
func swap(t *testing.T, text, old, new string) string {
	t.Helper()
	if strings.Count(text, old) != 1 {
		t.Fatalf("%q is %d times in the text", old, strings.Count(text, old))
	}
	return strings.Replace(text, old, new, 1)
}

func read(t *testing.T, text string) modelapi.Reading {
	t.Helper()
	meter := api.NewMeter(testModel)
	if n, err := meter.Write([]byte(text)); n != len(text) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	return meter.Reading()
}

// isCertain reports whether the counts of a reading are what the request costs.
func isCertain(reading modelapi.Reading) bool {
	return reading.Complete && reading.Unclear == "" && reading.UnknownPrice == ""
}

func TestTheCountsOfACompleteAnswer(t *testing.T) {
	t.Parallel()

	check := func(name string, reading modelapi.Reading) {
		t.Helper()
		if reading.Tokens != lastCounts || !isCertain(reading) || reading.VendorModel != testModel {
			t.Errorf("%s: %+v", name, reading)
		}
	}
	check("at once", read(t, answer))
	check("with carriage returns before the line feeds", read(t, strings.ReplaceAll(answer, "\n", "\r\n")))
	check("without spaces", read(t, strings.ReplaceAll(strings.ReplaceAll(answer, "data: ", "data:"), "event: ", "event:")))
	check("with pings", read(t, pingEvent+startEvent+pingEvent+textEvents+pingEvent+deltaEvent+pingEvent+stopEvent))
	check("with two events of counts", read(t, startEvent+textEvents+deltaEvent+deltaEvent+stopEvent))

	// In pieces of every size, the end shows with the last byte of its event
	// and not before.
	for size := 1; size < 400; size += 13 {
		meter := api.NewMeter(testModel)
		for rest := answer; rest != ""; {
			piece := rest[:min(size, len(rest))]
			rest = rest[len(piece):]
			_, _ = meter.Write([]byte(piece))
			if meter.AtEnd() != (rest == "") {
				t.Fatalf("pieces of %d: the end is %v with %d bytes left", size, meter.AtEnd(), len(rest))
			}
		}
		check("in pieces", meter.Reading())
	}
}

// The examples of the vendor's page on streaming, read on 2027-01-02.
func TestTheVendorsOwnExamples(t *testing.T) {
	t.Parallel()

	const text = `event: message_start
data: {"type": "message_start", "message": {"id": "msg_1nZdL29xx5MUA1yADyHTEsnR8uuvGzszyY", "type": "message", "role": "assistant", "content": [], "model": "claude-opus-5-6", "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": 25, "output_tokens": 1}}}

event: content_block_start
data: {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}

event: ping
data: {"type": "ping"}

event: content_block_delta
data: {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hello"}}

event: content_block_stop
data: {"type": "content_block_stop", "index": 0}

event: message_delta
data: {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence":null}, "usage": {"output_tokens": 15}}

event: message_stop
data: {"type": "message_stop"}

`
	const tool = `event: message_start
data: {"type":"message_start","message":{"id":"msg_014p7gG3wDgGV9EUtLvnow3U","type":"message","role":"assistant","model":"claude-opus-5-6","stop_sequence":null,"usage":{"input_tokens":472,"output_tokens":2},"content":[],"stop_reason":null}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_01T1x1fJ34qAmk2tNTrN7Up6","name":"get_weather","input":{}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"location\":"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":89}}

event: message_stop
data: {"type":"message_stop"}

`
	for text, want := range map[string]modelapi.TokenCounts{text: {Input: 25, Output: 15}, tool: {Input: 472, Output: 89}} {
		meter := api.NewMeter("claude-opus-5-6")
		_, _ = meter.Write([]byte(text))
		if reading := meter.Reading(); !isCertain(reading) || reading.Tokens != want {
			t.Errorf("%+v, want %+v", reading, want)
		}
	}
}

// Whatever the closed form does not have makes the cost unclear. What MAGS can
// read of the rest still counts, because it can show that the answer cost more
// than its reservation.
func TestAnswersOutsideTheClosedForm(t *testing.T) {
	t.Parallel()

	const (
		line, unexpected, notJSON = "line end that MAGS does not read", "a line that MAGS does not expect there", "not a JSON object that MAGS can read"
		order, field, count       = "not in their order", "a field that MAGS does not know", "a count where MAGS does not expect one"
		end, kind, missing        = "goes on after its end", "an event that MAGS does not know", "lacks"
		content, names            = "content of a type that MAGS does not know", "two names"
	)
	higher := strings.Replace(deltaEvent, `"output_tokens":15`, `"output_tokens":900`, 1)
	priority := strings.Replace(deltaEvent, `"output_tokens":15`, `"output_tokens":900,"service_tier":"priority"`, 1)
	returns := func(text string) string { return strings.ReplaceAll(text, "\n", "\r") }
	for name, test := range map[string]struct{ text, want string }{
		// Lines. A reader that follows the standard ends a line at a carriage
		// return too.
		"an event whose lines end with a carriage return":      {startEvent + deltaEvent + returns(higher) + stopEvent, line},
		"another price in such an event":                       {startEvent + deltaEvent + returns(priority) + stopEvent, line},
		"such an event after an empty line":                    {startEvent + deltaEvent + "\n" + returns(higher) + "\n" + stopEvent, unexpected},
		"an answer whose lines all end with a carriage return": {returns(answer), ""},
		"two carriage returns":                                 {strings.Replace(answer, "\n", "\r\r\n", 1), line},
		"a carriage return in the data":                        {swap(t, answer, `"id":"msg_1"`, "\"id\":\r\"msg_1\""), line},
		"a comment":                                            {": x\n" + answer, unexpected},
		"a comment in an event":                                {strings.Replace(answer, "\ndata:", "\n: x\ndata:", 1), unexpected},
		"an id":                                                {strings.Replace(answer, "\ndata:", "\nid: 1\ndata:", 1), unexpected},
		"a byte order mark":                                    {"\ufeff" + answer, unexpected},
		"one empty line more":                                  {startEvent + "\n" + deltaEvent + stopEvent, unexpected},
		"no empty line":                                        {strings.TrimSuffix(startEvent, "\n") + deltaEvent + stopEvent, unexpected},
		"data over two lines":                                  {swap(t, answer, `"message":{"id"`, "\ndata: \"message\":{\"id\""), notJSON},
		"data twice":                                           {startEvent + strings.TrimSuffix(deltaEvent, "\n") + strings.SplitAfterN(higher, "\n", 2)[1] + stopEvent, unexpected},
		"data without a name":                                  {startEvent + strings.SplitAfterN(higher, "\n", 2)[1] + stopEvent, unexpected},
		"a name without data":                                  {startEvent + "event: ping\n\n" + deltaEvent + stopEvent, unexpected},
		"another name than in the data":                        {startEvent + strings.Replace(deltaEvent, "event: message_delta", "event: ping", 1) + stopEvent, names},
		"a name with two spaces":                               {strings.Replace(answer, "event: ", "event:  ", 1), names},
		"a name in another case":                               {strings.Replace(answer, "event: ping", "Event: ping", 1), unexpected},
		// Data.
		"not JSON":                   {startEvent + event("ping", `{`) + deltaEvent + stopEvent, notJSON},
		"a list":                     {startEvent + event("ping", `[]`) + deltaEvent + stopEvent, notJSON},
		"null":                       {startEvent + event("ping", `null`) + deltaEvent + stopEvent, notJSON},
		"two documents":              {startEvent + event("ping", `{"type":"ping"}{}`) + deltaEvent + stopEvent, notJSON},
		"bytes that are not UTF-8":   {swap(t, answer, `"text":"",`, "\"text\":\"\xff\","), notJSON},
		"a kind of another form":     {startEvent + event("ping", `{"type":1}`) + deltaEvent + stopEvent, names},
		"an event without a kind":    {startEvent + event("ping", `{}`) + deltaEvent + stopEvent, names},
		"an error":                   {startEvent + textEvents + event("error", `{"type":"error","error":{"type":"overloaded_error"}}`) + deltaEvent + stopEvent, "error"},
		"an unknown event":           {startEvent + event("new", `{"type":"new"}`) + deltaEvent + stopEvent, kind},
		"an unknown event and usage": {startEvent + event("new", `{"type":"new","usage":{"output_tokens":900}}`) + deltaEvent + stopEvent, count},
		// Order.
		"only an end":                 {stopEvent, order},
		"no start":                    {deltaEvent + stopEvent, order},
		"two starts":                  {startEvent + startEvent + deltaEvent + stopEvent, order},
		"content before the start":    {textEvents + startEvent + deltaEvent + stopEvent, order},
		"content after the counts":    {startEvent + deltaEvent + textEvents + stopEvent, order},
		"no final counts":             {startEvent + textEvents + stopEvent, order},
		"one line feed after the end": {answer + "\n", end},
		"one byte after the end":      {answer + "x", end},
		"a ping after the end":        {answer + pingEvent, end},
		"counts after the end":        {answer + higher, end},
		"an answer after the end":     {answer + answer, end},
		// Fields of the events that carry counts.
		"a field in a start":         {swap(t, answer, `"message":{"id"`, `"new":1,"message":{"id"`), field},
		"a field in a message":       {swap(t, answer, `"id":"msg_1"`, `"id":"msg_1","new":1`), field},
		"a field beside the counts":  {swap(t, answer, `"delta":{"stop_reason"`, `"new":1,"delta":{"stop_reason"`), field},
		"a field in the last change": {swap(t, answer, `"stop_reason":"end_turn"`, `"stop_reason":"end_turn","new":1`), field},
		"a field in an end":          {startEvent + deltaEvent + event("message_stop", `{"type":"message_stop","new":1}`), field},
		"a field in a ping":          {startEvent + event("ping", `{"type":"ping","new":1}`) + deltaEvent + stopEvent, field},
		"no message":                 {event("message_start", `{"type":"message_start"}`) + deltaEvent + stopEvent, missing},
		"a message of another form":  {event("message_start", `{"type":"message_start","message":[]}`) + deltaEvent + stopEvent, missing},
		"a start without usage":      {event("message_start", `{"type":"message_start","message":{"model":"claude-sonnet-5-5"}}`) + deltaEvent + stopEvent, missing},
		"a first usage as a list":    {event("message_start", `{"type":"message_start","message":{"model":"claude-sonnet-5-5","usage":[]}}`) + deltaEvent + stopEvent, missing},
		"counts without a change":    {startEvent + event("message_delta", `{"type":"message_delta","usage":{"output_tokens":15}}`) + stopEvent, missing},
		"no usage":                   {startEvent + event("message_delta", `{"type":"message_delta","delta":{}}`) + stopEvent, "final count"},
		"a usage of null":            {startEvent + event("message_delta", `{"type":"message_delta","delta":{},"usage":null}`) + stopEvent, "final count"},
		"final counts are null":      {startEvent + event("message_delta", `{"type":"message_delta","delta":{},"usage":{"output_tokens":null}}`) + stopEvent, "final count"},
		"a later count is missing":   {startEvent + deltaEvent + event("message_delta", `{"type":"message_delta","delta":{},"usage":{"input_tokens":25}}`) + stopEvent, "final count"},
		"an earlier one is missing":  {startEvent + event("message_delta", `{"type":"message_delta","delta":{},"usage":{}}`) + deltaEvent + stopEvent, "final count"},
		// Counts in other places.
		"usage in a ping":            {startEvent + event("ping", `{"type":"ping","usage":{"output_tokens":900}}`) + deltaEvent + stopEvent, count},
		"usage in an end":            {startEvent + deltaEvent + event("message_stop", `{"type":"message_stop","usage":{"output_tokens":900}}`), count},
		"usage in the last change":   {swap(t, answer, `"stop_reason":"end_turn"`, `"stop_reason":"end_turn","usage":{"output_tokens":900}`), count},
		"a message beside the count": {swap(t, answer, `"delta":{"stop_reason"`, `"message":{"usage":{"output_tokens":900}},"delta":{"stop_reason"`), count},
		"usage beside a message":     {swap(t, answer, `"message":{"id"`, `"usage":{"output_tokens":900},"message":{"id"`), count},
		"usage in the details":       {swap(t, answer, `"resumption":null`, `"resumption":{"usage":{"output_tokens":900}}`), count},
		"a count in the details":     {swap(t, answer, `"resumption":null`, `"resumption":{"output_tokens":900}`), count},
		"a list of edits with usage": {swap(t, answer, `"cleared_thinking_turns":1`, `"cleared_thinking_turns":1,"usage":{}`), count},
		"usage in a part":            {swap(t, answer, `"citations":null`, `"usage":{"output_tokens":900}`), count},
		"usage deep in a part":       {swap(t, answer, `"caller":{"type":"direct"}`, `"caller":{"a":[[{"b":{"usage":1}}]]}`), count},
		"usage in another spelling":  {swap(t, answer, `"citations":null`, `"u\u017fAge":{}`), count},
		"a count in a part":          {swap(t, answer, `"replayed":false`, `"output_tokens":900`), count},
		"a new count in a part":      {swap(t, answer, `"replayed":false`, `"New_Tokens":900`), count},
		"an estimate in other words": {swap(t, answer, `"estimated_tokens"`, `"Estimated_tokens"`), count},
		// Content that only a tool or a model of the vendor's choice writes.
		"a part of another type":   {swap(t, answer, `"type":"redacted_thinking"`, `"type":"server_tool_use"`), content},
		"a part without a type":    {swap(t, answer, `"type":"redacted_thinking",`, ``), content},
		"no part":                  {startEvent + event("content_block_start", `{"type":"content_block_start","index":0}`) + deltaEvent + stopEvent, content},
		"a change of another type": {swap(t, answer, `"type":"signature_delta"`, `"type":"compaction_delta"`), content},
	} {
		reading := read(t, test.text)
		if reading.Unclear == "" || !strings.Contains(reading.Unclear, test.want) {
			t.Errorf("%s: %+v, want %q", name, reading, test.want)
		}
		if test.want == end && reading.Complete {
			t.Errorf("%s: that is a whole answer: %+v", name, reading)
		}
		if strings.Contains(reading.Unclear, "900") || strings.Contains(strings.ToLower(reading.Unclear), "new_tokens") {
			t.Errorf("%s: the reason quotes the answer: %s", name, reading.Unclear)
		}
	}
	// Each event of the content alone, outside its place.
	for kind, data := range map[string]string{
		"content_block_start": `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		"content_block_delta": `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"x"}}`,
		"content_block_stop":  `{"type":"content_block_stop","index":0}`,
	} {
		one := event(kind, data)
		if reading := read(t, startEvent+one+deltaEvent+stopEvent); reading.Unclear != "" {
			t.Errorf("%s in its place: %+v", kind, reading)
		}
		for where, text := range map[string]string{
			"before the start": one + startEvent + deltaEvent + stopEvent,
			"after the counts": startEvent + deltaEvent + one + stopEvent,
		} {
			if reading := read(t, text); !strings.Contains(reading.Unclear, order) {
				t.Errorf("%s %s: %+v", kind, where, reading)
			}
		}
	}
	// The start and every later count that is where it belongs were read.
	for name, text := range map[string]string{
		"a comment":        strings.Replace(startEvent+deltaEvent, "\ndata:", "\n: x\ndata:", 1) + higher + stopEvent,
		"an unknown event": startEvent + event("new", `{"type":"new"}`) + higher + stopEvent,
		"an error":         startEvent + event("error", `{"type":"error"}`) + higher + stopEvent,
		"a long line":      startEvent + "data: " + strings.Repeat("x", 3<<20) + "\n" + higher + stopEvent,
		"after the end":    answer + higher,
		"data twice":       startEvent + strings.TrimSuffix(deltaEvent, "\n") + strings.SplitAfterN(higher, "\n", 2)[1] + stopEvent,
	} {
		if reading := read(t, text); reading.Tokens.Output != 900 || reading.Unclear == "" {
			t.Errorf("%s: %+v", name, reading)
		}
	}
	// A line that is no data says nothing.
	_, data, _ := strings.Cut(higher, "data: ")
	for _, line := range []string{data, ": " + data, "id: " + data, "event: " + data} {
		if reading := read(t, startEvent+line+deltaEvent+stopEvent); reading.Tokens.Output != 15 || reading.Unclear == "" {
			t.Errorf("%.9q: %+v", line, reading)
		}
	}
}

func TestAnAnswerThatBreaksOff(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		text   string
		tokens modelapi.TokenCounts // the counts until then
	}{
		"nothing":                {"", noCounts},
		"only a start":           {startEvent, startCounts},
		"no counts at the end":   {startEvent + textEvents, startCounts},
		"no end":                 {startEvent + textEvents + deltaEvent, lastCounts},
		"no empty line":          {strings.TrimSuffix(answer, "\n"), lastCounts},
		"no end of the last one": {strings.TrimSuffix(answer, "}\n\n"), lastCounts},
	} {
		if reading := read(t, test.text); reading.Unclear != "the answer broke off" || reading.Tokens != test.tokens || reading.Complete {
			t.Errorf("%s: %+v, want %+v", name, reading, test.tokens)
		}
	}
	if reading := read(t, `{"type":"error","error":{"type":"api_error","message":"x"}}`); reading.Unclear == "" || reading.Complete {
		t.Errorf("an error document: %+v", reading)
	}
	if reading := read(t, startEvent); reading.VendorModel != testModel {
		t.Errorf("an answer without its end: %+v", reading)
	}
}

func TestTheLargerOfTwoCountsStands(t *testing.T) {
	t.Parallel()

	reading := read(t, startEvent+
		event("message_delta", `{"type":"message_delta","delta":{},"usage":{"output_tokens":90}}`)+
		event("message_delta", `{"type":"message_delta","delta":{},"usage":{"input_tokens":30,"cache_creation_input_tokens":null,"cache_read_input_tokens":3999,"output_tokens":80}}`)+stopEvent)
	want := modelapi.TokenCounts{Input: 30, CacheWrite5m: 300, CacheRead: 4000, Output: 90}
	if reading.Tokens != want || !isCertain(reading) {
		t.Fatalf("%+v", reading)
	}
}

func TestCacheWritesByLifetime(t *testing.T) {
	t.Parallel()

	for usage, want := range map[string]modelapi.TokenCounts{
		`"input_tokens":1,"cache_creation_input_tokens":10,"cache_creation":{"ephemeral_5m_input_tokens":4,"ephemeral_1h_input_tokens":6}`: {Input: 1, CacheWrite5m: 4, CacheWrite1h: 6, Output: 2},
		`"input_tokens":1,"cache_creation_input_tokens":10`:                       {Input: 1, CacheWrite5m: 10, Output: 2},
		`"input_tokens":1,"cache_creation_input_tokens":10,"cache_creation":null`: {Input: 1, CacheWrite5m: 10, Output: 2},
		// A total above its parts is not lost.
		`"input_tokens":1,"cache_creation_input_tokens":12,"cache_creation":{"ephemeral_5m_input_tokens":4,"ephemeral_1h_input_tokens":6}`: {Input: 1, CacheWrite5m: 6, CacheWrite1h: 6, Output: 2},
		`"input_tokens":0,"cache_read_input_tokens":9`:     {CacheRead: 9, Output: 2},
		`"input_tokens":0,"cache_creation_input_tokens":9`: {CacheWrite5m: 9, Output: 2},
		`"input_tokens":5,"cache_creation_input_tokens":5`: {Input: 5, CacheWrite5m: 5, Output: 2},
		`"input_tokens":5,"cache_read_input_tokens":5`:     {Input: 5, CacheRead: 5, Output: 2},
	} {
		if reading := read(t, withUsage(usage)); reading.Tokens != want || !isCertain(reading) {
			t.Errorf("%s: %+v", usage, reading)
		}
	}
	// Parts above their total leave open which of the two is right. The higher
	// cost can still be above the reservation, so it is not lost either.
	for _, usage := range []string{
		`"input_tokens":1,"cache_creation":{"ephemeral_5m_input_tokens":4,"ephemeral_1h_input_tokens":6}`,
		`"input_tokens":1,"cache_creation_input_tokens":9,"cache_creation":{"ephemeral_5m_input_tokens":4,"ephemeral_1h_input_tokens":6}`,
	} {
		want := modelapi.TokenCounts{Input: 1, CacheWrite5m: 4, CacheWrite1h: 6, Output: 2}
		if reading := read(t, withUsage(usage)); reading.Tokens != want || !strings.HasSuffix(reading.Unclear, `: "cache_creation"`) {
			t.Errorf("%s: %+v", usage, reading)
		}
	}
}

// withUsage is an answer whose start has this usage and whose end counts 2
// tokens of output.
func withUsage(usage string) string {
	return event("message_start", `{"type":"message_start","message":{"model":"claude-sonnet-5-5","usage":{`+usage+`}}}`) +
		event("message_delta", `{"type":"message_delta","delta":{},"usage":{"output_tokens":2}}`) + stopEvent
}

// A line of 2 MiB is read, and one of a byte more is not.
func TestTheLongestLine(t *testing.T) {
	t.Parallel()

	const name, head, tail = "event: content_block_delta\n", `data:{"type":"content_block_delta","delta":{"type":"signature_delta","signature":"`, `"}}`
	line := head + strings.Repeat("x", 2<<20-len(head)-len(tail)) + tail
	for _, end := range []string{"\n\n", "\r\n\n"} {
		if reading := read(t, startEvent+name+line+end+deltaEvent+stopEvent); !isCertain(reading) {
			t.Errorf("2 MiB and %q: %+v", end, reading)
		}
	}
	// Whatever MAGS leaves out of a line, the answer is in doubt then.
	for _, more := range []string{" ", " \r", "\r\r", "\r ", "\r" + strings.Repeat("x", 100)} {
		if reading := read(t, startEvent+name+line+more+"\n\n"+deltaEvent+stopEvent); !strings.Contains(reading.Unclear, "too long") {
			t.Errorf("2 MiB and %.9q: %+v", more, reading)
		}
	}
}

// An answer that never ends its line takes no more memory than the longest line
// that MAGS reads, and a long answer no more than its longest line.
func TestWhatAMeterHoldsOfAnAnswer(t *testing.T) {
	t.Parallel()

	const most = 3 << 20
	m := api.NewMeter(testModel).(*meter)
	_, _ = m.Write([]byte(startEvent))
	for range 1_000 {
		_, _ = m.Write([]byte(textEvents))
	}
	if cap(m.line) > 8<<10 {
		t.Errorf("after a thousand parts the meter holds %d bytes", cap(m.line))
	}
	piece := []byte(strings.Repeat("x", 32<<10))
	for range 1_000 {
		_, _ = m.Write(piece)
	}
	if cap(m.line) > most {
		t.Errorf("after 32 MiB without a line end the meter holds %d bytes", cap(m.line))
	}
}

func TestCountsThatMAGSCannotRead(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ text, want string }{
		"no input at all":           {withUsage(`"input_tokens":0`), "no count of its input"},
		"only cache writes":         {withUsage(`"cache_creation_input_tokens":9,"cache_read_input_tokens":9`), "no count of its input"},
		"an input of null":          {withUsage(`"input_tokens":null,"cache_read_input_tokens":9`), "no count of its input"},
		"an input without count":    {withUsage(`"input_tokens":{},"cache_read_input_tokens":9`), `"input_tokens"`},
		"no input count":            {withUsage(``), "no count of its input"},
		"no model":                  {swap(t, answer, `"model":"claude-sonnet-5-5",`, ""), "names no model"},
		"a model of another form":   {swap(t, answer, `"model":"claude-sonnet-5-5",`, `"model":1,`), "names no model"},
		"no model and no count":     {swap(t, withUsage(`"input_tokens":-1`), `"model":"claude-sonnet-5-5",`, ""), `"input_tokens"`},
		"a negative count":          {withUsage(`"input_tokens":-1`), `"input_tokens"`},
		"a negative zero":           {withUsage(`"input_tokens":1,"cache_read_input_tokens":-0`), `"cache_read_input_tokens"`},
		"a broken count":            {withUsage(`"input_tokens":1.5`), `"input_tokens"`},
		"a count with an exponent":  {withUsage(`"input_tokens":1e3`), `"input_tokens"`},
		"a count as text":           {withUsage(`"input_tokens":"1"`), `"input_tokens"`},
		"a negative cache count":    {withUsage(`"input_tokens":1,"cache_creation":{"ephemeral_1h_input_tokens":-5}`), "ephemeral_1h_input_tokens"},
		"cache writes as a list":    {withUsage(`"input_tokens":1,"cache_creation":[1]`), `"cache_creation"`},
		"cache writes as no":        {withUsage(`"input_tokens":1,"cache_creation":false`), `"cache_creation"`},
		"a new lifetime":            {withUsage(`"input_tokens":1,"cache_creation":{"ephemeral_1d_input_tokens":0}`), `"cache_creation"`},
		"iterations as a number":    {withUsage(`"input_tokens":1,"iterations":3`), `"iterations"`},
		"tool uses as a number":     {withUsage(`"input_tokens":1,"server_tool_use":3`), `"server_tool_use"`},
		"a new use of a tool":       {withUsage(`"input_tokens":1,"server_tool_use":{"new_requests":0}`), `"server_tool_use"`},
		"a new count":               {withUsage(`"input_tokens":1,"new_tokens":3`), `"new_tokens"`},
		"a new count of none":       {withUsage(`"input_tokens":1,"new_tokens":0`), `"new_tokens"`},
		"a new part of the output":  {withUsage(`"input_tokens":1,"output_tokens":2,"output_tokens_details":{"new_tokens":1}`), `"output_tokens_details"`},
		"the output's parts as one": {withUsage(`"input_tokens":1,"output_tokens":2,"output_tokens_details":1`), `"output_tokens_details"`},
		"a part that is no number":  {withUsage(`"input_tokens":1,"output_tokens":2,"output_tokens_details":{"thinking_tokens":"1"}`), `"output_tokens_details"`},
		"a part above the output":   {withUsage(`"input_tokens":1,"output_tokens":2,"output_tokens_details":{"thinking_tokens":3}`), `"output_tokens_details"`},
	} {
		// The answer is complete, and a count that MAGS cannot read is none.
		reading := read(t, test.text)
		if !strings.Contains(reading.Unclear, test.want) || !reading.Complete || reading.Tokens.Input < 0 || reading.Tokens.Input > 25 || reading.Tokens.CacheWrite1h != 0 {
			t.Errorf("%s: %+v, want %q", name, reading, test.want)
		}
	}
	// A model can spend all of its output on thinking.
	for _, thinking := range []string{"2", "0", "null"} {
		if reading := read(t, withUsage(`"input_tokens":1,"output_tokens":2,"output_tokens_details":{"thinking_tokens":`+thinking+`}`)); !isCertain(reading) || reading.Tokens.Output != 2 {
			t.Errorf("%s tokens of thinking in 2 of output: %+v", thinking, reading)
		}
	}
	if reading := read(t, withUsage(`"input_tokens":1000000000`)); !isCertain(reading) || reading.Tokens.Input != 1_000_000_000 {
		t.Errorf("the largest count: %+v", reading)
	}
	// A higher one is no count of a request, but it is not a low one either.
	for _, count := range []string{"1000000001", "9223372036854775807", "9223372036854775808", strings.Repeat("9", 400)} {
		if reading := read(t, withUsage(`"input_tokens":`+count)); !strings.Contains(reading.Unclear, `"input_tokens"`) || reading.Tokens.Input != 1_000_000_000 {
			t.Errorf("the count %.30s: %+v", count, reading)
		}
	}
	// The reason goes into the log, and the vendor can write anything here.
	for _, name := range []string{"sk-ant-api00-key", "New_tokens", `a\nb`, strings.Repeat("a", 65), ""} {
		if reading := read(t, withUsage(`"input_tokens":1,"`+name+`":3`)); reading.Unclear != "the answer has a usage field that MAGS cannot read" {
			t.Errorf("a field named %q: %+v", name, reading)
		}
	}
}

// The vendor says how the totals came together. Parts that say more than the
// totals leave open which of the two is right.
func TestTheIterationsOfAnAnswer(t *testing.T) {
	t.Parallel()

	const totals = `"input_tokens":5,"cache_read_input_tokens":6,"cache_creation_input_tokens":7,"output_tokens":8,"iterations":`
	for iterations, want := range map[string]string{
		`null`:                 "",
		`[]`:                   "",
		`[{"type":"message"}]`: "",
		`[{"type":"message","model":null,"input_tokens":5,"cache_read_input_tokens":6,"cache_creation_input_tokens":7,"output_tokens":8,"cache_creation":{"ephemeral_5m_input_tokens":7,"ephemeral_1h_input_tokens":0}}]`: "",
		`[{"type":"message","input_tokens":2,"output_tokens":4},{"type":"message","input_tokens":3,"output_tokens":4}]`:                                                                                                   "",
		`[{"type":"message","input_tokens":3,"output_tokens":4},{"type":"message","input_tokens":3,"output_tokens":4}]`:                                                                                                   "unclear",
		`[{"type":"message","input_tokens":6}]`:                                                                                    "unclear",
		`[{"type":"message","cache_read_input_tokens":7}]`:                                                                         "unclear",
		`[{"type":"message","cache_creation_input_tokens":8}]`:                                                                     "unclear",
		`[{"type":"message","output_tokens":9}]`:                                                                                   "unclear",
		`[{"type":"message","cache_creation":{"ephemeral_1h_input_tokens":1}}]`:                                                    "unclear",
		`[{"type":"message","cache_creation":{"ephemeral_1d_input_tokens":0}}]`:                                                    "unclear",
		`[{"type":"message","cache_creation":{"ephemeral_5m_input_tokens":7}}]`:                                                    "",
		`[{"type":"message","cache_creation":{"ephemeral_5m_input_tokens":8}}]`:                                                    "unclear",
		`[{"type":"message","cache_creation":{"ephemeral_5m_input_tokens":4}},{"type":"message","cache_creation_input_tokens":4}]`: "unclear",
		`[{"type":"message","cache_creation":[]}]`:                                                                                 "unclear",
		`[{"type":"message","input_tokens":-1}]`:                                                                                   "unclear",
		`[{"type":"message","input_tokens":"1"}]`:                                                                                  "unclear",
		`[{"type":"message","new":0}]`:                                                                                             "unclear",
		`[{"type":"message","model":"claude-opus-5-6"}]`:                                                                           "price",
		`[{"type":"message","model":1}]`:                                                                                           "price",
		`[{"type":"compaction","input_tokens":1}]`:                                                                                 "price",
		`[{"type":"message"},{"type":"fallback_message"}]`:                                                                         "price",
		`[{"type":1}]`: "price",
		`[{}]`:         "price",
		`[null]`:       "price",
		`[1]`:          "price",
	} {
		reading := read(t, withUsage(totals+iterations))
		got := ""
		if reading.Unclear != "" {
			got = "unclear"
		}
		if reading.UnknownPrice != "" {
			got = "price"
		}
		if got != want || got == "unclear" && !strings.Contains(reading.Unclear, `usage field that MAGS cannot read: "`) || got == "price" && reading.UnknownPrice != "iterations" {
			t.Errorf("%s: %+v, want %q", iterations, reading, want)
		}
	}
}

// An entry need not say what it has none of.
func TestAnIterationWithoutACount(t *testing.T) {
	t.Parallel()

	for _, more := range []string{"", `,"cache_creation_input_tokens":null,"cache_read_input_tokens":null,"cache_creation":null`, `,"cache_creation":{"ephemeral_5m_input_tokens":null}`} {
		if reading := read(t, withUsage(`"input_tokens":5,"iterations":[{"type":"message","input_tokens":5`+more+`}]`)); !isCertain(reading) {
			t.Errorf("%s: %+v", more, reading)
		}
	}
}

// Readers of JSON differ about a name that stands twice: most take the last one,
// some the first. So MAGS cannot know which of two counts is the right one.
func TestAnAnswerThatNamesAFieldTwice(t *testing.T) {
	t.Parallel()

	places := regexp.MustCompile(`[{,]"([a-z0-9_]+)":`).FindAllStringSubmatchIndex(answer, -1)
	tried := map[string]bool{}
	for _, at := range places {
		name := answer[at[2]:at[3]]
		tried[name] = true
		for _, again := range []string{name, strings.ToUpper(name), strings.ReplaceAll(name, "s", `\u017f`), strings.ReplaceAll(name, "k", `\u212a`)} {
			// The one that the vendor means is the last of the two here.
			text := answer[:at[0]+1] + `"` + again + `":null,` + answer[at[0]+1:]
			if reading := read(t, text); reading.Unclear != "an event of the answer names a field twice" {
				t.Errorf("%q before %q at byte %d: %+v", again, name, at[2], reading)
			}
		}
	}
	for _, name := range []string{"type", "message", "model", "usage", "input_tokens", "output_tokens", "ephemeral_1h_input_tokens", "iterations", "delta", "partial_json"} {
		if !tried[name] {
			t.Errorf("no answer named %q twice", name)
		}
	}
	// The same name in two objects is no repetition, and nor is a name in a text.
	for _, text := range []string{
		swap(t, answer, `"caller":{"type":"direct"}`, `"caller":[{"type":"a"},{"type":"a"}]`),
		swap(t, answer, `"text":"data: `, `"text":"{\"a\":1,\"a\":1} `),
		swap(t, answer, `"citations":null`, `"new":[1e999,{"a":null}],"old":{"a":null}`),
	} {
		if reading := read(t, text); !isCertain(reading) {
			t.Errorf("%+v\n%s", reading, text)
		}
	}
}

// MAGS goes by the vendor's own names and by no other spelling of them.
func TestACountUnderAnotherSpellingIsNone(t *testing.T) {
	t.Parallel()

	tried := 0
	for _, text := range []string{startEvent, deltaEvent} {
		for _, at := range regexp.MustCompile(`[{,]"([a-z0-9_]+)":`).FindAllStringSubmatchIndex(text, -1) {
			name := text[at[2]:at[3]]
			for _, spelling := range []string{strings.ToUpper(name[:1]) + name[1:], strings.Replace(name, "s", `\u017f`, 1), name + " "} {
				// What lies open in these parts of an event is not for counts.
				free := regexp.MustCompile(`"(stop_details|context_management)":\{[^}]*$`).MatchString(text[:at[0]+1])
				if spelling == name || free && !strings.Contains(name, "_tokens") {
					continue
				}
				tried++
				changed := text[:at[2]] + spelling + text[at[3]:]
				if reading := read(t, strings.Replace(answer, text, changed, 1)); isCertain(reading) {
					t.Errorf("%q for %q: %+v", spelling, name, reading)
				}
			}
		}
	}
	if tried < 120 {
		t.Errorf("only %d spellings", tried)
	}
}

// An answer is charged by its counts only when each of them is a number or null
// or, but for the last output_tokens, not there at all, and input_tokens and the
// output_tokens of every message_delta are numbers. This holds for every form
// that JSON has, wherever it stands. And no lifetime of a cache write may say
// more than the total.
func TestEveryFormOfEveryCount(t *testing.T) {
	t.Parallel()

	random := rand.New(rand.NewPCG(9, 9))
	const absent, null = "", "null"
	numbers := []string{"0", "7", "900"}
	others := []string{"{}", "[]", `""`, "false", "true", "-1", "1.5", "1e3", `"9"`, `{"a":1}`, "[1]"}
	full := map[string]int{} // why an answer costs its full reservation
	for range 6_000 {        // in a second
		// One answer in two has a count in a form of its own.
		odd := random.IntN(2) * (1 + random.IntN(18))
		unreadable := false
		number := "" // what value returned last, if that is a number
		value := func() string {
			odd--
			number = ""
			switch roll := random.IntN(10); {
			case odd == 0:
				unreadable = true
				return others[random.IntN(len(others))]
			case roll == 0:
				return absent
			case roll == 1:
				return null
			}
			number = numbers[random.IntN(len(numbers))]
			return number
		}
		input, some, output := false, false, true // some input is above 0
		var writes, parts5m, parts1h int          // the highest so far
		more := false                             // the parts say more than the total
		highest := func(so *int) {
			count, _ := strconv.Atoi(number)
			*so = max(*so, count)
		}
		usage := func(last bool) string {
			var fields []string
			add := func(name string) {
				if count := value(); count != absent {
					fields = append(fields, fmt.Sprintf("%q:%s", name, count))
				}
			}
			add("input_tokens")
			input = input || number != ""
			some = some || number > "0"
			add("output_tokens")
			output = output && (number != "" || !last)
			for _, name := range []string{"cache_creation_input_tokens", "cache_read_input_tokens"} {
				add(name)
				some = some || number > "0"
				if name == "cache_creation_input_tokens" {
					highest(&writes)
				}
			}
			parts := fields
			fields = nil
			add("ephemeral_5m_input_tokens")
			highest(&parts5m)
			add("ephemeral_1h_input_tokens")
			highest(&parts1h)
			more = more || parts5m+parts1h > writes
			parts = append(parts, `"cache_creation":{`+strings.Join(fields, ",")+"}")
			return "{" + strings.Join(parts, ",") + "}"
		}
		text := event("message_start", `{"type":"message_start","message":{"model":"`+testModel+`","usage":`+usage(false)+"}}")
		for range 1 + random.IntN(2) {
			text += event("message_delta", `{"type":"message_delta","delta":{},"usage":`+usage(true)+"}")
		}
		var why string
		switch {
		case unreadable:
			why = "a count that is no number"
		case !input:
			why = "no input_tokens"
		case !output:
			why = "no output_tokens"
		case !some:
			why = "an input of nothing"
		case more:
			why = "parts above their total"
		}
		full[why]++
		if reading := read(t, text+stopEvent); (reading.Unclear == "") != (why == "") {
			t.Fatalf("%q: %+v\n%s", why, reading, text)
		}
	}
	for _, why := range []string{"a count that is no number", "no input_tokens", "no output_tokens", "parts above their total", "an input of nothing", ""} {
		if full[why] < 10 {
			t.Errorf("%q: only %d answers", why, full[why])
		}
	}
}

// countAnywhere finds a number beside a name of a count, wherever in the bytes
// of an answer it stands. A name in a text has a backslash before its last
// quote, so it is none.
var countAnywhere = regexp.MustCompile(`"(output_tokens|input_tokens|cache_read_input_tokens|cache_creation_input_tokens)"\s*:\s*([0-9]+)`)

// However an answer is changed, MAGS never takes counts for certain that are
// lower than one that stands somewhere in it. The comparison knows nothing of
// lines, events or JSON.
func TestNoCountInAnAnswerIsPassedOver(t *testing.T) {
	t.Parallel()

	random := rand.New(rand.NewPCG(27, 1))
	higher := func() string {
		kind := []string{"output_tokens", "input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"}[random.IntN(4)]
		return fmt.Sprintf(`"%s":%d`, kind, 5_000+random.IntN(5_000))
	}
	pieces := []string{"\r", "\n", "\r\n", "\n\n", " ", ":", "data: ", "event: ping\n", ": ", `{`, `}`, `,`, `"`, `\`, `"usage":{`, "\x00", "\ufeff"}
	events := strings.SplitAfter(answer, "\n\n")
	events = events[:len(events)-1]
	certain, unclear, passed := 0, 0, 0
	for range 4_000 {
		parts := slices.Clone(events)
		for range random.IntN(3) {
			i, j := random.IntN(len(parts)), random.IntN(len(parts))
			switch random.IntN(5) {
			case 0: // an event again, at another place, with a higher count
				parts = slices.Insert(parts, j, countAnywhere.ReplaceAllString(parts[i], higher()))
			case 1: // another line end
				parts[i] = strings.ReplaceAll(parts[i], "\n", []string{"\r", "\r\n", "\n\r"}[random.IntN(3)])
			case 2: // a higher count in front of some field
				if at := strings.IndexByte(parts[i][random.IntN(len(parts[i])):], ','); at >= 0 {
					parts[i] = parts[i][:at] + `,` + higher() + parts[i][at:]
				}
			case 3: // usage in front of some field
				fields := regexp.MustCompile(`[{,]"`).FindAllStringIndex(parts[i], -1)
				if at := fields[random.IntN(len(fields))]; true {
					parts[i] = parts[i][:at[0]+1] + `"usage":{` + higher() + `},` + parts[i][at[0]+1:]
				}
			case 4: // any bytes at any place
				at := random.IntN(len(parts[i]))
				parts[i] = parts[i][:at] + pieces[random.IntN(len(pieces))] + parts[i][at:]
			}
		}
		text := strings.Join(parts, "")
		reading := read(t, text)
		if !isCertain(reading) {
			unclear++
			continue
		}
		certain++
		got := map[string]int64{
			"output_tokens": reading.Tokens.Output, "input_tokens": reading.Tokens.Input,
			"cache_read_input_tokens": reading.Tokens.CacheRead, "cache_creation_input_tokens": reading.Tokens.CacheWrite5m + reading.Tokens.CacheWrite1h,
		}
		for _, match := range countAnywhere.FindAllStringSubmatch(text, -1) {
			if count, _ := strconv.ParseInt(match[2], 10, 64); count > got[match[1]] {
				t.Fatalf("%s is %d in the answer, and MAGS takes %+v for certain:\n%q", match[1], count, reading, text)
			}
			passed++
		}
	}
	if certain < 1_000 || unclear < 1_000 || passed < 5_000 {
		t.Errorf("only %d certain and %d unclear answers, with %d counts", certain, unclear, passed)
	}
}

func TestAnAnswerWithAPriceThatTheTableDoesNotHold(t *testing.T) {
	t.Parallel()

	for usage, want := range map[string]string{
		`"service_tier":"priority"`:                               "service_tier",
		`"service_tier":1`:                                        "service_tier",
		`"service_tier":""`:                                       "service_tier",
		`"speed":"fast"`:                                          "speed",
		`"inference_geo":"us"`:                                    "inference_geo",
		`"server_tool_use":{"web_search_requests":1}`:             "server_tool_use",
		`"server_tool_use":{"web_fetch_requests":"0"}`:            "server_tool_use",
		`"server_tool_use":{"new_requests":1}`:                    "server_tool_use",
		`"server_tool_use":3`:                                     "server_tool_use",
		`"server_tool_use":"none"`:                                "server_tool_use",
		`"server_tool_use":[]`:                                    "server_tool_use",
		`"server_tool_use":false`:                                 "server_tool_use",
		`"fallback_credit":{"type":"redeemed"}`:                   "fallback_credit",
		`"iterations":[{"type":"message"},{"type":"compaction"}]`: "iterations",
		`"cache_creation":{"ephemeral_1d_input_tokens":1}`:        "cache_creation",
	} {
		reading := read(t, withUsage(`"input_tokens":1,`+usage))
		if reading.UnknownPrice != want {
			t.Errorf("%s: %+v", usage, reading)
		}
		// It counts although the answer breaks off.
		text := withUsage(`"input_tokens":1,` + usage)
		if reading := read(t, strings.TrimSuffix(text, stopEvent)); reading.UnknownPrice != want || reading.Unclear == "" {
			t.Errorf("%s, broken off: %+v", usage, reading)
		}
	}
	// The vendor ran a program.
	for _, text := range []string{startEvent, deltaEvent} {
		changed := swap(t, text, `"container":null`, `"container":{"id":"c"}`)
		if reading := read(t, strings.Replace(answer, text, changed, 1)); reading.UnknownPrice != "container" {
			t.Errorf("a container: %+v", reading)
		}
	}
	for _, usage := range []string{
		`"service_tier":null`, `"speed":null`, `"inference_geo":null`, `"inference_geo":"not_available"`, `"inference_geo":""`, `"iterations":[]`, `"iterations":null`,
		`"server_tool_use":null`, `"server_tool_use":{"web_search_requests":0,"web_fetch_requests":null}`, `"fallback_credit":null`, `"output_tokens_details":null`,
	} {
		if reading := read(t, withUsage(`"input_tokens":1,`+usage)); !isCertain(reading) {
			t.Errorf("%s: %+v", usage, reading)
		}
	}
}

func TestTheModelOfAnAnswer(t *testing.T) {
	t.Parallel()

	for model, want := range map[string]string{
		"claude-sonnet-5-5":           "",
		"claude-sonnet-5-5-20261001":  "",
		"claude-sonnet-5-5-2026100":   "model",
		"claude-sonnet-5-5-fast":      "model",
		"claude-sonnet-5-55-20261001": "model",
		"claude-opus-5-6":             "model",
		"claude-sonnet-5":             "model",
	} {
		text := swap(t, answer, `"model":"claude-sonnet-5-5",`, `"model":"`+model+`",`)
		if reading := read(t, text); reading.UnknownPrice != want || reading.VendorModel != model {
			t.Errorf("%s: %+v", model, reading)
		}
	}
	for _, model := range []string{`""`, "1", "false", `["claude-sonnet-5-5"]`, `{"id":"claude-sonnet-5-5"}`} {
		text := swap(t, answer, `"model":"claude-sonnet-5-5",`, `"model":`+model+`,`)
		if reading := read(t, text); reading.UnknownPrice != "model" || reading.VendorModel != "" {
			t.Errorf("%s: %+v", model, reading)
		}
	}
	// It counts wherever it stands, and the ledger names it. An answer that
	// names two models is in doubt for its order already.
	const asked, other = "claude-sonnet-5-5", "claude-opus-5-6"
	opus := swap(t, startEvent, asked, other)
	none := swap(t, startEvent, `"model":"claude-sonnet-5-5",`, "")
	for name, text := range map[string]string{
		"first":                     opus + startEvent + deltaEvent + stopEvent,
		"first, and then none":      opus + none + deltaEvent + stopEvent,
		"last":                      startEvent + opus + deltaEvent + stopEvent,
		"after the counts":          startEvent + deltaEvent + opus + stopEvent,
		"alone, with another price": swap(t, opus, `"service_tier":"standard"`, `"service_tier":"priority"`) + deltaEvent + stopEvent,
	} {
		if reading := read(t, text); reading.UnknownPrice != "model" || reading.VendorModel != other {
			t.Errorf("another model %s: %+v", name, reading)
		}
	}
}

// A surprise, a doubt and a count stand, whatever follows them.
func TestNoLaterEventTakesAnythingBack(t *testing.T) {
	t.Parallel()

	opus := swap(t, startEvent, testModel, "claude-opus-5-6")
	priority := swap(t, deltaEvent, `"output_tokens_details"`, `"service_tier":"priority","output_tokens_details"`)
	events := []string{
		startEvent, deltaEvent, stopEvent, pingEvent, opus, priority,
		swap(t, startEvent, `"model":"claude-sonnet-5-5",`, ""),
		swap(t, startEvent, `"container":null`, `"container":{"id":"c"}`),
		event("error", `{"type":"error"}`), "data: x\n",
	}
	prices := map[string]string{opus: "model", priority: "service_tier", events[7]: "container"}
	for _, one := range events {
		for _, two := range events {
			for _, three := range events {
				m := api.NewMeter(testModel).(*meter)
				price, doubt, most := "", "", modelapi.TokenCounts{}
				for _, next := range []string{one, two, three} {
					_, _ = m.Write([]byte(next))
					price, doubt = cmp.Or(price, prices[next]), cmp.Or(doubt, m.unclear)
					reading := m.Reading()
					if reading.UnknownPrice != price || m.unclear != doubt || reading.Tokens.Output < most.Output || reading.Tokens.Input < most.Input {
						t.Fatalf("%q, %q, %q: %+v, want the price %q and the doubt %q", one, two, three, reading, price, doubt)
					}
					most = reading.Tokens
				}
			}
		}
	}
}

// Every event above is JSON, so that the tests change what they mean to.
func TestTheEventsOfTheTests(t *testing.T) {
	t.Parallel()

	for line := range strings.Lines(answer) {
		if data, ok := strings.CutPrefix(line, "data: "); ok && !json.Valid([]byte(data)) {
			t.Errorf("%s", line)
		}
	}
}
