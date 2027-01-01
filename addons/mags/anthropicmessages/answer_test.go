package anthropicmessages

import (
	"strings"
	"testing"

	"execution-substrate/addons/mags/modelapi"
)

const testModel = "claude-sonnet-5-5"

var api API

// The events of an answer in the vendor's published form.
const (
	startEvent = `event: message_start
data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-5-5","content":[],"stop_reason":null,"usage":{"input_tokens":25,"cache_creation_input_tokens":300,"cache_read_input_tokens":4000,"cache_creation":{"ephemeral_5m_input_tokens":300,"ephemeral_1h_input_tokens":0},"output_tokens":1,"service_tier":"standard","inference_geo":"global","speed":"standard"}}}

`
	textEvents = `event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: ping
data: {"type": "ping"}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"data: {\"type\":\"message_stop\"}\n\n"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

`
	deltaEvent = `event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"input_tokens":25,"cache_creation_input_tokens":300,"cache_read_input_tokens":4000,"output_tokens":15,"output_tokens_details":{"thinking_tokens":4}},"context_management":{"applied_edits":[]}}

`
	stopEvent = `event: message_stop
data: {"type":"message_stop"}

`
	answer = startEvent + textEvents + deltaEvent + stopEvent
)

func read(t *testing.T, text string) modelapi.Reading {
	t.Helper()
	meter := api.NewMeter(testModel)
	if n, err := meter.Write([]byte(text)); n != len(text) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	return meter.Reading()
}

func TestTheCountsOfACompleteAnswer(t *testing.T) {
	t.Parallel()

	want := modelapi.TokenCounts{Input: 25, CacheWrite5m: 300, CacheRead: 4000, Output: 15}
	check := func(name string, reading modelapi.Reading) {
		t.Helper()
		if reading.Tokens != want || !reading.Complete || reading.Unclear != "" || reading.UnknownPrice != "" || reading.VendorModel != testModel {
			t.Errorf("%s: %+v", name, reading)
		}
	}
	check("at once", read(t, answer))
	check("with carriage returns", read(t, strings.ReplaceAll(answer, "\n", "\r\n")))
	check("without spaces", read(t, strings.ReplaceAll(answer, "data: ", "data:")))
	check("with comments", read(t, ": comment\n\n"+strings.ReplaceAll(answer, "event:", ": x\nid: 1\nevent:")))
	check("with an unknown event", read(t, startEvent+"data: {\"type\":\"new\",\"message\":\"text\",\"usage\":[1]}\n\n"+textEvents+deltaEvent+stopEvent))
	check("with something after the end", read(t, answer+"data: {\"type\":\"error\"}\n\ndata: x\n\n"))
	check("over two lines", read(t, strings.Replace(answer, `"message":{"id"`, "\ndata: \"message\":{\"id\"", 1)))

	// In pieces of every size, the end shows with the last byte of its event
	// and not before.
	for size := 1; size < 200; size += 13 {
		meter := api.NewMeter(testModel)
		for rest := answer; rest != ""; {
			piece := rest[:min(size, len(rest))]
			rest = rest[len(piece):]
			_, _ = meter.Write([]byte(piece))
			if meter.Complete() != (rest == "") {
				t.Fatalf("pieces of %d: complete is %v with %d bytes left", size, meter.Complete(), len(rest))
			}
		}
		check("in pieces", meter.Reading())
	}
}

func TestTheLargerOfTwoCountsStands(t *testing.T) {
	t.Parallel()

	reading := read(t, startEvent+
		`data: {"type":"message_delta","usage":{"output_tokens":90}}`+"\n\n"+
		`data: {"type":"message_delta","usage":{"input_tokens":30,"cache_creation_input_tokens":null,"cache_read_input_tokens":3999,"output_tokens":80}}`+"\n\n"+stopEvent)
	want := modelapi.TokenCounts{Input: 30, CacheWrite5m: 300, CacheRead: 4000, Output: 90}
	if reading.Tokens != want || reading.Unclear != "" {
		t.Fatalf("%+v", reading)
	}
}

func TestCacheWritesByLifetime(t *testing.T) {
	t.Parallel()

	for usage, want := range map[string]modelapi.TokenCounts{
		`"input_tokens":1,"cache_creation_input_tokens":10,"cache_creation":{"ephemeral_5m_input_tokens":4,"ephemeral_1h_input_tokens":6}`: {Input: 1, CacheWrite5m: 4, CacheWrite1h: 6, Output: 2},
		`"input_tokens":1,"cache_creation_input_tokens":10`:                                               {Input: 1, CacheWrite5m: 10, Output: 2},
		`"input_tokens":1,"cache_creation_input_tokens":10,"cache_creation":null`:                         {Input: 1, CacheWrite5m: 10, Output: 2},
		`"input_tokens":1,"cache_creation":{"ephemeral_5m_input_tokens":4,"ephemeral_1h_input_tokens":6}`: {Input: 1, CacheWrite5m: 4, CacheWrite1h: 6, Output: 2},
		// A total above its parts is not lost.
		`"input_tokens":1,"cache_creation_input_tokens":12,"cache_creation":{"ephemeral_5m_input_tokens":4,"ephemeral_1h_input_tokens":6}`: {Input: 1, CacheWrite5m: 6, CacheWrite1h: 6, Output: 2},
		`"input_tokens":0,"cache_read_input_tokens":9`:     {CacheRead: 9, Output: 2},
		`"input_tokens":0,"cache_creation_input_tokens":9`: {CacheWrite5m: 9, Output: 2},
		`"input_tokens":5,"cache_creation_input_tokens":5`: {Input: 5, CacheWrite5m: 5, Output: 2},
		`"input_tokens":5,"cache_read_input_tokens":5`:     {Input: 5, CacheRead: 5, Output: 2},
	} {
		reading := read(t, withUsage(usage))
		if reading.Tokens != want || reading.Unclear != "" || reading.UnknownPrice != "" {
			t.Errorf("%s: %+v", usage, reading)
		}
	}
}

func withUsage(usage string) string {
	return `data: {"type":"message_start","message":{"model":"claude-sonnet-5-5","usage":{` + usage + `}}}` + "\n\n" +
		`data: {"type":"message_delta","usage":{"output_tokens":2}}` + "\n\n" + stopEvent
}

func TestAnAnswerThatDoesNotComeToItsEnd(t *testing.T) {
	t.Parallel()

	none := modelapi.TokenCounts{}
	first := modelapi.TokenCounts{Input: 25, CacheWrite5m: 300, CacheRead: 4000, Output: 1}
	last := first
	last.Output = 15
	for name, test := range map[string]struct {
		text, want string
		tokens     modelapi.TokenCounts // the counts until then
	}{
		"nothing":                   {"", "broke off", none},
		"broken off":                {startEvent + textEvents, "broke off", first},
		"no blank line at end":      {strings.TrimSuffix(answer, "\n"), "broke off", last},
		"no stop":                   {startEvent + textEvents + deltaEvent, "broke off", last},
		"an error document":         {`{"type":"error","error":{"type":"api_error","message":"x"}}`, "broke off", none},
		"no final counts":           {startEvent + textEvents + stopEvent, "final counts", first},
		"final counts are null":     {startEvent + `data: {"type":"message_delta","usage":{"output_tokens":null}}` + "\n\n" + stopEvent, "final counts", first},
		"a delta without usage":     {startEvent + `data: {"type":"message_delta"}` + "\n\n" + stopEvent, "final counts", first},
		"only a stop":               {stopEvent, "final counts", none},
		"no start":                  {deltaEvent + stopEvent, "counts that MAGS cannot read", none},
		"two starts":                {startEvent + startEvent + deltaEvent + stopEvent, "start that MAGS cannot read", first},
		"an error":                  {startEvent + textEvents + "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}\n\n" + deltaEvent + stopEvent, "error", first},
		"not JSON":                  {startEvent + "data: {\n\n" + deltaEvent + stopEvent, "not JSON", first},
		"an event of one byte":      {startEvent + "data:x\n\n" + deltaEvent + stopEvent, "not JSON", first},
		"a start of another form":   {`data: {"type":"message_start","message":[]}` + "\n\n" + deltaEvent + stopEvent, "start that MAGS cannot read", none},
		"usage of another form":     {startEvent + `data: {"type":"message_delta","usage":[]}` + "\n\n" + stopEvent, "counts that MAGS cannot read", first},
		"an endless event in lines": {startEvent + strings.Repeat("data: "+strings.Repeat("x", 1<<20)+"\n", 5) + "\n" + deltaEvent + stopEvent, "too long", first},
	} {
		// Whatever follows, the answer has no end, and no later count is read.
		if reading := read(t, test.text); !strings.Contains(reading.Unclear, test.want) || reading.Tokens != test.tokens || reading.Complete {
			t.Errorf("%s: %+v, want %q and %+v", name, reading, test.want, test.tokens)
		}
	}
	if reading := read(t, startEvent); reading.VendorModel != testModel {
		t.Errorf("an answer without its end: %+v", reading)
	}
}

// An event of 4 MiB is read, and one of a byte more is not.
func TestTheLongestEvent(t *testing.T) {
	t.Parallel()

	const head, tail = `data:{"type":"ping","x":"`, `"}`
	event := head + strings.Repeat("x", 4<<20-len(head)-len(tail)) + tail
	if reading := read(t, startEvent+event+"\n\n"+deltaEvent+stopEvent); reading.Unclear != "" || !reading.Complete {
		t.Errorf("4 MiB: %+v", reading)
	}
	if reading := read(t, startEvent+event+" \n\n"+deltaEvent+stopEvent); !strings.Contains(reading.Unclear, "too long") || reading.Complete {
		t.Errorf("4 MiB and a byte: %+v", reading)
	}
}

func TestCountsThatMAGSCannotRead(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ text, want string }{
		"no input at all":        {withUsage(`"input_tokens":0`), "no count of its input"},
		"only cache writes":      {withUsage(`"cache_creation_input_tokens":9,"cache_read_input_tokens":9`), "no count of its input"},
		"an input of null":       {withUsage(`"input_tokens":null,"cache_read_input_tokens":9`), "no count of its input"},
		"an input without count": {withUsage(`"input_tokens":{},"cache_read_input_tokens":9`), "no count of its input"},
		"no input count":         {withUsage(``), "no count of its input"},
		"no model":               {strings.Replace(answer, `"model":"claude-sonnet-5-5",`, "", 1), "names no model"},
		"no model and no count":  {strings.Replace(withUsage(`"input_tokens":-1`), `"model":"claude-sonnet-5-5",`, "", 1), `"input_tokens"`},
		"a negative count":       {withUsage(`"input_tokens":-1`), `"input_tokens"`},
		"a broken count":         {withUsage(`"input_tokens":1.5`), `"input_tokens"`},
		"a count as text":        {withUsage(`"input_tokens":"1"`), `"input_tokens"`},
		"a negative cache count": {withUsage(`"input_tokens":1,"cache_creation":{"ephemeral_1h_input_tokens":-5}`), "ephemeral_1h_input_tokens"},
		"cache writes as a list": {withUsage(`"input_tokens":1,"cache_creation":[1]`), `"cache_creation"`},
		"iterations as a number": {withUsage(`"input_tokens":1,"iterations":3`), `"iterations"`},
		"tool uses as a number":  {withUsage(`"input_tokens":1,"server_tool_use":3`), `"server_tool_use"`},
		"a new count":            {withUsage(`"input_tokens":1,"new_tokens":3`), `"new_tokens"`},
	} {
		// The answer is complete, and a count that MAGS cannot read is none.
		reading := read(t, test.text)
		if !strings.Contains(reading.Unclear, test.want) || !reading.Complete || reading.Tokens.Input < 0 || reading.Tokens.Input > 25 || reading.Tokens.CacheWrite1h != 0 {
			t.Errorf("%s: %+v, want %q", name, reading, test.want)
		}
	}
	if reading := read(t, withUsage(`"input_tokens":1000000000`)); reading.Unclear != "" || reading.Tokens.Input != 1_000_000_000 {
		t.Errorf("the largest count: %+v", reading)
	}
	// A higher one is no count of a request, but it is not a low one either.
	for _, count := range []string{"1000000001", "9223372036854775807"} {
		if reading := read(t, withUsage(`"input_tokens":`+count)); !strings.Contains(reading.Unclear, `"input_tokens"`) || reading.Tokens.Input != 1_000_000_000 {
			t.Errorf("the count %s: %+v", count, reading)
		}
	}
	// The reason goes into the log, and the vendor can write anything here.
	for _, name := range []string{"sk-ant-api00-key", "Input_tokens", `a\nb`, strings.Repeat("a", 65), ""} {
		if reading := read(t, withUsage(`"input_tokens":1,"`+name+`":3`)); reading.Unclear != "the answer has a usage field that MAGS cannot read" {
			t.Errorf("a field named %q: %+v", name, reading)
		}
	}
}

func TestAnAnswerWithAPriceThatTheTableDoesNotHold(t *testing.T) {
	t.Parallel()

	for usage, want := range map[string]string{
		`"service_tier":"priority"`:                               "service_tier",
		`"service_tier":1`:                                        "service_tier",
		`"speed":"fast"`:                                          "speed",
		`"inference_geo":"us"`:                                    "inference_geo",
		`"server_tool_use":{"web_search_requests":1}`:             "server_tool_use",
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
	for _, usage := range []string{
		`"service_tier":null`, `"speed":null`, `"inference_geo":"not_available"`, `"inference_geo":""`, `"iterations":[]`, `"iterations":null`,
		`"iterations":[{"type":"message","input_tokens":1}]`, `"server_tool_use":null`, `"server_tool_use":{"web_search_requests":0}`, `"fallback_credit":null`,
		`"cache_creation":{"ephemeral_1d_input_tokens":0}`, `"new_tokens":0`, `"new_details":{}`, `"new_list":[]`, `"new_flag":false`,
	} {
		if reading := read(t, withUsage(`"input_tokens":1,`+usage)); reading.UnknownPrice != "" || reading.Unclear != "" {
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
		text := strings.Replace(answer, `"model":"claude-sonnet-5-5"`, `"model":"`+model+`"`, 1)
		if reading := read(t, text); reading.UnknownPrice != want || reading.VendorModel != model {
			t.Errorf("%s: %+v", model, reading)
		}
	}
}
