package anthropicmessages

import (
	"fmt"
	"math/rand/v2"
	"regexp"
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
		"an earlier count":          {startEvent + deltaEvent + `data: {"type":"message_delta","usage":{"input_tokens":25}}` + "\n\n" + stopEvent, "final counts", last},
		"only a stop":               {stopEvent, "final counts", none},
		"no start":                  {deltaEvent + stopEvent, "counts that MAGS cannot read", none},
		"two starts":                {startEvent + startEvent + deltaEvent + stopEvent, "start that MAGS cannot read", first},
		"an error":                  {startEvent + textEvents + "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}\n\n" + deltaEvent + stopEvent, "error", first},
		"not JSON":                  {startEvent + "data: {\n\n" + deltaEvent + stopEvent, "not JSON", first},
		"an event of one byte":      {startEvent + "data:x\n\n" + deltaEvent + stopEvent, "not JSON", first},
		"a start of another form":   {`data: {"type":"message_start","message":[]}` + "\n\n" + deltaEvent + stopEvent, "start that MAGS cannot read", none},
		"a type of another form":    {startEvent + `data: {"type":1}` + "\n\n" + deltaEvent + stopEvent, "not JSON", first},
		"a model of another form":   {strings.Replace(answer, `"model":"claude-sonnet-5-5"`, `"model":1`, 1), "start that MAGS cannot read", none},
		"a first usage of no form":  {`data: {"type":"message_start","message":{"model":"claude-sonnet-5-5","usage":[]}}` + "\n\n" + deltaEvent + stopEvent, "start that MAGS cannot read", none},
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
		"an input without count": {withUsage(`"input_tokens":{},"cache_read_input_tokens":9`), `"input_tokens"`},
		"no input count":         {withUsage(``), "no count of its input"},
		"no model":               {strings.Replace(answer, `"model":"claude-sonnet-5-5",`, "", 1), "names no model"},
		"no model and no count":  {strings.Replace(withUsage(`"input_tokens":-1`), `"model":"claude-sonnet-5-5",`, "", 1), `"input_tokens"`},
		"a negative count":       {withUsage(`"input_tokens":-1`), `"input_tokens"`},
		"a broken count":         {withUsage(`"input_tokens":1.5`), `"input_tokens"`},
		"a count as text":        {withUsage(`"input_tokens":"1"`), `"input_tokens"`},
		"a negative cache count": {withUsage(`"input_tokens":1,"cache_creation":{"ephemeral_1h_input_tokens":-5}`), "ephemeral_1h_input_tokens"},
		"cache writes as a list": {withUsage(`"input_tokens":1,"cache_creation":[1]`), `"cache_creation"`},
		"cache writes as no":     {withUsage(`"input_tokens":1,"cache_creation":false`), `"cache_creation"`},
		"iterations as a number": {withUsage(`"input_tokens":1,"iterations":3`), `"iterations"`},
		"an iteration of none":   {withUsage(`"input_tokens":1,"iterations":[{"type":1}]`), `"iterations"`},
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
	for _, name := range []string{"sk-ant-api00-key", "New_tokens", `a\nb`, strings.Repeat("a", 65), ""} {
		if reading := read(t, withUsage(`"input_tokens":1,"`+name+`":3`)); reading.Unclear != "the answer has a usage field that MAGS cannot read" {
			t.Errorf("a field named %q: %+v", name, reading)
		}
	}
}

// Readers of JSON differ about a name that stands twice: most take the last one,
// some the first. So MAGS cannot know which of two counts is the right one.
func TestAnAnswerThatNamesAFieldTwice(t *testing.T) {
	t.Parallel()

	const iterations = `"usage":{"iterations":[{"type":"message"}],`
	answer := strings.ReplaceAll(answer, `"usage":{`, iterations)
	if reading := read(t, answer); reading.Unclear != "" {
		t.Fatalf("each name once: %+v", reading)
	}
	places := regexp.MustCompile(`[{,]"([a-z0-9_]+)":`).FindAllStringSubmatchIndex(answer, -1)
	tried := map[string]bool{}
	for _, at := range places {
		name := answer[at[2]:at[3]]
		tried[name] = true
		for _, again := range []string{name, strings.ToUpper(name)} {
			// The one that the vendor means is the last of the two here.
			text := answer[:at[0]+1] + `"` + again + `":null,` + answer[at[0]+1:]
			if reading := read(t, text); reading.Unclear != "an event of the answer names a field twice" {
				t.Errorf("%q before %q at byte %d: %+v", again, name, at[2], reading)
			}
		}
	}
	for _, name := range []string{"type", "message", "model", "usage", "input_tokens", "output_tokens", "ephemeral_1h_input_tokens", "iterations", "delta"} {
		if !tried[name] {
			t.Errorf("no answer named %q twice", name)
		}
	}
	// The same name in two objects is no repetition, and nor is a name in a text.
	for _, text := range []string{
		strings.Replace(answer, `"applied_edits":[]`, `"applied_edits":[{"type":"a"},{"type":"a"}]`, 1),
		strings.Replace(answer, `"text":"data: `, `"text":"{\"a\":1,\"a\":1} `, 1),
		strings.Replace(answer, `{"type": "ping"}`, `{"type": "ping","new":[1e999,{"a":null}],"old":{"a":null}}`, 1),
	} {
		if reading := read(t, text); reading.Unclear != "" {
			t.Errorf("%+v\n%s", reading, text)
		}
	}
}

// MAGS goes by the vendor's own names and by no other spelling of them.
func TestACountUnderAnotherSpellingIsNone(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ old, spelling, want string }{
		"the type of the end": {`{"type":"message_delta"`, `{"Type":"message_delta"`, "without its final counts"},
		"the message":         {`"message":{`, `"Message":{`, "names no model"},
		"the model":           {`"model":`, `"Model":`, "names no model"},
		"the usage":           {`"usage":{"input_tokens":25,"cache_creation_input_tokens":300,"cache_read_input_tokens":4000,"output_tokens"`, `"Usage":{"output_tokens"`, "without its final counts"},
		"the long s of usage": {`"usage":{"input_tokens":25,"cache_creation_input_tokens":300,"cache_read_input_tokens":4000,"output_tokens"`, `"u\u017fage":{"output_tokens"`, "without its final counts"},
		"the output":          {`"output_tokens":15`, `"Output_tokens":15`, "without its final counts"},
	} {
		if !strings.Contains(answer, test.old) {
			t.Fatalf("%s: the answer has no %s", name, test.old)
		}
		if reading := read(t, strings.Replace(answer, test.old, test.spelling, 1)); !strings.Contains(reading.Unclear, test.want) {
			t.Errorf("%s: %+v, want %q", name, reading, test.want)
		}
	}
}

// An answer is charged by its counts only when each of them is a number or not
// there at all, and input_tokens and the last output_tokens are there. This
// holds for every form that JSON has, wherever it stands.
func TestEveryFormOfEveryCount(t *testing.T) {
	t.Parallel()

	random := rand.New(rand.NewPCG(9, 9))
	const absent, null = "", "null"
	numbers := []string{"0", "7", "900"}
	others := []string{"{}", "[]", `""`, "false", "true", "-1", "1.5", "1e3", `"9"`, `{"a":1}`, "[1]"}
	full := map[string]int{} // why an answer costs its full reservation
	for range 15_000 {       // in a second
		// One answer in two has a count in a form of its own.
		odd := random.IntN(2) * (1 + random.IntN(18))
		unreadable := false
		number := "" // what value returned last, if that is a number
		value := func() string {
			odd--
			number = ""
			switch roll := random.IntN(8); {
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
		input, some, output := false, false, false // some input is above 0
		usage := func() string {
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
			output = number != ""
			for _, name := range []string{"cache_creation_input_tokens", "cache_read_input_tokens"} {
				add(name)
				some = some || number > "0"
			}
			parts := fields
			fields = nil
			add("ephemeral_5m_input_tokens")
			add("ephemeral_1h_input_tokens")
			parts = append(parts, `"cache_creation":{`+strings.Join(fields, ",")+"}")
			return "{" + strings.Join(parts, ",") + "}"
		}
		text := `data: {"type":"message_start","message":{"model":"` + testModel + `","usage":` + usage() + "}}\n\n"
		for range 1 + random.IntN(2) {
			text += `data: {"type":"message_delta","usage":` + usage() + "}\n\n"
		}
		var why string
		switch {
		case unreadable:
			why = "a count that is no number"
		case !input:
			why = "no input_tokens"
		case !output:
			why = "no last output_tokens"
		case !some:
			why = "an input of nothing"
		}
		full[why]++
		if reading := read(t, text+stopEvent); (reading.Unclear == "") != (why == "") {
			t.Fatalf("%q: %+v\n%s", why, reading, text)
		}
	}
	for _, why := range []string{"a count that is no number", "no input_tokens", "no last output_tokens", "an input of nothing", ""} {
		if full[why] < 30 {
			t.Errorf("%q: only %d answers", why, full[why])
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
