package anthropicmessages

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"execution-substrate/addons/mags/modelapi"
)

// maxEventBytes is the longest event of an answer that MAGS reads. Longer ones
// still reach the run, but then the cost stays unclear. The longest that a
// model of the price table should send is the signature of a thinking block.
const maxEventBytes = 4 << 20

// meter implements modelapi.Meter for a stream of server-sent events.
type meter struct {
	asked string // the model that the request asked for

	line  []byte // a line without its end so far
	event []byte // the data of an event without its end so far
	state meterState

	model   string
	counts  map[string]int64
	unclear string
	price   string
}

type meterState int

const (
	beforeStart meterState = iota
	started
	counted // a message_delta gave the final counts
	stopped
	broken
)

// NewMeter implements modelapi.API.
func (API) NewMeter(model string) modelapi.Meter {
	return &meter{asked: model, counts: map[string]int64{}}
}

// Write takes the next bytes of the answer.
func (m *meter) Write(chunk []byte) (int, error) {
	size := len(chunk)
	for m.state != stopped && m.state != broken {
		end := bytes.IndexByte(chunk, '\n')
		if end < 0 {
			m.keep(&m.line, chunk)
			break
		}
		m.keep(&m.line, chunk[:end])
		chunk = chunk[end+1:]
		m.endLine()
	}
	return size, nil
}

func (m *meter) keep(buffer *[]byte, more []byte) {
	if len(*buffer)+len(more) > maxEventBytes {
		m.fail("an event of the answer is too long to read")
		return
	}
	*buffer = append(*buffer, more...)
}

func (m *meter) fail(reason string) {
	m.state, m.unclear = broken, reason
	m.line, m.event = nil, nil
}

// endLine handles one line of a stream of server-sent events. Only the lines
// with data matter: the vendor repeats the name of an event in its data.
func (m *meter) endLine() {
	line := bytes.TrimSuffix(m.line, []byte("\r"))
	if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
		m.keep(&m.event, data)
	}
	if len(line) == 0 && len(m.event) > 0 {
		m.endEvent(m.event)
		m.event = m.event[:0]
	}
	m.line = m.line[:0]
}

func (m *meter) endEvent(data []byte) {
	var event, message, usage object
	var kind string
	if json.Unmarshal(data, &event) != nil || event.read("type", &kind) != nil {
		m.fail("an event of the answer is not JSON that MAGS can read")
		return
	}
	if namesTwice(json.NewDecoder(bytes.NewReader(data))) {
		m.fail("an event of the answer names a field twice")
		return
	}
	switch kind {
	case "message_start":
		if m.state != beforeStart || event.read("message", &message) != nil || message.read("model", &m.model) != nil || message.read("usage", &usage) != nil {
			m.fail("the answer has a start that MAGS cannot read")
			return
		}
		m.state = started
		m.usage(usage)
	case "message_delta":
		if m.state == beforeStart || event.read("usage", &usage) != nil {
			m.fail("the answer has counts that MAGS cannot read")
			return
		}
		// The final count is that of the last of these events. Each can be it,
		// so one without a number leaves the answer without its final count.
		m.state = started
		var output *int64
		if json.Unmarshal(usage[outputTokens], &output) == nil && output != nil {
			m.state = counted
		}
		m.usage(usage)
	case "message_stop":
		if m.state != counted {
			m.fail("the answer ends without its final counts")
			return
		}
		m.state = stopped
	case "error":
		m.fail("the answer ends with an error")
	}
}

// object is a JSON object by the exact names of its fields. Go's reader takes
// "Usage" for the field "usage" of a struct, and the vendor has no such name.
type object map[string]json.RawMessage

// read takes the field of that name into value. Without one, value stays as it
// is.
func (o object) read(name string, value any) error {
	field, ok := o[name]
	if !ok {
		return nil
	}
	return json.Unmarshal(field, value)
}

// namesTwice reports whether an object in the next value of d, which is valid
// JSON, has a name twice, letter case aside. Which of the two fields is meant is
// not for MAGS to guess.
func namesTwice(d *json.Decoder) bool {
	token, _ := d.Token()
	if token != json.Delim('{') && token != json.Delim('[') {
		return false
	}
	names := map[string]bool{}
	for d.More() {
		if token == json.Delim('{') {
			token, _ := d.Token()
			name, _ := token.(string)
			name = strings.ToLower(name)
			if names[name] {
				return true
			}
			names[name] = true
		}
		if namesTwice(d) {
			return true
		}
	}
	_, _ = d.Token() // the closing bracket
	return false
}

// The counts of an answer. The vendor's counts at the end of an answer are
// totals, so the larger of two is the later one.
const (
	inputTokens      = "input_tokens"
	outputTokens     = "output_tokens"
	cacheWriteTokens = "cache_creation_input_tokens"
	cacheReadTokens  = "cache_read_input_tokens"
	cacheWrite5m     = "cache_creation.ephemeral_5m_input_tokens"
	cacheWrite1h     = "cache_creation.ephemeral_1h_input_tokens"
)

// maxCount is far above what one request can use. It keeps a charge within
// the range of an amount: a higher one that is still a number of 64 bits is
// charged as this one.
const maxCount = 1_000_000_000

func (m *meter) usage(fields object) {
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		value := fields[name]
		switch name {
		case inputTokens, outputTokens, cacheWriteTokens, cacheReadTokens:
			m.count(name, value)
			continue
		case "cache_creation":
			var writes object
			if json.Unmarshal(value, &writes) != nil {
				m.doubt(name)
			}
			for _, lifetime := range slices.Sorted(maps.Keys(writes)) {
				switch place := name + "." + lifetime; {
				case place == cacheWrite5m || place == cacheWrite1h:
					m.count(place, writes[lifetime])
				case !isEmpty(writes[lifetime]):
					m.surprise(name)
				}
			}
			continue
		}
		if isEmpty(value) {
			continue
		}
		switch name {
		case "output_tokens_details":
			// A breakdown of output_tokens, which stays the billed total.
		case "service_tier", "speed":
			m.expect(name, value, "standard")
		case "inference_geo":
			m.expect(name, value, "global", "not_available")
		case "iterations":
			var iterations []object
			if json.Unmarshal(value, &iterations) != nil {
				m.doubt(name)
			}
			for _, iteration := range iterations {
				var kind string
				if iteration.read("type", &kind) != nil {
					m.doubt(name)
				}
				// The tokens of any other type are not in the totals.
				if kind != "message" {
					m.surprise(name)
				}
			}
		case "server_tool_use":
			var uses object
			if json.Unmarshal(value, &uses) != nil {
				m.doubt(name)
			}
			for _, use := range uses {
				if !isEmpty(use) {
					m.surprise(name)
				}
			}
		case "fallback_credit":
			m.surprise(name)
		default:
			m.doubt(name)
		}
	}
}

// isEmpty reports whether a value of the vendor's usage says nothing. It is not
// for the counts: a count in another form than a number is one that MAGS cannot
// read.
func isEmpty(value json.RawMessage) bool {
	switch string(value) {
	case "null", "0", "false", `""`, "{}", "[]":
		return true
	}
	return false
}

// count takes a count of the answer. null is what the vendor writes for one that
// it does not give.
func (m *meter) count(name string, value json.RawMessage) {
	var count *int64
	if json.Unmarshal(value, &count) != nil {
		m.doubt(name)
		return
	}
	if count == nil {
		return
	}
	if *count < 0 || *count > maxCount {
		m.doubt(name)
	}
	m.counts[name] = max(m.counts[name], min(*count, maxCount))
}

func (m *meter) expect(name string, value json.RawMessage, known ...string) {
	var text string
	if json.Unmarshal(value, &text) != nil || !slices.Contains(known, text) {
		m.surprise(name)
	}
}

// fieldName is what the vendor's names for its counts look like. None of its keys
// does.
var fieldName = regexp.MustCompile(`^[a-z0-9_.]{1,64}$`)

// doubt notes a part of the usage that MAGS cannot turn into a cost. The reason
// goes into the log, so it quotes nothing but a name.
func (m *meter) doubt(name string) {
	m.unclear = "the answer has a usage field that MAGS cannot read"
	if fieldName.MatchString(name) {
		m.unclear += fmt.Sprintf(": %q", name)
	}
}

// surprise notes a price that the table does not hold. name is one of this
// file, never one that only the vendor knows.
func (m *meter) surprise(name string) { m.price = name }

// Complete implements modelapi.Meter.
func (m *meter) Complete() bool { return m.state == stopped }

// snapshotDate ends the name of a model that the vendor names by a dated
// version of it.
var snapshotDate = regexp.MustCompile(`^-[0-9]{8}$`)

// Reading implements modelapi.Meter.
func (m *meter) Reading() modelapi.Reading {
	hour := m.counts[cacheWrite1h]
	reading := modelapi.Reading{
		VendorModel: m.model, Complete: m.Complete(), Unclear: m.unclear, UnknownPrice: m.price,
		Tokens: modelapi.TokenCounts{
			Input: m.counts[inputTokens],
			// The total can be there without its parts.
			CacheWrite5m: max(m.counts[cacheWriteTokens]-hour, m.counts[cacheWrite5m]),
			CacheWrite1h: hour,
			CacheRead:    m.counts[cacheReadTokens],
			Output:       m.counts[outputTokens],
		},
	}
	if m.model != "" && m.model != m.asked {
		date, sameModel := bytes.CutPrefix([]byte(m.model), []byte(m.asked))
		if !sameModel || !snapshotDate.Match(date) {
			reading.UnknownPrice = "model"
		}
	}
	_, hasInput := m.counts[inputTokens]
	switch {
	case reading.Unclear != "":
	case !reading.Complete:
		reading.Unclear = "the answer broke off"
	case m.model == "":
		reading.Unclear = "the answer names no model"
	case !hasInput || m.counts[inputTokens]+m.counts[cacheReadTokens]+m.counts[cacheWriteTokens] == 0:
		reading.Unclear = "the answer has no count of its input"
	}
	return reading
}

// errorTypes are the vendor's names for the kinds of an error, by status.
var errorTypes = map[int]string{
	http.StatusBadRequest:            "invalid_request_error",
	http.StatusForbidden:             "permission_error",
	http.StatusRequestEntityTooLarge: "request_too_large",
	http.StatusTooManyRequests:       "rate_limit_error",
}

// WriteError implements modelapi.API.
func (API) WriteError(w http.ResponseWriter, status int, message string) {
	kind, ok := errorTypes[status]
	if !ok {
		kind = "api_error"
	}
	body, _ := json.Marshal(map[string]any{
		"type":  "error",
		"error": map[string]string{"type": kind, "message": message},
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
