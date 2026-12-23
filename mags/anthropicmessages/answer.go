package anthropicmessages

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"

	"execution-substrate/mags/contract"
)

// Reading is what the vendor's answer says about its cost.
type Reading struct {
	// VendorModel is the model that the answer names.
	VendorModel string
	// Tokens are the vendor's counts, or nil when the answer is not complete
	// or a count is missing.
	Tokens *contract.TokenCounts
	// Unclear says why the counts do not settle the cost, or is empty.
	Unclear string
	// UnknownPrice names a price that the price table does not hold, or is
	// empty.
	UnknownPrice string
}

// maxEventBytes is the longest event of an answer that MAGS reads. Longer ones
// still reach the run, but then the cost stays unclear. The longest that a
// model of the price table should send is the signature of a thinking block.
const maxEventBytes = 4 << 20

// Meter reads the vendor's token counts from an answer as it passes through.
type Meter struct {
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

// NewMeter reads the answer to a request for model.
func NewMeter(model string) *Meter {
	return &Meter{asked: model, counts: map[string]int64{}}
}

// Write takes the next bytes of the answer. It never fails: what it cannot
// read makes the cost unclear.
func (m *Meter) Write(chunk []byte) (int, error) {
	size := len(chunk)
	for len(chunk) > 0 && m.state != stopped && m.state != broken {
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

func (m *Meter) keep(buffer *[]byte, more []byte) {
	if len(*buffer)+len(more) > maxEventBytes {
		m.fail("an event of the answer is too long to read")
		return
	}
	*buffer = append(*buffer, more...)
}

func (m *Meter) fail(reason string) {
	m.state, m.unclear = broken, reason
	m.line, m.event = nil, nil
}

// endLine handles one line of a stream of server-sent events. Only the lines
// with data matter: the vendor repeats the name of an event in its data.
func (m *Meter) endLine() {
	line := bytes.TrimSuffix(m.line, []byte("\r"))
	if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
		m.keep(&m.event, data)
	}
	if len(line) == 0 && len(m.event) > 0 && m.state != broken {
		m.endEvent(m.event)
		m.event = m.event[:0]
	}
	m.line = m.line[:0]
}

func (m *Meter) endEvent(data []byte) {
	var event struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &event); err != nil {
		m.fail("an event of the answer is not JSON that MAGS can read")
		return
	}
	switch event.Type {
	case "message_start":
		var start struct {
			Message struct {
				Model string                     `json:"model"`
				Usage map[string]json.RawMessage `json:"usage"`
			} `json:"message"`
		}
		if m.state != beforeStart || json.Unmarshal(data, &start) != nil {
			m.fail("the answer has a start that MAGS cannot read")
			return
		}
		m.state, m.model = started, start.Message.Model
		m.usage(start.Message.Usage)
	case "message_delta":
		var delta struct {
			Usage map[string]json.RawMessage `json:"usage"`
		}
		if m.state == beforeStart || json.Unmarshal(data, &delta) != nil {
			m.fail("the answer has counts that MAGS cannot read")
			return
		}
		if output := delta.Usage[outputTokens]; output != nil && string(output) != "null" {
			m.state = counted
		}
		m.usage(delta.Usage)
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
// the range of an amount.
const maxCount = 1_000_000_000

func (m *Meter) usage(fields map[string]json.RawMessage) {
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		value := fields[name]
		if isEmpty(value) {
			continue
		}
		switch name {
		case inputTokens, outputTokens, cacheWriteTokens, cacheReadTokens:
			m.count(name, value)
		case "cache_creation":
			var writes map[string]json.RawMessage
			if json.Unmarshal(value, &writes) != nil {
				m.doubt(name)
			}
			for _, lifetime := range slices.Sorted(maps.Keys(writes)) {
				switch place := name + "." + lifetime; {
				case isEmpty(writes[lifetime]):
				case place == cacheWrite5m || place == cacheWrite1h:
					m.count(place, writes[lifetime])
				default:
					m.surprise(name)
				}
			}
		case "output_tokens_details":
			// A breakdown of output_tokens, which stays the billed total.
		case "service_tier", "speed":
			m.expect(name, value, "standard")
		case "inference_geo":
			m.expect(name, value, "global", "not_available")
		case "iterations":
			var iterations []struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(value, &iterations) != nil {
				m.doubt(name)
			}
			for _, iteration := range iterations {
				// The tokens of any other type are not in the totals.
				if iteration.Type != "message" {
					m.surprise(name)
				}
			}
		case "server_tool_use":
			var uses map[string]json.RawMessage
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

// isEmpty reports whether a value of the vendor's usage says nothing.
func isEmpty(value json.RawMessage) bool {
	switch string(value) {
	case "null", "0", "false", `""`, "{}", "[]":
		return true
	}
	return false
}

func (m *Meter) count(name string, value json.RawMessage) {
	var count int64
	if json.Unmarshal(value, &count) != nil || count < 0 || count > maxCount {
		m.doubt(name)
		return
	}
	m.counts[name] = max(m.counts[name], count)
}

func (m *Meter) expect(name string, value json.RawMessage, known ...string) {
	var text string
	if json.Unmarshal(value, &text) != nil || !slices.Contains(known, text) {
		m.surprise(name)
	}
}

// doubt notes a part of the usage that MAGS cannot turn into a cost.
func (m *Meter) doubt(name string) {
	if m.unclear == "" {
		m.unclear = fmt.Sprintf("the answer has a usage field that MAGS cannot read: %.64q", name)
	}
}

// surprise notes a price that the table does not hold. name is one of this
// file, never one that only the vendor knows.
func (m *Meter) surprise(name string) {
	if m.price == "" {
		m.price = name
	}
}

// Complete reports whether the answer has come to its end. Nothing after it
// changes the reading.
func (m *Meter) Complete() bool { return m.state == stopped }

// snapshotDate ends the name of a model that the vendor names by a dated
// version of it.
var snapshotDate = regexp.MustCompile(`^-[0-9]{8}$`)

// Reading returns what the answer has said so far.
func (m *Meter) Reading() Reading {
	reading := Reading{VendorModel: m.model, Unclear: m.unclear, UnknownPrice: m.price}
	if reading.UnknownPrice == "" && m.model != "" && m.model != m.asked {
		date, sameModel := bytes.CutPrefix([]byte(m.model), []byte(m.asked))
		if !sameModel || !snapshotDate.Match(date) {
			reading.UnknownPrice = "model"
		}
	}
	if m.state != stopped {
		if reading.Unclear == "" {
			reading.Unclear = "the answer broke off"
		}
		return reading
	}
	if m.model == "" && reading.Unclear == "" {
		reading.Unclear = "the answer names no model"
	}
	if _, ok := m.counts[inputTokens]; !ok && m.counts[cacheReadTokens] == 0 && m.counts[cacheWriteTokens] == 0 && reading.Unclear == "" {
		reading.Unclear = "the answer has no count of its input"
	}
	hour := m.counts[cacheWrite1h]
	reading.Tokens = &contract.TokenCounts{
		Input: m.counts[inputTokens],
		// The total can be there without its parts.
		CacheWrite5m: max(m.counts[cacheWriteTokens]-hour, m.counts[cacheWrite5m]),
		CacheWrite1h: hour,
		CacheRead:    m.counts[cacheReadTokens],
		Output:       m.counts[outputTokens],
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

// WriteError answers a request with an error in the vendor's format.
func WriteError(w http.ResponseWriter, status int, message string) {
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
