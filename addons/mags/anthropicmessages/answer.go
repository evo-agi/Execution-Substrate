package anthropicmessages

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"execution-substrate/addons/mags/modelapi"
)

// maxLineBytes is the longest line of an answer that MAGS reads. Longer ones
// still reach the run, but then the answer costs the full reservation. The
// longest that a model of the price table should send is the signature of a
// thinking block.
const maxLineBytes = 2 << 20

// meter implements modelapi.Meter for the vendor's stream of server-sent
// events. It knows one closed form of it
// (.docs/system_overview/model_access_governance.md, section 5). Whatever else
// stands in an answer makes its cost unclear. The meter reads on all the same,
// because what follows can say that the answer cost more than it may.
type meter struct {
	asked string // the model that the request asked for

	line  []byte // the line so far, at most two bytes more than MAGS reads
	next  linePart
	event string // the name of the event whose data is the next line
	stage stage
	after bool // something follows the end

	model   string
	counts  map[string]int64
	unclear string
	price   string
}

// linePart is one of the three lines of an event.
type linePart int

const (
	nameLine linePart = iota
	dataLine
	emptyLine
)

// stage is how far an answer has come.
type stage int

const (
	beforeStart stage = iota
	inContent
	inFinalCounts
	stopped
)

// NewMeter implements modelapi.API.
func (API) NewMeter(model string) modelapi.Meter {
	return &meter{asked: model, counts: map[string]int64{}}
}

// Write takes the next bytes of the answer.
func (m *meter) Write(chunk []byte) (int, error) {
	for rest := chunk; len(rest) > 0; {
		line, after, ended := bytes.Cut(rest, []byte("\n"))
		if m.stage == stopped && m.next == nameLine {
			m.after = true
			m.doubt("the answer goes on after its end")
		}
		// One byte more can be the carriage return at the end, and a second
		// one shows that the line goes on.
		m.line = append(m.line, line[:min(len(line), maxLineBytes+2-len(m.line))]...)
		if ended {
			m.endLine(bytes.TrimSuffix(m.line, []byte("\r")))
			m.line = m.line[:0]
		}
		rest = after
	}
	return len(chunk), nil
}

// endLine takes one line without its end.
func (m *meter) endLine(line []byte) {
	name, isName := bytes.CutPrefix(line, []byte("event:"))
	data, isData := bytes.CutPrefix(line, []byte("data:"))
	switch {
	case len(line) > maxLineBytes:
		m.doubt("a line of the answer is too long to read")
	case bytes.ContainsRune(line, '\r'):
		// A line may end with this character alone, for a reader that follows
		// the standard. Then more than one line stands here.
		m.doubt("a line of the answer has a line end that MAGS does not read")
	case isName && m.next == nameLine:
		m.event, m.next = string(bytes.TrimPrefix(name, []byte(" "))), dataLine
	case isData && m.next == dataLine:
		m.next = emptyLine
		m.read(data)
	case len(line) == 0 && m.next == emptyLine:
		m.next = nameLine
	default:
		m.doubt("the answer has a line that MAGS does not expect there")
		if isData {
			m.read(data)
		}
	}
}

// doubt notes that the answer does not have the closed form, or that its counts
// do not settle its cost. The first reason goes into the log. It quotes nothing
// of the answer but the name of a field of usage.
func (m *meter) doubt(reason string) {
	if m.unclear == "" {
		m.unclear = reason
	}
}

// The closed form, part by part.
var (
	startFields   = []string{"type", "message"}
	messageFields = []string{
		"type", "id", "role", "model", "content", "incomplete_content", "stop_reason", "stop_sequence", "stop_details",
		"container", "context_management", "diagnostics", "input_transformations", "usage",
	}
	countsFields = []string{"type", "delta", "context_management", "input_transformations", "usage"}
	endingFields = []string{"stop_reason", "stop_sequence", "stop_details", "container"}
	onlyType     = []string{"type"}

	blockTypes  = []string{"text", "thinking", "redacted_thinking", "tool_use"}
	changeTypes = []string{"text_delta", "thinking_delta", "signature_delta", "input_json_delta"}

	usageFields = []string{
		inputTokens, outputTokens, cacheWriteTokens, cacheReadTokens, "cache_creation", "output_tokens_details", "iterations",
		"service_tier", "speed", "inference_geo", "server_tool_use", "fallback_credit",
	}
	iterationFields = []string{"type", "model", inputTokens, outputTokens, cacheWriteTokens, cacheReadTokens, "cache_creation"}
	lifetimes       = []string{"ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens"}
	toolUses        = []string{"web_search_requests", "web_fetch_requests"}
	outputParts     = []string{"thinking_tokens"}
	standard        = []string{"standard"}
	anyRegion       = []string{"global", "not_available", ""}
)

// notCounted are the vendor's names that look like a count of this request and
// are none: an estimate, and what it left out of the input.
var notCounted = []string{"estimated_tokens", "cleared_input_tokens"}

// usageAt is where an event of that kind has its counts.
var usageAt = map[string]string{"message_start": "message.usage", "message_delta": "usage"}

// read takes the data of one event.
func (m *meter) read(data []byte) {
	event, ok := parseObject(data)
	if !ok || !utf8.Valid(data) {
		m.doubt("an event of the answer is not a JSON object that MAGS can read")
		return
	}
	kind := event.text("type")
	if kind != m.event {
		m.doubt("an event of the answer has two names")
	}
	names := nameCheck{usageAt: usageAt[kind]}
	names.value(json.NewDecoder(bytes.NewReader(data)), "")
	if names.twice {
		m.doubt("an event of the answer names a field twice")
	}
	if names.count {
		m.doubt("the answer has a count where MAGS does not expect one")
	}
	before := m.stage
	switch kind {
	case "ping":
		m.only(event, onlyType)
	case "message_start":
		m.inOrder(before == beforeStart)
		m.stage = inContent
		message := event.object("message")
		m.only(event, startFields)
		m.only(message, messageFields)
		if m.price == "" { // from then on the ledger names the model of that time
			m.model = message.text("model")
		}
		if m.anotherModel(message) {
			m.surprise("model")
		}
		m.container(message)
		m.usage(message.object("usage"))
	case "content_block_start":
		m.inOrder(before == inContent)
		m.known(event.object("content_block"), blockTypes)
	case "content_block_delta":
		m.inOrder(before == inContent)
		m.known(event.object("delta"), changeTypes)
	case "content_block_stop":
		m.inOrder(before == inContent)
	case "message_delta":
		m.inOrder(before == inContent || before == inFinalCounts)
		m.stage = inFinalCounts
		ending := event.object("delta")
		m.only(event, countsFields)
		m.only(ending, endingFields)
		m.container(ending)
		// The final count is that of the last of these events. Each can be
		// it, so none may go without.
		usage := event.object("usage")
		if _, ok := wholeNumber(usage[outputTokens]); !ok {
			m.doubt("the answer has no final count of its output")
		}
		m.usage(usage)
	case "message_stop":
		m.inOrder(before == inFinalCounts)
		m.stage = stopped
		m.only(event, onlyType)
	case "error":
		m.doubt("the answer ends with an error")
	default:
		m.doubt("the answer has an event that MAGS does not know")
	}
}

func (m *meter) inOrder(ok bool) {
	if !ok {
		m.doubt("the events of the answer are not in their order")
	}
}

// only notes a field that is not one of names, and an object that is not there.
func (m *meter) only(fields object, names []string) {
	if fields == nil {
		m.doubt("an event of the answer lacks a part that MAGS needs")
	}
	for name := range fields {
		if !slices.Contains(names, name) {
			m.doubt("an event of the answer has a field that MAGS does not know")
		}
	}
}

// known notes a part of the content, or a change of one, of another type.
func (m *meter) known(part object, types []string) {
	if !slices.Contains(types, part.text("type")) {
		m.doubt("the answer has content of a type that MAGS does not know")
	}
}

// container notes that the vendor ran a program, which has a price of its own.
func (m *meter) container(in object) {
	if !isNull(in["container"]) {
		m.surprise("container")
	}
}

// object is a JSON object by the exact names of its fields. Go's reader takes
// "Usage" for the field "usage" of a struct, and the vendor has no such name.
type object map[string]json.RawMessage

func parseObject(data []byte) (fields object, ok bool) {
	err := json.Unmarshal(data, &fields)
	return fields, err == nil && fields != nil
}

// object returns the field of that name, or nil when it is no object.
func (o object) object(name string) object {
	fields, _ := parseObject(o[name])
	return fields
}

// text returns the field of that name, or nothing when it is no text.
func (o object) text(name string) string {
	var text string
	if json.Unmarshal(o[name], &text) != nil {
		return ""
	}
	return text
}

// nameCheck looks at every name in an event, at any depth.
type nameCheck struct {
	usageAt string // the one place for counts, or nothing
	// twice says that an object has two fields of one name, letter case
	// aside. Which of the two is meant is not for MAGS to guess.
	twice bool
	// count says that a field outside that place has a name that a count, or
	// all of them together, could have.
	count bool
}

// value checks the next value of d, which is valid JSON, at place.
func (c *nameCheck) value(d *json.Decoder, place string) {
	opening, _ := d.Token()
	if opening != json.Delim('{') && opening != json.Delim('[') {
		return
	}
	names := map[string]bool{}
	for d.More() {
		field := place
		if opening == json.Delim('{') {
			token, _ := d.Token()
			name, _ := token.(string)
			// Both steps together bring every spelling of a letter to one.
			folded := strings.ToLower(strings.ToUpper(name))
			c.twice = c.twice || names[folded]
			names[folded] = true
			if place != c.usageAt || place == "" {
				field = strings.TrimPrefix(place+"."+name, ".")
			}
			if field != c.usageAt && (folded == "usage" || strings.Contains(folded, "_tokens") && !slices.Contains(notCounted, name)) {
				c.count = true
			}
		}
		c.value(d, field)
	}
	_, _ = d.Token() // the closing bracket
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
// the range of an amount: a higher one is charged as this one.
const maxCount = 1_000_000_000

// digits are a whole number from 0 up, without a fraction or an exponent.
var digits = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// wholeNumber reads a count, and one above maxCount as the next number after it.
func wholeNumber(value json.RawMessage) (count int64, ok bool) {
	if !digits.Match(value) {
		return 0, false
	}
	count, err := strconv.ParseInt(string(value), 10, 64)
	if err != nil { // too long for 64 bits
		count = maxCount + 1
	}
	return min(count, maxCount+1), true
}

// usage reads the counts of one event.
func (m *meter) usage(fields object) {
	if fields == nil {
		m.doubt("an event of the answer lacks the counts that MAGS needs")
	}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if !slices.Contains(usageFields, name) {
			m.doubtField(name)
		}
	}
	for _, name := range []string{inputTokens, outputTokens, cacheWriteTokens, cacheReadTokens} {
		m.count(name, fields[name])
	}
	m.inside(fields, "cache_creation", lifetimes, func(lifetime string, value json.RawMessage) {
		m.count("cache_creation."+lifetime, value)
	})
	// These are parts of the totals above, which are what the vendor bills.
	// Parts that say more than that leave open which of the two is right.
	if m.counts[cacheWrite5m]+m.counts[cacheWrite1h] > m.counts[cacheWriteTokens] {
		m.doubtField("cache_creation")
	}
	m.inside(fields, "output_tokens_details", outputParts, func(_ string, value json.RawMessage) {
		if count, ok := wholeNumber(value); !ok && !isNull(value) || count > m.counts[outputTokens] {
			m.doubtField("output_tokens_details")
		}
	})
	m.iterations(fields["iterations"])
	// The rest says what the counts cost.
	m.expect("service_tier", fields["service_tier"], standard)
	m.expect("speed", fields["speed"], standard)
	m.expect("inference_geo", fields["inference_geo"], anyRegion)
	m.inside(fields, "server_tool_use", toolUses, func(_ string, value json.RawMessage) {
		if !isNone(value) {
			m.surprise("server_tool_use")
		}
	})
	if !isNull(fields["server_tool_use"]) && fields.object("server_tool_use") == nil {
		m.surprise("server_tool_use")
	}
	if !isNull(fields["fallback_credit"]) {
		m.surprise("fallback_credit")
	}
}

// inside calls read for every field of the object under name that is one of
// known. Another one makes the cost unclear. When it says more than nothing, it
// stands for a price too.
func (m *meter) inside(fields object, name string, known []string, read func(field string, value json.RawMessage)) {
	if isNull(fields[name]) {
		return
	}
	part := fields.object(name)
	if part == nil {
		m.doubtField(name)
	}
	for _, field := range slices.Sorted(maps.Keys(part)) {
		if slices.Contains(known, field) {
			read(field, part[field])
			continue
		}
		m.doubtField(name)
		if !isNone(part[field]) {
			m.surprise(name)
		}
	}
}

// iterations reads how the totals came together, one entry for each time that
// the vendor ran a model. Entries of another type than message are not in the
// totals, and another model has another price.
func (m *meter) iterations(value json.RawMessage) {
	const field = "iterations"
	if isNull(value) {
		return
	}
	var entries []object
	if json.Unmarshal(value, &entries) != nil {
		m.doubtField(field)
	}
	var sums tally
	for _, entry := range entries {
		if entry.text("type") != "message" || m.anotherModel(entry) {
			m.surprise(field)
			continue
		}
		for name := range entry {
			if !slices.Contains(iterationFields, name) {
				m.doubtField(field)
			}
		}
		counts := map[string]int64{}
		read := func(name string, value json.RawMessage) {
			count, ok := wholeNumber(value)
			if !ok && !isNull(value) {
				m.doubtField(field)
			}
			counts[name] = count
		}
		for _, name := range []string{inputTokens, outputTokens, cacheWriteTokens, cacheReadTokens} {
			read(name, entry[name])
		}
		m.inside(entry, "cache_creation", lifetimes, func(lifetime string, value json.RawMessage) {
			read("cache_creation."+lifetime, value)
		})
		sums.add(tallyOf(counts))
	}
	if sums.above(tallyOf(m.counts)) {
		m.doubtField(field)
	}
}

// tally is what counts say, by what they cost.
type tally struct{ input, output, read, writes, writes1h int64 }

func tallyOf(counts map[string]int64) tally {
	return tally{
		input: counts[inputTokens], output: counts[outputTokens], read: counts[cacheReadTokens],
		// The total can be there without its parts, and the other way round.
		writes:   max(counts[cacheWriteTokens], counts[cacheWrite5m]+counts[cacheWrite1h]),
		writes1h: counts[cacheWrite1h],
	}
}

func (t *tally) add(other tally) {
	t.input += other.input
	t.output += other.output
	t.read += other.read
	t.writes += other.writes
	t.writes1h += other.writes1h
}

// above reports whether one of the counts is above that of the other tally.
func (t tally) above(other tally) bool {
	return t.input > other.input || t.output > other.output || t.read > other.read || t.writes > other.writes || t.writes1h > other.writes1h
}

// isNull reports whether a field is null, which is what the vendor writes for
// one that it does not give, or not there at all.
func isNull(value json.RawMessage) bool { return value == nil || string(value) == "null" }

// isNone reports whether a value says that there is none of something.
func isNone(value json.RawMessage) bool { return isNull(value) || string(value) == "0" }

// count takes a count of the answer.
func (m *meter) count(name string, value json.RawMessage) {
	if isNull(value) {
		return
	}
	count, ok := wholeNumber(value)
	if !ok {
		m.doubtField(name)
		return
	}
	if count > maxCount {
		m.doubtField(name)
	}
	m.counts[name] = max(m.counts[name], min(count, maxCount))
}

func (m *meter) expect(name string, value json.RawMessage, known []string) {
	var text string
	if !isNull(value) && (json.Unmarshal(value, &text) != nil || !slices.Contains(known, text)) {
		m.surprise(name)
	}
}

// fieldName is what the vendor's names for its counts look like. None of its keys
// does.
var fieldName = regexp.MustCompile(`^[a-z0-9_.]{1,64}$`)

// doubtField notes a part of the usage that MAGS cannot turn into a cost.
func (m *meter) doubtField(name string) {
	reason := "the answer has a usage field that MAGS cannot read"
	if fieldName.MatchString(name) {
		reason += fmt.Sprintf(": %q", name)
	}
	m.doubt(reason)
}

// surprise notes a price that the table does not hold. The first one stands.
// name is one of this file, never one that only the vendor knows.
func (m *meter) surprise(name string) { m.price = cmp.Or(m.price, name) }

// AtEnd implements modelapi.Meter.
func (m *meter) AtEnd() bool {
	return m.stage == stopped && m.next == nameLine && len(m.line) == 0 && !m.after
}

// snapshotDate ends the name of a model that the vendor names by a dated
// version of it.
var snapshotDate = regexp.MustCompile(`^-[0-9]{8}$`)

// anotherModel reports whether fields name a model that is not the one that was
// asked for.
func (m *meter) anotherModel(fields object) bool {
	date, ok := strings.CutPrefix(fields.text("model"), m.asked)
	return !isNull(fields["model"]) && !(ok && (date == "" || snapshotDate.MatchString(date)))
}

// Reading implements modelapi.Meter.
func (m *meter) Reading() modelapi.Reading {
	counts := tallyOf(m.counts)
	reading := modelapi.Reading{
		VendorModel: m.model, Complete: m.AtEnd(), Unclear: m.unclear, UnknownPrice: m.price,
		Tokens: modelapi.TokenCounts{
			Input: counts.input, Output: counts.output, CacheRead: counts.read,
			CacheWrite5m: counts.writes - counts.writes1h, CacheWrite1h: counts.writes1h,
		},
	}
	_, hasInput := m.counts[inputTokens]
	switch {
	case reading.Unclear != "":
	case !reading.Complete:
		reading.Unclear = "the answer broke off"
	case m.model == "":
		reading.Unclear = "the answer names no model"
	case !hasInput || counts.input+counts.read+counts.writes == 0:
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
