package observability

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const TraceParentHeader = "traceparent"

// ClientReadBufferBytes is the size of the read buffer of each HTTP client in
// this repository. When a server sends something that no request asked for,
// Go's client writes what the buffer holds to the standard log, quoted, which
// makes up to four bytes of one. That line has to stay below 16 KiB: Docker
// cuts a longer one, and a journal makes an entry of each part. Go's client
// also takes this size as its limit for the line before each chunk of an
// answer's body and for the trailer after the last one.
const ClientReadBufferBytes = 2048

type TraceContext struct {
	TraceID   string
	RequestID string
}

type contextKey string

const traceContextKey contextKey = "observability-trace-context"

type requestCompleteEvent struct {
	Event     string `json:"event"`
	TraceID   string `json:"trace_id"`
	RequestID string `json:"request_id"`
	Service   string `json:"service"`
	Route     string `json:"route"`
	Status    string `json:"status"`
	Duration  string `json:"duration"`
}

type dependencyCallEvent struct {
	Event      string `json:"event"`
	TraceID    string `json:"trace_id"`
	RequestID  string `json:"request_id"`
	Service    string `json:"service"`
	Route      string `json:"route"`
	Dependency string `json:"dependency"`
	Status     string `json:"status"`
	Duration   string `json:"duration"`
}

type loggingRoundTripper struct {
	service          string
	dependency       string
	propagateTrace   bool
	baseRoundTripper http.RoundTripper
}

type statusCapturingResponseWriter struct {
	http.ResponseWriter
	statusCode  int
	wroteHeader bool
}

func WithTraceContext(ctx context.Context, trace TraceContext) context.Context {
	return context.WithValue(ctx, traceContextKey, trace)
}

func TraceContextFromContext(ctx context.Context) (TraceContext, bool) {
	trace, ok := ctx.Value(traceContextKey).(TraceContext)
	if !ok {
		return TraceContext{}, false
	}
	if trace.TraceID == "" || trace.RequestID == "" {
		return TraceContext{}, false
	}
	return trace, true
}

func WrapHandler(service string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		traceID, ok := traceIDFromTraceParent(r.Header.Get(TraceParentHeader))
		if !ok {
			traceID = newTraceID()
		}
		requestID := newRequestID()
		ctx := WithTraceContext(r.Context(), TraceContext{
			TraceID:   traceID,
			RequestID: requestID,
		})

		responseWriter := &statusCapturingResponseWriter{
			ResponseWriter: w,
			statusCode:     http.StatusOK,
		}

		startedAt := time.Now()

		// TODO: inbound completion log is skipped on panic because this slice does
		// 		 not include panic recovery. Evaluate whether to add bounded panic
		// 		 recovery plus completion logging in a future slice.
		next.ServeHTTP(responseWriter, r.WithContext(ctx))

		emit(requestCompleteEvent{
			Event:     "inbound_request_complete",
			TraceID:   traceID,
			RequestID: requestID,
			Service:   service,
			Route:     routeLabel(r.Method, r.URL.EscapedPath()),
			Status:    classifyInboundStatus(responseWriter.statusCode),
			Duration:  time.Since(startedAt).String(),
		})
	})
}

func WrapRoundTripper(service string, dependency string, propagateTrace bool, base http.RoundTripper) http.RoundTripper {
	if base == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.ReadBufferSize = ClientReadBufferBytes
		base = transport
	}
	return &loggingRoundTripper{
		service:          service,
		dependency:       dependency,
		propagateTrace:   propagateTrace,
		baseRoundTripper: base,
	}
}

// Unwrap returns the round tripper that carries the requests, so a caller
// can check the transport a dependency client really uses.
func (t *loggingRoundTripper) Unwrap() http.RoundTripper {
	return t.baseRoundTripper
}

func (w *statusCapturingResponseWriter) WriteHeader(statusCode int) {
	isInformational := statusCode >= 100 && statusCode <= 199 && statusCode != http.StatusSwitchingProtocols
	if !w.wroteHeader && !isInformational {
		w.wroteHeader = true
		w.statusCode = statusCode
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *statusCapturingResponseWriter) Write(body []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.statusCode = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}

func (t *loggingRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	trace, ok := TraceContextFromContext(request.Context())
	if !ok {
		// TODO: a new root trace can be created here when no inbound request
		// 		 context exists. That can happen during startup-time or other
		// 		 request-unscoped dependency calls in this slice.
		trace = TraceContext{
			TraceID:   newTraceID(),
			RequestID: newRequestID(),
		}
	}

	outboundRequestID := newRequestID()
	if t.propagateTrace {
		// TODO: external propagation is currently controlled manually by the
		// 		 caller through propagateTrace. Future external dependencies must make
		// 		 an explicit propagation decision instead of inheriting one silently.
		request = cloneRequestWithHeader(request, TraceParentHeader, formatTraceParent(trace.TraceID, outboundRequestID))
	}

	// TODO: outbound dependency logging begins at RoundTrip. Failures while
	// 		 constructing the request or before client.Do reaches this wrapper are not
	// 		 observed in this slice.
	startedAt := time.Now()
	response, err := t.baseRoundTripper.RoundTrip(request)
	status := classifyDependencyStatus(response, err)

	emit(dependencyCallEvent{
		Event:      "outbound_dependency_complete",
		TraceID:    trace.TraceID,
		RequestID:  outboundRequestID,
		Service:    t.service,
		Route:      routeLabel(request.Method, request.URL.EscapedPath()),
		Dependency: t.dependency,
		Status:     status,
		Duration:   time.Since(startedAt).String(),
	})

	return response, err
}

func cloneRequestWithHeader(request *http.Request, key string, value string) *http.Request {
	cloned := request.Clone(request.Context())
	cloned.Header = request.Header.Clone()
	cloned.Header.Set(key, value)
	return cloned
}

func traceIDFromTraceParent(value string) (string, bool) {
	parts := strings.Split(strings.TrimSpace(value), "-")
	if len(parts) != 4 {
		return "", false
	}
	if parts[0] != "00" {
		return "", false
	}
	if len(parts[1]) != 32 || len(parts[2]) != 16 || len(parts[3]) != 2 {
		return "", false
	}
	if !isLowerHex(parts[1]) || !isLowerHex(parts[2]) || !isLowerHex(parts[3]) {
		return "", false
	}
	if isAllZeroHex(parts[1]) || isAllZeroHex(parts[2]) {
		return "", false
	}
	return parts[1], true
}

func isLowerHex(value string) bool {
	for _, character := range value {
		if (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') {
			continue
		}
		return false
	}
	return true
}

func isAllZeroHex(value string) bool {
	for _, character := range value {
		if character != '0' {
			return false
		}
	}
	return true
}

func formatTraceParent(traceID string, requestID string) string {
	return "00-" + traceID + "-" + requestID + "-01"
}

func newTraceID() string {
	return randomHex(16)
}

func newRequestID() string {
	// TODO: request_id uniqueness is probabilistic in this slice because it is
	// 		 derived from random bytes rather than a stronger uniqueness contract.
	return randomHex(8)
}

func randomHex(size int) string {
	bytes := make([]byte, size)
	if _, err := rand.Read(bytes); err != nil {
		panic(err)
	}
	return hex.EncodeToString(bytes)
}

// routeLabel names a request in the log. Both parts are the caller's, so they
// pass through LogText.
func routeLabel(method string, path string) string {
	method = strings.TrimSpace(method)
	path = strings.TrimSpace(path)
	if path == "" {
		path = "/"
	}
	if method == "" {
		return LogText(path)
	}
	return LogText(method + " " + path)
}

func classifyInboundStatus(statusCode int) string {
	switch {
	case statusCode >= 200 && statusCode < 400:
		return "success"
	case statusCode >= 400 && statusCode < 500:
		return "client_error"
	default:
		return "server_error"
	}
}

func classifyDependencyStatus(response *http.Response, err error) string {
	if err != nil {
		if isTimeout(err) {
			return "timeout"
		}
		return "dependency_failure"
	}
	return classifyInboundStatus(response.StatusCode)
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netError net.Error
	return errors.As(err, &netError) && netError.Timeout()
}

// MaxLogTextBytes is how much of a text LogText keeps. Docker cuts a line after
// 16 KiB and journald after 48 KiB, and a journal makes an entry of each part.
// So a line that carries such a text must stay below 16 KiB, also when JSON
// writes each byte of the text as six.
const MaxLogTextBytes = 2048

// LogText returns text as a log line may carry it when someone else chose any
// part of it, a caller for example: each character that is not printable ASCII
// becomes its Go escape, such as \n or \u202e, and a text that is longer than
// MaxLogTextBytes then ends there with "...". So it can neither begin another
// line or journal entry nor bring a terminal command with it.
func LogText(text string) string {
	var safe strings.Builder
	for _, character := range text {
		part := string(character)
		if character < ' ' || character > '~' {
			quoted := strconv.QuoteRuneToASCII(character)
			part = quoted[1 : len(quoted)-1]
		}
		if safe.Len()+len(part) > MaxLogTextBytes {
			return safe.String() + "..."
		}
		safe.WriteString(part)
	}
	return safe.String()
}

// LogTextError returns err with the LogText of its text as its text, for an
// error that ends in a log. errors.Is and errors.As still find err.
func LogTextError(err error) error {
	return logTextError{err}
}

type logTextError struct{ err error }

func (e logTextError) Error() string { return LogText(e.err.Error()) }
func (e logTextError) Unwrap() error { return e.err }

// NewServerErrorLog returns the error log of a service's HTTP server, which
// writes to standard error. What Go writes there can quote what a client sent,
// such as a name in a certificate that the server refused, so each line passes
// through LogText. The lines after the first, as in the stack trace of a
// panic, begin with "| ", so that none of them looks like a log line of its
// own.
func NewServerErrorLog(prefix string) *log.Logger {
	return log.New(serverErrorWriter{os.Stderr}, prefix, log.LstdFlags)
}

type serverErrorWriter struct{ output io.Writer }

func (w serverErrorWriter) Write(message []byte) (int, error) {
	lines := strings.Split(strings.TrimSuffix(string(message), "\n"), "\n")
	for i, line := range lines {
		lines[i] = LogText(line)
	}
	if _, err := io.WriteString(w.output, strings.Join(lines, "\n| ")+"\n"); err != nil {
		return 0, err
	}
	return len(message), nil
}

func emit(payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	log.Print(string(data))
}
