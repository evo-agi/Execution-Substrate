package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

func DecodeStrictJSON(reader io.Reader, target any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		// A body that passes its limit after a complete document is too
		// long, not malformed.
		if BodyTooLarge(err) {
			return err
		}
		return errors.New("trailing data after first JSON document")
	}
	return nil
}

func DecodeStrictJSONAndClose(body io.ReadCloser, target any) error {
	defer body.Close()
	return DecodeStrictJSON(body, target)
}

// ReadBody reads the body of r, and refuses one longer than maxBytes with an
// *http.MaxBytesError (see BodyTooLarge): before it reads anything when the
// request declares a longer body (Content-Length), and otherwise as soon as
// the body passes maxBytes, so it reads at most one byte past maxBytes.
func ReadBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, error) {
	body, err := LimitBody(w, r, maxBytes)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(body)
}

// DecodeStrictJSONBody is DecodeStrictJSON on the body of r, which it bounds
// as ReadBody does.
func DecodeStrictJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, target any) error {
	body, err := LimitBody(w, r, maxBytes)
	if err != nil {
		return err
	}
	return DecodeStrictJSON(body, target)
}

// BodyTooLarge reports whether err is the refusal by ReadBody or
// DecodeStrictJSONBody of a body longer than their limit.
func BodyTooLarge(err error) bool {
	var tooLarge *http.MaxBytesError
	return errors.As(err, &tooLarge)
}

// LimitBody returns the body of r bounded as ReadBody bounds it, for a caller
// that decodes the body itself: an *http.MaxBytesError before anything is read
// when the request declares a body longer than maxBytes, and otherwise a
// reader that returns one as soon as the body passes maxBytes.
func LimitBody(w http.ResponseWriter, r *http.Request, maxBytes int64) (io.Reader, error) {
	if r.ContentLength > maxBytes {
		return nil, &http.MaxBytesError{Limit: maxBytes}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	return r.Body, nil
}

func WriteJSON(w http.ResponseWriter, status int, payload any) {
	writeJSON(w, status, payload, true)
}

func WriteJSONNoEscapeHTML(w http.ResponseWriter, status int, payload any) {
	writeJSON(w, status, payload, false)
}

func WriteText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func WriteMethodNotAllowed(w http.ResponseWriter, methods ...string) {
	allowed := append([]string(nil), methods...)
	slices.Sort(allowed)
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	w.WriteHeader(http.StatusMethodNotAllowed)
}

func writeJSON(w http.ResponseWriter, status int, payload any, escapeHTML bool) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(escapeHTML)
	_ = encoder.Encode(payload)
}

// answerDeadline is the context key for the time at which the server closes
// the connection of the request.
type answerDeadline struct{}

// WithAnswerDeadline returns handler for a server whose handlers call
// LeaveTimeToAnswer. A server with a write timeout closes a connection when
// that time has passed since it read the request's headers, which is right
// before it calls the handler. The caller then has no answer.
func WithAnswerDeadline(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if server, ok := r.Context().Value(http.ServerContextKey).(*http.Server); ok && server.WriteTimeout > 0 {
			deadline := time.Now().Add(server.WriteTimeout)
			r = r.WithContext(context.WithValue(r.Context(), answerDeadline{}, deadline))
		}
		handler.ServeHTTP(w, r)
	})
}

// LeaveTimeToAnswer returns the context for a wait on another service. It is
// ctx, and ends at four fifths of the time that is left until the server closes
// the caller's connection, so that a caller whose request waits for a service
// that says nothing still gets an answer. When that time has passed already,
// or ctx is not of a request to a server with a write timeout, there is no such
// end. Call the returned function when the wait is over.
func LeaveTimeToAnswer(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Value(answerDeadline{}).(time.Time)
	left := time.Until(deadline)
	if !ok || left <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, left-left/5)
}
