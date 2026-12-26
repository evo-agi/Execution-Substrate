package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

// A wait inside a handler ends at four fifths of the time that is left until
// the server closes the connection, and has no end of its own where nothing
// closes it or it is closed already.
func TestLeaveTimeToAnswer(t *testing.T) {
	t.Parallel()

	const none = -1
	for _, c := range []struct {
		name   string
		server *http.Server
		after  time.Duration
		limit  time.Duration
		want   time.Duration
	}{
		{"at once", &http.Server{WriteTimeout: 5 * time.Second}, 0, 0, 4 * time.Second},
		{"a longer write timeout", &http.Server{WriteTimeout: time.Hour}, 0, 0, 48 * time.Minute},
		{"when the body took half of the time", &http.Server{WriteTimeout: 5 * time.Second}, 2500 * time.Millisecond, 0, 2 * time.Second},
		{"when a tenth of a second is left", &http.Server{WriteTimeout: 5 * time.Second}, 4900 * time.Millisecond, 0, 80 * time.Millisecond},
		{"when the connection is closed", &http.Server{WriteTimeout: 5 * time.Second}, 5 * time.Second, 0, none},
		{"when the caller's own limit is shorter", &http.Server{WriteTimeout: 5 * time.Second}, 0, time.Second, time.Second},
		{"another timeout of the server", &http.Server{ReadTimeout: 5 * time.Second}, 0, 0, none},
		{"no server", nil, 0, 0, none},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				served := false
				handler := WithAnswerDeadline(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					served = true
					time.Sleep(c.after)
					ctx := r.Context()
					if c.limit > 0 {
						limited, stop := context.WithTimeout(ctx, c.limit)
						defer stop()
						ctx = limited
					}
					ctx, stop := LeaveTimeToAnswer(ctx)
					deadline, ok := ctx.Deadline()
					switch {
					case c.want == none && ok:
						t.Errorf("the wait ends after %v, want no end", time.Until(deadline))
					case c.want != none && (!ok || time.Until(deadline) != c.want):
						t.Errorf("the wait ends after %v (%t), want %v", time.Until(deadline), ok, c.want)
					}
					stop()
					if ctx.Err() == nil {
						t.Error("the wait goes on after its function was called")
					}
				}))
				request := httptest.NewRequest(http.MethodGet, "/", nil)
				if c.server != nil {
					request = request.WithContext(context.WithValue(request.Context(), http.ServerContextKey, c.server))
				}
				handler.ServeHTTP(httptest.NewRecorder(), request)
				if !served {
					t.Fatal("the handler was not called")
				}
			})
		})
	}
}
