package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func publishRequestWithWriteTimeout(timeout time.Duration) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/v1/artifacts:publish", nil)
	ctx := context.WithValue(request.Context(), http.ServerContextKey, &http.Server{WriteTimeout: timeout})
	return request.WithContext(ctx)
}

// publishContext ends a publish at four fifths of the server's write timeout,
// like ES's submitContext.
func TestAGSPublishContextEndsAtFourFifthsOfTheWriteTimeout(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
		want    time.Duration
	}{
		{name: "one second", timeout: time.Second, want: 800 * time.Millisecond},
		{name: "two seconds", timeout: 2 * time.Second, want: 1600 * time.Millisecond},
		{name: "five seconds", timeout: 5 * time.Second, want: 4 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := time.Now()
			ctx, stop := publishContext(publishRequestWithWriteTimeout(tc.timeout))
			after := time.Now()
			defer stop()
			deadline, ok := ctx.Deadline()
			if !ok {
				t.Fatalf("publish context has no deadline for write timeout %s", tc.timeout)
			}
			earliest := before.Add(tc.want)
			latest := after.Add(tc.want)
			if deadline.Before(earliest) || deadline.After(latest) {
				t.Fatalf("deadline %s, want between %s and %s", deadline, earliest, latest)
			}
		})
	}
}

// A write timeout of zero sets no limit, as in net/http, so a publish can run
// longer than the limit the positive-timeout tests use.
func TestAGSPublishContextSetsNoLimitForAWriteTimeoutOfZero(t *testing.T) {
	ctx, stop := publishContext(publishRequestWithWriteTimeout(0))
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		t.Fatalf("publish context has deadline %s with write timeout zero", deadline)
	}
	noServer := httptest.NewRequest(http.MethodPost, "/v1/artifacts:publish", nil)
	ctx, stop = publishContext(noServer)
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		t.Fatalf("publish context has deadline %s without an HTTP server", deadline)
	}
}

// The publish still ends when its caller leaves, as before.
func TestAGSPublishContextEndsWhenTheCallerLeaves(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodPost, "/v1/artifacts:publish", nil)
	requestCtx := context.WithValue(parent, http.ServerContextKey, &http.Server{WriteTimeout: time.Hour})
	request = request.WithContext(requestCtx)
	ctx, stop := publishContext(request)
	defer stop()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatalf("publish context has no deadline for write timeout one hour")
	}
	if time.Until(deadline) < 30*time.Minute {
		t.Fatalf("publish deadline %s is less than half of write timeout one hour", deadline)
	}
	cancel()
	select {
	case <-ctx.Done():
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("publish context error %v, want context.Canceled", ctx.Err())
		}
	case <-time.After(time.Second):
		t.Fatalf("publish context did not end when the caller left")
	}
}
