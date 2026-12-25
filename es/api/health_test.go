package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"execution-substrate/es/admission"
	"execution-substrate/internal/sharedcheck"
)

// checkingLifecycleService makes a health check that check describes.
type checkingLifecycleService struct {
	fakeLifecycleService
	check func(ctx context.Context) admission.HealthSnapshot
}

func (s checkingLifecycleService) Health(ctx context.Context) admission.HealthSnapshot {
	return s.check(ctx)
}

// GET /health needs no caller that ES knows, and each check has EGS sign a
// trust model. So requests that come together share one check, also when the
// one that started it goes.
func TestHealthRequestsShareOneCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		checks := 0
		handler := NewServer(checkingLifecycleService{check: func(ctx context.Context) admission.HealthSnapshot {
			checks++
			select {
			case <-time.After(2 * time.Second):
				return admission.HealthSnapshot{TrustModelLoaded: true, ArtifactRegistryHealthy: true}
			case <-ctx.Done():
				return admission.HealthSnapshot{}
			}
		}}, "bootstrap-ca", nil, func() bool { return true }).Handler()
		ask := func(ctx context.Context) string {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequestWithContext(ctx, http.MethodGet, "/health", nil))
			return recorder.Body.String()
		}
		const healthy = `{"status":"healthy","ready":true,"service":"execution","additional_properties":{"dependencies":{"artifact_registry":"healthy"},"readiness":{"server_started":"started","trust_model":"loaded"}}}` + "\n"

		first, leave := context.WithCancel(t.Context())
		go ask(first)
		synctest.Wait()
		leave()
		var group sync.WaitGroup
		for range 50 {
			group.Go(func() {
				if got := ask(t.Context()); got != healthy {
					t.Errorf("health answer %s, want %s", got, healthy)
				}
			})
		}
		group.Wait()
		if checks != 1 {
			t.Fatalf("51 requests at once made %d checks, want 1", checks)
		}
		time.Sleep(sharedcheck.Kept)
		if got := ask(t.Context()); got != healthy || checks != 2 {
			t.Fatalf("a request a second later got %s after %d checks, want a second check", got, checks)
		}
	})
}

// A dependency that says nothing holds the check until four fifths of the
// write timeout, so the caller still gets the answer.
func TestHealthAnswersWhileADependencySaysNothing(t *testing.T) {
	server := serveOverHTTP(t, checkingLifecycleService{check: func(ctx context.Context) admission.HealthSnapshot {
		select {
		case <-ctx.Done():
		case <-t.Context().Done(): // so that a check without an end does not keep the test from ending
		}
		return admission.HealthSnapshot{TrustModelLoaded: true}
	}}, time.Second)
	client := server.Client()
	client.Timeout = 10 * time.Second
	response, err := client.Get(server.URL + "/health")
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	defer response.Body.Close()
	const want = `{"status":"unhealthy","ready":false,"service":"execution","additional_properties":{"dependencies":{"artifact_registry":"unhealthy"},"readiness":{"server_started":"started","trust_model":"loaded"}}}` + "\n"
	if answer, err := io.ReadAll(response.Body); err != nil || string(answer) != want {
		t.Fatalf("health answer %s (%v), want %s", answer, err, want)
	}
}
