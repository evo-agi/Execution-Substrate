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
// one that makes it goes. None gets what was found before it came.
func TestHealthRequestsShareOneCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		checks := 0
		handler := NewServer(checkingLifecycleService{check: func(ctx context.Context) admission.HealthSnapshot {
			checks++
			select {
			case <-time.After(2 * time.Second):
				return admission.HealthSnapshot{TrustModelLoaded: true, ArtifactRegistryHealthy: true, DecisionRecordAvailable: true}
			case <-ctx.Done():
				return admission.HealthSnapshot{}
			}
		}}, "bootstrap-ca", nil, func() bool { return true }).Handler()
		ask := func(ctx context.Context) string {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequestWithContext(ctx, http.MethodGet, "/health", nil))
			return recorder.Body.String()
		}
		const healthy = `{"status":"healthy","ready":true,"service":"execution","additional_properties":{"dependencies":{"artifact_registry":"healthy"},"readiness":{"server_started":"started","trust_model":"loaded","decision_record":"available"}}}` + "\n"

		go ask(t.Context())
		synctest.Wait()
		second, leave := context.WithCancel(t.Context())
		go ask(second)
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
		if checks != 2 {
			t.Fatalf("51 requests that came during one check made %d more, want 1", checks-1)
		}
		if got := ask(t.Context()); got != healthy || checks != 3 {
			t.Fatalf("a request after them got %s after %d checks, want a third check", got, checks)
		}
	})
}

// While a dependency says nothing, a request can wait for a check that began
// before it came, and then for its own. All get what their check found before
// the server closes the connection.
func TestHealthRequestsThatWaitForOneAnotherAllGetAnAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const writeTimeout = 5 * time.Second
		handler := NewServer(checkingLifecycleService{check: func(ctx context.Context) admission.HealthSnapshot {
			<-ctx.Done()
			return admission.HealthSnapshot{ArtifactRegistryHealthy: true, DecisionRecordAvailable: true}
		}}, "bootstrap-ca", nil, func() bool { return true }).Handler()
		const want = `{"status":"unhealthy","ready":false,"service":"execution","additional_properties":{"dependencies":{"artifact_registry":"healthy"},"readiness":{"server_started":"started","trust_model":"missing","decision_record":"available"}}}` + "\n"
		server := &http.Server{WriteTimeout: writeTimeout}
		var group sync.WaitGroup
		for i := range 200 {
			group.Go(func() {
				time.Sleep(time.Duration(i) * 70 * time.Millisecond)
				came := time.Now()
				recorder := httptest.NewRecorder()
				request := httptest.NewRequestWithContext(context.WithValue(t.Context(), http.ServerContextKey, server), http.MethodGet, "/health", nil)
				handler.ServeHTTP(recorder, request)
				if took := time.Since(came); recorder.Body.String() != want || took >= writeTimeout {
					t.Errorf("request %d got %s after %v, want %s in less than %v", i, recorder.Body, took, want, writeTimeout)
				}
			})
		}
		group.Wait()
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
		return admission.HealthSnapshot{TrustModelLoaded: true, DecisionRecordAvailable: true}
	}}, time.Second)
	client := server.Client()
	client.Timeout = 10 * time.Second
	response, err := client.Get(server.URL + "/health")
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	defer response.Body.Close()
	const want = `{"status":"unhealthy","ready":false,"service":"execution","additional_properties":{"dependencies":{"artifact_registry":"unhealthy"},"readiness":{"server_started":"started","trust_model":"loaded","decision_record":"available"}}}` + "\n"
	if answer, err := io.ReadAll(response.Body); err != nil || string(answer) != want {
		t.Fatalf("health answer %s (%v), want %s", answer, err, want)
	}
}
