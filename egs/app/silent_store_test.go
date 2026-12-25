package app_test

import (
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"execution-substrate/internal/sharedcheck"
)

const (
	storeAwayAnswer  = `{"error":"EGS got no signature, because the secret store is not available; ask again once it is"}` + "\n"
	healthyEGS       = `{"status":"healthy","ready":true,"service":"execution-governance","additional_properties":{"readiness":{"signer":"ready","trust_model":"loaded"}}}` + "\n"
	signerAwayHealth = `{"status":"unhealthy","ready":false,"service":"execution-governance","additional_properties":{"readiness":{"signer":"unavailable","trust_model":"loaded"}}}` + "\n"
)

// A secret store that takes every request and answers none costs the callers
// of EGS no answer, whatever the store's timeout is.
func TestEGSAnswersWhileTheSecretStoreSaysNothing(t *testing.T) {
	fixture := newTLSFixture(t)
	callerTLS := fixture.clientTLSConfig(t, "service/execution", false)
	addresses := map[string]string{}
	for name, seconds := range map[string]struct{ store, write int }{
		"the timeouts of the example configuration":   {5, 5},
		"a store timeout far above the write timeout": {60, 1},
	} {
		cfg := buildConfig(fixture)
		cfg.SecretStore.TimeoutSeconds, cfg.HTTP.WriteTimeoutSeconds = seconds.store, seconds.write
		addresses[name] = startTestApp(t, fixture, cfg).Addr()
	}
	fixture.store.SetSilent()
	time.Sleep(sharedcheck.Kept)

	t.Run("requests", func(t *testing.T) {
		for name, address := range addresses {
			for _, c := range []struct {
				path       string
				wantStatus int
				wantBody   string
			}{
				{"/v1/trust-model", http.StatusServiceUnavailable, storeAwayAnswer},
				{"/v2/trust-model?nonce=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", http.StatusServiceUnavailable, storeAwayAnswer},
				{"/health", http.StatusOK, signerAwayHealth},
			} {
				t.Run(name+c.path, func(t *testing.T) {
					t.Parallel()
					client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: callerTLS, DisableKeepAlives: true}}
					begun := time.Now()
					response, err := client.Get("https://" + address + c.path)
					if err != nil {
						t.Fatalf("no answer after %v: %v", time.Since(begun), err)
					}
					defer response.Body.Close()
					answer, err := io.ReadAll(response.Body)
					if err != nil || response.StatusCode != c.wantStatus || string(answer) != c.wantBody {
						t.Fatalf("answer %d %s (%v), want %d %s", response.StatusCode, answer, err, c.wantStatus, c.wantBody)
					}
				})
			}
		}
	})
}

// GET /health needs no caller that EGS knows, so many requests must not cost
// the secret store many signatures.
func TestManyHealthRequestsCostEGSFewSignatures(t *testing.T) {
	fixture := newTLSFixture(t)
	service := startTestApp(t, fixture, buildConfig(fixture))
	unknown := fixture.clientTLSConfig(t, "operator/unknown-to-egs", false)

	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: unknown, MaxIdleConnsPerHost: 20}}
	defer client.CloseIdleConnections()
	before, begun := fixture.store.Signatures(), time.Now()
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() {
			for range 10 {
				response, err := client.Get("https://" + service.Addr() + "/health")
				if err != nil {
					t.Error(err)
					return
				}
				answer, err := io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil || response.StatusCode != http.StatusOK || string(answer) != healthyEGS {
					t.Errorf("answer %d %s (%v), want 200 %s", response.StatusCode, answer, err, healthyEGS)
				}
			}
		})
	}
	group.Wait()
	most := 1 + int(time.Since(begun)/sharedcheck.Kept)
	if made := fixture.store.Signatures() - before; made > most {
		t.Fatalf("200 health requests in %v cost %d signatures, want at most %d", time.Since(begun), made, most)
	}
}
