package app_test

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	agsapp "execution-substrate/ags/app"
	"execution-substrate/internal/sharedcheck"
)

const (
	storeAwayAnswer  = `{"success":false,"error":"AGS got no signature, because the secret store is not available; publish again once it is","code":"secret_store_unavailable"}` + "\n"
	healthyAGS       = `{"status":"healthy","ready":true,"service":"artifact-governance","additional_properties":{"dependencies":{"artifact_registry":"healthy"},"readiness":{"server_started":"started","signer":"ready"}}}` + "\n"
	signerAwayHealth = `{"status":"unhealthy","ready":false,"service":"artifact-governance","additional_properties":{"dependencies":{"artifact_registry":"healthy"},"readiness":{"server_started":"started","signer":"unavailable"}}}` + "\n"
	arsAwayHealth    = `{"status":"unhealthy","ready":false,"service":"artifact-governance","additional_properties":{"dependencies":{"artifact_registry":"unhealthy"},"readiness":{"server_started":"started","signer":"ready"}}}` + "\n"
)

// slowBody is a request body that arrives after a while.
type slowBody struct {
	after time.Duration
	once  sync.Once
	data  io.Reader
}

func (b *slowBody) Read(p []byte) (int, error) {
	b.once.Do(func() { time.Sleep(b.after) })
	return b.data.Read(p)
}

// A secret store that takes every request and answers none costs the callers
// of AGS no answer, whatever the store's timeout is, and AGS uploads nothing.
func TestAGSAnswersWhileTheSecretStoreSaysNothing(t *testing.T) {
	stack := startDependencyStack(t)
	callerTLS := stack.fixture.clientTLSConfigForServer(t, stack.fixture.agsServerName, operatorCallerPath, false)
	publication := mustMarshalJSON(t, buildPublishRequestBody(t, stack))

	type running struct {
		name    string
		write   time.Duration
		address string
	}
	var services []running
	for _, c := range []struct {
		name         string
		store, write int
	}{
		{"the timeouts of the example configuration", 5, 5},
		{"a store timeout far above the write timeout", 60, 2},
	} {
		cfg := buildAGSConfig(stack.fixture, "https://"+stack.ars.Addr(), []string{operatorCallerPath})
		cfg.SecretStore.TimeoutSeconds, cfg.HTTP.WriteTimeoutSeconds = c.store, c.write
		service, err := agsapp.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		startService(t, service.Start, service.Addr, callerTLS)
		services = append(services, running{c.name, time.Duration(c.write) * time.Second, service.Addr()})
	}
	// ARS makes its folder of blobs with the first one.
	writeBlobBytes(t, stack.rootDir, []byte("stored before"))
	blobs := countBlobs(t, stack.rootDir)
	stack.fixture.agsStore.SetSilent()

	t.Run("requests", func(t *testing.T) {
		for _, service := range services {
			for _, c := range []struct {
				name       string
				method     string
				path       string
				bodyAfter  time.Duration
				wantStatus int
				wantBody   string
			}{
				{"publish", http.MethodPost, "/v1/artifacts:publish", 0, http.StatusServiceUnavailable, storeAwayAnswer},
				{"publish with a body that arrives late", http.MethodPost, "/v1/artifacts:publish", service.write / 2, http.StatusServiceUnavailable, storeAwayAnswer},
				{"health", http.MethodGet, "/health", 0, http.StatusOK, signerAwayHealth},
			} {
				t.Run(service.name+"/"+c.name, func(t *testing.T) {
					t.Parallel()
					var body io.Reader
					if c.method == http.MethodPost {
						body = &slowBody{after: c.bodyAfter, data: bytes.NewReader(publication)}
					}
					request, err := http.NewRequest(c.method, "https://"+service.address+c.path, body)
					if err != nil {
						t.Fatal(err)
					}
					client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: callerTLS, DisableKeepAlives: true}}
					begun := time.Now()
					response, err := client.Do(request)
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
	if after := countBlobs(t, stack.rootDir); after != blobs {
		t.Fatalf("publishes without a signature left %d blobs in ARS", after-blobs)
	}
}

// AGS says which of the two things that a publish needs is missing also when
// that one is an artifact registry that says nothing.
func TestAGSHealthAnswersWhileTheArtifactRegistrySaysNothing(t *testing.T) {
	fixture := newTLSFixture(t)
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	cfg := buildAGSConfig(fixture, "https://"+silent.Addr().String(), []string{operatorCallerPath})
	cfg.HTTP.WriteTimeoutSeconds = 1
	service, err := agsapp.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer service.Shutdown(t.Context())
	response := doJSONRequest(t, service.Addr(), http.MethodGet, "/health", fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false), nil)
	defer response.Body.Close()
	if answer, err := io.ReadAll(response.Body); err != nil || response.StatusCode != http.StatusOK || string(answer) != arsAwayHealth {
		t.Fatalf("answer %d %s (%v), want 200 %s", response.StatusCode, answer, err, arsAwayHealth)
	}
}

// GET /health needs no caller that AGS knows, so many requests must not cost
// the secret store many signatures.
func TestManyHealthRequestsCostAGSFewSignatures(t *testing.T) {
	stack := startDependencyStack(t)
	cfg := buildAGSConfig(stack.fixture, "https://"+stack.ars.Addr(), []string{operatorCallerPath})
	service, err := agsapp.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	unknown := stack.fixture.clientTLSConfigForServer(t, stack.fixture.agsServerName, "operator/unknown-to-ags", false)
	startService(t, service.Start, service.Addr, unknown)

	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: unknown, MaxIdleConnsPerHost: 20}}
	defer client.CloseIdleConnections()
	before, begun := stack.fixture.agsStore.Signatures(), time.Now()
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
				if err != nil || response.StatusCode != http.StatusOK || string(answer) != healthyAGS {
					t.Errorf("answer %d %s (%v), want 200 %s", response.StatusCode, answer, err, healthyAGS)
				}
			}
		})
	}
	group.Wait()
	most := 1 + int(time.Since(begun)/sharedcheck.Interval)
	if made := stack.fixture.agsStore.Signatures() - before; made > most {
		t.Fatalf("200 health requests in %v cost %d signatures, want at most %d", time.Since(begun), made, most)
	}
}
