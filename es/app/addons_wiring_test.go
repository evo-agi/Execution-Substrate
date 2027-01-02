package app_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/callerauth/callerauthtest"
)

// ES lets each add-on of its configuration ask about runs, and no other caller.
// An add-on may use nothing else of ES.
func TestTheAddonsOfTheConfigurationMayAskAboutRuns(t *testing.T) {
	stack := startSubmitStackWithOptionsWithoutNomad(t, submitStackOptions{changeES: func(fixture *tlsFixture, cfg *esconfig.Config) {
		for _, name := range []string{"example", "other"} {
			cfg.Addons = append(cfg.Addons, esconfig.AddonConfig{
				Name: name, HealthURL: "https://127.0.0.1:1/health", SPIFFEID: callerauthtest.SPIFFEID("service/" + name), TimeoutSeconds: 5,
				ClientCertFile: fixture.executionClientCertPath, ClientKeyFile: fixture.executionClientKeyPath, RootCAFile: fixture.runtimeCAPath,
			})
		}
	}})
	for caller, want := range map[string]string{
		"service/example": `200 {"active":false}`,
		"service/other":   `200 {"active":false}`,
		"service/unknown": "403 Caller not authorized for this operation",
		"operator/local":  "403 Caller not authorized for this operation",
	} {
		transport := &http.Transport{TLSClientConfig: stack.fixture.clientTLSConfigForServer(t, stack.fixture.esServerName, caller, false)}
		t.Cleanup(transport.CloseIdleConnections)
		client := &http.Client{Transport: transport, Timeout: 25 * time.Second}
		response, err := client.PostForm("https://"+stack.es.Addr()+"/v1/executions:lookup", url.Values{"token": {"made-up"}})
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%d %s", response.StatusCode, strings.TrimSpace(string(mustReadBody(t, response.Body)))); got != want {
			t.Errorf("%s asks about a run: %s, want %s", caller, got, want)
		}
		if !strings.HasPrefix(caller, "service/") || caller == "service/unknown" {
			continue
		}
		if response, err = client.Get("https://" + stack.es.Addr() + "/v1/executions/run-0000000000000001/status"); err != nil {
			t.Fatal(err)
		}
		if _ = mustReadBody(t, response.Body); response.StatusCode != http.StatusForbidden {
			t.Errorf("%s asks for the status of a run: HTTP %d, want 403", caller, response.StatusCode)
		}
	}
}
