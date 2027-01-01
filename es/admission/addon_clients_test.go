package admission

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	esconfig "execution-substrate/es/config"
)

func newTestAddonSettings(t *testing.T, cfg esconfig.Config, name string, spiffeID string) esconfig.AddonConfig {
	t.Helper()
	dependency := cfg.Dependencies.ArtifactRegistry
	return esconfig.AddonConfig{
		Name:           name,
		HealthURL:      "https://127.0.0.1:1/health",
		SPIFFEID:       spiffeID,
		ClientCertFile: dependency.ClientCertFile,
		ClientKeyFile:  dependency.ClientKeyFile,
		RootCAFile:     dependency.RootCAFile,
		TimeoutSeconds: 1,
	}
}

func TestNewServiceBuildsOneAddonClientForEachEntryByName(t *testing.T) {
	workspace := physicalTestTempDir(t)
	stage := filepath.Join(workspace, "stage")
	if err := os.Mkdir(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := newExecutionRootStartupTestConfig(t, stage, filepath.Join(workspace, "results"))
	cfg.Addons = []esconfig.AddonConfig{
		newTestAddonSettings(t, cfg, "example", "spiffe://execution.internal/service/example"),
		newTestAddonSettings(t, cfg, "example-two", "spiffe://execution.internal/service/example-two"),
	}
	service, err := NewService(cfg)
	if err != nil || service == nil {
		t.Fatalf("NewService: service=%v err=%v", service != nil, err)
	}
	if len(service.addonClients) != 2 {
		stopped(t, service)
		t.Fatalf("addonClients has %d entries, want 2", len(service.addonClients))
	}
	first := service.addonClients["example"]
	second := service.addonClients["example-two"]
	if first == nil || second == nil || first == second {
		stopped(t, service)
		t.Fatalf("addonClients = %v, want one distinct client per name", service.addonClients)
	}
	stopped(t, service)
}

func TestNewServiceRefusesAddonCertificateItCannotRead(t *testing.T) {
	workspace := physicalTestTempDir(t)
	stage := filepath.Join(workspace, "stage")
	if err := os.Mkdir(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := newExecutionRootStartupTestConfig(t, stage, filepath.Join(workspace, "results"))
	addon := newTestAddonSettings(t, cfg, "example", "spiffe://execution.internal/service/example")
	addon.ClientCertFile = filepath.Join(workspace, "missing-client-cert.pem")
	cfg.Addons = []esconfig.AddonConfig{addon}
	service, err := NewService(cfg)
	if err == nil || service != nil {
		t.Fatalf("NewService accepted an unreadable add-on certificate: service=%v", service != nil)
	}
	t.Logf("unreadable addon certificate: %v", err)
	if !strings.Contains(err.Error(), "example") || !strings.Contains(err.Error(), "load client certificate") {
		t.Fatalf("NewService error = %v, want the add-on name and the certificate refusal", err)
	}
}
