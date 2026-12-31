package app_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// The service upgrade (scripts/internal/remote_alpha_upgrade_service.py)
// keeps an EGS only when it answers /health and the v2 trust-model route as
// the upgrade reads them. This program runs those two readings of the
// upgrade's own code against the EGS and the egs.json named.
const serviceUpgradeReadsEGS = `
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("egs")
upgrade.set_host_root(sys.argv[2])
doc = json.load(open(sys.argv[3], encoding="utf-8"))
try:
    trust = upgrade.trust_model_seen(doc)
except upgrade.Refusal as exc:
    trust = str(exc)
print(json.dumps({"health": upgrade.health(upgrade.service_caller(), doc, "egs.json")[1], "trust_model": trust}))
`

// serviceUpgradeLeaf writes a leaf certificate of the fixture's runtime CA for
// EGS's server name, as on the box without an address, and its key.
func serviceUpgradeLeaf(t *testing.T, fixture *tlsFixture, dir, name string, uris []*url.URL) (string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: randomSerialNumber(t),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"server.execution-governance.internal"},
		URIs:         uris,
	}, fixture.runtimeCA, &key.PublicKey, fixture.runtimeCAKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, name+".pem"), filepath.Join(dir, name+"-key.pem")
	for path, block := range map[string]*pem.Block{
		certPath: {Type: "CERTIFICATE", Bytes: der},
		keyPath:  {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath
}

func TestTheServiceUpgradeReadsThisEGSsTrustModel(t *testing.T) {
	fixture := newTLSFixture(t)
	dir := t.TempDir()
	cfg := buildConfig(fixture)
	cfg.TLS.CertFile, cfg.TLS.KeyFile = serviceUpgradeLeaf(t, fixture, dir, "server", nil)
	_, port, err := net.SplitHostPort(startTestApp(t, fixture, cfg).Addr())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTP.Port, err = strconv.Atoi(port); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	etc := filepath.Join(root, "etc", "execution-substrate")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "runtime-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.runtimeCA.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, key := serviceUpgradeLeaf(t, fixture, dir, "es", []*url.URL{mustSPIFFEURL(t, "spiffe://execution.internal/service/execution")})
	es, err := json.Marshal(map[string]any{"dependencies": map[string]any{"execution_governance": map[string]any{
		"base_url": "https://127.0.0.1:" + port, "server_name": "server.execution-governance.internal",
		"client_cert_file": cert, "client_key_file": key, "root_ca_file": caPath, "timeout_seconds": 5}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etc, "es.json"), es, 0o600); err != nil {
		t.Fatal(err)
	}

	read := func(change func(doc map[string]any)) map[string]any {
		t.Helper()
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		change(doc)
		if data, err = json.Marshal(doc); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(etc, "egs.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		script, err := filepath.Abs("../../scripts/internal/remote_alpha_upgrade_service.py")
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("python3", "-I", "-c", serviceUpgradeReadsEGS, script, root, path)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		var seen map[string]any
		if err := json.Unmarshal(out, &seen); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if seen["health"] != "ready" {
			t.Fatalf("the upgrade reads EGS's /health as %v", seen["health"])
		}
		return seen
	}

	model, ok := read(func(map[string]any) {})["trust_model"].(map[string]any)
	if !ok || model["sequence"] != float64(cfg.Publication.UpdateRevision) || model["key_id"] != fixture.keyID {
		t.Fatalf("the upgrade reads this EGS's trust model as %v", model)
	}
	// An egs.json changed since this EGS read it is not what it serves.
	for _, tc := range []struct {
		name   string
		change func(doc map[string]any)
	}{
		{"sequence", func(doc map[string]any) { doc["publication"].(map[string]any)["update_revision"] = 8 }},
		{"revoked_artifacts", func(doc map[string]any) {
			doc["runtime_trust"].(map[string]any)["artifact_policy"].(map[string]any)["revoked_artifacts"] = []any{}
		}},
	} {
		if got := read(tc.change)["trust_model"]; got != "EGS answers /v2/trust-model with another "+tc.name+" than egs.json and the request have" {
			t.Fatalf("%s: the upgrade reads %v", tc.name, got)
		}
	}
}
