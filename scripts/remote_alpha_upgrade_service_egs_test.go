package scripts_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	egscontract "execution-substrate/egs/contract"
)

// The service upgrade moves the box's EGS too: the binary alone. After the
// restart it asks the new EGS for the v2 trust model, which ES needs since ES
// PR #109, so that an EGS that cannot serve it never stays.

const (
	egsReset   = "systemctl reset-failed egs"
	egsRestart = "systemctl restart egs"
)

var (
	boxEGSBuild = stampedBinary("egs", "go1.26.1", agsBoxCommit, "false")
	newEGSBuild = servicePayloadBuild("egs", agsPayloadSettings)
)

// egsBoxConfig is egs.json as the box has it: the example with a signing key
// of its own, one entry in each trust list and a later revision. The key is in
// the secret store by now.
func egsBoxConfig(t *testing.T) []byte {
	t.Helper()
	doc := agsConfigDoc(t, []byte(mustRead(t, repoPath(".examples/config/egs.json"))))
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	doc["signer"] = map[string]any{"algorithm": "ed25519", "key_id": "egs-key-box", "key_name": "egs-signing-1",
		"public_key_hex": hex.EncodeToString(public)}
	doc["runtime_trust"] = map[string]any{
		"signer_policy":   map[string]any{"allowed_signers": []any{" ags-key-2 ", "ags-key-1"}, "revoked_signers": []any{"ags-key-0"}},
		"artifact_policy": map[string]any{"revoked_artifacts": []any{"sha256:" + strings.Repeat("a", 64)}},
	}
	doc["publication"] = map[string]any{"update_revision": 7, "version": "v1"}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

// egsTrustModel is what EGS answers on its v2 route for the box's egs.json:
// the signed object in the contract's own type, with the word NONCE where the
// fake curl puts the request's nonce.
func egsTrustModel(t *testing.T, trust egscontract.RuntimeTrustPolicy, change func(answer, model map[string]any)) string {
	t.Helper()
	data, err := json.Marshal(egscontract.NoncedTrustModel{Format: egscontract.NoncedTrustModelFormat, Nonce: "NONCE",
		RuntimeTrust: trust.Normalized(), Sequence: 7})
	if err != nil {
		t.Fatal(err)
	}
	model := agsConfigDoc(t, data)
	answer := map[string]any{"trust_model": model, "algorithm": "ed25519", "key_id": "egs-key-box", "signature": "c2ln"}
	if change != nil {
		change(answer, model)
	}
	if data, err = json.Marshal(answer); err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func egsBoxTrust() egscontract.RuntimeTrustPolicy {
	return egscontract.RuntimeTrustPolicy{
		SignerPolicy:   egscontract.SignerPolicy{AllowedSigners: []string{"ags-key-1", "ags-key-2"}, RevokedSigners: []string{"ags-key-0"}},
		ArtifactPolicy: egscontract.ArtifactPolicy{RevokedArtifacts: []string{"sha256:" + strings.Repeat("a", 64)}},
	}
}

func newEGSHost(t *testing.T, checker string) *agsHost {
	t.Helper()
	h := newServiceHost(t, "egs", checker, egsBoxConfig(t), boxEGSBuild, newEGSBuild)
	h.useServiceFakes("es")
	h.mark("trust-model", egsTrustModel(t, egsBoxTrust(), nil))
	return h
}

// requireOldEGS requires the box's binary and the config given.
func (h *agsHost) requireOldEGS(config []byte) {
	h.t.Helper()
	if !bytes.Equal(h.read(h.binary()), boxEGSBuild) || !bytes.Equal(h.read(h.config()), config) {
		h.t.Fatalf("the files are not back")
	}
}

func TestEGSUpgradeMovesTheBinaryAlone(t *testing.T) {
	t.Parallel()
	h := newEGSHost(t, buildConfigCheck(t, "egsconfigcheck"))
	oldConfig := h.read(h.config())
	before := h.tree()
	report := h.requireCheck("ready")
	requireSameTree(t, "check", before, h.tree())
	h.requireCalls()
	requireStrings(t, "changes", stringsOf(report["changes"]), []string{
		"/usr/local/lib/execution-substrate/bin/egs: the build of " + agsBoxCommit + " becomes the payload's build of " + agsUpgradeCommit})
	if verdict := report["egsconfigcheck"].(map[string]any)["candidate"].(map[string]any); verdict["output"] != "egs config accepted" {
		t.Fatalf("verdict %v", verdict)
	}
	if len(h.calls("curl egs /v2/")) != 0 {
		t.Fatalf("check asked the EGS that runs for a trust model it may not have")
	}

	report = h.upgrade()
	if !bytes.Equal(h.read(h.binary()), newEGSBuild) || fileMode(t, h.path(h.binary())) != 0o755 || !bytes.Equal(h.read(h.config()), oldConfig) {
		t.Fatalf("apply did not install the binary alone")
	}
	h.requireCalls(egsReset, egsRestart)
	after := report["after"].(map[string]any)
	want := map[string]any{"format": egscontract.NoncedTrustModelFormat, "sequence": float64(7), "key_id": "egs-key-box"}
	if !reflect.DeepEqual(after["trust_model"], want) {
		t.Fatalf("trust model %v, want %v", after["trust_model"], want)
	}
	if !dependentReady(t, report["before"], "es") || !dependentReady(t, after, "es") {
		t.Fatalf("before %v after %v", report["before"], after)
	}
	h.requireCheck("nothing to do")
	dir := h.onlyBackup()
	manifest := h.record(dir, "manifest.json")
	if files := manifest["files"].([]any); len(files) != 2 {
		t.Fatalf("manifest %v", files)
	}
	requireStrings(t, "ready_dependents", stringsOf(manifest["ready_dependents"]), []string{"es"})

	report, stderr, code := h.rollback(dir)
	if code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	h.requireOldEGS(oldConfig)
	h.requireCalls(egsReset, egsRestart, egsReset, egsRestart)
	h.requireCheck("ready")

	// Each request had a nonce of its own, one that EGS accepts, on the route
	// the contract names. The rollback asked for none.
	h.dropBackups()
	h.upgrade()
	var nonces []string
	for _, call := range h.calls("curl egs /v2/") {
		nonce, ok := strings.CutPrefix(call, "curl egs "+egscontract.NoncedTrustModelPath+"?"+egscontract.NoncedTrustModelNonceParameter+"=")
		if !ok || !egscontract.ValidNoncedTrustModelNonce(nonce) {
			t.Fatalf("%q is not a request EGS answers", call)
		}
		nonces = append(nonces, nonce)
	}
	if len(nonces) != 2 || nonces[0] == nonces[1] {
		t.Fatalf("nonces %v, want two that differ", nonces)
	}
}

func TestEGSUpgradeRollsBackAnEGSWithoutTheTrustModelESNeeds(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "egsconfigcheck")
	answer := func(change func(answer, model map[string]any)) func(h *agsHost) {
		return func(h *agsHost) { h.mark("trust-model", egsTrustModel(t, egsBoxTrust(), change)) }
	}
	policy := func(name, list string, value any) func(h *agsHost) {
		return answer(func(_, model map[string]any) {
			model["runtime_trust"].(map[string]any)[name].(map[string]any)[list] = value
		})
	}
	const another = "EGS answers /v2/trust-model with another "
	const than = " than egs.json and the request have"
	const notOne = "EGS answers /v2/trust-model with something that is not a trust model ("
	for _, tc := range []struct {
		name    string
		prepare func(h *agsHost)
		failure string
	}{
		{"no such route", func(h *agsHost) { h.mark("trust-model", "404 page not found"); h.mark("trust-model-code", "404") },
			"EGS does not give ES the trust model of /v2/trust-model (404)"},
		{"a good answer under another status", func(h *agsHost) { h.mark("trust-model-code", "500") },
			"EGS does not give ES the trust model of /v2/trust-model (500)"},
		{"no answer on that route", func(h *agsHost) { h.mark("trust-model-code", "none") },
			"EGS does not give ES the trust model of /v2/trust-model (curl: (52) Empty reply from server)"},
		{"another format", answer(func(_, model map[string]any) { model["format"] = "execution-substrate.egs-trust-model/v3" }), another + "format" + than},
		{"another nonce", answer(func(_, model map[string]any) { model["nonce"] = strings.Repeat("A", 43) }), another + "nonce" + than},
		{"another sequence", answer(func(_, model map[string]any) { model["sequence"] = 6 }), another + "sequence" + than},
		{"another key ID", answer(func(answer, _ map[string]any) { answer["key_id"] = "egs-key-1" }), another + "key_id" + than},
		{"another allowed signer", policy("signer_policy", "allowed_signers", []any{"ags-key-1"}), another + "allowed_signers" + than},
		{"another revoked signer", policy("signer_policy", "revoked_signers", []any{}), another + "revoked_signers" + than},
		{"another revoked artifact", policy("artifact_policy", "revoked_artifacts", nil), another + "revoked_artifacts" + than},
		{"two that differ", answer(func(answer, model map[string]any) { answer["key_id"], model["sequence"] = "x", 1 }), another + "sequence, key_id" + than},
		{"not JSON", func(h *agsHost) { h.mark("trust-model", "ok") }, notOne},
		{"a JSON list", func(h *agsHost) { h.mark("trust-model", "[]") }, notOne},
		{"JSON nested too deeply", func(h *agsHost) { h.mark("trust-model", strings.Repeat("[", 200000)) }, notOne + "RecursionError: "},
		{"an answer without end", func(h *agsHost) { h.mark("trust-model", strings.Repeat(" ", 4<<20)) },
			"EGS does not give ES the trust model of /v2/trust-model (curl printed more than 4194304 bytes)"},
		{"no trust model", answer(func(answer, _ map[string]any) { delete(answer, "trust_model") }), notOne},
		{"a trust model that is a string", answer(func(answer, _ map[string]any) { answer["trust_model"] = "x" }), notOne},
		{"no key ID", answer(func(answer, _ map[string]any) { delete(answer, "key_id") }), notOne},
		{"no lists", answer(func(_, model map[string]any) { delete(model, "runtime_trust") }), notOne},
		{"a list of numbers", policy("signer_policy", "allowed_signers", []any{1}), notOne},
		{"EGS does not answer", func(h *agsHost) { h.mark("unhealthy-egs-after-restart-1", "") },
			"EGS does not run and answer /health as ready after the restart"},
		{"ES is not ready again", func(h *agsHost) { h.mark("unhealthy-es-after-restart-1", "") },
			"ES was ready before and is not now"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newEGSHost(t, checker)
			oldConfig := h.read(h.config())
			tc.prepare(h)
			report, stderr, code := h.apply()
			if code != 1 || report["result"] != "rolled_back" || !strings.HasPrefix(fmt.Sprint(report["failure"]), tc.failure) {
				t.Fatalf("apply: exit %d result %v failure %v\nstderr %s", code, report["result"], report["failure"], stderr)
			}
			h.requireOldEGS(oldConfig)
			h.requireCalls(egsReset, egsRestart, egsReset, egsRestart)
		})
	}
}

// Lists that egs.json leaves out or sets to null are empty to EGS, and its
// key ID may have spaces around it.
func TestEGSUpgradeReadsTheTrustListsAsEGSDoes(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "egsconfigcheck")
	for name, change := range map[string]func(doc map[string]any){
		"no runtime_trust":    func(doc map[string]any) { delete(doc, "runtime_trust") },
		"null runtime_trust":  func(doc map[string]any) { doc["runtime_trust"] = nil },
		"empty runtime_trust": func(doc map[string]any) { doc["runtime_trust"] = map[string]any{} },
		"null policies": func(doc map[string]any) {
			doc["runtime_trust"] = map[string]any{"signer_policy": nil, "artifact_policy": nil}
		},
		"null lists": func(doc map[string]any) {
			doc["runtime_trust"] = map[string]any{"signer_policy": map[string]any{"allowed_signers": nil, "revoked_signers": nil},
				"artifact_policy": map[string]any{"revoked_artifacts": nil}}
		},
		"a padded key ID": func(doc map[string]any) {
			delete(doc, "runtime_trust")
			doc["signer"].(map[string]any)["key_id"] = " egs-key-box "
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newEGSHost(t, checker)
			doc := agsConfigDoc(t, h.read(h.config()))
			change(doc)
			data, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			h.write(h.config(), data, 0o640)
			h.mark("trust-model", egsTrustModel(t, egscontract.RuntimeTrustPolicy{}, nil))
			h.upgrade()
		})
	}
}

// ES may be down because this EGS is too old for it, and must not keep the
// EGS it needs from being installed.
func TestEGSUpgradeDoesNotRequireAnESThatWasNotReady(t *testing.T) {
	t.Parallel()
	h := newEGSHost(t, buildConfigCheck(t, "egsconfigcheck"))
	h.mark("inactive-es", "")
	report := h.upgrade()
	if dependentReady(t, report["before"], "es") || dependentReady(t, report["after"], "es") {
		t.Fatalf("before %v after %v", report["before"], report["after"])
	}
}

// EGS has no allowlist, runtime folder or drop-in: whatever a host has at
// those places is not this service's.
func TestEGSUpgradeLeavesARSsPlacesAlone(t *testing.T) {
	t.Parallel()
	h := newEGSHost(t, buildConfigCheck(t, "egsconfigcheck"))
	h.write("run/ars", []byte("x"), 0o666)
	h.upgrade()
	if h.there("etc/systemd") {
		t.Fatalf("the EGS upgrade made a unit folder")
	}
	for _, call := range h.calls("systemctl show") {
		if strings.Contains(call, "RuntimeDirectory") || strings.Contains(call, "NeedDaemonReload") {
			t.Fatalf("the EGS upgrade asked systemd %q", call)
		}
	}
}

// An egs.json from before EGS signed through the secret store has the private
// key in it. The new EGS would not start with it, so the binary stays, and the
// answer does not repeat the key.
func TestEGSUpgradeRefusesAConfigWithThePrivateKey(t *testing.T) {
	t.Parallel()
	h := newEGSHost(t, buildConfigCheck(t, "egsconfigcheck"))
	h.seedHex = strings.Repeat("5a", 32)
	doc := agsConfigDoc(t, h.read(h.config()))
	delete(doc, "secret_store")
	signer := doc["signer"].(map[string]any)
	delete(signer, "key_name")
	signer["private_key_hex"] = h.seedHex
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	h.write(h.config(), data, 0o640)
	report, stderr, code := h.check()
	if code != 1 {
		t.Fatalf("check: exit %d\n%s", code, stderr)
	}
	requireProblem(t, report, "EGS at the payload's commit would refuse")
	h.noKey("check's error output", stderr)
	h.noKey("check's report", fmt.Sprint(report))
	if _, stderr, code = h.run("apply", "--payload", h.payload, "--commit", agsUpgradeCommit); code != 1 {
		t.Fatalf("apply: exit %d\n%s", code, stderr)
	}
	h.noKey("apply's error output", stderr)
	h.requireOldEGS(data)
}

func TestEGSUpgradeAfterAKill(t *testing.T) {
	t.Parallel()
	h := newEGSHost(t, buildConfigCheck(t, "egsconfigcheck"))
	oldConfig := h.read(h.config())
	h.env = append(h.env, "SERVICE_UPGRADE_TEST_KILL_AT=write-summary.json")
	if _, _, code := h.run("apply", "--payload", h.payload, "--commit", agsUpgradeCommit); code != -1 && code != 137 {
		t.Fatalf("apply was not killed: exit %d", code)
	}
	h.env = h.env[:len(h.env)-1]
	report, _, code := h.check()
	if code != 1 {
		t.Fatalf("check after a kill: exit %d", code)
	}
	requireProblem(t, report, "an upgrade did not finish")
	if result, stderr, code := h.rollback(h.onlyBackup()); code != 0 || result["result"] != "rolled_back" {
		t.Fatalf("rollback: exit %d result %v\n%s", code, result["result"], stderr)
	}
	h.requireOldEGS(oldConfig)
	h.requireCheck("ready")
}

// Every command names one service of the three, and a backup of one is not
// another's.
func TestServiceUpgradeNamesOneService(t *testing.T) {
	t.Parallel()
	h := newEGSHost(t, buildConfigCheck(t, "egsconfigcheck"))
	for _, service := range []string{"es", "nomad", "EGS", ""} {
		h.service = service
		stdout, stderr, code := h.run("check", "--payload", h.payload, "--commit", agsUpgradeCommit)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "invalid choice: '"+service+"'") {
			t.Fatalf("--service %q: exit %d\n%s%s", service, code, stdout, stderr)
		}
	}
	h.service = "egs"
	// None is not AGS, the one service the tool knew at first.
	cmd := exec.Command("python3", "-I", "-B", repoPath(upgradeServicePython), "check", "--payload", h.payload, "--commit", agsUpgradeCommit)
	cmd.Dir = h.state
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "the following arguments are required: --service") {
		t.Fatalf("without --service: %v\n%s", err, out)
	}
	h.upgrade()
	dir := h.onlyBackup()
	h.service = "ags"
	if err := os.MkdirAll(h.path(h.backupRoot()), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := h.run("rollback", "--backup-dir", dir); code != 1 ||
		!strings.Contains(stderr, "is not a folder directly under /var/backups/execution-substrate-ags-upgrade") {
		t.Fatalf("AGS's rollback of EGS's backup: exit %d\n%s", code, stderr)
	}
}

// The upgrade asks ARS and EGS as es.json has ES ask them, with ES's
// certificate for each, and refuses an es.json that does not say how or that
// another account could change.
func TestServiceUpgradeAsksARSAndEGSAsESDoes(t *testing.T) {
	t.Parallel()
	const esJSON = "/etc/execution-substrate/es.json"
	arsChecker, egsChecker := buildConfigCheck(t, "arsconfigcheck"), buildConfigCheck(t, "egsconfigcheck")
	setting := func(key string, value any) func(h *agsHost) {
		return func(h *agsHost) {
			h.editES(func(doc map[string]any) {
				settings := doc["dependencies"].(map[string]any)[serviceDependencies[h.service]].(map[string]any)
				if settings[key] = value; value == nil {
					delete(settings, key)
				}
			})
		}
	}
	write := func(data string) func(h *agsHost) {
		return func(h *agsHost) { h.write(esJSON, []byte(data), 0o640) }
	}
	const noServerName, noCA = "es.json's dependencies.%s has no server_name that is a host name", "es.json's dependencies.%s has no root_ca_file with an absolute path"
	for _, tc := range []struct {
		name    string
		prepare func(h *agsHost)
		problem string // %s is the service's name in es.json
	}{
		{"es.json is not JSON", write("{"), esJSON + " is not JSON: "},
		{"es.json is nested too deeply", write(strings.Repeat("[", 200000) + strings.Repeat("]", 200000)), esJSON + " is not JSON: "},
		{"es.json is not an object", write("[]"), esJSON + " is not a JSON object"},
		{"es.json has no dependencies", write("{}"), "es.json has no dependencies.%s, which says how ES asks "},
		{"the dependencies are a list", write(`{"dependencies": []}`), "es.json has no dependencies.%s, which says how ES asks "},
		{"the dependencies are a list with an entry", write(`{"dependencies": ["artifact_registry"]}`), "es.json has no dependencies.%s, which says how ES asks "},
		{"the dependency is a string", func(h *agsHost) {
			h.editES(func(doc map[string]any) {
				doc["dependencies"].(map[string]any)[serviceDependencies[h.service]] = "https://10.0.0.5:8442"
			})
		}, "es.json has no dependencies.%s, which says how ES asks "},
		{"no such dependency", func(h *agsHost) {
			h.editES(func(doc map[string]any) { delete(doc["dependencies"].(map[string]any), serviceDependencies[h.service]) })
		}, "es.json has no dependencies.%s, which says how ES asks "},
		{"no CA", setting("root_ca_file", nil), noCA},
		{"an empty CA", setting("root_ca_file", ""), noCA},
		{"a relative CA", setting("root_ca_file", "tls/ca.pem"), noCA},
		{"no certificate", setting("client_cert_file", nil), "es.json's dependencies.%s has no client_cert_file with an absolute path"},
		{"no key", setting("client_key_file", 7), "es.json's dependencies.%s has no client_key_file with an absolute path"},
		{"no server name", setting("server_name", nil), noServerName},
		{"an empty server name", setting("server_name", ""), noServerName},
		{"a server name with a path", setting("server_name", "server.internal/x"), noServerName},
		{"a server name with a port", setting("server_name", "server.internal:1"), noServerName},
		{"a server name with an underscore", setting("server_name", "server_a.internal"), noServerName},
		{"a server name that starts as an option", setting("server_name", "-server.internal"), noServerName},
		{"a server name that ends with a line", setting("server_name", "server.internal\n"), noServerName},
	} {
		for service := range serviceDependencies {
			t.Run(service+": "+tc.name, func(t *testing.T) {
				t.Parallel()
				h := newARSOrEGSHost(t, service, arsChecker, egsChecker)
				tc.prepare(h)
				report, _, code := h.check()
				problem := strings.ReplaceAll(tc.problem, "%s", serviceDependencies[service])
				want := []string{problem, strings.ToUpper(service) + " must run and answer /health as ready before the upgrade"}
				problems := problemsOf(report)
				if code != 1 || len(problems) != 2 || !strings.HasPrefix(problems[0], want[0]) || problems[1] != want[1] {
					t.Fatalf("check: exit %d problems %q, want %q", code, problems, want)
				}
			})
		}
	}
	for service, dependency := range serviceDependencies {
		// The fake services take one caller each, so each setting reaches curl.
		for key, value := range map[string]string{"root_ca_file": "/etc/x/other.pem", "client_cert_file": "/etc/x/other.pem",
			"client_key_file": "/etc/x/other.pem", "server_name": "other.internal"} {
			t.Run(service+": another "+key, func(t *testing.T) {
				t.Parallel()
				h := newARSOrEGSHost(t, service, arsChecker, egsChecker)
				setting(key, value)(h)
				report, _, code := h.check()
				if code != 1 || !strings.Contains(fmt.Sprint(report["before"]), "refuses this caller: ") {
					t.Fatalf("check with dependencies.%s.%s changed: exit %d, before %v", dependency, key, code, report["before"])
				}
			})
		}
		for _, name := range []string{"a", "Server-1.Example.internal"} {
			t.Run(service+": the server name "+name, func(t *testing.T) {
				t.Parallel()
				h := newARSOrEGSHost(t, service, arsChecker, egsChecker)
				setting("server_name", name)(h)
				report, _, code := h.check()
				if code != 1 || !strings.Contains(fmt.Sprint(report["before"]), "refuses this caller: "+name+" ") {
					t.Fatalf("check: exit %d, before %v", code, report["before"])
				}
			})
		}
		// Both files say which certificates root's curl reads. The operator's
		// is what the services that ask ARS and EGS are asked with, so without
		// it the upgrade would take each for one that was not ready before.
		for _, file := range []string{esJSON, "/etc/execution-substrate/healthcheck.env"} {
			const notRoots = "%s is not a file root owns with one link that neither its group nor others can write"
			for name, tc := range map[string]struct {
				prepare func(h *agsHost)
				problem string // %s is the file
			}{
				"its group can write": {func(h *agsHost) { h.write(file, h.read(file), 0o660) }, notRoots},
				"others can write":    {func(h *agsHost) { h.write(file, h.read(file), 0o642) }, notRoots},
				"has a second name":   {func(h *agsHost) { mustLink(t, h.path(file), h.path("etc/second-name")) }, notRoots},
				"is missing":          {func(h *agsHost) { moveAway(t, h.path(file)) }, "cannot open %s: No such file or directory"},
				"is a symbolic link":  {func(h *agsHost) { moveBehindLink(t, h.path(file)) }, "%s is a symbolic link"},
				"is not root's": {func(h *agsHost) {
					h.env = append(h.env, fmt.Sprintf("SERVICE_UPGRADE_TEST_ROOT_UID=%d", os.Getuid()+1))
				}, notRoots},
				"is there and correct": {func(h *agsHost) {}, ""},
			} {
				t.Run(service+": "+filepath.Base(file)+" "+name, func(t *testing.T) {
					t.Parallel()
					h := newARSOrEGSHost(t, service, arsChecker, egsChecker)
					tc.prepare(h)
					report, _, code := h.check()
					problems := problemsOf(report)
					if tc.problem == "" {
						if code != 0 || len(problems) != 0 {
							t.Fatalf("check: exit %d problems %q", code, problems)
						}
						return
					}
					if want := strings.ReplaceAll(tc.problem, "%s", file); code != 1 || !slices.Contains(problems, want) {
						t.Fatalf("check: exit %d problems %q, want %q", code, problems, want)
					}
				})
			}
		}
	}
	// AGS is asked by the operator and needs no es.json: its hosts here have
	// none (newAGSHost).
}

// No code of a payload runs as root: an ars or egs account that is root is
// refused before the payload's config checker runs.
func TestServiceUpgradeRunsNoCheckerAsRoot(t *testing.T) {
	t.Parallel()
	for service := range serviceDependencies {
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			marker := filepath.Join(t.TempDir(), "checker-ran")
			fake := filepath.Join(t.TempDir(), service+"configcheck")
			if err := os.WriteFile(fake, []byte("#!/bin/sh\ntouch '"+marker+"'\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			h := newARSOrEGSHost(t, service, fake, fake)
			h.env = append(h.env, "SERVICE_UPGRADE_TEST_UID_"+strings.ToUpper(service)+"=0")
			report, _, code := h.check()
			if code != 1 {
				t.Fatalf("check: exit %d", code)
			}
			requireProblem(t, report, "the payload's "+service+"configcheck could not judge "+service+".json: the account "+service+" is root")
			if _, err := os.Lstat(marker); !os.IsNotExist(err) {
				t.Fatalf("the payload's checker ran (%v)", err)
			}
		})
	}
}

func newARSOrEGSHost(t *testing.T, service, arsChecker, egsChecker string) *agsHost {
	t.Helper()
	if service == "ars" {
		return newARSHost(t, arsChecker)
	}
	return newEGSHost(t, egsChecker)
}

// newHostOf makes the host of the service named, with checker as the
// payload's config checker.
func newHostOf(t *testing.T, service, checker string) *agsHost {
	t.Helper()
	if service == "ags" {
		return newAGSHost(t, checker)
	}
	return newARSOrEGSHost(t, service, checker, checker)
}

func mustLink(t *testing.T, path, other string) {
	t.Helper()
	if err := os.Link(path, other); err != nil {
		t.Fatal(err)
	}
}

func moveAway(t *testing.T, path string) {
	t.Helper()
	if err := os.Rename(path, path+".elsewhere"); err != nil {
		t.Fatal(err)
	}
}

// moveBehindLink puts the file elsewhere and a symbolic link in its place.
func moveBehindLink(t *testing.T, path string) {
	t.Helper()
	moveAway(t, path)
	if err := os.Symlink(path+".elsewhere", path); err != nil {
		t.Fatal(err)
	}
}

// An upgrade or rollback of ARS or EGS excludes the user identity helper and
// the others that take that lock, as AGS's does
// (TestAGSUpgradeTakesTheUserIdentityLock), from before its first read.
func TestServiceUpgradeTakesTheUserIdentityLock(t *testing.T) {
	t.Parallel()
	for service := range serviceDependencies {
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			h := newHostOf(t, service, buildConfigCheck(t, service+"configcheck"))
			h.upgrade()
			dir := h.onlyBackup()
			runs := [][]string{
				{"apply", "--payload", h.payload, "--commit", agsUpgradeCommit},
				{"rollback", "--backup-dir", dir},
			}
			release := holdLock(t, h.path(agsUpgradeLock), syscall.LOCK_SH)
			before := h.tree()
			for _, args := range runs {
				stdout, stderr, code := h.run(args...)
				if code != 1 || stdout != "" || !strings.Contains(stderr, "holds /"+agsUpgradeLock+"; nothing was changed.") {
					t.Fatalf("%s: exit %d\nstdout %s\nstderr %s", args[0], code, stdout, stderr)
				}
			}
			requireSameTree(t, "refused runs", before, h.tree())
			release()

			for _, args := range runs {
				resume := h.pausedRun("user-identity-locked", args...)
				f, err := os.Open(h.path(agsUpgradeLock))
				if err != nil {
					t.Fatal(err)
				}
				if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != syscall.EWOULDBLOCK {
					t.Fatalf("%s does not hold the lock: %v", args[0], err)
				}
				f.Close()
				if out, code := resume(); code != 0 {
					t.Fatalf("%s: exit %d\n%s", args[0], code, out)
				}
			}
		})
	}
}

// Each service has places, schemas and names of its own, those the contract
// gives: a run for one never touches another's backups or temporary files.
func TestServiceUpgradeKeepsTheServicesApart(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("python3", "-I", "-c", `
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
names = ("schema", "backup_schema", "payload_schema", "backup_root", "temp_mark", "check_prefix", "binary", "package", "config", "checker", "drop_in", "files_text", "dependents", "older_can_refuse_config")
upgrade.group_id = lambda name: 0
def written(name):
    upgrade.choose_service(name)
    return [path for path, _, _, _ in upgrade.host_files()]
print(json.dumps([[key, service.label] + [getattr(service, name) for name in names] + [written(key)] for key, service in upgrade.SERVICES.items()]))
`, repoPath("scripts/internal/remote_alpha_upgrade_service.py"))
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got [][]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var want [][]any
	for _, name := range []string{"ars", "ags", "egs"} {
		var dropIn any
		files := "the binary and " + name + ".json"
		// All that apply writes and a rollback puts back. es.json is never one of
		// them: the ES upgrade has rules of its own for an es.json it restores.
		written := []any{"/usr/local/lib/execution-substrate/bin/" + name, "/etc/execution-substrate/" + name + ".json"}
		// The services that ask it, and so must be ready again after its restart.
		dependents := map[string][]any{"ars": {"ags", "es"}, "ags": {}, "egs": {"es"}}[name]
		if name == "ars" {
			dropIn = "/etc/systemd/system/ars.service.d/20-runtime-directory.conf"
			files = "the binary, ars.json and 20-runtime-directory.conf"
			written = append(written, dropIn)
		}
		want = append(want, []any{name, strings.ToUpper(name),
			"execution-substrate.remote-alpha." + name + "-upgrade.v1",
			"execution-substrate.remote-alpha." + name + "-upgrade-backup.v1",
			"execution-substrate.remote-alpha." + name + "-upgrade-payload.v1",
			"/var/backups/execution-substrate-" + name + "-upgrade",
			"." + name + "-upgrade.",
			"execution-substrate-" + name + "-upgrade-check.",
			"/usr/local/lib/execution-substrate/bin/" + name,
			"execution-substrate/cmd/" + name,
			"/etc/execution-substrate/" + name + ".json",
			name + "configcheck", dropIn, files, dependents, name == "ags", written})
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the services:\n%v\nwant\n%v", got, want)
	}
}
