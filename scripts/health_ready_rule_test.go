package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// ES, AGS, ARS and EGS answer /health with HTTP 200 also while they are not
// ready (handleHealth in each service's api/server.go). A box tool that
// judges a service by its /health answer therefore needs the answer to be
// ready: HTTP 200 with "status": "healthy" and "ready": true, the rule ES
// applies to a dependency's /health itself (checkReady in
// es/admission/service.go). healthNotReadyAnswers are 200 answers that are
// not ready; every tool below must refuse each of them.
var healthNotReadyAnswers = []struct{ name, body string }{
	{"as ES writes it before it has started", esHealthBody(false)},
	{"unhealthy and not ready", `{"status":"unhealthy","ready":false}`},
	{"healthy but not ready", `{"status":"healthy","ready":false}`},
	{"ready but unhealthy", `{"status":"unhealthy","ready":true}`},
	{"without ready", `{"status":"healthy"}`},
	{"without status", `{"ready":true}`},
	{"ready as a string", `{"status":"healthy","ready":"true"}`},
	{"ready as a number", `{"status":"healthy","ready":1}`},
	{"ready as null", `{"status":"healthy","ready":null}`},
	{"status in capitals", `{"status":"Healthy","ready":true}`},
	{"status with a space", `{"status":"healthy ","ready":true}`},
	{"status as a list", `{"status":["healthy"],"ready":true}`},
	{"not JSON", `ok`},
	{"a JSON list", `[{"status":"healthy","ready":true}]`},
	{"JSON null", `null`},
	{"empty", ``},
}

// esHealthBody is ES's /health answer as handleHealth in es/api/server.go
// writes it (HealthResponse in es/api/types.go), ready or not yet started,
// without the newline json.Encoder ends it with.
// A scripts test reaches ES only through its contract, app or config
// package (service_layout_test.go), so the answer is written out here.
func esHealthBody(ready bool) string {
	if ready {
		return `{"status":"healthy","ready":true,"service":"execution-substrate","additional_properties":{"dependencies":{"artifact_registry":"healthy"},"readiness":{"server_started":"started","trust_model":"loaded"}}}`
	}
	return `{"status":"unhealthy","ready":false,"service":"execution-substrate","additional_properties":{"dependencies":{"artifact_registry":"healthy"},"readiness":{"server_started":"not_started","trust_model":"loaded"}}}`
}

// indentedJSON is body over several lines: a ready answer is ready however
// its JSON is laid out, so a tool must find the status after the body's last
// newline, not its first.
func indentedJSON(t *testing.T, body string) string {
	t.Helper()
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(body), "", "  "); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// healthRecords are answers to /health with what each Python tool must
// record for them: the HTTP status when it is not 200, whatever the body
// says; and for a 200 that is not ready, the answer, compact with sorted
// keys, cut at 400 characters.
var healthRecords = func() []struct{ name, code, body, record string } {
	long := strings.Repeat("x", 500)
	compact := `{"ready":false,"service":"` + long + `","status":"unhealthy"}`
	return []struct{ name, code, body, record string }{
		{"503 with a ready body", "503", `{"status":"healthy","ready":true}`, "503"},
		{"500 with a ready body", "500", `{"status":"healthy","ready":true}`, "500"},
		{"200 not ready", "200", `{"status":"unhealthy", "ready":false}`, `200, not ready: {"ready":false,"status":"unhealthy"}`},
		{"200 not JSON", "200", `ok`, "200, not ready: the answer is not a JSON object"},
		{"200 not ready, longer than 400 characters", "200", `{"status":"unhealthy","ready":false,"service":"` + long + `"}`, "200, not ready: " + compact[:400]},
	}
}()

// The ES upgrade's check passes ES's ready answer laid out over several lines, and
// refuses, naming what ES answered, every 200 that is not ready.
func TestRemoteAlphaUpgradeESCheckRequiresAReadyHealthAnswer(t *testing.T) {
	t.Parallel()

	helper := buildESConfigCheck(t)
	const url = "https://127.0.0.1:8445/health"

	h := newUpgradeHost(t, helper)
	h.mark("es-health-body", indentedJSON(t, esHealthBody(true)))
	report, stderr, code := h.check()
	if health, _ := report["health"].(map[string]any); code != 0 || health[url] != "ready" {
		t.Fatalf("ES's ready answer over several lines: check exited %d, health %v\n%s", code, report["health"], stderr)
	}

	for _, answer := range healthNotReadyAnswers {
		answer := answer
		t.Run(answer.name, func(t *testing.T) {
			t.Parallel()
			h := newUpgradeHost(t, helper)
			h.mark("es-health-body", answer.body)
			report, stderr, code := h.check()
			if code != 1 || !strings.Contains(stderr, "blocker(s); nothing was changed") {
				t.Fatalf("check exited %d: %s", code, stderr)
			}
			found := false
			for _, b := range report["blockers"].([]any) {
				blocker := b.(map[string]any)
				if blocker["scope"] == "health" && strings.Contains(blocker["summary"].(string), "do not both answer ready") {
					found = true
				}
			}
			if !found {
				t.Fatalf("no health blocker in %v", report["blockers"])
			}
			health, _ := report["health"].(map[string]any)
			if seen, _ := health[url].(string); !strings.HasPrefix(seen, "200, not ready: ") {
				t.Fatalf("health records %q for %s", seen, url)
			}
		})
	}
	for _, answer := range healthRecords {
		answer := answer
		t.Run("records/"+answer.name, func(t *testing.T) {
			t.Parallel()
			h := newUpgradeHost(t, helper)
			h.mark("es-health-code", answer.code)
			h.mark("es-health-body", answer.body)
			report, stderr, code := h.check()
			health, _ := report["health"].(map[string]any)
			if code != 1 || health[url] != answer.record {
				t.Fatalf("check exited %d, health records %q for %s, want %q\n%s", code, health[url], url, answer.record, stderr)
			}
		})
	}
}

// The signing key rotation's check passes ES's ready answer laid out over several lines,
// and refuses every 200 from ES's or AGS's /health that is not ready.
func TestSigningKeyRotationCheckRequiresAReadyHealthAnswer(t *testing.T) {
	// Not parallel: newRotationHost picks loopback ports by opening and closing a listener and starts stand-in listeners.
	h := newRotationHost(t)
	h.markWith("health-body-8445", indentedJSON(t, esHealthBody(true)))
	stdout, stderr, code := h.run("check")
	if report := h.report(stdout, stderr, code); code != 0 {
		t.Fatalf("ES's ready answer over several lines: check exited %d, problems %v\n%s", code, report["problems"], stderr)
	}

	for _, port := range []string{"8445", "8444"} {
		for _, answer := range healthNotReadyAnswers {
			t.Run(port+"/"+answer.name, func(t *testing.T) {
				h := newRotationHost(t)
				h.markWith("health-body-"+port, answer.body)
				stdout, stderr, code := h.run("check")
				report := h.report(stdout, stderr, code)
				if code != 1 || !strings.Contains(fmt.Sprint(report["problems"]), "/health answer ready and ES's contract 200, before the rotation") {
					t.Fatalf("check exited %d, problems %v\n%s", code, report["problems"], stderr)
				}
				before, _ := report["before"].(map[string]any)
				health, _ := before["health"].(map[string]any)
				seen, _ := health["https://127.0.0.1:"+port+"/health"].(string)
				if !strings.HasPrefix(seen, "200, not ready: ") {
					t.Fatalf("health records %q for port %s: %v", seen, port, health)
				}
			})
		}
	}
	for _, answer := range healthRecords {
		t.Run("records/"+answer.name, func(t *testing.T) {
			h := newRotationHost(t)
			h.markWith("health-code-8445", answer.code)
			h.markWith("health-body-8445", answer.body)
			stdout, stderr, code := h.run("check")
			report := h.report(stdout, stderr, code)
			before, _ := report["before"].(map[string]any)
			health, _ := before["health"].(map[string]any)
			if code != 1 || health["https://127.0.0.1:8445/health"] != answer.record {
				t.Fatalf("check exited %d, health %v, want %q for ES\n%s", code, health, answer.record, stderr)
			}
		})
	}
}

// contractCodes are answers of ES's contract other than 200, given while
// ES's and AGS's /health answer ready: each tool must refuse each of them
// and record it. ES's contract is judged by HTTP 200 alone, not by the
// ready rule, so a 2xx other than 200 is refused too.
var contractCodes = []string{"503", "404", "204"}

const esContractURL = "https://127.0.0.1:8445/v1/executions:contract"

// The ES upgrade's check refuses when ES's contract alone does not answer
// 200, and records what it answered.
func TestRemoteAlphaUpgradeESCheckRequiresTheContractToAnswer200(t *testing.T) {
	t.Parallel()

	helper := buildESConfigCheck(t)
	for _, answer := range contractCodes {
		answer := answer
		t.Run(answer, func(t *testing.T) {
			t.Parallel()
			h := newUpgradeHost(t, helper)
			h.mark("es-contract-code", answer)
			report, stderr, code := h.check()
			found := false
			for _, b := range report["blockers"].([]any) {
				blocker := b.(map[string]any)
				if blocker["scope"] == "health" && strings.Contains(blocker["summary"].(string), "ES's contract does not answer 200") {
					found = true
				}
			}
			health, _ := report["health"].(map[string]any)
			want := map[string]any{"https://127.0.0.1:8445/health": "ready", esContractURL: answer, "https://127.0.0.1:8444/health": "ready"}
			if code != 1 || !found || !reflect.DeepEqual(health, want) {
				t.Fatalf("check exited %d, health %v (want %v), blockers %v\n%s", code, health, want, report["blockers"], stderr)
			}
		})
	}
}

// The signing key rotation's check refuses when ES's contract alone does
// not answer 200, and records what it answered.
func TestSigningKeyRotationCheckRequiresTheContractToAnswer200(t *testing.T) {
	// Not parallel: newRotationHost picks loopback ports by opening and closing a listener and starts stand-in listeners.
	for _, answer := range contractCodes {
		t.Run(answer, func(t *testing.T) {
			h := newRotationHost(t)
			h.markWith("contract-code", answer)
			stdout, stderr, code := h.run("check")
			report := h.report(stdout, stderr, code)
			before, _ := report["before"].(map[string]any)
			health, _ := before["health"].(map[string]any)
			want := map[string]any{"https://127.0.0.1:8445/health": "ready", esContractURL: answer, "https://127.0.0.1:8444/health": "ready"}
			if code != 1 || !strings.Contains(fmt.Sprint(report["problems"]), "ES's contract 200, before the rotation") || !reflect.DeepEqual(health, want) {
				t.Fatalf("check exited %d, health %v (want %v), problems %v\n%s", code, health, want, report["problems"], stderr)
			}
		})
	}
}

// The service upgrade's check passes a ready answer with AGS's fields, and
// refuses every 200 that is not ready.
func TestAGSUpgradeCheckRequiresAReadyHealthAnswer(t *testing.T) {
	t.Parallel()

	checker := buildConfigCheck(t, "agsconfigcheck")
	h := newAGSHost(t, checker)
	h.mark("health-body", indentedJSON(t, `{"additional_properties":{"dependencies":{"artifact_registry":"healthy"},"readiness":{"server_started":"started","signer":"initialized"}},"ready":true,"service":"artifact-governance","status":"healthy"}`))
	report, stderr, code := h.check()
	if code != 0 {
		t.Fatalf("ready answer with AGS's fields: check exited %d, problems %v\n%s", code, problemsOf(report), stderr)
	}

	for _, answer := range healthNotReadyAnswers {
		answer := answer
		t.Run(answer.name, func(t *testing.T) {
			t.Parallel()
			h := newAGSHost(t, checker)
			h.mark("health-body", answer.body)
			report, _, code := h.check()
			if code != 1 {
				t.Fatalf("check exited %d", code)
			}
			requireProblem(t, report, "AGS must run and answer /health as ready before the upgrade")
			before, _ := report["before"].(map[string]any)
			health, _ := before["health"].(map[string]any)
			if len(health) != 1 {
				t.Fatalf("health %v", health)
			}
			for url, seen := range health {
				if s, _ := seen.(string); !strings.HasPrefix(s, "200, not ready: ") {
					t.Fatalf("health records %q for %s", s, url)
				}
			}
		})
	}
	for _, answer := range healthRecords {
		answer := answer
		t.Run("records/"+answer.name, func(t *testing.T) {
			t.Parallel()
			h := newAGSHost(t, checker)
			h.mark("health-code", answer.code)
			h.mark("health-body", answer.body)
			report, stderr, code := h.check()
			before, _ := report["before"].(map[string]any)
			health, _ := before["health"].(map[string]any)
			if len(health) != 1 {
				t.Fatalf("health %v", health)
			}
			for url, seen := range health {
				if code != 1 || seen != answer.record {
					t.Fatalf("check exited %d, health records %q for %s, want %q\n%s", code, seen, url, answer.record, stderr)
				}
			}
		})
	}
}

// operatorHealthcheckTLSProbe is what the operator healthcheck certificate
// status records for one probe: its status and its error.
type operatorHealthcheckTLSProbe struct{ status, error string }

// runOperatorHealthcheckTLSStatusProbes runs the operator healthcheck
// certificate status against a curl stand-in that answers ES's /health with
// healthStatus and body, and ES's contract with contractStatus and "{}". The
// stand-in writes the answer to the file of --output and prints the format
// of --write-out with %{http_code} replaced, as curl does, and fails a
// status of 400 or more as --fail-with-body does; without --output or
// --write-out it exits 98, so the tool must read the status curl reports.
// It returns the overall status of the probes and each probe by its label.
func runOperatorHealthcheckTLSStatusProbes(t *testing.T, body string, healthStatus, contractStatus int) (string, map[string]operatorHealthcheckTLSProbe) {
	t.Helper()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false, "spiffe://execution.internal/operator/local")
	bodyPath := filepath.Join(fixture.root, "health-body")
	writeFile(t, bodyPath, []byte(body), 0o644)
	writeFile(t, filepath.Join(fixture.localBin, "curl"), []byte(fmt.Sprintf(`#!/usr/bin/env bash
set -u
echo "curl $*" >> %q
out="" format="" fail="" url=""
while [ $# -gt 0 ]; do
  case "$1" in
    --silent|--show-error) shift ;;
    --fail-with-body) fail=1; shift ;;
    --cacert|--cert|--key) shift 2 ;;
    --output) out=$2; shift 2 ;;
    --write-out) format=$2; shift 2 ;;
    -*) echo "fake curl: refuses argument $1" >&2; exit 100 ;;
    *) url=$1; shift ;;
  esac
done
case "$url" in
  https://127.0.0.1:9443/health) status=%d; answer=%q ;;
  https://127.0.0.1:9443/v1/executions:contract) status=%d; answer=/dev/null ;;
  *) echo "fake curl: unexpected $url" >&2; exit 2 ;;
esac
if [ -z "$out" ] || [ -z "$format" ]; then
  echo "fake curl: the tool must name --output and --write-out" >&2
  exit 98
fi
if [ "$answer" = /dev/null ]; then printf '{}' > "$out"; else cat "$answer" > "$out"; fi
printf '%%s' "${format//%%\{http_code\}/$status}"
if [ -n "$fail" ] && [ "$status" -ge 400 ]; then
  echo "curl: (22) The requested URL returned error: $status" >&2
  exit 22
fi
`, fixture.curlLog, healthStatus, bodyPath, contractStatus)), 0o755)
	env := fixture.helperEnv("PATH=" + fixture.localBin + string(os.PathListSeparator) + os.Getenv("PATH"))
	output, err := runRemoteAlphaOperatorHealthcheckTLSRenew(t, env, "--status", "--summary-path", fixture.summary)
	if err != nil {
		t.Fatalf("status: %v\n%s", err, output)
	}
	summary := readJSONMap(t, fixture.summary)
	assertJSONPathEquals(t, summary, "result.status", "pass")
	probes := summary["probes"].(map[string]any)
	items := map[string]operatorHealthcheckTLSProbe{}
	for _, raw := range probes["items"].([]any) {
		item := raw.(map[string]any)
		assertJSONProbeUsesRenewedOperatorIdentity(t, item)
		errorText, _ := item["error"].(string)
		items[fmt.Sprint(item["label"])] = operatorHealthcheckTLSProbe{fmt.Sprint(item["status"]), errorText}
	}
	if calls := strings.Count(readIfExists(fixture.curlLog), "\n"); calls != 2 {
		t.Fatalf("%d probes, want 2:\n%s", calls, readIfExists(fixture.curlLog))
	}
	if raw, _ := os.ReadFile(fixture.summary); len(body) > 40 && strings.Contains(string(raw), body) {
		t.Fatalf("the summary records ES's answer")
	}
	return fmt.Sprint(probes["status"]), items
}

// The operator healthcheck certificate status probes ES's /health and
// contract with the operator certificate. Its /health probe passes only a
// ready answer; ES's answer itself is not recorded.
func TestRemoteAlphaOperatorHealthcheckTLSStatusProbeRequiresAReadyHealthAnswer(t *testing.T) {
	t.Parallel()

	passed := operatorHealthcheckTLSProbe{"pass", ""}
	for name, body := range map[string]string{
		"as ES writes it":             esHealthBody(true),
		"laid out over several lines": indentedJSON(t, esHealthBody(true)),
	} {
		overall, items := runOperatorHealthcheckTLSStatusProbes(t, body, 200, 200)
		if overall != "pass" || items["health"] != passed || items["contract"] != passed {
			t.Fatalf("ready answer %s: probes %s %v", name, overall, items)
		}
	}
	for _, answer := range healthNotReadyAnswers {
		answer := answer
		t.Run(answer.name, func(t *testing.T) {
			t.Parallel()
			overall, items := runOperatorHealthcheckTLSStatusProbes(t, answer.body, 200, 200)
			want := operatorHealthcheckTLSProbe{"fail", `answered 200 but not as ready: /health needs "status": "healthy" and "ready": true`}
			if overall != "fail" || items["health"] != want || items["contract"] != passed {
				t.Fatalf("probes %s %v", overall, items)
			}
		})
	}
}

// Both probes pass only on HTTP 200: curl's --fail-with-body fails a status
// of 400 or more, and the tool fails any other status but 200 itself, so a
// 2xx other than 200 or a redirect fails /health even with a ready answer,
// and fails the contract.
func TestRemoteAlphaOperatorHealthcheckTLSStatusProbeRequiresStatus200(t *testing.T) {
	t.Parallel()

	passed := operatorHealthcheckTLSProbe{"pass", ""}
	ready := esHealthBody(true)
	for _, code := range []int{201, 204, 206, 301, 302, 308} {
		code := code
		t.Run(fmt.Sprintf("health %d", code), func(t *testing.T) {
			t.Parallel()
			overall, items := runOperatorHealthcheckTLSStatusProbes(t, ready, code, 200)
			want := operatorHealthcheckTLSProbe{"fail", fmt.Sprintf("answered HTTP %d, not 200", code)}
			if overall != "fail" || items["health"] != want || items["contract"] != passed {
				t.Fatalf("probes %s %v", overall, items)
			}
		})
		t.Run(fmt.Sprintf("contract %d", code), func(t *testing.T) {
			t.Parallel()
			overall, items := runOperatorHealthcheckTLSStatusProbes(t, ready, 200, code)
			want := operatorHealthcheckTLSProbe{"fail", fmt.Sprintf("answered HTTP %d, not 200", code)}
			if overall != "fail" || items["health"] != passed || items["contract"] != want {
				t.Fatalf("probes %s %v", overall, items)
			}
		})
	}
	for _, code := range []int{404, 503} {
		code := code
		t.Run(fmt.Sprintf("health %d", code), func(t *testing.T) {
			t.Parallel()
			overall, items := runOperatorHealthcheckTLSStatusProbes(t, ready, code, 200)
			want := operatorHealthcheckTLSProbe{"fail", fmt.Sprintf("curl: (22) The requested URL returned error: %d ", code)}
			if overall != "fail" || items["health"] != want || items["contract"] != passed {
				t.Fatalf("probes %s %v", overall, items)
			}
		})
		t.Run(fmt.Sprintf("contract %d", code), func(t *testing.T) {
			t.Parallel()
			overall, items := runOperatorHealthcheckTLSStatusProbes(t, ready, 200, code)
			want := operatorHealthcheckTLSProbe{"fail", fmt.Sprintf("curl: (22) The requested URL returned error: %d ", code)}
			if overall != "fail" || items["health"] != passed || items["contract"] != want {
				t.Fatalf("probes %s %v", overall, items)
			}
		})
	}
}

// healthProbeRule names, for every file under scripts/ that names a /health
// URL, how many times it names one and the source text that applies the
// ready rule to the answer. A file that starts to name a /health URL, or
// names one more or fewer times, fails TestEveryHealthProbeInScriptsAppliesTheReadyRule
// until it is looked at: a probe that judges /health by its HTTP status
// alone passes a service that is not ready.
//
// The pinned text judges the answer's body. How a file judges the HTTP
// status is not pinned here: the ES upgrade, the rotation, the service upgrade
// and the operator healthcheck status require exactly 200, and their tests
// above pin that, as the own tests of the ES deploy tool and of the host
// updates do for those two. The
// hardening tools, the ES config TLS preparation, the Vault service-user
// migration and bringup also require exactly 200, and the tests beside each
// of those tools pin that.
var healthProbeRule = map[string]struct {
	references int
	rule       []string
}{
	"internal/remote_alpha_upgrade_es.py": {13, []string{
		`    if doc.get("status") == "healthy" and doc.get("ready") is True:` + "\n        return \"ready\"",
		`return {url: ready_answer(url, tls) if url.endswith("/health") else curl_status(url, tls) for url in health_urls()}`,
		`all(answer == ("ready" if url.endswith("/health") else "200") for url, answer in result.items())`,
	}},
	"internal/remote_alpha_rotate_signing_keys.py": {10, []string{
		`    if doc.get("status") == "healthy" and doc.get("ready") is True:` + "\n        return \"ready\"",
		`result[url] = ready_answer(body, code.strip())`,
		`and all(answer == ("ready" if url.endswith("/health") else "200") for url, answer in answers.items())`,
	}},
	"internal/remote_alpha_upgrade_service.py": {11, []string{
		`    if answer.get("status") == "healthy" and answer.get("ready") is True:` + "\n        return url, \"ready\"",
		`return state == "active" and answer == "ready", {"unit": state, "health": {url: answer}}`,
		`seen[name] = {"ready": state == "active" and answer == "ready", "unit": state, "health": {url: answer}}`,
	}},
	"internal/remote_alpha_host_updates.py": {2, []string{
		`        if result.returncode == 0 and code == "200" and answer["status"] == "healthy" and answer["ready"] is True:` + "\n            return None",
	}},
	"internal/remote_alpha_operator_healthcheck_tls_renew.sh": {7, []string{
		`sys.exit(0 if isinstance(answer, dict) and answer.get("status") == "healthy" and answer.get("ready") is True else 1)`,
		`--output "${tmpdir}/${label}.out" --write-out '%{http_code}' \` + "\n" + `      "${url}" >"${tmpdir}/${label}.code" 2>"${tmpdir}/${label}.err"; then` + "\n" + `      code="$(cat "${tmpdir}/${label}.code")"` + "\n" + `      if [[ "${code}" != "200" ]]; then`,
		`elif [[ "${label}" == "health" ]] && ! remote_alpha_operator_healthcheck_tls_answer_is_ready "${tmpdir}/${label}.out"; then`,
	}},
	"internal/remote_alpha_deploy_es_binaries.sh": {10, []string{
		`if not isinstance(answer, dict) or answer.get("status") != "healthy" or answer.get("ready") is not True:`,
	}},
	"internal/remote_alpha_harden_ags_service.sh": {1, []string{
		`ready = payload.get("ready") is True` + "\n" + `status = "pass" if ready and payload.get("status") == "healthy" else "fail"`,
	}},
	"internal/remote_alpha_harden_ars_service.sh": {3, []string{
		`"status": "pass" if payload.get("ready") is True and payload.get("status") == "healthy" else "fail",`,
	}},
	"internal/remote_alpha_harden_egs_service.sh": {4, []string{
		`"status": "pass" if payload.get("ready") is True and payload.get("status") == "healthy" else "fail",`,
	}},
	"internal/remote_alpha_prepare_es_config_tls.sh": {2, []string{
		`"status": "pass" if payload.get("ready") is True and payload.get("status") == "healthy" else "fail",`,
	}},
	"internal/remote_alpha_migrate_vault_service_user.sh": {4, []string{
		`ok = payload.get("ready") is True and payload.get("status") == "healthy"`,
	}},
	// bringup judges by "ready" alone. ES, AGS, ARS and EGS answer
	// "status": "healthy" exactly when "ready" is true (handleHealth), so
	// that is the same judgment; the supported-local stand-ins in its tests
	// answer "status": "ok".
	"internal/bringup.sh": {5, []string{
		`ready = payload.get("ready") is True` + "\n" + `print(f"{service}: status={status} ready={str(ready).lower()}")` + "\n" + `raise SystemExit(0 if ready else 1)`,
	}},
	// Held: its public wrapper exits 2 before any host contact
	// (scripts/remote_alpha_es_service_tls_renew.sh), so this ARS probe,
	// which judges by HTTP status alone, never runs. A design that brings
	// the renewal back must apply the ready rule here.
	"internal/remote_alpha_es_service_tls_renew.sh": {2, nil},
}

// healthURLReference is "/health" not followed by a letter, a digit, "_",
// "-" or ".", so that healthcheck.env and health-meta.json do not count.
// Vault's sys/health is left out by the caller.
var healthURLReference = regexp.MustCompile(`(?m)/health(?:[^\w.-]|$)`)

func TestEveryHealthProbeInScriptsAppliesTheReadyRule(t *testing.T) {
	t.Parallel()

	root := filepath.Join(executionSubstrateRepoRoot, "scripts")
	found := map[string]int{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// Python leaves its byte code there when a test imports a tool.
		if entry.IsDir() && entry.Name() == "__pycache__" {
			return filepath.SkipDir
		}
		if !entry.Type().IsRegular() || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		count := 0
		for _, match := range healthURLReference.FindAllIndex(data, -1) {
			if !strings.HasSuffix(string(data[:match[0]]), "sys") {
				count++
			}
		}
		if count > 0 {
			rel, _ := filepath.Rel(root, path)
			found[filepath.ToSlash(rel)] = count
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	var files []string
	for file := range found {
		files = append(files, file)
	}
	for file := range healthProbeRule {
		if _, ok := found[file]; !ok {
			files = append(files, file)
		}
	}
	sort.Strings(files)
	for _, file := range files {
		want, listed := healthProbeRule[file]
		switch {
		case !listed:
			t.Errorf("scripts/%s names a /health URL %d time(s) and is not in healthProbeRule: a probe there must apply the ready rule (HTTP 200, \"status\": \"healthy\" and \"ready\": true); then list it", file, found[file])
		case found[file] == 0:
			t.Errorf("scripts/%s no longer names a /health URL: remove it from healthProbeRule", file)
		case found[file] != want.references:
			t.Errorf("scripts/%s names a /health URL %d time(s), healthProbeRule says %d: a new probe there must apply the ready rule; then update the count", file, found[file], want.references)
		default:
			source, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
			if err != nil {
				t.Fatal(err)
			}
			for _, rule := range want.rule {
				if !strings.Contains(string(source), rule) {
					t.Errorf("scripts/%s no longer holds its ready rule:\n%s", file, rule)
				}
			}
		}
	}
}

// writeHealthProbeCurlStandIn writes a curl stand-in for the health probes
// that require HTTP 200. It accepts only the options those probes pass and
// refuses any other, naming it and exiting 100, which curl does not use, so
// that -k, --insecure or --location cannot be added unnoticed. It answers
// with FAKE_CURL_HEALTH_BODY, when set, or a ready answer, and with
// FAKE_CURL_HEALTH_STATUS, when set, or 200. It prints what --write-out asks
// for with %{http_code} replaced, as curl does, and fails a status of 400 or
// more as --fail-with-body does. With FAKE_CURL_HEALTH_CUT_OFF=1 it writes
// the answer and status, then breaks off with curl's exit 18 as a truncated
// transfer does.
func writeHealthProbeCurlStandIn(t *testing.T, dir string) {
	t.Helper()
	writeExecutable(t, dir, "curl", `#!/bin/bash
set -u
body='{"status":"healthy","ready":true}'
if [ "${FAKE_CURL_HEALTH_BODY+x}" = "x" ]; then
  body="${FAKE_CURL_HEALTH_BODY}"
fi
status="${FAKE_CURL_HEALTH_STATUS:-200}"
wformat=""
while [ $# -gt 0 ]; do
  case "$1" in
    --fail-with-body|--silent|--show-error)
      shift
      ;;
    --connect-timeout|--max-time|--cacert|--cert|--key|--resolve)
      if [ $# -lt 2 ]; then
        echo "fake curl: missing value for $1" >&2
        exit 100
      fi
      shift 2
      ;;
    --write-out)
      if [ $# -lt 2 ]; then
        echo "fake curl: missing value for $1" >&2
        exit 100
      fi
      wformat="$2"
      shift 2
      ;;
    -k|--insecure|-L|--location|--location-trusted)
      echo "fake curl: refuses argument $1" >&2
      exit 100
      ;;
    -*)
      echo "fake curl: unknown argument $1" >&2
      exit 100
      ;;
    *)
      shift
      ;;
  esac
done
printf '%s' "$body"
if [ -n "$wformat" ] && [ "${FAKE_CURL_HEALTH_OMIT_STATUS:-}" != "1" ]; then
  http_code='%{http_code}'
  printf '%s' "${wformat//"$http_code"/$status}"
fi
if [ "${FAKE_CURL_HEALTH_CUT_OFF:-}" = "1" ]; then
  echo "curl: (18) transfer closed with 3 bytes remaining to read" >&2
  exit 18
fi
case "$status" in
  [0-9]*)
    if [ "$status" -ge 400 ]; then
      echo "curl: (22) The requested URL returned error: $status" >&2
      exit 22
    fi
    ;;
esac
`)
}

func writeHealthEnvMeta(t *testing.T, path string, dir string) {
	t.Helper()
	writeJSONFile(t, path, map[string]any{
		"ca_cert":       filepath.Join(dir, "ca.pem"),
		"operator_cert": filepath.Join(dir, "operator.pem"),
		"operator_key":  filepath.Join(dir, "operator.key"),
	})
}

func healthProbeResult(t *testing.T, output []byte) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(output), &payload); err != nil {
		t.Fatalf("health probe answer is not a JSON object: %v\n%s", err, output)
	}
	return payload
}

type healthProbeStatusCase struct {
	name       string
	status     string
	setBody    bool
	body       string
	omitStatus bool
	cutOff     bool
	wantStatus string
	wantError  string
}

var healthProbeStatusCases = []healthProbeStatusCase{
	{name: "200 with a ready answer", status: "200", wantStatus: "pass"},
	{name: "201 with a ready answer", status: "201", wantStatus: "fail", wantError: "HTTP 201"},
	{name: "302 with a ready answer", status: "302", wantStatus: "fail", wantError: "HTTP 302"},
	{name: "503 with a ready answer", status: "503", wantStatus: "fail", wantError: "HTTP 503"},
	{name: "200 not ready", status: "200", setBody: true, body: `{"status":"unhealthy","ready":false}`, wantStatus: "fail"},
	{name: "200 with an empty answer", status: "200", setBody: true, body: "", wantStatus: "fail"},
	{name: "200 with an answer that is not JSON", status: "200", setBody: true, body: "ok", wantStatus: "fail"},
	{name: "200 with a JSON list", status: "200", setBody: true, body: `[{"status":"healthy","ready":true}]`, wantStatus: "fail"},
	{name: "200 with ready as a string", status: "200", setBody: true, body: `{"status":"healthy","ready":"true"}`, wantStatus: "fail"},
	{name: "200 without a status", status: "200", omitStatus: true, wantStatus: "fail", wantError: "status missing"},
	{name: "200 with a ready answer that is not valid UTF-8", status: "200", setBody: true, body: "{\"status\":\"healthy\",\"ready\":true,\"service\":\"exec" + string([]byte{0xff}) + "\"}", wantStatus: "fail", wantError: "not valid UTF-8"},
	{name: "200 with a ready answer cut off by curl", status: "200", cutOff: true, wantStatus: "fail", wantError: "curl: (18)"},
}

func healthProbeCaseEnv(tc healthProbeStatusCase) []string {
	env := []string{"FAKE_CURL_HEALTH_STATUS=" + tc.status}
	if tc.setBody {
		env = append(env, "FAKE_CURL_HEALTH_BODY="+tc.body)
	}
	if tc.omitStatus {
		env = append(env, "FAKE_CURL_HEALTH_OMIT_STATUS=1")
	}
	if tc.cutOff {
		env = append(env, "FAKE_CURL_HEALTH_CUT_OFF=1")
	}
	return env
}

func checkHealthProbeStatusCase(t *testing.T, tc healthProbeStatusCase, output []byte, err error) {
	t.Helper()
	payload := healthProbeResult(t, output)
	if got := payload["status"]; got != tc.wantStatus {
		t.Fatalf("probe status %v, want %q (err %v)\n%s", got, tc.wantStatus, err, output)
	}
	if tc.wantError != "" {
		if err == nil {
			t.Fatalf("status %s was accepted\n%s", tc.status, output)
		}
		if got := fmt.Sprint(payload["error"]); !strings.Contains(got, tc.wantError) {
			t.Fatalf("probe error %q does not name %q\n%s", got, tc.wantError, output)
		}
	} else if tc.wantStatus == "pass" && err != nil {
		t.Fatalf("ready answer was refused: %v\n%s", err, output)
	}
}
