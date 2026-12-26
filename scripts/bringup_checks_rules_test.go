package scripts_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type BringupChecksRulesRun struct {
	dir      string
	bin      string
	temp     string
	stdout   string
	stderr   string
	exitCode int
}

var BringupChecksRulesStandIns = struct {
	sync.Mutex
	dir       string
	files     map[string]string
	remaining int
}{files: map[string]string{}}

var BringupChecksRulesSharedStandInsTests = []string{
	"TestBringupChecksRulesCurlTLSGetToFile",
	"TestBringupChecksRulesCheckServiceReadyOnce",
	"TestBringupChecksRulesWaitForServiceReady",
	"TestBringupChecksRulesWaitForNomadReady",
	"TestBringupChecksRulesWaitForNomadLeader",
	"TestBringupChecksRulesCheckNomadReadyOnce",
	"TestBringupChecksRulesCheckDockerReady",
	"TestBringupChecksRulesRuntimeProfileImages",
	"TestBringupChecksRulesRuntimeProfileGCDurability",
	"TestBringupChecksRulesCheckWorkloadZoneVaultBlob",
}

// BringupChecksRulesPatternParts splits a -run pattern as the testing package
// does: at the top-level slashes and alternations, outside classes and groups.
func BringupChecksRulesPatternParts(pattern string) [][]string {
	var alternatives [][]string
	var current []string
	charClass := 0
	parens := 0
	for i := 0; i < len(pattern); {
		switch pattern[i] {
		case '[':
			charClass++
		case ']':
			if charClass > 0 {
				charClass--
			}
		case '(':
			if charClass == 0 {
				parens++
			}
		case ')':
			if charClass == 0 && parens > 0 {
				parens--
			}
		case '\\':
			if i+1 < len(pattern) {
				i++
			}
		case '/':
			if charClass == 0 && parens == 0 {
				current = append(current, pattern[:i])
				pattern = pattern[i+1:]
				i = 0
				continue
			}
		case '|':
			if charClass == 0 && parens == 0 {
				current = append(current, pattern[:i])
				alternatives = append(alternatives, current)
				current = nil
				pattern = pattern[i+1:]
				i = 0
				continue
			}
		}
		i++
	}
	current = append(current, pattern)
	return append(alternatives, current)
}

func BringupChecksRulesPatternMatches(pattern string, name string) (bool, bool) {
	if pattern == "" {
		return true, false
	}
	for _, parts := range BringupChecksRulesPatternParts(pattern) {
		if len(parts) == 0 {
			return true, false
		}
		matched, err := regexp.MatchString(parts[0], name)
		if err == nil && matched {
			return true, len(parts) > 1
		}
	}
	return false, false
}

func BringupChecksRulesSelectedSharedStandInsTests() int {
	run := ""
	if flagValue := flag.Lookup("test.run"); flagValue != nil {
		run = flagValue.Value.String()
	}
	skip := ""
	if flagValue := flag.Lookup("test.skip"); flagValue != nil {
		skip = flagValue.Value.String()
	}
	count := 0
	for _, name := range BringupChecksRulesSharedStandInsTests {
		matched, _ := BringupChecksRulesPatternMatches(run, name)
		if !matched {
			continue
		}
		skipped, partial := BringupChecksRulesPatternMatches(skip, name)
		if skip != "" && skipped && !partial {
			continue
		}
		count++
	}
	return count
}

// BringupChecksRulesUseSharedStandIns counts the shared tests this run
// selected and removes the shared stand-in folder after the last of them.
func BringupChecksRulesUseSharedStandIns(t *testing.T) {
	t.Helper()
	BringupChecksRulesStandIns.Lock()
	if BringupChecksRulesStandIns.remaining == 0 {
		BringupChecksRulesStandIns.remaining = BringupChecksRulesSelectedSharedStandInsTests()
	}
	BringupChecksRulesStandIns.Unlock()
	t.Cleanup(func() {
		BringupChecksRulesStandIns.Lock()
		defer BringupChecksRulesStandIns.Unlock()
		if BringupChecksRulesStandIns.remaining > 0 {
			BringupChecksRulesStandIns.remaining--
		}
		failFast := false
		if flagValue := flag.Lookup("test.failfast"); flagValue != nil && flagValue.Value.String() == "true" {
			failFast = true
		}
		if failFast && t.Failed() {
			BringupChecksRulesStandIns.remaining = 0
		}
		if BringupChecksRulesStandIns.remaining != 0 {
			return
		}
		dir := BringupChecksRulesStandIns.dir
		BringupChecksRulesStandIns.dir = ""
		BringupChecksRulesStandIns.files = map[string]string{}
		if dir == "" {
			return
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove shared stand-in folder %s: %v", dir, err)
		}
	})
}

func TestBringupChecksRulesSharedStandInsFolderIsRemoved(t *testing.T) {
	temp := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run", "^TestBringupChecksRulesCheckDockerReady$", "-test.count=1")
	command.Dir = executionSubstrateRepoRoot
	environ := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "TMPDIR=") {
			continue
		}
		environ = append(environ, entry)
	}
	command.Env = append(environ, "TMPDIR="+temp)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("shared stand-in test run failed: %v\n%s", err, output)
	}
	entries, err := os.ReadDir(temp)
	if err != nil {
		t.Fatalf("read temporary folder: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("temporary folder still holds %v", names)
	}
}

const BringupChecksRulesStandInDispatcher = `set -u
name="${0##*/}"
case "$name" in
  curl)
    target="${BCR_STANDIN_CURL:?}"
    ;;
  sleep)
    target="${BCR_STANDIN_SLEEP:?}"
    ;;
  docker)
    target="${BCR_STANDIN_DOCKER:?}"
    ;;
  mktemp)
    target="${BCR_STANDIN_MKTEMP:?}"
    ;;
  *)
    printf 'unknown stand-in name: %s\n' "$name" >&2
    exit 97
    ;;
esac
exec /bin/bash "$target" "$@"
`

func BringupChecksRulesSharedDispatcher(t *testing.T) string {
	t.Helper()
	BringupChecksRulesStandIns.Lock()
	defer BringupChecksRulesStandIns.Unlock()
	if BringupChecksRulesStandIns.dir == "" {
		dir, err := os.MkdirTemp("", "bcr-standins-")
		if err != nil {
			t.Fatalf("create shared stand-in folder: %v", err)
		}
		BringupChecksRulesStandIns.dir = dir
	}
	path := filepath.Join(BringupChecksRulesStandIns.dir, "dispatcher")
	if _, ok := BringupChecksRulesStandIns.files[path]; ok {
		return path
	}
	if err := os.WriteFile(path, []byte(BringupChecksRulesStandInDispatcher), 0o755); err != nil {
		t.Fatalf("write stand-in dispatcher: %v", err)
	}
	BringupChecksRulesStandIns.files[path] = path
	return path
}

func BringupChecksRulesSharedData(t *testing.T, content string) string {
	t.Helper()
	BringupChecksRulesStandIns.Lock()
	defer BringupChecksRulesStandIns.Unlock()
	key := "data:" + content
	if path, ok := BringupChecksRulesStandIns.files[key]; ok {
		return path
	}
	path := filepath.Join(BringupChecksRulesStandIns.dir, fmt.Sprintf("data-%d", len(BringupChecksRulesStandIns.files)))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write shared stand-in data: %v", err)
	}
	BringupChecksRulesStandIns.files[key] = path
	return path
}

func BringupChecksRulesMktempStandIn(t *testing.T) string {
	t.Helper()
	real, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatalf("find mktemp: %v", err)
	}
	return "#!/bin/bash\nexec " + real + " \"${BCR_MKTEMP_TEMPLATE:?}\"\n"
}

func BringupChecksRulesExecute(t *testing.T, script string, env map[string]string, bins map[string]string, args ...string) BringupChecksRulesRun {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatalf("create bin folder: %v", err)
	}
	standInEnv := map[string]string{}
	if len(bins) > 0 {
		dispatcher := BringupChecksRulesSharedDispatcher(t)
		for name, content := range bins {
			data := BringupChecksRulesSharedData(t, content)
			if err := os.Symlink(dispatcher, filepath.Join(bin, name)); err != nil {
				t.Fatalf("link stand-in %s: %v", name, err)
			}
			standInEnv["BCR_STANDIN_"+strings.ToUpper(name)] = data
		}
		if _, ok := bins["mktemp"]; !ok {
			data := BringupChecksRulesSharedData(t, BringupChecksRulesMktempStandIn(t))
			if err := os.Symlink(dispatcher, filepath.Join(bin, "mktemp")); err != nil {
				t.Fatalf("link stand-in mktemp: %v", err)
			}
			standInEnv["BCR_STANDIN_MKTEMP"] = data
		}
	}
	temp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(temp, 0o700); err != nil {
		t.Fatalf("create temp folder: %v", err)
	}
	values := map[string]string{
		"PATH":                bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME":                dir,
		"TMPDIR":              temp,
		"LANG":                "C",
		"BCR_MKTEMP_TEMPLATE": filepath.Join(temp, "tmp.XXXXXXXXXX"),
	}
	for name, value := range env {
		values[name] = value
	}
	for name, value := range standInEnv {
		values[name] = value
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	environ := make([]string, 0, len(names))
	for _, name := range names {
		environ = append(environ, name+"="+values[name])
	}
	command := exec.Command("bash", append([]string{"-c", script, "bringup-checks-rules"}, args...)...)
	command.Dir = executionSubstrateRepoRoot
	command.Env = environ
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	run := BringupChecksRulesRun{dir: dir, bin: bin, temp: temp, stdout: stdout.String(), stderr: stderr.String()}
	if err != nil {
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) {
			t.Fatalf("run bash: %v", err)
		}
		run.exitCode = exitError.ExitCode()
	}
	return run
}

func BringupChecksRulesCall(t *testing.T, function string, args []string, env map[string]string, bins map[string]string) BringupChecksRulesRun {
	t.Helper()
	script := "source scripts/internal/bringup.sh\n\"$@\"\n"
	return BringupChecksRulesExecute(t, script, env, bins, append([]string{function}, args...)...)
}

func BringupChecksRulesRequireRefusal(t *testing.T, run BringupChecksRulesRun, fragment string) {
	t.Helper()
	if run.exitCode == 0 {
		t.Fatalf("command succeeded, want refusal naming %q\nstdout:\n%s\nstderr:\n%s", fragment, run.stdout, run.stderr)
	}
	output := run.stdout + run.stderr
	if !strings.Contains(output, fragment) {
		t.Fatalf("refusal does not name %q\nstdout:\n%s\nstderr:\n%s", fragment, run.stdout, run.stderr)
	}
}

func BringupChecksRulesRequireSuccess(t *testing.T, run BringupChecksRulesRun) {
	t.Helper()
	if run.exitCode != 0 {
		t.Fatalf("command exited %d\nstdout:\n%s\nstderr:\n%s", run.exitCode, run.stdout, run.stderr)
	}
}

func BringupChecksRulesRequireEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read temp folder %s: %v", dir, err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("temp folder %s is not empty: %v", dir, names)
	}
}

type BringupChecksRulesTLSMaterial struct {
	caFile string
	caPEM  []byte
	cert   tls.Certificate
}

func BringupChecksRulesNewTLSMaterial(t *testing.T) BringupChecksRulesTLSMaterial {
	t.Helper()
	caPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caPublic := &caPrivate.PublicKey
	now := time.Now()
	keyID := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "bringup-checks-rules-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          keyID,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPublic, caPrivate)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	serverPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	serverPublic := &serverPrivate.PublicKey
	serverTemplate := &x509.Certificate{
		SerialNumber:   big.NewInt(2),
		Subject:        pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:      now.Add(-time.Hour),
		NotAfter:       now.Add(365 * 24 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:    []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:       []string{"server.global.nomad"},
		AuthorityKeyId: keyID,
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caTemplate, serverPublic, caPrivate)
	if err != nil {
		t.Fatalf("create server certificate: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	writeFile(t, caFile, caPEM, 0o600)
	return BringupChecksRulesTLSMaterial{
		caFile: caFile,
		caPEM:  caPEM,
		cert:   tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverPrivate},
	}
}

func BringupChecksRulesStartTLSServer(t *testing.T, handler http.Handler, material BringupChecksRulesTLSMaterial, version uint16) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen TLS stand-in: %v", err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{material.cert}, MinVersion: tls.VersionTLS13}
	if version != 0 {
		config.MinVersion = version
		config.MaxVersion = version
	}
	server := &http.Server{Handler: handler, ErrorLog: log.New(io.Discard, "", 0)}
	tlsListener := tls.NewListener(listener, config)
	go func() {
		_ = server.Serve(tlsListener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
	})
	return "https://" + listener.Addr().String()
}

func BringupChecksRulesShortDir(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		t.Fatalf("create short temp folder: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}

func BringupChecksRulesWriteJSON(t *testing.T, path string, payload map[string]any) {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	writeFile(t, path, data, 0o600)
}

const BringupChecksRulesCurlStandIn = `#!/bin/bash
set -u
log_line=""
url=""
cacert=""
resolve=""
cert=""
key=""
wformat=""
has_resolve=0
has_fail=0
prev=""
for arg in "$@"; do
  if [ "$prev" = "--write-out" ]; then
    wformat="$arg"
    prev=""
    continue
  fi
  case "$prev" in
    --cacert) cacert="$arg"; prev=""; continue ;;
    --resolve) resolve="$arg"; has_resolve=1; prev=""; continue ;;
    --cert) cert="$arg"; prev=""; continue ;;
    --key) key="$arg"; prev=""; continue ;;
  esac
  case "$arg" in
    --cacert|--resolve|--cert|--key|--write-out|--output)
      prev="$arg"
      ;;
    --fail-with-body)
      has_fail=1
      ;;
    --resolve=*)
      has_resolve=1
      resolve="${arg#--resolve=}"
      ;;
    --cacert=*)
      cacert="${arg#--cacert=}"
      ;;
    --cert=*)
      cert="${arg#--cert=}"
      ;;
    --key=*)
      key="${arg#--key=}"
      ;;
    http://*|https://*)
      url="$arg"
      ;;
  esac
done
if [ -n "${BCR_LOG:-}" ]; then
  printf 'url=%s|has_resolve=%s|resolve=%s|cacert=%s|cert=%s|key=%s|fail_with_body=%s\n' \
    "$url" "$has_resolve" "$resolve" "$cacert" "$cert" "$key" "$has_fail" >> "$BCR_LOG"
fi
first_fail=0
if [ -n "${BCR_FIRST_CALL_FAIL_MARKER:-}" ] && [ ! -e "$BCR_FIRST_CALL_FAIL_MARKER" ]; then
  : > "$BCR_FIRST_CALL_FAIL_MARKER"
  first_fail=1
fi
if [ "$first_fail" = 1 ]; then
  if [ -n "${BCR_FIRST_CALL_BODY_FILE:-}" ]; then
    cat "$BCR_FIRST_CALL_BODY_FILE"
  fi
  if [ -n "$wformat" ] && [ "${BCR_OMIT_WRITE_OUT:-}" != "1" ]; then
    http_code='%{http_code}'
    printf '%s' "${wformat//"$http_code"/${BCR_FIRST_CALL_STATUS:-200}}"
  fi
  exit 0
fi
if [ -n "${BCR_BODY_FILE:-}" ]; then
  cat "$BCR_BODY_FILE"
fi
if [ -n "$wformat" ] && [ "${BCR_OMIT_WRITE_OUT:-}" != "1" ]; then
  http_code='%{http_code}'
  printf '%s' "${wformat//"$http_code"/${BCR_HTTP_STATUS:-200}}"
fi
if [ -n "${BCR_CURL_EXIT:-}" ]; then
  if [ -n "${BCR_CURL_STDERR:-}" ]; then
    printf '%s\n' "$BCR_CURL_STDERR" >&2
  fi
  exit "$BCR_CURL_EXIT"
fi
if [ "$has_fail" = 1 ] && [ "${BCR_HTTP_STATUS:-200}" -ge 400 ]; then
  printf 'curl: (22) The requested URL returned error: %s\n' "${BCR_HTTP_STATUS}" >&2
  exit 22
fi
`

type BringupChecksRulesCurlLogRow struct {
	url          string
	resolve      string
	cacert       string
	cert         string
	key          string
	hasResolve   string
	failWithBody string
}

func BringupChecksRulesReadCurlLog(t *testing.T, path string) []BringupChecksRulesCurlLogRow {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read curl log %s: %v", path, err)
	}
	var rows []BringupChecksRulesCurlLogRow
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		fields := map[string]string{}
		for _, part := range strings.Split(line, "|") {
			name, value, found := strings.Cut(part, "=")
			if !found {
				t.Fatalf("curl log part %q has no equals sign", part)
			}
			fields[name] = value
		}
		rows = append(rows, BringupChecksRulesCurlLogRow{
			url:          fields["url"],
			resolve:      fields["resolve"],
			cacert:       fields["cacert"],
			cert:         fields["cert"],
			key:          fields["key"],
			hasResolve:   fields["has_resolve"],
			failWithBody: fields["fail_with_body"],
		})
	}
	return rows
}

func BringupChecksRulesWriteHealthCurlFiles(t *testing.T, dir string, body []byte) (string, string) {
	t.Helper()
	bodyFile := filepath.Join(dir, "body")
	writeFile(t, bodyFile, body, 0o600)
	logFile := filepath.Join(dir, "curl.log")
	return bodyFile, logFile
}

func TestBringupChecksRulesBasicHelpers(t *testing.T) {
	script := `source scripts/internal/bringup.sh
printf 'root=%s\n' "$(bringup_repo_root)"
printf 'profile_default=%s\n' "$(bringup_profile)"
printf 'profile_empty=%s\n' "$(BRINGUP_PROFILE= bringup_profile)"
printf 'profile_explicit=%s\n' "$(BRINGUP_PROFILE=prepare-only bringup_profile)"
for service in ars ags egs es cgs other; do
  if managed_service_uses_container "$service"; then
    printf 'container_%s=yes\n' "$service"
  else
    printf 'container_%s=no\n' "$service"
  fi
done
printf 'section=[%s]\n' "$(print_check_section 'service health')"
printf 'resolve_set=%s\n' "$(ARS_RESOLVE=host:443:127.0.0.1 resolve_value ARS_RESOLVE)"
printf 'resolve_unset=[%s]\n' "$(resolve_value ARS_RESOLVE)"
`
	run := BringupChecksRulesExecute(t, script, nil, nil)
	BringupChecksRulesRequireSuccess(t, run)
	for _, want := range []string{
		"root=" + executionSubstrateRepoRoot + "\n",
		"profile_default=full",
		"profile_empty=full",
		"profile_explicit=prepare-only",
		"container_ars=yes",
		"container_ags=yes",
		"container_egs=yes",
		"container_es=yes",
		"container_cgs=yes",
		"container_other=no",
		"section=[\n==> service health]",
		"resolve_set=host:443:127.0.0.1",
		"resolve_unset=[]",
	} {
		if !strings.Contains(run.stdout, want) {
			t.Fatalf("output lacks %q:\n%s", want, run.stdout)
		}
	}
}

func TestBringupChecksRulesValidateProfile(t *testing.T) {
	for _, profile := range []string{"full", "prepare-only"} {
		run := BringupChecksRulesCall(t, "validate_bringup_profile", nil, map[string]string{"BRINGUP_PROFILE": profile}, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "" || run.stderr != "" {
			t.Fatalf("profile %s printed %q / %q", profile, run.stdout, run.stderr)
		}
	}
	defaultRun := BringupChecksRulesCall(t, "validate_bringup_profile", nil, nil, nil)
	BringupChecksRulesRequireSuccess(t, defaultRun)
	for _, profile := range []string{"bogus", "full ", "prepare_only"} {
		run := BringupChecksRulesCall(t, "validate_bringup_profile", nil, map[string]string{"BRINGUP_PROFILE": profile}, nil)
		BringupChecksRulesRequireRefusal(t, run, "BRINGUP_PROFILE must be full or prepare-only")
		if run.stdout != "" {
			t.Fatalf("profile %q wrote stdout %q", profile, run.stdout)
		}
	}
}

func TestBringupChecksRulesRequireHelpers(t *testing.T) {
	run := BringupChecksRulesCall(t, "require_env", []string{"BRINGUP_CHECKS_RULES_MISSING"}, nil, nil)
	BringupChecksRulesRequireRefusal(t, run, "BRINGUP_CHECKS_RULES_MISSING is required")
	run = BringupChecksRulesCall(t, "require_env", []string{"BRINGUP_CHECKS_RULES_MISSING"}, map[string]string{"BRINGUP_CHECKS_RULES_MISSING": ""}, nil)
	BringupChecksRulesRequireRefusal(t, run, "BRINGUP_CHECKS_RULES_MISSING is required")
	run = BringupChecksRulesCall(t, "require_env", []string{"BRINGUP_CHECKS_RULES_PRESENT"}, map[string]string{"BRINGUP_CHECKS_RULES_PRESENT": "x"}, nil)
	BringupChecksRulesRequireSuccess(t, run)

	dir := t.TempDir()
	readable := filepath.Join(dir, "readable")
	writeFile(t, readable, []byte("x\n"), 0o600)
	missing := filepath.Join(dir, "missing")
	run = BringupChecksRulesCall(t, "require_readable_path", []string{"the certificate", missing}, nil, nil)
	BringupChecksRulesRequireRefusal(t, run, "the certificate must point to a readable file: "+missing)
	run = BringupChecksRulesCall(t, "require_readable_path", []string{"the certificate", readable}, nil, nil)
	BringupChecksRulesRequireSuccess(t, run)
	t.Run("unreadable path", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads a file with mode 000")
		}
		unreadable := filepath.Join(dir, "unreadable")
		writeFile(t, unreadable, []byte("x\n"), 0o000)
		if err := os.Chmod(unreadable, 0o000); err != nil {
			t.Fatalf("chmod unreadable: %v", err)
		}
		run := BringupChecksRulesCall(t, "require_readable_path", []string{"the certificate", unreadable}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "the certificate must point to a readable file: "+unreadable)
	})

	run = BringupChecksRulesCall(t, "require_readable_env", []string{"BRINGUP_CHECKS_RULES_PATH"}, nil, nil)
	BringupChecksRulesRequireRefusal(t, run, "BRINGUP_CHECKS_RULES_PATH is required")
	if strings.TrimSpace(run.stderr) != "BRINGUP_CHECKS_RULES_PATH is required" {
		t.Fatalf("unset path reported %q", run.stderr)
	}
	run = BringupChecksRulesCall(t, "require_readable_env", []string{"BRINGUP_CHECKS_RULES_PATH"}, map[string]string{"BRINGUP_CHECKS_RULES_PATH": missing}, nil)
	BringupChecksRulesRequireRefusal(t, run, "BRINGUP_CHECKS_RULES_PATH must point to a readable file: "+missing)
	run = BringupChecksRulesCall(t, "require_readable_env", []string{"BRINGUP_CHECKS_RULES_PATH"}, map[string]string{"BRINGUP_CHECKS_RULES_PATH": readable}, nil)
	BringupChecksRulesRequireSuccess(t, run)

	run = BringupChecksRulesCall(t, "require_command", []string{"bringup-checks-rules-command-that-is-not-here"}, nil, nil)
	BringupChecksRulesRequireRefusal(t, run, "bringup-checks-rules-command-that-is-not-here is required")
	run = BringupChecksRulesCall(t, "require_command", []string{"sh"}, nil, nil)
	BringupChecksRulesRequireSuccess(t, run)
}

func TestBringupChecksRulesNomadModeLines(t *testing.T) {
	state := t.TempDir()
	script := `source scripts/internal/bringup.sh
state="$1"
mkdir -p "$state/pids"
printf '%s\n' "$$" > "$state/pids/nomad.pid"
export BRINGUP_DIR="$state"
if nomad_managed_locally; then
  printf 'managed=yes\n'
else
  printf 'managed=no\n'
fi
export BRINGUP_PROFILE=full
id() {
  printf '%s\n' "${FAKE_UID}"
}
printf 'startup=[%s]\n' "$(nomad_startup_mode_line)"
printf 'supported=[%s]\n' "$(supported_environment_line)"
printf 'override_path=[%s]\n' "$(nomad_client_override_path)"
printf 'acl_dir=[%s]\n' "$(bringup_nomad_acl_dir)"
`
	for _, tc := range []struct {
		name    string
		uid     string
		want    []string
		notWant []string
	}{
		{
			name: "root",
			uid:  "0",
			want: []string{
				"managed=yes",
				"nomad-startup-mode: managed-local (current full-profile bring-up started Nomad itself as root",
				"supported-environment: bounded-fallback (current full-profile bring-up manages a local Nomad process",
				"override_path=[" + filepath.Join(state, "nomad-client-overrides.hcl") + "]",
				"acl_dir=[" + filepath.Join(state, "nomad-acl") + "]",
			},
			notWant: []string{"nomad-startup-mode: pre-managed"},
		},
		{
			name: "non-root",
			uid:  "1234",
			want: []string{
				"managed=yes",
				"nomad-startup-mode: managed-local (current full-profile bring-up starts Nomad itself as uid=1234;",
				"supported-environment: bounded-fallback (current full-profile bring-up manages a local Nomad process",
			},
			notWant: []string{"started Nomad itself as root"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := BringupChecksRulesExecute(t, script, map[string]string{"FAKE_UID": tc.uid}, nil, state)
			BringupChecksRulesRequireSuccess(t, run)
			for _, want := range tc.want {
				if !strings.Contains(run.stdout, want) {
					t.Fatalf("output lacks %q:\n%s", want, run.stdout)
				}
			}
			for _, notWant := range tc.notWant {
				if strings.Contains(run.stdout, notWant) {
					t.Fatalf("output holds %q:\n%s", notWant, run.stdout)
				}
			}
		})
	}

	preManagedScript := `source scripts/internal/bringup.sh
export BRINGUP_DIR="$1"
if nomad_managed_locally; then
  printf 'managed=yes\n'
else
  printf 'managed=no\n'
fi
export BRINGUP_PROFILE=full
printf 'startup=[%s]\n' "$(nomad_startup_mode_line)"
printf 'supported=[%s]\n' "$(supported_environment_line)"
printf 'default_override=[%s]\n' "$(unset BRINGUP_DIR; nomad_client_override_path)"
printf 'default_acl=[%s]\n' "$(unset BRINGUP_DIR; bringup_nomad_acl_dir)"
`
	emptyState := t.TempDir()
	run := BringupChecksRulesExecute(t, preManagedScript, nil, nil, emptyState)
	BringupChecksRulesRequireSuccess(t, run)
	for _, want := range []string{
		"managed=no",
		"startup=[nomad-startup-mode: pre-managed (this bring-up/check path is using an already-running Nomad endpoint via NOMAD_ADDR)]",
		"supported=[supported-environment: supported (Nomad is not managed by this bring-up and no cpu_total_compute override is active)]",
		"default_override=[" + executionSubstrateRepoRoot + "/.tmp/bringup/nomad-client-overrides.hcl]",
		"default_acl=[" + executionSubstrateRepoRoot + "/.tmp/bringup/nomad-acl]",
	} {
		if !strings.Contains(run.stdout, want) {
			t.Fatalf("output lacks %q:\n%s", want, run.stdout)
		}
	}

	prepareOnlyScript := `source scripts/internal/bringup.sh
export BRINGUP_PROFILE=prepare-only
printf 'startup=[%s]\n' "$(nomad_startup_mode_line)"
`
	run = BringupChecksRulesExecute(t, prepareOnlyScript, nil, nil)
	BringupChecksRulesRequireSuccess(t, run)
	if strings.TrimSpace(run.stdout) != "startup=[]" {
		t.Fatalf("prepare-only startup mode printed %q", run.stdout)
	}

	deadPidScript := `source scripts/internal/bringup.sh
export BRINGUP_DIR="$1"
mkdir -p "$BRINGUP_DIR/pids"
sh -c 'exit 0' &
dead=$!
wait "$dead"
printf '%s\n' "$dead" > "$BRINGUP_DIR/pids/nomad.pid"
if nomad_managed_locally; then
  printf 'managed=yes\n'
else
  printf 'managed=no\n'
fi
`
	run = BringupChecksRulesExecute(t, deadPidScript, nil, nil, t.TempDir())
	BringupChecksRulesRequireSuccess(t, run)
	if strings.TrimSpace(run.stdout) != "managed=no" {
		t.Fatalf("dead Nomad pid reported %q", run.stdout)
	}
}

func BringupChecksRulesStringPtr(value string) *string {
	return &value
}

func TestBringupChecksRulesNomadOverrideValueAndLines(t *testing.T) {
	overrideFile := "nomad-client-overrides.hcl"
	for _, tc := range []struct {
		name       string
		file       *string
		env        map[string]string
		wantOutput string
		wantExit   int
	}{
		{
			name:       "file wins over environment",
			file:       BringupChecksRulesStringPtr("# override\ncpu_total_compute = 2400\n"),
			env:        map[string]string{"NOMAD_CLIENT_CPU_TOTAL_COMPUTE": "1000"},
			wantOutput: "2400\n",
		},
		{
			name:       "tabs around equals",
			file:       BringupChecksRulesStringPtr("cpu_total_compute\t=\t2400\n"),
			wantOutput: "2400\n",
		},
		{
			name:     "unparsable file is refused",
			file:     BringupChecksRulesStringPtr("cpu_total_compute = none\n"),
			wantExit: 1,
		},
		{
			name:       "environment alone",
			env:        map[string]string{"NOMAD_CLIENT_CPU_TOTAL_COMPUTE": "2000"},
			wantOutput: "2000\n",
		},
		{
			name:     "no override is refused",
			wantExit: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			if tc.file != nil {
				writeFile(t, filepath.Join(state, overrideFile), []byte(*tc.file), 0o600)
			}
			env := map[string]string{"BRINGUP_DIR": state}
			for name, value := range tc.env {
				env[name] = value
			}
			run := BringupChecksRulesCall(t, "nomad_cpu_total_compute_override_value", nil, env, nil)
			if run.exitCode != tc.wantExit {
				t.Fatalf("override value exited %d, want %d:\nstdout:\n%s\nstderr:\n%s", run.exitCode, tc.wantExit, run.stdout, run.stderr)
			}
			if run.stdout != tc.wantOutput {
				t.Fatalf("override value printed %q, want %q", run.stdout, tc.wantOutput)
			}
		})
	}

	t.Run("mode lines", func(t *testing.T) {
		overrideState := t.TempDir()
		writeFile(t, filepath.Join(overrideState, overrideFile), []byte("cpu_total_compute = 2400\n"), 0o600)
		script := `source scripts/internal/bringup.sh
export BRINGUP_DIR="$1"
export BRINGUP_PROFILE=full
printf 'schedulability=[%s]\n' "$(nomad_schedulability_mode_line)"
printf 'supported=[%s]\n' "$(supported_environment_line)"
`
		run := BringupChecksRulesExecute(t, script, nil, nil, overrideState)
		BringupChecksRulesRequireSuccess(t, run)
		for _, want := range []string{
			"schedulability=[submit-ready-mode: bounded-override (cpu_total_compute=2400; this host is not naturally self-schedulable)]",
			"supported=[supported-environment: bounded-fallback (explicit cpu_total_compute=2400 override is active)]",
		} {
			if !strings.Contains(run.stdout, want) {
				t.Fatalf("override output lacks %q:\n%s", want, run.stdout)
			}
		}

		naturalState := t.TempDir()
		run = BringupChecksRulesExecute(t, script, nil, nil, naturalState)
		BringupChecksRulesRequireSuccess(t, run)
		for _, want := range []string{
			"schedulability=[submit-ready-mode: natural]",
			"supported=[supported-environment: supported (Nomad is not managed by this bring-up and no cpu_total_compute override is active)]",
		} {
			if !strings.Contains(run.stdout, want) {
				t.Fatalf("natural output lacks %q:\n%s", want, run.stdout)
			}
		}
	})
}

func TestBringupChecksRulesDefaultNomadTokenFile(t *testing.T) {
	script := `source scripts/internal/bringup.sh
default_bringup_nomad_token_file
printf 'shell=[%s]\n' "${NOMAD_TOKEN_FILE-<unset>}"
printf 'child=[%s]\n' "$(sh -c 'printf "%s" "${NOMAD_TOKEN_FILE-<unset>}"')"
`
	for _, tc := range []struct {
		name     string
		observer string
		explicit *string
		want     string
	}{
		{
			name:     "observer token is chosen and exported",
			observer: "file",
			want:     "shell=[%s]\nchild=[%s]\n",
		},
		{
			name:     "explicit token is kept",
			observer: "file",
			explicit: BringupChecksRulesStringPtr("/explicit/observer-token"),
			want:     "shell=[/explicit/observer-token]\nchild=[/explicit/observer-token]\n",
		},
		{
			name:     "missing observer token stays unset",
			observer: "missing",
			want:     "shell=[<unset>]\nchild=[<unset>]\n",
		},
		{
			name:     "observer folder is not a token file",
			observer: "dir",
			want:     "shell=[<unset>]\nchild=[<unset>]\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			observer := filepath.Join(state, "nomad-acl", "observer-token")
			switch tc.observer {
			case "file":
				writeFile(t, observer, []byte("observer-token\n"), 0o600)
			case "dir":
				if err := os.MkdirAll(observer, 0o700); err != nil {
					t.Fatalf("mkdir observer folder: %v", err)
				}
			}
			env := map[string]string{"BRINGUP_DIR": state}
			if tc.explicit != nil {
				env["NOMAD_TOKEN_FILE"] = *tc.explicit
			}
			run := BringupChecksRulesExecute(t, script, env, nil)
			BringupChecksRulesRequireSuccess(t, run)
			want := tc.want
			if tc.explicit == nil && tc.observer == "file" {
				want = fmt.Sprintf(want, observer, observer)
			}
			if run.stdout != want {
				t.Fatalf("default token output %q, want %q", run.stdout, want)
			}
		})
	}
}

func TestBringupChecksRulesHealthCredentialPairs(t *testing.T) {
	dir := t.TempDir()
	callerCert := filepath.Join(dir, "caller-cert.pem")
	callerKey := filepath.Join(dir, "caller-key.pem")
	arsCert := filepath.Join(dir, "ars-cert.pem")
	arsKey := filepath.Join(dir, "ars-key.pem")
	for _, path := range []string{callerCert, callerKey, arsCert, arsKey} {
		writeFile(t, path, []byte("stand-in\n"), 0o600)
	}
	caller := callerCert + "\n" + callerKey + "\n"
	ars := arsCert + "\n" + arsKey + "\n"
	missing := filepath.Join(dir, "missing.pem")
	for _, tc := range []struct {
		name     string
		function string
		env      map[string]string
		want     string
		refusal  string
	}{
		{
			name:     "health caller pair",
			function: "resolve_health_check_credentials",
			env:      nil,
			want:     caller,
		},
		{
			name:     "health caller preferred over ARS pair",
			function: "resolve_health_check_credentials",
			env:      map[string]string{"ARS_READ_CERT": arsCert, "ARS_READ_KEY": arsKey},
			want:     caller,
		},
		{
			name:     "health ARS pair when caller unset",
			function: "resolve_health_check_credentials",
			env: map[string]string{
				"CALLER_CERT": "", "CALLER_KEY": "",
				"ARS_READ_CERT": arsCert, "ARS_READ_KEY": arsKey,
			},
			want: ars,
		},
		{
			name:     "health missing pair",
			function: "resolve_health_check_credentials",
			env: map[string]string{
				"CALLER_CERT": "", "CALLER_KEY": "",
				"ARS_READ_CERT": "", "ARS_READ_KEY": "",
			},
			refusal: "service health verification requires CALLER_CERT/CALLER_KEY or ARS_READ_CERT/ARS_READ_KEY",
		},
		{
			name:     "health only cert given",
			function: "resolve_health_check_credentials",
			env:      map[string]string{"CALLER_CERT": callerCert, "CALLER_KEY": ""},
			refusal:  "service health verification requires CALLER_CERT/CALLER_KEY or ARS_READ_CERT/ARS_READ_KEY",
		},
		{
			name:     "health only key given",
			function: "resolve_health_check_credentials",
			env:      map[string]string{"CALLER_CERT": "", "CALLER_KEY": callerKey},
			refusal:  "service health verification requires CALLER_CERT/CALLER_KEY or ARS_READ_CERT/ARS_READ_KEY",
		},
		{
			name:     "health missing cert file is refused",
			function: "resolve_health_check_credentials",
			env:      map[string]string{"CALLER_CERT": missing, "CALLER_KEY": callerKey},
			refusal:  "health-check client cert must point to a readable file: " + missing,
		},
		{
			name:     "health missing key file is refused",
			function: "resolve_health_check_credentials",
			env:      map[string]string{"CALLER_CERT": callerCert, "CALLER_KEY": missing},
			refusal:  "health-check client key must point to a readable file: " + missing,
		},
		{
			name:     "ARS read caller fallback",
			function: "resolve_ars_read_credentials",
			env:      nil,
			want:     caller,
		},
		{
			name:     "ARS read pair preferred over caller",
			function: "resolve_ars_read_credentials",
			env:      map[string]string{"ARS_READ_CERT": arsCert, "ARS_READ_KEY": arsKey},
			want:     ars,
		},
		{
			name:     "ARS read pair alone",
			function: "resolve_ars_read_credentials",
			env: map[string]string{
				"CALLER_CERT": "", "CALLER_KEY": "",
				"ARS_READ_CERT": arsCert, "ARS_READ_KEY": arsKey,
			},
			want: ars,
		},
		{
			name:     "ARS read missing pair",
			function: "resolve_ars_read_credentials",
			env: map[string]string{
				"CALLER_CERT": "", "CALLER_KEY": "",
				"ARS_READ_CERT": "", "ARS_READ_KEY": "",
			},
			refusal: "ARS blob readiness verification requires ARS_READ_CERT/ARS_READ_KEY or CALLER_CERT/CALLER_KEY",
		},
		{
			name:     "ARS read only cert given",
			function: "resolve_ars_read_credentials",
			env: map[string]string{
				"CALLER_CERT": "", "CALLER_KEY": "",
				"ARS_READ_CERT": arsCert, "ARS_READ_KEY": "",
			},
			refusal: "ARS blob readiness verification requires ARS_READ_CERT/ARS_READ_KEY or CALLER_CERT/CALLER_KEY",
		},
		{
			name:     "ARS read missing cert file is refused",
			function: "resolve_ars_read_credentials",
			env:      map[string]string{"ARS_READ_CERT": missing, "ARS_READ_KEY": arsKey},
			refusal:  "ARS read client cert must point to a readable file: " + missing,
		},
		{
			name:     "ARS read missing key file is refused",
			function: "resolve_ars_read_credentials",
			env:      map[string]string{"ARS_READ_CERT": arsCert, "ARS_READ_KEY": missing},
			refusal:  "ARS read client key must point to a readable file: " + missing,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{"CALLER_CERT": callerCert, "CALLER_KEY": callerKey}
			for name, value := range tc.env {
				env[name] = value
			}
			run := BringupChecksRulesCall(t, tc.function, nil, env, nil)
			if tc.refusal != "" {
				BringupChecksRulesRequireRefusal(t, run, tc.refusal)
				return
			}
			BringupChecksRulesRequireSuccess(t, run)
			if run.stdout != tc.want {
				t.Fatalf("function printed %q, want %q", run.stdout, tc.want)
			}
		})
	}
}

func TestBringupChecksRulesServiceHealthSummary(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name     string
		body     []byte
		wantExit int
		wantOut  string
	}{
		{"ready answer", []byte(`{"status":"healthy","ready":true,"service":"execution"}`), 0, "execution: status=healthy ready=true\n"},
		{"not ready answer", []byte(`{"status":"unhealthy","ready":false}`), 1, "fallback: status=unhealthy ready=false\n"},
		{"ready as number one", []byte(`{"status":"healthy","ready":1}`), 1, "fallback: status=healthy ready=false\n"},
		{"ready as string", []byte(`{"status":"healthy","ready":"true"}`), 1, "fallback: status=healthy ready=false\n"},
		{"ready as null", []byte(`{"status":"healthy","ready":null}`), 1, "fallback: status=healthy ready=false\n"},
		{"without ready", []byte(`{"status":"healthy"}`), 1, "fallback: status=healthy ready=false\n"},
		{"JSON list", []byte(`[{"status":"healthy","ready":true}]`), 1, "fallback: health answer is not a JSON object\n"},
		{"JSON null", []byte(`null`), 1, "fallback: health answer is not a JSON object\n"},
		{"JSON string", []byte(`"ready"`), 1, "fallback: health answer is not a JSON object\n"},
		{"not JSON", []byte(`ok`), 1, "fallback: health answer is not valid JSON\n"},
		{"invalid UTF-8", []byte("{\"status\":\"healthy\",\"ready\":true,\"service\":\"exec\xff\"}\n"), 1, "fallback: health answer is not valid UTF-8\n"},
		{"empty service falls back", []byte(`{"service":"","status":"ok","ready":true}`), 0, "fallback: status=ok ready=true\n"},
		{"null service falls back", []byte(`{"service":null,"status":"ok","ready":true}`), 0, "fallback: status=ok ready=true\n"},
		{"present service is named", []byte(`{"service":"artifact-registry","status":"ok","ready":true}`), 0, "artifact-registry: status=ok ready=true\n"},
		{"missing status is empty", []byte(`{"ready":true}`), 0, "fallback: status= ready=true\n"},
	}
	for index, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, fmt.Sprintf("answer-%d", index))
			writeFile(t, path, tc.body, 0o600)
			run := BringupChecksRulesCall(t, "service_health_summary", []string{path, "fallback"}, nil, nil)
			if run.exitCode != tc.wantExit {
				t.Fatalf("summary exited %d, want %d\nstdout:\n%s\nstderr:\n%s", run.exitCode, tc.wantExit, run.stdout, run.stderr)
			}
			if run.stdout != tc.wantOut {
				t.Fatalf("summary printed %q, want %q", run.stdout, tc.wantOut)
			}
			if strings.Contains(run.stderr, "Traceback") {
				t.Fatalf("summary printed a Python traceback:\n%s", run.stderr)
			}
		})
	}
}

func TestBringupChecksRulesServiceHealthBodyTail(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		body    []byte
		wantOut string
		wantErr string
	}{
		{
			name:    "object is printed sorted and indented",
			body:    []byte(`{"b":1,"a":2}`),
			wantErr: "{\n  \"a\": 2,\n  \"b\": 1\n}\n",
		},
		{
			name:    "non JSON body is printed whole",
			body:    []byte("plain failure body\n"),
			wantErr: "plain failure body\n",
		},
		{
			name: "invalid UTF-8 prints nothing",
			body: []byte{0xff, 0xfe, '\n'},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-"))
			writeFile(t, path, tc.body, 0o600)
			run := BringupChecksRulesCall(t, "service_health_body_tail", []string{path}, nil, nil)
			BringupChecksRulesRequireSuccess(t, run)
			if run.stdout != "" {
				t.Fatalf("body tail wrote stdout %q", run.stdout)
			}
			if run.stderr != tc.wantErr {
				t.Fatalf("body tail wrote %q, want %q", run.stderr, tc.wantErr)
			}
			if strings.Contains(run.stderr, "Traceback") {
				t.Fatalf("body tail printed a Python traceback:\n%s", run.stderr)
			}
		})
	}
}

func TestBringupChecksRulesCurlTLSStatusFile(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name     string
		input    []byte
		wantCode string
		wantBody []byte
	}{
		{"last newline carries the status", []byte("line1\nline2\n200"), "200\n", []byte("line1\nline2")},
		{"JSON over several lines", []byte("{\n  \"ready\": true\n}\n503"), "503\n", []byte("{\n  \"ready\": true\n}")},
		{"no newline leaves the file alone", []byte("hello"), "\n", []byte("hello")},
		{"two-digit suffix is not a status", []byte("hello\n20"), "\n", []byte("hello\n20")},
		{"four-digit suffix is not a status", []byte("hello\n0200"), "\n", []byte("hello\n0200")},
		{"letters are not a status", []byte("hello\nabc"), "\n", []byte("hello\nabc")},
		{"non-ASCII digits are not a status", []byte("hello\n\xd9\xa2\xd9\xa0\xd9\xa0"), "\n", []byte("hello\n\xd9\xa2\xd9\xa0\xd9\xa0")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, fmt.Sprintf("status-%d", len(tc.name)))
			writeFile(t, path, tc.input, 0o600)
			run := BringupChecksRulesCall(t, "curl_tls_get_to_file_status", []string{path}, nil, nil)
			BringupChecksRulesRequireSuccess(t, run)
			if run.stdout != tc.wantCode {
				t.Fatalf("status helper printed %q, want %q", run.stdout, tc.wantCode)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read body file: %v", err)
			}
			if !bytes.Equal(got, tc.wantBody) {
				t.Fatalf("body file holds %q, want %q", got, tc.wantBody)
			}
		})
	}
}

func TestBringupChecksRulesCurlTLSGetToFile(t *testing.T) {
	BringupChecksRulesUseSharedStandIns(t)
	dir := t.TempDir()
	body := []byte("healthy body\n")
	bodyFile := filepath.Join(dir, "body")
	writeFile(t, bodyFile, body, 0o600)
	caFile := filepath.Join(dir, "ca.pem")
	writeFile(t, caFile, []byte("ca\n"), 0o600)
	nomadCA := filepath.Join(dir, "nomad-ca.pem")
	writeFile(t, nomadCA, []byte("nomad ca\n"), 0o600)
	certPath := filepath.Join(dir, "client.pem")
	keyPath := filepath.Join(dir, "client.key")
	script := `source scripts/internal/bringup.sh
curl_tls_get_to_file "$1" "$2" "$3" --cert "$4" --key "$5"
rc=$?
printf 'rc=%s\n' "$rc"
printf 'status=%s\n' "${CURL_TLS_GET_TO_FILE_STATUS}"
`
	for _, tc := range []struct {
		name           string
		resolve        string
		status         string
		wantRC         string
		wantStatus     string
		wantResolve    string
		wantHasResolve string
	}{
		{"with resolve", "svc.example:8443:127.0.0.1", "200", "0", "200", "svc.example:8443:127.0.0.1", "1"},
		{"without resolve", "", "200", "0", "200", "", "0"},
		{"curl error status", "", "503", "22", "503", "", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(dir, "out-"+strings.ReplaceAll(tc.name, " ", "-"))
			logFile := filepath.Join(dir, "log-"+strings.ReplaceAll(tc.name, " ", "-"))
			env := map[string]string{
				"BCR_BODY_FILE":   bodyFile,
				"BCR_LOG":         logFile,
				"BCR_HTTP_STATUS": tc.status,
				"CA_CERT":         caFile,
				"NOMAD_CACERT":    nomadCA,
			}
			run := BringupChecksRulesExecute(t, script, env, map[string]string{"curl": BringupChecksRulesCurlStandIn},
				out, "https://svc.example:8443/health", tc.resolve, certPath, keyPath)
			BringupChecksRulesRequireSuccess(t, run)
			wantOut := "rc=" + tc.wantRC + "\nstatus=" + tc.wantStatus + "\n"
			if run.stdout != wantOut {
				t.Fatalf("curl helper printed %q, want %q\nstderr:\n%s", run.stdout, wantOut, run.stderr)
			}
			got, err := os.ReadFile(out)
			if err != nil {
				t.Fatalf("read output file: %v", err)
			}
			if !bytes.Equal(got, body) {
				t.Fatalf("output file holds %q, want %q", got, body)
			}
			rows := BringupChecksRulesReadCurlLog(t, logFile)
			if len(rows) != 1 {
				t.Fatalf("curl calls %d, want 1", len(rows))
			}
			row := rows[0]
			if row.url != "https://svc.example:8443/health" {
				t.Fatalf("curl URL %q", row.url)
			}
			if row.hasResolve != tc.wantHasResolve || row.resolve != tc.wantResolve {
				t.Fatalf("curl resolve has=%q value=%q, want has=%q value=%q", row.hasResolve, row.resolve, tc.wantHasResolve, tc.wantResolve)
			}
			if row.cacert != caFile {
				t.Fatalf("curl trusted %q, want CA_CERT %q", row.cacert, caFile)
			}
			if row.cert != certPath || row.key != keyPath {
				t.Fatalf("curl presented cert %q key %q, want %q %q", row.cert, row.key, certPath, keyPath)
			}
			if row.failWithBody != "1" {
				t.Fatalf("curl did not pass --fail-with-body: %+v", row)
			}
		})
	}
}

func TestBringupChecksRulesCurlTLSGetToFilePassesTheURLLast(t *testing.T) {
	work := t.TempDir()
	out := filepath.Join(work, "answer")
	caFile := filepath.Join(work, "ca.pem")
	certFile := filepath.Join(work, "client.pem")
	keyFile := filepath.Join(work, "client.key")
	for _, path := range []string{caFile, certFile, keyFile} {
		writeFile(t, path, []byte("stand-in\n"), 0o600)
	}
	script := `source "$1"
cd "$2"
curl_tls_get_to_file "$3" "$4" "" --cert "$5" --key "$6"
rc=$?
printf 'rc=%s\n' "$rc"
printf 'status=[%s]\n' "${CURL_TLS_GET_TO_FILE_STATUS:-}"
`
	env := map[string]string{"CA_CERT": caFile, "LC_ALL": "C"}
	run := BringupChecksRulesExecute(t, script, env, nil,
		repoPath("scripts/internal/bringup.sh"), work, out, "-K", certFile, keyFile)
	if run.stdout != "rc=2\nstatus=[]\n" {
		t.Fatalf("curl helper printed %q, want rc=2 and no status\nstderr:\n%s", run.stdout, run.stderr)
	}
	if !strings.Contains(run.stderr, "option -K: requires parameter") {
		t.Fatalf("curl helper did not let curl refuse the option-like URL as a missing option parameter:\n%s", run.stderr)
	}
	if entries, err := os.ReadDir(work); err != nil {
		t.Fatalf("read work folder: %v", err)
	} else if len(entries) != 4 {
		t.Fatalf("work folder holds %d entries, want the four inputs and answer file", len(entries))
	}
}

func BringupChecksRulesRunServiceReady(t *testing.T, env map[string]string, url string, resolve string) BringupChecksRulesRun {
	t.Helper()
	bins := map[string]string{"curl": BringupChecksRulesCurlStandIn}
	return BringupChecksRulesCall(t, "check_service_ready_once", []string{"artifact-registry", url, resolve}, env, bins)
}

func TestBringupChecksRulesCheckServiceReadyOnce(t *testing.T) {
	BringupChecksRulesUseSharedStandIns(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	nomadCA := filepath.Join(dir, "nomad-ca.pem")
	callerCert := filepath.Join(dir, "caller-cert.pem")
	callerKey := filepath.Join(dir, "caller-key.pem")
	arsCert := filepath.Join(dir, "ars-cert.pem")
	arsKey := filepath.Join(dir, "ars-key.pem")
	for _, path := range []string{caFile, nomadCA, callerCert, callerKey, arsCert, arsKey} {
		writeFile(t, path, []byte("stand-in\n"), 0o600)
	}
	baseEnv := func(t *testing.T, body []byte, status string) (map[string]string, string, string) {
		t.Helper()
		bodyFile, logFile := BringupChecksRulesWriteHealthCurlFiles(t, t.TempDir(), body)
		return map[string]string{
			"BCR_BODY_FILE":   bodyFile,
			"BCR_LOG":         logFile,
			"BCR_HTTP_STATUS": status,
			"CA_CERT":         caFile,
			"NOMAD_CACERT":    nomadCA,
			"CALLER_CERT":     callerCert,
			"CALLER_KEY":      callerKey,
			"ARS_READ_CERT":   arsCert,
			"ARS_READ_KEY":    arsKey,
		}, bodyFile, logFile
	}
	t.Run("ready answer", func(t *testing.T) {
		body := []byte("{\"status\":\"healthy\",\"ready\":true,\"service\":\"execution\"}\n")
		env, _, logFile := baseEnv(t, body, "200")
		run := BringupChecksRulesRunServiceReady(t, env, "https://svc.example:8443", "svc.example:8443:127.0.0.1")
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "execution: status=healthy ready=true\n" || run.stderr != "" {
			t.Fatalf("ready output %q / %q", run.stdout, run.stderr)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
		rows := BringupChecksRulesReadCurlLog(t, logFile)
		if len(rows) != 1 {
			t.Fatalf("curl calls %d, want 1", len(rows))
		}
		row := rows[0]
		if row.url != "https://svc.example:8443/health" {
			t.Fatalf("health URL %q", row.url)
		}
		if row.hasResolve != "1" || row.resolve != "svc.example:8443:127.0.0.1" {
			t.Fatalf("health resolve has=%q value=%q", row.hasResolve, row.resolve)
		}
		if row.cacert != caFile {
			t.Fatalf("health trusted %q, want CA_CERT %q", row.cacert, caFile)
		}
		if row.cert != callerCert || row.key != callerKey {
			t.Fatalf("health presented cert %q key %q, want caller pair", row.cert, row.key)
		}
		if row.failWithBody != "1" {
			t.Fatalf("health curl lacks --fail-with-body: %+v", row)
		}
	})
	t.Run("ARS read pair when caller unset", func(t *testing.T) {
		body := []byte("{\"status\":\"ok\",\"ready\":true}\n")
		env, _, logFile := baseEnv(t, body, "200")
		env["CALLER_CERT"] = ""
		env["CALLER_KEY"] = ""
		run := BringupChecksRulesRunServiceReady(t, env, "https://ars.example:8443", "")
		BringupChecksRulesRequireSuccess(t, run)
		rows := BringupChecksRulesReadCurlLog(t, logFile)
		if len(rows) != 1 {
			t.Fatalf("curl calls %d, want 1", len(rows))
		}
		if rows[0].cert != arsCert || rows[0].key != arsKey {
			t.Fatalf("health presented cert %q key %q, want ARS read pair", rows[0].cert, rows[0].key)
		}
	})
	for _, status := range []string{"201", "204", "206", "302", "503"} {
		t.Run("status "+status, func(t *testing.T) {
			body := []byte("{\"status\":\"healthy\",\"ready\":true}\n")
			env, _, _ := baseEnv(t, body, status)
			run := BringupChecksRulesRunServiceReady(t, env, "https://svc.example:8443", "")
			BringupChecksRulesRequireRefusal(t, run, "HTTP "+status)
			if run.stdout != "" {
				t.Fatalf("status %s wrote stdout %q", status, run.stdout)
			}
			BringupChecksRulesRequireEmptyDir(t, run.temp)
		})
	}
	t.Run("missing status is refused", func(t *testing.T) {
		body := []byte("{\"status\":\"healthy\",\"ready\":true}\n")
		env, _, _ := baseEnv(t, body, "200")
		env["BCR_OMIT_WRITE_OUT"] = "1"
		run := BringupChecksRulesRunServiceReady(t, env, "https://svc.example:8443", "")
		BringupChecksRulesRequireRefusal(t, run, "status missing")
		if run.stdout != "" {
			t.Fatalf("missing status wrote stdout %q", run.stdout)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	t.Run("not ready reason and body are shown", func(t *testing.T) {
		body := []byte("{\"status\":\"unhealthy\",\"ready\":false}\n")
		env, _, _ := baseEnv(t, body, "200")
		run := BringupChecksRulesRunServiceReady(t, env, "https://svc.example:8443", "")
		BringupChecksRulesRequireRefusal(t, run, "artifact-registry: status=unhealthy ready=false")
		if !strings.Contains(run.stderr, "\"ready\": false") || !strings.Contains(run.stderr, "\"status\": \"unhealthy\"") {
			t.Fatalf("not-ready body tail missing:\n%s", run.stderr)
		}
		if run.stdout != "" {
			t.Fatalf("not-ready wrote stdout %q", run.stdout)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	t.Run("non JSON body is shown", func(t *testing.T) {
		body := []byte("plain failure body\n")
		env, _, _ := baseEnv(t, body, "200")
		run := BringupChecksRulesRunServiceReady(t, env, "https://svc.example:8443", "")
		BringupChecksRulesRequireRefusal(t, run, "artifact-registry: health answer is not valid JSON")
		if !strings.Contains(run.stderr, "plain failure body") {
			t.Fatalf("non-JSON body missing from stderr:\n%s", run.stderr)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	t.Run("credential refusal stops before curl", func(t *testing.T) {
		body := []byte("{\"status\":\"healthy\",\"ready\":true}\n")
		env, _, logFile := baseEnv(t, body, "200")
		env["CALLER_CERT"] = ""
		env["CALLER_KEY"] = ""
		env["ARS_READ_CERT"] = ""
		env["ARS_READ_KEY"] = ""
		run := BringupChecksRulesRunServiceReady(t, env, "https://svc.example:8443", "")
		BringupChecksRulesRequireRefusal(t, run, "service health verification requires CALLER_CERT/CALLER_KEY or ARS_READ_CERT/ARS_READ_KEY")
		if _, err := os.Stat(logFile); !os.IsNotExist(err) {
			t.Fatalf("credential refusal made a curl call: %v", err)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
}

const BringupChecksRulesSleepStandIn = `#!/bin/sh
if [ -n "${BCR_SLEEP_LOG:-}" ]; then
  printf 'sleep\n' >> "$BCR_SLEEP_LOG"
fi
exit 0
`

func TestBringupChecksRulesWaitForServiceReady(t *testing.T) {
	BringupChecksRulesUseSharedStandIns(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	callerCert := filepath.Join(dir, "caller-cert.pem")
	callerKey := filepath.Join(dir, "caller-key.pem")
	for _, path := range []string{caFile, callerCert, callerKey} {
		writeFile(t, path, []byte("stand-in\n"), 0o600)
	}
	makeEnv := func(t *testing.T, body []byte) (map[string]string, string) {
		t.Helper()
		bodyFile, logFile := BringupChecksRulesWriteHealthCurlFiles(t, t.TempDir(), body)
		return map[string]string{
			"BCR_BODY_FILE":   bodyFile,
			"BCR_LOG":         logFile,
			"BCR_HTTP_STATUS": "200",
			"CA_CERT":         caFile,
			"CALLER_CERT":     callerCert,
			"CALLER_KEY":      callerKey,
		}, logFile
	}
	bins := map[string]string{"curl": BringupChecksRulesCurlStandIn}
	t.Run("default timeout succeeds on a ready answer", func(t *testing.T) {
		env, _ := makeEnv(t, []byte("{\"status\":\"healthy\",\"ready\":true}\n"))
		run := BringupChecksRulesCall(t, "wait_for_service_ready", []string{"artifact-registry", "https://svc.example:8443"}, env, bins)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "artifact-registry: status=healthy ready=true\n" || run.stderr != "" {
			t.Fatalf("wait success output %q / %q", run.stdout, run.stderr)
		}
	})
	t.Run("zero timeout checks nothing", func(t *testing.T) {
		env, logFile := makeEnv(t, []byte("{\"status\":\"healthy\",\"ready\":true}\n"))
		run := BringupChecksRulesCall(t, "wait_for_service_ready", []string{"artifact-registry", "https://svc.example:8443", "", "0"}, env, bins)
		if run.exitCode == 0 {
			t.Fatalf("zero timeout succeeded:\n%s", run.stdout)
		}
		if _, err := os.Stat(logFile); !os.IsNotExist(err) {
			t.Fatalf("zero timeout made a curl call: %v", err)
		}
	})
	t.Run("retry sleeps and prints the successful summary to stdout", func(t *testing.T) {
		readyBody := []byte("{\"status\":\"healthy\",\"ready\":true}\n")
		notReady := t.TempDir()
		failBody := filepath.Join(notReady, "failure")
		writeFile(t, failBody, []byte("{\"status\":\"unhealthy\",\"ready\":false}\n"), 0o600)
		marker := filepath.Join(notReady, "failed-once")
		env, _ := makeEnv(t, readyBody)
		env["BCR_FIRST_CALL_FAIL_MARKER"] = marker
		env["BCR_FIRST_CALL_BODY_FILE"] = failBody
		env["BCR_FIRST_CALL_STATUS"] = "200"
		sleepLog := filepath.Join(notReady, "sleep.log")
		env["BCR_SLEEP_LOG"] = sleepLog
		runBins := map[string]string{"curl": BringupChecksRulesCurlStandIn, "sleep": BringupChecksRulesSleepStandIn}
		run := BringupChecksRulesCall(t, "wait_for_service_ready", []string{"artifact-registry", "https://svc.example:8443", "", "5"}, env, runBins)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "artifact-registry: status=healthy ready=true\n" || run.stderr != "" {
			t.Fatalf("retry output %q / %q", run.stdout, run.stderr)
		}
		sleeps, err := os.ReadFile(sleepLog)
		if err != nil {
			t.Fatalf("read sleep log: %v", err)
		}
		if strings.Count(string(sleeps), "sleep\n") != 1 {
			t.Fatalf("sleep log %q, want one sleep", sleeps)
		}
	})
	t.Run("timeout writes its error to stderr and returns failure", func(t *testing.T) {
		env, _ := makeEnv(t, []byte("{\"status\":\"unhealthy\",\"ready\":false}\n"))
		run := BringupChecksRulesCall(t, "wait_for_service_ready", []string{"artifact-registry", "https://svc.example:8443", "", "2"}, env, bins)
		if run.exitCode == 0 || run.stdout != "" || !strings.Contains(run.stderr, "status=unhealthy ready=false") {
			t.Fatalf("timed-out wait: exit=%d stdout=%q stderr=%q", run.exitCode, run.stdout, run.stderr)
		}
	})
}

const BringupChecksRulesObserverToken = "9d934051-6f7e-4a81-b2c3-d4e5f6a7b8c9"

const BringupChecksRulesNomadAgentSelfDefault = `{"config":{"DevMode":false,` +
	`"Client":{"Options":{"driver.allowlist":"docker"}},` +
	`"Plugins":[{"Name":"docker","Config":{"allow_privileged":false,` +
	`"allow_caps":["chown","dac_override","fowner","kill","setgid","setuid","setpcap"]}}],` +
	`"TLSConfig":{"EnableHTTP":true,"EnableRPC":true,"TLSMinVersion":"tls13",` +
	`"VerifyServerHostname":true,"RPCUpgradeMode":false}},` +
	`"stats":{"serf":{"encrypted":"true"}}}`

const BringupChecksRulesNomadNodeDetailDefault = `{"Attributes":{"cpu.totalcompute":"4000"},` +
	`"Drivers":{"docker":{"Healthy":true,"HealthDescription":"Healthy"}},` +
	`"NodeResources":{"Networks":[{"Mode":"bridge","Device":"nomad"},` +
	`{"Mode":"host","Device":"lo","CIDR":"127.0.0.1/32","IP":"127.0.0.1"}]}}`

const BringupChecksRulesNomadNodesDefault = `[{"ID":"node-1","Name":"fixture","Status":"ready"}]`

const BringupChecksRulesNomadCurlStandIn = `#!/bin/bash
set -u
fixture="${BCR_NOMAD_FIXTURE:?}"
log="${BCR_NOMAD_LOG:-}"
url=""
wformat=""
config=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--write-out" ]; then
    wformat="$arg"
    prev=""
    continue
  fi
  if [ "$prev" = "--config" ]; then
    config="$arg"
    prev=""
    continue
  fi
  if [ "$arg" = "--write-out" ]; then
    prev="--write-out"
    continue
  fi
  if [ "$arg" = "--config" ]; then
    prev="--config"
    continue
  fi
  case "$arg" in
    https://*) url="$arg" ;;
  esac
done
if [ -n "$log" ]; then
  config_text=""
  if [ -n "$config" ] && [ -r "$config" ]; then
    config_text="$(cat "$config" 2>/dev/null || true)"
  fi
  printf 'url=%s|config=%s\n' "$url" "$config_text" >> "$log"
fi
if [ -n "${BCR_NOMAD_FAIL_PATH:-}" ]; then
  case "$url" in
    *"$BCR_NOMAD_FAIL_PATH"*)
      printf 'nomad curl stand-in forced failure for %s\n' "$url" >&2
      exit 22
      ;;
  esac
fi
if [ -n "${BCR_NOMAD_FAIL_FIRST_LEADER:-}" ]; then
  case "$url" in
    */v1/status/leader)
      if [ ! -e "${BCR_NOMAD_FAIL_MARKER:?}" ]; then
        : > "$BCR_NOMAD_FAIL_MARKER"
        printf 'nomad curl stand-in: leader not ready\n' >&2
        exit 7
      fi
      ;;
  esac
fi
first_bad_leader=0
if [ -n "${BCR_NOMAD_FIRST_LEADER_BAD_MARKER:-}" ]; then
  case "$url" in
    */v1/status/leader)
      if [ ! -e "$BCR_NOMAD_FIRST_LEADER_BAD_MARKER" ]; then
        : > "$BCR_NOMAD_FIRST_LEADER_BAD_MARKER"
        first_bad_leader=1
      fi
      ;;
  esac
fi
first_error_leader=0
if [ -n "${BCR_NOMAD_LEADER_FIRST_ERROR_MARKER:-}" ]; then
  case "$url" in
    */v1/status/leader)
      if [ ! -e "$BCR_NOMAD_LEADER_FIRST_ERROR_MARKER" ]; then
        : > "$BCR_NOMAD_LEADER_FIRST_ERROR_MARKER"
        first_error_leader=1
      fi
      ;;
  esac
fi
status=200
body=""
case "$url" in
  */v1/status/leader)
    if [ "$first_error_leader" = 1 ]; then
      body="$(cat "$fixture/leader")"
      status=500
    elif [ "$first_bad_leader" = 1 ]; then
      body='""'
      status="${BCR_NOMAD_LEADER_STATUS:-200}"
    else
      body="$(cat "$fixture/leader")"
      status="${BCR_NOMAD_LEADER_STATUS:-200}"
    fi
    if [ -n "${BCR_NOMAD_LEADER_STDERR:-}" ]; then
      printf '%s\n' "$BCR_NOMAD_LEADER_STDERR" >&2
    fi
    ;;
  */v1/acl/token/self)
    body="$(cat "$fixture/acl-self")"
    ;;
  */v1/acl/policy/anonymous)
    status="$(cat "$fixture/policy-status")"
    ;;
  */v1/agent/self)
    body="$(cat "$fixture/agent-self")"
    ;;
  */v1/nodes)
    body="$(cat "$fixture/nodes")"
    ;;
  *)
    printf 'nomad curl stand-in: unexpected URL %s\n' "$url" >&2
    exit 97
    ;;
esac
printf '%s' "$body"
if [ -n "$wformat" ]; then
  http_code='%{http_code}'
  printf '%s' "${wformat//"$http_code"/$status}"
fi
if [ "$status" -ge 400 ]; then
  case " $* " in
    *" --fail "*|*" --fail-with-body "*)
      printf 'curl: (22) The requested URL returned error: %s\n' "$status" >&2
      exit 22
      ;;
  esac
fi
`

func BringupChecksRulesNewNomadFixture(t *testing.T, serverURL string, material BringupChecksRulesTLSMaterial) (map[string]string, map[string]string, string) {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "leader"), []byte("\"127.0.0.1:4647\"\n"), 0o600)
	writeFile(t, filepath.Join(dir, "acl-self"), []byte("{\"AccessorID\":\"anonymous\",\"Name\":\"Anonymous Token\",\"Type\":\"client\"}\n"), 0o600)
	writeFile(t, filepath.Join(dir, "agent-self"), []byte(BringupChecksRulesNomadAgentSelfDefault+"\n"), 0o600)
	writeFile(t, filepath.Join(dir, "nodes"), []byte(BringupChecksRulesNomadNodesDefault+"\n"), 0o600)
	writeFile(t, filepath.Join(dir, "policy-status"), []byte("404\n"), 0o600)
	tokenFile := filepath.Join(dir, "observer-token")
	writeFile(t, tokenFile, []byte(BringupChecksRulesObserverToken+"\n"), 0o600)
	logFile := filepath.Join(dir, "curl.log")
	env := map[string]string{
		"NOMAD_ADDR":        serverURL,
		"NOMAD_CACERT":      material.caFile,
		"NOMAD_TOKEN_FILE":  tokenFile,
		"BCR_NOMAD_FIXTURE": dir,
		"BCR_NOMAD_LOG":     logFile,
	}
	bins := map[string]string{"curl": BringupChecksRulesNomadCurlStandIn}
	return env, bins, dir
}

func BringupChecksRulesNomadDetailHandler(counter *atomic.Int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/node/") {
			counter.Add(1)
		}
		if r.URL.Path != "/v1/node/node-1" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Nomad-Token") != BringupChecksRulesObserverToken {
			http.Error(w, "permission denied", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, BringupChecksRulesNomadNodeDetailDefault)
	}
}

func TestBringupChecksRulesWaitForNomadReady(t *testing.T) {
	BringupChecksRulesUseSharedStandIns(t)
	material := BringupChecksRulesNewTLSMaterial(t)
	var detailRequests atomic.Int64
	serverURL := BringupChecksRulesStartTLSServer(t, BringupChecksRulesNomadDetailHandler(&detailRequests), material, 0)
	t.Run("default timeout succeeds on a ready Nomad", func(t *testing.T) {
		env, bins, _ := BringupChecksRulesNewNomadFixture(t, serverURL, material)
		run := BringupChecksRulesCall(t, "wait_for_nomad_ready", nil, env, bins)
		BringupChecksRulesRequireSuccess(t, run)
		if !strings.Contains(run.stdout, "nomad: leader=127.0.0.1:4647 mode=non-dev ready_nodes=1 schedulable_nodes=1 fixture:cpu.totalcompute=4000") {
			t.Fatalf("wait output lacks Nomad summary:\n%s", run.stdout)
		}
		if !strings.Contains(run.stdout, "submit-ready-mode: natural") || run.stderr != "" {
			t.Fatalf("wait output %q / %q", run.stdout, run.stderr)
		}
	})
	t.Run("timeout writes its error to stderr and returns failure", func(t *testing.T) {
		env, bins, _ := BringupChecksRulesNewNomadFixture(t, serverURL, material)
		env["BCR_NOMAD_FAIL_PATH"] = "/v1/status/leader"
		run := BringupChecksRulesCall(t, "wait_for_nomad_ready", []string{"2"}, env, bins)
		if run.exitCode == 0 || run.stdout != "" || !strings.Contains(run.stderr, "forced failure for") {
			t.Fatalf("timed-out wait: exit=%d stdout=%q stderr=%q", run.exitCode, run.stdout, run.stderr)
		}
	})
	t.Run("zero timeout checks nothing", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, serverURL, material)
		run := BringupChecksRulesCall(t, "wait_for_nomad_ready", []string{"0"}, env, bins)
		if run.exitCode == 0 {
			t.Fatalf("zero timeout succeeded:\n%s", run.stdout)
		}
		if _, err := os.Stat(filepath.Join(dir, "curl.log")); !os.IsNotExist(err) {
			t.Fatalf("zero timeout made a Nomad request: %v", err)
		}
	})
	t.Run("retry sleeps and prints the successful summary to stdout", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, serverURL, material)
		marker := filepath.Join(dir, "leader-failed-once")
		env["BCR_NOMAD_FAIL_FIRST_LEADER"] = "1"
		env["BCR_NOMAD_FAIL_MARKER"] = marker
		sleepLog := filepath.Join(dir, "sleep.log")
		env["BCR_SLEEP_LOG"] = sleepLog
		bins["sleep"] = BringupChecksRulesSleepStandIn
		run := BringupChecksRulesCall(t, "wait_for_nomad_ready", []string{"5"}, env, bins)
		BringupChecksRulesRequireSuccess(t, run)
		if !strings.Contains(run.stdout, "nomad: leader=127.0.0.1:4647 mode=non-dev") || run.stderr != "" {
			t.Fatalf("retry output %q / %q", run.stdout, run.stderr)
		}
		sleeps, err := os.ReadFile(sleepLog)
		if err != nil {
			t.Fatalf("read sleep log: %v", err)
		}
		if strings.Count(string(sleeps), "sleep\n") != 1 {
			t.Fatalf("sleep log %q, want one sleep", sleeps)
		}
	})
}

func TestBringupChecksRulesWaitForNomadLeader(t *testing.T) {
	BringupChecksRulesUseSharedStandIns(t)
	material := BringupChecksRulesNewTLSMaterial(t)
	t.Run("default timeout accepts a quoted leader", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, "https://nomad.example:4646", material)
		env["BCR_NOMAD_LEADER_STDERR"] = "stand-in curl noise"
		run := BringupChecksRulesCall(t, "wait_for_nomad_leader", nil, env, bins)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "" || run.stderr != "" {
			t.Fatalf("leader wait output %q / %q", run.stdout, run.stderr)
		}
		log, err := os.ReadFile(filepath.Join(dir, "curl.log"))
		if err != nil {
			t.Fatalf("read curl log: %v", err)
		}
		if strings.Count(string(log), "/v1/status/leader") != 1 {
			t.Fatalf("curl log %q, want one leader request", log)
		}
	})
	t.Run("zero timeout checks nothing", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, "https://nomad.example:4646", material)
		run := BringupChecksRulesCall(t, "wait_for_nomad_leader", []string{"0"}, env, bins)
		BringupChecksRulesRequireRefusal(t, run, "nomad: no leader at https://nomad.example:4646 within 0s")
		if _, err := os.Stat(filepath.Join(dir, "curl.log")); !os.IsNotExist(err) {
			t.Fatalf("zero timeout made a curl call: %v", err)
		}
	})
	t.Run("retry sleeps until a leader appears", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, "https://nomad.example:4646", material)
		marker := filepath.Join(dir, "bad-leader-once")
		env["BCR_NOMAD_FIRST_LEADER_BAD_MARKER"] = marker
		sleepLog := filepath.Join(dir, "sleep.log")
		env["BCR_SLEEP_LOG"] = sleepLog
		bins["sleep"] = BringupChecksRulesSleepStandIn
		run := BringupChecksRulesCall(t, "wait_for_nomad_leader", []string{"5"}, env, bins)
		BringupChecksRulesRequireSuccess(t, run)
		sleeps, err := os.ReadFile(sleepLog)
		if err != nil {
			t.Fatalf("read sleep log: %v", err)
		}
		if strings.Count(string(sleeps), "sleep\n") != 1 {
			t.Fatalf("sleep log %q, want one sleep", sleeps)
		}
	})
	t.Run("HTTP error status is not accepted without --fail", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, "https://nomad.example:4646", material)
		env["BCR_NOMAD_LEADER_FIRST_ERROR_MARKER"] = filepath.Join(dir, "leader-error-once")
		sleepLog := filepath.Join(dir, "sleep.log")
		env["BCR_SLEEP_LOG"] = sleepLog
		bins["sleep"] = BringupChecksRulesSleepStandIn
		run := BringupChecksRulesCall(t, "wait_for_nomad_leader", []string{"5"}, env, bins)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "" || run.stderr != "" {
			t.Fatalf("leader wait output %q / %q", run.stdout, run.stderr)
		}
		sleeps, err := os.ReadFile(sleepLog)
		if err != nil {
			t.Fatalf("read sleep log: %v", err)
		}
		if strings.Count(string(sleeps), "sleep\n") != 1 {
			t.Fatalf("sleep log %q, want one sleep", sleeps)
		}
		log, err := os.ReadFile(filepath.Join(dir, "curl.log"))
		if err != nil {
			t.Fatalf("read curl log: %v", err)
		}
		if strings.Count(string(log), "/v1/status/leader") != 2 {
			t.Fatalf("curl log %q, want two leader requests", log)
		}
	})
}

func BringupChecksRulesWriteSummaryInputs(t *testing.T, leader []byte, nodes []byte, agent []byte) (string, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	leaderPath := filepath.Join(dir, "leader")
	nodesPath := filepath.Join(dir, "nodes")
	agentPath := filepath.Join(dir, "agent")
	tokenPath := filepath.Join(dir, "token")
	writeFile(t, leaderPath, leader, 0o600)
	writeFile(t, nodesPath, nodes, 0o600)
	writeFile(t, agentPath, agent, 0o600)
	writeFile(t, tokenPath, []byte("token-abc\n"), 0o600)
	return leaderPath, nodesPath, agentPath, tokenPath
}

func BringupChecksRulesRunSummary(t *testing.T, baseURL string, material BringupChecksRulesTLSMaterial,
	leader string, nodes string, agent string) BringupChecksRulesRun {
	t.Helper()
	leaderPath, nodesPath, agentPath, tokenPath := BringupChecksRulesWriteSummaryInputs(t, []byte(leader), []byte(nodes), []byte(agent))
	args := []string{baseURL, leaderPath, nodesPath, agentPath, tokenPath, material.caFile}
	return BringupChecksRulesCall(t, "nomad_ready_summary", args, nil, nil)
}

func BringupChecksRulesDefaultSummary() (string, string, string) {
	return "\"127.0.0.1:4647\"\n", BringupChecksRulesNomadNodesDefault + "\n", BringupChecksRulesNomadAgentSelfDefault + "\n"
}

func BringupChecksRulesSummaryDetailServer(t *testing.T, material BringupChecksRulesTLSMaterial, detail string, requests *atomic.Int64) string {
	t.Helper()
	handler := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/node/") {
			requests.Add(1)
		}
		if r.URL.Path != "/v1/node/node-1" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Nomad-Token") != "token-abc" {
			http.Error(w, "permission denied", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, detail)
	}
	return BringupChecksRulesStartTLSServer(t, http.HandlerFunc(handler), material, 0)
}

func BringupChecksRulesClosedURL(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed-port stand-in: %v", err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	return "https://" + addr
}

func BringupChecksRulesNodeDetail(cpuJSON string, dockerJSON string, resourcesJSON string) string {
	return `{"Attributes":{"cpu.totalcompute":` + cpuJSON + `},"Drivers":{"docker":` + dockerJSON + `},"NodeResources":` + resourcesJSON + `}`
}

func TestBringupChecksRulesNomadReadySummaryPreDetailRules(t *testing.T) {
	material := BringupChecksRulesNewTLSMaterial(t)
	leader, nodes, agent := BringupChecksRulesDefaultSummary()
	closedURL := BringupChecksRulesClosedURL(t)
	var goodRequests atomic.Int64
	goodURL := BringupChecksRulesSummaryDetailServer(t, material, BringupChecksRulesNomadNodeDetailDefault, &goodRequests)
	BringupChecksRulesRequireSuccess(t, BringupChecksRulesRunSummary(t, goodURL, material, leader, nodes, agent))
	t.Run("leader must be a non-empty JSON string", func(t *testing.T) {
		for _, badLeader := range []string{"\"\"\n", "\"   \"\n", "null\n", "123\n", "[\"x\"]\n"} {
			run := BringupChecksRulesRunSummary(t, goodURL, material, badLeader, nodes, agent)
			BringupChecksRulesRequireRefusal(t, run, "nomad: leader missing")
		}
	})
	t.Run("dev mode Nomad is refused", func(t *testing.T) {
		run := BringupChecksRulesRunSummary(t, goodURL, material, leader, nodes, `{"config":{"DevMode":true}}`)
		BringupChecksRulesRequireRefusal(t, run, "nomad: agent is running in -dev mode")
	})
	t.Run("node list read failures", func(t *testing.T) {
		leaderPath, _, agentPath, tokenPath := BringupChecksRulesWriteSummaryInputs(t, []byte(leader), []byte(nodes), []byte(agent))
		missingNodes := filepath.Join(t.TempDir(), "missing")
		run := BringupChecksRulesCall(t, "nomad_ready_summary", []string{closedURL, leaderPath, missingNodes, agentPath, tokenPath, material.caFile}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "nomad: the node list could not be read")
		run = BringupChecksRulesRunSummary(t, closedURL, material, leader, `{not json`, agent)
		BringupChecksRulesRequireRefusal(t, run, "nomad: the node list could not be read")
		run = BringupChecksRulesRunSummary(t, closedURL, material, leader, "", agent)
		BringupChecksRulesRequireRefusal(t, run, "nomad: the node list could not be read")
	})
	t.Run("non UTF-8 node list is refused without a traceback", func(t *testing.T) {
		leaderPath, _, agentPath, tokenPath := BringupChecksRulesWriteSummaryInputs(t, []byte(leader), []byte{0xff}, []byte(agent))
		missingPath := filepath.Join(t.TempDir(), "missing")
		run := BringupChecksRulesCall(t, "nomad_ready_summary",
			[]string{closedURL, leaderPath, missingPath, agentPath, tokenPath, material.caFile}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "nomad: the node list could not be read")
		nonUTF8 := filepath.Join(t.TempDir(), "nodes-non-utf8")
		writeFile(t, nonUTF8, []byte{0xff, '\n'}, 0o600)
		run = BringupChecksRulesCall(t, "nomad_ready_summary", []string{closedURL, leaderPath, nonUTF8, agentPath, tokenPath, material.caFile}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "nomad: the node list could not be read")
		if strings.Contains(run.stderr, "Traceback") {
			t.Fatalf("non-UTF-8 node list printed a traceback:\n%s", run.stderr)
		}
	})
	t.Run("node list must be a list of objects", func(t *testing.T) {
		for _, badNodes := range []string{"{}\n", "null\n", "[\"ready\"]\n", "7\n"} {
			run := BringupChecksRulesRunSummary(t, closedURL, material, leader, badNodes, agent)
			BringupChecksRulesRequireRefusal(t, run, "nomad: the node list is not a JSON list of objects")
		}
	})
	t.Run("ready status is exact", func(t *testing.T) {
		var requests atomic.Int64
		serverURL := BringupChecksRulesSummaryDetailServer(t, material, BringupChecksRulesNomadNodeDetailDefault, &requests)
		run := BringupChecksRulesRunSummary(t, serverURL, material, leader, `[{"ID":"node-1","Name":"one","Status":"Ready"}]`+"\n", agent)
		BringupChecksRulesRequireRefusal(t, run, "nomad: no ready client nodes")
		if got := requests.Load(); got != 0 {
			t.Fatalf("status Ready made %d detail requests, want 0", got)
		}
	})
	t.Run("more than one ready node is refused before detail lookup", func(t *testing.T) {
		var requests atomic.Int64
		serverURL := BringupChecksRulesSummaryDetailServer(t, material, BringupChecksRulesNomadNodeDetailDefault, &requests)
		for _, tc := range []struct {
			name  string
			nodes string
			want  string
		}{
			{
				"two named ready nodes",
				`[{"ID":"node-1","Name":"one","Status":"ready"},` +
					`{"ID":"node-2","Name":"two","Status":"ready"}]`,
				"nomad: 2 ready client nodes (one, two); ES supports exactly one: stop the others",
			},
			{
				"names are trimmed",
				`[{"ID":"n1","Name":" one ","Status":"ready"},` +
					`{"ID":"n2","Name":"two","Status":"ready"}]`,
				"nomad: 2 ready client nodes (one, two); ES supports exactly one: stop the others",
			},
			{
				"missing name falls back to ID",
				`[{"ID":"n1","Status":"ready"},{"ID":"n2","Name":"two","Status":"ready"}]`,
				"nomad: 2 ready client nodes (n1, two); ES supports exactly one: stop the others",
			},
			{
				"missing name and ID is unknown",
				`[{"Status":"ready"},{"ID":"node-2","Status":"ready"}]`,
				"nomad: 2 ready client nodes (unknown, node-2); ES supports exactly one: stop the others",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				requests.Store(0)
				run := BringupChecksRulesRunSummary(t, serverURL, material, leader, tc.nodes+"\n", agent)
				BringupChecksRulesRequireRefusal(t, run, tc.want)
				if got := requests.Load(); got != 0 {
					t.Fatalf("multi-node refusal made %d detail requests, want 0", got)
				}
			})
		}
	})
	t.Run("node without ID is refused before detail lookup", func(t *testing.T) {
		var requests atomic.Int64
		serverURL := BringupChecksRulesSummaryDetailServer(t, material, BringupChecksRulesNomadNodeDetailDefault, &requests)
		run := BringupChecksRulesRunSummary(t, serverURL, material, leader, `[{"Name":"only","Status":"ready"}]`+"\n", agent)
		BringupChecksRulesRequireRefusal(t, run, "only=missing-id")
		if got := requests.Load(); got != 0 {
			t.Fatalf("missing-ID refusal made %d detail requests, want 0", got)
		}
	})
}

func TestBringupChecksRulesNomadReadySummaryNodeRules(t *testing.T) {
	material := BringupChecksRulesNewTLSMaterial(t)
	leader, nodes, agent := BringupChecksRulesDefaultSummary()
	t.Run("valid node is schedulable", func(t *testing.T) {
		var requests atomic.Int64
		serverURL := BringupChecksRulesSummaryDetailServer(t, material, BringupChecksRulesNomadNodeDetailDefault, &requests)
		run := BringupChecksRulesRunSummary(t, serverURL, material, leader, nodes, agent)
		BringupChecksRulesRequireSuccess(t, run)
		want := "nomad: leader=127.0.0.1:4647 mode=non-dev ready_nodes=1 schedulable_nodes=1 fixture:cpu.totalcompute=4000\n"
		if run.stdout != want || run.stderr != "" {
			t.Fatalf("summary output %q / %q, want %q", run.stdout, run.stderr, want)
		}
	})
	for _, tc := range []struct {
		name   string
		detail string
		want   string
	}{
		{"cpu one is positive", BringupChecksRulesNodeDetail(`"1"`, `{"Healthy":true}`, `{"Networks":[{"Mode":"host"}]}`), ""},
		{"cpu zero is refused", BringupChecksRulesNodeDetail(`"0"`, `{"Healthy":true}`, `{"Networks":[{"Mode":"host"}]}`), "fixture=cpu.totalcompute:0"},
		{"cpu negative is refused", BringupChecksRulesNodeDetail(`"-5"`, `{"Healthy":true}`, `{"Networks":[{"Mode":"host"}]}`), "fixture=cpu.totalcompute:-5"},
		{"cpu empty is zero", BringupChecksRulesNodeDetail(`""`, `{"Healthy":true}`, `{"Networks":[{"Mode":"host"}]}`), "fixture=cpu.totalcompute:0"},
		{"cpu missing is zero", BringupChecksRulesNodeDetail(`null`, `{"Healthy":true}`, `{"Networks":[{"Mode":"host"}]}`), "fixture=cpu.totalcompute:0"},
		{"docker health missing is refused", BringupChecksRulesNodeDetail(`"4000"`, `{}`, `{"Networks":[{"Mode":"host"}]}`), "fixture=docker:unhealthy"},
		{
			"docker health string is refused",
			BringupChecksRulesNodeDetail(`"4000"`, `{"Healthy":"true"}`, `{"Networks":[{"Mode":"host"}]}`),
			"fixture=docker:unhealthy",
		},
		{
			"docker description is named",
			BringupChecksRulesNodeDetail(`"4000"`,
				`{"Healthy":false,"HealthDescription":"daemon down"}`, `{"Networks":[{"Mode":"host"}]}`),
			"fixture=docker:daemon down",
		},
		{"missing NodeResources is no host network", `{"Attributes":{"cpu.totalcompute":"4000"},"Drivers":{"docker":{"Healthy":true}}}`, "fixture=no-host-network"},
		{"bridge network only is refused", BringupChecksRulesNodeDetail(`"4000"`, `{"Healthy":true}`, `{"Networks":[{"Mode":"bridge"}]}`), "fixture=no-host-network"},
		{
			"string network entry is refused",
			BringupChecksRulesNodeDetail(`"4000"`, `{"Healthy":true}`, `{"Networks":["host"]}`),
			"fixture=detail-unavailable:not a JSON object",
		},
		{"detail that is no object is refused", `[]`, "fixture=detail-unavailable:not a JSON object"},
		{
			"attributes that are no object are refused",
			`{"Attributes":[],"Drivers":{"docker":{"Healthy":true}},"NodeResources":{"Networks":[{"Mode":"host"}]}}`,
			"fixture=detail-unavailable:not a JSON object",
		},
		{
			"drivers that are no object are refused",
			`{"Attributes":{"cpu.totalcompute":"4000"},"Drivers":[],"NodeResources":{"Networks":[{"Mode":"host"}]}}`,
			"fixture=detail-unavailable:not a JSON object",
		},
		{
			"docker that is no object is refused",
			`{"Attributes":{"cpu.totalcompute":"4000"},"Drivers":{"docker":"healthy"},"NodeResources":{"Networks":[{"Mode":"host"}]}}`,
			"fixture=detail-unavailable:not a JSON object",
		},
		{
			"node resources that are no object are refused",
			`{"Attributes":{"cpu.totalcompute":"4000"},"Drivers":{"docker":{"Healthy":true}},"NodeResources":[]}`,
			"fixture=detail-unavailable:not a JSON object",
		},
		{
			"networks that are no list are refused",
			`{"Attributes":{"cpu.totalcompute":"4000"},"Drivers":{"docker":{"Healthy":true}},"NodeResources":{"Networks":"host"}}`,
			"fixture=detail-unavailable:not a JSON object",
		},
		{
			"empty networks string is refused",
			`{"Attributes":{"cpu.totalcompute":"4000"},"Drivers":{"docker":{"Healthy":true}},"NodeResources":{"Networks":""}}`,
			"fixture=detail-unavailable:not a JSON object",
		},
		{
			"empty networks object is refused",
			`{"Attributes":{"cpu.totalcompute":"4000"},"Drivers":{"docker":{"Healthy":true}},"NodeResources":{"Networks":{}}}`,
			"fixture=detail-unavailable:not a JSON object",
		},
		{
			"missing Attributes is cpu zero",
			`{"Drivers":{"docker":{"Healthy":true}},"NodeResources":{"Networks":[{"Mode":"host"}]}}`,
			"fixture=cpu.totalcompute:0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int64
			serverURL := BringupChecksRulesSummaryDetailServer(t, material, tc.detail, &requests)
			run := BringupChecksRulesRunSummary(t, serverURL, material, leader, nodes, agent)
			if tc.want == "" {
				BringupChecksRulesRequireSuccess(t, run)
				if !strings.Contains(run.stdout, "fixture:cpu.totalcompute=1") {
					t.Fatalf("cpu one summary is %q", run.stdout)
				}
				return
			}
			BringupChecksRulesRequireRefusal(t, run, tc.want)
			if tc.want == "fixture=no-host-network" {
				generic := "nomad: no ready client nodes with positive cpu.totalcompute, " +
					"healthy docker driver and a host-mode network"
				if !strings.Contains(run.stderr, generic) {
					t.Fatalf("no-host-network refusal lacks the full summary:\n%s", run.stderr)
				}
				if !strings.Contains(run.stderr, `pin network_interface = "lo"`) {
					t.Fatalf("no-host-network refusal lacks the network_interface advice:\n%s", run.stderr)
				}
			}
			if tc.want == "fixture=detail-unavailable:not a JSON object" {
				generic := "nomad: no ready client nodes with positive cpu.totalcompute, " +
					"healthy docker driver and a host-mode network"
				if !strings.Contains(run.stderr, generic) {
					t.Fatalf("malformed detail refusal lacks the full summary:\n%s", run.stderr)
				}
				if strings.Contains(run.stderr, `pin network_interface = "lo"`) {
					t.Fatalf("malformed detail refusal gives host-network advice:\n%s", run.stderr)
				}
			}
		})
	}
	t.Run("TLS 1.2 Nomad is refused", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/node/node-1" {
				http.NotFound(w, r)
				return
			}
			if r.Header.Get("X-Nomad-Token") != "token-abc" {
				http.Error(w, "permission denied", http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, BringupChecksRulesNomadNodeDetailDefault)
		})
		serverURL := BringupChecksRulesStartTLSServer(t, handler, material, tls.VersionTLS12)
		run := BringupChecksRulesRunSummary(t, serverURL, material, leader, nodes, agent)
		BringupChecksRulesRequireRefusal(t, run, "=detail-unavailable:")
	})
	t.Run("redirect is not followed", func(t *testing.T) {
		var requests atomic.Int64
		var redirected atomic.Int64
		var serverURL string
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.URL.Path == "/redirected" {
				redirected.Add(1)
				_, _ = io.WriteString(w, BringupChecksRulesNomadNodeDetailDefault)
				return
			}
			http.Redirect(w, r, serverURL+"/redirected", http.StatusFound)
		})
		serverURL = BringupChecksRulesStartTLSServer(t, handler, material, 0)
		run := BringupChecksRulesRunSummary(t, serverURL, material, leader, nodes, agent)
		BringupChecksRulesRequireRefusal(t, run, "=detail-unavailable:")
		if got := redirected.Load(); got != 0 {
			t.Fatalf("redirected %d times, want 0", got)
		}
	})
	t.Run("plain http address is refused", func(t *testing.T) {
		var requests atomic.Int64
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			_, _ = io.WriteString(w, BringupChecksRulesNomadNodeDetailDefault)
		}))
		defer server.Close()
		run := BringupChecksRulesRunSummary(t, server.URL, material, leader, nodes, agent)
		if got := requests.Load(); got != 0 {
			t.Fatalf("the token went out over plain http in %d requests", got)
		}
		BringupChecksRulesRequireRefusal(t, run, "nomad: NOMAD_ADDR must use https")
	})
	t.Run("detail request failure is reported as unavailable", func(t *testing.T) {
		run := BringupChecksRulesRunSummary(t, BringupChecksRulesClosedURL(t), material, leader, nodes, agent)
		BringupChecksRulesRequireRefusal(t, run, "fixture=detail-unavailable:")
		if !strings.Contains(run.stderr, "nomad: no ready client nodes with positive cpu.totalcompute") {
			t.Fatalf("detail failure lacks generic refusal:\n%s", run.stderr)
		}
	})
	t.Run("token newline is stripped from the detail request", func(t *testing.T) {
		var requests atomic.Int64
		serverURL := BringupChecksRulesSummaryDetailServer(t, material, BringupChecksRulesNomadNodeDetailDefault, &requests)
		run := BringupChecksRulesRunSummary(t, serverURL, material, leader, nodes, agent)
		BringupChecksRulesRequireSuccess(t, run)
	})
	t.Run("detail failure reason is one collapsed line", func(t *testing.T) {
		rawMaterial := NomadCheckTimeLimitTLSMaterial{Certificate: material.cert, CAFile: material.caFile}
		serverURL := NomadCheckTimeLimitRawTLSServer(t, rawMaterial, "garbage   line\n\n")
		run := BringupChecksRulesRunSummary(t, serverURL, material, leader, nodes, agent)
		BringupChecksRulesRequireRefusal(t, run, "nomad: fixture=detail-unavailable:garbage line\n")
		if strings.Contains(run.stderr, "garbage   line") || strings.Contains(run.stderr, "Traceback") {
			t.Fatalf("detail failure reason is not one collapsed line:\n%s", run.stderr)
		}
	})
}

func BringupChecksRulesNomadLogURLs(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read nomad curl log %s: %v", path, err)
	}
	var urls []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		urlPart, _, found := strings.Cut(line, "|")
		if !found || !strings.HasPrefix(urlPart, "url=") {
			t.Fatalf("nomad curl log line %q has no URL", line)
		}
		urls = append(urls, strings.TrimPrefix(urlPart, "url="))
	}
	return urls
}

func TestBringupChecksRulesCheckNomadReadyOnce(t *testing.T) {
	BringupChecksRulesUseSharedStandIns(t)
	material := BringupChecksRulesNewTLSMaterial(t)
	var detailRequests atomic.Int64
	serverURL := BringupChecksRulesStartTLSServer(t, BringupChecksRulesNomadDetailHandler(&detailRequests), material, 0)
	t.Run("accepts a ready Nomad and removes temp files", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, serverURL, material)
		run := BringupChecksRulesCall(t, "check_nomad_ready_once", nil, env, bins)
		BringupChecksRulesRequireSuccess(t, run)
		want := "nomad: acl=enforced anonymous_policy=absent\n" +
			"nomad: drivers=docker docker_privileged=refused docker_caps=chown,dac_override,fowner,kill,setgid,setpcap,setuid tls=1.3 gossip=encrypted\n" +
			"nomad: leader=127.0.0.1:4647 mode=non-dev ready_nodes=1 schedulable_nodes=1 fixture:cpu.totalcompute=4000\n" +
			"submit-ready-mode: natural\n"
		if run.stdout != want || run.stderr != "" {
			t.Fatalf("check output %q / %q, want %q", run.stdout, run.stderr, want)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
		urls := BringupChecksRulesNomadLogURLs(t, filepath.Join(dir, "curl.log"))
		wantURLs := []string{
			serverURL + "/v1/status/leader",
			serverURL + "/v1/acl/token/self",
			serverURL + "/v1/acl/policy/anonymous",
			serverURL + "/v1/agent/self",
			serverURL + "/v1/nodes",
		}
		if strings.Join(urls, "\n") != strings.Join(wantURLs, "\n") {
			t.Fatalf("requests\n  %s\nwant\n  %s", strings.Join(urls, "\n  "), strings.Join(wantURLs, "\n  "))
		}
	})
	t.Run("leader request failure stops before ACL checks", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, "https://nomad.example:4646", material)
		env["BCR_NOMAD_FAIL_PATH"] = "/v1/status/leader"
		run := BringupChecksRulesCall(t, "check_nomad_ready_once", nil, env, bins)
		BringupChecksRulesRequireRefusal(t, run, "nomad: leader request failed for https://nomad.example:4646/v1/status/leader")
		urls := BringupChecksRulesNomadLogURLs(t, filepath.Join(dir, "curl.log"))
		if strings.Join(urls, "\n") != "https://nomad.example:4646/v1/status/leader" {
			t.Fatalf("requests after leader failure: %v", urls)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	t.Run("ACL refusal stops before agent checks", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, "https://nomad.example:4646", material)
		writeFile(t, filepath.Join(dir, "policy-status"), []byte("200\n"), 0o600)
		run := BringupChecksRulesCall(t, "check_nomad_ready_once", nil, env, bins)
		BringupChecksRulesRequireRefusal(t, run, "nomad: an anonymous ACL policy exists")
		urls := BringupChecksRulesNomadLogURLs(t, filepath.Join(dir, "curl.log"))
		want := []string{
			"https://nomad.example:4646/v1/status/leader",
			"https://nomad.example:4646/v1/acl/token/self",
			"https://nomad.example:4646/v1/acl/policy/anonymous",
		}
		if strings.Join(urls, "\n") != strings.Join(want, "\n") {
			t.Fatalf("requests after ACL refusal: %v", urls)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	t.Run("agent self failure stops before node list", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, "https://nomad.example:4646", material)
		env["BCR_NOMAD_FAIL_PATH"] = "/v1/agent/self"
		run := BringupChecksRulesCall(t, "check_nomad_ready_once", nil, env, bins)
		BringupChecksRulesRequireRefusal(t, run, "nomad: agent self request failed for https://nomad.example:4646/v1/agent/self")
		urls := BringupChecksRulesNomadLogURLs(t, filepath.Join(dir, "curl.log"))
		if strings.Contains(strings.Join(urls, "\n"), "/v1/nodes") {
			t.Fatalf("node list requested after agent failure: %v", urls)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	t.Run("runtime posture refusal stops before node list", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, "https://nomad.example:4646", material)
		badAgent := strings.Replace(BringupChecksRulesNomadAgentSelfDefault, `"allow_privileged":false`, `"allow_privileged":true`, 1)
		writeFile(t, filepath.Join(dir, "agent-self"), []byte(badAgent+"\n"), 0o600)
		run := BringupChecksRulesCall(t, "check_nomad_ready_once", nil, env, bins)
		BringupChecksRulesRequireRefusal(t, run, "the Docker plugin must refuse privileged containers")
		urls := BringupChecksRulesNomadLogURLs(t, filepath.Join(dir, "curl.log"))
		if strings.Contains(strings.Join(urls, "\n"), "/v1/nodes") {
			t.Fatalf("node list requested after posture refusal: %v", urls)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	t.Run("node list request failure", func(t *testing.T) {
		env, bins, _ := BringupChecksRulesNewNomadFixture(t, "https://nomad.example:4646", material)
		env["BCR_NOMAD_FAIL_PATH"] = "/v1/nodes"
		run := BringupChecksRulesCall(t, "check_nomad_ready_once", nil, env, bins)
		BringupChecksRulesRequireRefusal(t, run, "nomad: node request failed for https://nomad.example:4646/v1/nodes")
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	t.Run("summary refusal fails and prints no mode line", func(t *testing.T) {
		env, bins, dir := BringupChecksRulesNewNomadFixture(t, "https://nomad.example:4646", material)
		writeFile(t, filepath.Join(dir, "nodes"), []byte("[]\n"), 0o600)
		run := BringupChecksRulesCall(t, "check_nomad_ready_once", nil, env, bins)
		BringupChecksRulesRequireRefusal(t, run, "nomad: no ready client nodes")
		if strings.Contains(run.stdout, "submit-ready-mode") {
			t.Fatalf("failed readiness printed a mode line:\n%s", run.stdout)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
}

const BringupChecksRulesDockerStandIn = `#!/bin/sh
if [ -n "${BCR_DOCKER_LOG:-}" ]; then
  printf '%s\n' "$*" >> "$BCR_DOCKER_LOG"
fi
printf 'docker stand-in output\n'
printf 'docker stand-in error\n' >&2
exit "${BCR_DOCKER_EXIT:-0}"
`

func TestBringupChecksRulesCheckDockerReady(t *testing.T) {
	BringupChecksRulesUseSharedStandIns(t)
	dir := t.TempDir()
	t.Run("success", func(t *testing.T) {
		logFile := filepath.Join(dir, "docker-ok.log")
		env := map[string]string{"BCR_DOCKER_LOG": logFile, "BCR_DOCKER_EXIT": "0"}
		run := BringupChecksRulesCall(t, "check_docker_ready", nil, env, map[string]string{"docker": BringupChecksRulesDockerStandIn})
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "docker: ready (docker info succeeded)\n" || run.stderr != "" {
			t.Fatalf("docker ready output %q / %q", run.stdout, run.stderr)
		}
		log, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("read docker log: %v", err)
		}
		if string(log) != "info\n" {
			t.Fatalf("docker calls %q, want info", log)
		}
	})
	t.Run("failure", func(t *testing.T) {
		logFile := filepath.Join(dir, "docker-fail.log")
		env := map[string]string{"BCR_DOCKER_LOG": logFile, "BCR_DOCKER_EXIT": "1"}
		run := BringupChecksRulesCall(t, "check_docker_ready", nil, env, map[string]string{"docker": BringupChecksRulesDockerStandIn})
		BringupChecksRulesRequireRefusal(t, run, "docker: docker info failed; submit readiness requires a reachable Docker daemon")
		if run.stdout != "" {
			t.Fatalf("docker failure wrote stdout %q", run.stdout)
		}
	})
}

func BringupChecksRulesProfileConfig(t *testing.T, execution any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "es.json")
	payload := map[string]any{"execution": execution}
	BringupChecksRulesWriteJSON(t, path, payload)
	return path
}

func TestBringupChecksRulesRuntimeProfileImages(t *testing.T) {
	BringupChecksRulesUseSharedStandIns(t)
	dir := t.TempDir()
	t.Run("extracts trimmed image of enabled profile", func(t *testing.T) {
		path := BringupChecksRulesProfileConfig(t, map[string]any{
			"runtime_profiles": map[string]any{
				"control_plane_normal_shell": map[string]any{"enabled": true, "image": "  image:tag  "},
			},
		})
		run := BringupChecksRulesCall(t, "runtime_profile_images_from_es_config", []string{path}, nil, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "image:tag\n" || run.stderr != "" {
			t.Fatalf("profile image output %q / %q", run.stdout, run.stderr)
		}
	})
	t.Run("disabled or non-boolean enabled yields no image", func(t *testing.T) {
		for _, profile := range []map[string]any{
			{"enabled": false, "image": "image:tag"},
			{"enabled": "true", "image": "image:tag"},
			{"enabled": 1, "image": "image:tag"},
		} {
			path := BringupChecksRulesProfileConfig(t, map[string]any{
				"runtime_profiles": map[string]any{"control_plane_normal_shell": profile},
			})
			run := BringupChecksRulesCall(t, "runtime_profile_images_from_es_config", []string{path}, nil, nil)
			BringupChecksRulesRequireSuccess(t, run)
			if run.stdout != "" {
				t.Fatalf("profile %v printed %q, want nothing", profile, run.stdout)
			}
		}
	})
	t.Run("enabled profile without usable image is refused", func(t *testing.T) {
		for _, image := range []any{nil, "", "   ", 7} {
			profile := map[string]any{"enabled": true}
			if image != nil {
				profile["image"] = image
			}
			path := BringupChecksRulesProfileConfig(t, map[string]any{
				"runtime_profiles": map[string]any{"control_plane_normal_shell": profile},
			})
			run := BringupChecksRulesCall(t, "runtime_profile_images_from_es_config", []string{path}, nil, nil)
			BringupChecksRulesRequireRefusal(t, run, "runtime profile image: missing execution.runtime_profiles.control_plane_normal_shell.image")
		}
	})
	t.Run("missing execution block yields no image", func(t *testing.T) {
		path := BringupChecksRulesProfileConfig(t, map[string]any{})
		run := BringupChecksRulesCall(t, "runtime_profile_images_from_es_config", []string{path}, nil, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "" {
			t.Fatalf("empty execution printed %q", run.stdout)
		}
	})
	t.Run("docker readiness requires enabled image in daemon", func(t *testing.T) {
		path := BringupChecksRulesProfileConfig(t, map[string]any{
			"runtime_profiles": map[string]any{
				"control_plane_normal_shell": map[string]any{"enabled": true, "image": "image:tag"},
			},
		})
		logFile := filepath.Join(dir, "docker-present.log")
		env := map[string]string{"BCR_DOCKER_LOG": logFile, "BCR_DOCKER_EXIT": "0"}
		run := BringupChecksRulesCall(t, "check_runtime_profile_images_once", []string{path}, env, map[string]string{"docker": BringupChecksRulesDockerStandIn})
		BringupChecksRulesRequireSuccess(t, run)
		if !strings.Contains(run.stdout, "runtime profile image: image:tag present") {
			t.Fatalf("present image output %q", run.stdout)
		}
		log, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("read docker log: %v", err)
		}
		if strings.TrimSpace(string(log)) != "image inspect image:tag" {
			t.Fatalf("docker calls %q, want image inspect image:tag", log)
		}
	})
	t.Run("missing enabled image is refused", func(t *testing.T) {
		path := BringupChecksRulesProfileConfig(t, map[string]any{
			"runtime_profiles": map[string]any{
				"control_plane_normal_shell": map[string]any{"enabled": true, "image": "image:tag"},
			},
		})
		logFile := filepath.Join(dir, "docker-missing.log")
		env := map[string]string{"BCR_DOCKER_LOG": logFile, "BCR_DOCKER_EXIT": "1"}
		run := BringupChecksRulesCall(t, "check_runtime_profile_images_once", []string{path}, env, map[string]string{"docker": BringupChecksRulesDockerStandIn})
		BringupChecksRulesRequireRefusal(t, run, "runtime profile image: missing image:tag (execution.runtime_profiles.control_plane_normal_shell.image)")
		if run.stdout != "" {
			t.Fatalf("missing image wrote stdout %q", run.stdout)
		}
		log, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("read docker log: %v", err)
		}
		if strings.TrimSpace(string(log)) != "image inspect image:tag" {
			t.Fatalf("missing image docker calls %q, want image inspect image:tag", log)
		}
	})
	t.Run("invalid config is refused and calls no docker", func(t *testing.T) {
		path := BringupChecksRulesProfileConfig(t, map[string]any{
			"runtime_profiles": map[string]any{
				"control_plane_normal_shell": map[string]any{"enabled": true},
			},
		})
		logFile := filepath.Join(dir, "docker-invalid.log")
		env := map[string]string{"BCR_DOCKER_LOG": logFile, "BCR_DOCKER_EXIT": "0"}
		run := BringupChecksRulesCall(t, "check_runtime_profile_images_once", []string{path}, env, map[string]string{"docker": BringupChecksRulesDockerStandIn})
		BringupChecksRulesRequireRefusal(t, run, "runtime profile image: missing execution.runtime_profiles.control_plane_normal_shell.image")
		if _, err := os.Stat(logFile); !os.IsNotExist(err) {
			t.Fatalf("invalid config called docker: %v", err)
		}
	})
	t.Run("no enabled profile checks no image", func(t *testing.T) {
		path := BringupChecksRulesProfileConfig(t, map[string]any{})
		logFile := filepath.Join(dir, "docker-none.log")
		env := map[string]string{"BCR_DOCKER_LOG": logFile, "BCR_DOCKER_EXIT": "0"}
		run := BringupChecksRulesCall(t, "check_runtime_profile_images_once", []string{path}, env, map[string]string{"docker": BringupChecksRulesDockerStandIn})
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "runtime profile images: none enabled\n" {
			t.Fatalf("no images output %q", run.stdout)
		}
		if _, err := os.Stat(logFile); !os.IsNotExist(err) {
			t.Fatalf("no images called docker: %v", err)
		}
	})
}

func BringupChecksRulesWriteAgentSelf(t *testing.T, payload string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent-self.json")
	writeFile(t, path, []byte(payload), 0o600)
	return path
}

func BringupChecksRulesRunGCPolicy(t *testing.T, profilePath string, env map[string]string) BringupChecksRulesRun {
	t.Helper()
	bins := map[string]string{"curl": BringupChecksRulesCurlStandIn}
	return BringupChecksRulesCall(t, "check_runtime_profile_image_gc_policy_once", []string{profilePath}, env, bins)
}

func BringupChecksRulesGCPolicyEnv(t *testing.T, agentSelfPath string, logFile string) map[string]string {
	t.Helper()
	material := BringupChecksRulesNewTLSMaterial(t)
	tokenPath := filepath.Join(t.TempDir(), "observer-token")
	writeFile(t, tokenPath, []byte(BringupChecksRulesObserverToken+"\n"), 0o600)
	return map[string]string{
		"NOMAD_ADDR":       "https://nomad.example:4646",
		"NOMAD_CACERT":     material.caFile,
		"NOMAD_TOKEN_FILE": tokenPath,
		"BCR_BODY_FILE":    agentSelfPath,
		"BCR_LOG":          logFile,
		"BCR_HTTP_STATUS":  "200",
	}
}

func TestBringupChecksRulesRuntimeProfileGCDurability(t *testing.T) {
	BringupChecksRulesUseSharedStandIns(t)
	profilePath := BringupChecksRulesProfileConfig(t, map[string]any{
		"runtime_profiles": map[string]any{
			"control_plane_normal_shell": map[string]any{"enabled": true, "image": "image:tag"},
		},
	})
	agent := func(plugins string) string {
		return `{"config":{"Plugins":` + plugins + `}}`
	}
	t.Run("accepts Nomad 2.1 and 2.0 gc image false", func(t *testing.T) {
		for _, plugins := range []string{
			`[{"Name":"docker","Config":{"gc":{"image":false}}}]`,
			`[{"Name":"docker","Config":{"gc":[{"image":false}]}}]`,
		} {
			path := BringupChecksRulesWriteAgentSelf(t, agent(plugins))
			logFile := filepath.Join(t.TempDir(), "curl.log")
			env := BringupChecksRulesGCPolicyEnv(t, path, logFile)
			run := BringupChecksRulesRunGCPolicy(t, profilePath, env)
			BringupChecksRulesRequireSuccess(t, run)
			if run.stdout != "runtime profile image durability: nomad docker plugin gc.image=false\n" {
				t.Fatalf("gc policy output %q", run.stdout)
			}
			BringupChecksRulesRequireEmptyDir(t, run.temp)
		}
	})
	for _, tc := range []struct {
		name    string
		plugins string
	}{
		{"gc image true", `[{"Name":"docker","Config":{"gc":{"image":true}}}]`},
		{"gc image missing", `[{"Name":"docker","Config":{"gc":{}}}]`},
		{"gc image zero", `[{"Name":"docker","Config":{"gc":{"image":0}}}]`},
		{"two gc blocks", `[{"Name":"docker","Config":{"gc":[{"image":false},{"image":true}]}}]`},
		{"empty gc list", `[{"Name":"docker","Config":{"gc":[]}}]`},
		{"two docker plugins", `[{"Name":"docker","Config":{"gc":{"image":false}}},{"Name":"docker","Config":{"gc":{"image":true}}}]`},
		{"non-dict plugin", `["docker"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := BringupChecksRulesWriteAgentSelf(t, agent(tc.plugins))
			logFile := filepath.Join(t.TempDir(), "curl.log")
			env := BringupChecksRulesGCPolicyEnv(t, path, logFile)
			run := BringupChecksRulesRunGCPolicy(t, profilePath, env)
			refusal := "runtime profile image durability: missing nomad docker plugin setting " +
				"gc.image = false for enabled runtime profile image(s): image:tag"
			BringupChecksRulesRequireRefusal(t, run, refusal)
			if strings.Contains(run.stderr, "Traceback") {
				t.Fatalf("gc refusal printed a traceback:\n%s", run.stderr)
			}
			BringupChecksRulesRequireEmptyDir(t, run.temp)
		})
	}
	t.Run("invalid config is refused and calls no Nomad", func(t *testing.T) {
		badProfile := BringupChecksRulesProfileConfig(t, map[string]any{
			"runtime_profiles": map[string]any{
				"control_plane_normal_shell": map[string]any{"enabled": true},
			},
		})
		path := BringupChecksRulesWriteAgentSelf(t, agent(`[{"Name":"docker","Config":{"gc":{"image":false}}}]`))
		logFile := filepath.Join(t.TempDir(), "curl.log")
		env := BringupChecksRulesGCPolicyEnv(t, path, logFile)
		run := BringupChecksRulesRunGCPolicy(t, badProfile, env)
		BringupChecksRulesRequireRefusal(t, run, "runtime profile image: missing execution.runtime_profiles.control_plane_normal_shell.image")
		if _, err := os.Stat(logFile); !os.IsNotExist(err) {
			t.Fatalf("invalid config called Nomad: %v", err)
		}
	})
	t.Run("no enabled image checks no Nomad", func(t *testing.T) {
		noneProfile := BringupChecksRulesProfileConfig(t, map[string]any{})
		path := BringupChecksRulesWriteAgentSelf(t, agent(`[]`))
		logFile := filepath.Join(t.TempDir(), "curl.log")
		env := BringupChecksRulesGCPolicyEnv(t, path, logFile)
		run := BringupChecksRulesRunGCPolicy(t, noneProfile, env)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "runtime profile image durability: no enabled runtime-profile images\n" {
			t.Fatalf("no images output %q", run.stdout)
		}
		if _, err := os.Stat(logFile); !os.IsNotExist(err) {
			t.Fatalf("no images called Nomad: %v", err)
		}
	})
	t.Run("agent self request failure", func(t *testing.T) {
		path := BringupChecksRulesWriteAgentSelf(t, agent(`[]`))
		logFile := filepath.Join(t.TempDir(), "curl.log")
		env := BringupChecksRulesGCPolicyEnv(t, path, logFile)
		env["BCR_CURL_EXIT"] = "22"
		run := BringupChecksRulesRunGCPolicy(t, profilePath, env)
		BringupChecksRulesRequireRefusal(t, run, "runtime profile image durability: nomad agent self request failed for https://nomad.example:4646/v1/agent/self")
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	t.Run("image names are trimmed in the refusal", func(t *testing.T) {
		path := BringupChecksRulesWriteAgentSelf(t, agent(`[{"Name":"docker","Config":{"gc":{"image":true}}}]`))
		run := BringupChecksRulesCall(t, "runtime_profile_image_gc_policy_summary", []string{path, " img \n"}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "image(s): img")
	})
}

func TestBringupChecksRulesWorkloadEgressLine(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, body string) string {
		path := filepath.Join(dir, name)
		writeFile(t, path, []byte(body), 0o600)
		return path
	}
	t.Run("non-JSON constants are refused", func(t *testing.T) {
		for _, name := range []string{"NaN", "Infinity", "-Infinity"} {
			path := write("constant-"+name+".json", `{"admission_policy":{"workload_grants":{"rules":[{"egress_lane":"unrestricted","value":`+name+`}]}}}`)
			run := BringupChecksRulesCall(t, "workload_egress_line", []string{path}, nil, nil)
			BringupChecksRulesRequireRefusal(t, run, name+" is not JSON; ES refuses such a file")
		}
	})
	t.Run("non-object policy blocks yield no unrestricted rule", func(t *testing.T) {
		want := "workload_egress_unrestricted=false (no workload grant rule gives the egress lane unrestricted)\n"
		for _, config := range []string{
			`{"admission_policy":"text"}`,
			`{"admission_policy":{"workload_grants":"text"}}`,
			`{"admission_policy":{"workload_grants":{"rules":["unrestricted"]}}}`,
		} {
			path := write("wrong-type-"+fmt.Sprint(len(config))+".json", config)
			run := BringupChecksRulesCall(t, "workload_egress_line", []string{path}, nil, nil)
			BringupChecksRulesRequireSuccess(t, run)
			if run.stdout != want || run.stderr != "" {
				t.Fatalf("config %s printed %q / %q, want %q", config, run.stdout, run.stderr, want)
			}
		}
	})
	t.Run("repeated keys are refused as ES refuses them", func(t *testing.T) {
		path := write("repeated.json", `{"admission_policy":{"workload_grants":{"rules":[]}},"admission_policy":{}}`)
		run := BringupChecksRulesCall(t, "workload_egress_line", []string{path}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "appears more than once in one object; ES refuses such a file")
	})
	t.Run("rules must be a list", func(t *testing.T) {
		path := write("rules-not-list.json", `{"admission_policy":{"workload_grants":{"rules":"unrestricted"}}}`)
		run := BringupChecksRulesCall(t, "workload_egress_line", []string{path}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "admission_policy.workload_grants.rules must be a list")
	})
	t.Run("unrestricted lane is counted exactly", func(t *testing.T) {
		grantingBody := `{"admission_policy":{"workload_grants":{"rules":[` +
			`{"id":"a","egress_lane":"unrestricted"},{"id":"b","egress_lane":"unrestricted"}` +
			`]}}}`
		granting := write("granting.json", grantingBody)
		run := BringupChecksRulesCall(t, "workload_egress_line", []string{granting}, nil, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if !strings.HasPrefix(run.stdout, "workload_egress_unrestricted=true (2 workload grant rule(s) give the egress lane unrestricted") {
			t.Fatalf("granting output %q", run.stdout)
		}
		restricted := write("restricted.json", `{"admission_policy":{"workload_grants":{"rules":[{"id":"a","egress_lane":"restricted"}]}}}`)
		run = BringupChecksRulesCall(t, "workload_egress_line", []string{restricted}, nil, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if !strings.HasPrefix(run.stdout, "workload_egress_unrestricted=false") {
			t.Fatalf("restricted output %q", run.stdout)
		}
	})
}

func BringupChecksRulesSubmitEnabledConfig() map[string]any {
	return map[string]any{
		"nomad": map[string]any{
			"base_url":           "https://127.0.0.1:4646",
			"server_name":        "server.global.nomad",
			"root_ca_file":       "/abs/nomad-ca.pem",
			"server_spki_sha256": strings.Repeat("a", 64),
			"datacenter":         "dc1",
			"token_file":         "/abs/es-token",
		},
		"execution": map[string]any{
			"staging_root_dir":               "/abs/es-staging",
			"results_root_dir":               "/abs/es-results",
			"base_image":                     "python:3.13-alpine",
			"runtime_support_binary":         "/abs/es-runtime-support",
			"spire_workload_api_socket_path": "/abs/spire.sock",
		},
	}
}

func BringupChecksRulesSetConfigPath(config map[string]any, dotted string, value any) {
	parts := strings.Split(dotted, ".")
	cur := config
	for _, part := range parts[:len(parts)-1] {
		cur = cur[part].(map[string]any)
	}
	cur[parts[len(parts)-1]] = value
}

func BringupChecksRulesDeleteConfigPath(config map[string]any, dotted string) {
	parts := strings.Split(dotted, ".")
	cur := config
	for _, part := range parts[:len(parts)-1] {
		cur = cur[part].(map[string]any)
	}
	delete(cur, parts[len(parts)-1])
}

func TestBringupChecksRulesVerifySubmitConfigEnabled(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, payload map[string]any) string {
		path := filepath.Join(dir, name)
		BringupChecksRulesWriteJSON(t, path, payload)
		return path
	}
	t.Run("complete config passes", func(t *testing.T) {
		path := write("complete.json", BringupChecksRulesSubmitEnabledConfig())
		run := BringupChecksRulesCall(t, "verify_es_submit_config_enabled", []string{path}, nil, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "" || run.stderr != "" {
			t.Fatalf("verify complete config printed %q / %q", run.stdout, run.stderr)
		}
	})
	paths := []string{
		"nomad.base_url",
		"nomad.server_name",
		"nomad.root_ca_file",
		"nomad.server_spki_sha256",
		"nomad.datacenter",
		"nomad.token_file",
		"execution.staging_root_dir",
		"execution.results_root_dir",
		"execution.base_image",
		"execution.runtime_support_binary",
		"execution.spire_workload_api_socket_path",
	}
	for _, dotted := range paths {
		t.Run("missing "+dotted, func(t *testing.T) {
			config := BringupChecksRulesSubmitEnabledConfig()
			BringupChecksRulesDeleteConfigPath(config, dotted)
			path := write("missing-"+strings.ReplaceAll(dotted, ".", "-")+".json", config)
			run := BringupChecksRulesCall(t, "verify_es_submit_config_enabled", []string{path}, nil, nil)
			BringupChecksRulesRequireRefusal(t, run, "ES submit config is incomplete: missing "+dotted)
		})
	}
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"whitespace value", "   "},
		{"empty value", ""},
		{"number value", 7},
		{"list value", []any{"x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := BringupChecksRulesSubmitEnabledConfig()
			BringupChecksRulesSetConfigPath(config, "execution.base_image", tc.value)
			path := write("bad-"+strings.ReplaceAll(tc.name, " ", "-")+".json", config)
			run := BringupChecksRulesCall(t, "verify_es_submit_config_enabled", []string{path}, nil, nil)
			BringupChecksRulesRequireRefusal(t, run, "ES submit config is incomplete: missing execution.base_image")
		})
	}
	t.Run("wrong nested type reports the missing field", func(t *testing.T) {
		config := BringupChecksRulesSubmitEnabledConfig()
		config["nomad"] = "base_url"
		path := write("bad-nesting.json", config)
		run := BringupChecksRulesCall(t, "verify_es_submit_config_enabled", []string{path}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "ES submit config is incomplete: missing nomad.base_url")
		if strings.Contains(run.stderr, "Traceback") {
			t.Fatalf("wrong nested type printed a traceback:\n%s", run.stderr)
		}
	})
}

func TestBringupChecksRulesESConfigNomadTokenFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, document string) string {
		path := filepath.Join(dir, name)
		writeFile(t, path, []byte(document), 0o600)
		return path
	}
	t.Run("returns the nested clean absolute token_file", func(t *testing.T) {
		path := write("valid.json", `{"token_file":"/top-level-token","nomad":{"token_file":"/etc/es/nomad-token"}}`)
		run := BringupChecksRulesCall(t, "es_config_nomad_token_file", []string{path}, nil, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "/etc/es/nomad-token\n" {
			t.Fatalf("token path output %q", run.stdout)
		}
	})
	for _, tc := range []struct {
		name     string
		document string
	}{
		{"top-level token_file only", `{"token_file":"/etc/es/nomad-token"}`},
		{"missing token_file", `{"nomad":{}}`},
		{"relative token_file", `{"nomad":{"token_file":"nomad-token"}}`},
		{"dot dot token_file", `{"nomad":{"token_file":"/etc/../etc/nomad-token"}}`},
		{"trailing slash token_file", `{"nomad":{"token_file":"/etc/es/nomad-token/"}}`},
		{"double slash token_file", `{"nomad":{"token_file":"/etc//es/nomad-token"}}`},
		{"number token_file", `{"nomad":{"token_file":7}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := write("bad-"+strings.ReplaceAll(tc.name, " ", "-")+".json", tc.document)
			run := BringupChecksRulesCall(t, "es_config_nomad_token_file", []string{path}, nil, nil)
			BringupChecksRulesRequireRefusal(t, run, "es config: nomad.token_file must be a clean absolute path")
		})
	}
}

func TestBringupChecksRulesESNomadIdentityCheck(t *testing.T) {
	material := BringupChecksRulesNewTLSMaterial(t)
	var requests atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.NotFound(w, r)
	})
	serverURL := BringupChecksRulesStartTLSServer(t, handler, material, 0)
	certificate, err := x509.ParseCertificate(material.cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse server certificate: %v", err)
	}
	pin := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	configPath := filepath.Join(t.TempDir(), "es.json")
	writeConfig := func(pinHex string) {
		BringupChecksRulesWriteJSON(t, configPath, map[string]any{
			"nomad": map[string]any{
				"base_url":           serverURL,
				"server_name":        "server.global.nomad",
				"root_ca_file":       material.caFile,
				"server_spki_sha256": pinHex,
			},
		})
	}
	t.Run("runs ES's TLS identity check against the running Nomad", func(t *testing.T) {
		requests.Store(0)
		writeConfig(hex.EncodeToString(pin[:]))
		run := BringupChecksRulesCall(t, "check_es_nomad_identity_once", []string{configPath}, map[string]string{"NOMAD_ADDR": serverURL}, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if !strings.Contains(run.stdout, "nomad tls: tls=1.3 server_name=server.global.nomad key=pinned") {
			t.Fatalf("identity check output %q", run.stdout)
		}
		if got := requests.Load(); got != 0 {
			t.Fatalf("identity check sent %d HTTP request(s), want handshake only", got)
		}
	})
	t.Run("propagates a refusal", func(t *testing.T) {
		requests.Store(0)
		writeConfig(strings.Repeat("0", 64))
		run := BringupChecksRulesCall(t, "check_es_nomad_identity_once", []string{configPath}, map[string]string{"NOMAD_ADDR": serverURL}, nil)
		BringupChecksRulesRequireRefusal(t, run, "nomad tls: Nomad's server key does not match nomad.server_spki_sha256")
		if got := requests.Load(); got != 0 {
			t.Fatalf("failed identity check sent %d HTTP request(s), want 0", got)
		}
	})
}

type BringupChecksRulesSubmitFixture struct {
	dir            string
	staging        string
	results        string
	tokenFile      string
	runtimeSupport string
	spireSocket    string
}

func BringupChecksRulesNewSubmitFixture(t *testing.T) *BringupChecksRulesSubmitFixture {
	t.Helper()
	dir := BringupChecksRulesShortDir(t, "bcr-submit-")
	f := &BringupChecksRulesSubmitFixture{
		dir:            dir,
		staging:        filepath.Join(dir, "staging"),
		results:        filepath.Join(dir, "results"),
		tokenFile:      filepath.Join(dir, "es-token"),
		runtimeSupport: filepath.Join(dir, "runtime-support"),
		spireSocket:    filepath.Join(dir, "s.sock"),
	}
	for _, path := range []string{f.staging, f.results} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
	}
	writeFile(t, f.tokenFile, []byte("token\n"), 0o600)
	writeFile(t, f.runtimeSupport, []byte("binary\n"), 0o600)
	listener, err := net.Listen("unix", f.spireSocket)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
	})
	return f
}

func (f *BringupChecksRulesSubmitFixture) BringupChecksRulesConfig(tokenFile string) map[string]any {
	if tokenFile == "" {
		tokenFile = f.tokenFile
	}
	return map[string]any{
		"nomad": map[string]any{
			"base_url":           "https://127.0.0.1:4646",
			"server_name":        "server.global.nomad",
			"root_ca_file":       "/abs/nomad-ca.pem",
			"server_spki_sha256": strings.Repeat("a", 64),
			"datacenter":         "dc1",
			"token_file":         tokenFile,
		},
		"execution": map[string]any{
			"staging_root_dir":               f.staging,
			"results_root_dir":               f.results,
			"base_image":                     "python:3.13-alpine",
			"runtime_support_binary":         f.runtimeSupport,
			"spire_workload_api_socket_path": f.spireSocket,
		},
	}
}

func BringupChecksRulesWriteSubmitConfig(t *testing.T, f *BringupChecksRulesSubmitFixture, tokenFile string, mutate func(map[string]any)) string {
	t.Helper()
	config := f.BringupChecksRulesConfig(tokenFile)
	if mutate != nil {
		mutate(config)
	}
	path := filepath.Join(t.TempDir(), "es.json")
	BringupChecksRulesWriteJSON(t, path, config)
	return path
}

func BringupChecksRulesSubmitSummaryLine(f *BringupChecksRulesSubmitFixture, tokenFile string) string {
	if tokenFile == "" {
		tokenFile = f.tokenFile
	}
	return "es submit config: " +
		"base_url=https://127.0.0.1:4646 " +
		"datacenter=dc1 " +
		"token_file=" + tokenFile + " " +
		"staging_root_dir=" + f.staging + " " +
		"results_root_dir=" + f.results + " " +
		"base_image=python:3.13-alpine " +
		"runtime_support_binary=" + f.runtimeSupport + " " +
		"spire_workload_api_socket_path=" + f.spireSocket + " " +
		"ready=true\n"
}

func TestBringupChecksRulesSubmitConfigSummary(t *testing.T) {
	t.Run("valid config is summarized", func(t *testing.T) {
		f := BringupChecksRulesNewSubmitFixture(t)
		path := BringupChecksRulesWriteSubmitConfig(t, f, "", nil)
		run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != BringupChecksRulesSubmitSummaryLine(f, "") || run.stderr != "" {
			t.Fatalf("summary output %q / %q", run.stdout, run.stderr)
		}
	})
	for _, dotted := range []string{
		"nomad.base_url",
		"nomad.datacenter",
		"nomad.token_file",
		"execution.staging_root_dir",
		"execution.results_root_dir",
		"execution.base_image",
		"execution.runtime_support_binary",
		"execution.spire_workload_api_socket_path",
	} {
		t.Run("missing "+dotted, func(t *testing.T) {
			f := BringupChecksRulesNewSubmitFixture(t)
			path := BringupChecksRulesWriteSubmitConfig(t, f, "", func(config map[string]any) {
				BringupChecksRulesDeleteConfigPath(config, dotted)
			})
			run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
			BringupChecksRulesRequireRefusal(t, run, "es submit config: missing "+dotted)
		})
	}
	t.Run("values are trimmed", func(t *testing.T) {
		f := BringupChecksRulesNewSubmitFixture(t)
		path := BringupChecksRulesWriteSubmitConfig(t, f, "", func(config map[string]any) {
			BringupChecksRulesSetConfigPath(config, "nomad.base_url", "  https://127.0.0.1:4646  ")
			BringupChecksRulesSetConfigPath(config, "nomad.datacenter", "  dc1  ")
			BringupChecksRulesSetConfigPath(config, "execution.base_image", "  python:3.13-alpine  ")
		})
		run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != BringupChecksRulesSubmitSummaryLine(f, "") {
			t.Fatalf("trimmed summary output %q", run.stdout)
		}
	})
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
		want   string
	}{
		{"plain http base URL", func(c map[string]any) {
			BringupChecksRulesSetConfigPath(c, "nomad.base_url", "http://127.0.0.1:4646")
		}, "es submit config: nomad.base_url must be Nomad's https:// address"},
		{"base URL without host", func(c map[string]any) {
			BringupChecksRulesSetConfigPath(c, "nomad.base_url", "https://")
		}, "es submit config: nomad.base_url must be Nomad's https:// address"},
		{"relative staging root", func(c map[string]any) {
			BringupChecksRulesSetConfigPath(c, "execution.staging_root_dir", "relative/staging")
		}, "es submit config: execution.staging_root_dir must be an absolute path"},
		{"relative results root", func(c map[string]any) {
			BringupChecksRulesSetConfigPath(c, "execution.results_root_dir", "relative/results")
		}, "es submit config: execution.results_root_dir must be an absolute path"},
		{"relative runtime support binary", func(c map[string]any) {
			BringupChecksRulesSetConfigPath(c, "execution.runtime_support_binary", "relative/runtime-support")
		}, "es submit config: execution.runtime_support_binary must be an absolute path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := BringupChecksRulesNewSubmitFixture(t)
			path := BringupChecksRulesWriteSubmitConfig(t, f, "", tc.change)
			run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
			BringupChecksRulesRequireRefusal(t, run, tc.want)
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*BringupChecksRulesSubmitFixture, map[string]any)
	}{
		{"equal roots", func(f *BringupChecksRulesSubmitFixture, c map[string]any) {
			BringupChecksRulesSetConfigPath(c, "execution.results_root_dir", f.staging)
		}},
		{"results inside staging", func(f *BringupChecksRulesSubmitFixture, c map[string]any) {
			BringupChecksRulesSetConfigPath(c, "execution.results_root_dir", filepath.Join(f.staging, "results"))
		}},
		{"staging inside results", func(f *BringupChecksRulesSubmitFixture, c map[string]any) {
			BringupChecksRulesSetConfigPath(c, "execution.staging_root_dir", filepath.Join(f.results, "staging"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := BringupChecksRulesNewSubmitFixture(t)
			path := BringupChecksRulesWriteSubmitConfig(t, f, "", func(config map[string]any) {
				tc.change(f, config)
			})
			run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
			BringupChecksRulesRequireRefusal(t, run, "es submit config: execution.results_root_dir must be separate from execution.staging_root_dir")
		})
	}
	t.Run("missing staging folder", func(t *testing.T) {
		f := BringupChecksRulesNewSubmitFixture(t)
		missing := filepath.Join(f.dir, "missing-staging")
		path := BringupChecksRulesWriteSubmitConfig(t, f, "", func(config map[string]any) {
			BringupChecksRulesSetConfigPath(config, "execution.staging_root_dir", missing)
		})
		run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "es submit config: execution.staging_root_dir does not exist: "+missing)
	})
	t.Run("missing results folder", func(t *testing.T) {
		f := BringupChecksRulesNewSubmitFixture(t)
		missing := filepath.Join(f.dir, "missing-results")
		path := BringupChecksRulesWriteSubmitConfig(t, f, "", func(config map[string]any) {
			BringupChecksRulesSetConfigPath(config, "execution.results_root_dir", missing)
		})
		run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "es submit config: execution.results_root_dir does not exist: "+missing)
	})
	for _, root := range []string{"staging", "results"} {
		t.Run(root+" is a file", func(t *testing.T) {
			f := BringupChecksRulesNewSubmitFixture(t)
			file := filepath.Join(f.dir, "not-a-folder-"+root)
			writeFile(t, file, []byte("x\n"), 0o600)
			path := BringupChecksRulesWriteSubmitConfig(t, f, "", func(config map[string]any) {
				BringupChecksRulesSetConfigPath(config, "execution."+root+"_root_dir", file)
			})
			run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
			BringupChecksRulesRequireRefusal(t, run, "es submit config: execution."+root+"_root_dir is not a directory: "+file)
		})
	}
	t.Run("generic profile requires writable roots and service-root skips it", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can write to a 0555 folder")
		}
		f := BringupChecksRulesNewSubmitFixture(t)
		staging := f.staging
		results := f.results
		path := BringupChecksRulesWriteSubmitConfig(t, f, "", nil)
		t.Cleanup(func() {
			_ = os.Chmod(staging, 0o755)
			_ = os.Chmod(results, 0o755)
		})
		if err := os.Chmod(staging, 0o555); err != nil {
			t.Fatalf("chmod staging: %v", err)
		}
		run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "es submit config: execution.staging_root_dir is not writable: "+staging)
		if err := os.Chmod(staging, 0o755); err != nil {
			t.Fatalf("chmod staging: %v", err)
		}
		if err := os.Chmod(results, 0o555); err != nil {
			t.Fatalf("chmod results: %v", err)
		}
		run = BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "es submit config: execution.results_root_dir is not writable: "+results)
		if err := os.Chmod(staging, 0o555); err != nil {
			t.Fatalf("chmod staging: %v", err)
		}
		run = BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, "service-root-v1"}, nil, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != BringupChecksRulesSubmitSummaryLine(f, "") {
			t.Fatalf("service-root summary output %q", run.stdout)
		}
	})
	t.Run("token file rules", func(t *testing.T) {
		f := BringupChecksRulesNewSubmitFixture(t)
		link := filepath.Join(f.dir, "token-link")
		if err := os.Symlink(f.tokenFile, link); err != nil {
			t.Fatalf("symlink token: %v", err)
		}
		dirPath := filepath.Join(f.dir, "token-dir")
		if err := os.MkdirAll(dirPath, 0o700); err != nil {
			t.Fatalf("mkdir token-dir: %v", err)
		}
		missing := filepath.Join(f.dir, "missing-token")
		for _, tc := range []struct {
			name    string
			path    string
			want    string
			success bool
		}{
			{"relative token file", "relative-token", "es submit config: nomad.token_file must be a clean absolute path", false},
			{"unclean absolute token file", "/tmp/../tmp/token", "es submit config: nomad.token_file must be a clean absolute path", false},
			{"symlink token file", link, "es submit config: nomad.token_file is not a regular file: " + link, false},
			{"directory token file", dirPath, "es submit config: nomad.token_file is not a regular file: " + dirPath, false},
			{"missing token file", missing, "es submit config: nomad.token_file does not exist: " + missing, false},
		} {
			path := BringupChecksRulesWriteSubmitConfig(t, f, tc.path, nil)
			run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
			if tc.success {
				BringupChecksRulesRequireSuccess(t, run)
			} else {
				BringupChecksRulesRequireRefusal(t, run, tc.want)
			}
		}
		for _, tc := range []struct {
			mode    os.FileMode
			success bool
		}{
			{0o400, true},
			{0o600, true},
			{0o644, false},
			{0o440, false},
			{0o700, false},
			{0o000, false},
		} {
			name := fmt.Sprintf("token-%04o", tc.mode)
			path := filepath.Join(f.dir, name)
			writeFile(t, path, []byte("token\n"), tc.mode)
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatalf("chmod %s: %v", path, err)
			}
			configPath := BringupChecksRulesWriteSubmitConfig(t, f, path, nil)
			run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{configPath, ""}, nil, nil)
			if tc.success {
				BringupChecksRulesRequireSuccess(t, run)
				if run.stdout != BringupChecksRulesSubmitSummaryLine(f, path) {
					t.Fatalf("mode %v summary output %q", tc.mode, run.stdout)
				}
				continue
			}
			BringupChecksRulesRequireRefusal(t, run, "es submit config: nomad.token_file must have mode 0400 or 0600: "+path)
		}
	})
	t.Run("spire socket rules", func(t *testing.T) {
		f := BringupChecksRulesNewSubmitFixture(t)
		regular := filepath.Join(f.dir, "not-a-socket")
		writeFile(t, regular, []byte("x\n"), 0o600)
		missing := filepath.Join(f.dir, "missing-sock")
		for _, tc := range []struct {
			name string
			path string
			want string
		}{
			{"relative socket", "s.sock", "es submit config: execution.spire_workload_api_socket_path must be an absolute path"},
			{"missing socket", missing, "es submit config: execution.spire_workload_api_socket_path does not exist: " + missing},
			{"regular file socket", regular, "es submit config: execution.spire_workload_api_socket_path is not a Unix socket: " + regular},
			{"directory socket", f.dir, "es submit config: execution.spire_workload_api_socket_path is not a Unix socket: " + f.dir},
		} {
			path := BringupChecksRulesWriteSubmitConfig(t, f, "", func(config map[string]any) {
				BringupChecksRulesSetConfigPath(config, "execution.spire_workload_api_socket_path", tc.path)
			})
			run := BringupChecksRulesCall(t, "es_submit_config_summary", []string{path, ""}, nil, nil)
			BringupChecksRulesRequireRefusal(t, run, tc.want)
		}
	})
}

func TestBringupChecksRulesCheckSubmitConfigOnce(t *testing.T) {
	t.Run("valid generic config prints summary", func(t *testing.T) {
		f := BringupChecksRulesNewSubmitFixture(t)
		path := BringupChecksRulesWriteSubmitConfig(t, f, "", nil)
		run := BringupChecksRulesCall(t, "check_es_submit_config_once", []string{path}, nil, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != BringupChecksRulesSubmitSummaryLine(f, "") || run.stderr != "" {
			t.Fatalf("check output %q / %q", run.stdout, run.stderr)
		}
	})
	t.Run("invalid config is refused", func(t *testing.T) {
		f := BringupChecksRulesNewSubmitFixture(t)
		path := BringupChecksRulesWriteSubmitConfig(t, f, "", func(config map[string]any) {
			BringupChecksRulesDeleteConfigPath(config, "execution.base_image")
		})
		run := BringupChecksRulesCall(t, "check_es_submit_config_once", []string{path}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "es submit config: missing execution.base_image")
		if run.stdout != "" {
			t.Fatalf("invalid config wrote stdout %q", run.stdout)
		}
	})
	t.Run("unknown roots profile is refused", func(t *testing.T) {
		f := BringupChecksRulesNewSubmitFixture(t)
		path := BringupChecksRulesWriteSubmitConfig(t, f, "", nil)
		run := BringupChecksRulesCall(t, "check_es_submit_config_once", []string{path}, map[string]string{"SUPPORTED_LOCAL_ES_ROOTS_PROFILE": "unknown"}, nil)
		BringupChecksRulesRequireRefusal(t, run, "es submit config: unsupported supported-local roots profile")
		if run.stdout != "" {
			t.Fatalf("unknown profile wrote stdout %q", run.stdout)
		}
	})
	t.Run("service-root profile refuses a mismatched proof", func(t *testing.T) {
		f := BringupChecksRulesNewSubmitFixture(t)
		path := BringupChecksRulesWriteSubmitConfig(t, f, "", nil)
		run := BringupChecksRulesCall(t, "check_es_submit_config_once", []string{path}, map[string]string{"SUPPORTED_LOCAL_ES_ROOTS_PROFILE": "service-root-v1"}, nil)
		BringupChecksRulesRequireRefusal(t, run, "es submit config: supported-local proof config or roots are mismatched")
		if run.stdout != "" {
			t.Fatalf("invalid proof wrote stdout %q", run.stdout)
		}
	})
}

func BringupChecksRulesVaultConfig(t *testing.T, digest string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "es.json")
	payload := map[string]any{
		"runtime_config": map[string]any{
			"workload_zone_vault_config_ref": map[string]any{"digest": digest},
		},
	}
	BringupChecksRulesWriteJSON(t, path, payload)
	return path
}

func TestBringupChecksRulesWorkloadZoneVaultBlobDigest(t *testing.T) {
	t.Run("valid digest is trimmed", func(t *testing.T) {
		path := BringupChecksRulesVaultConfig(t, "  digest-42  ")
		run := BringupChecksRulesCall(t, "workload_zone_vault_blob_digest", []string{path}, nil, nil)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "digest-42\n" || run.stderr != "" {
			t.Fatalf("digest output %q / %q", run.stdout, run.stderr)
		}
	})
	t.Run("top-level digest is ignored", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "es.json")
		BringupChecksRulesWriteJSON(t, path, map[string]any{"digest": "top-level-digest"})
		run := BringupChecksRulesCall(t, "workload_zone_vault_blob_digest", []string{path}, nil, nil)
		BringupChecksRulesRequireRefusal(t, run, "runtime_config.workload_zone_vault_config_ref.digest is required for workload-zone Vault blob verification")
	})
	for _, tc := range []struct {
		name    string
		payload map[string]any
	}{
		{"missing runtime_config", map[string]any{}},
		{"missing ref", map[string]any{"runtime_config": map[string]any{}}},
		{"empty digest", map[string]any{"runtime_config": map[string]any{
			"workload_zone_vault_config_ref": map[string]any{"digest": ""},
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "es.json")
			BringupChecksRulesWriteJSON(t, path, tc.payload)
			run := BringupChecksRulesCall(t, "workload_zone_vault_blob_digest", []string{path}, nil, nil)
			BringupChecksRulesRequireRefusal(t, run, "runtime_config.workload_zone_vault_config_ref.digest is required for workload-zone Vault blob verification")
		})
	}
}

func BringupChecksRulesRunVaultSummary(t *testing.T, body []byte, digest string) BringupChecksRulesRun {
	t.Helper()
	path := filepath.Join(t.TempDir(), "blob.json")
	writeFile(t, path, body, 0o600)
	return BringupChecksRulesCall(t, "workload_zone_vault_blob_summary", []string{path, digest}, nil, nil)
}

func TestBringupChecksRulesWorkloadZoneVaultBlobSummary(t *testing.T) {
	material := BringupChecksRulesNewTLSMaterial(t)
	validVault := `{"vault_config":{"address":"https://vault.example:8200","auth_mount":"jwt","auth_role":"r","jwt_audience":"v"}}`
	t.Run("valid absent CA bundle", func(t *testing.T) {
		run := BringupChecksRulesRunVaultSummary(t, []byte(validVault), "digest-42")
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "workload-zone vault blob: digest=digest-42 vault_ca_bundle=absent ready=true\n" || run.stderr != "" {
			t.Fatalf("vault summary output %q / %q", run.stdout, run.stderr)
		}
	})
	t.Run("valid present CA bundle", func(t *testing.T) {
		quotedCA, err := json.Marshal(string(material.caPEM))
		if err != nil {
			t.Fatalf("marshal CA PEM: %v", err)
		}
		body := `{"vault_config":{"address":"https://vault.example:8200","auth_mount":"jwt",` +
			`"auth_role":"r","jwt_audience":"v","ca_bundle_pem":` + string(quotedCA) + `}}`
		run := BringupChecksRulesRunVaultSummary(t, []byte(body), "digest-42")
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "workload-zone vault blob: digest=digest-42 vault_ca_bundle=present ready=true\n" || run.stderr != "" {
			t.Fatalf("vault CA summary output %q / %q", run.stdout, run.stderr)
		}
	})
	t.Run("invalid CA bundles are refused", func(t *testing.T) {
		for _, value := range []string{`""`, `"   "`, `"not pem"`, `7`} {
			body := `{"vault_config":{"address":"https://vault.example:8200","auth_mount":"jwt","auth_role":"r","jwt_audience":"v","ca_bundle_pem":` + value + `}}`
			run := BringupChecksRulesRunVaultSummary(t, []byte(body), "digest-42")
			BringupChecksRulesRequireRefusal(t, run, "invalid vault_config.ca_bundle_pem")
			if strings.Contains(run.stderr, "Traceback") {
				t.Fatalf("invalid CA %s printed a traceback:\n%s", value, run.stderr)
			}
			if value == `""` || value == `"   "` {
				if run.stderr != "workload-zone vault blob has invalid vault_config.ca_bundle_pem\n" {
					t.Fatalf("invalid CA %s wrote %q", value, run.stderr)
				}
			}
		}
	})
	t.Run("invalid JSON and wrong top-level types", func(t *testing.T) {
		run := BringupChecksRulesRunVaultSummary(t, []byte("ok"), "digest-42")
		BringupChecksRulesRequireRefusal(t, run, "workload-zone vault blob answer is not valid JSON")
		for _, body := range []string{"[]", "null", `"x"`} {
			run := BringupChecksRulesRunVaultSummary(t, []byte(body), "digest-42")
			BringupChecksRulesRequireRefusal(t, run, "workload-zone vault blob is missing vault_config")
			if strings.Contains(run.stderr, "Traceback") {
				t.Fatalf("top-level %s printed a traceback:\n%s", body, run.stderr)
			}
		}
	})
	t.Run("missing vault_config", func(t *testing.T) {
		for _, body := range []string{`{}`, `{"vault_config":[]}`, `{"vault_config":null}`} {
			run := BringupChecksRulesRunVaultSummary(t, []byte(body), "digest-42")
			BringupChecksRulesRequireRefusal(t, run, "workload-zone vault blob is missing vault_config")
		}
	})
	t.Run("vault address must be https with a host", func(t *testing.T) {
		for _, address := range []string{`"http://vault.example:8200"`, `"https://"`, `""`, `"   "`} {
			body := `{"vault_config":{"address":` + address + `,"auth_mount":"jwt","auth_role":"r","jwt_audience":"v"}}`
			run := BringupChecksRulesRunVaultSummary(t, []byte(body), "digest-42")
			BringupChecksRulesRequireRefusal(t, run, "workload-zone vault blob has invalid vault_config.address")
		}
	})
	t.Run("validation fields are required", func(t *testing.T) {
		for _, field := range []string{"auth_mount", "auth_role", "jwt_audience"} {
			vault := map[string]any{
				"address":      "https://vault.example:8200",
				"auth_mount":   "jwt",
				"auth_role":    "r",
				"jwt_audience": "v",
			}
			vault[field] = "  "
			body, err := json.Marshal(map[string]any{"vault_config": vault})
			if err != nil {
				t.Fatalf("marshal vault body: %v", err)
			}
			run := BringupChecksRulesRunVaultSummary(t, body, "digest-42")
			BringupChecksRulesRequireRefusal(t, run, "workload-zone vault blob is missing vault_config."+field)
		}
	})
}

type BringupChecksRulesVaultFixture struct {
	dir        string
	configPath string
	bodyFile   string
	logFile    string
	caFile     string
	nomadCA    string
	arsCert    string
	arsKey     string
	callerCert string
	callerKey  string
}

func BringupChecksRulesNewVaultFixture(t *testing.T, blob []byte) *BringupChecksRulesVaultFixture {
	t.Helper()
	dir := t.TempDir()
	f := &BringupChecksRulesVaultFixture{
		dir:        dir,
		configPath: BringupChecksRulesVaultConfig(t, "digest-42"),
		bodyFile:   filepath.Join(dir, "blob.json"),
		logFile:    filepath.Join(dir, "curl.log"),
		caFile:     filepath.Join(dir, "ca.pem"),
		nomadCA:    filepath.Join(dir, "nomad-ca.pem"),
		arsCert:    filepath.Join(dir, "ars-cert.pem"),
		arsKey:     filepath.Join(dir, "ars-key.pem"),
		callerCert: filepath.Join(dir, "caller-cert.pem"),
		callerKey:  filepath.Join(dir, "caller-key.pem"),
	}
	for _, path := range []string{f.caFile, f.nomadCA, f.arsCert, f.arsKey, f.callerCert, f.callerKey} {
		writeFile(t, path, []byte("stand-in\n"), 0o600)
	}
	writeFile(t, f.bodyFile, blob, 0o600)
	return f
}

func (f *BringupChecksRulesVaultFixture) BringupChecksRulesEnv(status string) map[string]string {
	return map[string]string{
		"ARS_URL":         "https://ars.example:8443",
		"ES_URL":          "https://es.example:8445",
		"CA_CERT":         f.caFile,
		"NOMAD_CACERT":    f.nomadCA,
		"ARS_READ_CERT":   f.arsCert,
		"ARS_READ_KEY":    f.arsKey,
		"CALLER_CERT":     f.callerCert,
		"CALLER_KEY":      f.callerKey,
		"BCR_BODY_FILE":   f.bodyFile,
		"BCR_LOG":         f.logFile,
		"BCR_HTTP_STATUS": status,
	}
}

func TestBringupChecksRulesCheckWorkloadZoneVaultBlob(t *testing.T) {
	BringupChecksRulesUseSharedStandIns(t)
	validBlob := []byte(`{"vault_config":{"address":"https://vault.example:8200","auth_mount":"jwt","auth_role":"r","jwt_audience":"v"}}`)
	resolve := "ars.example:8443:127.0.0.1"
	bins := map[string]string{"curl": BringupChecksRulesCurlStandIn}
	t.Run("successful ARS blob read", func(t *testing.T) {
		f := BringupChecksRulesNewVaultFixture(t, validBlob)
		run := BringupChecksRulesCall(t, "check_workload_zone_vault_blob", []string{f.configPath, resolve}, f.BringupChecksRulesEnv("200"), bins)
		BringupChecksRulesRequireSuccess(t, run)
		if run.stdout != "workload-zone vault blob: digest=digest-42 vault_ca_bundle=absent ready=true\n" || run.stderr != "" {
			t.Fatalf("blob check output %q / %q", run.stdout, run.stderr)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
		rows := BringupChecksRulesReadCurlLog(t, f.logFile)
		if len(rows) != 1 {
			t.Fatalf("blob check made %d curl calls, want 1", len(rows))
		}
		row := rows[0]
		if row.url != "https://ars.example:8443/v1/blobs/digest-42:json" {
			t.Fatalf("blob URL %q", row.url)
		}
		if row.hasResolve != "1" || row.resolve != resolve {
			t.Fatalf("blob resolve has=%q value=%q", row.hasResolve, row.resolve)
		}
		if row.cacert != f.caFile {
			t.Fatalf("blob read trusted %q, want CA_CERT %q", row.cacert, f.caFile)
		}
		if row.cert != f.arsCert || row.key != f.arsKey {
			t.Fatalf("blob read presented cert %q key %q, want ARS read pair", row.cert, row.key)
		}
		if row.failWithBody != "1" {
			t.Fatalf("blob read lacked --fail-with-body: %+v", row)
		}
	})
	t.Run("missing credentials stop before curl", func(t *testing.T) {
		f := BringupChecksRulesNewVaultFixture(t, validBlob)
		env := f.BringupChecksRulesEnv("200")
		env["CALLER_CERT"] = ""
		env["CALLER_KEY"] = ""
		env["ARS_READ_CERT"] = ""
		env["ARS_READ_KEY"] = ""
		run := BringupChecksRulesCall(t, "check_workload_zone_vault_blob", []string{f.configPath, resolve}, env, bins)
		BringupChecksRulesRequireRefusal(t, run, "ARS blob readiness verification requires ARS_READ_CERT/ARS_READ_KEY or CALLER_CERT/CALLER_KEY")
		if _, err := os.Stat(f.logFile); !os.IsNotExist(err) {
			t.Fatalf("credential refusal made a curl call: %v", err)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	t.Run("invalid config stops before curl", func(t *testing.T) {
		f := BringupChecksRulesNewVaultFixture(t, validBlob)
		badConfig := filepath.Join(f.dir, "bad-es.json")
		BringupChecksRulesWriteJSON(t, badConfig, map[string]any{})
		run := BringupChecksRulesCall(t, "check_workload_zone_vault_blob", []string{badConfig, resolve}, f.BringupChecksRulesEnv("200"), bins)
		BringupChecksRulesRequireRefusal(t, run, "runtime_config.workload_zone_vault_config_ref.digest is required")
		if _, err := os.Stat(f.logFile); !os.IsNotExist(err) {
			t.Fatalf("invalid config made a curl call: %v", err)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	for _, status := range []string{"201", "204", "206", "302", "503"} {
		t.Run("status "+status, func(t *testing.T) {
			f := BringupChecksRulesNewVaultFixture(t, validBlob)
			run := BringupChecksRulesCall(t, "check_workload_zone_vault_blob", []string{f.configPath, resolve}, f.BringupChecksRulesEnv(status), bins)
			BringupChecksRulesRequireRefusal(t, run, "HTTP "+status)
			if run.stdout != "" {
				t.Fatalf("status %s wrote stdout %q", status, run.stdout)
			}
			BringupChecksRulesRequireEmptyDir(t, run.temp)
		})
	}
	t.Run("missing status is refused", func(t *testing.T) {
		f := BringupChecksRulesNewVaultFixture(t, validBlob)
		env := f.BringupChecksRulesEnv("200")
		env["BCR_OMIT_WRITE_OUT"] = "1"
		run := BringupChecksRulesCall(t, "check_workload_zone_vault_blob", []string{f.configPath, resolve}, env, bins)
		BringupChecksRulesRequireRefusal(t, run, "status missing")
		if run.stdout != "" {
			t.Fatalf("missing status wrote stdout %q", run.stdout)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
	t.Run("invalid blob answer fails", func(t *testing.T) {
		f := BringupChecksRulesNewVaultFixture(t, []byte("ok"))
		run := BringupChecksRulesCall(t, "check_workload_zone_vault_blob", []string{f.configPath, resolve}, f.BringupChecksRulesEnv("200"), bins)
		BringupChecksRulesRequireRefusal(t, run, "workload-zone vault blob answer is not valid JSON")
		if run.stdout != "" {
			t.Fatalf("invalid blob wrote stdout %q", run.stdout)
		}
		BringupChecksRulesRequireEmptyDir(t, run.temp)
	})
}
