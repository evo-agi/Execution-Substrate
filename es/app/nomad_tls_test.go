package app_test

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	esconfig "execution-substrate/es/config"
)

// nomadTLSServerName is the DNS name in the server certificate
// scripts/70_linux_setup.sh issues, the name ES verifies.
const nomadTLSServerName = "server.global.nomad"

// supportedNomadTLSBlock is the tls block of the supported Nomad
// configuration for TLS material in dir, byte for byte as
// scripts/70_linux_setup.sh (dir "${NOMAD_TLS_DIR}") and
// .examples/config/nomad.hcl (dir /etc/nomad.d/tls) write it.
func supportedNomadTLSBlock(dir string) string {
	return fmt.Sprintf(`tls {
  http = true
  rpc  = true

  ca_file   = "%[1]s/ca.pem"
  cert_file = "%[1]s/server.pem"
  key_file  = "%[1]s/server-key.pem"

  verify_server_hostname = true
  verify_https_client    = false
  tls_min_version        = "tls13"
}
`, dir)
}

// nomadTLSMaterial is Nomad's HTTPS identity as scripts/70_linux_setup.sh
// issues it: a CA that signed only this server certificate (its key is gone),
// the certificate, its key, and the key's pin.
type nomadTLSMaterial struct {
	dir        string
	caFile     string
	certFile   string
	keyFile    string
	spkiSHA256 string
}

// nomadTLSSetupFunctions runs a shell snippet with the setup script's
// nomad_tls functions defined (and nothing else from the script).
func nomadTLSSetupFunctions(snippet string, env []string, args ...string) (string, error) {
	setup := filepath.Join(executionPlatformRepoRootPath(), "scripts", "70_linux_setup.sh")
	command := exec.Command("bash", append([]string{"-c",
		`set -euo pipefail; eval "$(sed -n '/^# BEGIN nomad_tls/,/^# END nomad_tls/p' "$1")"; shift; ` + snippet,
		"bash", setup}, args...)...)
	command.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	output, err := command.CombinedOutput()
	return string(output), err
}

// issueNomadTLSMaterial issues Nomad TLS material into dir with the setup
// script's own nomad_tls_issue, so every test Nomad runs with what hosts run.
func issueNomadTLSMaterial(dir string) (nomadTLSMaterial, error) {
	if output, err := nomadTLSSetupFunctions(`nomad_tls_issue "$1"`, nil, dir); err != nil {
		return nomadTLSMaterial{}, fmt.Errorf("issue nomad tls material: %v: %s", err, strings.TrimSpace(output))
	}
	return loadNomadTLSMaterial(dir)
}

// loadNomadTLSMaterial reads material that nomad_tls_issue wrote into dir.
func loadNomadTLSMaterial(dir string) (nomadTLSMaterial, error) {
	material := nomadTLSMaterial{
		dir:      dir,
		caFile:   filepath.Join(dir, "ca.pem"),
		certFile: filepath.Join(dir, "server.pem"),
		keyFile:  filepath.Join(dir, "server-key.pem"),
	}
	certificate, err := readPEMCertificate(material.certFile)
	if err != nil {
		return nomadTLSMaterial{}, err
	}
	pin := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	material.spkiSHA256 = hex.EncodeToString(pin[:])
	return material, nil
}

func readPEMCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, fmt.Errorf("%s does not hold one PEM certificate", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

// clientTLSConfig trusts only the material's CA, over TLS 1.3: what the
// scripts and the nomad CLI use.
func (m nomadTLSMaterial) clientTLSConfig() *tls.Config {
	roots := x509.NewCertPool()
	if data, err := os.ReadFile(m.caFile); err == nil {
		roots.AppendCertsFromPEM(data)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
}

// transport is a no-proxy transport that trusts only the material's CA.
func (m nomadTLSMaterial) transport() *http.Transport {
	return &http.Transport{Proxy: nil, TLSClientConfig: m.clientTLSConfig()}
}

// esNomadConfig is ES's Nomad config for a Nomad (or a stand-in) at baseURL
// that presents this material's certificate.
func (m nomadTLSMaterial) esNomadConfig(baseURL string, tokenFile string) esconfig.NomadConfig {
	return esconfig.NomadConfig{
		BaseURL:          baseURL,
		ServerName:       nomadTLSServerName,
		RootCAFile:       m.caFile,
		ServerSPKISHA256: m.spkiSHA256,
		Datacenter:       "dc1",
		TimeoutSeconds:   5,
		TokenFile:        tokenFile,
	}
}

// esNomadConfigJSON is esNomadConfig in es.json form.
func (m nomadTLSMaterial) esNomadConfigJSON(baseURL string, tokenFile string) map[string]any {
	return map[string]any{
		"base_url":           baseURL,
		"server_name":        nomadTLSServerName,
		"root_ca_file":       m.caFile,
		"server_spki_sha256": m.spkiSHA256,
		"datacenter":         "dc1",
		"timeout_seconds":    5,
		"token_file":         tokenFile,
	}
}

// startTLSServer serves handler over TLS 1.3 with the material's certificate
// (a stand-in for Nomad that ES and the scripts accept).
func (m nomadTLSMaterial) startTLSServer(handler http.Handler) (*httptest.Server, error) {
	certificate, err := tls.LoadX509KeyPair(m.certFile, m.keyFile)
	if err != nil {
		return nil, err
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}}
	server.StartTLS()
	return server, nil
}

// startNomadTLSStandIn issues fresh material and serves handler with it: a
// fake Nomad that ES, the scripts and the ACL tool reach over TLS 1.3.
func startNomadTLSStandIn(t *testing.T, handler http.Handler) (*httptest.Server, nomadTLSMaterial) {
	t.Helper()
	material, err := issueNomadTLSMaterial(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server, err := material.startTLSServer(handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	return server, material
}

// testNomadRoots holds the CA of every test Nomad this process started, so
// helpers that take only a URL (nomadRawRequest) can reach any of them over
// TLS 1.3 without trusting system CAs.
var testNomadRoots = struct {
	sync.Mutex
	pool *x509.CertPool
}{pool: x509.NewCertPool()}

func registerTestNomadCA(caFile string) error {
	data, err := os.ReadFile(caFile)
	if err != nil {
		return err
	}
	testNomadRoots.Lock()
	defer testNomadRoots.Unlock()
	if !testNomadRoots.pool.AppendCertsFromPEM(data) {
		return fmt.Errorf("%s holds no certificate", caFile)
	}
	return nil
}

// testNomadRawTransport is a fresh transport for one nomadRawRequest; it
// keeps no connection open after the response.
func testNomadRawTransport() *http.Transport {
	testNomadRoots.Lock()
	defer testNomadRoots.Unlock()
	return &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: testNomadRoots.pool.Clone()}}
}

// writeUnusedNomadCACertFile writes a CA file for a script run against a
// stand-in curl that never opens it.
func writeUnusedNomadCACertFile(dir string) string {
	path := filepath.Join(dir, "unused-nomad-ca.pem")
	_ = os.WriteFile(path, []byte("unused by the stand-in curl\n"), 0o644)
	return path
}

// TestNomadHarnessReadsShareConnections pins how many connections the
// harness opens to Nomad. Nomad refuses a client address's connections past
// 100. When each harness read built its own transport, every poll left one
// idle connection open, and a wait for an allocation that took longer than
// about 23 seconds stopped seeing Nomad and timed out on a finished
// allocation (CI, 2026-12-09). Here a stand-in Nomad tracks each connection:
// ten allocation polls and three leader waits open at most two and leave at
// most one open, and each nomadRawRequest closes the one it opened.
// TestNomadHarnessBuildsNoOtherConnectionPool keeps a later harness read on
// the shared pool too.
func TestNomadHarnessReadsShareConnections(t *testing.T) {
	material, err := issueNomadTLSMaterial(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.LoadX509KeyPair(material.certFile, material.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	var fetches atomic.Int64
	// connections holds every connection the stand-in accepted, in order,
	// and whether it has closed; rawPhase marks those nomadRawRequest opens.
	type connection struct{ raw, closed bool }
	var mu sync.Mutex
	var connections []*connection
	byConn := map[net.Conn]*connection{}
	rawPhase := false
	count := func(raw bool) (opened, open int) {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range connections {
			if c.raw == raw {
				opened++
				if !c.closed {
					open++
				}
			}
		}
		return opened, open
	}
	waitUntil := func(done func() bool) {
		for deadline := time.Now().Add(5 * time.Second); !done() && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/job/job-1/allocations":
			_, _ = writer.Write([]byte(`[{"ID":"alloc-1","JobID":"job-1","ModifyIndex":1}]`))
		case "/v1/allocation/alloc-1":
			status := "pending"
			if fetches.Add(1) >= 10 {
				status = "failed"
			}
			_, _ = writer.Write([]byte(`{"ID":"alloc-1","JobID":"job-1","ModifyIndex":1,"ClientStatus":"` + status + `"}`))
		case "/v1/status/leader":
			_, _ = writer.Write([]byte(`"127.0.0.1:4647"`))
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}}
	server.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		switch state {
		case http.StateNew:
			c := &connection{raw: rawPhase}
			connections = append(connections, c)
			byConn[conn] = c
		case http.StateClosed, http.StateHijacked:
			if c := byConn[conn]; c != nil {
				c.closed = true
			}
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	harness := &nomadHarness{addr: server.URL, tls: material, outputPath: filepath.Join(t.TempDir(), "nomad.log")}
	allocation, reason := harness.waitForTerminalAllocationResult("job-1", 30*time.Second)
	if reason != "" || allocation.ClientStatus != "failed" || fetches.Load() != 10 {
		t.Fatalf("wait did not see the failed allocation on the tenth read: reason=%q allocation=%+v reads=%d", reason, allocation, fetches.Load())
	}
	for range 3 {
		if reason := harness.waitLeaderResult(5 * time.Second); reason != "" {
			t.Fatalf("leader wait: %s", reason)
		}
	}
	// A connection Go chose not to reuse may still be closing: wait for it.
	// A second pool's idle connection never closes, so the wait ends at its
	// deadline and the check below fails.
	waitUntil(func() bool { _, open := count(false); return open <= 1 })
	if opened, open := count(false); opened > 2 || open > 1 {
		t.Fatalf("10 allocation reads and 3 leader waits opened %d connections and left %d open, want at most 2 and at most 1", opened, open)
	}

	if err := registerTestNomadCA(material.caFile); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	rawPhase = true
	mu.Unlock()
	for range 3 {
		if status, body := nomadRawRequest(t, http.MethodGet, server.URL+"/v1/status/leader", "", nil); status != http.StatusOK {
			t.Fatalf("raw request: %d %s", status, body)
		}
	}
	waitUntil(func() bool { _, open := count(true); return open == 0 })
	if opened, open := count(true); opened != 3 || open != 0 {
		t.Fatalf("3 raw requests opened %d connections and left %d of them open, want 3 and 0", opened, open)
	}
}

// TestNomadHarnessBuildsNoOtherConnectionPool keeps every connection pool to
// a test Nomad the one TestNomadHarnessReadsShareConnections measures. It
// reads the syntax of the es/app test files, function bodies and
// package-level declarations alike, and refuses exactly these spellings:
//
//  1. A selector named transport (nomadTLSMaterial's method called, as a
//     method value or as a method expression, and nomadHarness's pool
//     field) outside nomadHarness's sharedTransport, which builds the
//     harness's one pool, and the free function
//     newMountedSourceRegistrationProxy, which builds one long-lived pool
//     per proxy.
//  2. A selector named clientTLSConfig outside nomadTLSMaterial's transport,
//     unless it is called with exactly three arguments, as the TLS
//     fixture's clientTLSConfig always is. So the material's method called
//     with no arguments, as a method value, or as a method expression
//     (nomadTLSMaterial.clientTLSConfig(m), (*nomadTLSMaterial).
//     clientTLSConfig(&m), or through an interface type) is refused.
//  3. In a nomadHarness method's body, a selector Transport on any name the
//     file imports net/http as, in parentheses or not: a composite literal,
//     new, a var, a conversion.
//  4. A package-level type declared as http.Transport, or as nomadHarness or
//     *nomadHarness, alias or defined type, in parentheses or not.
//  5. net/http imported as . or _.
//
// A method is named by its receiver's base type and its name: the receiver
// T or *T, in parentheses or not, with or without type arguments (T[P],
// T[P, Q]). A method whose receiver it cannot name is never the free
// function. A free function is named by its name alone.
//
// It refuses nothing beyond these five spellings. It does not follow types or
// values, so any other way to make a second pool passes it; for example: a pool
// built outside a nomadHarness method, with any TLS config (the material's CA
// file, another pool's TLS config, or one that skips verification); a pool
// cloned or copied from another one; a pool made by reflection or by a generic
// helper's new(T); a type that holds an http.Transport, embedded or as a field;
// a pool maker that sharedTransport or newMountedSourceRegistrationProxy hands
// out (the guard trusts those two bodies); a second nomadHarness for the same
// Nomad (its sharedTransport builds another pool); or
// newMountedSourceRegistrationProxy called once per request.
func TestNomadHarnessBuildsNoOtherConnectionPool(t *testing.T) {
	dir := filepath.Join(repoRootFromTestFile(t), "es", "app")
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("list es/app test files: %v (%d files)", err, len(files))
	}
	// function names a function by its receiver's type ("" for a free
	// function) and its name. A package-level declaration that is not a
	// function is function{}, which no row allows.
	type function struct{ receiver, name string }
	allowed := map[string][]function{
		"transport":       {{"nomadHarness", "sharedTransport"}, {"", "newMountedSourceRegistrationProxy"}},
		"clientTLSConfig": {{"nomadTLSMaterial", "transport"}},
	}
	var found []string
	fset := token.NewFileSet()
	for _, path := range files {
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		// httpNames holds every name this file imports net/http as (a file
		// may import it more than once).
		httpNames := map[string]bool{}
		for _, spec := range file.Imports {
			if spec.Path.Value != `"net/http"` {
				continue
			}
			httpName := "http"
			if spec.Name != nil {
				httpName = spec.Name.Name
			}
			httpNames[httpName] = true
			if httpName == "." || httpName == "_" {
				found = append(found, fset.PositionFor(spec.Pos(), false).String()+": net/http imported as "+httpName)
			}
		}
		// isHTTPTransport reports whether expr is net/http's Transport type
		// under one of the names this file gives net/http.
		isHTTPTransport := func(expr ast.Expr) bool {
			selector, ok := ast.Unparen(expr).(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Transport" {
				return false
			}
			pkg, ok := selector.X.(*ast.Ident)
			return ok && httpNames[pkg.Name]
		}
		// baseTypeName is the name of the type expr denotes, through
		// parentheses, one pointer and type arguments ("" if it is not a
		// plain name).
		baseTypeName := func(expr ast.Expr) string {
			expr = ast.Unparen(expr)
			if star, ok := expr.(*ast.StarExpr); ok {
				expr = ast.Unparen(star.X)
			}
			switch generic := expr.(type) {
			case *ast.IndexExpr:
				expr = ast.Unparen(generic.X)
			case *ast.IndexListExpr:
				expr = ast.Unparen(generic.X)
			}
			if ident, ok := expr.(*ast.Ident); ok {
				return ident.Name
			}
			return ""
		}
		for _, decl := range file.Decls {
			// A function's body, or a whole package-level declaration (a
			// var's initializer can hold a function literal).
			var body ast.Node = decl
			where, label := function{}, "a package-level declaration"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				if fn.Body == nil {
					continue
				}
				body, where.name, label = fn.Body, fn.Name.Name, fn.Name.Name
				if fn.Recv != nil && len(fn.Recv.List) == 1 {
					// A method is never the free function, even when its
					// receiver cannot be named.
					where.receiver = "(unnamed receiver)"
					if name := baseTypeName(fn.Recv.List[0].Type); name != "" {
						where.receiver = name
						label = name + "." + fn.Name.Name
					}
				}
			}
			if general, ok := decl.(*ast.GenDecl); ok && general.Tok == token.TYPE {
				for _, spec := range general.Specs {
					typeSpec, ok := spec.(*ast.TypeSpec)
					if !ok {
						continue
					}
					if isHTTPTransport(typeSpec.Type) {
						found = append(found, fmt.Sprintf("%s: type %s is http.Transport under another name", fset.PositionFor(typeSpec.Pos(), false), typeSpec.Name.Name))
					}
					// A method declared on such a name is a nomadHarness
					// method that the rows above would not see as one.
					if baseTypeName(typeSpec.Type) == "nomadHarness" {
						found = append(found, fmt.Sprintf("%s: type %s is nomadHarness under another name", fset.PositionFor(typeSpec.Pos(), false), typeSpec.Name.Name))
					}
				}
			}
			harnessMethod := where.receiver == "nomadHarness"
			// The TLS fixture's clientTLSConfig is called with its three
			// arguments. Any other call is the material's: a method
			// expression passes the receiver as its one argument.
			calledAsFixture := map[*ast.SelectorExpr]bool{}
			ast.Inspect(body, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok && len(call.Args) == 3 {
					if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
						calledAsFixture[selector] = true
					}
				}
				return true
			})
			ast.Inspect(body, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				name := selector.Sel.Name
				if name == "clientTLSConfig" && calledAsFixture[selector] {
					return true
				}
				if functions, ok := allowed[name]; ok && !slices.Contains(functions, where) {
					found = append(found, fmt.Sprintf("%s: %s in %s", fset.PositionFor(selector.Pos(), false), name, label))
				}
				if harnessMethod && isHTTPTransport(selector) {
					found = append(found, fmt.Sprintf("%s: http.Transport in nomadHarness method %s", fset.PositionFor(selector.Pos(), false), where.name))
				}
				return true
			})
		}
	}
	if len(found) > 0 {
		t.Fatalf("a Nomad connection pool outside the harness's shared one (use sharedTransport):\n%s", strings.Join(found, "\n"))
	}
}
