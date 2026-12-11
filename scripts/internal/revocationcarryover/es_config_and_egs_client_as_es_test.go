package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/testutil"
)

// The command reads es.json in ES's own config types and with their own
// checks, and builds its EGS client as ES builds its own. These tests hold
// both halves to ES's code: the parts it decodes are the ones ES's Config
// defines, it reads from them what ES's own loader reads, every EGS client
// setting ES has is one it applies, and ES itself, started from the same
// es.json, reads EGS's list exactly when the command does.

// TestReadsTheESConfigPartsESDefines pins esConfigParts to ES's Config:
// each part sits at the same JSON path, in the same ES type, and there are
// only the two parts the command's documentation names.
func TestReadsTheESConfigPartsESDefines(t *testing.T) {
	parts := map[string]reflect.Type{}
	var walk func(ours reflect.Type, theirs reflect.Type, path string)
	walk = func(ours reflect.Type, theirs reflect.Type, path string) {
		for i := 0; i < ours.NumField(); i++ {
			field := ours.Field(i)
			name := jsonKey(field)
			theirField, ok := fieldWithJSONKey(theirs, name)
			if !ok {
				t.Errorf("%s%s: ES's config has no such key", path, name)
				continue
			}
			if field.Type.Name() == "" {
				walk(field.Type, theirField.Type, path+name+".")
				continue
			}
			if field.Type != theirField.Type {
				t.Errorf("%s%s: the command reads it as %v, ES as %v", path, name, field.Type, theirField.Type)
			}
			parts[path+name] = field.Type
		}
	}
	walk(reflect.TypeOf(esConfigParts{}), reflect.TypeOf(esconfig.Config{}), "")
	want := map[string]reflect.Type{
		"dependencies.execution_governance": reflect.TypeOf(esconfig.DependencyConfig{}),
		"verification.provenance":           reflect.TypeOf(esconfig.SignerVerifierConfig{}),
	}
	if !reflect.DeepEqual(parts, want) {
		t.Fatalf("the command decodes %v from es.json, want exactly %v", parts, want)
	}
}

// jsonKey is the key encoding/json gives a struct field.
func jsonKey(field reflect.StructField) string {
	if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); name != "" {
		return name
	}
	return field.Name
}

func fieldWithJSONKey(t reflect.Type, key string) (reflect.StructField, bool) {
	for i := 0; i < t.NumField(); i++ {
		if jsonKey(t.Field(i)) == key {
			return t.Field(i), true
		}
	}
	return reflect.StructField{}, false
}

// TestAppliesEveryEGSClientSettingOfES: ES builds its EGS client from these
// fields of esconfig.DependencyConfig (es/admission/service.go,
// newDependencyClient), and servedRevocations builds its own from each of
// them in the same way. A field ES adds there is a setting the command does
// not apply yet: this test fails until servedRevocations applies it as ES
// does, TestReadsEGSsListExactlyWhenESDoes has a case for it, and it is
// listed here.
func TestAppliesEveryEGSClientSettingOfES(t *testing.T) {
	applied := []string{"BaseURL", "ServerName", "ClientCertFile", "ClientKeyFile", "RootCAFile", "TimeoutSeconds"}
	var fields []string
	settings := reflect.TypeOf(esconfig.DependencyConfig{})
	for i := 0; i < settings.NumField(); i++ {
		fields = append(fields, settings.Field(i).Name)
	}
	if !slices.Equal(fields, applied) {
		t.Fatalf("ES's EGS client settings are %v; the command applies %v", fields, applied)
	}
}

// TestBuildsItsEGSClientWithTheFieldsESSets compares, in the source, the
// http.Client, http.Transport and tls.Config that ES builds for EGS
// (es/admission/service.go, newDependencyClient) with the ones
// servedRevocations builds: each literal must set the same fields, and
// neither function may set a field of one later. A setting the side-by-side
// test cannot see from inside one test process fails here: a proxy from the
// environment (Go reads it once per process and never uses it for a loopback
// address), and any other field one side gains. The values come from the
// same es.json fields on both sides, and TestReadsEGSsListExactlyWhenESDoes
// tries them.
func TestBuildsItsEGSClientWithTheFieldsESSets(t *testing.T) {
	es := literalFieldsIn(t, "es/admission/service.go", "newDependencyClient")
	command := literalFieldsIn(t, "scripts/internal/revocationcarryover/main.go", "servedRevocations")
	for _, literal := range []string{"http.Client", "http.Transport", "tls.Config"} {
		if _, ok := es[literal]; !ok {
			t.Fatalf("ES's newDependencyClient builds no %s literal; update this test to where ES builds its EGS client", literal)
		}
		if !slices.Equal(es[literal], command[literal]) {
			t.Fatalf("ES's EGS client sets %s fields %v; the command sets %v: set the same fields as ES in servedRevocations", literal, es[literal], command[literal])
		}
	}
}

// literalFieldsIn returns, for the function named fn in the Go file at rel
// (named from the repository root), the sorted field names set in each
// http.Client, http.Transport and tls.Config composite literal. It fails when
// the function builds one of them twice, or sets a field of one through the
// variable that holds it.
func literalFieldsIn(t *testing.T, rel, fn string) map[string][]string {
	t.Helper()
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, rel, testutil.Read(t, rel), 0)
	if err != nil {
		t.Fatal(err)
	}
	var body *ast.BlockStmt
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Recv == nil && f.Name.Name == fn {
			body = f.Body
		}
	}
	if body == nil {
		t.Fatalf("%s has no function %s", rel, fn)
	}
	literalType := func(expr ast.Expr) string {
		if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
			expr = unary.X
		}
		composite, ok := expr.(*ast.CompositeLit)
		if !ok {
			return ""
		}
		selector, ok := composite.Type.(*ast.SelectorExpr)
		if !ok {
			return ""
		}
		pkg, ok := selector.X.(*ast.Ident)
		if !ok {
			return ""
		}
		switch name := pkg.Name + "." + selector.Sel.Name; name {
		case "http.Client", "http.Transport", "tls.Config":
			return name
		}
		return ""
	}
	fields := map[string][]string{}
	holders := map[string]bool{}
	ast.Inspect(body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.CompositeLit:
			literal := literalType(n)
			if literal == "" {
				return true
			}
			if _, seen := fields[literal]; seen {
				t.Fatalf("%s builds %s twice in %s", fn, literal, rel)
			}
			names := []string{}
			for _, element := range n.Elts {
				pair, ok := element.(*ast.KeyValueExpr)
				if !ok {
					t.Fatalf("%s builds %s in %s with an unkeyed field", fn, literal, rel)
				}
				names = append(names, pair.Key.(*ast.Ident).Name)
			}
			slices.Sort(names)
			fields[literal] = names
		case *ast.AssignStmt:
			for i, target := range n.Lhs {
				if name, ok := target.(*ast.Ident); ok && len(n.Rhs) == len(n.Lhs) && literalType(n.Rhs[i]) != "" {
					holders[name.Name] = true
				}
				for expr := target; ; {
					selector, ok := expr.(*ast.SelectorExpr)
					if !ok {
						break
					}
					if root, ok := selector.X.(*ast.Ident); ok && holders[root.Name] {
						t.Fatalf("%s in %s sets %s.%s after building it (line %d): set it in the literal", fn, rel, root.Name, selector.Sel.Name, files.PositionFor(target.Pos(), false).Line)
					}
					expr = selector.X
				}
			}
		}
		return true
	})
	return fields
}

// TestReadsTheSamePartsAsESsLoader runs ES's own loader (esconfig.Load) and
// the command's reader on the same es.json and requires the same two parts,
// and the same provenance key ES verifies with. The values carry white space
// that ES's checks and ES's verifier trim, as a hand-edited es.json can.
func TestReadsTheSamePartsAsESsLoader(t *testing.T) {
	f := newFixture(t)
	for name, change := range map[string]func(doc map[string]any){
		"es.json as the fixture writes it": func(map[string]any) {},
		"values with white space ES trims": func(doc map[string]any) {
			provenance := doc["verification"].(map[string]any)["provenance"].(map[string]any)
			provenance["algorithm"], provenance["key_id"] = " ed25519\t", " "+f.keyID+" "
			provenance["public_key_hex"] = " " + f.keyHex + "\n"
			egs := doc["dependencies"].(map[string]any)["execution_governance"].(map[string]any)
			egs["server_name"] = egs["server_name"].(string) + " "
		},
	} {
		t.Run(name, func(t *testing.T) {
			f.writeESConfig(f.esPath, f.keyID, f.keyHex)
			var doc map[string]any
			if err := json.Unmarshal(mustRead(t, f.esPath), &doc); err != nil {
				t.Fatal(err)
			}
			change(doc)
			writeJSON(t, f.esPath, doc)
			cfg, err := esconfig.Load(f.esPath)
			if err != nil {
				t.Fatalf("ES's loader refuses the fixture's es.json: %v", err)
			}
			key, egs, err := loadHostESConfig(f.esPath)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(egs, cfg.Dependencies.ExecutionGovernance) {
				t.Fatalf("the command reads dependencies.execution_governance as %+v, ES as %+v", egs, cfg.Dependencies.ExecutionGovernance)
			}
			parts, err := readESConfigParts(f.esPath)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(parts.Verification.Provenance, cfg.Verification.Provenance) {
				t.Fatalf("the command reads verification.provenance as %+v, ES as %+v", parts.Verification.Provenance, cfg.Verification.Provenance)
			}
			if key.keyID != f.keyID || key.algorithm != "ed25519" || fmt.Sprintf("%x", []byte(key.publicKey)) != f.keyHex {
				t.Fatalf("provenance key %q %q %x, want %q ed25519 %s", key.keyID, key.algorithm, []byte(key.publicKey), f.keyID, f.keyHex)
			}
		})
	}
}

// TestReadsItsPartsOfAnESConfigTodaysLoaderRefuses: a signing key backup's
// es.json is the file of an earlier ES, and before the ES upgrade and after
// an ES rollback the host's es.json is the file of another ES than the one
// the command is built from. Today's loader refuses such a file for a field
// another ES required or no longer knows (here an unknown key, and a
// required http setting missing); the command still reads the two parts it
// uses, which mean the same to both, and checks them as ES does.
func TestReadsItsPartsOfAnESConfigTodaysLoaderRefuses(t *testing.T) {
	another := func(path string) {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(mustRead(t, path), &doc); err != nil {
			t.Fatal(err)
		}
		doc["a_key_another_es_knows"] = true
		delete(doc["http"].(map[string]any), "bind_address")
		writeJSON(t, path, doc)
		if _, err := esconfig.Load(path); err == nil {
			t.Fatalf("control: today's ES loader accepts %s", path)
		}
	}
	f := newFixture(t)
	f.revoke(carriedOverRevocations...)
	another(f.esPath)
	if code, out, errOut := f.run(); code != 0 || errOut != "" {
		t.Fatalf("host es.json of another ES: exit %d, stderr %q:\n%s", code, errOut, out)
	}

	// The backup's record is checked with the backup's key: a backup whose
	// es.json today's loader refuses is still read, and its key is checked
	// as ES checks one.
	f = newFixture(t)
	backup := retireIndexIntoBackup(t, f)
	another(filepath.Join(backup, backupESConfigName))
	f.revoke(operatorV1Digest, operatorV2Digest)
	if code, out, errOut := f.run(); code != 0 || !strings.Contains(out, "carried over: "+operatorV1Digest+" -> "+operatorV2Digest) {
		t.Fatalf("backup es.json of another ES: exit %d, stderr %q:\n%s", code, errOut, out)
	}
}

// retireIndexIntoBackup is a signing key rotation's step 5 on the fixture:
// it moves ARS's index into a backup folder with the es.json that names the
// key that sealed its records, and leaves an empty index and an es.json
// with a new key in place. It returns the backup folder.
func retireIndexIntoBackup(t *testing.T, f *fixture) string {
	t.Helper()
	backup := filepath.Join(f.backups, "20261201T120000Z-ags-rotated")
	writeFile(t, filepath.Join(backup, backupIndexName), mustRead(t, f.indexPath))
	f.writeESConfig(filepath.Join(backup, backupESConfigName), f.keyID, f.keyHex)
	writeFile(t, f.indexPath, []byte("{}\n"))
	f.writeESConfig(f.esPath, "ags-rotated", otherVerificationKeyHex)
	return backup
}

// TestReadsEGSsListExactlyWhenESDoes starts ES itself (es/app, from the
// host's es.json, with ES's own loader and EGS client) and runs the command
// on the same es.json against the same EGS, for each way the two clients
// could part: the settings in es.json, where and how EGS answers, and what
// it answers. ES does not start without fetching and accepting EGS's list
// (es/admission/service.go, Initialize), so ES started exactly when it read
// the list. The command must read the list in exactly the same cases: where
// it read a list ES cannot, it could report as in effect a list ES never
// held; where ES reads one the command cannot, it stops (exit 2) on a host
// that is fine.
func TestReadsEGSsListExactlyWhenESDoes(t *testing.T) {
	type egsCase struct {
		name   string
		change func(f *fixture)
		reads  bool
	}
	setEGS := func(key string, value any) func(f *fixture) {
		return func(f *fixture) { f.changeESConfig(func(egs map[string]any) { egs[key] = value }) }
	}
	// standIn answers EGS's address with handler, beside the running EGS, and
	// points es.json at it with the given timeout.
	standIn := func(timeoutSeconds int, handler func(f *fixture, signed []byte) http.HandlerFunc) func(f *fixture) {
		return func(f *fixture) {
			signed := f.signedEGSAnswer()
			url := f.serveBesideEGS(handler(f, signed), tls.VersionTLS12, 0)
			f.changeESConfig(func(egs map[string]any) { egs["base_url"], egs["timeout_seconds"] = url, timeoutSeconds })
		}
	}
	// speaking answers with EGS's own signed answer over only the TLS
	// versions from minVersion to maxVersion.
	speaking := func(minVersion, maxVersion uint16) func(f *fixture) {
		return func(f *fixture) {
			signed := f.signedEGSAnswer()
			url := f.serveBesideEGS(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(signed)
			}, minVersion, maxVersion)
			f.changeESConfig(func(egs map[string]any) { egs["base_url"] = url })
		}
	}
	serve := func(body []byte, contentLength bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/trust-model" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if contentLength {
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				_, _ = w.Write(body)
				return
			}
			// A flush before the rest sends the answer chunked, with no length.
			_, _ = w.Write(body[:1])
			w.(http.Flusher).Flush()
			_, _ = w.Write(body[1:])
		}
	}
	padded := func(signed []byte, size int) []byte {
		return append(append([]byte{}, signed...), strings.Repeat(" ", size-len(signed))...)
	}
	slow := func(delay time.Duration) func(f *fixture, signed []byte) http.HandlerFunc {
		return func(f *fixture, signed []byte) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(delay)
				serve(signed, true)(w, r)
			}
		}
	}
	cases := []egsCase{
		{"es.json as the host has it", func(*fixture) {}, true},
		{"a base URL with a path", func(f *fixture) { setEGS("base_url", "https://"+f.egs.Addr()+"/egs/v9/")(f) }, true},
		{"a base URL with a query", func(f *fixture) { setEGS("base_url", "https://"+f.egs.Addr()+"/?route=elsewhere")(f) }, true},
		{"a base URL with a dot path", func(f *fixture) { setEGS("base_url", "https://"+f.egs.Addr()+"/a/../b/")(f) }, true},
		{"an http base URL", func(f *fixture) { setEGS("base_url", "http://"+f.egs.Addr())(f) }, false},
		{"a base URL where nothing listens", setEGS("base_url", "https://127.0.0.1:1"), false},
		{"a server name EGS's certificate does not hold", setEGS("server_name", "server.artifact-registry.internal"), false},
		{"a server name with white space", func(f *fixture) { setEGS("server_name", egsServerName+" ")(f) }, false},
		{"a root CA that did not issue EGS's certificate", func(f *fixture) { setEGS("root_ca_file", f.pki.otherCAPath)(f) }, false},
		{"a root CA file without a certificate", func(f *fixture) { setEGS("root_ca_file", f.pki.esKeyPath)(f) }, false},
		{"the client certificate of a caller EGS refuses", func(f *fixture) {
			f.changeESConfig(func(egs map[string]any) {
				egs["client_cert_file"], egs["client_key_file"] = f.pki.otherCertPath, f.pki.otherKeyPath
			})
		}, false},
		{"a client key that is not the certificate's", func(f *fixture) { setEGS("client_key_file", f.pki.otherKeyPath)(f) }, false},
		{"no client key file", func(f *fixture) { setEGS("client_key_file", filepath.Join(f.dir, "missing-key.pem"))(f) }, false},
		{"a timeout of 0", setEGS("timeout_seconds", 0), false},
		{"an EGS that speaks only TLS 1.2", speaking(tls.VersionTLS12, tls.VersionTLS12), true},
		{"an EGS that speaks only TLS 1.1", speaking(tls.VersionTLS10, tls.VersionTLS11), false},
		{"an answer within the timeout", standIn(4, slow(2500*time.Millisecond)), true},
		{"an answer slower than the timeout", standIn(1, slow(1500*time.Millisecond)), false},
		{"a redirect to EGS", standIn(5, func(f *fixture, _ []byte) http.HandlerFunc {
			target := "https://" + f.egs.Addr() + "/v1/trust-model"
			return func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target, http.StatusTemporaryRedirect)
			}
		}), false},
		{"an answer with another status", standIn(5, func(f *fixture, signed []byte) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNonAuthoritativeInfo)
				_, _ = w.Write(signed)
			}
		}), false},
		{"an answer of exactly 256 KiB", standIn(5, func(f *fixture, signed []byte) http.HandlerFunc {
			return serve(padded(signed, maxTrustModelBytes), true)
		}), true},
		{"an answer of exactly 256 KiB, chunked", standIn(5, func(f *fixture, signed []byte) http.HandlerFunc {
			return serve(padded(signed, maxTrustModelBytes), false)
		}), true},
		{"an answer one byte over 256 KiB", standIn(5, func(f *fixture, signed []byte) http.HandlerFunc {
			return serve(padded(signed, maxTrustModelBytes+1), true)
		}), false},
		{"an answer one byte over 256 KiB, chunked", standIn(5, func(f *fixture, signed []byte) http.HandlerFunc {
			return serve(padded(signed, maxTrustModelBytes+1), false)
		}), false},
		{"an answer with a field ES does not read", standIn(5, func(f *fixture, signed []byte) http.HandlerFunc {
			return serve(append([]byte(`{"revoked_artifacts":[],`), signed[1:]...), true)
		}), false},
		{"an answer with trailing data", standIn(5, func(f *fixture, signed []byte) http.HandlerFunc {
			return serve(append(append([]byte{}, signed...), []byte("{}")...), true)
		}), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.revoke(carriedOverRevocations...)
			tc.change(f)
			esErr := esStartsFrom(t, f.esPath)
			code, out, errOut := f.run()
			t.Logf("ES: %v; the command: exit %d, stderr %q", esErr, code, errOut)
			commandReads := code != 2
			if commandReads && errOut != "" || !commandReads && !strings.HasPrefix(errOut, "revocationcarryover: ") {
				t.Fatalf("exit %d with stderr %q", code, errOut)
			}
			if esReads := esErr == nil; esReads != tc.reads || commandReads != tc.reads {
				t.Fatalf("ES read EGS's list: %v (%v); the command: %v (exit %d, stderr %q); want both %v\n%s", esReads, esErr, commandReads, code, errOut, tc.reads, out)
			}
			if commandReads && code != 0 {
				t.Fatalf("the command read EGS's list but exits %d:\n%s", code, out)
			}
		})
	}
}

// esStartsFrom starts ES in-process from the es.json at path, as es.service
// does on the host: ES's own loader (esconfig.Load), its app, its EGS
// client. It returns nil when ES started, which it does only once it has
// fetched and accepted EGS's list, and otherwise why it did not. A failure
// after ES accepted the list (its own listener) fails the test.
func esStartsFrom(t *testing.T, path string) error {
	t.Helper()
	cfg, err := esconfig.Load(path)
	if err != nil {
		return fmt.Errorf("es.json refused: %w", err)
	}
	app, err := esapp.New(cfg)
	if err != nil {
		return fmt.Errorf("ES not built: %w", err)
	}
	if _, err := app.Start(context.Background()); err != nil {
		if strings.Contains(err.Error(), "listen") || strings.Contains(err.Error(), "tls key pair") {
			t.Fatalf("ES did not start after it read EGS's list: %v", err)
		}
		return fmt.Errorf("ES did not start: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := app.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	return nil
}

// signedEGSAnswer is the running EGS's answer to ES, as EGS signed it.
func (f *fixture) signedEGSAnswer() []byte {
	f.t.Helper()
	certificate, err := tls.LoadX509KeyPair(f.pki.esCertPath, f.pki.esKeyPath)
	if err != nil {
		f.t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(mustRead(f.t, f.pki.caPath)) {
		f.t.Fatal("no CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: egsServerName, Certificates: []tls.Certificate{certificate}}}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get("https://" + f.egs.Addr() + "/v1/trust-model")
	if err != nil {
		f.t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || len(body) < 2 || body[0] != '{' {
		f.t.Fatalf("EGS's answer: %d %q %v", response.StatusCode, body, err)
	}
	return body
}

// serveBesideEGS answers with handler behind EGS's certificate and client
// CA, over the TLS versions from minVersion to maxVersion (0: Go's highest),
// beside the running EGS, and returns its URL. es.json is left as it is.
func (f *fixture) serveBesideEGS(handler http.HandlerFunc, minVersion, maxVersion uint16) string {
	f.t.Helper()
	certificate, err := tls.LoadX509KeyPair(f.pki.egsCertPath, f.pki.egsKeyPath)
	if err != nil {
		f.t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(mustRead(f.t, f.pki.caPath)) {
		f.t.Fatal("no CA")
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: minVersion, MaxVersion: maxVersion}
	server.StartTLS()
	f.t.Cleanup(server.Close)
	return server.URL
}
