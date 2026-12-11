package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/testutil"
)

// The command reads es.json with ES's own config package and checks, and
// builds its EGS client as ES builds its own. These tests hold both halves
// to ES's code: it reads only the two parts the runbook names, it reads from
// them what ES's own loader reads and refuses what that loader refuses in
// them, every EGS client setting ES has is one it applies, and ES itself,
// started from the same es.json, reads EGS's list exactly when the command
// does.

// TestReadsOnlyTheTwoESConfigPartsTheRunbookNames: runbook step 7 says the
// command reads only verification.provenance and
// dependencies.execution_governance from es.json. es/config's DecodePart
// refuses a path that is not a part of ES's Config, or a type other than the
// one Config gives it, so these two paths are all the pin needs, with every
// call of DecodePart in main.go reading one of them.
func TestReadsOnlyTheTwoESConfigPartsTheRunbookNames(t *testing.T) {
	if got := [][]string{egsSettingsPart, provenancePart}; !reflect.DeepEqual(got, [][]string{{"dependencies", "execution_governance"}, {"verification", "provenance"}}) {
		t.Fatalf("the command reads the es.json parts %v; runbook step 7 names dependencies.execution_governance and verification.provenance", got)
	}
	const rel = "scripts/internal/revocationcarryover/main.go"
	file, err := parser.ParseFile(token.NewFileSet(), rel, testutil.Read(t, rel), 0)
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		fun := call.Fun
		if index, ok := fun.(*ast.IndexExpr); ok {
			fun = index.X
		}
		if selector, ok := fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "DecodePart" {
			if len(call.Args) != 2 || !call.Ellipsis.IsValid() {
				t.Fatalf("main.go calls DecodePart with %d arguments; pass the document and one of the part paths", len(call.Args))
			}
			name, ok := call.Args[1].(*ast.Ident)
			if !ok {
				t.Fatal("main.go calls DecodePart with a path other than egsSettingsPart or provenancePart")
			}
			parts = append(parts, name.Name)
		}
		return true
	})
	slices.Sort(parts)
	if !slices.Equal(parts, []string{"egsSettingsPart", "provenancePart"}) {
		t.Fatalf("main.go decodes es.json parts %v; want egsSettingsPart and provenancePart, once each", parts)
	}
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
// neither function may set a field of one of these types after its literal
// (literalFields lists the ways it catches); newDependencyClient is also
// pinned whole. A setting the side-by-side test cannot see from inside one test
// process fails here: a proxy from the environment (Go reads it once per
// process and never uses it for a loopback address), and any other field one
// side gains. The values come from the same es.json fields on both sides,
// and TestReadsEGSsListExactlyWhenESDoes tries them.
// TestClientFieldGuardShapes lists the shapes this catches and the ones it
// does not claim.
func TestBuildsItsEGSClientWithTheFieldsESSets(t *testing.T) {
	es := literalFieldsIn(t, "es/admission/service.go", "newDependencyClient")
	command := literalFieldsIn(t, "scripts/internal/revocationcarryover/main.go", "servedRevocations")
	for _, literal := range clientLiterals {
		if _, ok := es[literal]; !ok {
			t.Fatalf("ES's newDependencyClient builds no %s literal; update this test to where ES builds its EGS client", literal)
		}
		if !slices.Equal(es[literal], command[literal]) {
			t.Fatalf("ES's EGS client sets %s fields %v; the command sets %v: set the same fields as ES in servedRevocations", literal, es[literal], command[literal])
		}
	}
	// The whole of newDependencyClient is pinned too, so that a check ES
	// adds there on the EGS settings, or any other change to how it builds
	// the client, is seen (audit 02 of #122, A02-2).
	if got := funcSource(t, "es/admission/service.go", "newDependencyClient"); got != wantDependencyClient {
		t.Fatalf("ES builds its EGS client as\n%s\nmake servedRevocations build its client and check the settings the same way (and give TestReadsEGSsListExactlyWhenESDoes a case for the change), then update wantDependencyClient", got)
	}
}

// funcSource returns the gofmt text, without comments, of the function named
// name (no receiver) in the Go file at rel, named from the repository root.
func funcSource(t *testing.T, rel, name string) string {
	t.Helper()
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, rel, testutil.Read(t, rel), 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == name {
			var text strings.Builder
			if err := format.Node(&text, files, fn); err != nil {
				t.Fatal(err)
			}
			return text.String()
		}
	}
	t.Fatalf("%s has no function %s", rel, name)
	return ""
}

// wantDependencyClient is newDependencyClient without its comments.
const wantDependencyClient = `func newDependencyClient(cfg esconfig.DependencyConfig, dependencyName string) (*dependencyClient, error) {
	certificate, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}

	rootPEM, err := os.ReadFile(cfg.RootCAFile)
	if err != nil {
		return nil, fmt.Errorf("read root ca: %w", err)
	}
	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(rootPEM) {
		return nil, fmt.Errorf("append root ca: no valid certificates found")
	}

	baseURL, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse base url: %w", err)
	}

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      rootCAs,
		ServerName:   cfg.ServerName,
		Certificates: []tls.Certificate{certificate},
	}

	transport := &http.Transport{
		TLSClientConfig: tlsConfig,
	}

	return &dependencyClient{
		dependencyName: strings.TrimSpace(dependencyName),
		baseURL:        baseURL,
		client: &http.Client{
			Timeout:   time.Duration(cfg.TimeoutSeconds) * time.Second,
			Transport: observability.WrapRoundTripper("execution", strings.TrimSpace(dependencyName), true, transport),

			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}`

// TestClientFieldGuardShapes runs the guard behind
// TestBuildsItsEGSClientWithTheFieldsESSets on small sources: each shape
// literalFields claims is refused, and what it does not claim, a function or
// method given the value, is listed as passing so that a change to either is
// seen (audits 01 and 02 of #122, F2 and A02-1).
func TestClientFieldGuardShapes(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		refused    string
	}{
		{"the literal only", `transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}; _ = &http.Client{Transport: transport}`, ""},
		{"a field set through the variable", `transport := &http.Transport{}; transport.Proxy = http.ProxyFromEnvironment`, "sets Proxy"},
		{"a var declaration", `var transport = &http.Transport{}; transport.Proxy = nil`, "sets Proxy"},
		{"a var declaration with a type", `var transport *http.Transport = &http.Transport{}; transport.Proxy = nil`, "sets Proxy"},
		{"an alias", `transport := &http.Transport{}; alias := transport; alias.Proxy = nil`, "sets Proxy"},
		{"a type assertion", `client := &http.Client{Transport: &http.Transport{}}; client.Transport.(*http.Transport).Proxy = nil`, "sets Proxy"},
		{"parentheses and a star", `transport := &http.Transport{}; (*transport).Proxy = nil`, "sets Proxy"},
		{"an index", `transports := []*http.Transport{{}}; transports[0].Proxy = nil`, "sets Proxy"},
		{"a nested TLS field", `transport := &http.Transport{TLSClientConfig: &tls.Config{}}; transport.TLSClientConfig.InsecureSkipVerify = true`, "sets InsecureSkipVerify"},
		{"a client field", `client := &http.Client{}; client.CheckRedirect = nil`, "sets CheckRedirect"},
		{"a field set in a multiple assignment", `transport := &http.Transport{}; n, transport.Proxy = 1, nil; _ = n`, "sets Proxy"},
		{"a field set with an operator", `transport := &http.Transport{}; transport.MaxIdleConns += 1`, "sets MaxIdleConns"},
		{"a field changed with ++", `transport := &http.Transport{}; transport.MaxIdleConns++`, "changes MaxIdleConns"},
		{"a field changed with --", `config := &tls.Config{}; config.MinVersion--`, "changes MinVersion"},
		{"a field set by a range clause", `transport := &http.Transport{}; for _, transport.Proxy = range proxies {}`, "sets Proxy"},
		{"a field set by a range key", `client := &http.Client{}; for client.Timeout = range timeouts {}`, "sets Timeout"},
		{"a pointer to a field", `transport := &http.Transport{}; proxy := &transport.Proxy; *proxy = nil`, "takes the address of Proxy"},
		{"a pointer to a field in parentheses", `transport := &http.Transport{}; use(&(transport.Proxy))`, "takes the address of Proxy"},
		{"a write through a pointer", `transport := &http.Transport{}; *transport = *other`, "writes through a pointer"},
		{"a write through a pointer in parentheses", `transport := &http.Transport{}; (*transport) = http.Transport{}`, "writes through a pointer"},
		{"the variable given a new value", `transport := &http.Transport{}; transport = other.Clone()`, "gives transport a new value"},
		{"a var given a new value", `var config = &tls.Config{}; config = nil`, "gives config a new value"},
		{"a field set in a function literal", `transport := &http.Transport{}; func() { transport.Proxy = nil }()`, "sets Proxy"},
		{"a literal built twice", `_ = &tls.Config{}; _ = &tls.Config{}`, "builds tls.Config twice"},
		{"an unkeyed field", `_ = http.Client{nil, nil, nil, 0}`, "unkeyed"},
		{"not claimed: a helper given the value", `transport := &http.Transport{}; useProxy(transport)`, ""},
		{"not claimed: a method given the value", `transport := &http.Transport{}; transport.RegisterProtocol("x", nil)`, ""},
		{"not claimed: reflection", `transport := &http.Transport{}; reflect.ValueOf(transport).Elem().FieldByName("Proxy").Set(proxy)`, ""},
		{"not claimed: a wrapping round tripper", `transport := &http.Transport{}; _ = &http.Client{Transport: wrap(transport)}`, ""},
		{"not refused: another variable given a new value", `transport := &http.Transport{}; other := transport; other = nil; _ = other`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "package p\n\nfunc f() {\n\tvar n int\n\t_ = n\n\t" + tc.body + "\n}\n"
			_, err := literalFields("p.go", source, "f")
			if tc.refused == "" && err != nil || tc.refused != "" && (err == nil || !strings.Contains(err.Error(), tc.refused)) {
				t.Fatalf("guard: %v; want refused %q", err, tc.refused)
			}
		})
	}
}

var clientLiterals = []string{"http.Client", "http.Transport", "tls.Config"}

// clientFieldNames are the fields of the three types the guard watches.
var clientFieldNames = func() map[string]bool {
	names := map[string]bool{}
	for _, value := range []any{http.Client{}, http.Transport{}, tls.Config{}} {
		kind := reflect.TypeOf(value)
		for i := 0; i < kind.NumField(); i++ {
			if kind.Field(i).IsExported() {
				names[kind.Field(i).Name] = true
			}
		}
	}
	return names
}()

// literalFieldsIn is literalFields on the Go file at rel, named from the
// repository root, and fails the test on its error.
func literalFieldsIn(t *testing.T, rel, fn string) map[string][]string {
	t.Helper()
	fields, err := literalFields(rel, testutil.Read(t, rel), fn)
	if err != nil {
		t.Fatal(err)
	}
	return fields
}

// literalFields returns, for the function named fn in source, the sorted
// field names set in each http.Client, http.Transport and tls.Config
// composite literal. It refuses, in that function and the function literals
// in it:
//   - one of those literals built twice, or with an unkeyed field;
//   - a field named as one of those types' fields set after its literal:
//     by an assignment (a range clause with = too), with ++ or --, or by
//     taking its address, however the field is reached (a variable, an alias,
//     a var declaration, a type assertion, parentheses, a star, an index);
//   - any write through a pointer (*p = v), which can set a field or a whole
//     value without naming either;
//   - a new value given to a variable that holds one of those literals.
//
// It does not claim what a function or method given the value does with it
// (a helper, a method such as RegisterProtocol, reflection, a wrapping round
// tripper): TestClientFieldGuardShapes lists those as passing.
func literalFields(name, source, fn string) (map[string][]string, error) {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, name, source, 0)
	if err != nil {
		return nil, err
	}
	var body *ast.BlockStmt
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Recv == nil && f.Name.Name == fn {
			body = f.Body
		}
	}
	if body == nil {
		return nil, fmt.Errorf("%s has no function %s", name, fn)
	}
	line := func(node ast.Node) int { return files.PositionFor(node.Pos(), false).Line }
	// clientField returns the name of the first field of the three types
	// on the way into expr, however it is reached.
	clientField := func(expr ast.Expr) (string, bool) {
		for expr != nil {
			switch e := expr.(type) {
			case *ast.SelectorExpr:
				if clientFieldNames[e.Sel.Name] {
					return e.Sel.Name, true
				}
				expr = e.X
			case *ast.ParenExpr:
				expr = e.X
			case *ast.StarExpr:
				expr = e.X
			case *ast.IndexExpr:
				expr = e.X
			case *ast.TypeAssertExpr:
				expr = e.X
			default:
				expr = nil
			}
		}
		return "", false
	}
	isClientLiteral := func(expr ast.Expr) bool {
		if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
			expr = unary.X
		}
		literal, ok := expr.(*ast.CompositeLit)
		if !ok {
			return false
		}
		selector, ok := literal.Type.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := selector.X.(*ast.Ident)
		return ok && slices.Contains(clientLiterals, pkg.Name+"."+selector.Sel.Name)
	}
	// holders are the variables declared with one of the literals as value.
	holders := map[string]bool{}
	ast.Inspect(body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE && len(n.Lhs) == len(n.Rhs) {
				for i, value := range n.Rhs {
					if ident, ok := n.Lhs[i].(*ast.Ident); ok && isClientLiteral(value) {
						holders[ident.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			if len(n.Names) == len(n.Values) {
				for i, value := range n.Values {
					if isClientLiteral(value) {
						holders[n.Names[i].Name] = true
					}
				}
			}
		}
		return true
	})
	fields := map[string][]string{}
	var refused error
	write := func(target ast.Expr, how string) {
		if refused != nil {
			return
		}
		if field, ok := clientField(target); ok {
			refused = fmt.Errorf("%s in %s %s %s after building its value (line %d): set it in the literal", fn, name, how, field, line(target))
			return
		}
		inner := ast.Unparen(target)
		if _, ok := inner.(*ast.StarExpr); ok {
			refused = fmt.Errorf("%s in %s writes through a pointer (line %d): set the field in its literal", fn, name, line(target))
			return
		}
		if ident, ok := inner.(*ast.Ident); ok && holders[ident.Name] {
			refused = fmt.Errorf("%s in %s gives %s a new value after building it (line %d)", fn, name, ident.Name, line(target))
		}
	}
	ast.Inspect(body, func(node ast.Node) bool {
		if refused != nil {
			return false
		}
		switch n := node.(type) {
		case *ast.CompositeLit:
			selector, ok := n.Type.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := selector.X.(*ast.Ident)
			if !ok {
				return true
			}
			literal := pkg.Name + "." + selector.Sel.Name
			if !slices.Contains(clientLiterals, literal) {
				return true
			}
			if _, seen := fields[literal]; seen {
				refused = fmt.Errorf("%s builds %s twice in %s", fn, literal, name)
				return false
			}
			names := []string{}
			for _, element := range n.Elts {
				pair, ok := element.(*ast.KeyValueExpr)
				if !ok {
					refused = fmt.Errorf("%s builds %s in %s with an unkeyed field", fn, literal, name)
					return false
				}
				names = append(names, pair.Key.(*ast.Ident).Name)
			}
			slices.Sort(names)
			fields[literal] = names
		case *ast.AssignStmt:
			if n.Tok != token.DEFINE {
				for _, target := range n.Lhs {
					write(target, "sets")
				}
			} else {
				for _, target := range n.Lhs {
					if _, ok := target.(*ast.Ident); !ok {
						write(target, "sets")
					}
				}
			}
		case *ast.IncDecStmt:
			write(n.X, "changes")
		case *ast.RangeStmt:
			if n.Tok == token.ASSIGN {
				for _, target := range []ast.Expr{n.Key, n.Value} {
					if target != nil {
						write(target, "sets")
					}
				}
			}
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				if field, ok := clientField(n.X); ok {
					refused = fmt.Errorf("%s in %s takes the address of %s (line %d): set it in the literal", fn, name, field, line(n))
					return false
				}
			}
		}
		return true
	})
	return fields, refused
}

// TestFollowsEveryPlaceESReadsItsParts pins every place where code that
// imports ES's config package reads verification.provenance or
// dependencies.execution_governance, and what it does there (partReadSites
// says exactly what is pinned). The command reads both parts as ES's loader
// does, checks them with their own Validate and builds its provenance key and
// EGS client as ES builds its own; a check made anywhere else would leave it
// accepting what ES refuses, as the copy of the checks did before this test
// (audits 01 and 02 of #122, F4 and A02-2). A change fails this test until
// the command does the same and the list here is updated.
func TestFollowsEveryPlaceESReadsItsParts(t *testing.T) {
	want := []string{
		"es/admission/reliable_submit_operational_admission.go (*Service).confirmOperationalAdmission uses .egsClient in: s.egsClient",
		"es/admission/reliable_submit_operational_admission.go (*Service).confirmOperationalAdmission uses .egsClient in: s.egsClient.client",
		"es/admission/reliable_submit_operational_admission.go (*Service).operationalAdmissionContent uses .provenanceVerifier in: s.provenanceVerifier",
		"es/admission/reliable_submit_operational_admission.go (*Service).operationalAdmissionContent uses .provenanceVerifier in: s.provenanceVerifier",
		"es/admission/service.go (*Service).fetchVerifiedTrustModel uses .egsClient in: s.egsClient.client.Timeout",
		"es/admission/service.go (*Service).fetchVerifiedTrustModel uses .egsClient in: s.egsClient.get(requestCtx, \"/v1/trust-model\")",
		"es/admission/service.go (*Service).prepareArtifactFromEvidenceRecord uses .provenanceVerifier in: s.provenanceVerifier.algorithm",
		"es/admission/service.go (*Service).prepareArtifactFromEvidenceRecord uses .provenanceVerifier in: s.provenanceVerifier.keyID",
		"es/admission/service.go (*Service).prepareArtifactFromEvidenceRecord uses .provenanceVerifier in: s.provenanceVerifier.publicKey",
		"es/admission/service.go NewService reads cfg.Dependencies.ExecutionGovernance in: egsClient, err := newDependencyClient(cfg.Dependencies.ExecutionGovernance, \"execution-governance\")",
		"es/admission/service.go NewService reads cfg.Verification.Provenance in: provenanceVerifier, err := newEd25519Verifier(cfg.Verification.Provenance)",
		"es/admission/service.go NewService uses egsClient in: Service{egsClient: egsClient}",
		"es/admission/service.go NewService uses provenanceVerifier in: Service{provenanceVerifier: provenanceVerifier}",
		"es/config/config.go (Config).Validate reads c.Dependencies.ExecutionGovernance in: err := c.Dependencies.ExecutionGovernance.Validate(\"dependencies.execution_governance\")",
		"es/config/config.go (Config).Validate reads c.Verification.Provenance in: err := c.AdmissionPolicy.WorkloadGrants.validateAgainstConfig(\"admission_policy.workload_grants\", c.Verification.Provenance.KeyID, c.Authorization.AllowedSPIFFEPathPrefixes)",
		"es/config/config.go (Config).Validate reads c.Verification.Provenance in: err := c.Verification.Provenance.Validate(\"verification.provenance\")",
	}
	sources := esConfigImporterSources(t)
	for _, rel := range []string{"cmd/es/main.go", "es/admission/service.go", "es/app/app.go", "es/config/config.go"} {
		if _, ok := sources[rel]; !ok {
			t.Fatalf("control: the walk did not read %s", rel)
		}
	}
	got, err := partReadSites(sources)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ES reads verification.provenance or dependencies.execution_governance, or uses what it builds from them, at\n%s\nwant\n%s\nmake the carry-over command read and check the part as each changed place does, then update this list", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestPartReadSiteShapes runs partReadSites on a small package shaped like
// ES's (a part read where a verifier is built, the verifier kept in a field
// and used elsewhere): each change partReadSites claims changes its list,
// and each change it does not claim is listed as leaving it the same
// (audit 02 of #122, A02-2).
func TestPartReadSiteShapes(t *testing.T) {
	const base = `package p

func NewService(cfg Config) (*Service, error) {
	verifier, err := newVerifier(cfg.Verification.Provenance)
	if err != nil {
		return nil, err
	}
	return &Service{verifier: verifier}, nil
}

func newVerifier(c SignerConfig) (*Verifier, error) {
	return &Verifier{keyID: c.KeyID}, nil
}

func (s *Service) check(record Record) bool {
	if s.verifier == nil {
		return false
	}
	verifier := s.verifier
	return record.KeyID == verifier.keyID
}
`
	wantBase := []string{
		"p/p.go (*Service).check uses .verifier in: s.verifier",
		"p/p.go (*Service).check uses .verifier in: s.verifier",
		"p/p.go NewService reads cfg.Verification.Provenance in: verifier, err := newVerifier(cfg.Verification.Provenance)",
		"p/p.go NewService uses verifier in: Service{verifier: verifier}",
	}
	got, err := partReadSites(map[string]string{"p/p.go": base})
	if err != nil || !slices.Equal(got, wantBase) {
		t.Fatalf("partReadSites on the base: %v\n%s", err, strings.Join(got, "\n"))
	}
	for _, tc := range []struct {
		name, old, new string
		claimed        bool
	}{
		{"a new read of a part", "\treturn &Service{verifier: verifier}, nil", "\t_ = cfg.Dependencies.ExecutionGovernance.BaseURL\n\treturn &Service{verifier: verifier}, nil", true},
		{"a part handed on whole", "\treturn &Service{verifier: verifier}, nil", "\tcheckAll(cfg.Verification)\n\treturn &Service{verifier: verifier}, nil", true},
		{"a local copy at a listed place", "\tverifier, err := newVerifier(cfg.Verification.Provenance)", "\tprovenance := cfg.Verification.Provenance\n\tverifier, err := newVerifier(provenance)", true},
		{"a check at a listed place", "newVerifier(cfg.Verification.Provenance)", "newVerifier(checked(cfg.Verification.Provenance))", true},
		{"a check on the built value", "\treturn &Service{verifier: verifier}, nil", "\tif verifier.keyID == \"\" {\n\t\treturn nil, nil\n\t}\n\treturn &Service{verifier: verifier}, nil", true},
		{"the built value kept in another field", "&Service{verifier: verifier}", "&Service{verifier: verifier, backup: verifier}", true},
		{"a new use of the field", "func (s *Service) check(", "func (s *Service) refuse() bool { return s.verifier == nil }\n\nfunc (s *Service) check(", true},
		{"another selector of the field", "verifier := s.verifier\n", "verifier := s.verifier.primary\n", true},
		{"the field handed on", "return record.KeyID == verifier.keyID", "return record.KeyID == verifier.keyID && verify(s.verifier)", true},
		{"a package-level read", "func newVerifier(", "var defaultKeyID = loaded.Verification.Provenance.KeyID\n\nfunc newVerifier(", true},
		{"not claimed: a check inside a function given the part", "\treturn &Verifier{keyID: c.KeyID}, nil", "\tif c.KeyID == \"\" {\n\t\treturn nil, nil\n\t}\n\treturn &Verifier{keyID: c.KeyID}, nil", false},
		{"not claimed: a change around a use of the field", "\tverifier := s.verifier\n", "\tif record.KeyID == \"\" {\n\t\treturn false\n\t}\n\tverifier := s.verifier\n", false},
		{"not claimed: a check on a local copy of the field", "return record.KeyID == verifier.keyID", "return verifier.keyID != \"\" && record.KeyID == verifier.keyID", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(base, tc.old) != 1 {
				t.Fatalf("control: %q occurs %d times", tc.old, strings.Count(base, tc.old))
			}
			changed, err := partReadSites(map[string]string{"p/p.go": strings.Replace(base, tc.old, tc.new, 1)})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(changed, wantBase) != tc.claimed {
				t.Fatalf("claimed %t, but partReadSites lists\n%s", tc.claimed, strings.Join(changed, "\n"))
			}
		})
	}
}

// esConfigImporterSources returns, by path from the repository root, the
// non-test Go files of every package that imports ES's config package (ES's
// own packages, cmd/es and other tools), with es/config itself and without
// this command.
func esConfigImporterSources(t *testing.T) map[string]string {
	t.Helper()
	root := testutil.Path(".")
	byDir := map[string][]string{}
	importers := map[string]bool{"es/config": true}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		dir := filepath.ToSlash(filepath.Dir(rel))
		byDir[dir] = append(byDir[dir], rel)
		file, err := parser.ParseFile(token.NewFileSet(), rel, mustRead(t, path), parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			if spec.Path.Value == strconv.Quote("execution-substrate/es/config") {
				importers[dir] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	delete(importers, "scripts/internal/revocationcarryover")
	sources := map[string]string{}
	for dir := range importers {
		for _, rel := range byDir[dir] {
			sources[rel] = testutil.Read(t, rel)
		}
	}
	return sources
}

// partReadSites lists, sorted, for the Go files in sources (by path):
//   - each read of a Provenance or ExecutionGovernance field, and each
//     Verification or Dependencies value used whole, with the statement it
//     is in, so that a local copy taken there or another use of it in that
//     statement changes the entry;
//   - each use, in the same function, of a variable that statement assigns
//     (other than err), such as the verifier or client built from the part,
//     with the statement it is in, or the field of the composite literal
//     that keeps it;
//   - each selector of such a field anywhere in the files of the same
//     package, with the selector chain or call it is in.
//
// It does not claim what happens inside a function given one of these values
// (newEd25519Verifier and newDependencyClient are pinned by their own source
// instead), a check on a local copy of such a field, nor a change around an
// entry that leaves its text the same: TestPartReadSiteShapes lists these.
func partReadSites(sources map[string]string) ([]string, error) {
	files := token.NewFileSet()
	parsed := map[string]*ast.File{}
	paths := slices.Sorted(maps.Keys(sources))
	for _, rel := range paths {
		file, err := parser.ParseFile(files, rel, sources[rel], 0)
		if err != nil {
			return nil, err
		}
		parsed[rel] = file
	}
	firstLine := func(node ast.Node) string {
		var text strings.Builder
		if err := format.Node(&text, files, node); err != nil {
			return fmt.Sprintf("<%v>", err)
		}
		line, _, _ := strings.Cut(text.String(), "\n")
		return strings.TrimSpace(line)
	}
	funcName := func(decl ast.Decl) string {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			return "(package level)"
		}
		if fn.Recv == nil || len(fn.Recv.List) != 1 {
			return fn.Name.Name
		}
		return "(" + types.ExprString(fn.Recv.List[0].Type) + ")." + fn.Name.Name
	}
	// walk calls visit with each node and the nodes around it, innermost last.
	walk := func(root ast.Node, visit func(node ast.Node, stack []ast.Node)) {
		var stack []ast.Node
		ast.Inspect(root, func(node ast.Node) bool {
			if node == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			visit(node, stack)
			stack = append(stack, node)
			return true
		})
	}
	innermostStmt := func(stack []ast.Node) ast.Stmt {
		for i := len(stack) - 1; i >= 0; i-- {
			if stmt, ok := stack[i].(ast.Stmt); ok {
				return stmt
			}
		}
		return nil
	}
	var records []string
	followed := map[string]map[string]bool{} // package directory -> field names
	follow := func(rel, field string) {
		dir := filepath.ToSlash(filepath.Dir(rel))
		if followed[dir] == nil {
			followed[dir] = map[string]bool{}
		}
		followed[dir][field] = true
	}
	for _, rel := range paths {
		for _, decl := range parsed[rel].Decls {
			name := funcName(decl)
			selected := map[ast.Expr]bool{}
			ast.Inspect(decl, func(node ast.Node) bool {
				if selector, ok := node.(*ast.SelectorExpr); ok {
					selected[selector.X] = true
				}
				return true
			})
			built := map[string]bool{}
			walk(decl, func(node ast.Node, stack []ast.Node) {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok {
					return
				}
				read := ""
				switch selector.Sel.Name {
				case "Provenance", "ExecutionGovernance":
					read = types.ExprString(selector)
				case "Verification", "Dependencies":
					if !selected[selector] {
						read = types.ExprString(selector) + " (whole)"
					}
				}
				if read == "" {
					return
				}
				stmt := innermostStmt(stack)
				if stmt == nil {
					records = append(records, rel+" "+name+" reads "+read)
					return
				}
				records = append(records, rel+" "+name+" reads "+read+" in: "+firstLine(stmt))
				if assign, ok := stmt.(*ast.AssignStmt); ok {
					for _, target := range assign.Lhs {
						if ident, ok := target.(*ast.Ident); ok && ident.Name != "_" && ident.Name != "err" {
							built[ident.Name] = true
						}
					}
				}
				if pair, ok := stack[len(stack)-1].(*ast.KeyValueExpr); ok && pair.Value == ast.Expr(selector) {
					if key, ok := pair.Key.(*ast.Ident); ok {
						follow(rel, key.Name)
					}
				}
			})
			if len(built) == 0 {
				continue
			}
			walk(decl, func(node ast.Node, stack []ast.Node) {
				ident, ok := node.(*ast.Ident)
				if !ok || !built[ident.Name] || len(stack) == 0 {
					return
				}
				parent := stack[len(stack)-1]
				if assign, ok := parent.(*ast.AssignStmt); ok && slices.Contains(assign.Lhs, ast.Expr(ident)) {
					return // the statement that builds it
				}
				if pair, ok := parent.(*ast.KeyValueExpr); ok {
					if pair.Key == ast.Expr(ident) {
						return // a field named like it
					}
					if key, ok := pair.Key.(*ast.Ident); ok && len(stack) > 1 {
						if literal, ok := stack[len(stack)-2].(*ast.CompositeLit); ok {
							records = append(records, rel+" "+name+" uses "+ident.Name+" in: "+types.ExprString(literal.Type)+"{"+key.Name+": "+ident.Name+"}")
							follow(rel, key.Name)
							return
						}
					}
				}
				if selector, ok := parent.(*ast.SelectorExpr); ok && selector.Sel == ident {
					return // a field or method named like it
				}
				stmt := innermostStmt(stack)
				if stmt == nil {
					records = append(records, rel+" "+name+" uses "+ident.Name)
					return
				}
				records = append(records, rel+" "+name+" uses "+ident.Name+" in: "+firstLine(stmt))
			})
		}
	}
	for _, rel := range paths {
		fields := followed[filepath.ToSlash(filepath.Dir(rel))]
		if len(fields) == 0 {
			continue
		}
		for _, decl := range parsed[rel].Decls {
			name := funcName(decl)
			walk(decl, func(node ast.Node, stack []ast.Node) {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok || !fields[selector.Sel.Name] {
					return
				}
				var chain ast.Node = selector
				for i := len(stack) - 1; i >= 0; i-- {
					if outer, ok := stack[i].(*ast.SelectorExpr); ok && outer.X == chain {
						chain = outer
						continue
					}
					if call, ok := stack[i].(*ast.CallExpr); ok && call.Fun == chain {
						chain = call
					}
					break
				}
				records = append(records, rel+" "+name+" uses ."+selector.Sel.Name+" in: "+types.ExprString(chain.(ast.Expr)))
			})
		}
	}
	slices.Sort(records)
	return records, nil
}

// TestBuildsItsVerifierAndReadsEGSsAnswerAsESDoes pins the two other places
// the command follows ES's code: ES's verifier is built from es/config's
// Ed25519Key, which provenanceKey also uses, with nothing changed on the
// way; and the command decodes EGS's answer into the same fields as ES's
// signedRuntimeTrustResponse (es/admission/service.go). A change on ES's
// side fails here until the command follows it.
func TestBuildsItsVerifierAndReadsEGSsAnswerAsESDoes(t *testing.T) {
	const esRel, commandRel = "es/admission/service.go", "scripts/internal/revocationcarryover/main.go"
	esFiles := token.NewFileSet()
	esFile, err := parser.ParseFile(esFiles, esRel, testutil.Read(t, esRel), 0)
	if err != nil {
		t.Fatal(err)
	}
	var verifierBody string
	var esAnswer *ast.StructType
	for _, decl := range esFile.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name.Name == "newEd25519Verifier" {
				var text strings.Builder
				if err := format.Node(&text, esFiles, d); err != nil {
					t.Fatal(err)
				}
				verifierBody = text.String()
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if typeSpec, ok := spec.(*ast.TypeSpec); ok && typeSpec.Name.Name == "signedRuntimeTrustResponse" {
					esAnswer, _ = typeSpec.Type.(*ast.StructType)
				}
			}
		}
	}
	const wantVerifier = `func newEd25519Verifier(cfg esconfig.SignerVerifierConfig) (*ed25519Verifier, error) {
	keyID, publicKey, err := cfg.Ed25519Key()
	if err != nil {
		return nil, err
	}
	return &ed25519Verifier{
		algorithm: "ed25519",
		keyID:     keyID,
		publicKey: publicKey,
	}, nil
}`
	if verifierBody != wantVerifier {
		t.Fatalf("ES builds its verifiers as\n%s\nnot as provenanceKey does; make provenanceKey build its key the same way, then update this test", verifierBody)
	}

	commandFile, err := parser.ParseFile(token.NewFileSet(), commandRel, testutil.Read(t, commandRel), 0)
	if err != nil {
		t.Fatal(err)
	}
	var commandAnswer *ast.StructType
	ast.Inspect(commandFile, func(node ast.Node) bool {
		if fn, ok := node.(*ast.FuncDecl); ok && fn.Name.Name != "servedRevocations" {
			return false
		}
		if spec, ok := node.(*ast.ValueSpec); ok && len(spec.Names) == 1 && spec.Names[0].Name == "answer" {
			commandAnswer, _ = spec.Type.(*ast.StructType)
		}
		return true
	})
	if esAnswer == nil || commandAnswer == nil {
		t.Fatalf("found ES's signedRuntimeTrustResponse: %t, the command's answer struct: %t", esAnswer != nil, commandAnswer != nil)
	}
	fields := func(st *ast.StructType) []string {
		var out []string
		for _, field := range st.Fields.List {
			for _, name := range field.Names {
				out = append(out, name.Name+" "+types.ExprString(field.Type)+" "+field.Tag.Value)
			}
		}
		return out
	}
	if !slices.Equal(fields(esAnswer), fields(commandAnswer)) {
		t.Fatalf("ES decodes EGS's answer into\n%s\nthe command into\n%s\ndecode the same fields in servedRevocations", strings.Join(fields(esAnswer), "\n"), strings.Join(fields(commandAnswer), "\n"))
	}
}

// TestReadsTheSamePartsAsESsLoader runs ES's own loader (esconfig.Load) and
// the command's reader on the same es.json and requires the same EGS
// settings, and the same provenance key ID and key ES verifies with. The values carry white space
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
			esKeyID, esKey, err := cfg.Verification.Provenance.Ed25519Key()
			if err != nil {
				t.Fatal(err)
			}
			if key.keyID != esKeyID || !key.publicKey.Equal(esKey) || key.algorithm != "ed25519" {
				t.Fatalf("the command verifies with key %q %x, ES with %q %x", key.keyID, []byte(key.publicKey), esKeyID, []byte(esKey))
			}
			if key.keyID != f.keyID || fmt.Sprintf("%x", []byte(key.publicKey)) != f.keyHex {
				t.Fatalf("provenance key %q %x, want %q %s", key.keyID, []byte(key.publicKey), f.keyID, f.keyHex)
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

// TestRefusesWhatESsLoaderRefusesInItsParts runs ES's own loader
// (esconfig.Load, which ES runs when it starts) and the command's readers on
// the same es.json texts, each the fixture's es.json with one change. A
// change inside the two parts, or on the keys that lead to them, must be
// refused by both, with ES's own message; a change elsewhere is refused by
// today's loader only, since a backup's es.json and the host's in the runs
// before the ES upgrade and after an ES rollback belong to another ES. The
// host's es.json is read for both parts and a backup's for its provenance
// key only, so a change to the EGS settings is one elsewhere for a backup.
func TestRefusesWhatESsLoaderRefusesInItsParts(t *testing.T) {
	f := newFixture(t)
	f.writeESConfig(f.esPath, f.keyID, f.keyHex)
	base := strings.TrimSuffix(string(mustRead(t, f.esPath)), "\n")
	provenance := `"provenance":{"algorithm":"ed25519","key_id":"` + f.keyID + `","public_key_hex":"` + f.keyHex + `"}`
	egsStart := `"execution_governance":{"base_url":"`
	egsObject := regexp.MustCompile(`"execution_governance":\{[^{}]*\}`).FindString(base)
	for _, control := range []string{provenance, provenance + ",", egsStart, "," + egsObject, `"dependencies":{`, `"verification":{`, `"trust_model":{`, `"artifact_registry":{`} {
		if strings.Count(base, control) != 1 {
			t.Fatalf("control: the fixture's es.json holds %q %d times", control, strings.Count(base, control))
		}
	}
	replace := func(old, new string) func(string) string {
		return func(doc string) string { return strings.Replace(doc, old, new, 1) }
	}
	inProvenance := func(old, new string) func(string) string {
		return replace(provenance, strings.Replace(provenance, old, new, 1))
	}
	// moved takes a part out of its own place and puts it in front of the
	// text at, so that it is absent at its own path.
	moved := func(part, at, put string) func(string) string {
		return func(doc string) string {
			if part == provenance {
				doc = strings.Replace(doc, provenance+",", ``, 1)
			} else {
				doc = strings.Replace(doc, ","+egsObject, ``, 1)
			}
			return strings.Replace(doc, at, put, 1)
		}
	}
	kelvin, longS := string(rune(0x212a)), string(rune(0x17f))
	type part int
	const (
		provenancePartOnly part = iota // refused by both, for the host and a backup
		egsPartOnly                    // refused by both for the host; elsewhere for a backup
		elsewhere                      // refused by today's loader only
		accepted                       // accepted by both
	)
	cases := []struct {
		name        string
		change      func(string) string
		where       part
		sameMessage bool
	}{
		// Keys on the way to a part and inside it (audit 01 of #122, F1).
		{"verification.Provenance", replace(`"provenance":{`, `"Provenance":{`), provenancePartOnly, true},
		{"Verification at the top level", replace(`"verification":{`, `"Verification":{`), provenancePartOnly, true},
		{"Dependencies at the top level", replace(`"dependencies":{`, `"Dependencies":{`), egsPartOnly, true},
		{"dependencies.Execution_Governance", replace(egsStart, `"Execution_Governance":{"base_url":"`), egsPartOnly, true},
		{"dependencieſ, with a long s", replace(`"dependencies":{`, `"dependencie`+longS+`":{`), egsPartOnly, true},
		{"provenance.PUBLIC_KEY_HEX", inProvenance(`"public_key_hex"`, `"PUBLIC_KEY_HEX"`), provenancePartOnly, true},
		{"provenance key_id with a Kelvin sign", inProvenance(`"key_id"`, `"`+kelvin+`ey_id"`), provenancePartOnly, true},
		{"execution_governance.Base_URL", replace(egsStart, `"execution_governance":{"Base_URL":"`), egsPartOnly, true},
		{"provenance twice, the first a known key", replace(`"verification":{`, `"verification":{"provenance":{"algorithm":"ed25519","key_id":"`+f.keyID+`","public_key_hex":"`+knownAGSKeyHex+`"},`), provenancePartOnly, true},
		{"execution_governance twice, the first where nothing listens", replace(`"dependencies":{`, `"dependencies":{"execution_governance":{"base_url":"https://127.0.0.1:1"},`), egsPartOnly, true},
		{"verification twice", replace(`"verification":{`, `"verification":{},"verification":{`), provenancePartOnly, true},
		{"dependencies twice", replace(`"dependencies":{`, `"dependencies":{},"dependencies":{`), egsPartOnly, true},
		{"key_id twice in provenance", inProvenance(`"key_id":`, `"key_id":"another","key_id":`), provenancePartOnly, true},
		{"an unknown field in provenance", inProvenance(`"algorithm"`, `"extra":true,"algorithm"`), provenancePartOnly, true},
		{"an unknown field in execution_governance", replace(egsStart, `"execution_governance":{"extra":true,"base_url":"`), egsPartOnly, true},
		{"provenance not an object", replace(provenance, `"provenance":5`), provenancePartOnly, false},
		{"verification not an object", replace(`"verification":{`, `"verification":5,"zz":{`), provenancePartOnly, false},
		{"provenance null", replace(provenance, `"provenance":null`), provenancePartOnly, true},
		// A part at another nesting level, absent at its own path, is not
		// read (audit 02 of #122, A02-3).
		{"provenance at the top level, verification renamed", moved(provenance, `"verification":{`, provenance+`,"verification_moved":{`), provenancePartOnly, false},
		{"provenance at the top level beside verification", moved(provenance, `"verification":{`, provenance+`,"verification":{`), provenancePartOnly, false},
		{"provenance in dependencies", moved(provenance, `"dependencies":{`, `"dependencies":{`+provenance+`,`), provenancePartOnly, false},
		{"provenance one level down in trust_model", moved(provenance, `"trust_model":{`, `"trust_model":{`+provenance+`,`), provenancePartOnly, false},
		{"execution_governance at the top level, dependencies renamed", moved(egsObject, `"dependencies":{`, egsObject+`,"dependencies_moved":{`), egsPartOnly, false},
		{"execution_governance in verification", moved(egsObject, `"verification":{`, `"verification":{`+egsObject+`,`), egsPartOnly, false},
		{"execution_governance one level down in artifact_registry", moved(egsObject, `"artifact_registry":{`, `"artifact_registry":{`+egsObject+`,`), egsPartOnly, false},
		{"no provenance", replace(provenance+",", ``), provenancePartOnly, true},
		{"a timeout given as text", func(doc string) string {
			return regexp.MustCompile(`("execution_governance":\{[^}]*"timeout_seconds":)(\d+)`).ReplaceAllString(doc, `$1"$2"`)
		}, egsPartOnly, false},
		// Values inside a part.
		{"a known provenance key", inProvenance(f.keyHex, knownAGSKeyHex), provenancePartOnly, true},
		{"a small-order provenance key", inProvenance(f.keyHex, strings.Repeat("00", 32)), provenancePartOnly, true},
		{"a 31-byte provenance key", inProvenance(f.keyHex, f.keyHex[:62]), provenancePartOnly, true},
		{"provenance algorithm Ed25519", inProvenance(`"ed25519"`, `"Ed25519"`), provenancePartOnly, true},
		{"a blank provenance key ID", inProvenance(`"key_id":"`+f.keyID+`"`, `"key_id":" "`), provenancePartOnly, true},
		{"an http EGS URL", replace(egsStart+`https://`, egsStart+`http://`), egsPartOnly, true},
		{"an EGS timeout of 0", func(doc string) string {
			return regexp.MustCompile(`("execution_governance":\{[^}]*"timeout_seconds":)\d+`).ReplaceAllString(doc, `${1}0`)
		}, egsPartOnly, true},
		// Elsewhere: today's loader refuses, the command reads its parts.
		{"an unknown top-level key", replace(`"dependencies":{`, `"a_key_another_es_knows":true,"dependencies":{`), elsewhere, false},
		{"HTTP at the top level", replace(`"http":{`, `"HTTP":{`), elsewhere, false},
		{"http twice", replace(`"http":{`, `"http":{},"http":{`), elsewhere, false},
		{"no http.bind_address", replace(`"bind_address":"127.0.0.1",`, ``), elsewhere, false},
		{"artifact_registry twice", replace(`"dependencies":{`, `"dependencies":{"artifact_registry":{},`), elsewhere, false},
		{"verification.Trust_Model", replace(`"trust_model":{`, `"Trust_Model":{`), elsewhere, false},
		{"an unknown field in trust_model", replace(`"trust_model":{`, `"trust_model":{"extra":true,`), elsewhere, false},
		// Accepted: a key that decodes to ES's exact spelling.
		{"provenance spelled with an escape", replace(`"provenance":{`, `"\u0070rovenance":{`), accepted, false},
		{"execution_governance spelled with an escape", replace(egsStart, `"\u0065xecution_governance":{"base_url":"`), accepted, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := tc.change(base)
			if doc == base {
				t.Fatal("control: the change did not apply")
			}
			path := filepath.Join(t.TempDir(), "es.json")
			writeFile(t, path, []byte(doc+"\n"))
			_, loadErr := esconfig.Load(path)
			if (loadErr == nil) != (tc.where == accepted) {
				t.Fatalf("control: ES's loader: %v", loadErr)
			}
			_, _, hostErr := loadHostESConfig(path)
			_, backupErr := loadProvenanceKey(path)
			for _, read := range []struct {
				name    string
				err     error
				refused bool
			}{
				{"the host's es.json", hostErr, tc.where == provenancePartOnly || tc.where == egsPartOnly},
				{"a backup's es.json", backupErr, tc.where == provenancePartOnly},
			} {
				if (read.err != nil) != read.refused {
					t.Errorf("%s: the command's reader: %v; ES's loader: %v", read.name, read.err, loadErr)
					continue
				}
				if read.refused && tc.sameMessage && read.err.Error() != path+": "+loadErr.Error() {
					t.Errorf("%s: the command refuses with %q, ES with %q", read.name, read.err, loadErr)
				}
			}
		})
	}
}

// TestReadsOnlyTheProvenanceKeyOfABackup: the command reads a signing key
// backup's es.json for the key that sealed the backup's records and nothing
// else, so a backup whose es.json has no EGS settings, or EGS settings ES
// would refuse, still carries its records over (audit 01 of #122, F3).
func TestReadsOnlyTheProvenanceKeyOfABackup(t *testing.T) {
	for name, change := range map[string]func(doc map[string]any){
		"no dependencies": func(doc map[string]any) { delete(doc, "dependencies") },
		"no EGS settings": func(doc map[string]any) {
			delete(doc["dependencies"].(map[string]any), "execution_governance")
		},
		"EGS settings a key rule refuses": func(doc map[string]any) {
			egs := doc["dependencies"].(map[string]any)["execution_governance"].(map[string]any)
			egs["Timeout_Seconds"] = 0
		},
		"EGS settings Validate refuses": func(doc map[string]any) {
			egs := doc["dependencies"].(map[string]any)["execution_governance"].(map[string]any)
			egs["base_url"] = "http://egs.internal"
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			backup := retireIndexIntoBackup(t, f)
			path := filepath.Join(backup, backupESConfigName)
			var doc map[string]any
			if err := json.Unmarshal(mustRead(t, path), &doc); err != nil {
				t.Fatal(err)
			}
			change(doc)
			writeJSON(t, path, doc)
			if _, _, err := loadHostESConfig(path); err == nil {
				t.Fatal("control: the backup's es.json would pass as a host's")
			}
			f.revoke(operatorV1Digest, operatorV2Digest)
			if code, out, errOut := f.run(); code != 0 || !strings.Contains(out, "carried over: "+operatorV1Digest+" -> "+operatorV2Digest) {
				t.Fatalf("exit %d, stderr %q:\n%s", code, errOut, out)
			}
		})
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
