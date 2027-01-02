package callerauth_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

// callerIdentityAPIDirs are the API packages of the services and add-ons, by
// directory from the repository root. Both halves of the caller identity guard use this one
// list: these packages may not touch the TLS connection state at all. The
// name-based half fails when a production package in a directory named api
// is missing from it, so an entry cannot be dropped, nor a new service API
// package left out, without a failure.
var callerIdentityAPIDirs = []string{"ars/api", "ags/api", "egs/api", "es/api", callerlessAPIDir}

// callerlessAPIDir is MAGS's API package. Its one route, GET /health, answers
// every caller that the TLS listener accepts, so it reads no caller. A second
// route there has to say here how it knows its caller.
const callerlessAPIDir = "addons/mags/api"

// No production code outside internal/callerauth reads a certificate's URI
// SANs or issuer common name, and the API packages do not
// touch the TLS connection state at all. A fifth copy of the identity rule
// fails here. This half matches names in every production file, whatever
// its build constraints, and walks the repository from its root (see package
// testutil); TestCallerIdentityIsReadOnlyByCallerauthByType
// (caller_authentication_typed_guard_test.go) is the typed half, which also
// catches reads through a variable, an alias or an embedded struct.
func TestCallerIdentityIsReadOnlyByCallerauth(t *testing.T) {
	seenAPI := map[string]bool{}
	unlistedAPI := map[string]bool{}
	files := 0

	err := filepath.WalkDir(testutil.Root, func(absolute string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		path, err := filepath.Rel(testutil.Root, absolute)
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if path != "." && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" || name == "vendor") {
				return filepath.SkipDir
			}
			if filepath.ToSlash(path) == "internal/callerauth" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		files++
		fset := token.NewFileSet()
		source, err := os.ReadFile(absolute)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(fset, path, source, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(path))
		inAPI := slices.Contains(callerIdentityAPIDirs, dir)
		if inAPI {
			seenAPI[dir] = true
		} else if filepath.Base(dir) == "api" {
			unlistedAPI[dir] = true
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			position := fset.PositionFor(selector.Sel.Pos(), false)
			switch selector.Sel.Name {
			case "URIs":
				t.Errorf("%s: reads certificate URI SANs outside internal/callerauth", position)
			case "CommonName":
				if inner, ok := selector.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "Issuer" {
					t.Errorf("%s: reads a certificate issuer common name outside internal/callerauth", position)
				}
			case "TLS", "VerifiedChains", "PeerCertificates":
				if inAPI {
					t.Errorf("%s: service API reads the TLS connection state; use internal/callerauth", position)
				}
			}
			return true
		})
		if dir == callerlessAPIDir && filepath.Base(path) == "server.go" {
			if routes := strings.Count(string(source), "mux.Handle"); routes != 1 || !strings.Contains(string(source), `mux.HandleFunc("GET /health", `) {
				t.Errorf("%s has %d routes, want GET /health alone, because it reads no caller", path, routes)
			}
		} else if inAPI && filepath.Base(path) == "server.go" {
			// ES reads its caller from the connection its server accepted;
			// the other three services read it from the request's TLS state.
			authenticate := ".callers.Authenticate(w, r)"
			if dir == "es/api" {
				authenticate = ".callers.AuthenticateConnection(w, r)"
			}
			for _, required := range []string{`"execution-substrate/internal/callerauth"`, "callerauth.NewAuthenticator(bootstrapIssuerCN)", authenticate} {
				if !strings.Contains(string(source), required) {
					t.Errorf("%s does not contain %s", path, required)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 {
		t.Fatalf("walked %d production Go files, want at least 100", files)
	}
	for _, dir := range callerIdentityAPIDirs {
		if !seenAPI[dir] {
			t.Errorf("walk did not reach %s", dir)
		}
	}
	for dir := range unlistedAPI {
		t.Errorf("%s holds a service API package that callerIdentityAPIDirs does not list", dir)
	}
}
