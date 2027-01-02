package pathtrust_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	agsapp "execution-substrate/ags/app"
	agsconfig "execution-substrate/ags/config"
	arsapp "execution-substrate/ars/app"
	arsconfig "execution-substrate/ars/config"
	egsapp "execution-substrate/egs/app"
	egsconfig "execution-substrate/egs/config"
	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/pathtrust"
	"execution-substrate/internal/testutil"
)

// service is one service that holds its paths to the parent-folder rule.
type service struct {
	name string
	// config is the zero value of its config, for the fields it has.
	config any
	// load reads the config at path. It returns the paths the service
	// trusts and its start, which goes as far as app.New.
	load func(path string) ([]pathtrust.Path, func() error, error)
	// notTrusted are the fields that name a path and that the service does
	// not hold to the rule itself, each with the reason.
	notTrusted map[string]string
	// noField are the trusted paths that are not the value of a field in the
	// config file, each with what it comes from.
	noField map[string]string
	// listTrusted are fields of an entry of a list in the config whose
	// per-entry paths TrustedPaths names, each with what names it.
	listTrusted map[string]string
	// notOnHost are trusted paths that the launcher does not check on the
	// host, and onlyOnHost paths that it checks and that TrustedPaths
	// leaves out.
	notOnHost, onlyOnHost []string
}

// caFileOfES is the trusted path that ES takes from its environment.
const caFileOfES = "environment variable SSL_CERT_FILE"

var services = []service{
	{name: "ars", config: arsconfig.Config{}, load: func(path string) ([]pathtrust.Path, func() error, error) {
		cfg, err := arsconfig.Load(path)
		return cfg.TrustedPaths(), func() error { _, err := arsapp.New(cfg); return err }, err
	}, noField: map[string]string{
		"the folder of storage.index_file": "storage.index_file",
	}},
	{name: "egs", config: egsconfig.Config{}, load: func(path string) ([]pathtrust.Path, func() error, error) {
		cfg, err := egsconfig.Load(path)
		return cfg.TrustedPaths(), func() error { _, err := egsapp.New(cfg); return err }, err
	}},
	{name: "ags", config: agsconfig.Config{}, load: func(path string) ([]pathtrust.Path, func() error, error) {
		cfg, err := agsconfig.Load(path)
		return cfg.TrustedPaths(), func() error { _, err := agsapp.New(cfg); return err }, err
	}},
	{
		name: "es", config: esconfig.Config{}, load: func(path string) ([]pathtrust.Path, func() error, error) {
			cfg, err := esconfig.Load(path)
			return cfg.TrustedPaths(), func() error { _, err := esapp.New(cfg); return err }, err
		},
		notTrusted: map[string]string{
			"state.dir": "es/controlstate holds it to the same rule and more",
			"execution.spire_workload_api_socket_path": "ES mounts it into runs and does not open it",
		},
		noField: map[string]string{
			caFileOfES: "SystemCABundleFile",
		},
		listTrusted: map[string]string{
			"addons.client_cert_file": "TrustedPaths names each entry's addons[i].client_cert_file",
			"addons.client_key_file":  "TrustedPaths names each entry's addons[i].client_key_file",
			"addons.root_ca_file":     "TrustedPaths names each entry's addons[i].root_ca_file",
		},
		notOnHost:  []string{"execution.runtime_support_binary", caFileOfES},
		onlyOnHost: []string{"state.dir"},
	},
}

// runtimeDirAdvice ends a refusal of ARS's runtime directory, by ARS and by
// the host check (ars/store, RuntimeDirRefused).
const runtimeDirAdvice = "; if an ARS ran since the host started, reboot the host before you make a new runtime directory or name another one"

// upper is the service's name as its refusals write it.
func (s service) upper() string { return strings.ToUpper(s.name) }

// hostConfig is the service's example config, with each path that it names
// replaced by one of its own, in a folder of its own below dir. The paths
// exist: folders where the field is a folder's, else files. SSL_CERT_FILE
// names a file of the same kind.
type hostConfig struct {
	path  string
	paths map[string]string
}

func newHostConfig(t *testing.T, s service) hostConfig {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(testutil.Read(t, filepath.Join(".examples", "config", s.name+".json"))), &doc); err != nil {
		t.Fatal(err)
	}
	if s.name != "ars" {
		doc = testutil.WithFreshSigningKeys(t, doc)
	}
	h := hostConfig{path: filepath.Join(dir, "config", s.name+".json"), paths: map[string]string{}}
	var place func(prefix string, value any) any
	place = func(prefix string, value any) any {
		switch value := value.(type) {
		case map[string]any:
			for key, child := range value {
				value[key] = place(strings.TrimPrefix(prefix+"."+key, "."), child)
			}
		case string:
			if !strings.HasPrefix(value, "/") {
				return value
			}
			folder := filepath.Join(dir, prefix)
			if err := os.Mkdir(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(folder, "it")
			if strings.HasSuffix(prefix, "_dir") || strings.HasSuffix(prefix, ".dir") {
				err = os.Mkdir(path, 0o700)
			} else {
				err = os.WriteFile(path, []byte("{}\n"), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			h.paths[prefix] = path
			return path
		}
		return value
	}
	h.write(t, place("", doc))
	t.Setenv("SSL_CERT_FILE", place(caFileOfES, "/").(string))
	return h
}

func (h hostConfig) write(t *testing.T, doc any) {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(h.path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// set gives the field another path in the config.
func (h hostConfig) set(t *testing.T, field, path string) {
	t.Helper()
	data, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	names := strings.Split(field, ".")
	in := doc
	for _, name := range names[:len(names)-1] {
		in = in[name].(map[string]any)
	}
	in[names[len(names)-1]] = path
	h.write(t, doc)
}

func (h hostConfig) trusted(t *testing.T, s service) ([]pathtrust.Path, func() error) {
	t.Helper()
	paths, start, err := s.load(h.path)
	if err != nil {
		t.Fatalf("load the %s config: %v", s.name, err)
	}
	return paths, start
}

// Every service checks each of its paths in app.New, before it opens one:
// the files here hold no key and no certificate, so a service whose app.New
// opened one first would fail with another error.
func TestEveryServiceRefusesEachPathThatOthersCouldReplace(t *testing.T) {
	for _, s := range services {
		t.Run(s.name, func(t *testing.T) {
			h := newHostConfig(t, s)
			paths, start := h.trusted(t, s)
			if len(paths) == 0 {
				t.Fatal("the service trusts no path")
			}
			for _, path := range paths {
				if path.Name == "the folder of storage.index_file" {
					continue // TestARSRefusesAnIndexInASharedFolder
				}
				folder := filepath.Dir(path.Value)
				if err := os.Chmod(folder, 0o775); err != nil {
					t.Fatal(err)
				}
				want := folder + ", above " + path.Name + ", has mode 0775: its group and others must not write it"
				if path.Name == arsconfig.RuntimeDirPath {
					want += runtimeDirAdvice
				}
				if err := start(); err == nil || err.Error() != want {
					t.Errorf("%s: got  %v\nwant %s", path.Name, err, want)
				}
				if err := os.Chmod(folder, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := start(); errors.As(err, new(pathtrust.Refusal)) {
				t.Errorf("paths only this user can replace are refused: %v", err)
			}
		})
	}
}

// ARS keeps its record of a failed sync beside its index and reads it when
// it starts, so the sticky bit does not excuse that folder: anyone could make
// the record first. The folder's own parent is judged with the index file.
func TestARSRefusesAnIndexInASharedFolder(t *testing.T) {
	ars := services[0]
	h := newHostConfig(t, ars)
	folder := filepath.Dir(h.paths["storage.index_file"])
	if err := os.Chmod(folder, 0o777|fs.ModeSticky); err != nil {
		t.Fatal(err)
	}
	_, start := h.trusted(t, ars)
	want := "the folder of storage.index_file " + folder + " is a folder that other users can write, and its sticky bit does not protect the state in it: name a folder that other users cannot write"
	if err := start(); err == nil || err.Error() != want {
		t.Fatalf("got  %v\nwant %s", err, want)
	}
}

// ES takes the CA file for the bundles of its runs from SSL_CERT_FILE, once,
// when it loads its config, and before it judges where the paths lie.
func TestESTakesACAFileFromItsEnvironment(t *testing.T) {
	es := services[3]
	h := newHostConfig(t, es)
	named := h.paths[caFileOfES]
	for value, want := range map[string][]string{named: {named}, " " + named + "\t": {named}, "": nil, "  ": nil, "ca.pem": {"ca.pem"}} {
		t.Setenv("SSL_CERT_FILE", value)
		paths, _ := h.trusted(t, es)
		var got []string
		for _, path := range paths {
			if path.Name == caFileOfES {
				got = append(got, path.Value)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("SSL_CERT_FILE=%q: ES trusts %q, want %q", value, got, want)
		}
	}
	t.Setenv("SSL_CERT_FILE", filepath.Join(h.paths["execution.staging_root_dir"], "ca.pem"))
	if _, _, err := es.load(h.path); err == nil || !strings.HasPrefix(err.Error(), caFileOfES+" must be outside execution.staging_root_dir") {
		t.Errorf("a CA file in the staging root: %v", err)
	}
}

// environmentReads are the places where the four services read their
// environment, or use something of Go that takes a path from it when it is
// not told otherwise, in the packages of this module that they are built
// from, each with what keeps such a path out or judges it. A variable that
// names a path belongs into TrustedPaths of the service's config package,
// like a field of its config.
//
// environmentReaders and environmentDefaults are what counts as such a
// place. Not found are a certificate pool or a folder that is given but
// empty, the time zone (TZ), and what the packages of Go and of other modules
// read for themselves.
var environmentReads = map[string]string{
	`es/config: os.Getenv("SSL_CERT_FILE")`: "TrustedPaths holds the file",

	`ags/app: tls.Config without RootCAs`: "of a server: it trusts ClientCAs",
	`ars/app: tls.Config without RootCAs`: "of a server: it trusts ClientCAs",
	`egs/app: tls.Config without RootCAs`: "of a server: it trusts ClientCAs",
	`es/app: tls.Config without RootCAs`:  "of a server: it trusts ClientCAs",

	`es/admission: http.DefaultTransport`:           "newNomadTransport gives its copy the CAs of the config, and no proxy",
	`internal/observability: http.DefaultTransport`: "only for a caller that gives no transport, and each gives one",

	`ars/store: os.CreateTemp(dir, tempPrefix + "*")`:                          "dir is the folder of the file to replace",
	`ars/store: os.CreateTemp(filepath.Dir(path), filepath.Base(path) + "-*")`: "path is a record in ARS's storage",
	`es/controlstate: os.CreateTemp(dir, FileName + "-room-*")`:                "dir is state.dir, where the store has its database open",
}

// environmentReaders are the functions and variables that read the
// environment, by the import path of their package. PATH decides what
// exec.Command starts for a bare name, TMPDIR where a temporary file lies
// that is given no folder, and SSL_CERT_FILE and SSL_CERT_DIR which CAs a
// client trusts that is given none.
var environmentReaders = strings.Fields(`
	os.Getenv os.LookupEnv os.Environ os.ExpandEnv
	syscall.Getenv syscall.Environ
	golang.org/x/sys/unix.Getenv golang.org/x/sys/unix.Environ
	os.TempDir os.CreateTemp os.MkdirTemp io/ioutil.TempDir io/ioutil.TempFile
	os.UserHomeDir os.UserCacheDir os.UserConfigDir os/user.Current
	os/exec.LookPath os/exec.Command os/exec.CommandContext
	crypto/x509.SystemCertPool crypto/tls.Dial crypto/tls.DialWithDialer
	net/http.DefaultTransport net/http.DefaultClient net/http.ProxyFromEnvironment
	net/http.Get net/http.Head net/http.Post net/http.PostForm
	time.LoadLocation`)

// environmentDefaults are the types that take their CAs from the environment
// unless the field named here is set.
var environmentDefaults = map[string]string{
	"crypto/tls.Config":         "RootCAs",
	"crypto/tls.Dialer":         "Config",
	"crypto/x509.VerifyOptions": "Roots",
	"net/http.Client":           "Transport",
	"net/http.Transport":        "TLSClientConfig",
}

func TestEveryReadOfTheEnvironmentIsListed(t *testing.T) {
	list := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if .Main}}{{$.ImportPath}}\t{{$.Dir}}{{end}}{{end}}",
		"execution-substrate/cmd/ars", "execution-substrate/cmd/egs", "execution-substrate/cmd/ags", "execution-substrate/cmd/es")
	list.Dir = testutil.Root
	output, err := list.Output()
	if err != nil {
		t.Fatalf("list the packages of the services: %v", err)
	}
	reads := []string{}
	packages := strings.Fields(string(output))
	if len(packages) < 2*len(services) {
		t.Fatalf("the services are built from the packages %q", packages)
	}
	for i := 0; i < len(packages); i += 2 {
		name, dir := strings.TrimPrefix(packages[i], "execution-substrate/"), packages[i+1]
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			source, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			found, err := environmentReadsIn(source)
			if err != nil {
				t.Fatal(err)
			}
			for _, read := range found {
				reads = append(reads, name+": "+read)
			}
		}
	}
	sort.Strings(reads)
	listed := slices.Sorted(maps.Keys(environmentReads))
	if !slices.Equal(reads, listed) {
		t.Errorf("the services read their environment at\n%s\nand environmentReads lists\n%s\nPut a variable that names a path into TrustedPaths of the service's config package, then list the read", strings.Join(reads, "\n"), strings.Join(listed, "\n"))
	}
}

// environmentReadsIn finds the calls and other uses of environmentReaders,
// and the uses of the types in environmentDefaults without their field,
// whatever name the file imports their package by.
func environmentReadsIn(source []byte) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), "", source, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	imported, dotted := map[string]string{}, []string{}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		switch {
		case spec.Name == nil:
			imported[path[strings.LastIndex(path, "/")+1:]] = path
		case spec.Name.Name == ".":
			dotted = append(dotted, path)
		default:
			imported[spec.Name.Name] = path
		}
	}
	// known says whether node names one of environmentReaders, and which
	// field node must set when it names one of environmentDefaults.
	known := func(node ast.Node) (reader bool, field string) {
		var names []string
		switch node := node.(type) {
		case *ast.SelectorExpr:
			if of, isName := node.X.(*ast.Ident); isName {
				names = append(names, imported[of.Name]+"."+node.Sel.Name)
			}
		case *ast.Ident:
			for _, path := range dotted {
				names = append(names, path+"."+node.Name)
			}
		}
		for _, name := range names {
			reader = reader || slices.Contains(environmentReaders, name)
			field += environmentDefaults[name]
		}
		return reader, field
	}
	reads := []string{}
	var visit func(ast.Node) bool
	visitAll := func(nodes []ast.Expr) {
		for _, node := range nodes {
			ast.Inspect(node, visit)
		}
	}
	visit = func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.CallExpr:
			if reader, _ := known(node.Fun); reader {
				reads = append(reads, types.ExprString(node))
				visitAll(node.Args)
				return false
			}
		case *ast.CompositeLit:
			if _, field := known(node.Type); field != "" {
				set := slices.ContainsFunc(node.Elts, func(element ast.Expr) bool {
					pair, isPair := element.(*ast.KeyValueExpr)
					return isPair && types.ExprString(pair.Key) == field
				})
				if !set {
					reads = append(reads, types.ExprString(node.Type)+" without "+field)
				}
				visitAll(node.Elts)
				return false
			}
		case *ast.KeyValueExpr:
			if _, isName := node.Key.(*ast.Ident); isName { // of a field
				ast.Inspect(node.Value, visit)
				return false
			}
		case *ast.StarExpr:
			// A pointer points to a value that was made elsewhere.
			if _, field := known(node.X); field != "" {
				return false
			}
		case ast.Expr:
			reader, field := known(node)
			if reader {
				reads = append(reads, types.ExprString(node))
			}
			if field != "" {
				reads = append(reads, types.ExprString(node)+" without "+field)
			}
			if reader || field != "" {
				return false
			}
			if of, isSelector := node.(*ast.SelectorExpr); isSelector {
				ast.Inspect(of.X, visit) // its other half is no name of its own
				return false
			}
		}
		return true
	}
	ast.Inspect(file, visit)
	return reads, nil
}

func TestEnvironmentReadsAreFound(t *testing.T) {
	const imports = `package p
import (
	"os"
	"os/exec"
	"os/user"
	"io/ioutil"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"time"
	other "syscall"
	"golang.org/x/sys/unix"
	. "os"
	. "crypto/tls"
)
`
	for source, want := range map[string][]string{
		`var get = os.Getenv`:                             {`os.Getenv`},
		`var a = other.Environ()`:                         {`other.Environ()`},
		`var a = other.Getenv`:                            {`other.Getenv`},
		`var a, b = unix.Getenv("A")`:                     {`unix.Getenv("A")`},
		`var a = unix.Environ()`:                          {`unix.Environ()`},
		`var a, b = LookupEnv("A")`:                       {`LookupEnv("A")`},
		`var a = os.Environ()`:                            {`os.Environ()`},
		`var a = os.ExpandEnv(os.Getenv("B") + c)`:        {`os.ExpandEnv(os.Getenv("B") + c)`, `os.Getenv("B")`},
		`var a = trim(os.Getenv(key()))`:                  {`os.Getenv(key())`},
		`var a = os.TempDir()`:                            {`os.TempDir()`},
		`var a, b = os.CreateTemp("", "x")`:               {`os.CreateTemp("", "x")`},
		`var a, b = os.MkdirTemp(folder, "x")`:            {`os.MkdirTemp(folder, "x")`},
		`var a, b = ioutil.TempDir("", "x")`:              {`ioutil.TempDir("", "x")`},
		`var a, b = ioutil.TempFile("", "x")`:             {`ioutil.TempFile("", "x")`},
		`var a, b = os.UserHomeDir()`:                     {`os.UserHomeDir()`},
		`var a, b = os.UserCacheDir()`:                    {`os.UserCacheDir()`},
		`var a, b = os.UserConfigDir()`:                   {`os.UserConfigDir()`},
		`var a, b = user.Current()`:                       {`user.Current()`},
		`var a, b = exec.LookPath("x")`:                   {`exec.LookPath("x")`},
		`var a = exec.Command("x").Run()`:                 {`exec.Command("x")`},
		`var a = exec.CommandContext(ctx, "x")`:           {`exec.CommandContext(ctx, "x")`},
		`var a, b = x509.SystemCertPool()`:                {`x509.SystemCertPool()`},
		`var a, b = tls.Dial("tcp", c, nil)`:              {`tls.Dial("tcp", c, nil)`},
		`var a, b = tls.DialWithDialer(d, "tcp", c, nil)`: {`tls.DialWithDialer(d, "tcp", c, nil)`},
		`var a = http.DefaultTransport.(*http.Transport)`: {`http.DefaultTransport`},
		`var a, b = http.DefaultClient.Do(c)`:             {`http.DefaultClient`},
		`var a = http.ProxyFromEnvironment`:               {`http.ProxyFromEnvironment`},
		`var a, b = http.Get(c)`:                          {`http.Get(c)`},
		`var a, b = http.Head(c)`:                         {`http.Head(c)`},
		`var a, b = http.Post(c, d, e)`:                   {`http.Post(c, d, e)`},
		`var a, b = http.PostForm(c, d)`:                  {`http.PostForm(c, d)`},
		`var a, b = time.LoadLocation(c)`:                 {`time.LoadLocation(c)`},

		`var a = &tls.Config{ServerName: os.Getenv("A")}`:           {`os.Getenv("A")`, `tls.Config without RootCAs`},
		`var a = &tls.Config{RootCAs: roots}`:                       nil,
		`var a = &tls.Config{RootCAs: pool(x509.SystemCertPool())}`: {`x509.SystemCertPool()`},
		`var a tls.Config`:        {`tls.Config without RootCAs`},
		`var a = new(tls.Config)`: {`tls.Config without RootCAs`},
		`var a = Config{}`:        {`Config without RootCAs`},
		`func f(a *tls.Config) *http.Client { return nil }`:      nil,
		`var a = tls.Dialer{}`:                                   {`tls.Dialer without Config`},
		`var a = tls.Dialer{Config: b}`:                          nil,
		`var a = x509.VerifyOptions{KeyUsages: b}`:               {`x509.VerifyOptions without Roots`},
		`var a = x509.VerifyOptions{Roots: b}`:                   nil,
		`var a = http.Client{Timeout: b}`:                        {`http.Client without Transport`},
		`var a = http.Client{Transport: b}`:                      nil,
		`var a = http.Transport{Proxy: nil}`:                     {`http.Transport without TLSClientConfig`},
		`var a = http.Transport{TLSClientConfig: &tls.Config{}}`: {`tls.Config without RootCAs`},

		`var a = os.Setenv("A", "")`:                  nil,
		`var a, b = os.Open("x")`:                     nil,
		`var a = config.Command(b.Getenv, Config2{})`: nil,
	} {
		got, err := environmentReadsIn([]byte(imports + source))
		if err != nil {
			t.Fatalf("%s: %v", source, err)
		}
		sort.Strings(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", source, got, want)
		}
	}
}

// noPath are the fields of the four configs that name no file or folder of
// this host. documentDigest is no field of es.json: it is the digest of the
// file that Load read.
var noPath = strings.Fields(`
	addons.health_url
	addons.name
	addons.spiffe_id
	admission_policy.configured_static_script_literal_deny.entries.id
	admission_policy.configured_static_script_literal_deny.entries.input_class
	admission_policy.configured_static_script_literal_deny.entries.literal
	admission_policy.configured_static_script_literal_deny.mode
	admission_policy.workload_grants.egress_lanes.endpoints.address
	admission_policy.workload_grants.egress_lanes.endpoints.name
	admission_policy.workload_grants.egress_lanes.endpoints.scope
	admission_policy.workload_grants.egress_lanes.endpoints.type
	admission_policy.workload_grants.egress_lanes.env.name
	admission_policy.workload_grants.egress_lanes.env.type
	admission_policy.workload_grants.egress_lanes.env.value
	admission_policy.workload_grants.egress_lanes.name
	admission_policy.workload_grants.rules.artifact_type
	admission_policy.workload_grants.rules.caller_principal
	admission_policy.workload_grants.rules.egress_lane
	admission_policy.workload_grants.rules.id
	admission_policy.workload_grants.rules.publisher_principal
	admission_policy.workload_grants.rules.runtime_profile
	admission_policy.workload_grants.rules.signer_key_id
	authorization.allowed_spiffe_path_prefixes
	dependencies.artifact_registry.base_url
	dependencies.artifact_registry.server_name
	dependencies.execution_governance.base_url
	dependencies.execution_governance.server_name
	documentDigest
	execution.base_image
	execution.retained_result_auth.key_id
	execution.retained_result_auth.store_id
	execution.runtime_profiles.agent.image
	http.bind_address
	nomad.base_url
	nomad.datacenter
	nomad.server_name
	nomad.server_spki_sha256
	publication.version
	runtime_config.workload_zone_vault_config_ref.digest
	runtime_trust.artifact_policy.revoked_artifacts
	runtime_trust.signer_policy.allowed_signers
	runtime_trust.signer_policy.revoked_signers
	secret_store.base_url
	secret_store.role
	secret_store.server_name
	secret_store.type
	security.bootstrap_issuer_common_name
	security.namespace_issuers.issuer_certificate_sha256
	security.namespace_issuers.path_prefix
	signer.algorithm
	signer.key_id
	signer.key_name
	signer.public_key_hex
	verification.derivation_attestation.algorithm
	verification.derivation_attestation.key_id
	verification.derivation_attestation.public_key_hex
	verification.provenance.algorithm
	verification.provenance.key_id
	verification.provenance.public_key_hex
	verification.trust_model.algorithm
	verification.trust_model.key_id
	verification.trust_model.public_key_hex
	verification.workload_identity_binding.algorithm
	verification.workload_identity_binding.key_id
	verification.workload_identity_binding.public_key_hex
	workload_vault_auth.default_mode
`)

// Every field of a config that holds text is a path that the service trusts,
// or is listed as another path with the reason, or is listed as no path. So
// a new field fails here until someone has said which it is, and a new path
// cannot be left out unseen.
func TestEveryFieldOfAConfigIsATrustedPathOrListed(t *testing.T) {
	used := map[string]bool{}
	for _, s := range services {
		h := newHostConfig(t, s)
		paths, _ := h.trusted(t, s)
		trusted := map[string]string{}
		for _, path := range paths {
			trusted[path.Name] = path.Value
		}
		fields := map[string]bool{}
		for _, field := range textFields(reflect.TypeOf(s.config), "") {
			fields[field] = true
			used[field] = true
			lists := 0
			value, isTrusted := trusted[field]
			_, isOther := s.notTrusted[field]
			_, isListTrusted := s.listTrusted[field]
			for _, listed := range []bool{isTrusted, isOther, isListTrusted, slices.Contains(noPath, field)} {
				if listed {
					lists++
				}
			}
			if lists != 1 {
				t.Errorf("%s: %s is in %d of TrustedPaths, notTrusted and noPath: put a path into TrustedPaths of %s/config, or into notTrusted here with the reason, and another field into noPath here", s.name, field, lists, s.name)
			}
			if isTrusted && value != h.paths[field] {
				t.Errorf("%s: %s is checked as %q and is %q in the config", s.name, field, value, h.paths[field])
			}
		}
		for field := range trusted {
			if !fields[field] && s.noField[field] == "" {
				t.Errorf("%s: TrustedPaths names %s, which is no field of the config", s.name, field)
			}
		}
		for name, from := range s.noField {
			if trusted[name] == "" || !fields[from] && !slices.Contains(notInFile(reflect.TypeOf(s.config)), from) {
				t.Errorf("%s: %s is not in TrustedPaths, or %s is no field of the config; remove it from noField", s.name, name, from)
			}
		}
		for _, field := range notInFile(reflect.TypeOf(s.config)) {
			if !slices.Contains(slices.Collect(maps.Values(s.noField)), field) {
				t.Errorf("%s: the config file does not set %s; if it holds a path, put the path into TrustedPaths of %s/config and into noField here", s.name, field, s.name)
			}
		}
		for field := range s.notTrusted {
			if !fields[field] {
				t.Errorf("%s: %s is no field of the config; remove it from notTrusted", s.name, field)
			}
		}
		for field := range s.listTrusted {
			if !fields[field] {
				t.Errorf("%s: %s is no field of the config; remove it from listTrusted", s.name, field)
			}
		}
		for field := range h.paths {
			if slices.Contains(noPath, field) {
				t.Errorf("%s: %s is in noPath, and the example config gives it a path", s.name, field)
			}
		}
	}
	for _, field := range noPath {
		if !used[field] {
			t.Errorf("%s is no field of a config; remove it from noPath", field)
		}
	}
}

// notInFile names the fields at the top of a config type that the config
// file does not set, by their names in Go.
func notInFile(of reflect.Type) []string {
	var names []string
	for i := range of.NumField() {
		if field := of.Field(i); field.Tag.Get("json") == "-" {
			names = append(names, field.Name)
		}
	}
	return names
}

// textFields names the fields of a config type that can hold text, and those
// that hold lists or maps of it, as the config writes them.
func textFields(of reflect.Type, prefix string) []string {
	switch of.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		return textFields(of.Elem(), prefix)
	case reflect.Struct:
		var names []string
		for i := range of.NumField() {
			field := of.Field(i)
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "-" {
				if prefix != "" {
					names = append(names, prefix+"."+field.Name+" (not in the file)")
				}
				continue
			}
			if name == "" {
				name = field.Name
			}
			names = append(names, textFields(field.Type, strings.TrimPrefix(prefix+"."+name, "."))...)
		}
		return names
	case reflect.Bool, reflect.Int, reflect.Int64, reflect.Uint32, reflect.Uint64:
		return nil
	}
	return []string{prefix}
}

// The launchers' host check reads the paths out of the config itself. For
// each service they are the ones that the service trusts, by the same names
// and values.
func TestHostCheckReadsTheSamePathsAsTheServices(t *testing.T) {
	for _, s := range services {
		h := newHostConfig(t, s)
		paths, _ := h.trusted(t, s)
		var want []string
		for _, path := range paths {
			want = append(want, path.Name+"\t"+path.Value)
		}
		for _, field := range s.notOnHost {
			line := field + "\t" + h.paths[field]
			kept := want[:0]
			for _, other := range want {
				if other != line {
					kept = append(kept, other)
				}
			}
			if len(kept) != len(want)-1 {
				t.Errorf("%s does not trust %s; remove it from notOnHost", s.name, field)
			}
			want = kept
		}
		for _, field := range s.onlyOnHost {
			want = append(want, field+"\t"+h.paths[field])
		}
		output, code := pathtrust.HostCheck(t, "--list", s.name, h.path)
		got := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
		sort.Strings(want)
		sort.Strings(got)
		if code != 0 || strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s: exit %d, the host check reads\n%s\nand the service trusts\n%s", s.name, code, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// The host check and the services judge the same layouts alike. ARS's
// config has a path of each kind: a file and a folder that holds state.
// Folders that a service makes at its start are the one difference: a
// launcher makes them first, so the host check wants them there.
func TestHostCheckJudgesLikeTheServices(t *testing.T) {
	ars, es := services[0], services[3]
	me := strconv.Itoa(os.Geteuid())
	chmod := func(t *testing.T, path string, mode fs.FileMode) {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	const key, root = "tls.key_file", "storage.root_dir"
	link := func(t *testing.T, h hostConfig, field, target, below string) {
		link := filepath.Join(filepath.Dir(h.path), "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		h.set(t, field, link+below)
	}
	for _, test := range []struct {
		name    string
		service service
		arrange func(t *testing.T, h hostConfig)
		refusal string // what the host check says; empty when both accept
	}{
		{"as made", ars, func(*testing.T, hostConfig) {}, ""},
		{"a file its group can read", ars, func(t *testing.T, h hostConfig) { chmod(t, h.paths[key], 0o640) }, ""},
		{"a file its group can write", ars, func(t *testing.T, h hostConfig) { chmod(t, h.paths[key], 0o620) }, "has mode 0620: remove its group and other write permission (chmod go-w)"},
		{"a file others can write", ars, func(t *testing.T, h hostConfig) { chmod(t, h.paths[key], 0o602) }, "has mode 0602: remove its group and other write permission (chmod go-w)"},
		{"a file with the sticky bit that others can write", ars, func(t *testing.T, h hostConfig) { chmod(t, h.paths[key], 0o602|fs.ModeSticky) }, "remove its group and other write permission (chmod go-w)"},
		{"a file that is a link", ars, func(t *testing.T, h hostConfig) { link(t, h, key, h.paths[key], "") }, "is a symbolic link on this host: name tls.key_file by a path with no link in it"},
		{"a file that is a folder", ars, func(t *testing.T, h hostConfig) { h.set(t, key, h.paths[root]) }, "is not a regular file on this host"},
		{"a file that is missing", ars, func(t *testing.T, h hostConfig) { h.set(t, key, h.paths[key]+"-none") }, "does not exist on this host"},
		{"a file below a link", ars, func(t *testing.T, h hostConfig) { link(t, h, key, filepath.Dir(h.paths[key]), "/it") }, "on this host, is a symbolic link: name tls.key_file by a path with no link in it"},
		{"a file in a folder its group can write", ars, func(t *testing.T, h hostConfig) { chmod(t, filepath.Dir(h.paths[key]), 0o775) }, "has mode 0775: remove its group and other write permission, or move tls.key_file"},
		{"a file in a folder others can write", ars, func(t *testing.T, h hostConfig) { chmod(t, filepath.Dir(h.paths[key]), 0o757) }, "has mode 0757: remove its group and other write permission, or move tls.key_file"},
		{"a file in a folder with the sticky bit", ars, func(t *testing.T, h hostConfig) { chmod(t, filepath.Dir(h.paths[key]), 0o777|fs.ModeSticky) }, ""},
		{"every path below a folder its group can write", ars, func(t *testing.T, h hostConfig) { chmod(t, filepath.Dir(filepath.Dir(h.path)), 0o775) }, "has mode 0775: remove its group and other write permission, or move the config file"},
		{"every path below a folder with the sticky bit", ars, func(t *testing.T, h hostConfig) {
			chmod(t, filepath.Dir(filepath.Dir(h.path)), 0o777|fs.ModeSticky)
		}, ""},
		{"a file with .. in its path", ars, func(t *testing.T, h hostConfig) {
			h.set(t, key, filepath.Dir(h.paths[key])+"/../"+key+"/it")
		}, "must be an absolute path without a trailing slash, . or .."},
		// Python's normal form keeps two slashes at the front.
		{"a file whose path starts with two slashes", ars, func(t *testing.T, h hostConfig) { h.set(t, key, "/"+h.paths[key]) }, "must be an absolute path without a trailing slash, . or .."},
		{"a state folder its group can read", ars, func(t *testing.T, h hostConfig) { chmod(t, h.paths[root], 0o750) }, ""},
		{"a state folder its group can write", ars, func(t *testing.T, h hostConfig) { chmod(t, h.paths[root], 0o770) }, "has mode 0770: remove its group and other write permission (chmod go-w)"},
		{"a state folder with the sticky bit that others can write", ars, func(t *testing.T, h hostConfig) { chmod(t, h.paths[root], 0o777|fs.ModeSticky) }, "is a folder that other users can write, and its sticky bit does not protect the state in it: name a folder that other users cannot write"},
		{"a state folder with the sticky bit that only its owner can write", ars, func(t *testing.T, h hostConfig) { chmod(t, h.paths[root], 0o755|fs.ModeSticky) }, ""},
		{"an index in a folder with the sticky bit", ars, func(t *testing.T, h hostConfig) {
			chmod(t, filepath.Dir(h.paths["storage.index_file"]), 0o777|fs.ModeSticky)
		}, "is a folder that other users can write, and its sticky bit does not protect the state in it: name a folder that other users cannot write"},
		{"a state folder that is a link", ars, func(t *testing.T, h hostConfig) { link(t, h, root, h.paths[root], "") }, "is a symbolic link on this host: name storage.root_dir by a path with no link in it"},
		{"a state folder that is a file", ars, func(t *testing.T, h hostConfig) { h.set(t, root, h.paths[key]) }, "is not a folder on this host"},
		{"a state folder below a link", ars, func(t *testing.T, h hostConfig) { link(t, h, root, filepath.Dir(h.paths[root]), "/it") }, "on this host, is a symbolic link: name storage.root_dir by a path with no link in it"},
		// The record of a sync that failed or was cut off is lost with it.
		{"a runtime directory below a folder its group can write", ars, func(t *testing.T, h hostConfig) {
			chmod(t, filepath.Dir(h.paths["storage.runtime_dir"]), 0o775)
		}, "has mode 0775: remove its group and other write permission, or move storage.runtime_dir (.docs/system_overview/configuration.md, \"Paths a service trusts\")" + runtimeDirAdvice},
		{"an execution root with white space around it", es, func(t *testing.T, h hostConfig) {
			h.set(t, "execution.staging_root_dir", " "+h.paths["execution.staging_root_dir"]+"/ ")
		}, ""},
		{"an execution root its group can write", es, func(t *testing.T, h hostConfig) {
			chmod(t, h.paths["execution.results_root_dir"], 0o770)
		}, "has mode 0770: remove its group and other write permission (chmod go-w)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHostConfig(t, test.service)
			test.arrange(t, h)
			paths, _ := h.trusted(t, test.service)
			err := pathtrust.Service(test.service.upper()).Check(paths...)
			output, code := pathtrust.HostCheck(t, test.service.name, h.path, me, me)
			refused := test.refusal != ""
			if (err != nil) != refused || (code != 0) != refused {
				t.Fatalf("refused: want %v; the service: %v; the host check: exit %d, %s", refused, err, code, output)
			}
			if refused && (code != 1 || !strings.Contains(output, test.refusal) || !strings.HasPrefix(output, test.service.upper()+" start refused: ") || strings.Count(output, "\n") != 1) {
				t.Fatalf("the host check does not refuse in one line with %q: exit %d, %q", test.refusal, code, output)
			}
			if strings.Contains(output, runtimeDirAdvice) != strings.Contains(test.refusal, runtimeDirAdvice) {
				t.Fatalf("only a refusal of the runtime directory says to reboot first: %q", output)
			}
		})
	}
}

// ES takes white space off an execution root, and the host check has to take
// off the same characters: Python counts more of them as white space than Go,
// and the two would then look at different folders.
func TestHostCheckTrimsAnExecutionRootLikeES(t *testing.T) {
	const field = "execution.staging_root_dir"
	es := services[3]
	h := newHostConfig(t, es)
	root := h.paths[field]
	spaces := "\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
	for value, want := range map[string]string{
		spaces + root + spaces: root,
		root + "\x1c":          root + "\x1c",
		root + "\x1d ":         root + "\x1d",
		root + " \x1e":         root + " \x1e",
		root + "\x1f":          root + "\x1f",
		root + "\u200b":        root + "\u200b",
	} {
		h.set(t, field, value)
		paths, _ := h.trusted(t, es)
		opened := ""
		for _, path := range paths {
			if path.Name == field {
				opened = path.Value
			}
		}
		output, code := pathtrust.HostCheck(t, "--list", "es", h.path)
		if opened != want || code != 0 || !strings.Contains("\n"+output, "\n"+field+"\t"+want+"\n") {
			t.Errorf("%q: want %q, ES opens %q, and the host check (exit %d) reads\n%s", value, want, opened, code, output)
		}
	}
}

// The host check also refuses a path that Docker would read as another one,
// in the config file's own name too.
func TestHostCheckRefusesAConfigFileThatDockerCannotName(t *testing.T) {
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	config, me := filepath.Join(folder, "a:b.json"), strconv.Itoa(os.Geteuid())
	if err := os.WriteFile(config, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := "ARS start refused: the config file " + config + " contains a colon, which `docker run -v` reads as a separator: "
	if output, code := pathtrust.HostCheck(t, "ars", config, me, me); code != 1 || !strings.HasPrefix(output, want) {
		t.Fatalf("exit %d, %q; want exit 1, %q", code, output, want)
	}
}

// Each program holds its config file to the rule before it reads it, since
// the config names every other path: the config here is no JSON. `es state`
// does not, because an operator may run it as root over a config of their
// own.
func TestEveryProgramRefusesAConfigThatOthersCouldReplace(t *testing.T) {
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", bin+"/", "execution-substrate/cmd/ars", "execution-substrate/cmd/egs", "execution-substrate/cmd/ags", "execution-substrate/cmd/es")
	build.Dir = testutil.Root
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the programs: %v: %s", err, output)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(dir, "etc")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(folder, "config.json")
	if err := os.WriteFile(config, []byte("no JSON"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(program string, args ...string) (string, int) {
		command := exec.Command(filepath.Join(bin, program), args...)
		command.Dir = dir
		output, err := command.CombinedOutput()
		if err != nil && !errors.As(err, new(*exec.ExitError)) {
			t.Fatal(err)
		}
		return string(output), command.ProcessState.ExitCode()
	}
	refusal := fmt.Sprintf("load config: %s, above the config file, has mode 0775: its group and others must not write it\n", folder)
	for _, s := range services {
		if output, code := run(s.name, "-config", config); code == 0 || strings.Contains(output, "above the config file") || !strings.Contains(output, "load config: ") {
			t.Errorf("%s over a config only this user can replace: exit %d, %s", s.name, code, output)
		}
		if err := os.Chmod(folder, 0o775); err != nil {
			t.Fatal(err)
		}
		if output, code := run(s.name, "-config", config); code == 0 || !strings.HasSuffix(output, refusal) {
			t.Errorf("%s: exit %d, %q, want %q", s.name, code, output, refusal)
		}
		if output, code := run(s.name); code == 0 || !strings.Contains(output, "-config is required") {
			t.Errorf("%s without -config: exit %d, %q", s.name, code, output)
		}
		if s.name == "es" {
			if output, code := run("es", "state", "show", "-config", config); code == 0 || strings.Contains(output, "above the config file") {
				t.Errorf("es state: exit %d, %q", code, output)
			}
		}
		if err := os.Chmod(folder, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}
