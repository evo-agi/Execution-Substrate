package executionsubstrate_test

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"strings"
	"testing"
)

// What a start runs beside prepare, and all that the program does before and
// after it, word for word: <service> and <SERVICE> stand for the names of AGS
// and EGS, <name> for the one in the log.
const (
	startOfAService = `func (a *App) Start(ctx context.Context) (string, error) {
	tlsConfig, err := a.prepare(ctx)
	if err != nil {
		return "", err
	}
	listener, err := net.Listen("tcp", a.httpServer.Addr)
	if err != nil {
		return "", fmt.Errorf("listen: %w", err)
	}
	tlsListener := tls.NewListener(listener, tlsConfig)
	a.mu.Lock()
	a.listener = listener
	a.started = true
	a.mu.Unlock()
	go func() {
		err := a.httpServer.Serve(tlsListener)
		if err != nil && err != http.ErrServerClosed {
			log.Printf("<service> serve error: %v", err)
		}
	}()
	return listener.Addr().String(), nil
}`
	diagnosisOfAService = `func (a *App) Diagnose(ctx context.Context) error {
	if _, err := a.prepare(ctx); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(a.cfg.HTTP.BindAddress, "0"))
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	_ = listener.Close()
	return nil
}`
	mainOfAService = `func main() {
	os.Exit(run())
}`
	runOfAService = `func run() int {
	configPath := flag.String("config", "", "Absolute path to the <SERVICE> JSON config file")
	args := os.Args[1:]
	diagnose := len(args) > 0 && args[0] == "diagnose"
	if diagnose {
		args = args[1:]
	}
	_ = flag.CommandLine.Parse(args)
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q; usage: <service> [diagnose] -config <<service>.json>\n", flag.Arg(0))
		return 2
	}
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "-config is required")
		return 2
	}
	if err := pathtrust.Service("<SERVICE>").Check(pathtrust.Path{Name: "the config file", Value: *configPath}); err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}
	service, err := app.New(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build app: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if diagnose {
		if err := service.Diagnose(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "start app: %v\n", err)
			return 1
		}
		fmt.Printf("<SERVICE> can start with %s; port %d itself was not tried, so it can still be taken or not allowed\n", *configPath, cfg.HTTP.Port)
		return 0
	}
	addr, err := service.Start(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start app: %v\n", err)
		return 1
	}
	log.Printf("<name> listening on %s", addr)
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout())
	defer cancel()
	if err := service.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(os.Stderr, "shutdown app: %v\n", err)
		return 1
	}
	return 0
}`
)

// TestServicesDiagnoseWhatTheyStartWith: `<service> diagnose` is worth something
// only while a start does nothing more that can fail, except for listening on
// its port. A step has too many forms to look for, so this holds all that only
// one of the two runs, and the program around them.
func TestServicesDiagnoseWhatTheyStartWith(t *testing.T) {
	for service, name := range map[string]string{"ags": "artifact-governance", "egs": "execution-governance"} {
		for path, functions := range map[string]map[string]string{
			service + "/app/app.go":       {"Start": startOfAService, "Diagnose": diagnosisOfAService},
			"cmd/" + service + "/main.go": {"main": mainOfAService, "run": runOfAService},
		} {
			source := functionsIn(t, path)
			for function, want := range functions {
				want = strings.NewReplacer("<service>", service, "<SERVICE>", strings.ToUpper(service), "<name>", name).Replace(want)
				if got := source[function]; got != strings.Join(strings.Fields(want), " ") {
					t.Errorf("%s: %s is not what this test holds. A new step of the start belongs in prepare, where `%s diagnose` runs it too. "+
						"Change this test only for a step that cannot keep the service from starting.\ngot  %s\nwant %s",
						path, function, service, got, strings.Join(strings.Fields(want), " "))
				}
			}
		}
	}
}

// functionsIn is the text of each function and method in a file, without
// comments and with one space for each run of white space.
func functionsIn(t *testing.T, path string) map[string]string {
	t.Helper()
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, path, mustRead(t, path), 0)
	if err != nil {
		t.Fatal(err)
	}
	functions := map[string]string{}
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok {
			var text bytes.Buffer
			if err := printer.Fprint(&text, files, f); err != nil {
				t.Fatal(err)
			}
			functions[f.Name.Name] += strings.Join(strings.Fields(text.String()), " ")
		}
	}
	return functions
}

func TestAskingAServiceBeforeItStartsIsDocumented(t *testing.T) {
	section := compactText(docSection(t, mustRead(t, ".docs/system_overview/configuration.md"), "## Ask a service before it starts", "## Callers the repository's configs allow"))
	assertContainsAll(t, "configuration.md, Ask a service before it starts", section,
		"`ags diagnose -config <ags.json>` and `egs diagnose -config <egs.json>` say whether AGS or EGS can start with a configuration. The command does what a start does until it would listen, with the same code: it reads the file, looks at every path that the service trusts, loads the TLS files, logs in to the secret store and has the store sign once. Then it listens for a moment on the configured address, with a port that the host picks, and ends.",
		"- Exit status 0, and one line on stdout: the service can start, if it gets its port. 1: something stopped the command, and the last line on stderr is the one that a start writes then. About the address it names port 0, which stands for the port that the host picks. 2: the arguments are wrong. `-h` prints the usage and ends with 0 too, without a line on stdout.",
		"- It doesn't ask for the configured port, and it takes no request, so it can run beside the service. Only a start shows whether another program has that port and whether the service may use it. Where a host lets the service use no other port than its own, the command stops at the address, and a start doesn't.",
		"- The answer holds for the user, the folders and the network that the command runs with, and for that moment. A store that is sealed later stops the next start all the same.",
		"- `diagnose` stands before the options. An older build that doesn't have the command then ends with `-config is required`, and does not start. Every other argument is refused, and so is the word behind the options, at a start too.",
		"ARS and ES don't have the command.")
}
