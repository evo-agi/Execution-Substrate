package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/addons/mags/config"
	"execution-substrate/internal/secretstore/secretstoretest"
	"execution-substrate/internal/testports"
)

// scopeAddress is an address of this host besides 127.0.0.1.
func scopeAddress() string {
	if runtime.GOOS == "linux" {
		return "127.0.0.2"
	}
	return "::1"
}

// now is a day on which the models have a price, so that the tests do not end
// with their prices.
func now() time.Time { return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC) }

// writeConfig writes a config that MAGS can start with, but for the changes.
func writeConfig(t *testing.T, change func(*config.Config)) string {
	t.Helper()
	folder := t.TempDir()
	store := secretstoretest.NewServer(t, "mags")
	store.Memory.PutSecret("agent-runs", "sk-ant-api00-stand-in-key-for-tests")
	pair := secretstoretest.NewServerCertificate(t)
	file := func(name string, content []byte) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	certificate, key, ca := file("server.pem", pair.Certificate), file("server.key", pair.Key), file("ca.pem", pair.CA)
	state := filepath.Join(folder, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	reserve := func() int {
		port := testports.Reserve(t, testports.MAGSCommand)
		t.Cleanup(func() { testports.Release(t, testports.MAGSCommand, port) })
		return port
	}
	cfg := config.Config{
		HTTP: config.HTTPConfig{BindAddress: "127.0.0.1", Port: reserve(), ReadTimeoutSeconds: 1, WriteTimeoutSeconds: 1, ShutdownTimeoutSeconds: 1},
		TLS:  config.TLSConfig{CertFile: certificate, KeyFile: key, ClientCAFile: ca},
		RunLookup: config.RunLookupConfig{
			URL: "https://127.0.0.1:1/v1/executions:lookup", ServerName: "platform.internal",
			ClientCertFile: certificate, ClientKeyFile: key, RootCAFile: ca, TimeoutSeconds: 1,
		},
		SecretStore: store.Config(),
		Scopes: []config.ScopeConfig{{
			Name: "agents", BindAddress: scopeAddress(), Port: reserve(), ClientSubnet: "127.0.0.0/8", MaxRunSpendUSD: "5.00",
			ModelAPIs: []config.ModelAPIConfig{{API: "anthropic-messages", KeyName: "agent-runs", Models: []string{"claude-sonnet-5-5"}}},
		}},
		State: config.StateConfig{Dir: state, MaxBytes: 1 << 30},
	}
	if change != nil {
		change(&cfg)
	}
	document, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return file("mags.json", document)
}

// runProgram runs the program as a process of its own and tells it to stop once
// it has written all of wants. It returns everything that it wrote.
func runProgram(t *testing.T, test, path string, wants ...string) string {
	t.Helper()
	program := exec.Command(os.Args[0], "-test.run=^"+test+"$")
	program.Env = append(os.Environ(), "MAGS_TEST_CONFIG="+path)
	output, err := program.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := program.Start(); err != nil {
		t.Fatal(err)
	}
	watchdog := time.AfterFunc(30*time.Second, func() { program.Process.Kill() })
	defer watchdog.Stop()
	var text strings.Builder
	stopped := false
	for lines := bufio.NewScanner(output); lines.Scan(); {
		fmt.Fprintln(&text, lines.Text())
		missing := slices.ContainsFunc(wants, func(want string) bool { return !strings.Contains(text.String(), want) })
		if !stopped && !missing {
			stopped = true
			if err := program.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := program.Wait(); err != nil {
		t.Fatalf("%v, without all of %q: %s", err, wants, text.String())
	}
	return text.String()
}

// beTheProgram ends the test as the program, in a process of runProgram.
func beTheProgram() {
	if path := os.Getenv("MAGS_TEST_CONFIG"); path != "" {
		os.Exit(run([]string{"-config", path}, os.Stderr, now))
	}
}

// The program itself: it listens, and ends without an error when it is told to
// stop.
func TestTheProgramRunsUntilItIsStopped(t *testing.T) {
	t.Parallel()
	beTheProgram()

	runProgram(t, "TestTheProgramRunsUntilItIsStopped", writeConfig(t, nil),
		"model-access-governance listening on 127.0.0.1:", "scope agents listening on "+net.JoinHostPort(scopeAddress(), ""))
}

// net/http writes into the log what a server sends without being asked. The
// secret store can send a vendor key that way.
func TestTheLogQuotesNoServer(t *testing.T) {
	t.Parallel()
	beTheProgram()

	const key = "sk-ant-api00-stand-in-key-for-tests"
	store := secretstoretest.NewServer(t, "mags")
	store.Memory.PutSecret("agent-runs", key)
	store.SetRepeats()
	path := writeConfig(t, func(c *config.Config) { c.SecretStore = store.Config() })
	text := runProgram(t, "TestTheLogQuotesNoServer", path, "scope agents listening on ", "Unsolicited response received on idle HTTP channel (its text is left out)")
	if strings.Contains(text, key) {
		t.Errorf("the vendor key is in the log: %s", text)
	}
}

func TestRefusals(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, nil)
	missing := writeConfig(t, func(c *config.Config) { c.TLS.CertFile = "/missing/server.pem" })
	noCertificate := writeConfig(t, func(c *config.Config) { c.TLS.CertFile = c.TLS.KeyFile })
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(open, "mags.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		arguments []string
		code      int
		want      string
	}{
		"no config":                        {nil, 2, "usage: mags -config <file>"},
		"a command":                        {[]string{"key", "import"}, 2, "usage: mags -config <file>"},
		"something more":                   {[]string{"-config", path, "x"}, 2, "usage: mags -config <file>"},
		"an unknown flag":                  {[]string{"-config", path, "-x"}, 2, "flag provided but not defined"},
		"a missing config":                 {[]string{"-config", path + "x"}, 1, "load config"},
		"a config that others can replace": {[]string{"-config", filepath.Join(open, "mags.json")}, 1, "above the config file, has mode 0777"},
		"missing certificates":             {[]string{"-config", missing}, 1, "build app: "},
		"certificates that are none":       {[]string{"-config", noCertificate}, 1, "start app: load tls key pair: "},
	} {
		var stderr bytes.Buffer
		if code := run(test.arguments, &stderr, now); code != test.code || !strings.Contains(stderr.String(), test.want) {
			t.Errorf("%s: exit %d, %q", name, code, stderr.String())
		}
	}
}
