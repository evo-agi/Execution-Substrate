package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/addons/mags/vendorkeys"
)

const testKey = "sk-ant-api00-stand-in-key-for-tests"

// laneAddress is an address of this host besides 127.0.0.1.
func laneAddress() string {
	if runtime.GOOS == "linux" {
		return "127.0.0.2"
	}
	return "::1"
}

func writeConfig(t *testing.T) (path, keys string) {
	t.Helper()
	folder := t.TempDir()
	keys = filepath.Join(folder, "keys")
	path = filepath.Join(folder, "mags.json")
	document := `{
		"http": {"bind_address": "127.0.0.1", "port": 0, "read_timeout_seconds": 1, "write_timeout_seconds": 1, "shutdown_timeout_seconds": 1},
		"tls": {"cert_file": "/missing/server.pem", "key_file": "/missing/server.key", "client_ca_file": "/missing/clients.pem"},
		"security": {"bootstrap_issuer_common_name": "bootstrap-ca"},
		"lanes": [{"name": "agents", "bind_address": "` + laneAddress() + `", "port": 0, "client_subnet": "127.0.0.0/8"}],
		"state": {"dir": "` + filepath.Join(folder, "state") + `", "max_bytes": 1073741824},
		"vendor_keys": {"dir": "` + keys + `"}
	}`
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, keys
}

func stdin(t *testing.T, content string) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return file
}

func TestKeyImportTakesTheKeyFromStandardInput(t *testing.T) {
	t.Parallel()

	path, keys := writeConfig(t)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"key", "import", "-config", path, "-api", "anthropic-messages", "-name", "dev"}, stdin(t, testKey+"\n"), &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	want := "imported anthropic-messages/dev, fingerprint " + vendorkeys.Fingerprint([]byte(testKey)) + "\n"
	if stdout.String() != want || stderr.Len() != 0 {
		t.Errorf("output %q and %q, want %q", stdout.String(), stderr.String(), want)
	}
	if key, err := vendorkeys.New(keys).Read("anthropic-messages", "dev"); err != nil || key != testKey {
		t.Errorf("the key is %q, %v", key, err)
	}
}

func TestKeyImportRefusals(t *testing.T) {
	t.Parallel()

	path, keys := writeConfig(t)
	terminal, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	command := []string{"key", "import"}
	valid := []string{"-config", path, "-api", "anthropic-messages", "-name", "dev"}
	for name, test := range map[string]struct {
		arguments []string
		stdin     *os.File
		code      int
		want      string
	}{
		"a character device, as a terminal is": {valid, terminal, 2, "standard input is a terminal"},
		"no config":                            {valid[2:], stdin(t, testKey), 2, "usage: mags key import"},
		"no model API":                         {append([]string{"-name", "dev"}, valid[:2]...), stdin(t, testKey), 2, "usage: mags key import"},
		"no name":                              {valid[:4], stdin(t, testKey), 2, "usage: mags key import"},
		"the key as argument":                  {append(append([]string{}, valid...), testKey), stdin(t, testKey), 2, "usage: mags key import"},
		"nothing":                              {nil, stdin(t, testKey), 2, "usage: mags key import"},
		"an unknown flag":                      {append(append([]string{}, valid...), "-key=x"), stdin(t, testKey), 2, "flag provided but not defined"},
		"another file":                         {[]string{"-config", path + "x", "-api", "anthropic-messages", "-name", "dev"}, stdin(t, testKey), 1, "load config"},
		"an unknown model API":                 {[]string{"-config", path, "-api", "other", "-name", "dev"}, stdin(t, testKey), 1, `model API "other" is unknown`},
		"another text":                         {valid, stdin(t, "private text"), 1, "not an API key"},
	} {
		var stdout, stderr bytes.Buffer
		code := run(append(command[:2:2], test.arguments...), test.stdin, &stdout, &stderr)
		if code != test.code || !strings.Contains(stderr.String(), test.want) || stdout.Len() != 0 {
			t.Errorf("%s: exit %d, %q and %q", name, code, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), testKey) || strings.Contains(stderr.String(), "private") {
			t.Errorf("%s: the input is in the output: %s", name, stderr.String())
		}
	}
	if _, err := os.Lstat(keys); !os.IsNotExist(err) {
		t.Errorf("the folder for keys is there: %v", err)
	}

	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keys, 0o777); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(append(command[:2:2], valid...), stdin(t, testKey), &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "vendor_keys.dir") {
		t.Errorf("a folder that others can write: exit %d, %q", code, stderr.String())
	}
}

// The program itself: it listens, and ends without an error when it is told to
// stop. The test runs it as a process of its own.
func TestTheProgramRunsUntilItIsStopped(t *testing.T) {
	t.Parallel()

	if path := os.Getenv("MAGS_TEST_CONFIG"); path != "" {
		os.Args = []string{"mags", "-config", path}
		main()
		return
	}
	path, keys := writeConfig(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Dir(path)
	content := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey})...)
	if err := os.WriteFile(filepath.Join(folder, "all.pem"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	document, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.pem", "server.key", "clients.pem"} {
		document = bytes.Replace(document, []byte("/missing/"+name), []byte(filepath.Join(folder, "all.pem")), 1)
	}
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}

	program := exec.Command(os.Args[0], "-test.run=^TestTheProgramRunsUntilItIsStopped$")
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
	for lines := bufio.NewScanner(output); lines.Scan(); {
		fmt.Fprintln(&text, lines.Text())
		if strings.Contains(lines.Text(), "lane agents listening on "+net.JoinHostPort(laneAddress(), "")) {
			if err := program.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := program.Wait(); err != nil || !strings.Contains(text.String(), "model-access-governance listening on 127.0.0.1:") {
		t.Fatalf("%v: %s", err, text.String())
	}
	if _, err := os.Lstat(keys); !os.IsNotExist(err) {
		t.Errorf("the folder for keys is there: %v", err)
	}
}

func TestServeRefusals(t *testing.T) {
	t.Parallel()

	path, _ := writeConfig(t)
	noCertificates, _ := writeConfig(t)
	document, err := os.ReadFile(noCertificates)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.pem", "server.key", "clients.pem"} {
		document = bytes.Replace(document, []byte("/missing/"+name), []byte(noCertificates), 1)
	}
	if err := os.WriteFile(noCertificates, document, 0o600); err != nil {
		t.Fatal(err)
	}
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
		"half a command":                   {[]string{"key"}, 2, "usage: mags -config <file>"},
		"an unknown command":               {[]string{"key", "export"}, 2, "usage: mags -config <file>"},
		"another unknown command":          {[]string{"token", "import"}, 2, "usage: mags -config <file>"},
		"something more":                   {[]string{"-config", path, "x"}, 2, "usage: mags -config <file>"},
		"an unknown flag":                  {[]string{"-config", path, "-x"}, 2, "flag provided but not defined"},
		"a missing config":                 {[]string{"-config", path + "x"}, 1, "load config"},
		"a config that others can replace": {[]string{"-config", filepath.Join(open, "mags.json")}, 1, "above the config file, has mode 0777"},
		"missing certificates":             {[]string{"-config", path}, 1, "build app: "},
		"certificates that are none":       {[]string{"-config", noCertificates}, 1, "start app: load tls key pair: "},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(test.arguments, nil, &stdout, &stderr); code != test.code || !strings.Contains(stderr.String(), test.want) || stdout.Len() != 0 {
			t.Errorf("%s: exit %d, %q and %q", name, code, stdout.String(), stderr.String())
		}
	}
}
