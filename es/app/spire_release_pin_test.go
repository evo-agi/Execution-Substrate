package app_test

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The install step of .github/workflows/go.yml downloads SPIRE for the Remote
// Alpha script tests and uses the file only after its SHA-256 matches the
// line that scripts/internal/spire_release.sha256 holds for it.

const (
	spireTestAMD64Asset = "spire-1.14.4-linux-amd64-musl.tar.gz"
	spireTestARM64Asset = "spire-1.14.4-linux-arm64-musl.tar.gz"
)

func spireTestWritePins(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func spireTestRepoPins(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(executionPlatformRepoRoot(t), "scripts", "internal", "spire_release.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		sum, name, found := strings.Cut(scanner.Text(), "  ")
		if !found {
			t.Fatalf("malformed pin line %q", scanner.Text())
		}
		pins[name] = sum
	}
	if len(pins) == 0 {
		t.Fatal("the repository pins no SPIRE release file")
	}
	return pins
}

// TestCIReadsTheSPIREPinFile runs the lines of the install step that read the
// SPIRE pin, taken from the workflow as it is, on whole and on broken pin
// files. The step takes the value only from a file in which every line is a
// SHA-256, two spaces and a file name and exactly one line names the release
// file; it refuses any other file and says why.
func TestCIReadsTheSPIREPinFile(t *testing.T) {
	root := executionPlatformRepoRoot(t)
	workflow, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "go.yml"))
	if err != nil {
		t.Fatal(err)
	}
	// The SPIRE lines are those after the Vault download, up to and with the
	// SPIRE download.
	const indent = "          "
	lines := strings.Split(string(workflow), "\n")
	start, end := -1, -1
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, indent+"fetch https://releases.hashicorp.com/vault/"):
			if start >= 0 {
				t.Fatal("go.yml downloads Vault twice")
			}
			start = i + 1
		case strings.HasPrefix(line, indent+"fetch https://github.com/spiffe/spire/"):
			if end >= 0 {
				t.Fatal("go.yml downloads SPIRE twice")
			}
			end = i + 1
		}
	}
	if start < 0 || end <= start {
		t.Fatalf("go.yml has no SPIRE lines after the Vault download (start %d, end %d)", start, end)
	}
	var step strings.Builder
	step.WriteString("set -euo pipefail\nfetch() { printf '%s\\n' \"$3\"; }\n")
	for _, line := range lines[start:end] {
		if !strings.HasPrefix(line, indent) {
			t.Fatalf("go.yml SPIRE line %q is not a line of the step's script", line)
		}
		step.WriteString(strings.TrimPrefix(line, indent) + "\n")
	}

	pins := spireTestRepoPins(t)
	amd64 := pins[spireTestAMD64Asset] + "  " + spireTestAMD64Asset
	arm64 := pins[spireTestARM64Asset] + "  " + spireTestARM64Asset
	other := strings.Repeat("0", 64) + "  " + spireTestAMD64Asset
	for _, test := range []struct {
		name, pins string
		accept     bool
	}{
		{"the repository's file", amd64 + "\n" + arm64 + "\n", true},
		{"the other order", arm64 + "\n" + amd64 + "\n", true},
		{"only the amd64 line", amd64 + "\n", true},
		{"no final newline", amd64 + "\n" + arm64, true},
		{"another file whose name starts with the amd64 name", amd64 + "\n" + pins[spireTestARM64Asset] + "  " + spireTestAMD64Asset + ".sig\n", true},
		{"only that other file", pins[spireTestARM64Asset] + "  " + spireTestAMD64Asset + ".sig\n", false},
		{"a comment line", amd64 + "\n" + arm64 + "\n# pins\n", false},
		{"another line with a bad hash", amd64 + "\nZZZZ  " + spireTestARM64Asset + "\n", false},
		{"a blank line", amd64 + "\n\n" + arm64 + "\n", false},
		{"CRLF line ends", amd64 + "\r\n" + arm64 + "\r\n", false},
		{"the amd64 line twice", amd64 + "\n" + arm64 + "\n" + amd64 + "\n", false},
		{"two amd64 lines, different hashes", amd64 + "\n" + other + "\n", false},
		{"upper-case hex", strings.ToUpper(pins[spireTestAMD64Asset]) + "  " + spireTestAMD64Asset + "\n" + arm64 + "\n", false},
		{"upper-case hex on another line", amd64 + "\n" + strings.ToUpper(pins[spireTestARM64Asset]) + "  " + spireTestARM64Asset + "\n", false},
		{"a trailing space", amd64 + " \n" + arm64 + "\n", false},
		{"a trailing space on another line", amd64 + "\n" + arm64 + " \n", false},
		{"one space", strings.Replace(amd64, "  ", " ", 1) + "\n" + arm64 + "\n", false},
		{"a name with a directory", pins[spireTestAMD64Asset] + "  v1.14.4/" + spireTestAMD64Asset + "\n" + amd64 + "\n", false},
		{"no amd64 line", arm64 + "\n", false},
		{"an empty file", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			pinFile := filepath.Join(dir, "scripts", "internal", "spire_release.sha256")
			if err := os.MkdirAll(filepath.Dir(pinFile), 0o755); err != nil {
				t.Fatal(err)
			}
			spireTestWritePins(t, pinFile, test.pins)

			var stdout, stderr bytes.Buffer
			command := exec.Command("/bin/bash", "-c", step.String())
			command.Dir = dir
			command.Env = auditControlledScriptEnv(t)
			command.Stdout = &stdout
			command.Stderr = &stderr
			ciErr := command.Run()
			if test.accept {
				if ciErr != nil || stdout.String() != pins[spireTestAMD64Asset]+"\n" || stderr.Len() != 0 {
					t.Fatalf("the CI step: err=%v stdout=%q stderr=%q, want the pinned value and no message", ciErr, stdout.String(), stderr.String())
				}
				return
			}
			if ciErr == nil || stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), "::error::scripts/internal/spire_release.sha256 ") {
				t.Fatalf("the CI step: err=%v stdout=%q stderr=%q, want a refusal with an ::error:: line", ciErr, stdout.String(), stderr.String())
			}
		})
	}
}
