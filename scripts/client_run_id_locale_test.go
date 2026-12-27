package scripts_test

import (
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The client helpers check a run ID before they send it to ES
// (client_validate_run_id_or_die in scripts/internal/client_failures.sh),
// only so that they do not send what ES would refuse. ES matches it with
// Go's regexp, where [0-9a-f] is ASCII only, but bash's =~ hands the pattern
// to the C library, where a range follows the locale's collation order: under
// en_US.UTF-8 on glibc, [0-9a-f] also matches letters such as "á" and digits
// such as "٣". So the check must run in the C locale, and must refuse such a
// run ID before any request whatever the caller's locale, set through LC_ALL
// or through LANG. The same class as check 03 of PR #119 for --artifact-digest
// (TestExecuteLoopRefusesANonASCIIDigestCharacterInAUTF8Locale).
func TestClientHelpersRefuseANonASCIIRunIDCharacterInAUTF8Locale(t *testing.T) {
	t.Parallel()
	const locale = "en_US.UTF-8"
	// The rows mean something only if bash really runs in a multibyte locale
	// here. On Linux, whose C library is glibc, its ranges there must also
	// match the characters below, so that a check outside the C locale
	// accepts them; elsewhere (macOS answers no) the rows check only the
	// refusal.
	for _, ch := range clientRunIDNonASCIICharacters {
		probe := exec.Command("bash", "-c", `printf %s "${#1}"; if [[ "$1" =~ ^[0-9a-f]$ ]]; then printf ' matches'; fi`, "_", ch)
		probe.Dir = t.TempDir()
		probe.Env = []string{"LC_ALL=" + locale, "PATH=" + os.Getenv("PATH")}
		out, err := probe.Output()
		switch {
		case err != nil || !strings.HasPrefix(string(out), "1"):
			t.Fatalf("bash does not run in a multibyte %s locale here (length of %q: %q, %v)", locale, ch, out, err)
		case string(out) == "1 matches":
		case runtime.GOOS == "linux":
			t.Fatalf("bash in %s does not take %q as a character that [0-9a-f] matches (%q), so these rows would prove nothing here", locale, ch, out)
		default:
			t.Logf("bash in %s on %s does not take %q as a character that [0-9a-f] matches, so its rows check only the refusal", locale, runtime.GOOS, ch)
		}
	}
	for _, variable := range []string{"LC_ALL", "LANG"} {
		for _, ch := range clientRunIDNonASCIICharacters {
			for _, runID := range []string{"run-" + ch + "123456789abcdef", "run-0123456789abcde" + ch} {
				variable, runID := variable, runID
				t.Run(variable+"_"+runID, func(t *testing.T) {
					t.Parallel()
					for _, helper := range []struct {
						script string
						args   []string
						extra  map[string]string
						phase  string
					}{
						{"scripts/50_lifecycle.sh", nil, map[string]string{"RUN_ID": runID}, "lifecycle"},
						{"scripts/70_diagnostics.sh", []string{"--run-id", runID}, nil, "diagnostics"},
					} {
						ws := newClientStubWorkspace(t)
						extra := map[string]string{variable: locale}
						for name, value := range helper.extra {
							extra[name] = value
						}
						run := ws.run(t, "bash", helper.script, helper.args, extra)
						if run.exitCode != 1 || len(run.calls) != 0 {
							t.Fatalf("%s: exit %d, requests %v; want exit 1 and no request:\n%s", helper.script, run.exitCode, stubCallPaths(run.calls), run.output)
						}
						for _, want := range []string{helper.phase + ": failed", "failure category: invalid input", "message: RUN_ID must match run-<16 hex characters>: " + runID} {
							if !strings.Contains(run.output, want) {
								t.Errorf("%s: output lacks %q:\n%s", helper.script, want, run.output)
							}
						}
					}
				})
			}
		}
	}
	// In that locale a run ID of lower-case hex digits still goes ahead.
	ws := newClientStubWorkspace(t)
	run := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil, map[string]string{"RUN_ID": "run-0123456789abcdef", "LC_ALL": locale})
	ws.wantRequests(t, run, "GET /v1/executions/run-0123456789abcdef/status", "GET /v1/executions/run-0123456789abcdef/logs")
}

// clientRunIDNonASCIICharacters are characters that [0-9a-f] matches under
// en_US.UTF-8 on glibc: accented letters, an Arabic-Indic digit, a
// full-width digit and a superscript digit.
var clientRunIDNonASCIICharacters = []string{"á", "ä", "٣", "０", "²"}

// The client's shared run ID check is ES's own pattern (es/admission
// executionlocator.go runIDPattern), in the C locale, so the client refuses
// exactly what ES refuses in both the answer and RUN_ID of the user.
func TestClientRunIDCheckUsesESAdmissionsPattern(t *testing.T) {
	t.Parallel()
	read := func(rel string) string {
		body, err := os.ReadFile(repoPath(rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	client := regexp.MustCompile(`(?m)^  \(LC_ALL=C; \[\[ "\$\{run_id\}" =~ (\S+) \]\]\)$`).FindAllStringSubmatch(read("scripts/internal/client_failures.sh"), -1)
	es := regexp.MustCompile("(?m)^var runIDPattern = regexp\\.MustCompile\\(`([^`]+)`\\)$").FindAllStringSubmatch(read("es/admission/executionlocator.go"), -1)
	if len(client) != 1 || len(es) != 1 {
		t.Fatalf("found %d run ID checks in scripts/internal/client_failures.sh and %d runIDPattern in es/admission/executionlocator.go, want 1 and 1", len(client), len(es))
	}
	if client[0][1] != es[0][1] {
		t.Fatalf("scripts/internal/client_failures.sh checks RUN_ID with %q, ES admission with %q", client[0][1], es[0][1])
	}
}
