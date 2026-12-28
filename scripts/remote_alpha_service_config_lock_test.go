package scripts_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Every Remote Alpha tool that rewrites a service config in
// /etc/execution-substrate holds the user identity helper's lock for its
// whole run. This file holds the three shell tools to it: the ES config/TLS
// preparation and the ARS and EGS hardening. Each reads a config and later
// replaces the whole file, so without the lock it could put back what a
// revoke, a rotation or an upgrade changed in between.

const (
	serviceConfigLockDefinitionPath = "scripts/internal/remote_alpha_user_identity_lock.sh"
	serviceConfigLockDefaultPath    = "/run/execution-substrate-remote-alpha-user-identity.lock"
)

// serviceConfigLockPath is the lock file of a test run whose tool rewrites
// the config at configPath.
func serviceConfigLockPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "user-identity.lock")
}

// serviceConfigLockHeldAtRestart is shell for the start of a systemctl
// stand-in: a restart fails unless some process holds the lock then, so a
// tool's whole run passes only when it keeps the lock past its write of the
// config.
func serviceConfigLockHeldAtRestart(configPath string) string {
	return fmt.Sprintf(`if [ "$1" = "restart" ]; then
  python3 -I -c 'import fcntl, sys
try:
    fcntl.flock(open(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(75)' %q
  if [ $? -ne 75 ]; then
    echo "systemctl restart ran without the user identity lock" >&2
    exit 97
  fi
fi
`, serviceConfigLockPath(configPath))
}

// serviceConfigCurlTimeLimits is shell for the start of a curl stand-in: a
// call without the tools' time limits fails, as they hold the lock meanwhile.
// For REMOTE_ALPHA_TEST_SILENT_URL the real curl then calls a server that
// accepts and never answers, with a limit of 1 second in place of 20.
const serviceConfigCurlTimeLimits = `case " $* " in
  *" --connect-timeout 5 --max-time 20 "*) ;;
  *)
    echo "curl ran without its time limits: $*" >&2
    exit 96
    ;;
esac
for arg in "$@"; do
  if [ -n "${REMOTE_ALPHA_TEST_SILENT_URL:-}" ] && [ "$arg" = "${REMOTE_ALPHA_TEST_SILENT_URL}" ]; then
    exec "${REMOTE_ALPHA_TEST_REAL_CURL}" -q --noproxy '*' -sS --insecure --connect-timeout 5 --max-time 1 "https://${REMOTE_ALPHA_TEST_SILENT_SERVER}/"
  fi
done
`

// serviceConfigSilentService starts that server for url and returns the
// environment serviceConfigCurlTimeLimits reads; nothing for an empty url.
func serviceConfigSilentService(t *testing.T, url string) []string {
	t.Helper()
	if url == "" {
		return nil
	}
	realCurl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal(err)
	}
	// The kernel accepts the connection; nothing here ever reads it.
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return []string{
		"REMOTE_ALPHA_TEST_SILENT_URL=" + url,
		"REMOTE_ALPHA_TEST_SILENT_SERVER=" + server.Addr().String(),
		"REMOTE_ALPHA_TEST_REAL_CURL=" + realCurl,
	}
}

func requireServiceConfigToolEndedAfterASilentService(t *testing.T, lock, summaryPath string, output []byte, err error) {
	t.Helper()
	if err == nil || !strings.Contains(string(output), " finished with validation failures; see "+summaryPath+"\n") {
		t.Errorf("the tool returned %v and said\n%s\nwant a failed validation", err, output)
	}
	if summary := mustRead(t, summaryPath); strings.Count(summary, "curl: (28) ") != 1 {
		t.Errorf("the summary does not hold one check that timed out:\n%s", summary)
	}
	if serviceConfigLockIsHeld(t, lock) {
		t.Error("the tool ended and the lock is still held")
	}
}

// TestRemoteAlphaServiceConfigToolsEndWhenAServiceNeverAnswers: each tool
// checks the services while it holds the lock, so a service that accepts a
// call and never answers fails its check after the time limit, and the tool
// goes on to its end.
func TestRemoteAlphaServiceConfigToolsEndWhenAServiceNeverAnswers(t *testing.T) {
	t.Parallel()
	const ags, es = "https://10.0.0.10:8444", "https://10.0.0.10:8445"
	for name, tool := range map[string]struct {
		run  func(*testing.T, string)
		urls []string
	}{
		"ARS hardening":             {runARSHardening, []string{"https://127.0.0.1:8442/health", ags + "/health", ags + "/v1/artifacts:publish"}},
		"EGS hardening":             {runEGSHardening, []string{"https://127.0.0.1:8443/health", ags + "/health", ags + "/v1/artifacts:publish", es + "/health", es + "/v1/executions:contract"}},
		"ES config/TLS preparation": {runESConfigTLSPrep, []string{es + "/health", es + "/v1/executions:contract"}},
	} {
		for _, url := range tool.urls {
			t.Run(name+", "+url, func(t *testing.T) {
				t.Parallel()
				tool.run(t, url)
			})
		}
	}
}

// TestEveryServiceConfigWriterLimitsItsCurlCalls: a script that takes the
// lock gives each curl call a time limit, --max-time or -m.
func TestEveryServiceConfigWriterLimitsItsCurlCalls(t *testing.T) {
	calls := 0
	for path := range serviceConfigLockTakers {
		for _, call := range curlCalls(mustRead(t, path)) {
			calls++
			if !curlTimeLimit.MatchString(call) {
				t.Errorf("%s calls curl without --max-time while it holds the user identity lock:\n%s", path, call)
			}
		}
	}
	if calls != 15 {
		t.Errorf("found %d curl calls in the scripts that take the lock, want 15: after adding or removing one, change the number here", calls)
	}
	for _, tc := range []struct {
		text    string
		calls   int
		limited bool
	}{
		{"  if ! curl --silent --max-time 20 \\\n    \"${url}\"; then\n", 1, true},
		{"  curl --silent \\\n    --max-time 20 \"${url}\"\n", 1, true},
		{"  curl --silent \"${url}\"\n  other --max-time 20\n", 1, false},
		{"  /usr/bin/curl --silent \"${url}\"\n", 1, false},
		{"    proc = run([\"curl\", \"-sS\", url],\n        timeout=5)\n", 1, false},
		{"    proc = run([program(\"CURL\", CURL), \"-sS\",\n                \"-m\", \"10\", url])\n", 1, true},
		{"  # curl waits\n  tool_require_command curl || return 1\nCURL = \"/usr/bin/curl\"\n  curl_args=()\n", 0, false},
	} {
		got := curlCalls(tc.text)
		if len(got) != tc.calls || tc.calls == 1 && curlTimeLimit.MatchString(got[0]) != tc.limited {
			t.Errorf("%q: found the calls %q, want %d, with a time limit %v", tc.text, got, tc.calls, tc.limited)
		}
	}
}

// nomadCurlCall is one curl command in a host script, with the function that
// holds it and the reason it does not go through nomad_curl.
type nomadCurlCall struct {
	file     string
	function string
	call     string
	reason   string
}

var hostScriptCurlCalls = []nomadCurlCall{
	{
		file:     "scripts/70_linux_setup.sh",
		function: "install_go_toolchain",
		call:     `curl --fail --location --silent --show-error -o "${archive_path}" "${download_url}"`,
		reason:   "downloads the pinned Go toolchain archive",
	},
	{
		file:     "scripts/70_linux_setup.sh",
		function: "nomad_release_fetch",
		call: `curl --fail --location --proto =https --silent --show-error -o "${dir}/nomad.zip" ` +
			`"https://releases.hashicorp.com/nomad/${NOMAD_RELEASE}/nomad_${NOMAD_RELEASE}_linux_${arch}.zip"`,
		reason: "downloads the pinned Nomad release archive, not a Nomad API request",
	},
	{
		file:     "scripts/70_linux_setup.sh",
		function: "nomad_curl",
		call:     `local -a curl=(curl)`,
		reason:   "builds the curl command array for Nomad requests",
	},
	{
		file:     "scripts/70_linux_setup.sh",
		function: "nomad_curl",
		call:     `curl=(sudo curl --cert "${NOMAD_TLS_DIR}/server.pem" --key "${NOMAD_TLS_DIR}/server-key.pem")`,
		reason:   "builds the root curl command array with Nomad's first-start server certificate",
	},
	{
		file:     "scripts/70_linux_setup.sh",
		function: "nomad_curl",
		call:     `"${curl[@]}" --noproxy '*' --proto =https --tlsv1.3 --cacert "${NOMAD_CACERT}" --capath /dev/null --connect-timeout 5 --max-time 10 "$@"`,
		reason:   "the one curl invocation for all Nomad API requests",
	},
	{
		file:     "scripts/70_linux_setup.sh",
		function: "(top level)",
		call:     `curl -fsSL https://apt.releases.hashicorp.com/gpg`,
		reason:   "downloads HashiCorp's apt signing key",
	},
	{
		file:     "scripts/70_linux_setup.sh",
		function: "(top level)",
		call:     `curl --version`,
		reason:   "prints the installed curl version",
	},
	{
		file:     "scripts/internal/nomad_acl.sh",
		function: "nomad_curl",
		call:     `curl --noproxy '*' --proto =https --tlsv1.3 --cacert "${NOMAD_CACERT}" --capath /dev/null --connect-timeout 5 --max-time 10 "$@"`,
		reason:   "the one curl invocation for all Nomad API requests",
	},
	{
		file:     "scripts/internal/bringup.sh",
		function: "curl_tls_get_to_file",
		call:     `curl "${args[@]}" >"$output_path"`,
		reason:   "calls a service health endpoint over TLS with its client certificate",
	},
}

// TestServiceConfigWriterHostScriptCurlCallsAreListed holds the exact list of curl calls in the
// three host scripts that talk to Nomad. A new curl call belongs in nomad_curl
// when it talks to Nomad, or in the list with the function that holds it and
// its reason.
func TestServiceConfigWriterHostScriptCurlCallsAreListed(t *testing.T) {
	var got []nomadCurlCall
	for _, path := range []string{
		"scripts/70_linux_setup.sh",
		"scripts/internal/nomad_acl.sh",
		"scripts/internal/bringup.sh",
	} {
		got = append(got, shellCurlCalls(t, path)...)
	}
	remaining := slices.Clone(hostScriptCurlCalls)
	for _, call := range got {
		found := -1
		for index, listed := range remaining {
			if listed.file == call.file && listed.function == call.function && listed.call == call.call {
				found = index
				break
			}
		}
		if found < 0 {
			t.Errorf("%s in %s calls curl outside the list:\n  %s\nuse nomad_curl for a call to Nomad, or add the call to the list with its reason",
				call.file, call.function, call.call)
			continue
		}
		remaining = slices.Delete(remaining, found, found+1)
	}
	for _, listed := range remaining {
		t.Errorf("%s in %s no longer has the listed curl call:\n  %s (%s)\nremove it from the list or restore the call",
			listed.file, listed.function, listed.call, listed.reason)
	}
}

type shellCurlSpan struct {
	start int
	end   int
}

type shellCurlScanner struct {
	text  string
	calls []shellCurlSpan
}

var (
	hostScriptFunctionDefinition = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\(\) \{\s*$`)
	hostScriptHereDocStart       = regexp.MustCompile(`(?:^|[^<])<<-?['"]?([A-Za-z_][A-Za-z0-9_]*)`)
)

func shellCurlCalls(t *testing.T, path string) []nomadCurlCall {
	t.Helper()
	lines := strings.Split(mustRead(t, path), "\n")
	var calls []nomadCurlCall
	currentFunction := "(top level)"
	heredocEnd := ""
	for index := 0; index < len(lines); index++ {
		line := lines[index]
		if heredocEnd != "" {
			if strings.TrimSpace(line) == heredocEnd {
				heredocEnd = ""
			}
			continue
		}
		definition := hostScriptFunctionDefinition.FindStringSubmatch(line)
		if definition != nil {
			currentFunction = definition[1]
		}
		logical := line
		for strings.HasSuffix(logical, "\\") && index+1 < len(lines) {
			logical = strings.TrimSuffix(logical, "\\")
			index++
			logical += " " + lines[index]
		}
		heredoc := hostScriptHereDocStart.FindStringSubmatch(logical)
		if heredoc != nil {
			heredocEnd = heredoc[1]
		}
		scanner := &shellCurlScanner{text: logical}
		scanner.scanCommandList(0, 0)
		for _, span := range scanner.calls {
			calls = append(calls, nomadCurlCall{
				file:     path,
				function: currentFunction,
				call:     compactShellCurlCall(logical[span.start:span.end]),
			})
		}
		if strings.TrimSpace(line) == "}" && currentFunction != "(top level)" {
			currentFunction = "(top level)"
		}
	}
	return calls
}

func (s *shellCurlScanner) appendCall(start int, end int) {
	for start < end && strings.ContainsRune(" \t\r\n", rune(s.text[start])) {
		start++
	}
	for end > start && strings.ContainsRune(" \t\r\n", rune(s.text[end-1])) {
		end--
	}
	if start < end {
		s.calls = append(s.calls, shellCurlSpan{start: start, end: end})
	}
}

func compactShellCurlCall(text string) string {
	var builder strings.Builder
	inSingle := false
	inDouble := false
	pendingSpace := false
	writeCharacter := func(character byte) {
		if pendingSpace && builder.Len() > 0 {
			builder.WriteByte(' ')
		}
		pendingSpace = false
		builder.WriteByte(character)
	}
	for index := 0; index < len(text); index++ {
		character := text[index]
		switch {
		case character == '\'' && !inDouble:
			inSingle = !inSingle
			writeCharacter(character)
		case character == '"' && !inSingle:
			inDouble = !inDouble
			writeCharacter(character)
		case !inSingle && !inDouble && strings.ContainsRune(" \t\r\n", rune(character)):
			pendingSpace = true
		default:
			writeCharacter(character)
		}
	}
	return strings.TrimSpace(builder.String())
}

func isShellCurlWord(word string) bool {
	if word == "curl" {
		return true
	}
	return word == "$curl" || strings.HasPrefix(word, "${curl}") || strings.HasPrefix(word, "${curl[")
}

func isShellCurlWrapper(word string) bool {
	switch word {
	case "sudo", "env", "command", "exec", "nohup":
		return true
	default:
		return false
	}
}

func isShellCurlAssignment(word string) bool {
	equals := strings.IndexByte(word, '=')
	if equals <= 0 {
		return false
	}
	name := word[:equals]
	for index := 0; index < len(name); index++ {
		character := name[index]
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || character == '_' {
			continue
		}
		if index > 0 && character >= '0' && character <= '9' {
			continue
		}
		return false
	}
	return true
}

func isShellCurlPrefixKeyword(word string) bool {
	switch word {
	case "if", "then", "elif", "else", "while", "until", "do", "!", "time", "{":
		return true
	default:
		return false
	}
}

func isShellCurlEndKeyword(word string) bool {
	switch word {
	case "fi", "done", "esac", "}":
		return true
	default:
		return false
	}
}

func isShellCurlBoundary(character byte) bool {
	switch character {
	case ' ', '\t', '\r', '\n', ';', '&', '|', '(', ')', '<', '>':
		return true
	default:
		return false
	}
}

func (s *shellCurlScanner) copyBraceExpansion(index int, word *strings.Builder) int {
	start := index
	index += 2
	depth := 1
	for index < len(s.text) && depth > 0 {
		if s.text[index] == '\\' && index+1 < len(s.text) {
			index += 2
			continue
		}
		if s.text[index] == '{' {
			depth++
		}
		if s.text[index] == '}' {
			depth--
		}
		index++
	}
	word.WriteString(s.text[start:index])
	return index
}

func (s *shellCurlScanner) copyDollarName(index int, word *strings.Builder) int {
	start := index
	index++
	if index < len(s.text) {
		character := s.text[index]
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || character == '_' {
			index++
			for index < len(s.text) {
				character = s.text[index]
				if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
					(character >= '0' && character <= '9') || character == '_' {
					index++
					continue
				}
				break
			}
		} else if character >= '0' && character <= '9' {
			index++
		} else if strings.ContainsRune("?$!#@*-", rune(character)) {
			index++
		}
	}
	word.WriteString(s.text[start:index])
	return index
}

func (s *shellCurlScanner) skipBacktick(index int) int {
	for index < len(s.text) {
		if s.text[index] == '\\' && index+1 < len(s.text) {
			index += 2
			continue
		}
		if s.text[index] == '`' {
			return index + 1
		}
		index++
	}
	return index
}

func (s *shellCurlScanner) readWord(index int) (string, int, int) {
	start := index
	var word strings.Builder
	for index < len(s.text) {
		character := s.text[index]
		if isShellCurlBoundary(character) {
			break
		}
		switch character {
		case '\'':
			index++
			for index < len(s.text) && s.text[index] != '\'' {
				word.WriteByte(s.text[index])
				index++
			}
			if index < len(s.text) {
				index++
			}
		case '"':
			index++
			for index < len(s.text) && s.text[index] != '"' {
				inner := s.text[index]
				switch {
				case inner == '\\' && index+1 < len(s.text):
					index++
					if s.text[index] != '\n' {
						word.WriteByte(s.text[index])
					}
					index++
				case inner == '$' && index+1 < len(s.text) && s.text[index+1] == '(':
					index = s.scanCommandList(index+2, ')')
					word.WriteString("$()")
				case inner == '$' && index+1 < len(s.text) && s.text[index+1] == '{':
					index = s.copyBraceExpansion(index, &word)
				case inner == '$':
					index = s.copyDollarName(index, &word)
				case inner == '`':
					index = s.skipBacktick(index + 1)
					word.WriteString("`...`")
				default:
					word.WriteByte(inner)
					index++
				}
			}
			if index < len(s.text) {
				index++
			}
		case '$':
			if index+1 < len(s.text) && s.text[index+1] == '(' {
				index = s.scanCommandList(index+2, ')')
				word.WriteString("$()")
			} else if index+1 < len(s.text) && s.text[index+1] == '{' {
				index = s.copyBraceExpansion(index, &word)
			} else {
				index = s.copyDollarName(index, &word)
			}
		case '`':
			index = s.skipBacktick(index + 1)
			word.WriteString("`...`")
		case '\\':
			if index+1 < len(s.text) {
				index++
				if s.text[index] != '\n' {
					word.WriteByte(s.text[index])
				}
				index++
			} else {
				index++
			}
		default:
			word.WriteByte(character)
			index++
		}
	}
	return word.String(), start, index
}

func (s *shellCurlScanner) scanArray(index int) (int, bool) {
	found := false
	expectCommand := true
	wrapper := false
	for index < len(s.text) {
		character := s.text[index]
		if strings.ContainsRune(" \t\r\n", rune(character)) {
			index++
			continue
		}
		if character == '#' {
			return len(s.text), found
		}
		if character == ')' {
			return index + 1, found
		}
		if character == '(' || character == ';' || character == '&' || character == '|' ||
			character == '<' || character == '>' {
			index++
			continue
		}
		word, _, next := s.readWord(index)
		index = next
		if !expectCommand {
			continue
		}
		if wrapper {
			if strings.HasPrefix(word, "-") || isShellCurlAssignment(word) {
				continue
			}
			wrapper = false
		}
		if isShellCurlWrapper(word) {
			wrapper = true
			continue
		}
		if isShellCurlAssignment(word) {
			continue
		}
		if isShellCurlWord(word) {
			found = true
		}
		expectCommand = false
	}
	return index, found
}

func (s *shellCurlScanner) scanCommandList(index int, stop byte) int {
	expectCommand := true
	wrapper := false
	statementStart := -1
	pendingStart := -1
	closePending := func(end int) {
		if pendingStart >= 0 {
			s.appendCall(pendingStart, end)
			pendingStart = -1
		}
	}
	for index < len(s.text) {
		character := s.text[index]
		if strings.ContainsRune(" \t\r\n", rune(character)) {
			index++
			continue
		}
		if character == '#' {
			closePending(index)
			return len(s.text)
		}
		if stop != 0 && character == stop {
			closePending(index)
			return index + 1
		}
		if character == ';' || character == '&' || character == '|' {
			closePending(index)
			if index+1 < len(s.text) && (s.text[index+1] == character || character == '|' && s.text[index+1] == '&') {
				index += 2
			} else {
				index++
			}
			expectCommand = true
			wrapper = false
			statementStart = -1
			continue
		}
		if character == ')' || character == '(' {
			closePending(index)
			index++
			expectCommand = true
			wrapper = false
			statementStart = -1
			continue
		}
		if character == '<' || character == '>' {
			for index < len(s.text) && strings.ContainsRune("<>-", rune(s.text[index])) {
				index++
			}
			continue
		}
		word, start, next := s.readWord(index)
		index = next
		if index < len(s.text) && s.text[index] == '(' && strings.HasSuffix(word, "=") {
			if statementStart < 0 {
				statementStart = start
			}
			var found bool
			index, found = s.scanArray(index + 1)
			if found && pendingStart < 0 {
				pendingStart = statementStart
			}
			continue
		}
		if !expectCommand {
			continue
		}
		if isShellCurlPrefixKeyword(word) {
			continue
		}
		if isShellCurlEndKeyword(word) {
			expectCommand = false
			continue
		}
		if wrapper {
			if strings.HasPrefix(word, "-") || isShellCurlAssignment(word) {
				continue
			}
			wrapper = false
		}
		if isShellCurlWrapper(word) {
			if statementStart < 0 {
				statementStart = start
			}
			wrapper = true
			continue
		}
		if isShellCurlAssignment(word) {
			if statementStart < 0 {
				statementStart = start
			}
			continue
		}
		if statementStart < 0 {
			statementStart = start
		}
		if isShellCurlWord(word) && pendingStart < 0 {
			pendingStart = statementStart
		}
		expectCommand = false
	}
	closePending(len(s.text))
	return len(s.text)
}

var (
	curlWord      = regexp.MustCompile(`\b(?:curl|CURL)\b`)
	curlNoCall    = regexp.MustCompile(`^\s*#|_require_command curl\b|^CURL = |"""curl's options`)
	curlTimeLimit = regexp.MustCompile(`--max-time [0-9]+\b|"-m", (?:"[0-9]+"|str\(timeout\))`)
)

// curlCalls returns the statements of a shell or Python script that run curl:
// the line that names it and those that continue it, after a backslash in
// shell and up to the closing bracket of the argument list in Python.
func curlCalls(text string) []string {
	var calls []string
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if !curlWord.MatchString(line) || curlNoCall.MatchString(line) {
			continue
		}
		call := line
		for next := i + 1; next < len(lines) && (strings.HasSuffix(call, "\\") || strings.Count(call, "[") > strings.Count(call, "]")); next++ {
			call += "\n" + lines[next]
		}
		calls = append(calls, call)
	}
	return calls
}

type serviceConfigLockTool struct {
	name   string
	source string
	// main is the tool's main function and prefix its variables' prefix.
	main, prefix string
}

var serviceConfigLockTools = []serviceConfigLockTool{
	{"ES config/TLS preparation", "scripts/internal/remote_alpha_prepare_es_config_tls.sh",
		"remote_alpha_es_config_tls_prep_main", "remote_alpha_es_config_tls_prep"},
	{"ARS hardening", "scripts/internal/remote_alpha_harden_ars_service.sh",
		"remote_alpha_ars_hardening_main", "remote_alpha_ars_hardening"},
	{"EGS hardening", "scripts/internal/remote_alpha_harden_egs_service.sh",
		"remote_alpha_egs_hardening_main", "remote_alpha_egs_hardening"},
}

func serviceConfigLockFunction(t *testing.T, path string) string {
	t.Helper()
	text := mustRead(t, path)
	const start, end = "\nremote_alpha_take_user_identity_lock() {\n", "\nREMOTE_ALPHA_USER_IDENTITY_LOCK_PY\n}\n"
	if strings.Count(text, start) != 1 || strings.Count(text, end) != 1 {
		t.Fatalf("%s does not define remote_alpha_take_user_identity_lock once", path)
	}
	from := strings.Index(text, start) + 1
	return text[from : strings.Index(text, end)+len(end)]
}

func TestRemoteAlphaUserIdentityLockCopiesMatch(t *testing.T) {
	definition := serviceConfigLockFunction(t, serviceConfigLockDefinitionPath)
	for _, tool := range serviceConfigLockTools {
		if serviceConfigLockFunction(t, tool.source) != definition {
			t.Errorf("%s holds a copy of remote_alpha_take_user_identity_lock that differs from %s; change it there and copy it here",
				tool.source, serviceConfigLockDefinitionPath)
		}
	}
}

// serviceConfigLockTakers are the scripts that rewrite a service config on a
// Remote Alpha host, and the host updates, which stop and start ES and must
// not meet one of them halfway, each with the wrapper an operator runs. They
// take the lock, and each one's refusal names every other one.
var serviceConfigLockTakers = map[string]string{
	"scripts/internal/remote_alpha_harden_ars_service.sh":    "scripts/remote_alpha_harden_ars_service.sh",
	"scripts/internal/remote_alpha_harden_egs_service.sh":    "scripts/remote_alpha_harden_egs_service.sh",
	"scripts/internal/remote_alpha_host_updates.py":          "scripts/remote_alpha_host_updates.sh",
	"scripts/internal/remote_alpha_prepare_es_config_tls.sh": "scripts/remote_alpha_prepare_es_config_tls.sh",
	"scripts/internal/remote_alpha_rotate_signing_keys.py":   "scripts/remote_alpha_rotate_signing_keys.sh",
	"scripts/internal/remote_alpha_upgrade_es.py":            "scripts/remote_alpha_upgrade_es.sh",
	"scripts/internal/remote_alpha_upgrade_service.py":       "scripts/remote_alpha_upgrade_service.sh",
	"scripts/internal/remote_alpha_user_identity.py":         "scripts/remote_alpha_user_identity.sh",
}

// serviceConfigReaders are the other scripts that name a service config or the
// folder of the service configs, and why they need no lock.
var serviceConfigReaders = map[string]string{
	"scripts/01_bringup.sh":                                            "reads es.json",
	"scripts/70_linux_setup.sh":                                        "names es.json in its closing advice",
	"scripts/72_supported_local_setup.sh":                              "writes the configs of the supported-local environment, which no Remote Alpha tool changes",
	"scripts/internal/control_plane.sh":                                "reads the supported-local proof's own es.json",
	"scripts/internal/remote_alpha_deploy_es_binaries.sh":              "reads the configs",
	"scripts/internal/remote_alpha_es_service_tls_renew.sh":            "reads the configs; renews certificate files",
	"scripts/internal/remote_alpha_es_tls_status.py":                   "reads the configs",
	"scripts/internal/remote_alpha_harden_ags_service.sh":              "sets the owner and mode of ags.json, not its content; writes AGS's systemd drop-in",
	"scripts/internal/remote_alpha_host_firewall.sh":                   "writes only below the folder's host-firewall/",
	"scripts/internal/remote_alpha_migrate_vault_service_user.sh":      "reads es.json",
	"scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh":  "reads es.json; renews the operator certificate",
	"scripts/internal/remote_alpha_runtime_security_boundary_check.sh": "reads es.json",
	"scripts/internal/remote_alpha_stage_es_config_tls_prep.sh":        "starts the ES config/TLS preparation, which takes the lock",
	"scripts/internal/remote_alpha_user_identity_lock.sh":              "defines the lock function and opens no config",
	"scripts/internal/remote_alpha_vault_workload_auth_bootstrap.sh":   "reads the folder's vault/workload-zone-vault-config.json",
	"scripts/internal/remote_alpha_vault_workload_auth_check.sh":       "reads the folder's vault/workload-zone-vault-config.json",
	"scripts/internal/supported_local_execution_roots.py":              "reads the supported-local proof's own es.json",
	"scripts/internal/supported_local_secret_store.py":                 "writes the store's settings of a supported-local proof into the proof's own folder",
	"scripts/internal/test_supported_local_execution_roots.py":         "tests the supported-local roots",
	"scripts/internal/vault_setup.py":                                  "writes only below the folder's vault-server/ and secret-store/",
	"scripts/nomad_acl_setup.sh":                                       "reads es.json",
	"scripts/remote_alpha_operator.sh":                                 "sets who may read the folder's vault/workload-zone-vault-config.json; starts other scripts",

	"scripts/internal/remote_alpha_operator_healthcheck_tls_status_noninteractive_remote.py": "reads certificate files",
	"scripts/remote_alpha_operator_healthcheck_tls_status_noninteractive.py":                 "removes the folder's name from the output it shows",
}

// namesServiceConfig reports whether a script's text names a service config or
// the folder that holds them on a Remote Alpha host. The folder counts, since
// a script can build a config's name from it, or loop over its files.
func namesServiceConfig(text string) bool {
	return serviceConfigName.MatchString(text)
}

var serviceConfigName = regexp.MustCompile(`\b(?:es|ags|egs|ars)\.json\b|/etc/execution-substrate\b`)

// TestServiceConfigNamesAreFound holds what namesServiceConfig finds, and what
// it can't: a script that gets the path from elsewhere.
func TestServiceConfigNamesAreFound(t *testing.T) {
	for text, want := range map[string]bool{
		`path = "/etc/execution-substrate/es.json"`: true,
		`cp "$new" "${CONFIG_DIR}/es.json"`:         true,
		`config="${CONFIG_DIR}/ags.json"`:           true,
		`CONFIG_DIR / "egs.json"`:                   true,
		`jq . ars.json`:                             true,
		`CONFIG = {n: f"/etc/execution-substrate/{n}.json" for n in ("ars", "es")}`: true,
		`for config in /etc/execution-substrate/*.json; do`:                         true,
		`for path in pathlib.Path("/etc/execution-substrate").glob("*.json"):`:      true,
		`cd /etc/execution-substrate && sed -i s/a/b/ "${name}.json"`:               true,
		`state = "/var/lib/execution-substrate/state.db"`:                           false,
		`names = "makes.json"`: false,
		// Not found: the path is an argument, comes from the unit, or is built
		// from parts that name neither.
		`config_path=$1`: false,
		`config="$(systemctl show es.service -p ExecStart)"`:  false,
		`base=/etc; config="${base}/${project}/${name}.json"`: false,
	} {
		if got := namesServiceConfig(text); got != want {
			t.Errorf("namesServiceConfig(%q) = %v, want %v", text, got, want)
		}
	}
}

// TestEveryServiceConfigWriterTakesTheUserIdentityLock: a script that names
// a service config or their folder is either listed as one that takes the
// lock, and then does, or listed as one that rewrites none of them. A new
// script fails here until it is one of the two.
func TestEveryServiceConfigWriterTakesTheUserIdentityLock(t *testing.T) {
	seen := map[string]bool{}
	err := filepath.WalkDir(repoPath("scripts"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !(strings.HasSuffix(path, ".sh") || strings.HasSuffix(path, ".py")) {
			return nil
		}
		rel, err := filepath.Rel(executionSubstrateRepoRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		text := mustRead(t, rel)
		_, takes := serviceConfigLockTakers[rel]
		_, reads := serviceConfigReaders[rel]
		if takes || reads {
			seen[rel] = true
		}
		if namesServiceConfig(text) && takes == reads {
			t.Errorf("%s names a service config or their folder: list it in serviceConfigLockTakers and take the lock if it rewrites one on a Remote Alpha host, or in serviceConfigReaders with the reason it needs no lock", rel)
		}
		if strings.Contains(text, serviceConfigLockDefaultPath) != takes {
			t.Errorf("%s: names the lock file %v, listed in serviceConfigLockTakers %v", rel, !takes, takes)
		}
		if !takes {
			return nil
		}
		call := regexp.MustCompile(`(?m)^ +(?:take_user_identity_lock\(\)|lock_fd = take_lock\(layout\))$`)
		if strings.HasSuffix(rel, ".sh") {
			call = regexp.MustCompile(`(?m)^ +remote_alpha_take_user_identity_lock "\$\{[a-z_]+_expected_user_identity_lock_path\}" \|\| return 1$`)
		}
		if !call.MatchString(text) {
			t.Errorf("%s names the lock file but does not take the lock", rel)
		}
		for other, wrapper := range serviceConfigLockTakers {
			if other != rel && !strings.Contains(text, wrapper) {
				t.Errorf("%s: its refusal of a held lock does not name %s", rel, wrapper)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, listed := range []map[string]string{serviceConfigLockTakers, serviceConfigReaders} {
		for path := range listed {
			if !seen[path] {
				t.Errorf("%s is listed but is not there", path)
			}
		}
	}
	for path, wrapper := range serviceConfigLockTakers {
		if _, err := os.Stat(repoPath(wrapper)); err != nil {
			t.Errorf("%s is listed with a wrapper that is not there: %v", path, err)
		}
	}
}

// serviceConfigLockBusy and serviceConfigLockLoose are the shell function's
// refusals of a held lock and of a lock file other accounts can open.
func serviceConfigLockBusy(lock string) string {
	return "remote alpha user identity lock: another run of this step, a run of the user identity helper " +
		"(scripts/remote_alpha_user_identity.sh), of the ES upgrade (scripts/remote_alpha_upgrade_es.sh), of the " +
		"service upgrade (scripts/remote_alpha_upgrade_service.sh), of the signing key rotation " +
		"(scripts/remote_alpha_rotate_signing_keys.sh), of the host updates (scripts/remote_alpha_host_updates.sh), " +
		"of the ES config/TLS preparation " +
		"(scripts/remote_alpha_prepare_es_config_tls.sh), of the ARS or EGS hardening " +
		"(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh) or of the recovery " +
		"reissue, or a shell opened at step 6 of the user identity runbook (Network access), holds " + lock +
		"; nothing was changed. Run this again once it has finished (fuser -v " + lock + " lists each process that has it open)\n"
}

func serviceConfigLockLoose(lock string, mode os.FileMode) string {
	return fmt.Sprintf("remote alpha user identity lock: the lock file %[1]s can be opened by other accounts (mode %04[2]o), "+
		"and any of them could hold it and keep this step, the user identity helper, the ES upgrade, the service upgrade, "+
		"the signing key rotation, the host updates, the ES config/TLS preparation, the ARS and EGS hardening and the recovery reissue "+
		"out; nothing was changed. Once none of them runs (fuser -v %[1]s lists each process that has it open), "+
		"remove it and run this again: the next run makes it 0600\n", lock, mode)
}

func serviceConfigLockNotRegular(lock string) string {
	return "remote alpha user identity lock: the lock file " + lock + " is not a regular file owned by this user; nothing was changed\n"
}

// holdServiceConfigLock takes the lock as another tool would, until the test
// releases it.
func holdServiceConfigLock(t *testing.T, lock string, how int) (release func()) {
	t.Helper()
	f, err := os.OpenFile(lock, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return func() { f.Close() }
}

func serviceConfigLockIsHeld(t *testing.T, lock string) bool {
	t.Helper()
	f, err := os.Open(lock)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil && !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal(err)
	}
	return err != nil
}

// serviceConfigLockShell runs body in a shell that has the lock function. A
// function that waits, at a named pipe or for the lock, is killed after a
// minute and so fails its test.
func serviceConfigLockShell(t *testing.T, body string, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, "/bin/bash", append([]string{"-c", "set -euo pipefail\numask 022\nsource " + repoPath(serviceConfigLockDefinitionPath) + "\n" + body, "lock-test"}, args...)...)
	cmd.Dir = t.TempDir()
	cmd.WaitDelay = time.Second
	return cmd
}

const takeServiceConfigLock = `remote_alpha_take_user_identity_lock "$1"`

// TestRemoteAlphaUserIdentityLockIsHeldUntilTheShellEnds: the function makes
// a missing lock file 0600 whatever the umask, leaves the caller's umask as
// it was, and the shell holds the lock until it ends.
func TestRemoteAlphaUserIdentityLockIsHeldUntilTheShellEnds(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "user-identity.lock")
	cmd := serviceConfigLockShell(t, takeServiceConfigLock+` && umask && read -r _ || exit 1`, lock)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, _ := stdout.Read(buf)
	if got := string(buf[:n]); got != "0022\n" {
		t.Errorf("after the lock the shell's umask reads %q, want 0022", got)
	}
	info, err := os.Lstat(lock)
	if err != nil || info.Mode() != 0o600 {
		t.Errorf("lock file %v (%v), want a regular file of mode 0600", info, err)
	}
	if !serviceConfigLockIsHeld(t, lock) {
		t.Error("the lock is free while the shell runs")
	}
	if _, err := stdin.Write([]byte("go\n")); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the shell failed: %v", err)
	}
	if serviceConfigLockIsHeld(t, lock) {
		t.Error("the lock is still held once the shell has ended")
	}
}

// TestRemoteAlphaUserIdentityLockRefusals: the refusals are the other tools'
// (a lock another run holds, exclusive or shared; a link, a folder or a pipe
// in the file's place; each mode bit of the group and of other accounts; an
// ACL entry), and none changes what is there.
func TestRemoteAlphaUserIdentityLockRefusals(t *testing.T) {
	refused := func(t *testing.T, lock, want string) {
		t.Helper()
		before, err := os.Lstat(lock)
		if err != nil {
			t.Fatal(err)
		}
		out, err := serviceConfigLockShell(t, takeServiceConfigLock, lock).CombinedOutput()
		if err == nil || string(out) != want {
			t.Errorf("the function returned %v and said\n%s\nwant\n%s", err, out, want)
		}
		if after, err := os.Lstat(lock); err != nil || after.Mode() != before.Mode() || !os.SameFile(before, after) {
			t.Errorf("the refused lock file changed: %v, was %v (%v)", after, before, err)
		}
	}
	for name, how := range map[string]int{"held exclusive": syscall.LOCK_EX, "held shared": syscall.LOCK_SH} {
		t.Run(name, func(t *testing.T) {
			lock := filepath.Join(t.TempDir(), "user-identity.lock")
			release := holdServiceConfigLock(t, lock, how)
			refused(t, lock, serviceConfigLockBusy(lock))
			release()
			if out, err := serviceConfigLockShell(t, takeServiceConfigLock, lock).CombinedOutput(); err != nil || len(out) != 0 {
				t.Errorf("with the lock free again: %v\n%s", err, out)
			}
		})
	}
	for _, mode := range append(slices.Clone(lockFileModes), 0o601, 0o610) {
		t.Run(fmt.Sprintf("mode %04o", mode), func(t *testing.T) {
			lock := filepath.Join(t.TempDir(), "user-identity.lock")
			if err := os.WriteFile(lock, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(lock, mode); err != nil {
				t.Fatal(err)
			}
			refused(t, lock, serviceConfigLockLoose(lock, mode))
		})
	}
	t.Run("access control list", func(t *testing.T) {
		lock := filepath.Join(t.TempDir(), "user-identity.lock")
		if err := os.WriteFile(lock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if !giveLockFileAReadACL(t, lock) {
			t.Skip("no POSIX ACLs here")
		}
		refused(t, lock, serviceConfigLockLoose(lock, 0o640))
	})
	for name, plant := range map[string]func(lock, target string) error{
		"link to a file": func(lock, target string) error {
			return errors.Join(os.WriteFile(target, nil, 0o600), os.Symlink(target, lock))
		},
		"link to no file": func(lock, target string) error { return os.Symlink(target, lock) },
		"folder":          func(lock, _ string) error { return os.Mkdir(lock, 0o700) },
		"named pipe":      func(lock, _ string) error { return syscall.Mkfifo(lock, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			lock, target := filepath.Join(dir, "user-identity.lock"), filepath.Join(dir, "target")
			if err := plant(lock, target); err != nil {
				t.Fatal(err)
			}
			_, before := os.Lstat(target)
			refused(t, lock, serviceConfigLockNotRegular(lock))
			if _, after := os.Lstat(target); (before == nil) != (after == nil) {
				t.Errorf("the refusal made or removed the link's target: %v, was %v", after, before)
			}
		})
	}
	t.Run("no folder", func(t *testing.T) {
		lock := filepath.Join(t.TempDir(), "missing", "user-identity.lock")
		out, err := serviceConfigLockShell(t, takeServiceConfigLock, lock).CombinedOutput()
		want := "remote alpha user identity lock: cannot open the lock file " + lock + "; nothing was changed\n"
		if err == nil || !strings.HasSuffix(string(out), want) {
			t.Errorf("the function returned %v and said\n%s\nwant\n%s", err, out, want)
		}
	})
}

// TestRemoteAlphaServiceConfigToolsRefuseWhileTheLockIsHeld: each tool takes
// the lock before it reads a config, here one that is not JSON, or makes a
// folder. With the lock free the same run goes on to that config.
func TestRemoteAlphaServiceConfigToolsRefuseWhileTheLockIsHeld(t *testing.T) {
	t.Parallel()
	for _, tool := range serviceConfigLockTools {
		t.Run(tool.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			fakeBin := filepath.Join(dir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatal(err)
			}
			writeExecutable(t, fakeBin, "id", "#!/bin/sh\necho 0\n")
			calls := filepath.Join(dir, "calls.log")
			for _, name := range []string{"systemctl", "getent", "groupadd", "useradd", "chown"} {
				writeExecutable(t, fakeBin, name, "#!/bin/sh\necho "+name+" >> '"+calls+"'\nexit 1\n")
			}
			config := filepath.Join(dir, "service.json")
			if err := os.WriteFile(config, []byte("not JSON\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			lock := serviceConfigLockPath(config)
			run := func(args string) (string, error) {
				t.Helper()
				cmd := exec.Command("/bin/bash", "-c", fmt.Sprintf("set -euo pipefail\nsource %q\n%[2]s_expected_config_path=%[3]q\n%[2]s_expected_user_identity_lock_path=%[4]q\n%[5]s %[6]s\n",
					repoPath(tool.source), tool.prefix, config, lock, tool.main, args))
				cmd.Dir = dir
				cmd.Env = envWithPath(fakeBin,
					"REMOTE_ALPHA_SUMMARY_PATH="+filepath.Join(dir, "summary", "summary.json"),
					"REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(dir, "backup"))
				out, err := cmd.CombinedOutput()
				return string(out), err
			}

			release := holdServiceConfigLock(t, lock, syscall.LOCK_EX)
			if out, err := run(""); err == nil || out != serviceConfigLockBusy(lock) {
				t.Fatalf("with the lock held the tool returned %v and said\n%s\nwant\n%s", err, out, serviceConfigLockBusy(lock))
			}
			for _, path := range []string{calls, filepath.Join(dir, "summary"), filepath.Join(dir, "backup")} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Errorf("the refused run left %s (%v)", path, err)
				}
			}
			if strings.Contains(tool.source, "prepare_es_config_tls") {
				// Check-only changes nothing, so it runs beside another tool.
				if out, err := run("--check-only"); err == nil || !strings.Contains(out, "read or decode ") {
					t.Errorf("check-only with the lock held returned %v and said\n%s", err, out)
				}
			}
			release()
			if out, err := run(""); err == nil || strings.Contains(out, "user identity lock") || !strings.Contains(out, "read or decode ") {
				t.Errorf("with the lock free the tool returned %v and said\n%s\nwant its refusal of the config", err, out)
			}
			if got, err := os.ReadFile(config); err != nil || string(got) != "not JSON\n" {
				t.Errorf("the config changed to %q (%v)", got, err)
			}
		})
	}
}
