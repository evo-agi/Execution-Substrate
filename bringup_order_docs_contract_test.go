package executionsubstrate_test

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const (
	bringUpRunbookPath = ".runbooks/system/Governed Execution ES System Bring-Up.md"
	bringUpScriptPath  = "scripts/01_bringup.sh"
)

// bringUpFullProfileStep is one command line of cmd_up in
// `scripts/01_bringup.sh` that the full profile runs, with the bullet of the
// Bring-Up runbook's full-profile list that says what it does. A line is
// that step when its command is command and its arguments start with args,
// word for word as the script writes them.
type bringUpFullProfileStep struct {
	command string
	args    []string
	bullet  string
}

func (step bringUpFullProfileStep) name() string {
	return strings.Join(append([]string{step.command}, step.args...), " ")
}

// bringUpFullProfileSteps are the steps of `scripts/01_bringup.sh up` in the
// full profile, in the order cmd_up runs them. Each must be in cmd_up once,
// in this order, and the bullets must be listed in the same order. Steps in
// a row share a bullet when that bullet says what each of them does: the
// ARS bullet holds the storage check, which it says runs before any service
// starts, and ARS's readiness and Vault blob checks; the Nomad bullet holds
// the access control and the readiness wait.
var bringUpFullProfileSteps = []bringUpFullProfileStep{
	{"make_bringup_dir", nil, "- makes `BRINGUP_DIR`"},
	{"check_docker_ready", nil, "- verifies Docker readiness"},
	{"ensure_control_plane_image", nil, "- regenerates `.out/Dockerfile`"},
	{"probe_control_plane_host_loopback", nil, "- proves that Docker host networking"},
	{"verify_es_staging_invariant", nil, "- records the ES same-path staging proof"},
	{"verify_ars_storage_for_operator", nil, "- starts ARS,"},
	{"start_managed_service", []string{`"ars"`, `"${SCRIPT_DIR}/02_start_ars.sh"`}, "- starts ARS,"},
	{"wait_for_ars_storage_check", nil, "- starts ARS,"},
	{"wait_for_service_ready", []string{`"artifact-registry"`}, "- starts ARS,"},
	{"check_workload_zone_vault_blob", nil, "- starts ARS,"},
	{"start_managed_service", []string{`"egs"`, `"${SCRIPT_DIR}/03_start_egs.sh"`}, "- starts EGS and AGS"},
	{"wait_for_service_ready", []string{`"execution-governance"`}, "- starts EGS and AGS"},
	{"start_managed_service", []string{`"ags"`, `"${SCRIPT_DIR}/04_start_ags.sh"`}, "- starts EGS and AGS"},
	{"wait_for_service_ready", []string{`"artifact-governance"`}, "- starts EGS and AGS"},
	{"provision_bringup_nomad_acl", nil, "- starts Nomad from `NOMAD_CONFIG`"},
	{"start_managed_service", []string{`"nomad"`, `"${SCRIPT_DIR}/06_start_nomad.sh"`}, "- starts Nomad from `NOMAD_CONFIG`"},
	{"wait_for_nomad_ready", nil, "- starts Nomad from `NOMAD_CONFIG`"},
	{"start_managed_service", []string{`"es"`, `"${SCRIPT_DIR}/05_start_es.sh"`}, "- starts ES and waits"},
	{"wait_for_service_ready", []string{`"execution"`}, "- starts ES and waits"},
	{`"${SCRIPT_DIR}/10_health_check.sh"`, nil, "- runs the unified readiness check once more"},
}

// bringUpFullProfileNotes are the list's bullets that describe no step.
var bringUpFullProfileNotes = []string{
	"- ARS, EGS and AGS read their config file",
	"- before each start of ARS, EGS, AGS and ES, the launcher checks",
}

// The other lines cmd_up may hold, each in exactly one shape. Anything else
// is refused, so a step cannot reach cmd_up without a bullet in the runbook:
// not chained after another command, not hidden in a command substitution,
// a trap or a branch the full profile does not run.
var (
	// bringUpExactLines are whole trimmed lines: the profile switch, which
	// opens a branch the full profile runs, its else and fi, and the traps.
	bringUpProfileIf  = `if [[ "${PROFILE}" == "full" ]]; then`
	bringUpExactLines = []string{bringUpProfileIf, "else", "fi", "trap handle_failure EXIT", "trap - EXIT", "echo"}
	// bringUpSetupCommands may run anywhere, with arguments in the shapes
	// bringUpWord reads; they start nothing.
	bringUpSetupCommands = []string{"require_bringup_common_env", "mkdir", "rm", "echo", "local"}
	// bringUpStepEnv are the only variables a step line may set for its
	// command.
	bringUpStepEnv = []string{"ARS_STORAGE_CHECK_PASSED_FILE", "VERIFY_RUNTIME_CONFIG"}
	// bringUpWord is one word of a command line: an optional NAME= and then
	// bare characters or double-quoted text, whose only expansions are
	// ${NAME} and the two lookups cmd_up uses. There is no ;, &, |, <, >, (,
	// ), backtick, backslash or # outside the quotes, so a word cannot end a
	// command or start another.
	bringUpWord   = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_]*=)?(?:[A-Za-z0-9_./:+,@%-]|"(?:[^"\\` + "`" + `$]|\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$\((?:resolve_value|control_plane_operator_user) [A-Z_]+\))*")*`)
	bringUpAssign = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=`)
)

// bringUpWords splits a trimmed cmd_up line into its words, or reports false
// when the line has a shape bringUpWord does not read.
func bringUpWords(line string) ([]string, bool) {
	var words []string
	for line != "" {
		word := bringUpWord.FindString(line)
		if word == "" {
			return nil, false
		}
		words = append(words, word)
		// bringUpWord takes every character a word may hold, so what
		// follows is a space or a character no word starts with, which the
		// next round refuses.
		line = strings.TrimLeft(line[len(word):], " ")
	}
	return words, true
}

// bringUpOrderProblems checks that the full-profile list of the runbook
// follows cmd_up of the script, step for step.
func bringUpOrderProblems(script, runbook string) []string {
	var problems []string
	const opener = "\ncmd_up() {\n"
	if strings.Count(script, opener) != 1 {
		return []string{bringUpScriptPath + ": want one cmd_up"}
	}
	body := script[strings.Index(script, opener)+len(opener):]
	end := strings.Index(body, "\n}\n")
	if end < 0 {
		return []string{bringUpScriptPath + ": cmd_up does not end"}
	}
	body = body[:end+1]
	seen := make([]int, len(bringUpFullProfileSteps))
	var order []int
	branch := "" // "", "full" (the profile switch's then) or "else"
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if containsString(bringUpExactLines, line) {
			switch {
			case line == bringUpProfileIf && branch != "":
				problems = append(problems, bringUpScriptPath+": cmd_up opens the profile switch inside itself")
			case line == bringUpProfileIf:
				branch = "full"
			case line == "else" && branch != "full":
				problems = append(problems, bringUpScriptPath+": cmd_up has an else outside the profile switch")
			case line == "else":
				branch = "else"
			case line == "fi" && branch == "":
				problems = append(problems, bringUpScriptPath+": cmd_up has a fi outside the profile switch")
			case line == "fi":
				branch = ""
			}
			continue
		}
		words, ok := bringUpWords(line)
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: cmd_up line %q has a shape the check does not read: write one command per line, with no ;, &&, || or |, no comment after it, and no command substitution but resolve_value and control_plane_operator_user", bringUpScriptPath, line))
			continue
		}
		var env []string
		for len(words) > 0 && bringUpAssign.MatchString(words[0]) {
			env = append(env, bringUpAssign.FindStringSubmatch(words[0])[1])
			words = words[1:]
		}
		if len(words) == 0 {
			// A plain assignment to a local variable, as cmd_up sets
			// ars_container_user.
			if len(env) != 1 || env[0] != strings.ToLower(env[0]) {
				problems = append(problems, fmt.Sprintf("%s: cmd_up line %q sets a variable that is not one lower-case local", bringUpScriptPath, line))
			}
			continue
		}
		for _, name := range env {
			if !containsString(bringUpStepEnv, name) {
				problems = append(problems, fmt.Sprintf("%s: cmd_up line %q sets %s for its command; a step line may set only %v", bringUpScriptPath, line, name, bringUpStepEnv))
			}
		}
		step := -1
		for i, candidate := range bringUpFullProfileSteps {
			if words[0] == candidate.command && len(words)-1 >= len(candidate.args) && strings.Join(words[1:1+len(candidate.args)], " ") == strings.Join(candidate.args, " ") {
				step = i
			}
		}
		switch {
		case step >= 0 && branch == "else":
			problems = append(problems, fmt.Sprintf("%s: cmd_up line %q runs a step in the profile switch's else, which the full profile does not run", bringUpScriptPath, line))
		case step >= 0:
			seen[step]++
			order = append(order, step)
		case len(env) == 0 && containsString(bringUpSetupCommands, words[0]):
		default:
			problems = append(problems, fmt.Sprintf("%s: cmd_up line %q is no step of the runbook's full-profile list and no known other line; add it to bringUpFullProfileSteps with the runbook bullet that says what it does, or to bringUpSetupCommands when it starts nothing", bringUpScriptPath, line))
		}
	}
	if branch != "" {
		problems = append(problems, bringUpScriptPath+": cmd_up does not close the profile switch")
	}
	for i, step := range bringUpFullProfileSteps {
		if seen[i] != 1 {
			problems = append(problems, fmt.Sprintf("%s: cmd_up runs %s %d times, want once", bringUpScriptPath, step.name(), seen[i]))
		}
	}
	for i := 1; i < len(order); i++ {
		if order[i] < order[i-1] {
			step := bringUpFullProfileSteps[order[i]]
			problems = append(problems, fmt.Sprintf("%s: cmd_up runs %s earlier than the step before it in the runbook's list", bringUpScriptPath, step.name()))
		}
	}

	const start = "#### Full execution profile\n"
	if strings.Count(runbook, start) != 1 {
		return append(problems, bringUpRunbookPath+": want one full-profile section")
	}
	section := runbook[strings.Index(runbook, start):]
	const listOpener = "What this does:\n\n"
	i := strings.Index(section, listOpener)
	if i < 0 {
		return append(problems, bringUpRunbookPath+": the full-profile section has no \"What this does:\" list")
	}
	list := section[i+len(listOpener):]
	if j := strings.Index(list, "\n\n"); j >= 0 {
		// Markdown keeps a bullet after a blank line in the same list, and
		// renders an item with another marker as a list of its own.
		if next := strings.TrimLeft(list[j:], "\n"); bringUpListItem(next) || strings.HasPrefix(next, " ") || strings.HasPrefix(next, "\t") {
			problems = append(problems, bringUpRunbookPath+": the full-profile list goes on after a blank line; keep its bullets together")
		}
		list = list[:j]
	}
	// Each line of the list is a "- " bullet or a line indented under one;
	// any other line, such as an item with another marker, is refused.
	var bullets []string
	for _, line := range strings.Split(list, "\n") {
		switch {
		case strings.HasPrefix(line, "- "):
			bullets = append(bullets, line)
		case !strings.HasPrefix(line, "  "):
			problems = append(problems, bringUpRunbookPath+": the full-profile list has a line that is neither a \"- \" bullet nor indented under one: "+clipBullet(line))
		}
	}
	// The list must be the step bullets, each once and in order, and the
	// notes, and nothing else.
	var want []string
	for _, step := range bringUpFullProfileSteps {
		if len(want) == 0 || want[len(want)-1] != step.bullet {
			want = append(want, step.bullet)
		}
	}
	var got []string
	for _, bullet := range bullets {
		matched := ""
		for _, prefix := range append(append([]string(nil), want...), bringUpFullProfileNotes...) {
			if strings.HasPrefix(bullet, prefix) {
				matched = prefix
			}
		}
		switch {
		case matched == "":
			problems = append(problems, bringUpRunbookPath+": the full-profile list has a bullet no step or note names: "+clipBullet(bullet))
		case !containsString(bringUpFullProfileNotes, matched):
			got = append(got, matched)
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		problems = append(problems, bringUpRunbookPath+": the full-profile steps are listed as\n  "+strings.Join(got, "\n  ")+"\nwant the order of cmd_up:\n  "+strings.Join(want, "\n  "))
	}
	return problems
}

// bringUpListItem reports whether text starts with a Markdown list item:
// "-", "*" or "+", or one to nine digits and "." or ")", then a space, a tab
// or the end of the line (CommonMark lets an item start on its next line).
func bringUpListItem(text string) bool {
	if len(text) > 0 && strings.ContainsRune("-*+", rune(text[0])) {
		return bringUpListMarkerEnds(text, 1)
	}
	digits := 0
	for digits < len(text) && digits < 10 && text[digits] >= '0' && text[digits] <= '9' {
		digits++
	}
	return digits >= 1 && digits <= 9 && len(text) > digits && (text[digits] == '.' || text[digits] == ')') && bringUpListMarkerEnds(text, digits+1)
}

// bringUpListMarkerEnds reports whether the list marker that ends before
// text[end] is followed by a space, a tab or the end of its line.
func bringUpListMarkerEnds(text string, end int) bool {
	return end == len(text) || text[end] == ' ' || text[end] == '\t' || text[end] == '\n'
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

func clipBullet(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

func TestBringUpRunbookListsTheFullProfileInTheScriptsOrder(t *testing.T) {
	for _, problem := range bringUpOrderProblems(mustRead(t, bringUpScriptPath), mustRead(t, bringUpRunbookPath)) {
		t.Error(problem)
	}
}

// TestBringUpDocsSayWhenItsNomadAnswers: es/app's tests hold what the
// sentences say (bringup_nomad_provisioning_test.go).
func TestBringUpDocsSayWhenItsNomadAnswers(t *testing.T) {
	assertContainsAll(t, "bring-up's own Nomad", compactText(mustRead(t, ".docs/system_overview/configuration.md")),
		"full-profile `scripts/01_bringup.sh up` starts its Nomad twice.",
		"one more config file, which comes last, switches TLS on for HTTP and RPC, sets `verify_https_client = true` and names a CA that bring-up makes for that start alone.",
		"So Nomad answers only a client with a certificate from that CA, and bring-up has the only one, in `nomad-provisioning` under `BRINGUP_DIR` (owner only).",
		"`NOMAD_CONFIG` must not name `rpc_upgrade_mode`, which no later file can switch off, and must not write a character by its number, such as `\\x5f` for `_`.",
		"When another Nomad already runs at `NOMAD_ADDR`, bring-up stops and leaves that one as it is.",
		"When the tokens are in place, bring-up stops the Nomad it started, removes the folder and starts Nomad from `NOMAD_CONFIG` as it is.",
		"When provisioning fails, it stops Nomad and does not start it again.",
		"`scripts/06_start_nomad.sh` run by hand does neither: it starts Nomad from `NOMAD_CONFIG` as it is and provisions nothing.",
	)
	assertContainsAll(t, "the full profile's Nomad", compactText(mustRead(t, bringUpRunbookPath)),
		"In the first start Nomad answers only bring-up, which provisions its access control and so writes the token file ES reads (`nomad.token_file`); then bring-up stops it and starts it for its clients.",
		"- makes `BRINGUP_DIR`, where it keeps its own state, for you only: mode 0700 and no access control list, also when the folder exists. It refuses a folder of another user, also when you are root. A folder that you name there must hold nothing else and be an absolute path that only you and root can write or replace ([configuration.md](../../.docs/system_overview/configuration.md), \"Paths a service trusts\"); the refusal begins with `Bring-up start refused:`. The default is `.tmp/bringup` in this repository",
	)
}

// TestBringUpOrderCheckRefusesEachDrift moves one step at a time, in the
// script or in the runbook, and wants the check to refuse each move.
func TestBringUpOrderCheckRefusesEachDrift(t *testing.T) {
	script := mustRead(t, bringUpScriptPath)
	runbook := mustRead(t, bringUpRunbookPath)
	if problems := bringUpOrderProblems(script, runbook); len(problems) != 0 {
		t.Fatalf("the repository does not pass the check: %v", problems)
	}
	lineOf := func(text, prefix string) string {
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, prefix) {
				return line + "\n"
			}
		}
		t.Fatalf("no line starts with %q", prefix)
		return ""
	}
	swapLines := func(text, a, b string) string {
		if strings.Count(text, a) != 1 || strings.Count(text, b) != 1 {
			t.Fatalf("want each line once: %q %q", a, b)
		}
		const mark = "\x00swap\x00"
		text = strings.Replace(text, a, mark, 1)
		text = strings.Replace(text, b, a, 1)
		return strings.Replace(text, mark, b, 1)
	}
	insertBefore := func(text, anchor, insert string) string {
		if strings.Count(text, anchor) != 1 {
			t.Fatalf("want %q once", anchor)
		}
		return strings.Replace(text, anchor, insert+anchor, 1)
	}
	moveLine := func(text, prefix, after string) string {
		line := lineOf(text, prefix)
		text = strings.Replace(text, line, "", 1)
		if strings.Count(text, after) != 1 {
			t.Fatalf("want %q once", after)
		}
		return strings.Replace(text, after, after+line, 1)
	}
	nomadStart := "    start_managed_service \"nomad\" \"${SCRIPT_DIR}/06_start_nomad.sh\"\n"
	esStart := "  start_managed_service \"es\" \"${SCRIPT_DIR}/05_start_es.sh\"\n"
	nomadBullet := lineOf(runbook, "- starts Nomad from `NOMAD_CONFIG`")
	esBullet := lineOf(runbook, "- starts ES and waits")
	dockerBullet := lineOf(runbook, "- verifies Docker readiness")
	proofBullet := lineOf(runbook, "- records the ES same-path staging proof")
	for _, test := range []struct {
		name            string
		script, runbook string
		want            string
	}{
		{"script starts ES before Nomad", strings.Replace(strings.Replace(script, nomadStart, "", 1), esStart, esStart+nomadStart, 1), runbook, "earlier than the step before it"},
		{"script checks Docker after the image", swapLines(script, "  check_docker_ready\n", "  ensure_control_plane_image \"${LOGS_DIR}/control-plane-image-build.log\"\n"), runbook, "earlier than the step before it"},
		{"script drops the staging proof", strings.Replace(script, "  verify_es_staging_invariant \"${ES_CONFIG}\"\n", "", 1), runbook, "0 times, want once"},
		{"script adds a launcher step", strings.Replace(script, esStart, esStart+"  start_managed_service \"cgs\" \"${SCRIPT_DIR}/07_start_cgs.sh\"\n", 1), runbook, "no known other line"},
		{"script adds a check step", strings.Replace(script, esStart, esStart+"  verify_cgs_storage \"${CGS_CONFIG}\"\n", 1), runbook, "no known other line"},
		{"script calls the health check twice", strings.Replace(script, "  VERIFY_RUNTIME_CONFIG=1 \"${SCRIPT_DIR}/10_health_check.sh\"\n", "  VERIFY_RUNTIME_CONFIG=1 \"${SCRIPT_DIR}/10_health_check.sh\"\n  VERIFY_RUNTIME_CONFIG=1 \"${SCRIPT_DIR}/10_health_check.sh\"\n", 1), runbook, "2 times, want once"},
		{"runbook lists ES before Nomad, as before", script, swapLines(runbook, nomadBullet, esBullet), "the full-profile steps are listed as"},
		{"runbook checks Docker last", script, strings.Replace(strings.Replace(runbook, dockerBullet, "", 1), esBullet, esBullet+dockerBullet, 1), "the full-profile steps are listed as"},
		{"runbook records the proof after ES", script, strings.Replace(strings.Replace(runbook, proofBullet, "", 1), esBullet, esBullet+proofBullet, 1), "the full-profile steps are listed as"},
		{"runbook drops the Docker bullet", script, strings.Replace(runbook, dockerBullet, "", 1), "the full-profile steps are listed as"},
		{"runbook adds an unknown step", script, strings.Replace(runbook, esBullet, esBullet+"- starts CGS\n", 1), "a bullet no step or note names"},
		{"runbook lists a step twice", script, strings.Replace(runbook, esBullet, esBullet+esBullet, 1), "the full-profile steps are listed as"},
		// The shapes check 01 of PR #159 found the old prefix check
		// accepted (G1 to G12 and H1a there), and the others the shape
		// rules refuse.
		{"G1: a new step whose name starts with fi", insertBefore(script, esStart, "  firewall_check_es_host \"${ES_CONFIG}\"\n"), runbook, "is no step of the runbook's full-profile list"},
		{"G1: a new step whose name starts with echo", insertBefore(script, esStart, "  echo_and_start_cgs\n"), runbook, "is no step of the runbook's full-profile list"},
		{"G1: a new step whose name starts with else", insertBefore(script, esStart, "  elsewhere_start_cgs\n"), runbook, "is no step of the runbook's full-profile list"},
		{"G2b: a new command chained before a step with &&", strings.Replace(script, "  probe_control_plane_host_loopback\n", "  verify_cgs_storage \"${CGS_CONFIG}\" && probe_control_plane_host_loopback\n", 1), runbook, "has a shape the check does not read"},
		{"a step chained after a known step with ;", strings.Replace(script, "  check_docker_ready\n", "  check_docker_ready; start_managed_service \"cgs\" \"${SCRIPT_DIR}/07_start_cgs.sh\"\n", 1), runbook, "has a shape the check does not read"},
		{"G3: a step chained after mkdir with &&", insertBefore(script, esStart, "  mkdir -p \"${BRINGUP_DIR}/cgs\" && start_managed_service \"cgs\" \"${SCRIPT_DIR}/07_start_cgs.sh\"\n"), runbook, "has a shape the check does not read"},
		{"G4: a step chained after echo with ;", insertBefore(script, esStart, "  echo \"starting cgs\"; start_managed_service \"cgs\" \"${SCRIPT_DIR}/07_start_cgs.sh\"\n"), runbook, "has a shape the check does not read"},
		{"a step after ||", insertBefore(script, esStart, "  rm -f \"${PIDS_DIR}/cgs.pid\" || start_managed_service \"cgs\" \"${SCRIPT_DIR}/07_start_cgs.sh\"\n"), runbook, "has a shape the check does not read"},
		{"a step piped from echo", insertBefore(script, esStart, "  echo cgs | start_managed_service \"cgs\" \"${SCRIPT_DIR}/07_start_cgs.sh\"\n"), runbook, "has a shape the check does not read"},
		{"a step in the background", insertBefore(script, esStart, "  start_managed_service \"cgs\" \"${SCRIPT_DIR}/07_start_cgs.sh\" &\n"), runbook, "has a shape the check does not read"},
		{"a step in a command substitution", insertBefore(script, esStart, "  echo \"$(start_managed_service \"cgs\" \"${SCRIPT_DIR}/07_start_cgs.sh\")\"\n"), runbook, "has a shape the check does not read"},
		{"a step in backticks", insertBefore(script, esStart, "  echo \"`start_managed_service cgs`\"\n"), runbook, "has a shape the check does not read"},
		{"a step in a trap", insertBefore(script, esStart, "  trap \"start_managed_service cgs\" RETURN\n"), runbook, "is no step of the runbook's full-profile list"},
		{"a comment after a step", strings.Replace(script, "  check_docker_ready\n", "  check_docker_ready # Docker first\n", 1), runbook, "has a shape the check does not read"},
		{"G5: the Vault blob check after ES", moveLine(script, "  check_workload_zone_vault_blob ", esStart), runbook, "check_workload_zone_vault_blob earlier than the step before it"},
		{"G6: the Nomad wait after ES", moveLine(script, "    wait_for_nomad_ready ", esStart), runbook, "earlier than the step before it"},
		{"G8b: a step commented out", strings.Replace(script, "  probe_control_plane_host_loopback\n", "  # probe_control_plane_host_loopback\n", 1), runbook, "probe_control_plane_host_loopback 0 times, want once"},
		{"G12: a step line that sets another variable", insertBefore(script, esStart, "  CGS_MODE=1 start_managed_service \"cgs\" \"${SCRIPT_DIR}/07_start_cgs.sh\"\n"), runbook, "sets CGS_MODE for its command"},
		{"a known step that sets another variable", strings.Replace(script, "  check_docker_ready\n", "  DOCKER_HOST=x check_docker_ready\n", 1), runbook, "sets DOCKER_HOST for its command"},
		{"a step in the prepare-only branch", strings.Replace(script, "    echo \"prepare-ready: true (prepare-only profile; submit readiness is intentionally skipped)\"\n", "    echo \"prepare-ready: true (prepare-only profile; submit readiness is intentionally skipped)\"\n    start_managed_service \"nomad\" \"${SCRIPT_DIR}/06_start_nomad.sh\"\n", 1), runbook, "runs a step in the profile switch's else"},
		{"an else outside the profile switch", insertBefore(script, esStart, "  else\n"), runbook, "an else outside the profile switch"},
		{"an unclosed profile switch", insertBefore(script, esStart, "  if [[ \"${PROFILE}\" == \"full\" ]]; then\n"), runbook, "opens the profile switch inside itself"},
		{"another if", insertBefore(script, esStart, "  if true; then\n  fi\n"), runbook, "has a shape the check does not read"},
		{"an upper-case plain assignment", insertBefore(script, esStart, "  ES_CONFIG=\"${BRINGUP_DIR}/es.json\"\n"), runbook, "is not one lower-case local"},
		{"a setup command after a step's variable", insertBefore(script, esStart, "  VERIFY_RUNTIME_CONFIG=1 echo hi\n"), runbook, "is no step of the runbook's full-profile list"},
		{"a profile switch that does not close", strings.Replace(script, "    echo \"  scripts/30_prepare.sh   # after exporting PREPARE_JSON and the usual TLS/URL env\"\n  fi\n", "    echo \"  scripts/30_prepare.sh   # after exporting PREPARE_JSON and the usual TLS/URL env\"\n", 1), runbook, "does not close the profile switch"},
		{"a word that runs into a semicolon", insertBefore(script, esStart, "  echo hi;\n"), runbook, "has a shape the check does not read"},
		{"H1a: the note bullet with other text before it", script, strings.Replace(runbook, "- ARS, EGS and AGS read their config file", "- Files - ARS, EGS and AGS read their config file", 1), "a bullet no step or note names"},
		{"runbook adds a bullet after a blank line", script, strings.Replace(runbook, "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\nNote:", "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\n- starts CGS and waits for it\n\nNote:", 1), "goes on after a blank line"},
		{"runbook adds a '*' bullet inside the list", script, strings.Replace(runbook, "- verifies Docker readiness (`docker info`)\n", "- verifies Docker readiness (`docker info`)\n* starts CGS and waits for it\n", 1), "neither a \"- \" bullet nor indented under one"},
		{"runbook adds a '+' bullet inside the list", script, strings.Replace(runbook, "- verifies Docker readiness (`docker info`)\n", "- verifies Docker readiness (`docker info`)\n+ starts CGS and waits for it\n", 1), "neither a \"- \" bullet nor indented under one"},
		{"runbook adds a numbered item inside the list", script, strings.Replace(runbook, "- verifies Docker readiness (`docker info`)\n", "- verifies Docker readiness (`docker info`)\n1. starts CGS and waits for it\n", 1), "neither a \"- \" bullet nor indented under one"},
		{"runbook adds a '*' bullet after a blank line", script, strings.Replace(runbook, "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\nNote:", "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\n* starts CGS and waits for it\n\nNote:", 1), "goes on after a blank line"},
		{"runbook adds a numbered item after a blank line", script, strings.Replace(runbook, "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\nNote:", "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\n10) starts CGS and waits for it\n\nNote:", 1), "goes on after a blank line"},
		{"runbook adds a '+' bullet after a blank line", script, strings.Replace(runbook, "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\nNote:", "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\n+ starts CGS and waits for it\n\nNote:", 1), "goes on after a blank line"},
		{"runbook adds a '1.' item after a blank line", script, strings.Replace(runbook, "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\nNote:", "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\n1. starts CGS and waits for it\n\nNote:", 1), "goes on after a blank line"},
		{"runbook adds a '-' and a tab after a blank line", script, strings.Replace(runbook, "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\nNote:", "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\n-\tstarts CGS and waits for it\n\nNote:", 1), "goes on after a blank line"},
		{"runbook adds an item that starts on its next line after a blank line", script, strings.Replace(runbook, "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\nNote:", "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\n-\n  starts CGS and waits for it\n\nNote:", 1), "goes on after a blank line"},
		{"runbook adds a tab-indented line after a blank line", script, strings.Replace(runbook, "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\nNote:", "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\n\tstarts CGS and waits for it\n\nNote:", 1), "goes on after a blank line"},
		{"runbook adds a space-indented line after a blank line", script, strings.Replace(runbook, "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\nNote:", "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\n   starts CGS and waits for it\n\nNote:", 1), "goes on after a blank line"},
		{"runbook ends with an empty item after a blank line", script, runbook[:strings.Index(runbook, "submit-ready\n\nNote:")+len("submit-ready\n")] + "\n-", "goes on after a blank line"},
		{"runbook adds a '1.' and a tab after a blank line", script, strings.Replace(runbook, "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\nNote:", "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\n1.\tstarts CGS and waits for it\n\nNote:", 1), "goes on after a blank line"},
		{"runbook adds a numbered item that starts on its next line after a blank line", script, strings.Replace(runbook, "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\nNote:", "- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready\n\n1)\n   starts CGS and waits for it\n\nNote:", 1), "goes on after a blank line"},
		{"runbook ends with an empty numbered item after a blank line", script, runbook[:strings.Index(runbook, "submit-ready\n\nNote:")+len("submit-ready\n")] + "\n1.", "goes on after a blank line"},
		{"runbook adds a '*' item one space in, inside the list", script, strings.Replace(runbook, "- verifies Docker readiness (`docker info`)\n", "- verifies Docker readiness (`docker info`)\n * starts CGS and waits for it\n", 1), "neither a \"- \" bullet nor indented under one"},
		{"a fi outside the profile switch", insertBefore(script, esStart, "  fi\n"), runbook, "a fi outside the profile switch"},
		{"a second cmd_up", script + "\ncmd_up() {\n  check_docker_ready\n}\n", runbook, "want one cmd_up"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.script == script && test.runbook == runbook {
				t.Fatal("the change did not apply")
			}
			problems := bringUpOrderProblems(test.script, test.runbook)
			if len(problems) == 0 {
				t.Fatal("the check accepts the change")
			}
			if !strings.Contains(strings.Join(problems, "\n"), test.want) {
				t.Fatalf("the check refuses the change for another reason; want %q in %v", test.want, problems)
			}
		})
	}
}

const (
	controlPlaneDockerfileGeneratorPath = "scripts/generate_control_plane_dockerfile.sh"
	configurationDocPath                = ".docs/system_overview/configuration.md"
)

// imageBundleSentences are the places that list what the shared service
// image bundles: the path, and the words just before and just after the
// list.
var imageBundleSentences = []struct{ path, opener, closer string }{
	{bringUpRunbookPath, "that image currently bundles ", " even though"},
	{configurationDocPath, "(currently bundling ", ")"},
}

// imageBundleProblems checks that each sentence of imageBundleSentences
// names every binary the shared service image bundles, the list
// `service_bins` of the Dockerfile generator, each once and nothing else.
func imageBundleProblems(generator string, docs map[string]string) []string {
	const binsOpener = "\nservice_bins=(\n"
	if strings.Count(generator, binsOpener) != 1 {
		return []string{controlPlaneDockerfileGeneratorPath + ": want one service_bins list"}
	}
	bins := generator[strings.Index(generator, binsOpener)+len(binsOpener):]
	end := strings.Index(bins, "\n)\n")
	if end < 0 {
		return []string{controlPlaneDockerfileGeneratorPath + ": service_bins does not end"}
	}
	var want []string
	for _, line := range strings.Split(bins[:end], "\n") {
		if line = strings.TrimSpace(line); line != "" {
			want = append(want, line)
		}
	}
	sort.Strings(want)
	var problems []string
	for _, sentence := range imageBundleSentences {
		doc := docs[sentence.path]
		if strings.Count(doc, sentence.opener) != 1 {
			problems = append(problems, fmt.Sprintf("%s: want one %q, the list of what the shared service image bundles", sentence.path, sentence.opener))
			continue
		}
		named := doc[strings.Index(doc, sentence.opener)+len(sentence.opener):]
		end := strings.Index(named, sentence.closer)
		if end < 0 || strings.Contains(named[:end], "\n") {
			problems = append(problems, fmt.Sprintf("%s: the list after %q does not end in %q on its line", sentence.path, sentence.opener, sentence.closer))
			continue
		}
		var got []string
		for i, part := range strings.Split(named[:end], "`") {
			if i%2 == 1 {
				got = append(got, part)
			}
		}
		// The list is "`a`, `b`, ..., and `z`" and nothing else, so no
		// binary hides outside the backticks.
		if len(got) < 2 || named[:end] != "`"+strings.Join(got[:len(got)-1], "`, `")+"`, and `"+got[len(got)-1]+"`" {
			problems = append(problems, fmt.Sprintf("%s: the list after %q is not written as \"`a`, `b`, ..., and `z`\": %q", sentence.path, sentence.opener, named[:end]))
			continue
		}
		sort.Strings(got)
		if strings.Join(got, " ") != strings.Join(want, " ") {
			problems = append(problems, fmt.Sprintf("%s: says the shared service image bundles %v; %s service_bins builds %v", sentence.path, got, controlPlaneDockerfileGeneratorPath, want))
		}
	}
	return problems
}

func TestDocsNameEveryBinaryTheServiceImageBundles(t *testing.T) {
	generator := mustRead(t, controlPlaneDockerfileGeneratorPath)
	docs := map[string]string{}
	for _, sentence := range imageBundleSentences {
		docs[sentence.path] = mustRead(t, sentence.path)
	}
	for _, problem := range imageBundleProblems(generator, docs) {
		t.Error(problem)
	}
	with := func(path, old, new string) map[string]string {
		changed := map[string]string{}
		for p, text := range docs {
			changed[p] = text
		}
		if strings.Count(changed[path], old) != 1 {
			t.Fatalf("%s: want %q once", path, old)
		}
		changed[path] = strings.Replace(changed[path], old, new, 1)
		return changed
	}
	const list = "`es`, `es-runtime-support`, and `cgs`"
	for _, test := range []struct {
		name      string
		generator string
		docs      map[string]string
	}{
		{"configuration leaves out es-runtime-support, as before", generator, with(configurationDocPath, "(currently bundling `ars`, `ags`, `egs`, "+list+")", "(currently bundling `ars`, `ags`, `egs`, `es`, and `cgs`)")},
		{"runbook leaves out es-runtime-support", generator, with(bringUpRunbookPath, "bundles `ars`, `ags`, `egs`, "+list, "bundles `ars`, `ags`, `egs`, `es`, and `cgs`")},
		{"runbook names a binary twice", generator, with(bringUpRunbookPath, "bundles `ars`, `ags`, `egs`, "+list, "bundles `ars`, `ags`, `egs`, `es`, "+list)},
		{"configuration drops its list", generator, with(configurationDocPath, "(currently bundling ", "(currently with ")},
		{"runbook names a binary outside the backticks", generator, with(bringUpRunbookPath, "bundles `ars`, `ags`, `egs`, "+list+" even though", "bundles `ars`, `ags`, `egs`, "+list+" and busybox even though")},
		{"configuration names a binary outside the backticks", generator, with(configurationDocPath, "(currently bundling `ars`, `ags`, `egs`, "+list+")", "(currently bundling `ars`, `ags`, `egs`, `es`, `es-runtime-support`, `cgs` and an SSH server)")},
		{"configuration lists one binary only", generator, with(configurationDocPath, "(currently bundling `ars`, `ags`, `egs`, "+list+")", "(currently bundling `ars`)")},
		{"generator adds a binary", strings.Replace(generator, "  es-runtime-support\n", "  es-runtime-support\n  ars-sync\n", 1), docs},
		{"generator drops cgs", strings.Replace(generator, "  es-runtime-support\n  cgs\n", "  es-runtime-support\n", 1), docs},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.generator == generator && fmt.Sprint(test.docs) == fmt.Sprint(docs) {
				t.Fatal("the change did not apply")
			}
			if len(imageBundleProblems(test.generator, test.docs)) == 0 {
				t.Fatal("the check accepts the change")
			}
		})
	}
}
