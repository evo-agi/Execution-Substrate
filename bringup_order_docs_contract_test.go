package executionsubstrate_test

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

const (
	bringUpRunbookPath = ".runbooks/system/Governed Execution ES System Bring-Up.md"
	bringUpScriptPath  = "scripts/01_bringup.sh"
)

// bringUpFullProfileSteps pairs each step of `scripts/01_bringup.sh up` in
// the full profile, as cmd_up calls it, with the bullet of the Bring-Up
// runbook's full-profile list that says what it does. The calls must come in
// this order in cmd_up, each once, and the bullets in the same order. Two
// calls may share a bullet: the ARS bullet also holds the storage check,
// which it says runs before any service starts.
var bringUpFullProfileSteps = []struct{ call, bullet string }{
	{"check_docker_ready\n", "- verifies Docker readiness"},
	{"ensure_control_plane_image ", "- regenerates `.out/Dockerfile`"},
	{"probe_control_plane_host_loopback\n", "- proves that Docker host networking"},
	{"verify_es_staging_invariant ", "- records the ES same-path staging proof"},
	{"verify_ars_storage_for_operator ", "- starts ARS,"},
	{`"${SCRIPT_DIR}/02_start_ars.sh"`, "- starts ARS,"},
	{`"${SCRIPT_DIR}/03_start_egs.sh"`, "- starts EGS and AGS"},
	{`"${SCRIPT_DIR}/04_start_ags.sh"`, "- starts EGS and AGS"},
	{`"${SCRIPT_DIR}/06_start_nomad.sh"`, "- starts Nomad from `NOMAD_CONFIG`"},
	{"provision_bringup_nomad_acl\n", "- starts Nomad from `NOMAD_CONFIG`"},
	{`"${SCRIPT_DIR}/05_start_es.sh"`, "- starts ES and waits"},
	{`"${SCRIPT_DIR}/10_health_check.sh"`, "- runs the unified readiness check once more"},
}

// bringUpFullProfileNotes are the list's bullets that describe no step.
var bringUpFullProfileNotes = []string{
	"- ARS, EGS and AGS read their config file",
}

// bringUpNonStepLines start the lines of cmd_up that are no step of their
// own: setup, the waits and checks that a step's bullet already names, the
// profile switch and the output. Every other line of cmd_up must hold a step
// call, so a new step cannot reach cmd_up without a bullet in the runbook.
var bringUpNonStepLines = []string{
	"require_bringup_common_env ",
	"trap ",
	"local ",
	"ars_container_user=",
	"mkdir -p ",
	"rm -f ",
	"wait_for_ars_storage_check ",
	"wait_for_service_ready ",
	"check_workload_zone_vault_blob ",
	"wait_for_nomad_ready ",
	"if [[ \"${PROFILE}\" == \"full\" ]]; then",
	"else",
	"fi",
	"echo",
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
	last := -1
	for _, step := range bringUpFullProfileSteps {
		if n := strings.Count(body, step.call); n != 1 {
			problems = append(problems, fmt.Sprintf("%s: cmd_up names %q %d times, want once", bringUpScriptPath, step.call, n))
			continue
		}
		at := strings.Index(body, step.call)
		if at < last {
			problems = append(problems, fmt.Sprintf("%s: cmd_up calls %q earlier than the step before it in the runbook's list", bringUpScriptPath, step.call))
		}
		last = at
	}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		known := false
		for _, step := range bringUpFullProfileSteps {
			known = known || strings.Contains(line+"\n", step.call)
		}
		for _, prefix := range bringUpNonStepLines {
			known = known || strings.HasPrefix(line, prefix)
		}
		if !known {
			problems = append(problems, fmt.Sprintf("%s: cmd_up line %q is no step of the runbook's full-profile list and no known other line; add it to bringUpFullProfileSteps with the runbook bullet that says what it does, or to bringUpNonStepLines", bringUpScriptPath, line))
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
		list = list[:j]
	}
	var bullets []string
	for _, line := range strings.Split(list, "\n") {
		if strings.HasPrefix(line, "- ") {
			bullets = append(bullets, line)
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
