package executionsubstrate_test

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The supported Nomad configuration keeps a finished job for
// job_gc_threshold, and the docs rest on that value: section 5 of the
// lifecycle contracts says how long a caller's env and argv stay in Nomad,
// and so why neither may carry a secret; section 17 of the submit and
// recovery document makes the value the floor of the reliable-submit
// retention window; configuration.md lists it. The setup script and the
// example configuration set it once, in their server block, and set no
// other garbage-collection threshold, so that no other threshold (such as
// an evaluation threshold) moves the floor. A change of the value in one
// place fails this test until every place agrees.

const (
	nomadJobGCSetupPath     = "scripts/70_linux_setup.sh"
	nomadJobGCExamplePath   = ".examples/config/nomad.hcl"
	nomadJobGCContractsPath = ".docs/execution_lifecycle/contracts.md"
	nomadJobGCConfigDoc     = ".docs/system_overview/configuration.md"
)

// nomadJobGCFiles are the only files outside tests that may name
// job_gc_threshold. A new mention gets its check here first.
var nomadJobGCFiles = []string{
	nomadJobGCSetupPath,
	nomadJobGCExamplePath,
	nomadJobGCContractsPath,
	submitRecoveryDoc,
	nomadJobGCConfigDoc,
}

// nomadGCThresholdSetting matches a Nomad setting whose name ends in
// _gc_threshold and that starts its line, in any letter case and with or
// without double quotes around the name, as Nomad reads its keys; a # or
// // comment does not match. A /* */ comment would hide a line from Nomad
// but not from this match, so nomadJobGCHours refuses one. This is a text
// match and best-effort: it does not see a setting after another key or
// after a block's opening brace on the same line, such as
// `bootstrap_expect = 1  eval_gc_threshold = "1h"`. The check that sees
// every shape is TestRealNomadKeepsFinishedJobsForTheSupportedThreshold in
// es/app, which starts a real Nomad from each whole configuration.
var nomadGCThresholdSetting = regexp.MustCompile(`(?mi)^[ \t]*"?([a-z_]*_gc_threshold)"?[ \t]*=[ \t]*(.*?)[ \t]*$`)

// nomadServerOpening matches the start of a server block in the shapes
// Nomad reads (probed in check 02 of PR #154 and its repair): in any
// letter case, the name quoted or not, with or without =, with blanks or
// line ends before the brace or none, at the start of the text or after a
// blank, a closing brace or a comma, such as `acl { enabled = true }server {`.
// Nomad merges every server block, and a later one wins, so a second one
// could set another threshold that no line-start match sees. Best-effort
// too: it also matches inside a comment, which only refuses more.
var nomadServerOpening = regexp.MustCompile(`(?i)(?:^|[\s},])"?server"?\s*=?\s*\{`)

// nomadSetupConfigOpener and nomadSetupConfigCloser bound the Nomad
// configuration that the setup script writes, a heredoc.
const (
	nomadSetupConfigOpener = "config=\"$(cat <<EOF\n"
	nomadSetupConfigCloser = "\nEOF\n"
)

// nomadSetupConfig returns the Nomad configuration in the setup script, or
// "" when there is not exactly one.
func nomadSetupConfig(script string) string {
	if strings.Count(script, nomadSetupConfigOpener) != 1 {
		return ""
	}
	text := script[strings.Index(script, nomadSetupConfigOpener)+len(nomadSetupConfigOpener):]
	end := strings.Index(text, nomadSetupConfigCloser)
	if end < 0 {
		return ""
	}
	return text[:end+1]
}

// nomadJobGCValue is the only value form the docs can name: whole hours.
var nomadJobGCValue = regexp.MustCompile(`^"([1-9][0-9]*)h"$`)

type nomadJobGCInputs struct {
	// files holds the content of each of nomadJobGCFiles.
	files map[string]string
	// mentions are the files outside tests that name job_gc_threshold.
	mentions []string
	// retentionDaysCode are the Go files outside tests that name
	// retention_days.
	retentionDaysCode []string
}

// nomadServerBlock returns the top-level server block of a Nomad
// configuration that opens with a line "server {", or "" when there is not
// exactly one such line (nomadServerOpening counts the other shapes).
func nomadServerBlock(text string) string {
	const opener = "\nserver {\n"
	if strings.Count(text, opener) != 1 {
		return ""
	}
	block := text[strings.Index(text, opener)+1:]
	end := strings.Index(block, "\n}\n")
	if end < 0 {
		return ""
	}
	return block[:end+3]
}

// nomadJobGCHours returns the hours a Nomad configuration keeps a finished
// job for, or a problem.
func nomadJobGCHours(path, text string) (string, string) {
	if text == "" {
		return "", path + ": want one Nomad configuration"
	}
	if strings.Contains(text, "/*") || strings.Contains(text, "*/") {
		return "", path + ": the Nomad configuration holds a /* */ comment, which hides a line from Nomad but not from this check; write # comments"
	}
	if n := len(nomadServerOpening.FindAllStringIndex(text, -1)); n != 1 {
		return "", path + ": want one server block, not " + strconv.Itoa(n) + ": Nomad merges every server block, and a later one wins"
	}
	settings := nomadGCThresholdSetting.FindAllStringSubmatch(text, -1)
	if len(settings) != 1 || settings[0][1] != "job_gc_threshold" {
		return "", path + ": want exactly one garbage-collection threshold, job_gc_threshold in lower case, and no other in any letter case (an evaluation threshold would move the retention floor)"
	}
	if !nomadGCThresholdSetting.MatchString(nomadServerBlock(text)) {
		return "", path + ": job_gc_threshold must stand in the one server block"
	}
	value := nomadJobGCValue.FindStringSubmatch(settings[0][2])
	if value == nil {
		return "", path + ": job_gc_threshold must be whole hours, such as \"24h\", which the docs name"
	}
	return value[1], ""
}

// nomadJobGCProblems checks that the setup, the example configuration and
// the docs name the same job_gc_threshold.
func nomadJobGCProblems(in nomadJobGCInputs) []string {
	var problems []string
	hours, problem := nomadJobGCHours(nomadJobGCSetupPath, nomadSetupConfig(in.files[nomadJobGCSetupPath]))
	if problem != "" {
		return []string{problem}
	}
	exampleHours, problem := nomadJobGCHours(nomadJobGCExamplePath, in.files[nomadJobGCExamplePath])
	if problem != "" {
		return []string{problem}
	}
	if exampleHours != hours {
		problems = append(problems, nomadJobGCExamplePath+": job_gc_threshold is "+exampleHours+"h, the setup's is "+hours+"h")
	}

	// The comment and the setting, whole, in both configurations.
	comment := "  # Nomad keeps a finished job for " + hours + " hours (its default is 4): status and\n" +
		"  # cancel answer from the job, and the reliable-submit retention window must\n" +
		"  # be longer. The job holds the caller's env and argv, so neither may carry\n" +
		"  # a secret (.docs/execution_lifecycle/contracts.md section 5).\n" +
		"  job_gc_threshold = \"" + hours + "h\"\n"
	// Once in the file and once in the Nomad configuration it holds, so the
	// copy is the one Nomad reads.
	for _, config := range []struct{ path, text string }{
		{nomadJobGCSetupPath, nomadSetupConfig(in.files[nomadJobGCSetupPath])},
		{nomadJobGCExamplePath, in.files[nomadJobGCExamplePath]},
	} {
		if strings.Count(in.files[config.path], comment) != 1 || strings.Count(config.text, comment) != 1 {
			problems = append(problems, config.path+": want once the comment and setting, in its Nomad configuration\n"+comment)
		}
	}

	section := func(path, start, end string) string {
		text := in.files[path]
		i := strings.Index(text, start)
		if i < 0 {
			return ""
		}
		text = text[i:]
		if j := strings.Index(text, end); j >= 0 {
			text = text[:j]
		}
		return strings.Join(strings.Fields(text), " ")
	}
	for _, want := range []struct {
		path, start, end string
		sentences        []string
	}{
		// Each bullet whole, so no clause of it can change alone.
		{nomadJobGCContractsPath, "## 5. Prepare contract", "## 5A.", []string{
			"- Every `invocation.env` key and value and every `invocation.argv` element goes into the job that `:submit` registers with Nomad. " +
				"Nomad keeps that job, and shows it to every Nomad token that may read ES's jobs, until it collects the job: in the supported Nomad configuration, at least " + hours + " hours after the job ends (`job_gc_threshold`, [configuration](../system_overview/configuration.md#nomad-requirements)). " +
				"Nomad's data directory on the host can keep them longer, in its Raft log and snapshots, which Nomad trims by count, not by age. " +
				"So a secret never goes in `env` or `argv`: the workload reads it from Vault with its own identity (section 14). - ",
		}},
		{submitRecoveryDoc, "## 17. Open Seams", "## 18. Selected Public Wiring", []string{
			"- how the claim and tombstone caps are set, and the default retention window, whose floor is not open: the window must be longer than " + hours + " hours, the `job_gc_threshold` of the supported Nomad configuration (section 18, Retention);",
		}},
		{nomadJobGCConfigDoc, "### Nomad requirements", "### Nomad HTTPS", []string{
			"- finished jobs kept for " + hours + " hours: `server { job_gc_threshold = \"" + hours + "h\" }` (`scripts/70_linux_setup.sh` and `.examples/config/nomad.hcl` set it; Nomad's default is 4 hours). " +
				"Nomad collects a job at least that long after it ends, and status and cancel answer from the job until then; logs can go sooner, when the Nomad client collects older allocations. " +
				"The reliable-submit retention window must be longer ([submit and recovery](../execution_lifecycle/submit_idempotency_correlation_and_recovery.md) section 17), and because the job holds the caller's `env` and `argv`, neither may carry a secret ([contracts](../execution_lifecycle/contracts.md) section 5). " +
				"Readiness does not check the setting. Remote Supported-Host Alpha's box does not run this setup: its `nomad.hcl` keeps Nomad's default until its upgrade adds the line - ",
		}},
	} {
		text := section(want.path, want.start, want.end)
		for _, sentence := range want.sentences {
			if strings.Count(text, sentence) != 1 {
				problems = append(problems, want.path+": want once, between "+want.start+" and "+want.end+": "+sentence)
			}
		}
	}

	mentions := slices.Clone(in.mentions)
	slices.Sort(mentions)
	expected := slices.Clone(nomadJobGCFiles)
	slices.Sort(expected)
	if !slices.Equal(mentions, expected) {
		problems = append(problems, "job_gc_threshold is named in "+strings.Join(mentions, ", ")+"; want only "+strings.Join(expected, ", ")+": check a new mention here")
	}

	// Trigger: the retention window's least value is not configurable yet.
	// The change that adds reliable_submit.retention_days ties its least
	// value to job_gc_threshold here.
	for _, path := range in.retentionDaysCode {
		problems = append(problems, path+": names retention_days; check here that the least retention window is longer than job_gc_threshold ("+hours+"h)")
	}
	return problems
}

// nomadJobGCRepositoryInputs reads the files the check needs and scans the
// repository for the mentions it counts.
func nomadJobGCRepositoryInputs(t *testing.T) nomadJobGCInputs {
	t.Helper()
	in := nomadJobGCInputs{files: map[string]string{}}
	for _, path := range nomadJobGCFiles {
		in.files[path] = mustRead(t, path)
	}
	scanned := 0
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		scanned++
		text := mustRead(t, path)
		slash := filepath.ToSlash(path)
		if strings.Contains(text, "job_gc_threshold") {
			in.mentions = append(in.mentions, slash)
		}
		if strings.HasSuffix(path, ".go") && strings.Contains(text, "retention_days") {
			in.retentionDaysCode = append(in.retentionDaysCode, slash)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the repository: %v", err)
	}
	if scanned < 100 {
		t.Fatalf("scanned %d files, want the whole repository", scanned)
	}
	return in
}

func TestNomadJobGCThresholdIsTheRetentionFloorEverywhere(t *testing.T) {
	for _, problem := range nomadJobGCProblems(nomadJobGCRepositoryInputs(t)) {
		t.Error(problem)
	}
}

// TestNomadJobGCThresholdCheckRefusesEachDrift changes one place at a time,
// or several in step, and wants the check to refuse each change.
func TestNomadJobGCThresholdCheckRefusesEachDrift(t *testing.T) {
	repo := nomadJobGCRepositoryInputs(t)
	if problems := nomadJobGCProblems(repo); len(problems) != 0 {
		t.Fatalf("the repository does not pass the check: %v", problems)
	}
	type edit struct{ path, from, to string }
	const (
		setting   = `  job_gc_threshold = "24h"` + "\n"
		serverEnd = setting + "}\n"
		client    = "\nclient {\n  enabled = true\n"
		rule      = "- Every `invocation.env` key and value and every `invocation.argv` element goes into the job that `:submit` registers with Nomad."
	)
	value := func(to string) []edit {
		return []edit{
			{nomadJobGCSetupPath, `job_gc_threshold = "24h"`, `job_gc_threshold = ` + to},
			{nomadJobGCExamplePath, `job_gc_threshold = "24h"`, `job_gc_threshold = ` + to},
		}
	}
	// want, when set, is text the check's problems must hold: the row
	// targets one check that another would otherwise hide.
	for _, test := range []struct {
		name     string
		edits    []edit
		mentions []string
		code     []string
		want     string
	}{
		{name: "setup value alone", edits: value(`"48h"`)[:1]},
		{name: "example value alone", edits: value(`"48h"`)[1:]},
		{name: "both in minutes", edits: value(`"1440m"`)},
		{name: "both unquoted", edits: value(`24h`)},
		{name: "both with a leading zero", edits: value(`"024h"`)},
		{name: "both zero", edits: value(`"0h"`)},
		{name: "setup line dropped", edits: []edit{{nomadJobGCSetupPath, setting, ""}}},
		{name: "example line dropped", edits: []edit{{nomadJobGCExamplePath, setting, ""}}},
		{name: "setup line commented out", edits: []edit{{nomadJobGCSetupPath, setting, "  # job_gc_threshold = \"24h\"\n"}}},
		{name: "setup set twice", edits: []edit{{nomadJobGCSetupPath, setting, setting + setting}}},
		{name: "setup batch evaluation threshold", edits: []edit{{nomadJobGCSetupPath, setting, setting + `  batch_eval_gc_threshold = "72h"` + "\n"}}},
		{name: "example evaluation threshold", edits: []edit{{nomadJobGCExamplePath, setting, setting + `  eval_gc_threshold = "72h"` + "\n"}}},
		{name: "setup line in the client block", edits: []edit{{nomadJobGCSetupPath, setting, ""}, {nomadJobGCSetupPath, client, client + setting}}},
		{name: "example line in the client block", edits: []edit{{nomadJobGCExamplePath, setting, ""}, {nomadJobGCExamplePath, client, client + setting}}},
		{name: "setup comment alone", edits: []edit{{nomadJobGCSetupPath, "finished job for 24 hours", "finished job for 48 hours"}}},
		{name: "example comment alone", edits: []edit{{nomadJobGCExamplePath, "finished job for 24 hours", "finished job for 48 hours"}}},
		{name: "contracts hours alone", edits: []edit{{nomadJobGCContractsPath, "at least 24 hours after the job ends", "at least 48 hours after the job ends"}}},
		{name: "contracts rule without argv", edits: []edit{{nomadJobGCContractsPath, " and every `invocation.argv` element goes into", " goes into"}}},
		{name: "contracts secret rule dropped", edits: []edit{{nomadJobGCContractsPath, "So a secret never goes in `env` or `argv`: the workload reads it from Vault with its own identity (section 14).", ""}}},
		{name: "contracts secret rule twice", edits: []edit{{nomadJobGCContractsPath, "(section 14).\n", "(section 14). So a secret never goes in `env` or `argv`: the workload reads it from Vault with its own identity (section 14).\n"}}},
		{name: "contracts disk caveat dropped", edits: []edit{{nomadJobGCContractsPath, "Nomad's data directory on the host can keep them longer, in its Raft log and snapshots, which Nomad trims by count, not by age. ", ""}}},
		{name: "contracts rule moved out of section 5", edits: []edit{
			{nomadJobGCContractsPath, rule, "- Every caller value goes into the job."},
			{nomadJobGCContractsPath, "## 19. ", rule + "\n\n## 19. "},
		}},
		{name: "section 17 hours alone", edits: []edit{{submitRecoveryDoc, "must be longer than 24 hours", "must be longer than 48 hours"}}},
		{name: "section 17 floor dropped", edits: []edit{{submitRecoveryDoc, "whose floor is not open", "whose floor is open"}}},
		{name: "configuration hours alone", edits: []edit{{nomadJobGCConfigDoc, "finished jobs kept for 24 hours", "finished jobs kept for 48 hours"}}},
		{name: "configuration value alone", edits: []edit{{nomadJobGCConfigDoc, "`server { job_gc_threshold = \"24h\" }`", "`server { job_gc_threshold = \"48h\" }`"}}},
		{name: "configuration box caveat dropped", edits: []edit{{nomadJobGCConfigDoc, " Remote Supported-Host Alpha's box does not run this setup: its `nomad.hcl` keeps Nomad's default until its upgrade adds the line", ""}}},
		// Check 01 of PR #154: shapes Nomad honours that the old match
		// missed, and clauses no pin held.
		{name: "setup line in upper case", edits: []edit{{nomadJobGCSetupPath, setting, `  JOB_GC_THRESHOLD = "24h"` + "\n"}}},
		{name: "setup batch evaluation threshold in mixed case", edits: []edit{{nomadJobGCSetupPath, setting, setting + `  Batch_Eval_GC_Threshold = "72h"` + "\n"}}},
		{name: "example evaluation threshold in upper case", edits: []edit{{nomadJobGCExamplePath, setting, setting + `  EVAL_GC_THRESHOLD = "72h"` + "\n"}}},
		{name: "setup evaluation threshold with a quoted name", edits: []edit{{nomadJobGCSetupPath, setting, setting + `  "eval_gc_threshold" = "1h"` + "\n"}}},
		{name: "setup line in a block comment", edits: []edit{{nomadJobGCSetupPath, setting, "  /*\n" + setting + "  */\n"}}},
		{name: "example line in a one-line block comment", edits: []edit{{nomadJobGCExamplePath, setting, `  /* job_gc_threshold = "24h" */` + "\n" + setting}}},
		{name: "setup comment and setting twice", edits: []edit{{nomadJobGCSetupPath, "  # Nomad keeps a finished job for 24 hours", "  # Nomad keeps a finished job for 24 hours (its default is 4): status and\n  # cancel answer from the job, and the reliable-submit retention window must\n  # be longer. The job holds the caller's env and argv, so neither may carry\n  # a secret (.docs/execution_lifecycle/contracts.md section 5).\n  job_gc_threshold = \"24h\"\n  # Nomad keeps a finished job for 24 hours"}}},
		{name: "setup comment and setting again outside its configuration", edits: []edit{{nomadJobGCSetupPath, "config=\"$(cat <<EOF\n", "  # Nomad keeps a finished job for 24 hours (its default is 4): status and\n  # cancel answer from the job, and the reliable-submit retention window must\n  # be longer. The job holds the caller's env and argv, so neither may carry\n  # a secret (.docs/execution_lifecycle/contracts.md section 5).\n  job_gc_threshold = \"24h\"\nconfig=\"$(cat <<EOF\n"}}, want: nomadJobGCSetupPath + ": want once the comment and setting"},
		{name: "setup comment: the window may be shorter", edits: []edit{{nomadJobGCSetupPath, "retention window must\n  # be longer.", "retention window may\n  # be shorter."}}},
		{name: "example comment: either may carry a secret", edits: []edit{{nomadJobGCExamplePath, "so neither may carry", "so either may carry"}}},
		{name: "setup comment lines 2 to 4 dropped", edits: []edit{{nomadJobGCSetupPath, "  # cancel answer from the job, and the reliable-submit retention window must\n  # be longer. The job holds the caller's env and argv, so neither may carry\n  # a secret (.docs/execution_lifecycle/contracts.md section 5).\n  job_gc_threshold", "  job_gc_threshold"}}},
		{name: "example comment lines 2 to 4 dropped", edits: []edit{{nomadJobGCExamplePath, "  # cancel answer from the job, and the reliable-submit retention window must\n  # be longer. The job holds the caller's env and argv, so neither may carry\n  # a secret (.docs/execution_lifecycle/contracts.md section 5).\n  job_gc_threshold", "  job_gc_threshold"}}},
		{name: "configuration logs clause dropped", edits: []edit{{nomadJobGCConfigDoc, " logs can go sooner, when the Nomad client collects older allocations.", ""}}},
		{name: "configuration logs clause reversed", edits: []edit{{nomadJobGCConfigDoc, "logs can go sooner, when the Nomad client collects older allocations", "logs stay as long, because the Nomad client keeps every allocation"}}},
		{name: "configuration floor clause reversed", edits: []edit{{nomadJobGCConfigDoc, "The reliable-submit retention window must be longer", "The reliable-submit retention window may be shorter"}}},
		{name: "configuration floor link to section 18", edits: []edit{{nomadJobGCConfigDoc, "submit_idempotency_correlation_and_recovery.md) section 17), and because", "submit_idempotency_correlation_and_recovery.md) section 18), and because"}}},
		{name: "configuration says the example writes it", edits: []edit{{nomadJobGCConfigDoc, "`.examples/config/nomad.hcl` set it; Nomad's default is 4 hours", "`.examples/config/nomad.hcl` write it; Nomad's default is 4 hours"}}},
		{name: "configuration bullet gains a clause", edits: []edit{{nomadJobGCConfigDoc, "until its upgrade adds the line\n", "until its upgrade adds the line, or never\n"}}},
		{name: "contracts bullet gains a clause", edits: []edit{{nomadJobGCContractsPath, "with its own identity (section 14).\n", "with its own identity (section 14), or from env.\n"}}},
		{name: "setup config no longer one heredoc", edits: []edit{{nomadJobGCSetupPath, "config=\"$(cat <<EOF\n", "config=\"$(cat <<'EOF'\n"}}, want: nomadJobGCSetupPath + ": want one Nomad configuration"},
		{name: "setup config twice", edits: []edit{{nomadJobGCSetupPath, "config=\"$(cat <<EOF\n", "config=\"$(cat <<EOF\nEOF\n)\"\n  config=\"$(cat <<EOF\n"}}, want: nomadJobGCSetupPath + ": want one Nomad configuration"},
		{name: "setup comment kept only outside its configuration", edits: []edit{
			{nomadJobGCSetupPath, "  # Nomad keeps a finished job for 24 hours (its default is 4): status and\n  # cancel answer from the job, and the reliable-submit retention window must\n  # be longer. The job holds the caller's env and argv, so neither may carry\n  # a secret (.docs/execution_lifecycle/contracts.md section 5).\n  job_gc_threshold", "  job_gc_threshold"},
			{nomadJobGCSetupPath, "config=\"$(cat <<EOF\n", "  # Nomad keeps a finished job for 24 hours (its default is 4): status and\n  # cancel answer from the job, and the reliable-submit retention window must\n  # be longer. The job holds the caller's env and argv, so neither may carry\n  # a secret (.docs/execution_lifecycle/contracts.md section 5).\n  job_gc_threshold = \"24h\"\nconfig=\"$(cat <<EOF\n"},
		}, want: nomadJobGCSetupPath + ": want once the comment and setting, in its Nomad configuration"},
		// Check 02 of PR #154: Nomad merges every server block, and a later
		// one wins, whatever shape it opens with.
		{name: "setup second server block on one line", edits: []edit{{nomadJobGCSetupPath, serverEnd, serverEnd + `server { job_gc_threshold = "1h" }` + "\n"}}, want: nomadJobGCSetupPath + ": want one server block"},
		{name: "example second server block with a batch evaluation threshold", edits: []edit{{nomadJobGCExamplePath, serverEnd, serverEnd + `server { batch_eval_gc_threshold = "1h" }` + "\n"}}, want: nomadJobGCExamplePath + ": want one server block"},
		{name: "setup server assignment", edits: []edit{{nomadJobGCSetupPath, serverEnd, serverEnd + `server = { eval_gc_threshold = "1h" }` + "\n"}}, want: nomadJobGCSetupPath + ": want one server block"},
		{name: "example server assignment over lines", edits: []edit{{nomadJobGCExamplePath, serverEnd, serverEnd + "server = {\n  job_gc_threshold = \"1h\"\n}\n"}}, want: nomadJobGCExamplePath + ": want one server block"},
		{name: "setup server block with no space and two keys on a line", edits: []edit{{nomadJobGCSetupPath, serverEnd, serverEnd + "server{\n  enabled = true  job_gc_threshold = \"1h\"\n}\n"}}, want: nomadJobGCSetupPath + ": want one server block"},
		{name: "example server block with its brace on the next line", edits: []edit{{nomadJobGCExamplePath, serverEnd, serverEnd + "server\n{ job_gc_threshold = \"1h\" }\n"}}, want: nomadJobGCExamplePath + ": want one server block"},
		{name: "setup server block in upper case", edits: []edit{{nomadJobGCSetupPath, serverEnd, serverEnd + `SERVER { job_gc_threshold = "1h" }` + "\n"}}, want: nomadJobGCSetupPath + ": want one server block"},
		{name: "example server block with a quoted name", edits: []edit{{nomadJobGCExamplePath, serverEnd, serverEnd + `"server" { job_gc_threshold = "1h" }` + "\n"}}, want: nomadJobGCExamplePath + ": want one server block"},
		{name: "setup server block after a tab", edits: []edit{{nomadJobGCSetupPath, serverEnd, serverEnd + "server\t{ job_gc_threshold = \"1h\" }\n"}}, want: nomadJobGCSetupPath + ": want one server block"},
		{name: "example server block after another block on its line", edits: []edit{{nomadJobGCExamplePath, serverEnd, serverEnd + `acl { enabled = true } server { job_gc_threshold = "1h" }` + "\n"}}, want: nomadJobGCExamplePath + ": want one server block"},
		{name: "setup server block right after another block's brace", edits: []edit{{nomadJobGCSetupPath, serverEnd, serverEnd + `acl { enabled = true }server { job_gc_threshold = "1h" }` + "\n"}}, want: nomadJobGCSetupPath + ": want one server block"},
		{name: "example server block right after a comma", edits: []edit{{nomadJobGCExamplePath, serverEnd, serverEnd + `acl { enabled = true },server { job_gc_threshold = "1h" }` + "\n"}}, want: nomadJobGCExamplePath + ": want one server block"},
		{name: "a new mention", mentions: []string{"README.md"}},
		{name: "retention_days in the code", code: []string{"es/config/config.go"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			in := nomadJobGCInputs{files: map[string]string{}, mentions: slices.Clone(repo.mentions), retentionDaysCode: slices.Clone(repo.retentionDaysCode)}
			for path, text := range repo.files {
				in.files[path] = text
			}
			for _, e := range test.edits {
				if strings.Count(in.files[e.path], e.from) != 1 {
					t.Fatalf("%s holds %q %d times, want once", e.path, e.from, strings.Count(in.files[e.path], e.from))
				}
				in.files[e.path] = strings.Replace(in.files[e.path], e.from, e.to, 1)
			}
			in.mentions = append(in.mentions, test.mentions...)
			in.retentionDaysCode = append(in.retentionDaysCode, test.code...)
			problems := nomadJobGCProblems(in)
			if len(problems) == 0 {
				t.Fatal("the check accepts the change")
			}
			if !strings.Contains(strings.Join(problems, "\n"), test.want) {
				t.Fatalf("the check refuses the change for another reason; want %q in %v", test.want, problems)
			}
		})
	}
}

// TestNomadJobGCHoursReadsOnlyWholeHoursInTheServerBlock checks the reader
// of one configuration alone: whole hours, the one threshold, in the server
// block.
func TestNomadJobGCHoursReadsOnlyWholeHoursInTheServerBlock(t *testing.T) {
	config := func(server, client string) string {
		return "data_dir = \"/x\"\n\nserver {\n  enabled = true\n" + server + "}\n\nclient {\n  enabled = true\n" + client + "}\n"
	}
	for _, test := range []struct {
		name, text, hours string
	}{
		{"whole hours", config("  job_gc_threshold = \"24h\"\n", ""), "24"},
		{"more hours", config("  job_gc_threshold = \"168h\"\n", ""), "168"},
		{"trailing blanks", config("  job_gc_threshold = \"24h\"  \n", ""), "24"},
		{"minutes", config("  job_gc_threshold = \"1440m\"\n", ""), ""},
		{"hours and minutes", config("  job_gc_threshold = \"24h0m\"\n", ""), ""},
		{"upper-case unit", config("  job_gc_threshold = \"24H\"\n", ""), ""},
		{"unquoted", config("  job_gc_threshold = 24h\n", ""), ""},
		{"leading zero", config("  job_gc_threshold = \"024h\"\n", ""), ""},
		{"zero", config("  job_gc_threshold = \"0h\"\n", ""), ""},
		{"empty", config("  job_gc_threshold = \"\"\n", ""), ""},
		{"absent", config("", ""), ""},
		{"commented out", config("  # job_gc_threshold = \"24h\"\n", ""), ""},
		{"twice", config("  job_gc_threshold = \"24h\"\n  job_gc_threshold = \"24h\"\n", ""), ""},
		{"with an evaluation threshold", config("  job_gc_threshold = \"24h\"\n  eval_gc_threshold = \"1h\"\n", ""), ""},
		{"with a batch evaluation threshold", config("  job_gc_threshold = \"24h\"\n  batch_eval_gc_threshold = \"24h\"\n", ""), ""},
		{"in the client block", config("", "  job_gc_threshold = \"24h\"\n"), ""},
		{"no server block", "client {\n  job_gc_threshold = \"24h\"\n}\n", ""},
		{"upper-case name", config("  JOB_GC_THRESHOLD = \"24h\"\n", ""), ""},
		{"with a mixed-case batch evaluation threshold", config("  job_gc_threshold = \"24h\"\n  Batch_Eval_GC_Threshold = \"72h\"\n", ""), ""},
		{"with an upper-case evaluation threshold in the client block", config("  job_gc_threshold = \"24h\"\n", "  EVAL_GC_THRESHOLD = \"1h\"\n"), ""},
		{"in a block comment", config("  /*\n  job_gc_threshold = \"24h\"\n  */\n", ""), ""},
		{"a block comment elsewhere", config("  job_gc_threshold = \"24h\"\n", "  /* note */\n"), ""},
		{"after a // comment", config("  // job_gc_threshold = \"12h\"\n  job_gc_threshold = \"24h\"\n", ""), "24"},
		{"a quoted name", config("  \"job_gc_threshold\" = \"24h\"\n", ""), "24"},
		{"with a quoted evaluation threshold", config("  job_gc_threshold = \"24h\"\n  \"eval_gc_threshold\" = \"1h\"\n", ""), ""},
		{"a second server block on one line", config("  job_gc_threshold = \"24h\"\n", "") + "server { job_gc_threshold = \"1h\" }\n", ""},
		{"a server assignment", config("  job_gc_threshold = \"24h\"\n", "") + "server = { eval_gc_threshold = \"1h\" }\n", ""},
		{"a second server block with no space", config("  job_gc_threshold = \"24h\"\n", "") + "server{\n}\n", ""},
		{"a server block after another on its line", config("  job_gc_threshold = \"24h\"\n", "") + "acl { enabled = true } Server { }\n", ""},
		{"a server_join block in the client block", config("  job_gc_threshold = \"24h\"\n", "  server_join {\n  }\n"), "24"},
		{"a client's servers list", config("  job_gc_threshold = \"24h\"\n", "  servers = [\"127.0.0.1\"]\n"), "24"},
		{"empty configuration", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			hours, problem := nomadJobGCHours("nomad.hcl", test.text)
			if hours != test.hours || (problem == "") != (test.hours != "") {
				t.Fatalf("hours %q problem %q, want hours %q", hours, problem, test.hours)
			}
		})
	}
}
