package executionsubstrate_test

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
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

// nomadGCThresholdSetting matches every Nomad setting whose name ends in
// _gc_threshold, wherever it stands; a comment does not match.
var nomadGCThresholdSetting = regexp.MustCompile(`(?m)^[ \t]*([a-z_]*_gc_threshold)[ \t]*=[ \t]*(.*?)[ \t]*$`)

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
// configuration, or "" when there is not exactly one.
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
	settings := nomadGCThresholdSetting.FindAllStringSubmatch(text, -1)
	if len(settings) != 1 || settings[0][1] != "job_gc_threshold" {
		return "", path + ": want exactly one garbage-collection threshold, job_gc_threshold, and no other (an evaluation threshold would move the retention floor)"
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
	hours, problem := nomadJobGCHours(nomadJobGCSetupPath, in.files[nomadJobGCSetupPath])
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

	comment := "# Nomad keeps a finished job for " + hours + " hours (its default is 4)"
	for _, path := range []string{nomadJobGCSetupPath, nomadJobGCExamplePath} {
		if strings.Count(in.files[path], comment) != 1 {
			problems = append(problems, path+": want the comment "+comment)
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
		{nomadJobGCContractsPath, "## 5. Prepare contract", "## 5A.", []string{
			"- Every `invocation.env` key and value and every `invocation.argv` element goes into the job that `:submit` registers with Nomad.",
			"Nomad keeps that job, and shows it to every Nomad token that may read ES's jobs, until it collects the job: in the supported Nomad configuration, at least " + hours + " hours after the job ends (`job_gc_threshold`, [configuration](../system_overview/configuration.md#nomad-requirements)).",
			"Nomad's data directory on the host can keep them longer, in its Raft log and snapshots, which Nomad trims by count, not by age.",
			"So a secret never goes in `env` or `argv`: the workload reads it from Vault with its own identity (section 14).",
		}},
		{submitRecoveryDoc, "## 17. Open Seams", "## 18. Selected Public Wiring", []string{
			"- how the claim and tombstone caps are set, and the default retention window, whose floor is not open: the window must be longer than " + hours + " hours, the `job_gc_threshold` of the supported Nomad configuration (section 18, Retention);",
		}},
		{nomadJobGCConfigDoc, "### Nomad requirements", "### Nomad HTTPS", []string{
			"- finished jobs kept for " + hours + " hours: `server { job_gc_threshold = \"" + hours + "h\" }` (`scripts/70_linux_setup.sh` and `.examples/config/nomad.hcl` write it; Nomad's default is 4 hours).",
			"Nomad collects a job at least that long after it ends, and status and cancel answer from the job until then;",
			"because the job holds the caller's `env` and `argv`, neither may carry a secret ([contracts](../execution_lifecycle/contracts.md) section 5).",
			"Readiness does not check the setting. Remote Supported-Host Alpha's box does not run this setup: its `nomad.hcl` keeps Nomad's default until its upgrade adds the line",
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
		setting = `  job_gc_threshold = "24h"` + "\n"
		client  = "\nclient {\n  enabled = true\n"
		rule    = "- Every `invocation.env` key and value and every `invocation.argv` element goes into the job that `:submit` registers with Nomad."
	)
	value := func(to string) []edit {
		return []edit{
			{nomadJobGCSetupPath, `job_gc_threshold = "24h"`, `job_gc_threshold = ` + to},
			{nomadJobGCExamplePath, `job_gc_threshold = "24h"`, `job_gc_threshold = ` + to},
		}
	}
	for _, test := range []struct {
		name     string
		edits    []edit
		mentions []string
		code     []string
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
			if problems := nomadJobGCProblems(in); len(problems) == 0 {
				t.Fatal("the check accepts the change")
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
	} {
		t.Run(test.name, func(t *testing.T) {
			hours, problem := nomadJobGCHours("nomad.hcl", test.text)
			if hours != test.hours || (problem == "") != (test.hours != "") {
				t.Fatalf("hours %q problem %q, want hours %q", hours, problem, test.hours)
			}
		})
	}
}
