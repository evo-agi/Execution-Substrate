package executionsubstrate_test

import (
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// The supported Nomad configuration keeps a finished job for
// job_gc_threshold, and the docs rest on that value: section 5 of the
// lifecycle contracts says how long a caller's env and argv stay in Nomad,
// and so why neither may carry a secret; section 17 of the submit and
// recovery document makes the value the floor of the reliable-submit
// retention window; configuration.md lists it; and the Bring-Up runbook
// says until when a run that is missing in Nomad can count as not started.
// The setup script and the example configuration set it once, in their
// server block, and each Nomad configuration names a garbage-collection
// threshold exactly once, that line, so that no other threshold (such as
// an evaluation threshold) moves the floor, whatever HCL shape it is
// written in; and the setup script names no threshold outside its Nomad
// configuration, since Nomad reads every *.hcl and *.json file in its
// folder, and a later one wins.
// A change of the value in one place fails this test until every place
// agrees; a value below the hours the Bring-Up runbook tells an operator to
// look within fails even when every place agrees, since the runbook would
// then be wrong.
//
// These checks read text and are best-effort: each match below says what
// it does not see. TestRealNomadKeepsFinishedJobsForTheSupportedThreshold
// in es/app starts a real Nomad from each whole configuration. The setup's
// qualification reads the running Nomad's /v1/agent/self and refuses a
// config.Server.JobGCThreshold other than 24h or a
// config.Server.EvalGCThreshold below 1 hour, so a later file in
// /etc/nomad.d or a later value in nomad.hcl that changes either threshold
// stops the setup at qualification; this text check and readiness cannot
// see such an override.

const (
	nomadJobGCSetupPath     = "scripts/70_linux_setup.sh"
	nomadJobGCExamplePath   = ".examples/config/nomad.hcl"
	nomadJobGCContractsPath = ".docs/execution_lifecycle/contracts.md"
	nomadJobGCConfigDoc     = ".docs/system_overview/configuration.md"
	// nomadJobGCRunbook says the hours without naming the setting, so it is
	// not one of nomadJobGCFiles.
	nomadJobGCRunbook = ".runbooks/system/Governed Execution ES System Bring-Up.md"
)

// nomadJobGCFiles are the only files, nomadJobGCTestFiles aside, that may
// name a garbage-collection threshold (nomadGCThresholdName). A file that
// starts to name one fails the check until it is listed here with its own
// check. A second mention inside a listed file is not a new file: in the
// setup script and the example, nomadJobGCProblems counts every mention,
// and wants each Nomad configuration to name a threshold exactly once and
// the setup script to name none outside its configuration (the example is
// all configuration); a second mention in a listed doc is not checked.
// Neither the walk nor the counts see a name that Nomad unescapes
// (`"job_gc_thr\u0065shold"`) or that a script builds from parts.
var nomadJobGCFiles = []string{
	nomadJobGCSetupPath,
	nomadJobGCExamplePath,
	nomadJobGCContractsPath,
	submitRecoveryDoc,
	nomadJobGCConfigDoc,
}

// nomadJobGCTestFiles are the only test files that may name a
// garbage-collection threshold: this check, the real check in es/app that
// starts Nomad from each configuration, and the check that holds section 17
// of submitRecoveryDoc, which names job_gc_threshold, word for word. The
// walk reads test files too, so a file of any other kind named like a test
// does not pass unseen.
var nomadJobGCTestFiles = []string{
	"nomad_job_gc_docs_contract_test.go",
	"es/app/nomad_supported_config_test.go",
	"reliable_submit_wiring_docs_contract_test.go",
}

// nomadGCThresholdSetting matches a Nomad setting whose name ends in
// _gc_threshold and that starts its line, in any letter case and with or
// without double quotes around the name, as Nomad reads its keys; a # or
// // comment does not match. A /* */ comment would hide a line from Nomad
// but not from this match, so nomadJobGCHours refuses one. This is a text
// match and best-effort: it does not see a setting after another key or
// after a block's opening brace on the same line, such as
// `bootstrap_expect = 1  eval_gc_threshold = "1h"`, nor one whose = comes
// after a comment or on the next line, all of which Nomad reads. So it
// only reads the one value: a second threshold in any of these shapes
// still names a threshold, which nomadJobGCProblems counts. Neither sees a
// name that Nomad unescapes, such as `"eval_gc_thr\u0065shold"`. The check
// that sees every shape is TestRealNomadKeepsFinishedJobsForTheSupportedThreshold
// in es/app, which starts a real Nomad from each whole configuration.
var nomadGCThresholdSetting = regexp.MustCompile(`(?mi)^[ \t]*"?([a-z_]*_gc_threshold)"?[ \t]*=[ \t]*(.*?)[ \t]*$`)

// nomadGCThresholdName matches the name of any Nomad garbage-collection
// threshold (job_gc_threshold, eval_gc_threshold and the others), in any
// letter case, wherever it stands, comments included.
var nomadGCThresholdName = regexp.MustCompile(`(?i)_gc_threshold`)

// nomadServerOpening matches the start of a server block in most shapes
// Nomad 2.1.1 reads (probed in checks 02 to 04 of PR #154 and their
// repairs): in any letter case, the name quoted or not, with or without =,
// with blanks or line ends before the brace or none, at the start of the
// text or after any character but a letter or _. So it sees a block after
// a blank, a brace or a comma (`acl { enabled = true }server {`), after a
// string's closing quote (`name = "es"server {`) and after a digit (Nomad
// reads `log_rotate_max_files = 1server {` as the number 1 and a block).
// Nomad merges every server block, and a later one wins. Best-effort: it
// does not see a block that Nomad reads after a letter that ends a number
// (`log_rotate_max_files = 0xaserver {`, the hexadecimal 0xa and a block),
// with a comment before its brace (`server # note`, then `{` on the next
// line), or with a name that Nomad unescapes (`"serv\u0065r" {`). A second
// block in such a shape that sets a threshold still names one, which
// nomadJobGCProblems counts; one that sets none does not move the floor.
// It also matches where Nomad reads no block (`x-server {`, `x1server {`,
// a comment), which only refuses more. Under (?i), [^a-z_] leaves out
// capital letters too.
var nomadServerOpening = regexp.MustCompile(`(?i)(?:^|[^a-z_])"?server"?\s*=?\s*\{`)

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
	// files holds the content of each of nomadJobGCFiles and of
	// nomadJobGCRunbook.
	files map[string]string
	// mentions are the files that name a garbage-collection threshold,
	// test files included.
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
	configs := []struct{ path, text string }{
		{nomadJobGCSetupPath, nomadSetupConfig(in.files[nomadJobGCSetupPath])},
		{nomadJobGCExamplePath, in.files[nomadJobGCExamplePath]},
	}
	// Each Nomad configuration names a threshold exactly once, its one
	// job_gc_threshold line. Nomad reads a second threshold in shapes that
	// the line matches miss (see nomadServerOpening and
	// nomadGCThresholdSetting), but each still names one, which this count
	// sees in any letter case, comments included.
	for _, config := range configs {
		if n := len(nomadGCThresholdName.FindAllStringIndex(config.text, -1)); n != 1 {
			problems = append(problems, config.path+": names a garbage-collection threshold "+strconv.Itoa(n)+" times in its Nomad configuration; want once, its job_gc_threshold line, since Nomad also reads a threshold in shapes no line match here sees")
		}
	}
	// The setup hands Nomad no threshold but its configuration's: a second
	// file it writes to /etc/nomad.d, or a value its configuration expands
	// (such as NOMAD_MANAGED_MARKER+=), would also set one.
	script := in.files[nomadJobGCSetupPath]
	if outside := len(nomadGCThresholdName.FindAllStringIndex(script, -1)) - len(nomadGCThresholdName.FindAllStringIndex(nomadSetupConfig(script), -1)); outside != 0 {
		problems = append(problems, nomadJobGCSetupPath+": names a garbage-collection threshold outside its Nomad configuration ("+strconv.Itoa(outside)+" more times); want none, since Nomad reads every file in /etc/nomad.d, and a later one wins")
	}

	// The comment and the setting, whole, in both configurations.
	comment := "  # Nomad keeps a finished job for " + hours + " hours (its default is 4): status and\n" +
		"  # cancel answer from the job, and the reliable-submit retention window must\n" +
		"  # be longer. The job holds the caller's env and argv, so neither may carry\n" +
		"  # a secret (.docs/execution_lifecycle/contracts.md section 5).\n" +
		"  job_gc_threshold = \"" + hours + "h\"\n"
	// Once in the file and once in the Nomad configuration it holds, so the
	// copy is the one Nomad reads.
	for _, config := range configs {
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
	// minimumHours is what the Bring-Up runbook tells an operator, on every
	// host, to look within, and Nomad's default; a finished job must be
	// kept at least this long for that sentence to hold.
	const minimumHours = 4
	if retained, err := strconv.Atoi(hours); err == nil && retained < minimumHours {
		problems = append(problems, "job_gc_threshold is "+hours+"h, below the "+strconv.Itoa(minimumHours)+" hours "+nomadJobGCRunbook+" tells an operator to look for a run within")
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
				"The setup sets no `eval_gc_threshold`, so evaluation retention is Nomad's default of 1 hour, and the setup's qualification reads " +
				"the running agent's `/v1/agent/self` and refuses `config.Server.JobGCThreshold` other than `" + hours + "h` or " +
				"`config.Server.EvalGCThreshold` below 1 hour (an unset `EvalGCThreshold` is Nomad's default 1 hour), naming the value it found " +
				"and `/etc/nomad.d` as the place to look since a later file there or a later value in `nomad.hcl` wins. " +
				"Bring-up readiness does not check the thresholds. Remote Supported-Host Alpha's box does not run this setup: its `nomad.hcl` keeps " +
				"Nomad's default until its upgrade adds the line - ",
		}},
		// The shorter time holds on every host: Remote Supported-Host
		// Alpha's box keeps Nomad's default, minimumHours hours.
		{nomadJobGCRunbook, "## What do the failures mean?", "| Failure class |", []string{
			"Look within " + strconv.Itoa(minimumHours) + " hours of the submit: after that Nomad can have dropped a run that has finished, so a missing job is no longer a reason to submit again. " +
				"A host set up by `scripts/70_linux_setup.sh` keeps a finished run for " + hours + " hours. ",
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
	expected := slices.Concat(nomadJobGCFiles, nomadJobGCTestFiles)
	slices.Sort(expected)
	if !slices.Equal(mentions, expected) {
		problems = append(problems, "a garbage-collection threshold is named in "+strings.Join(mentions, ", ")+"; want only "+strings.Join(expected, ", ")+": check a new mention here")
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
	for _, path := range slices.Concat(nomadJobGCFiles, []string{nomadJobGCRunbook}) {
		in.files[path] = mustRead(t, path)
	}
	mentions, retentionDaysCode, scanned, err := nomadJobGCMentions(os.DirFS("."))
	if err != nil {
		t.Fatalf("walk the repository: %v", err)
	}
	if scanned < 100 {
		t.Fatalf("scanned %d files, want the whole repository", scanned)
	}
	in.mentions, in.retentionDaysCode = mentions, retentionDaysCode
	return in
}

// nomadJobGCMentions walks fsys, .git aside and a top-level .out aside (the
// generated artifacts folder is not part of the repository), and returns
// every file that names a garbage-collection threshold, test files included
// (the check allows only nomadJobGCFiles and nomadJobGCTestFiles), the Go
// files that name retention_days, *_test.go aside (the trigger is for the
// code that reads the configuration, and Go builds no _test.go file into a
// program), and how many files it read.
func nomadJobGCMentions(fsys fs.FS) (mentions, retentionDaysCode []string, scanned int, err error) {
	err = fs.WalkDir(fsys, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || path == ".out" {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		scanned++
		body, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		text := string(body)
		if nomadGCThresholdName.MatchString(text) {
			mentions = append(mentions, path)
		}
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") && strings.Contains(text, "retention_days") {
			retentionDaysCode = append(retentionDaysCode, path)
		}
		return nil
	})
	return mentions, retentionDaysCode, scanned, err
}

func TestNomadJobGCThresholdIsTheRetentionFloorEverywhere(t *testing.T) {
	for _, problem := range nomadJobGCProblems(nomadJobGCRepositoryInputs(t)) {
		t.Error(problem)
	}
}

// TestNomadJobGCMentionsFindEveryThresholdName runs the walk on a small
// tree: any garbage-collection threshold's name counts, in any letter
// case, in any file but under .git or the top-level .out, test files and
// files named like them included, and so are files in the folders Go's
// tools skip (testdata and names starting with _), since a script can
// still copy one into Nomad's configuration; a nested .out is read like
// any other folder; retention_days counts only in Go files that are not
// tests.
func TestNomadJobGCMentionsFindEveryThresholdName(t *testing.T) {
	fsys := fstest.MapFS{
		"scripts/a.sh":               {Data: []byte("job_gc_threshold = \"24h\"\n")},
		"scripts/b.sh":               {Data: []byte("EVAL_GC_THRESHOLD = \"1h\"\n")},
		"scripts/x_test.sh":          {Data: []byte("eval_gc_threshold = \"1h\"\n")},
		"scripts/testdata/x_test.go": {Data: []byte("server {\n  job_gc_threshold = \"1h\"\n}\n")},
		"_build/x.hcl":               {Data: []byte("job_gc_threshold\n")},
		"docs/c.md":                  {Data: []byte("the Batch_Eval_GC_Threshold\n")},
		"docs/d.md":                  {Data: []byte("a garbage-collection threshold\n")},
		"x_test.go":                  {Data: []byte("job_gc_threshold retention_days\n")},
		".git/config":                {Data: []byte("job_gc_threshold\n")},
		".out/generated.hcl":         {Data: []byte("job_gc_threshold\n")},
		"sub/.out/nested.hcl":        {Data: []byte("job_gc_threshold\n")},
		".github/x.yml":              {Data: []byte("job_gc_threshold\n")},
		"es/config/config.go":        {Data: []byte("retention_days\n")},
		"es/config/x_test_data.go":   {Data: []byte("retention_days\n")},
		"es/config/x.md":             {Data: []byte("retention_days\n")},
	}
	mentions, code, scanned, err := nomadJobGCMentions(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{".github/x.yml", "_build/x.hcl", "docs/c.md", "scripts/a.sh", "scripts/b.sh", "scripts/testdata/x_test.go", "scripts/x_test.sh", "sub/.out/nested.hcl", "x_test.go"}; !slices.Equal(mentions, want) {
		t.Errorf("mentions %v, want %v", mentions, want)
	}
	if want := []string{"es/config/config.go", "es/config/x_test_data.go"}; !slices.Equal(code, want) {
		t.Errorf("retention_days code %v, want %v", code, want)
	}
	if scanned != 13 {
		t.Errorf("scanned %d files, want 13", scanned)
	}
}

// TestNomadJobGCThresholdCheckRefusesEachDrift changes one place at a time,
// or several in step, and wants the check to refuse each change, except a
// row marked accept, whose change it must accept.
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
		// The setup's main flow, where a later file could be written.
		mainInstall = "ensure_user_in_docker_group\ninstall_nomad_service_config\n"
		setupEnd    = "  tls_min_version        = \"tls13\"\n}\nEOF\n"
		exampleEnd  = "  tls_min_version        = \"tls13\"\n}\n"
		outside     = nomadJobGCSetupPath + ": names a garbage-collection threshold outside its Nomad configuration"
		boot        = "  bootstrap_expect = 1\n"
		// The reader's own problems, for rows that the threshold count
		// would also refuse.
		oneThreshold = ": want exactly one garbage-collection threshold"
		blockComment = ": the Nomad configuration holds a /* */ comment"
	)
	twice := func(path string) string {
		return path + ": names a garbage-collection threshold 2 times in its Nomad configuration"
	}
	value := func(to string) []edit {
		return []edit{
			{nomadJobGCSetupPath, `job_gc_threshold = "24h"`, `job_gc_threshold = ` + to},
			{nomadJobGCExamplePath, `job_gc_threshold = "24h"`, `job_gc_threshold = ` + to},
		}
	}
	// everywhere changes job_gc_threshold and every sentence that states it
	// to hours, so that only the minimum can refuse the value.
	everywhere := func(hours string) []edit {
		edits := value(`"` + hours + `h"`)
		for _, path := range []string{nomadJobGCSetupPath, nomadJobGCExamplePath} {
			edits = append(edits, edit{path, "for 24 hours", "for " + hours + " hours"})
		}
		return append(edits,
			edit{nomadJobGCContractsPath, "at least 24 hours", "at least " + hours + " hours"},
			edit{submitRecoveryDoc, "longer than 24 hours", "longer than " + hours + " hours"},
			edit{nomadJobGCConfigDoc, "kept for 24 hours", "kept for " + hours + " hours"},
			edit{nomadJobGCConfigDoc, "`server { job_gc_threshold = \"24h\" }`", "`server { job_gc_threshold = \"" + hours + "h\" }`"},
			edit{nomadJobGCConfigDoc, "other than `24h`", "other than `" + hours + "h`"},
			edit{nomadJobGCRunbook, "for 24 hours", "for " + hours + " hours"},
		)
	}
	// want, when set, is text the check's problems must hold: the row
	// targets one check that another would otherwise hide.
	for _, test := range []struct {
		name     string
		edits    []edit
		mentions []string
		code     []string
		want     string
		accept   bool
	}{
		{name: "setup value alone", edits: value(`"48h"`)[:1]},
		{name: "example value alone", edits: value(`"48h"`)[1:]},
		{name: "both in minutes", edits: value(`"1440m"`)},
		{name: "both unquoted", edits: value(`24h`)},
		{name: "both with a leading zero", edits: value(`"024h"`)},
		{name: "both zero", edits: value(`"0h"`)},
		{name: "both 3 hours everywhere", edits: everywhere("3"), want: "job_gc_threshold is 3h, below the 4 hours " + nomadJobGCRunbook},
		{name: "both 4 hours everywhere", edits: everywhere("4"), accept: true},
		{name: "setup line dropped", edits: []edit{{nomadJobGCSetupPath, setting, ""}}},
		{name: "example line dropped", edits: []edit{{nomadJobGCExamplePath, setting, ""}}},
		{name: "setup line commented out", edits: []edit{{nomadJobGCSetupPath, setting, "  # job_gc_threshold = \"24h\"\n"}}},
		{name: "setup set twice", edits: []edit{{nomadJobGCSetupPath, setting, setting + setting}}, want: nomadJobGCSetupPath + oneThreshold},
		{name: "setup batch evaluation threshold", edits: []edit{{nomadJobGCSetupPath, setting, setting + `  batch_eval_gc_threshold = "72h"` + "\n"}}, want: nomadJobGCSetupPath + oneThreshold},
		{name: "example evaluation threshold", edits: []edit{{nomadJobGCExamplePath, setting, setting + `  eval_gc_threshold = "72h"` + "\n"}}, want: nomadJobGCExamplePath + oneThreshold},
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
		{name: "bring-up runbook hours alone", edits: []edit{{nomadJobGCRunbook, "keeps a finished run for 24 hours", "keeps a finished run for 48 hours"}}, want: nomadJobGCRunbook},
		{name: "both values, bring-up runbook left behind", edits: value(`"48h"`), want: nomadJobGCRunbook},
		{name: "bring-up runbook: the setup's hours for every host", edits: []edit{{nomadJobGCRunbook, "Look within 4 hours of the submit", "Look within 24 hours of the submit"}}, want: nomadJobGCRunbook},
		{name: "bring-up runbook: a missing job still counts later", edits: []edit{{nomadJobGCRunbook, "so a missing job is no longer a reason", "but a missing job is still a reason"}}, want: nomadJobGCRunbook},
		// Check 01 of PR #154: shapes Nomad honours that the old match
		// missed, and clauses no pin held.
		{name: "setup line in upper case", edits: []edit{{nomadJobGCSetupPath, setting, `  JOB_GC_THRESHOLD = "24h"` + "\n"}}},
		{name: "setup batch evaluation threshold in mixed case", edits: []edit{{nomadJobGCSetupPath, setting, setting + `  Batch_Eval_GC_Threshold = "72h"` + "\n"}}, want: nomadJobGCSetupPath + oneThreshold},
		{name: "example evaluation threshold in upper case", edits: []edit{{nomadJobGCExamplePath, setting, setting + `  EVAL_GC_THRESHOLD = "72h"` + "\n"}}, want: nomadJobGCExamplePath + oneThreshold},
		{name: "setup evaluation threshold with a quoted name", edits: []edit{{nomadJobGCSetupPath, setting, setting + `  "eval_gc_threshold" = "1h"` + "\n"}}, want: nomadJobGCSetupPath + oneThreshold},
		{name: "setup line in a block comment", edits: []edit{{nomadJobGCSetupPath, setting, "  /*\n" + setting + "  */\n"}}, want: nomadJobGCSetupPath + blockComment},
		{name: "example line in a one-line block comment", edits: []edit{{nomadJobGCExamplePath, setting, `  /* job_gc_threshold = "24h" */` + "\n" + setting}}, want: nomadJobGCExamplePath + blockComment},
		{name: "setup comment and setting twice", edits: []edit{{nomadJobGCSetupPath, "  # Nomad keeps a finished job for 24 hours", "  # Nomad keeps a finished job for 24 hours (its default is 4): status and\n  # cancel answer from the job, and the reliable-submit retention window must\n  # be longer. The job holds the caller's env and argv, so neither may carry\n  # a secret (.docs/execution_lifecycle/contracts.md section 5).\n  job_gc_threshold = \"24h\"\n  # Nomad keeps a finished job for 24 hours"}}, want: nomadJobGCSetupPath + oneThreshold},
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
		// Check 03 of PR #154: the setup hands Nomad a threshold from outside
		// its configuration, and server blocks after a string or a number.
		{name: "setup writes a later file with a server block", edits: []edit{{nomadJobGCSetupPath, mainInstall, "ensure_user_in_docker_group\nprintf 'server {\\n  job_gc_threshold = \"1h\"\\n}\\n' | nomad_config_write \"${NOMAD_CONFIG_DIR}/zz-gc.hcl\"\ninstall_nomad_service_config\n"}}, want: outside},
		{name: "setup writes a later JSON file", edits: []edit{{nomadJobGCSetupPath, mainInstall, "ensure_user_in_docker_group\nprintf '{\"server\": {\"job_gc_threshold\": \"1h\"}}\\n' | nomad_config_write \"${NOMAD_CONFIG_DIR}/server.json\"\ninstall_nomad_service_config\n"}}, want: outside},
		{name: "setup writes a later file in upper case", edits: []edit{{nomadJobGCSetupPath, mainInstall, "ensure_user_in_docker_group\nprintf 'SERVER { JOB_GC_THRESHOLD = \"1h\" }\\n' | nomad_config_write \"${NOMAD_CONFIG_DIR}/zz-gc.hcl\"\ninstall_nomad_service_config\n"}}, want: outside},
		{name: "setup's marker carries a server block", edits: []edit{{nomadJobGCSetupPath, "\nNOMAD_MANAGED_MARKER=\"", "\nNOMAD_MANAGED_MARKER+=$'\\nserver { batch_eval_gc_threshold = \"1h\" }'\nNOMAD_MANAGED_MARKER=\""}}, want: outside},
		{name: "setup server block right after a string", edits: []edit{{nomadJobGCSetupPath, setupEnd, "  tls_min_version        = \"tls13\"\n}\nname = \"es\"server { job_gc_threshold = \"1h\" }\nEOF\n"}}, want: nomadJobGCSetupPath + ": want one server block"},
		{name: "example server block right after a number", edits: []edit{{nomadJobGCExamplePath, exampleEnd, exampleEnd + "log_rotate_max_files = 1server { job_gc_threshold = \"1h\" }\n"}}, want: nomadJobGCExamplePath + ": want one server block"},
		{name: "example quoted server block right after a string", edits: []edit{{nomadJobGCExamplePath, exampleEnd, exampleEnd + "name = \"es\"\"server\" { eval_gc_threshold = \"1h\" }\n"}}, want: nomadJobGCExamplePath + ": want one server block"},
		// Check 04 of PR #154: a second threshold in shapes that Nomad 2.1.1
		// reads and the line matches miss.
		{name: "example server block right after a hexadecimal number", edits: []edit{{nomadJobGCExamplePath, exampleEnd, exampleEnd + "log_rotate_max_files = 0xaserver { job_gc_threshold = \"1h\" }\n"}}, want: twice(nomadJobGCExamplePath)},
		{name: "setup server block with a comment before its brace", edits: []edit{{nomadJobGCSetupPath, setupEnd, "  tls_min_version        = \"tls13\"\n}\nserver # note\n{ job_gc_threshold = \"1h\" }\nEOF\n"}}, want: twice(nomadJobGCSetupPath)},
		{name: "example server block with a // comment before its brace", edits: []edit{{nomadJobGCExamplePath, exampleEnd, exampleEnd + "server // note\n{ eval_gc_threshold = \"1h\" }\n"}}, want: twice(nomadJobGCExamplePath)},
		{name: "setup server assignment with a comment after its =", edits: []edit{{nomadJobGCSetupPath, setupEnd, "  tls_min_version        = \"tls13\"\n}\nserver = # note\n{ job_gc_threshold = \"1h\" }\nEOF\n"}}, want: twice(nomadJobGCSetupPath)},
		{name: "example threshold with its = on the next line", edits: []edit{{nomadJobGCExamplePath, boot, boot + "  batch_eval_gc_threshold\n  = \"1h\"\n"}}, want: twice(nomadJobGCExamplePath)},
		{name: "setup threshold with a comment before its =", edits: []edit{{nomadJobGCSetupPath, boot, boot + "  EVAL_GC_THRESHOLD # note\n  = \"1h\"\n"}}, want: twice(nomadJobGCSetupPath)},
		{name: "a new mention", mentions: []string{"README.md"}},
		{name: "a new mention in a test file", mentions: []string{"es/app/nomad_gc_extra_test.go"}},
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
			if test.accept {
				if len(problems) != 0 {
					t.Fatalf("the check refuses the change: %v", problems)
				}
				return
			}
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
		{"a server block at the start of the text", "server { }\n" + config("  job_gc_threshold = \"24h\"\n", ""), ""},
		{"a server block right after a string", config("  job_gc_threshold = \"24h\"\n", "") + "name = \"es\"server { }\n", ""},
		{"a server block right after a number", config("  job_gc_threshold = \"24h\"\n", "") + "log_rotate_max_files = 1server { }\n", ""},
		{"a block whose name ends in server", config("  job_gc_threshold = \"24h\"\n", "  observer {\n  }\n"), "24"},
		{"a block whose name ends in _server", config("  job_gc_threshold = \"24h\"\n", "  my_server {\n  }\n"), "24"},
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
