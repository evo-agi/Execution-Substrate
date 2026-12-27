package executionsubstrate_test

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// CGS, the credential governance service, is retired and its code is gone.
// The Workstream D decision record says so and says what must not come back.
// This file keeps CGS out of the rest of the repository: only the lines and
// files listed below may name it, and everything else is refused.

// retiredCGSName finds the names CGS had here: its short name, alone or
// inside a longer word such as newCGSClient or 07_start_cgs.sh, its long
// name, its one route, and its policy file and the setting that named it. A
// new name for the same service gets past it; review catches that.
var retiredCGSName = regexp.MustCompile(`(?i)cgs|credential[\s_-]*governance|credential/authorize|\bid\.conf\b|\bid_conf`)

// retiredCGSLines are the only lines that may name CGS, by file and without
// the space around them. Each must be there exactly once, so a line that
// changes or goes away takes its entry with it.
var retiredCGSLines = map[string][]string{
	".docs/standing_rules/workstream_decisions.md": {
		"- CGS, the credential governance service, is retired: the project owner decided on 2026-11-27 to remove it, and its code and its contract are gone. " +
			"No CGS v2 or other versioned CGS contract will be built, and nothing reuses its authorize request shape or its `id.conf` policy format. " +
			"The slices D1b and D1d set rules for the CGS v1 surface until its removal and ended with it.",
	},
	".docs/system_overview/contracts.md": {
		"This section held the contract of CGS, which is retired and removed ([Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record)). " +
			"The number stays unused, so that references to the later sections keep their meaning.",
	},
	".docs/system_overview/boundaries.md": {
		"This section described CGS, which is retired and removed ([Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record)). " +
			"The number stays unused, so that references to the later sections keep their meaning.",
	},
	// The history of the plan, not a plan for CGS.
	"PLANS.md": {
		"It supersedes the earlier slice-lock plan that treated ACS, ARS, AGS, EGS, CGS, ES, and the now-removed legacy signing kernel as near-final architectural endpoints.",
	},
	// A caller path that the test lets read ARS. No caller uses it.
	"ars/app/app_integration_test.go": {
		`"service/credential-governance",`,
	},
}

// retiredCGSFiles are the files that may name CGS anywhere, each with its
// reason.
var retiredCGSFiles = map[string]string{
	".docs/history/plans-record.md":        "the closed record of past planning, which is never edited",
	"cgs_retirement_docs_contract_test.go": "this file",
}

// retiredCGSViolations checks files, which maps each repository-relative path
// to its text, against the two lists. It returns one line per violation,
// sorted. It leaves out go.sum, whose checksums can spell any three letters.
func retiredCGSViolations(files map[string]string, lines map[string][]string, whole map[string]string) []string {
	var violations []string
	for file, text := range files {
		if _, listed := whole[file]; listed || file == "go.sum" {
			continue
		}
		if name := retiredCGSName.FindString(file); name != "" {
			violations = append(violations, fmt.Sprintf("%s: the file's path has %q", file, name))
		}
		textLines := strings.Split(text, "\n")
		for _, match := range retiredCGSName.FindAllStringIndex(text, -1) {
			number := strings.Count(text[:match[0]], "\n")
			if !slices.Contains(lines[file], strings.TrimSpace(textLines[number])) {
				violations = append(violations, fmt.Sprintf("%s:%d: names CGS: %q", file, number+1, text[match[0]:match[1]]))
			}
		}
	}
	for file, listed := range lines {
		for _, want := range listed {
			found := 0
			for _, line := range strings.Split(files[file], "\n") {
				if strings.TrimSpace(line) == want {
					found++
				}
			}
			if found != 1 {
				violations = append(violations, fmt.Sprintf("%s: the listed line is there %d times, want once: %q", file, found, want))
			}
		}
	}
	for file := range whole {
		if !retiredCGSName.MatchString(files[file]) {
			violations = append(violations, fmt.Sprintf("%s: is listed but does not name CGS; remove it from retiredCGSFiles", file))
		}
	}
	sort.Strings(violations)
	return violations
}

func TestRetiredCGSStaysOut(t *testing.T) {
	names, _ := repositoryFiles(t)
	files := make(map[string]string, len(names))
	for _, name := range names {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(text)
	}
	if violations := retiredCGSViolations(files, retiredCGSLines, retiredCGSFiles); len(violations) > 0 {
		t.Fatalf("CGS is retired (Workstream D decision record in .docs/standing_rules/workstream_decisions.md), and only the lines and files that cgs_retirement_docs_contract_test.go lists may name it:\n%s", strings.Join(violations, "\n"))
	}
}

// TestRetiredCGSRefusals starts from a small repository that keeps the rule
// and shows what breaks it.
func TestRetiredCGSRefusals(t *testing.T) {
	lines := map[string][]string{"record.md": {"- CGS is retired."}}
	whole := map[string]string{"history.md": "history"}
	valid := func() map[string]string {
		return map[string]string{
			"record.md":  "# Record\n\n  - CGS is retired.\n",
			"history.md": "CGS was a service.\nCGS had id.conf.\n",
			"code.go":    "// grid.conf, id.config, id-conf and a paid_confirmation; a credential is governed.\n",
			"go.sum":     "example v1.0.0 h1:abCGSdef=\n",
		}
	}
	if got := retiredCGSViolations(valid(), lines, whole); len(got) != 0 {
		t.Fatalf("the valid repository is refused: %q", got)
	}

	for name, test := range map[string]struct{ file, text, want string }{
		"a service folder":                         {"cgs/app/app.go", "package app\n", `cgs/app/app.go: the file's path has "cgs"`},
		"a program":                                {"cmd/cgs/main.go", "package main\n", `cmd/cgs/main.go: the file's path has "cgs"`},
		"a script":                                 {"scripts/07_start_cgs.sh", "true\n", `scripts/07_start_cgs.sh: the file's path has "cgs"`},
		"a policy file":                            {"policy/id.conf", "type: x\n", `policy/id.conf: the file's path has "id.conf"`},
		"the short name in a sentence":             {"doc.md", "ES calls\nCGS first.\n", `doc.md:2: names CGS: "CGS"`},
		"the short name in lower case":             {"doc.md", "the image bundles `cgs`\n", `doc.md:1: names CGS: "cgs"`},
		"the short name in an identifier":          {"code.go", "func newCGSClient() {}\n", `code.go:1: names CGS: "CGS"`},
		"the long name":                            {"doc.md", "Credential Governance Service\n", `doc.md:1: names CGS: "Credential Governance"`},
		"the long name in one word":                {"code.go", "type CredentialGovernance struct{}\n", `code.go:1: names CGS: "CredentialGovernance"`},
		"the long name in an identity":             {"code.go", "\"service/credential-governance\"\n", `code.go:1: names CGS: "credential-governance"`},
		"the long name with an underscore":         {"code.py", "credential_governance = 1\n", `code.py:1: names CGS: "credential_governance"`},
		"the long name over two lines":             {"doc.md", "the credential\n  governance service\n", `doc.md:1: names CGS: "credential\n  governance"`},
		"the route":                                {"code.go", "\"/v1/credential/authorize\"\n", `code.go:1: names CGS: "credential/authorize"`},
		"the policy file in a sentence":            {"doc.md", "reads `id.conf` at startup\n", `doc.md:1: names CGS: "id.conf"`},
		"the setting that names the policy file":   {"config.json", "{\"policy\": {\"id_conf_path\": \"x\"}}\n", `config.json:1: names CGS: "id_conf"`},
		"a listed line in another file":            {"doc.md", "- CGS is retired.\n", `doc.md:1: names CGS: "CGS"`},
		"another line in a file with a listed one": {"record.md", "- CGS is retired.\n- CGS v2 is next.\n", `record.md:2: names CGS: "CGS"`},
		"a listed line that says more":             {"record.md", "- CGS is retired. Not yet.\n", `record.md:1: names CGS: "CGS"`},
		"a listed line that is gone":               {"record.md", "# Record\n", `record.md: the listed line is there 0 times`},
		"a listed line that is there twice":        {"record.md", "- CGS is retired.\n- CGS is retired.\n", `record.md: the listed line is there 2 times`},
		"a listed file with nothing to allow":      {"history.md", "Nothing.\n", `history.md: is listed but does not name CGS`},
	} {
		t.Run(name, func(t *testing.T) {
			files := valid()
			files[test.file] = test.text
			got := retiredCGSViolations(files, lines, whole)
			for _, violation := range got {
				if strings.HasPrefix(violation, test.want) {
					return
				}
			}
			t.Fatalf("got %q, want a violation that starts with %q", got, test.want)
		})
	}
}
