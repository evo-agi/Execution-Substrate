package executionsubstrate_test

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// githubHeadingSlug returns the anchor GitHub gives a Markdown heading title:
// link syntax keeps only its text, code-span backticks go, the rest is lower
// case, every character that is not a letter, a digit, a space, a hyphen or
// an underscore is dropped, and each space becomes a hyphen. So
// "4A. Producer Contract Declaration" becomes "4a-producer-contract-declaration"
// and "v1 — Tranche A" becomes "v1--tranche-a".
func githubHeadingSlug(title string) string {
	title = markdownLinkText.ReplaceAllString(title, "$1")
	title = strings.ToLower(strings.ReplaceAll(title, "`", ""))
	var slug strings.Builder
	for _, r := range title {
		switch {
		case r == ' ':
			slug.WriteByte('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			slug.WriteRune(r)
		}
	}
	return slug.String()
}

var markdownLinkText = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)

// githubHeadingAnchors returns the anchors of every heading in a Markdown
// document, as GitHub numbers repeats: the second heading with a slug gets
// "-1", the third "-2", and so on.
func githubHeadingAnchors(doc string) map[string]bool {
	anchors := map[string]bool{}
	seen := map[string]int{}
	for _, heading := range markdownHeadingTitles(doc) {
		slug := githubHeadingSlug(strings.TrimSpace(strings.TrimLeft(heading, "#")))
		anchor := slug
		if n, ok := seen[slug]; ok {
			anchor = slug + "-" + strconv.Itoa(n+1)
			seen[slug] = n + 1
		} else {
			seen[slug] = 0
		}
		anchors[anchor] = true
	}
	return anchors
}

// TestMarkdownHeadingLinksResolve requires the fragment of every relative
// link to a Markdown file of the repository, and of every same-file "#"
// link, to name a heading of that file. Documents cite one another by section
// heading because lines move; a renamed heading must take its links with it.
func TestMarkdownHeadingLinksResolve(t *testing.T) {
	files := repositoryTextFiles(t)
	names := make([]string, 0, len(files))
	for name := range files {
		if strings.HasSuffix(name, ".md") {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	anchors := map[string]map[string]bool{}
	checked := 0
	var broken []string
	for _, name := range names {
		for _, target := range markdownLinkTargets(string(files[name])) {
			hash := strings.Index(target, "#")
			if hash < 0 || markdownURLScheme.MatchString(target) {
				continue
			}
			targetPath, fragment := target[:hash], target[hash+1:]
			if query := strings.Index(targetPath, "?"); query >= 0 {
				targetPath = targetPath[:query]
			}
			resolved := name
			if targetPath != "" {
				decoded, err := url.PathUnescape(targetPath)
				if err != nil {
					continue // TestMarkdownRelativeLinksResolve reports it.
				}
				resolved = path.Clean(path.Join(path.Dir(name), decoded))
			}
			if !strings.HasSuffix(resolved, ".md") {
				continue
			}
			content, ok := files[resolved]
			if !ok {
				continue // outside the repository or missing: TestMarkdownRelativeLinksResolve reports it.
			}
			if anchors[resolved] == nil {
				anchors[resolved] = githubHeadingAnchors(string(content))
			}
			checked++
			decodedFragment, err := url.PathUnescape(fragment)
			if err != nil || !anchors[resolved][decodedFragment] {
				broken = append(broken, name+": "+target+" (no heading with that anchor in "+resolved+")")
			}
		}
	}
	if checked < 80 {
		t.Fatalf("checked %d links to a Markdown heading, want the repository's 80 or more; the link or heading pattern no longer matches", checked)
	}
	if len(broken) > 0 {
		t.Fatalf("Markdown links whose heading anchor does not exist:\n%s", strings.Join(broken, "\n"))
	}
}

func TestGithubHeadingAnchorsFollowGithubRules(t *testing.T) {
	for title, want := range map[string]string{
		"Primary Program Orientation":                     "primary-program-orientation",
		"4A. Producer Contract Declaration":               "4a-producer-contract-declaration",
		"5. `submit-ready` meaning":                       "5-submit-ready-meaning",
		"Remote Alpha access contract v1 — Tranche A":     "remote-alpha-access-contract-v1--tranche-a",
		"Example: Runtime Identity":                       "example-runtime-identity",
		"Current-State Facts To Preserve During Redesign": "current-state-facts-to-preserve-during-redesign",
		"The [`AGENTS.md`](AGENTS.md) rules":              "the-agentsmd-rules",
		"es_execution_admission_model":                    "es_execution_admission_model",
	} {
		if got := githubHeadingSlug(title); got != want {
			t.Errorf("githubHeadingSlug(%q) = %q, want %q", title, got, want)
		}
	}
	got := githubHeadingAnchors("# Plan\n\n## Purpose\n\n```\n## Not a heading\n```\n\n### Purpose\n\nPurpose\n-------\n")
	want := map[string]bool{"plan": true, "purpose": true, "purpose-1": true, "purpose-2": true}
	if len(got) != len(want) {
		t.Fatalf("githubHeadingAnchors = %v, want %v", got, want)
	}
	for anchor := range want {
		if !got[anchor] {
			t.Errorf("githubHeadingAnchors lacks %q (got %v)", anchor, got)
		}
	}
}

// The commercialization documents: the claim ledger and the page about the
// first buyer. They cite this repository and Infrastructure Manager by
// section, never by line.
const (
	claimLedgerPath = ".docs/commercialization/claim-ledger.md"
	firstBuyerPath  = ".docs/commercialization/first-buyer-and-failure-mode.md"
)

// lineCitation is a citation by line: a code span with a path that ends in
// ":<line>" or "#L<line>", a code span with only a line number or range such
// as `51-82`, or a link target that ends in "#L<line>".
var lineCitation = regexp.MustCompile("`(?:[^`\\n]*(?::|#L)\\d[^`\\n]*|L?\\d+(?:\\s*[-–]\\s*L?\\d+)?)`|\\]\\([^()\\s]*#L\\d[^()\\s]*\\)")

// lineCitationProblems returns one message for each citation by line in a
// document, in order, and for each table cell that holds only line numbers or
// ranges, or "line" or "lines" with a number.
func lineCitationProblems(document string) []string {
	var problems []string
	for i, line := range strings.Split(document, "\n") {
		for _, citation := range lineCitation.FindAllString(line, -1) {
			problems = append(problems, fmt.Sprintf("line %d cites by line (%s); cite the section instead", i+1, citation))
		}
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}
		for _, cell := range strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|") {
			cell = strings.TrimSpace(cell)
			if !lineCitation.MatchString(cell) && (numericCell.MatchString(cell) || linesInWords.MatchString(cell)) {
				problems = append(problems, fmt.Sprintf("line %d has a table cell with line numbers (%s); cite the section instead", i+1, cell))
			}
		}
	}
	return problems
}

var linesInWords = regexp.MustCompile(`(?i)\blines?\s+L?\d`)

// TestCommercializationDocsCiteSections keeps the citations of the
// commercialization documents on section headings: lines move with every edit.
// TestMarkdownHeadingLinksResolve checks that each linked heading exists.
func TestCommercializationDocsCiteSections(t *testing.T) {
	ledger := mustRead(t, claimLedgerPath)
	for name, document := range map[string]string{claimLedgerPath: ledger, firstBuyerPath: mustRead(t, firstBuyerPath)} {
		for _, problem := range lineCitationProblems(document) {
			t.Errorf("%s: %s", name, problem)
		}
	}
	assertContainsAll(t, "claim ledger citation rule", compactText(ledger),
		"References cite sections, never lines, because lines move with every edit.",
		"its sections were read at its commit `9623f5c59d4290ff0e07d9ffd46b2f20e0c246aa`.",
	)
	if links := strings.Count(ledger, "](../"); links < 34 {
		t.Errorf("%s has %d links into this repository, want the 34 or more it cites", claimLedgerPath, links)
	}
}

// TestLineCitationGuardFindsEachCitation shows that the guard above finds
// every citation by line that it is meant to refuse, each one once, and
// nothing else.
func TestLineCitationGuardFindsEachCitation(t *testing.T) {
	link := "[Lifecycle contracts § 5](../execution_lifecycle/contracts.md#5-prepare-contract)"
	clean := strings.Join([]string{
		"# Ledger",
		"Read at commit `9623f5c59d4290ff0e07d9ffd46b2f20e0c246aa`; see `scripts/72_supported_local_setup.sh`.",
		"The guideline 5 and the pipelines 2 and 3 are no line numbers.",
		"| ID | Claim | Source |",
		"| --- | --- | --- |",
		"| B1 | A cancel answers 200 | " + link + " and " + link + " |",
		"| B2 | One profile, `static-script/default` | IM `.docs/commands.md`, \"Remote Alpha\" |",
		"| B3 | Deadlines 5 to 10 | Sections 3 to 5, 7 and 10 to 12 |",
	}, "\n")
	if got := lineCitationProblems(clean); len(got) != 0 {
		t.Errorf("lineCitationProblems finds %q in a clean document", got)
	}
	dirty := strings.Join([]string{
		"See `README.md:1` and " + link + ".",
		"| C1 | " + link + ", `51-82`; `x.md:3-4` | `51-82` |",
		"| C2 | `.docs/mvp.md#L40` | `L70`, `90–95` | `7` |",
		"| C3 | [code](../../es/api/server.go#L12-L20) | " + link + " |",
		"| C4 | 1-229 | 12 | L12, L40-L68 |",
		"  | C5 | Lines 1-229 | see line 7 |",
	}, "\n")
	want := []string{
		"line 1 cites by line (`README.md:1`); cite the section instead",
		"line 2 cites by line (`51-82`); cite the section instead",
		"line 2 cites by line (`x.md:3-4`); cite the section instead",
		"line 2 cites by line (`51-82`); cite the section instead",
		"line 3 cites by line (`.docs/mvp.md#L40`); cite the section instead",
		"line 3 cites by line (`L70`); cite the section instead",
		"line 3 cites by line (`90–95`); cite the section instead",
		"line 3 cites by line (`7`); cite the section instead",
		"line 4 cites by line (](../../es/api/server.go#L12-L20)); cite the section instead",
		"line 5 has a table cell with line numbers (1-229); cite the section instead",
		"line 5 has a table cell with line numbers (12); cite the section instead",
		"line 5 has a table cell with line numbers (L12, L40-L68); cite the section instead",
		"line 6 has a table cell with line numbers (Lines 1-229); cite the section instead",
		"line 6 has a table cell with line numbers (see line 7); cite the section instead",
	}
	if got := lineCitationProblems(dirty); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("lineCitationProblems = %q, want %q", got, want)
	}
}

// controlPlaneMentions is every place where the claim ledger and the MVP page
// may still name the retired Control Plane, or CP: what was retired, what
// ES never was for it, and that Infrastructure Manager still writes its
// report for it. The first-buyer page does not name it.
var controlPlaneMentions = map[string][]string{
	claimLedgerPath: {
		"belonged to claims about Control Plane, a console and orchestrator that is retired as a client of ES, or were folded into another claim.",
		"IM still builds its profile and readiness report for Control Plane (G-19)",
		"An IM report that does not need Control Plane.",
	},
	".docs/mvp.md": {
		"Control Plane was the MVP's UI and orchestration layer when this claim was frozen. It is retired as an ES consumer",
		"CP-owned final ES policy",
		"semantic understanding of all Control Plane prompts",
		"external evaluator service, CP-defined ES policy input, request-supplied policy entries",
		"external evaluator service, CP-defined ES policy input, or request-supplied policy entry path",
		"IM's supported-local flow set up ES in a VM on a Mac for Control Plane. Both are retired",
		"`control-plane.remote-supported-host-profile.v1` Remote Alpha profile emitter",
		"IM still writes its Remote Alpha profile and readiness report for Control Plane; until IM changes that, the report cannot accept an ES that has no Control Plane client.",
	},
	firstBuyerPath: nil,
}

var controlPlaneName = regexp.MustCompile(`(?i)\bcontrol[- ]plane\b|\bCPs?\b`)

// TestCommercializationDocsAreAboutES keeps the retired Control Plane, its
// parts and its contracts out of the documents that say what ES is and may
// claim.
func TestCommercializationDocsAreAboutES(t *testing.T) {
	for name, mentions := range controlPlaneMentions {
		document := compactText(mustRead(t, name))
		assertContainsNone(t, name, document, "Temporal", "WebAuthn", "ExecutionFlowSnapshot", "run console", "../../Control Plane/")
		for _, mention := range mentions {
			if strings.Count(document, mention) != 1 {
				t.Errorf("%s has %d times, want once: %q", name, strings.Count(document, mention), mention)
			}
			document = strings.Replace(document, mention, "", 1)
		}
		if at := controlPlaneName.FindStringIndex(document); at != nil {
			t.Errorf("%s names the retired Control Plane in a place that is not listed: ...%s", name, document[max(0, at[0]-80):min(len(document), at[1]+80)])
		}
	}
	assertContainsNone(t, "commercialization documents", mustRead(t, claimLedgerPath)+mustRead(t, firstBuyerPath), "intervention")
}
