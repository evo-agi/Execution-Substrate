package executionsubstrate_test

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const supportedLocalHostDecisionRecord = ".docs/standing_rules/workstream_decisions.md"

// supportedLocalHostRetirement lists the sentences of section 5 of the host
// qualification spec that record the owner's decision of 2026-12-18: the Mac
// VM is no longer an ES host, and no host is qualified for the supported-local
// scripts. Each must appear exactly once.
var supportedLocalHostRetirement = []string{
	"## 5. The Former Local Reference Host On The Mac",
	"The owner retired the Mac VM as an ES host on 2026-12-18.",
	"The Mac VM is the Lima `qemu` Ubuntu 24.04 arm64 guest on the owner's Apple Silicon Mac; another VM on that Mac is not the Mac VM.",
	"ES has no supported local host now.",
	"Its one supported host is the Remote Alpha host (Ubuntu 24.04, linux/amd64), whose acceptance is in [Remote Supported-Host Alpha](remote_supported_host_alpha.md), not in this spec.",
	"are still in the repository, and the proof script still drives that VM; no host is qualified to run them.",
	"The procedure in sections 6 to 8 stays here while they are.",
}

// macHostRetirementNotes lists, per document, the sentences that tell a
// reader of a supported-local step or claim that the Mac VM is no longer an
// ES host. Each must appear exactly once in the compacted document.
var macHostRetirementNotes = []struct {
	path      string
	sentences []string
}{
	{".docs/system_overview/supported_linux_host_qualification.md", []string{
		"No host is qualified to run the supported-local setup script that this step uses (section 5).",
		"Supported-local on governed Ubuntu 24.04 linux/arm64 is no longer a claimed environment (section 5).",
	}},
	{".runbooks/system/Governed Execution ES System Bring-Up.md", []string{
		"The owner retired the Mac VM as an ES host on 2026-12-18, and no host is qualified for the supported-local path below now; its steps stay here while its scripts are in the repository ([host qualification](../../.docs/system_overview/supported_linux_host_qualification.md) section 5).",
		"The Mac VM was the supported local reference host until the owner retired it as an ES host on 2026-12-18, and no host is qualified for this wrapper now ([host qualification](../../.docs/system_overview/supported_linux_host_qualification.md) section 5).",
	}},
	{".runbooks/execution/Governed Execution ES Submit Runtime Identity Vault Login Workload.md", []string{
		"The Mac VM was the supported local reference host until the owner retired it as an ES host on 2026-12-18, and no host is qualified for this wrapper now ([host qualification](../../.docs/system_overview/supported_linux_host_qualification.md) section 5).",
	}},
	{".docs/system_overview/configuration.md", []string{
		"- the supported-local setup and proof scripts below ran on the Mac VM, which is no longer an ES host, and no host is qualified to run them now ([host qualification](supported_linux_host_qualification.md) section 5)",
		"No host is qualified for that path now.",
		"and the supported-local proof workspaces that `scripts/73_supported_local_proof.sh` writes live under `.out/es-proof-<id>/`;",
		"- on the Apple Silicon Mac that was the supported local reference host until 2026-12-18 " +
			"([host qualification](supported_linux_host_qualification.md) section 5), Lima `qemu` + Ubuntu 24.04 arm64 " +
			"qualified under the real `nomad.service` path without override, while the investigated Ubuntu 24.04 " +
			"VMware/aarch64 and Lima `vz` Ubuntu 24.04 arm64 local profiles exposed no usable natural-compute " +
			"inputs there; `dmidecode` and `cpufrequtils` only confirmed that gap and did not make those profiles " +
			"supported",
	}},
	{".docs/system_overview/capability_probing.md", []string{
		"ES makes no operational supported-local linux/arm64 claim since the owner retired the Mac VM as an ES host on 2026-12-18. These tests are not an automatic local source-preservation or integration pre-commit gate.",
	}},
	{"PLANS.md", []string{
		"The owner retired that Mac VM as an ES host on 2026-12-18 ([host qualification](.docs/system_overview/supported_linux_host_qualification.md) section 5): ES has no supported local host now, and its one supported host is the Remote Alpha host.",
	}},
	{"README.md", []string{
		"A Mac is not a supported ES host:",
	}},
	{".docs/execution_lifecycle/reliable_submit_operational_handoff.md", []string{
		"| Native prerequisite | Governed Ubuntu 24.04 linux/amd64 on the Remote Alpha host (section 8, `CP-NATIVE`), one ES installation",
	}},
	{".docs/standing_rules/execution_admission_and_custody.md", []string{
		"ES makes no operational supported-local linux/arm64 claim since the owner retired the Mac VM as an ES host on 2026-12-18.",
	}},
}

// currentMacHostClaims are wordings that present the Mac VM, or a profile on
// it, as a current ES host, a qualified profile or a claimed operating
// environment. No Markdown file may use them, in any letter case, except the
// two entries of the dated workstream decision record below. The search
// matches the wording, not whether the sentence tells history or denies the
// claim, so history and denials have to be worded differently: write that
// Lima `qemu` + Ubuntu 24.04 arm64 on the Apple Silicon Mac was the supported
// local reference profile until 2026-12-18, not that on the Mac VM it is the
// known supported local reference profile now.
var currentMacHostClaims = []string{
	"current supported local reference",
	"canonical host-side supported-local proof wrapper",
	"supported-local guest path is the grounded positive verification path",
	"Lima `qemu` + Ubuntu 24.04 arm64 now qualifies under the real `nomad.service` path",
	"is the known supported local reference profile",
	"linux/arm64 for an operational supported-local claim",
	"linux/arm64 for supported-local must supply",
	"linux/arm64 for the supported-local profile",
	"Linux arm64 supported-local,",
	"On a Mac, the supported local setup runs",
	"on the supported local reference host",
	"supported local profiles on this Mac",
	"currently qualifies as the real supported local profile",
	"canonical supported-local proof wrapper",
	"supported-local qualification path as the canonical higher-value proof",
	"remains the canonical supported-local validation path",
	"positive logs activation is still grounded through the supported-local",
}

// deicticMacNames name a Mac as "this" or "the current" one. They claim no
// ES host: a doc that names the owner's Mac this way, such as one for an
// agent host VM, is refused only because ES docs stand alone, and the
// message says so.
var deicticMacNames = []string{
	"on this Mac",
	"on the current Apple Silicon Mac",
}

// macHostDecisionEntries are the decision record's two entries for the local
// profiles on the Mac. They keep their original, dated wording: the first
// names itself superseded, and the second records profiles that were never
// supported.
var macHostDecisionEntries = []string{
	"- use Lima `qemu` + Ubuntu 24.04 arm64 as the current supported local reference host on this Mac (superseded on 2026-12-18, when the owner retired the Mac VM as an ES host; [host qualification](../system_overview/supported_linux_host_qualification.md) section 5)",
	"- keep the previously investigated VMware/aarch64 and Lima `vz` local profiles explicit as unsupported on this Mac because natural `cpu.totalcompute` stays `0`",
}

// wordingsIn returns the wordings found in text, in any letter case. A
// wording that ends in a letter must be followed by a character that is not
// one, so that "on this Mac" does not match "on this Machine". A hyphen or slash
// may be followed by one space, where a hard-wrapped doc breaks the line after it.
func wordingsIn(text string, wordings []string) []string {
	var found []string
	for _, wording := range wordings {
		pattern := "(?i)" + strings.NewReplacer("-", "- ?", "/", "/ ?").Replace(regexp.QuoteMeta(wording))
		if last := wording[len(wording)-1]; last >= 'a' && last <= 'z' || last >= 'A' && last <= 'Z' {
			pattern += "(?:[^A-Za-z]|$)"
		}
		if regexp.MustCompile(pattern).MatchString(text) {
			found = append(found, wording)
		}
	}
	return found
}

func currentMacHostClaimsIn(text string) []string { return wordingsIn(text, currentMacHostClaims) }

func deicticMacNamesIn(text string) []string { return wordingsIn(text, deicticMacNames) }

// macHostDocProblems returns what the Markdown file name, with text compacted here,
// gets wrong about the Mac: a dated decision entry that is missing or repeated,
// a retired Mac VM presented as a current ES host, or a Mac named as "this" or
// "the current" one.
func macHostDocProblems(name, text string) []string {
	text = compactText(text)
	var problems []string
	if name == supportedLocalHostDecisionRecord {
		for _, entry := range macHostDecisionEntries {
			if count := strings.Count(text, entry); count != 1 {
				problems = append(problems, fmt.Sprintf("%s carries its dated Mac entry %q %d times, want once", name, entry, count))
			}
			text = strings.Replace(text, entry, "", 1)
		}
	}
	if found := currentMacHostClaimsIn(text); len(found) != 0 {
		problems = append(problems, fmt.Sprintf("%s presents the retired Mac VM as a current ES host: %q; say it was the supported local reference host until 2026-12-18 (host qualification section 5)", name, found))
	}
	if found := deicticMacNamesIn(text); len(found) != 0 {
		problems = append(problems, fmt.Sprintf("%s names a Mac as \"this\" or \"the current\" one: %q; docs stand alone, so name the machine (\"the owner's Mac\"); of the Mac VM, say it was the supported local reference host until 2026-12-18", name, found))
	}
	return problems
}

// TestDocsClaimNoSupportedLocalHost keeps the docs from presenting the
// retired Mac VM as a current ES host: the host qualification spec records
// the retirement, the decision record marks its entry superseded, and no
// Markdown file states the Mac VM or a profile on it as current.
func TestDocsClaimNoSupportedLocalHost(t *testing.T) {
	qualification := compactText(mustRead(t, ".docs/system_overview/supported_linux_host_qualification.md"))
	for _, sentence := range supportedLocalHostRetirement {
		if count := strings.Count(qualification, sentence); count != 1 {
			t.Errorf("host qualification spec carries %q %d times, want once", sentence, count)
		}
	}

	for _, doc := range macHostRetirementNotes {
		text := compactText(mustRead(t, doc.path))
		for _, sentence := range doc.sentences {
			if count := strings.Count(text, sentence); count != 1 {
				t.Errorf("%s carries %q %d times, want once", doc.path, sentence, count)
			}
		}
	}

	// Each stale row is an old sentence that a wording was written for. Every
	// wording has a row that it alone matches, so dropping any one wording
	// leaves that row unmatched and fails here.
	matchedAlone := map[string]bool{}
	for _, stale := range []string{
		"On the current supported local reference host on this Mac, the canonical repo-owned path for this proof is now:",
		"Governed native Linux observation remains necessary for an operational claim about a deployment architecture: linux/amd64 for Remote Alpha and linux/arm64 for the supported-local profile.",
		"For an actual claimed operating environment and architecture, governed Ubuntu 24.04 linux/amd64 for Remote Alpha and governed Ubuntu 24.04 linux/arm64 for supported-local must supply real filesystem-custody syscall and mount-crossing observations.",
		"| Native prerequisite | Governed Ubuntu 24.04 Linux arm64 supported-local, one ES installation",
		"On this Mac, the supported-local guest path is the grounded positive verification path for the logs step.",
		"Current known unsupported local profiles on this Mac:",
		"On the supported local reference host, the preferred command path there is now:",
		"ON THE CURRENT SUPPORTED LOCAL REFERENCE HOST",
		"`scripts/73_supported_local_proof.sh run` is the canonical host-side supported-local proof wrapper on this Mac;",
		"on the Mac VM, Lima `qemu` + Ubuntu 24.04 arm64 now qualifies under the real `nomad.service` path without override",
		"On the Mac VM, Lima `qemu` + Ubuntu 24.04 arm64 is the known supported local reference profile for this path.",
		"tests remain necessary on governed Ubuntu 24.04 linux/amd64 for an operational Remote Alpha claim and linux/arm64 for an operational supported-local claim.",
		"On a Mac, the supported local setup runs inside an Ubuntu VM;",
		"- on the Mac VM, Lima `qemu` + Ubuntu 24.04 arm64 currently qualifies as the real supported local profile",
		"- canonical supported-local proof wrapper on the Mac VM: `scripts/73_supported_local_proof.sh run`",
		"the secret-read proof now sits directly on top of the supported-local qualification path as the canonical higher-value proof on the Mac VM.",
		"but on the Mac VM the wrapper remains the canonical supported-local validation path because it stages a fresh host-worktree snapshot",
		"On the Mac VM, positive logs activation is still grounded through the supported-local guest path above.",
		// The same old sentences with the place renamed or dropped, as the deictic message invites.
		"`scripts/73_supported_local_proof.sh run` is the canonical host-side supported-local proof wrapper on the owner's Mac;",
		"`scripts/73_supported_local_proof.sh run` is the canonical host-side supported-local proof wrapper;",
		"- canonical supported-local proof wrapper: `scripts/73_supported_local_proof.sh run`",
		"the secret-read proof now sits directly on top of the supported-local qualification path as the canonical higher-value proof.",
	} {
		found := currentMacHostClaimsIn(stale)
		if len(found) == 0 {
			t.Errorf("the search misses %q", stale)
		}
		if len(found) == 1 {
			matchedAlone[found[0]] = true
		}
	}
	for _, wording := range currentMacHostClaims {
		if !matchedAlone[wording] {
			t.Errorf("no stale row is matched by %q alone; add the old sentence it was written for", wording)
		}
	}
	deicticAlone := map[string]bool{}
	for _, deictic := range []string{
		"the canonical host wrapper on this Mac.",
		"On the current Apple Silicon Mac, the agent host VM runs under vfkit.",
		"The agent host VM on this Mac ships its logs",
	} {
		found := deicticMacNamesIn(deictic)
		if len(found) == 0 || len(currentMacHostClaimsIn(deictic)) != 0 {
			t.Errorf("the search does not read %q as a Mac named by \"this\" or \"current\" alone", deictic)
		}
		if len(found) == 1 {
			deicticAlone[found[0]] = true
		}
	}
	for _, wording := range deicticMacNames {
		if !deicticAlone[wording] {
			t.Errorf("no deictic row is matched by %q alone; add one", wording)
		}
	}
	for _, current := range []string{
		supportedLocalHostRetirement[1],
		supportedLocalHostRetirement[2],
		"Lima `qemu` + Ubuntu 24.04 arm64 on an Apple Silicon Mac was the supported local reference profile for this path until 2026-12-18; no host is qualified for it now.",
		// Sentences a doc for an agent host VM on the owner's Mac could hold.
		"The agent host is a Linux VM on the owner's Mac; it is not an ES host.",
		"Lima `vz` + Ubuntu 24.04 arm64 is the agent host profile on the owner's Apple Silicon Mac.",
		"The agent host VM is linux/arm64; ES admits its runs on linux/amd64.",
		"A Mac VM can host the agent; it does not host ES.",
		"The agent host VM runs Linux arm64; ES runs on the Remote Alpha host (linux/amd64).",
		"Lima `qemu` + Ubuntu 24.04 arm64 now qualifies as the agent host profile on the owner's Apple Silicon Mac; it is not an ES host.",
		// "This machine" is not "this Mac".
		"The bring-up runs on this machine.",
		// Sentences a doc for the Remote Alpha host could hold.
		"On the Remote Alpha host, positive logs activation is still grounded through the remote supported-host path.",
		"The secret-read proof sits on top of the Remote Alpha qualification path as the canonical higher-value proof on the Remote Alpha host.",
	} {
		if found := append(currentMacHostClaimsIn(current), deicticMacNamesIn(current)...); len(found) != 0 {
			t.Errorf("the search refuses the current wording %q: %q", current, found)
		}
	}

	// The per-file check refuses each kind of problem on its own and passes
	// the decision record's dated entries. A repeated entry is refused, and
	// its second copy is then searched like any other text.
	for _, tc := range []struct {
		name, text string
		problems   int
		want       string
	}{
		{"README.md", "On the current supported local reference host, run the proof.", 1, "presents the retired Mac VM as a current ES host"},
		{"README.md", "The agent host VM on this Mac ships its logs.", 1, "names a Mac as \"this\" or \"the current\" one"},
		{"README.md", "On the current supported\nlocal reference host, run the proof.", 1, "presents the retired Mac VM as a current ES host"},
		{"README.md", "the canonical supported-\nlocal proof wrapper: `scripts/73_supported_local_proof.sh run`", 1, "presents the retired Mac VM as a current ES host"},
		{"README.md", "Use linux/\narm64 for the supported-local profile.", 1, "presents the retired Mac VM as a current ES host"},
		{"README.md", "the canonical host-\nside supported-\nlocal proof wrapper", 1, "presents the retired Mac VM as a current ES host"},
		{supportedLocalHostDecisionRecord, macHostDecisionEntries[0], 1, "carries its dated Mac entry"},
		{supportedLocalHostDecisionRecord, macHostDecisionEntries[1], 1, "carries its dated Mac entry"},
		{supportedLocalHostDecisionRecord, macHostDecisionEntries[0] + " " + macHostDecisionEntries[1] + " " + macHostDecisionEntries[1], 2, "carries its dated Mac entry"},
	} {
		if problems := macHostDocProblems(tc.name, tc.text); len(problems) != tc.problems || !strings.Contains(problems[0], tc.want) {
			t.Errorf("the check of %s for %q gives %q, want %d problems, the first saying %q", tc.name, tc.text, problems, tc.problems, tc.want)
		}
	}
	if problems := macHostDocProblems(supportedLocalHostDecisionRecord, macHostDecisionEntries[0]+" "+macHostDecisionEntries[1]); len(problems) != 0 {
		t.Errorf("the check refuses the decision record's dated entries: %q", problems)
	}

	files := repositoryTextFiles(t)
	names := make([]string, 0, len(files))
	for name := range files {
		if strings.HasSuffix(name, ".md") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	searched := map[string]bool{}
	for _, name := range names {
		searched[name] = true
		for _, problem := range macHostDocProblems(name, string(files[name])) {
			t.Error(problem)
		}
	}
	markdown := 0
	for name := range files {
		if strings.HasSuffix(name, ".md") {
			markdown++
		}
	}
	if len(searched) != markdown {
		t.Errorf("the search read %d Markdown files of %d", len(searched), markdown)
	}
	for _, want := range []string{
		"README.md",
		"PLANS.md",
		supportedLocalHostDecisionRecord,
		".docs/system_overview/supported_linux_host_qualification.md",
		".runbooks/system/Governed Execution ES System Bring-Up.md",
		".runbooks/execution/Governed Execution ES Submit Runtime Identity Vault Login Workload.md",
		".examples/control_plane_static_script/README.md",
		".docs/execution_lifecycle/contracts.md",
		".docs/execution_lifecycle/reliable_submit_operational_handoff.md",
		".docs/standing_rules/execution_admission_and_custody.md",
		".docs/system_overview/architecture.md",
		".docs/system_overview/capability_probing.md",
		".docs/system_overview/configuration.md",
		".docs/system_overview/contracts.md",
		".runbooks/execution/Governed Execution ES Submit Static Script Workload.md",
	} {
		if !searched[want] {
			t.Errorf("the search did not read %s", want)
		}
	}
}
