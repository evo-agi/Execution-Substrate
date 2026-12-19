package executionsubstrate_test

import (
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
// environment. No Markdown file may use them, except the entry of the dated
// workstream decision record that names itself superseded.
var currentMacHostClaims = []string{
	"current supported local reference",
	"on the current Apple Silicon Mac",
	"supported-local proof wrapper on this Mac",
	"supported-local guest path is the grounded positive verification path",
	"Lima `qemu` + Ubuntu 24.04 arm64 now qualifies",
	"is the known supported local reference profile",
	"linux/arm64 for an operational supported-local claim",
	"linux/arm64 for supported-local must supply",
	"linux/arm64 for the supported-local profile",
	"Linux arm64 supported-local,",
	"On a Mac, the supported local setup runs",
}

// supersededMacHostDecision is the decision record's entry for the Mac VM,
// which keeps its original wording and names itself superseded.
const supersededMacHostDecision = "- use Lima `qemu` + Ubuntu 24.04 arm64 as the current supported local reference host on this Mac (superseded on 2026-12-18, when the owner retired the Mac VM as an ES host; [host qualification](../system_overview/supported_linux_host_qualification.md) section 5)"

func currentMacHostClaimsIn(text string) []string {
	var found []string
	for _, claim := range currentMacHostClaims {
		if strings.Contains(text, claim) {
			found = append(found, claim)
		}
	}
	return found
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

	for _, stale := range []string{
		"On the current supported local reference host on this Mac, the canonical repo-owned path for this proof is now:",
		"Governed native Linux observation remains necessary for an operational claim about a deployment architecture: linux/amd64 for Remote Alpha and linux/arm64 for the supported-local profile.",
		"For an actual claimed operating environment and architecture, governed Ubuntu 24.04 linux/amd64 for Remote Alpha and governed Ubuntu 24.04 linux/arm64 for supported-local must supply real filesystem-custody syscall and mount-crossing observations.",
		"| Native prerequisite | Governed Ubuntu 24.04 Linux arm64 supported-local, one ES installation",
		"On this Mac, the supported-local guest path is the grounded positive verification path for the logs step.",
	} {
		if len(currentMacHostClaimsIn(stale)) == 0 {
			t.Errorf("the search misses %q", stale)
		}
	}
	for _, current := range []string{
		supportedLocalHostRetirement[1],
		"Lima `qemu` + Ubuntu 24.04 arm64 on an Apple Silicon Mac was the supported local reference profile for this path until 2026-12-18; no host is qualified for it now.",
	} {
		if found := currentMacHostClaimsIn(current); len(found) != 0 {
			t.Errorf("the search refuses the current wording %q: %q", current, found)
		}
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
		text := compactText(string(files[name]))
		if name == supportedLocalHostDecisionRecord {
			if count := strings.Count(text, supersededMacHostDecision); count != 1 {
				t.Errorf("%s carries its superseded Mac VM entry %d times, want once", name, count)
			}
			text = strings.Replace(text, supersededMacHostDecision, "", 1)
		}
		searched[name] = true
		if found := currentMacHostClaimsIn(text); len(found) != 0 {
			t.Errorf("%s presents the retired Mac VM as current: %q", name, found)
		}
	}
	for _, want := range []string{
		"README.md",
		"PLANS.md",
		supportedLocalHostDecisionRecord,
		".docs/system_overview/supported_linux_host_qualification.md",
		".runbooks/system/Governed Execution ES System Bring-Up.md",
	} {
		if !searched[want] {
			t.Errorf("the search did not read %s", want)
		}
	}
}
