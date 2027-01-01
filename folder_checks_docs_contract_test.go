package executionsubstrate_test

import "testing"

// The section says why the scripts look at a folder twice.
// scripts/folder_inside_test.go tests those checks.
func TestDocsSayHowTheScriptsJudgeAFolder(t *testing.T) {
	page := mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")
	if difference := docTextDifference(compactDocSection(t, page, "## How The Scripts Judge A Folder", "## Host Updates"), []string{
		"## How The Scripts Judge A Folder",
		"The scripts on this page look at some folders twice: by name, and from inside, at the entry `.`.",
		"The two can differ where a file system is mounted only once someone goes in (an automount): by its name such a folder can be root's while what is mounted there belongs to another account.",
	}); difference != "" {
		t.Error(difference)
	}
	assertContainsAll(t, "what to do on a host that differs", compactDocSection(t, page, "### The one layout", "### Nomad's release"),
		"- a folder that cannot be entered: repair or end what mounts a file system there, then run `check` again: until then its other lines may be incomplete or wrong;")
}
