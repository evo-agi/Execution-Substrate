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
}

// What the page says about when the host updates stop, and about what they can
// leave stopped. scripts/remote_alpha_host_updates*_test.go tests the commands.
func TestDocsSayWhenTheHostUpdatesStop(t *testing.T) {
	page := mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")
	assertContainsAll(t, "how a run that fails ends", compactDocSection(t, page, "## Host Updates", "### The one layout"),
		"When the folder of the backups fails during an upgrade or a rollback, as when its disk or its mount breaks, ES and Nomad can stay stopped, and these lines can be missing. Run `check` once that folder works again.")
	assertContainsAll(t, "what to do on a host that differs", compactDocSection(t, page, "### The one layout", "### Nomad's release"),
		"`upgrade-nomad`, `rollback-nomad`, `install-window` and `run-window` stop when they find a difference.",
		"- a folder that cannot be entered: repair or end what mounts a file system there, then run `check` again: until then its other lines may be incomplete or wrong;")
	assertContainsAll(t, "when Nomad is not upgraded, and what a rollback compares", compactDocSection(t, page, "### Nomad's release", "### The update window"),
		"`upgrade-nomad` does not upgrade when - it finds another layout on the host (the section above), or no Nomad;",
		"starts what it stopped (section \"Host Updates\" says what can happen when the folder of the backups fails).",
		"A rollback compares the backup with its manifest before it stops anything.")
}
