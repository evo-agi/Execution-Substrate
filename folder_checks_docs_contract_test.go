package executionsubstrate_test

import "testing"

// The section says in full how the scripts judge a folder, and which checks do
// so. scripts/folder_inside_test.go tests those checks.
func TestDocsSayHowTheScriptsJudgeAFolder(t *testing.T) {
	page := mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")
	if difference := docTextDifference(compactDocSection(t, page, "## How The Scripts Judge A Folder", "## Host Updates"), []string{
		"## How The Scripts Judge A Folder",
		"The checks listed here ask who can change a folder before a script builds from it, writes to it, installs from it or restores from it.",
		"Each looks at the folder twice, and both looks must pass: first at its name, so that no other account can put something else there, and then from inside, at its entry `.`, as its user finds it.",
		"The two differ where a file system is mounted only once someone goes in (an automount): by its name such a folder can be root's while what is mounted there belongs to another account.",
		"So the account that runs the script must be able to enter the folder.",
		"A folder that cannot be entered is refused: repair or end what mounts a file system there, and run the script again.",
		"- The `build` of the ES upgrade, of the service upgrade and of the ES binary deployment: every folder it judges.",
		"- The ES upgrade: its payload folder, `/var/backups/execution-substrate-es-upgrade` and the backup that a rollback restores.",
		"- The service upgrade and the signing key rotation: the folders that lead to the files they write, their backup root, and the backup that a rollback restores or removes.",
		"- The SPIRE agent helper: the folders of the copy that its refresh timer runs.",
		"- The user identity helper: the folder of `es.json` and `ags.json`.",
		"- The host updates: every folder of the one layout (below).",
		"- The client helpers: the output folder and each folder above it.",
	}); difference != "" {
		t.Error(difference)
	}
	assertContainsAll(t, "what to do on a host that differs", compactDocSection(t, page, "### The one layout", "### Nomad's release"),
		`- a folder that cannot be entered: repair or end what mounts a file system there (section "How The Scripts Judge A Folder");`)
}
