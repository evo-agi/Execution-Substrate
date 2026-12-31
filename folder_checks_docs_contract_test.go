package executionsubstrate_test

import "testing"

// The section says how the scripts judge a folder, and names the main folders
// that each tool judges so. scripts/folder_inside_test.go tests those checks.
func TestDocsSayHowTheScriptsJudgeAFolder(t *testing.T) {
	page := mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")
	if difference := docTextDifference(compactDocSection(t, page, "## How The Scripts Judge A Folder", "## Host Updates"), []string{
		"## How The Scripts Judge A Folder",
		"The checks listed here look at a folder before a script builds from it, writes to it, installs from it or restores from it.",
		"Each looks at the folder twice, and both looks must pass: at its name, and then from inside, at its entry `.`, as its user finds it.",
		"The two differ where a file system is mounted only once someone goes in (an automount): by its name such a folder can be root's while what is mounted there belongs to another account.",
		"So the account that runs the script must be able to enter the folder.",
		"One that cannot be entered does not pass: repair or end what mounts a file system there, and run the script again.",
		"Keep a payload and a backup in a folder in which no other account can write, and which lies below no folder in which one can.",
		"Of these two, only a payload's folder may lie in a sticky folder of root's, such as `/tmp`.",
		"The list names the main folders of each tool, not every folder that it looks at twice.",
		"- The `build` of the ES upgrade, of the service upgrade and of the ES binary deployment: the folders below `/` that lead to Go, to `GOROOT`, to `git`, to `/usr/bin` and `/bin`, to the temporary folder, to the checkout's `.git` and to the payload folder, and every folder in `GOROOT` and in that `.git`.",
		"- The ES upgrade: its payload folder, `/var/backups/execution-substrate-es-upgrade` and the backup that a rollback restores.",
		"- The service upgrade and the signing key rotation. `check` and `apply`: the folders that lead to the configs, and those that lead to the service's binary and drop-in or to the settings of the secret store. `apply`: the folders that lead to the backup root, and that root. `rollback`: that root, and the backup that it restores or removes.",
		"- The SPIRE agent helper: the folders of the copy that its refresh timer runs.",
		"- The user identity helper: the folder of `es.json` and `ags.json`.",
		"- The host updates: every folder of the one layout (below).",
		"- The client helpers: the output folder and each folder above it.",
	}); difference != "" {
		t.Error(difference)
	}
	assertContainsAll(t, "what to do on a host that differs", compactDocSection(t, page, "### The one layout", "### Nomad's release"),
		"- a folder that cannot be entered: repair or end what mounts a file system there (section \"How The Scripts Judge A Folder\"), then run `check` again: until then its other lines may be incomplete or wrong;",
		"`remove-window` works on a host that differs too, but refuses, before it changes anything, while a folder that leads to one of the window's files cannot be entered: the files could still be there.")
}
