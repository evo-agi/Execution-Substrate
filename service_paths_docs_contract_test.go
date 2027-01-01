package executionsubstrate_test

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	agsconfig "execution-substrate/ags/config"
	arsconfig "execution-substrate/ars/config"
	egsconfig "execution-substrate/egs/config"
	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/pathtrust"
)

// The parent-folder rule, what it covers and what it leaves out are stated
// once, in configuration.md, and the other documents point there.
func TestPathsAServiceTrustsAreDocumented(t *testing.T) {
	doc := mustRead(t, ".docs/system_overview/configuration.md")
	section := markedDocSection(t, "configuration.md", doc, "### Paths a service trusts", "## Workload-Zone Vault Runtime Config")
	assertContainsAll(t, "configuration.md, Paths a service trusts", compactText(section),
		"ARS, EGS, AGS and ES each refuse to start when someone other than root and the service's own user could replace a file or folder that the service trusts. Whoever can write a folder can put something else in the place of whatever lies below it, whatever the mode of the file itself: another key, another CA, an older index. So the rule looks at every folder above each path (`internal/pathtrust`).",
		"The parent-folder rule: every folder above the path, up to `/`, - is a folder, not a symbolic link; - belongs to root or to the user the service runs as; - cannot be written by its group or by others, unless it has the sticky bit, as `/tmp` has.",
		"The path itself is absolute, without a trailing or doubled slash, `.` or `..`, and no symbolic link; it belongs to root or to the service's user, and its group and others cannot write it. A file is a regular file. The sticky bit does not excuse a folder that holds state and that its group or others can write.",
		"- Certificates and CAs are not secret, but who replaces a CA decides whom the service believes. `execution.runtime_support_binary` is a program that ES copies into every run.",
		"- `SSL_CERT_FILE` is the one path from its environment that a service trusts. When the workload-zone Vault config carries a CA, ES gives each run but those on `agent/v1` a TLS bundle of that CA and the system's CAs. It reads the system's CAs from the file that `SSL_CERT_FILE` names when ES starts, and without that variable from the first of the usual files below `/etc`, which belong to the host. ES checks the named file at every start, also when that config carries no CA. The launchers do not pass the variable to ES.",
		"- ES reads two of these files again for every run: the one that `SSL_CERT_FILE` names and `execution.runtime_support_binary`. It holds each to the rule again each time, and answers the submit with `500` when the rule refuses it. Its log then names the setting (`es submit refused: <setting> no longer passes ES's check of the paths it trusts; restart ES to see what is wrong`), and the refusal at the next start names the folder.",
		"- ARS writes its index anew beside the old one, and keeps its record of a failed sync there, so the folder of `storage.index_file` holds state.",
		"- Below `storage.root_dir`, ARS holds what an earlier owner of that folder could have left to the rule for a path itself: the folders of its blobs when it starts, and each blob when a request asks for it, which is answered `500` when the rule refuses the blob. It believes a record of a failed sync only when the record passes the same rule (`contracts.md` section 6).",
		"- An execution root that is missing is accepted when ES makes it at its start, in a folder that only root and ES's user can write: in one with the sticky bit someone else could make it first.",
		"- A refusal is one line at startup that names the path, the folder, what is wrong with it and what to do. Take the write permission away (`chmod go-w <folder>`), give the file or folder to root or to the service's user, or name the path without a link in it. Where another user could write a file, put a fresh copy in its place instead of changing its owner or mode. Where another user could write a folder that holds state, also look in it for files that are not yours.",
		"- ARS's runtime record `ars-sync-state` is an exception: never remove or replace it, because it may hold a failed or interrupted sync, and which registration that was (`contracts.md` section 6). Give it to ARS's user with `chown`. When an ARS ran since the host started, reboot the host before ARS starts with a new or another `storage.runtime_dir`, and also when another user could write that folder or one above it, because the record may be gone. The refusal of `storage.runtime_dir` says so too, for a new or another folder.",
		"- On Ubuntu a user's umask is `002`, so a file or folder that a user makes, a clone of this repository among them, can be written by that user's group. The scripts of this repository make no folder for a service that way; check the files and folders you make yourself.",
		"- The mode's group bits show the mask of a POSIX ACL, so a folder that an ACL lets someone else write is refused too. ACLs of other systems, such as macOS, are not looked at.",
		"- On Linux the rule also follows the mounts on the way to a path, by the table that the kernel shows the service (`/proc/self/mountinfo`; the check needs Linux 5.8 or later). A bind mount shows a file or folder under a second name, so the folders above its source are held to the rule too. When the check finds that another mount hides the source, the service does not start: the next bind mount takes what has the source's name then, and nothing shows what that will be. Unmount the one that hides it, or bind the source under its own name. In a systemd unit that hides a folder with `TemporaryFileSystem=` or `ProtectHome=tmpfs`, `BindPaths=` therefore has to show a path below that folder under the same name. A FUSE file system shows the owners and modes that the user who runs it chooses, so that user must be root or the service's user. A mount goes or moves with the file or folder that it was mounted on, so it must not lie directly in a folder that its group or others can write, sticky bit or not. Where it lies over another mount at the same place, that one must show a whole file system. So a launcher cannot start a service whose file or folder it mounts directly in `/tmp`: that folder has the sticky bit in the container's image too. The check goes into every folder on the way, and into the path when it is one, so an automount there mounts its file system, and the check judges what the service will find.",
		"- In a container a service sees only what is bound into it, below folders that Docker makes, and neither the host's mounts nor a link in the host's path, which Docker follows before the service starts. So `scripts/02_start_ars.sh` to `scripts/05_start_es.sh` hold the same paths to the same rule on the host before every start (`scripts/internal/service_paths_host_check.py`), with the user the service will run as.",
		"They differ in three things. A file or folder may also belong to the user who starts the launcher, except for `state.dir`: that user controls the container anyway, and in supported-local ES runs as root and reads that user's files. `execution.runtime_support_binary` is not looked at, because ES then uses the copy in its image. And a path must also hold no control character, no colon and no U+FFFD, which `docker run -v` and the service could read as different paths.",
		"- `scripts/01_bringup.sh up` holds a `BRINGUP_DIR` that its caller names to the same rule, for root and that caller, before it writes there: it keeps its Nomad's config and tokens, the services' process IDs and their logs in that folder. The default one, `.tmp/bringup`, lies in the repository beside the scripts that use it, so `up` only takes the write permission for `.tmp` from its group and others. Then `up` makes the folder, and each folder that it makes in it, for its owner only: mode 0700 and no access control list. It does so at every start and removes a list that it finds, one for new files included, so name a folder that holds nothing else, and run `check`, `down` and `scripts/70_diagnostics.sh` as the same user. A link or a folder of another user in place of `BRINGUP_DIR` or of `pids`, `logs` or `nomad-acl` in it is refused, also when root runs `up`. The files that `up` writes there are new ones each time, except for the tokens in `nomad-acl`. It leaves other files as they are, so when another user could write the folder until now, start with a new one.",
		"- Where a service runs as root, as ES does in supported-local, and the launcher does not, the launcher runs that check as root through `sudo -n` when sudo asks for no password, because the retained-result key may lie in a folder that only root can enter. Without that, the launcher refuses a path it cannot see.",
		"What the rule does not cover:",
		"- ES that runs as root does not judge who owns a file, unless the file lies directly in a folder with the sticky bit that others can write: in supported-local it reads the files of the operator, whom it does not know, and the launcher judges them. Whoever owns a file can change it, so where ES runs as root without a launcher, give each file to root.",
		"- The rule believes the owner and the mode that the file system reports. On macOS it looks at no mounts, and a volume that ignores ownership shows every user its files as their own: keep no path of a service on one.",
		"- Some files have stricter rules of their own: the retained-result key and the Nomad token must belong to ES's user, AGS and EGS refuse a config that other users can read (see \"Signing keys\"), and other users can neither read nor write the key file of a `secret_store` group.",
		"- The rule follows a bind mount only to a source that the table of mounts shows. Where only a part of a file system is mounted, nothing shows the folders above that part, and nothing shows what a mount hides: let only root and the service's user write those folders.",
		"- `execution.spire_workload_api_socket_path` is not on the list: ES does not open the socket, and the SPIRE agent may run as another user. Let only root and the agent's user write the folders above it.",
		"- `es state init` and `es state restore` hold `state.dir` to the rule, and not the config file they read, because an operator may run them as root over a config of their own.",
		"- The check is made when the service starts, and later only for the two files that ES reads again and for ARS's blobs. On a path it accepted, only root and the service's user can put something else there later, as long as what is there stays. The sticky bit protects only what exists: once root or the service's user removes a file or folder below `/tmp`, as a cleaner of old files does, anyone can make it again. So keep no path of a service below `/tmp`.",
	)
	assertContainsAll(t, "configuration.md, ARS", compactText(doc),
		"then, before anything is written into them, holds ARS's paths to the rule in \"Paths a service trusts\" on the host, and last does what ARS does with its storage in a short-lived container",
		"- `storage.root_dir`, `storage.index_file` and `storage.runtime_dir` are also held to the rule in \"Paths a service trusts\". So `storage.root_dir`, and the folder that holds `storage.index_file`, cannot be shared with a group or through an ACL, and neither can be a folder like `/tmp`, although ARS could use them: whoever can write there can change the index, remove blobs or put ARS's record of a failed sync there. Give them to the user ARS runs as, or to root, and take the group's write permission away (`chmod go-w`). `storage.root_dir` cannot be a symbolic link either",
		"Whoever writes the config of AGS or EGS chooses the key and the store,",
		"AGS and EGS refuse at startup a config that other users can read or write, that its group can write, or that is not a regular file.",
	)
	assertContainsAll(t, "configuration.md, ES", compactDocSection(t, doc, "## ES", "## Nomad And Docker"),
		"the launcher `scripts/05_start_es.sh` refuses `execution.staging_root_dir`, `execution.results_root_dir` and `execution.spire_workload_api_socket_path` when they have white space around them or hold a colon, a control character, U+FFFD or a lone surrogate, which ES, Python and `docker run -v` could read as different paths",
		"`key_file` is a clean absolute path with a non-root parent directory, outside the folders that runs reach (\"Folders that runs reach\"), to an externally provisioned regular file",
		"exclusion compares the key path with the effective `Clean(TrimSpace(root))` staging/results roots and with the folder of the SPIRE socket's path, trimmed and cleaned in the same way;",
		"failure stops configured Submit without repair or key-path/value diagnostics. The check of the folders above it comes first and names the folder to repair (\"Paths a service trusts\")",
		"### Folders that runs reach With submit configured, three folders of the host are open to runs: `execution.staging_root_dir` and `execution.results_root_dir`, which hold what runs read and write, and the folder of `execution.spire_workload_api_socket_path`, which ES binds into every run but those on `agent/v1`. ES refuses a config in which `state.dir` or any file of \"Paths a service trusts\" lies inside one of the three, or one of the three inside it: a run could read a key there, or replace it. The refusal names the field and the folder's field. ES compares the names of the paths, so name the socket by a path with no link in it.",
	)
	assertContainsAll(t, "configuration.md, Nomad's ES token", compactText(doc),
		"The file must lie outside the folders that runs reach (ES, \"Folders that runs reach\"), and must differ from the retained-result key file. No error names the token, and only the check of the folders above the file, which names the folder to repair, names the path (\"Paths a service trusts\").",
	)
	assertContainsNone(t, "configuration.md", compactText(doc),
		"No error names the path or the token.",
		"outside the staging/results roots, to an externally",
		"a config that other users can read or write, or that is not a regular file.",
	)
	assertContainsAll(t, "standing rules, introduction", compactText(mustRead(t, ".docs/standing_rules/host_and_runtime_boundary.md")),
		"the named slice rules for the supported-local execution roots and the users the bring-up launchers run as, the paths the services trust, the Remote Alpha hardening history",
		"The first section holds the four named rules that were bullets of \"Current bounded implementation status\" in the `PLANS.md` section \"Document Scope And Current Implementation\"; the other sections that moved are the `PLANS.md` sections of the same names.",
	)
	assertContainsAll(t, "standing rule", hostRuntimeSection(t, servicePathsHeading),
		"- `SERVICE-PARENT-FOLDER-01` is a **Bounded slice rule** for what ARS, EGS, AGS and ES trust on the host. None of them starts when someone other than root and its own user could replace its config file, a secret, a trust anchor, its state or a program it runs, through the path itself or a folder above it: every folder above the path is a folder and no symbolic link, belongs to root or to the service's user, and cannot be written by its group or by others unless it has the sticky bit. The path itself belongs to root or to the service's user too, and only its owner can write it; for ES that runs as root, the launcher judges who owns a file.",
		"On Linux the folders above the source of a bind mount on the way to the path are held to the same rule, and the service does not start when the check finds that another mount hides that source. A FUSE file system there must be run by root or the service's user. A mount there must not lie directly in a folder that its group or others can write, sticky bit or not, nor over another mount at the same place that shows less than a whole file system. Two files that ES reads for every run, its CA file and the support binary, are judged again at each read, and ARS judges the folders of its blobs, each blob and each record of a failed sync by the rule for a path itself.",
		"The rule has one implementation, `internal/pathtrust`; each service's `config` package lists its paths in `TrustedPaths`, tests fail for a path of a config that is neither listed there nor named with a reason and for a new read of the environment, and a new path of a service joins that list.",
		"A service in a container cannot see the host's folders and mounts, so the launchers `scripts/02_start_ars.sh` to `scripts/05_start_es.sh` hold the same paths to the same rule on the host before every start, with `scripts/internal/service_paths_host_check.py`, which tests hold against the services' own lists and verdicts.",
		"Nothing repairs an owner or a mode: a refusal names the folder and the operator changes it. Scripts that make a folder for a service's path make it so that its group and others cannot write it, whatever the caller's umask.",
		"The paths, the launchers' differences and what the rule leaves out are in `.docs/system_overview/configuration.md`, \"Paths a service trusts\".",
	)
	assertContainsAll(t, "standing rule for the launchers' user", compactText(mustRead(t, ".docs/standing_rules/host_and_runtime_boundary.md")),
		"Then, before anything is written into them, the check holds ARS's config, files and folders, as they are on the host, to `SERVICE-PARENT-FOLDER-01` with `scripts/internal/service_paths_host_check.py`. Last, it does what ARS does with that storage in a short-lived container",
		"Storage that an earlier bring-up wrote as root, or that ARS could use only through another group, fails that check with the exact `sudo chown` that hands it back, storage that a group can write is refused before the container starts, and a directory above the storage that the identity cannot search is refused with its path;",
	)
	assertContainsAll(t, "boundaries.md", compactText(mustRead(t, ".docs/system_overview/boundaries.md")),
		"| `internal/pathtrust` | Cross-cutting startup check for ARS, AGS, EGS, ES, and MAGS: refuses a secret, trust anchor, state folder or program that someone other than root or the service's user could replace through a folder above it (`configuration.md`, \"Paths a service trusts\") | The rule only; each service's `config` package lists its own paths, and the launchers apply the same rule on the host with `scripts/internal/service_paths_host_check.py`, which `internal/pathtrust` tests against the services |",
		"| `internal/mountinfo` | Cross-cutting reader of the records of Linux's table of mounts, for `internal/pathtrust` and for the proof in `es/admission` that ES's execution roots do not overlap | Support layer only; it parses one record and decides nothing |",
	)
	assertContainsAll(t, "implementation.md", compactText(mustRead(t, ".docs/execution_lifecycle/implementation.md")),
		"The parser of one record, `internal/mountinfo`, accepts unknown bounded optional fields, parents outside the visible root, and one unique `/` top self-parent.",
	)
	assertContainsAll(t, "architecture.md", compactText(mustRead(t, ".docs/system_overview/architecture.md")),
		"- `internal/pathtrust` is the cross-cutting startup check that ARS, AGS, EGS, ES, and MAGS hold their paths to, so that only root and the service's user can replace a secret, a trust anchor, state or code it runs. Each service's `config` package lists its paths.",
		"- `internal/mountinfo` is the cross-cutting reader of Linux's table of mounts that `internal/pathtrust` and `es/admission` share.",
	)
	assertContainsAll(t, "bring-up runbook", compactText(mustRead(t, bringUpRunbookPath)),
		"- **2026-12-23:** the notes say what the launchers refuse before each start: a config file, or a file or folder it names, that someone other than you and root could change or replace, for example because it belongs to another account or lies below a folder that your group can write, and that `chmod go-w` repairs a file or folder of yours. Bring-up checks this for ARS before its storage check writes anything. Step 1 says that AGS and EGS also refuse a config their group can write. The launchers' check is tested against the services' own (`TestHostCheckJudgesLikeTheServices`, `TestLaunchersCheckServicePathsOnTheHost`, `TestBringupChecksARSPathsBeforeItStartsAService`). Not run end to end (PR #221).",
		"- before each start of ARS, EGS, AGS and ES, the launcher checks on the host the config file and every file and folder it names, except `execution.runtime_support_binary` and `execution.spire_workload_api_socket_path`, and does not start the service when someone other than you and root could change or replace one: it or a folder above it is a symbolic link, belongs to another account, or can be written by its group or others; the sticky bit excuses only a folder above it, and not the folder of ARS's index. The refusal is one line that begins with `ARS start refused:` (or `EGS`, `AGS`, `ES`), names the file or folder and says what to do; for one of yours that is `chmod go-w`. On Ubuntu your umask is `002`, so files and folders you made and a clone of this repository are writable by your group: before the first bring-up, run `chmod go-w` on your configs, TLS files and ARS's index, and on each folder on the way to them and to your tokens, keys and storage",
		"AGS and EGS refuse to start on a config that other users can read or that its group can write.",
		"- ARS's config, its TLS files, the index and the storage and runtime folders pass the check of who could change or replace them (the note on the launchers' check, below); this comes before the next step, which writes into the storage",
		"- storage that an earlier bring-up wrote as root, or that ARS could use only through another group, fails this check, and the refusal prints the `sudo chown` command that hands it back to you;",
	)
}

// The table of configuration.md names the paths that the services check,
// each service's own and no other.
func TestPathsAServiceTrustsTableMatchesTheServices(t *testing.T) {
	section := markedDocSection(t, "configuration.md", mustRead(t, ".docs/system_overview/configuration.md"), "### Paths a service trusts", "## Workload-Zone Vault Runtime Config")
	code := regexp.MustCompile("(the folder of |the file that )?`([A-Za-z_.]+(?:\\[[a-z]+\\][A-Za-z_.]*)?)`")
	fields := func(cell string) []string {
		var names []string
		group := ""
		for _, match := range code.FindAllStringSubmatch(cell, -1) {
			before, name := match[1], match[2]
			// `client_key_file` after `dependencies.x.client_cert_file` is
			// another field of the same group.
			if dot := strings.LastIndex(name, "."); dot >= 0 {
				group = name[:dot+1]
			} else if before == "the file that " {
				before = "environment variable "
			} else {
				name = group + name
			}
			names = append(names, before+name)
		}
		return names
	}
	const header = "| Service | Files | Folders that hold state |\n| --- | --- | --- |\n"
	if !strings.Contains(section, header) {
		t.Errorf("the table has no header %q", header)
	}
	rows := map[string][2][]string{}
	for _, line := range strings.Split(section, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 5 || strings.TrimSpace(cells[1]) == "Service" || strings.HasPrefix(cells[1], " ---") {
			continue
		}
		rows[strings.TrimSpace(cells[1])] = [2][]string{fields(cells[2]), fields(cells[3])}
	}
	if len(rows) != 6 {
		t.Fatalf("the table has the rows %v, want 6", rows)
	}
	store, registry := rows["AGS and EGS"][0], rows["AGS"][0]
	var governance []string
	for _, name := range registry {
		governance = append(governance, strings.Replace(name, "artifact_registry", "execution_governance", 1))
	}
	if !strings.Contains(section, "| ES | the same three, the same three of `dependencies.execution_governance`, and `addons[i].client_cert_file`, `addons[i].client_key_file` and `addons[i].root_ca_file` for every entry |") {
		t.Error("the row of ES does not point to the three files of AGS")
	}
	join := func(lists ...[]string) []string {
		var all []string
		for _, list := range lists {
			all = append(all, list...)
		}
		return all
	}
	all := rows["all four"][0]
	es := rows["ES with submit configured"]
	var addons []string
	for _, name := range rows["ES"][0] {
		if strings.HasPrefix(name, "addons[i].") {
			addons = append(addons, strings.Replace(name, "addons[i].", "addons[0].", 1))
		}
	}
	if len(addons) != 3 {
		t.Fatalf("the row of ES names the add-on files %v, want the three files of each entry", addons)
	}
	esPrepare := esconfig.Config{
		SystemCABundleFile: "/x",
		Addons: []esconfig.AddonConfig{{
			ClientCertFile: "/x",
			ClientKeyFile:  "/x",
			RootCAFile:     "/x",
		}},
	}
	esSubmit := esPrepare
	esSubmit.Execution.StagingRootDir = "/x"
	for _, service := range []struct {
		name           string
		paths          []pathtrust.Path
		files, folders []string
	}{
		{"ARS", arsconfig.Config{}.TrustedPaths(), join(all, rows["ARS"][0]), rows["ARS"][1]},
		{"EGS", egsconfig.Config{}.TrustedPaths(), join(all, store), rows["AGS and EGS"][1]},
		{"AGS", agsconfig.Config{}.TrustedPaths(), join(all, store, registry), rows["AGS"][1]},
		{"ES", esPrepare.TrustedPaths(), join(all, registry, governance, addons), nil},
		{"ES with submit configured", esSubmit.TrustedPaths(), join(all, registry, governance, addons, es[0]), es[1]},
	} {
		var files, folders []string
		for _, path := range service.paths {
			if path.Folder {
				folders = append(folders, path.Name)
			} else {
				files = append(files, path.Name)
			}
		}
		for _, kind := range [][2][]string{{files, service.files}, {folders, service.folders}} {
			sort.Strings(kind[0])
			sort.Strings(kind[1])
			if got, want := strings.Join(kind[1], " "), strings.Join(kind[0], " "); got != want {
				t.Errorf("%s: the table names\n%s\nand the service checks\n%s", service.name, got, want)
			}
		}
	}
	if got := strings.Join(rows["ES"][1], " "); got != "state.dir" {
		t.Errorf("the table's folders of ES are %q, want state.dir, which es/controlstate checks", got)
	}
}

// The host path check follows a bind mount to its source, whose folders the
// service's user must be able to enter, and the bring-up runbook names the
// oldest kernel whose statx tells a path's mount ID, which the check compares
// with /proc/self/mountinfo.
func TestPathsAServiceTrustsBindMountSourcesAndLinux58AreDocumented(t *testing.T) {
	configuration := compactText(mustRead(t, ".docs/system_overview/configuration.md"))
	assertContainsAll(t, "configuration bind mount source folders", configuration,
		"A service on the host must be allowed to enter the folders above the source",
		"of a bind mount that one of its paths goes through:",
		"the service's user needs search permission on these folders, or the service refuses to start.",
	)
	runbook := compactText(mustRead(t, ".runbooks/system/Governed Execution ES System Bring-Up.md"))
	assertContainsAll(t, "bring-up runbook oldest kernel", runbook,
		"- Linux 5.8 or later as the host kernel (the oldest kernel whose `statx` tells a path's mount ID,",
		"which the trusted-path check compares with `/proc/self/mountinfo`)",
	)
}
