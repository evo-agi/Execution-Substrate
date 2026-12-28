package scripts_test

// Tests for remote_alpha_write_service_file, which the ARS and EGS hardening
// helpers and the ES config/TLS preparation use for every file that a service
// account reads: the service's config, which can hold signing keys, and the
// certificates and keys in the service's TLS folder. The tests for the systemd
// drop-ins are in remote_alpha_service_dropin_test.go. Such a file is written
// as a new file that has its group and mode before its first byte, and takes
// its name when it is complete.
//
// The first tests run the function on its own. One of them stops its program
// at every line and looks at the folder. The later ones run the steps of the
// three helpers that use it while a reader looks at their folders without a
// pause.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

const remoteAlphaServiceFileDefinitionPath = "scripts/internal/remote_alpha_service_file.sh"

// remoteAlphaServiceFileCopies are the scripts that carry a copy of
// remote_alpha_write_service_file because they are staged to the host without
// the rest of the repository.
var remoteAlphaServiceFileCopies = []string{
	"scripts/internal/remote_alpha_harden_ags_service.sh",
	"scripts/internal/remote_alpha_harden_ars_service.sh",
	"scripts/internal/remote_alpha_harden_egs_service.sh",
	"scripts/internal/remote_alpha_prepare_es_config_tls.sh",
}

func remoteAlphaServiceFileFunction(t *testing.T, text, label string) string {
	t.Helper()
	const opening, closing = "\nremote_alpha_write_service_file() {\n", "\nREMOTE_ALPHA_SERVICE_FILE_PY\n}\n"
	if n := strings.Count(text, opening); n != 1 {
		t.Fatalf("%s defines remote_alpha_write_service_file %d times, want once", label, n)
	}
	start := strings.Index(text, opening) + 1
	end := strings.Index(text[start:], closing)
	if end < 0 {
		t.Fatalf("%s: remote_alpha_write_service_file() does not end with its here-document and a closing brace", label)
	}
	return text[start : start+end+len(closing)]
}

// TestRemoteAlphaServiceFileCopiesMatch keeps every copy of the function
// identical to the definition and every copy listed, and makes every script
// that holds a copy call it.
func TestRemoteAlphaServiceFileCopiesMatch(t *testing.T) {
	definition := remoteAlphaServiceFileFunction(t, mustRead(t, remoteAlphaServiceFileDefinitionPath), remoteAlphaServiceFileDefinitionPath)
	for _, path := range remoteAlphaServiceFileCopies {
		text := mustRead(t, path)
		if got := remoteAlphaServiceFileFunction(t, text, path); got != definition {
			t.Errorf("%s holds a copy of remote_alpha_write_service_file that differs from %s; change the definition there and copy it here", path, remoteAlphaServiceFileDefinitionPath)
		}
		if !strings.Contains(text, `remote_alpha_write_service_file "`) {
			t.Errorf("%s holds a copy of remote_alpha_write_service_file but never calls it", path)
		}
	}
	for _, path := range shellScripts(t) {
		if strings.Contains(mustRead(t, path), "remote_alpha_write_service_file()") &&
			path != remoteAlphaServiceFileDefinitionPath && !slices.Contains(remoteAlphaServiceFileCopies, path) {
			t.Errorf("%s holds a copy of remote_alpha_write_service_file that is not listed in remoteAlphaServiceFileCopies", path)
		}
	}
}

// shellScripts are the .sh files below scripts, named from the repository's
// root.
func shellScripts(t *testing.T) []string {
	t.Helper()
	var paths []string
	err := filepath.WalkDir(repoPath("scripts"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".sh") {
			return err
		}
		rel, err := filepath.Rel(executionSubstrateRepoRoot, path)
		paths = append(paths, filepath.ToSlash(rel))
		return err
	})
	if err != nil {
		t.Fatalf("walk scripts: %v", err)
	}
	return paths
}

// TestRemoteAlphaServiceFileCallersGiveTheContentWhole allows every script two
// ways to give the function its content, both of which have all of it before the
// function starts: a file, or a text that the shell holds.
func TestRemoteAlphaServiceFileCallersGiveTheContentWhole(t *testing.T) {
	call := regexp.MustCompile(`^\s*remote_alpha_write_service_file "\$\{\w+\}" "\$\{\w+\}" <(<<)?"\$\{\w+\}" \|\| return 1$`)
	for _, path := range shellScripts(t) {
		for i, line := range strings.Split(mustRead(t, path), "\n") {
			if !strings.Contains(line, "remote_alpha_write_service_file") || strings.HasPrefix(line, "#") || line == "remote_alpha_write_service_file() {" {
				continue
			}
			if !call.MatchString(line) {
				t.Errorf("%s:%d calls the function in another way than with <\"${file}\" or <<<\"${text}\" and \"|| return 1\":\n%s", path, i+1, line)
			}
		}
	}
}

// TestRemoteAlphaServiceFileDocs pins what the docs say about the files.
func TestRemoteAlphaServiceFileDocs(t *testing.T) {
	section := compactDocSection(t, mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"), "### How Root Writes A Service's Config And TLS Files", "### Landed ARS De-root Step")
	assertContainsAll(t, "docs on how root writes service files", section,
		"`Current invariant`: the ARS and EGS hardening helpers and the ES config/TLS preparation write a service's config and the files of its TLS folder only with `remote_alpha_write_service_file` (`scripts/internal/remote_alpha_service_file.sh`; each helper that uses it carries an identical copy, because a helper is staged on its own, and a test keeps the copies identical).",
		"It writes a new file in the same folder, gives it the service's group and mode `0640` before the first byte, and renames it over the old one when it is complete and on disk.",
		"- no account but root and the service's group can open the new content at any time",
		"- a reader sees the old file or the complete new one, and a descriptor opened on the old file never shows the new content",
		"- a link at the file's name is replaced, not followed",
		"- a write that fails before the rename leaves the old file as it was and removes the new one, and empty content and a group that does not exist are refused; a helper that is killed in the middle of a write can leave the new file behind, as `.<file name>.<random>.tmp` with the owner and mode it already had",
		"- the function has the whole new content before it starts, from a file or from a text that the helper holds, and never through a pipe from another process, whose early end would look like the end of the content; for a long text, bash uses a temporary file with mode `0600`, which it deletes before the function starts, so that only a kill in between can leave it behind",
		"- after the rename the helper syncs the folder, so that a power cut cannot bring the old file back; when only that fails, the file has its new content already, and the helper says so and stops",
		"The TLS folder has its group and mode `0710` before the first file goes into it, and a helper stops at the first file that it cannot write.",
		"On a later run the source of each TLS file is the file itself, which is then written again with the same content.",
		"The ARS, EGS and AGS hardening helpers write the service's systemd drop-in with the same function, for the group `root`, and then give it mode `0644`: it holds no secret. systemd takes the service's account from it. So a helper restarts the service only when the complete drop-in is in place and on disk and systemd has loaded it: after the reload, `systemctl show` must give the drop-in's user and group for the service. Another drop-in can override them, and `systemctl cat <service>` shows which. When one of these steps fails, the helper says that it did not restart the service, and stops; once the cause is gone, run it again. A umask that another drop-in gives does not stop it: by then the service's files belong to the new account, so the helper restarts the service and reports that umask as a failure afterwards.",
		"The Vault service-user migration writes Vault's drop-in in the same way, as a new file with mode `0644` that it syncs and renames over the old one, and makes the same checks. When it fails before it has restarted Vault, it puts the old drop-in back, or leaves none when there was none. So Vault keeps its account then, also when something else restarts it.",
		"systemd runs as root what a service's unit file and its drop-ins say, and it looks for them in several folders (`systemctl show -p UnitPath`). So all four tools look at:",
		"- the unit file that systemd has loaded, the folders where it looks for units, and each file there that it would load for the service with its next reload, also by another name that a link there gives the service;",
		"- the folders in which an entry makes systemd start another unit with the service (`<service>.service.wants`, `.requires` and `.upholds`), wherever it looks for one;",
		"- the folder of the tool's own drop-in, each folder from which systemd has loaded a drop-in for the service, and each one from which it would take one, with each entry in these folders;",
		"- every folder above these.",
		"They look before they change anything of the service, and once more after systemd has loaded the new drop-in. When one of these belongs to another account than root, or can be written by others than root, the tool names it and stops; the plan of the Vault migration has it as the blocker `unit_files`. They do not look at what else systemd reads: the files of other units, also of those that it starts with the service, and its own settings and generators. The tools follow a link of root's to where it leads, through every folder on the way. Only a folder of drop-ins and the entries in it may not be links. A sticky folder that everyone can write passes when it is only above the others, because nobody else can replace what root has there.",
		"The three helpers then enable the service, which the Vault migration does not. `systemctl enable` does what the service's files say below `[Install]`: with `Alias=` the service gets another name, for which systemd takes files too, and with `RequiredBy=` another unit needs it. So a helper enables only a service whose unit file and drop-ins have nothing there but `WantedBy=` with targets, because a start with a target changes nothing in what the helper has looked at. Each time it looks at these files, it also names the first other line that it finds there, and stops. Take that line out, and run the helper again.",
		"`systemctl enable` also follows the links to a unit file, out of the folders for units and back in. When one of them ends in the name of another unit, it can enable that unit instead. So when the unit file is a link, each link on the way has to end in the service's own name. Otherwise a helper names the unit file whenever it looks at the files above, and stops. An earlier `systemctl enable` can have enabled the other unit, which then starts with the host and has nothing of what the helper sets. So read the file that the link leads to, and run `systemctl disable` for the service while the link is still there. That disables the other unit in most cases, and can remove the link. Stop the other unit if it runs. Then put the file itself in the link's place, and run the helper again.",
		"A second unit for the same service would start with the host too, without what the helper sets, and could be the one that gets the port. So whenever a helper looks at the files above, it also asks systemd what starts with the host: `default.target`, the service itself, and each unit that one of these asks for, directly or through other units, that a timer, a socket or a path among them starts, or that `OnSuccess=` or `OnFailure=` starts when one of them ends. When the `ExecStart=` of another service there has the same program and the same config file, the helper names it and stops. Disable and stop that service with `systemctl disable --now`, and run the helper again. When the helper still names it, another unit asks for it or starts it, and `systemctl show -p RequiredBy,RequisiteOf,WantedBy,BoundBy,UpheldBy,TriggeredBy,OnSuccessOf,OnFailureOf` shows for the service which one; change that unit. After you change or remove a unit yourself, run `systemctl daemon-reload`. The helpers compare the paths as `ExecStart=` writes them, so they do not see a unit that names the program or the config file through a link or a variable. They also do not see what a program starts by itself, what `udev` starts for a device, what a socket with `Accept=yes` starts for a connection, or what a unit asks for with `Upholds=` where systemd does not tell it (249).",
		"Read a file that the tool names, and then replace it with a new file of root's. A drop-in can also go. A new owner and mode for the old file are not enough, because whoever had it open can still write to it. In a folder, first look for what root did not put there. When only a link leads to the folder, such as one into somebody's home, leave the folder to its owner and replace the link with a file or folder of root's. For Vault, replace a drop-in and do not remove it: by one that names the Vault user, the migration knows a Vault that ran as that user before. The folder of the tool's own drop-in gets mode `0755`, whether it is new or not and whatever the caller's umask is.",
		"A wide umask of the caller's does not let a group or others write to what these four tools make. They leave the right to read to the caller's umask, because the summary folder that they create must stay readable for the accounts that read it. Each of the four removes the summary of an earlier run when it starts, so a run that stops early leaves none that says it passed. It knows such a summary by its `schema_version`. When `--summary-path` names any other file, such as a config, that file stays, and the tool stops before it changes anything. Give another path then, or move that file away. At its end each tool saves its summary only where nothing is. A file that the run itself has made there, such as the drop-in, stays, and the tool fails and says that it has no summary: run it again with another path. An apply of the Vault migration needs two different files for `--summary-path` and `--preflight-path`, because it writes its plan before its summary. It never removes a plan: when there is one at `--summary-path`, the apply stops, however the two paths are written. Before it changes anything of Vault, it also makes the file of its summary and removes it again. So it refuses a `--summary-path` where it cannot make a file, or that is in the way of the plan, the backups, the drop-in or another path that it changes, while Vault is still as it was. It then also refuses a `--preflight-path` that is in the way of the drop-in, and whatever is in the drop-in's place and is no file. A check-only makes and removes that file too, and refuses a `--summary-path` that is in the way of the drop-in as well. No summary of the migration may hold what looks like a secret. So the migration refuses a `--preflight-path` with such a part before it starts, and an apply also such a `--backup-root-dir`. In place of any other such value, the summary of an apply says that it was left out, and a check-only saves no plan.",
		"A service writes files as the account that it runs under, up to the moment it ends. So the ARS hardening and the Vault migration hand its files over while it is stopped. They start it afterwards, also when they refuse a file or get `SIGHUP`, `SIGINT` (Ctrl-C) or `SIGTERM` meanwhile. They do that with `systemctl restart`, because systemd passes a restart on to the units that need the service, such as one that unseals Vault, and a start not. Before it, they let systemd forget the service's earlier starts (`systemctl reset-failed`), so its start limit does not keep it stopped. What else ends the tool in that moment can leave the service stopped: `SIGKILL`, Ctrl-\\, or a host that goes down. Ctrl-Z leaves it stopped until the tool goes on (`fg`). And bash 5.2 hangs, in any script, when a Ctrl-C comes in the instant in which it starts to wait for a command. That is rare; when a tool does not go on after a Ctrl-C, end its `bash` process, not `sudo`, with `SIGKILL`, and wait until none of its `python3` processes is left. Run the tool again then, and do what it says. The ARS hardening finishes the work in that run. The Vault migration can refuse first, more than once: with its drop-in in place it takes no file for Vault's by itself, and says for each file, or for the storage, how to hand it over. Vault stays stopped until an apply passes.",
		"While such a tool has the service stopped, systemd also stops each unit that is bound to it (`BindsTo=`, or `StopPropagatedFrom=`) and what needs that unit, and starts none of them again. So both tools refuse while a bound unit runs, before they change anything and once more after systemd has loaded the drop-in. They name the units; the plan of the Vault migration has them as the blocker `bound_units`. Stop them, run the tool, and then start them and what stopped with them. Any other unit that needs the service sees one restart, as with `systemctl restart`, unless it ends by itself when the service does.",
		"A unit that needs the service can end by itself when the service does. It then stays down when systemd does not restart it (`Restart=`): start it after the run. When systemd does, it starts the service with it, and that cancels a stop that still runs. So both tools also refuse, at the same two moments, while a unit runs that needs the service, itself or through other units, and that systemd restarts less than a second after its end (`RestartSec=`; without one, 100 ms). They name the units and their delays; the plan of the Vault migration has them as the blocker `restarting_units`. Stop them, run the tool, and start them again, or give them a longer `RestartSec=`. When the service needs longer to end than such a unit's delay, its stop can still be canceled. The tool then restarts the service and fails; stop the unit that started it, and run the tool again.",
		"The checks at the end of a run fail for a service that you stopped for it, such as ES. Start that service then, and look at its health yourself.",
		"The unit says only which account systemd would use. So after the restart and the health checks, each of the four also reads the account of the service's main process, and fails when it is not the service's own. `service.user` and `service.group` in the summaries of the three helpers are that process's account, and the apply summary of the Vault migration has it as `post_apply_checks.vault_process`. It is the process's effective user and group. A process that keeps root as its real user, or an older one that a unit with `KillMode=process` leaves behind, is not seen; no unit in this repository does either.",
	)

	migration := compactDocSection(t, mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"), "### Remote Vault service-user migration", "The Vault health check asks the URL")
	assertContainsAll(t, "docs on Vault's files", migration,
		"Apply opens every path without following links, checks all of them before changing any, takes a config or TLS file's directory to `root:<vault group>` before the file, changes only regular files with one link, and refuses anything else with a summary that says whether a path had already changed.",
		"It installs the drop-in, lets systemd load it and stops Vault. Then it checks all paths again, changes them, and restarts Vault.",
		"Once the unit runs as the Vault user, or the drop-in of an earlier apply is there, a process of that account may have moved or renamed entries in the directories it owns, so the plan and the apply also refuse a config or TLS file that vault cannot read now, and the apply refuses a storage entry vault does not own, instead of opening either up to vault",
		"Before that, those files are root's by design and the apply hands them over.",
		"`Current invariant`: Vault as the Vault user cannot use a storage file that belongs to another account.",
		"So when the storage directory has the owner and mode that an apply gives it (`0750`), the plan has the blocker `storage_access` for such files, and the apply changes nothing. After the restart the apply looks once more, and fails when there is one.",
		"The messages give the number of the files, the command that lists them, and the commands that stop Vault and hand them over; the summary is open to every account, and the names of files in the storage can be the names of secrets.",
		"that Vault's main process runs as the dedicated account with umask `0027` (`vault_process`), and that every file in a local storage path belongs to that account (`vault_storage`).",
	)

	const link = "as [root writes every service's files](remote_supported_host_alpha.md#how-root-writes-a-services-config-and-tls-files): each has its owner, group and mode before its first byte."
	configuration := compactText(mustRead(t, ".docs/system_overview/configuration.md"))
	assertContainsAll(t, "configuration docs", configuration,
		"The helper writes the config and the three TLS files "+link,
		"The helper writes the config, which holds EGS's signer, and the three TLS files "+link,
		"The helper writes the config and the nine TLS files "+link+" Its copies of `es.json`, the one in the backup directory included, are `root:root` mode `0600` from the start.",
		"and rollback notes for restoring the pre-apply ES config/TLS posture. The helper syncs that directory to disk before it goes on, and stops when it cannot.",
	)
}

// serviceFileGroup is the group that the stand-in getent gives the service.
// It is a group that the test's new files do not get by themselves, when the
// account running the tests has one that it can give them.
func serviceFileGroup(t *testing.T) int {
	t.Helper()
	probe := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	own := rootPathStat(t, probe).gid
	candidates, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		candidates = append(candidates, 65534)
	}
	for _, gid := range candidates {
		if gid != own && os.Chown(probe, -1, gid) == nil {
			return gid
		}
	}
	return own
}

// serviceFileGetent writes a getent into dir that knows the group name with
// the ID gid, and a group "no-number" without an ID.
func serviceFileGetent(t *testing.T, dir, name string, gid int) {
	t.Helper()
	writeExecutable(t, dir, "getent", fmt.Sprintf(`#!/bin/sh
case "$1 $2" in
  "group %[1]s") echo "%[1]s:x:%[2]d:" ;;
  "group no-number") echo "no-number:x::" ;;
  *) exit 2 ;;
esac
`, name, gid))
}

// serviceFileContent is longer than a pipe holds, so that it takes more than
// one read and one write, and is no text.
func serviceFileContent() []byte {
	return append(bytes.Repeat([]byte("secret-\x00-\xff-"), 20_000), "without a newline at the end"...)
}

// runServiceFileWriter runs body with the function sourced from its
// definition file, args as "$1" and so on, and stdin as standard input. It
// returns the exit status.
func runServiceFileWriter(t *testing.T, env []string, stdin []byte, body string, args ...string) (string, int) {
	t.Helper()
	command := exec.Command("/bin/bash", append([]string{"-c", `source "$1" && shift
` + body, "bash", repoPath(remoteAlphaServiceFileDefinitionPath)}, args...)...)
	command.Dir = executionSubstrateRepoRoot
	command.Env = env
	command.Stdin = bytes.NewReader(stdin)
	output, err := command.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("run bash: %v", err)
	}
	return string(output), command.ProcessState.ExitCode()
}

func requireFolderHolds(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("%s holds %q, want %q", dir, got, want)
	}
}

func TestRemoteAlphaServiceFileHasItsGroupModeAndContent(t *testing.T) {
	gid := serviceFileGroup(t)
	bin := t.TempDir()
	serviceFileGetent(t, bin, "svc", gid)
	content := serviceFileContent()

	for _, umask := range []string{"000", "022", "077"} {
		for _, before := range []string{"no file", "an open file", "a link"} {
			t.Run("umask "+umask+" over "+before, func(t *testing.T) {
				folder := filepath.Join(t.TempDir(), "etc")
				if err := os.Mkdir(folder, 0o755); err != nil {
					t.Fatal(err)
				}
				file := filepath.Join(folder, "svc.json")
				other := filepath.Join(t.TempDir(), "other")
				for _, path := range []string{file, other} {
					if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				old, err := os.Open(file)
				if err != nil {
					t.Fatal(err)
				}
				defer old.Close()
				switch before {
				case "no file":
					err = os.Remove(file)
				case "a link":
					err = errors.Join(os.Remove(file), os.Symlink(other, file))
				}
				if err != nil {
					t.Fatal(err)
				}
				otherBefore := rootPathStat(t, other)

				output, status := runServiceFileWriter(t, envWithPath(bin), content,
					`umask "$1"; remote_alpha_write_service_file "$2" svc`, umask, file)
				if status != 0 || output != "" {
					t.Fatalf("status %d, output %q; want success and no output", status, output)
				}

				got := rootPathStat(t, file)
				if got.symlink || got.mode != 0o640 || got.gid != gid || got.uid != os.Geteuid() {
					t.Errorf("%s: link %v, mode %04o, uid %d, gid %d; want a file with mode 0640, uid %d, gid %d", file, got.symlink, got.mode, got.uid, got.gid, os.Geteuid(), gid)
				}
				if got.bytes != string(content) {
					t.Errorf("%s holds %d bytes that are not the %d bytes written", file, len(got.bytes), len(content))
				}
				requireFolderHolds(t, folder, "svc.json")
				if rootPathStat(t, other) != otherBefore {
					t.Error("the write changed the file that the link named")
				}
				// A descriptor from before the write still shows the old file.
				if shown, err := io.ReadAll(old); err != nil || string(shown) != "old\n" {
					t.Errorf("a descriptor opened before the write shows %d bytes (%v), want the old content", len(shown), err)
				}
			})
		}
	}
}

func TestRemoteAlphaServiceFileKeepsTheOldFileWhenItCannotWrite(t *testing.T) {
	bin := t.TempDir()
	serviceFileGetent(t, bin, "svc", serviceFileGroup(t))
	content := serviceFileContent()

	for _, tc := range []struct {
		name    string
		group   string
		content []byte
		// before runs in the shell ahead of the call.
		before string
		// folderAtFile puts a folder where the file should go.
		folderAtFile bool
		want         string
	}{
		{name: "nothing to write", group: "svc", want: "there is nothing to write to"},
		{name: "an unknown group", group: "nobody-knows", content: content, want: "does not exist or has no numeric ID"},
		{name: "a group without an ID", group: "no-number", content: content, want: "does not exist or has no numeric ID"},
		// The limit is in units of 1024 bytes: the content does not fit.
		{name: "a file system that is full", group: "svc", content: content, before: "ulimit -f 32", want: "cannot write"},
		{name: "a folder at the file's name", group: "svc", content: content, folderAtFile: true, want: "cannot write"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			folder := t.TempDir()
			file := filepath.Join(folder, "svc.json")
			var err error
			if tc.folderAtFile {
				err = os.Mkdir(file, 0o755)
			} else {
				err = os.WriteFile(file, []byte("old\n"), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := rootPathStat(t, file)

			// The helpers run with these options and call the function like
			// this, which turns errexit off inside it.
			output, status := runServiceFileWriter(t, envWithPath(bin), tc.content,
				"set -euo pipefail\n"+tc.before+"\n"+`remote_alpha_write_service_file "$1" "$2" || exit 7`, file, tc.group)
			if status != 7 || !strings.Contains(output, tc.want) {
				t.Errorf("status %d, output %q; want a failure that says %q", status, output, tc.want)
			}
			if !strings.Contains(output, "; the file was not changed") {
				t.Errorf("the failure does not say that the file was not changed: %q", output)
			}
			if strings.Contains(output, "secret-") || strings.Contains(output, "Traceback") {
				t.Errorf("the failure prints content or a traceback: %q", output)
			}
			if after := rootPathStat(t, file); after != before {
				t.Errorf("the failed write changed %s: %+v, was %+v", file, after, before)
			}
			requireFolderHolds(t, folder, "svc.json")
		})
	}

	t.Run("no folder", func(t *testing.T) {
		folder := t.TempDir()
		output, status := runServiceFileWriter(t, envWithPath(bin), content,
			`remote_alpha_write_service_file "$1" svc || exit 7`, filepath.Join(folder, "missing", "svc.json"))
		if status != 7 || !strings.Contains(output, "cannot write") || strings.Contains(output, "Traceback") {
			t.Errorf("status %d, output %q; want a failure that says %q", status, output, "cannot write")
		}
		requireFolderHolds(t, folder)
	})
	t.Run("a source that cannot be read", func(t *testing.T) {
		folder := t.TempDir()
		file := filepath.Join(folder, "svc.json")
		if err := os.WriteFile(file, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		output, status := runServiceFileWriter(t, envWithPath(bin), nil,
			`remote_alpha_write_service_file "$1" svc <"$2" || exit 7`, file, t.TempDir())
		if want := "cannot read what to write to " + file + ": "; status != 7 || !strings.Contains(output, want) ||
			!strings.Contains(output, "; the file was not changed") || strings.Contains(output, "Traceback") {
			t.Errorf("status %d, output %q; want a failure that says %q", status, output, want)
		}
		if got := mustRead(t, file); got != "old\n" {
			t.Errorf("the failed write changed the file to %q", got)
		}
		requireFolderHolds(t, folder, "svc.json")
	})
}

// serviceFilePython writes a python3 into dir that runs source in the place
// of the program that the function gives to "python3 -I -"; source finds that
// program on standard input.
func serviceFilePython(t *testing.T, dir, source string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "stand-in.py")
	if err := os.WriteFile(script, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, dir, "python3", fmt.Sprintf("#!/bin/sh\n[ \"$1\" = -I ] || exit 9\nshift\nexec %q -I %q \"$@\"\n", python, script))
}

// Two things can stop the function after the new file took its name: the
// folder cannot be synced to disk, or a signal arrives. It fails then, too, and
// never says that the file was not changed.
func TestRemoteAlphaServiceFileDoesNotDenyAReplacedFile(t *testing.T) {
	for _, tc := range []struct{ name, program, want string }{
		{"the folder cannot be synced", `import errno, stat

fsync = os.fsync


def fsync_files_only(fd):
    if stat.S_ISDIR(os.fstat(fd).st_mode):
        raise OSError(errno.EIO, os.strerror(errno.EIO))
    fsync(fd)


os.fsync = fsync_files_only
`, "svc.json was replaced, but its folder cannot be synced to disk: "},
		{"a signal", `replace = os.replace


def replace_and_interrupt(*names, **folders):
    replace(*names, **folders)
    raise KeyboardInterrupt


os.replace = replace_and_interrupt
`, "KeyboardInterrupt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gid := serviceFileGroup(t)
			bin, folder := t.TempDir(), t.TempDir()
			serviceFileGetent(t, bin, "svc", gid)
			serviceFilePython(t, bin, "import os, sys\n"+tc.program+`
sys.argv = sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`)
			file := filepath.Join(folder, "svc.json")
			if err := os.WriteFile(file, []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			output, status := runServiceFileWriter(t, envWithPath(bin), []byte("new\n"), `remote_alpha_write_service_file "$1" svc || exit 7`, file)
			if status != 7 || !strings.Contains(output, tc.want) || strings.Contains(output, "cannot write") || strings.Contains(output, "not changed") {
				t.Errorf("status %d, output %q; want a failure that says %q and not that the file is the old one", status, output, tc.want)
			}
			if got := rootPathStat(t, file); got.bytes != "new\n" || got.mode != 0o640 || got.gid != gid {
				t.Errorf("the file is %+v, want the new content with mode 0640 and gid %d", got, gid)
			}
			requireFolderHolds(t, folder, "svc.json")
		})
	}
}

// The new file's name cannot be guessed. A file or link at that name is still
// refused, and stays as it was.
func TestRemoteAlphaServiceFileRefusesATakenTemporaryName(t *testing.T) {
	bin := t.TempDir()
	serviceFileGetent(t, bin, "svc", serviceFileGroup(t))
	serviceFilePython(t, bin, `import os, sys

os.urandom = lambda size: b"\0" * size
sys.argv = sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`)
	const taken = ".svc.json.0000000000000000.tmp"
	for _, kind := range []string{"nothing", "a file", "a link"} {
		t.Run(kind, func(t *testing.T) {
			folder := t.TempDir()
			file, other := filepath.Join(folder, "svc.json"), filepath.Join(t.TempDir(), "other")
			for _, path := range []string{file, other} {
				if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			switch kind {
			case "a file":
				err = os.WriteFile(filepath.Join(folder, taken), []byte("taken\n"), 0o666)
			case "a link":
				err = os.Symlink(other, filepath.Join(folder, taken))
			}
			if err != nil {
				t.Fatal(err)
			}
			output, status := runServiceFileWriter(t, envWithPath(bin), []byte("new\n"), `remote_alpha_write_service_file "$1" svc || exit 7`, file)
			if kind == "nothing" {
				if status != 0 || mustRead(t, file) != "new\n" {
					t.Fatalf("status %d, file %q, output %q", status, mustRead(t, file), output)
				}
				return
			}
			if status != 7 || !strings.Contains(output, "cannot write") || mustRead(t, file) != "old\n" || mustRead(t, other) != "old\n" {
				t.Errorf("status %d, file %q, other %q, output %q; want a failure that changes neither", status, mustRead(t, file), mustRead(t, other), output)
			}
			requireFolderHolds(t, folder, "svc.json", taken)
			if got := rootPathStat(t, filepath.Join(folder, taken)); got.symlink != (kind == "a link") || kind == "a file" && got.bytes != "taken\n" {
				t.Errorf("the taken name now is %+v", got)
			}
		})
	}
}

// A run that is killed just before the rename leaves the old file and a new
// file that is as private as the finished one, and is in no later run's way.
func TestRemoteAlphaServiceFileKilledRunLeavesOnlyAPrivateFile(t *testing.T) {
	gid := serviceFileGroup(t)
	killed, whole, folder := t.TempDir(), t.TempDir(), t.TempDir()
	for _, bin := range []string{killed, whole} {
		serviceFileGetent(t, bin, "svc", gid)
	}
	serviceFilePython(t, killed, `import os, signal, sys

os.replace = lambda *names, **folders: os.kill(os.getpid(), signal.SIGKILL)
sys.argv = sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`)
	file := filepath.Join(folder, "svc.json")
	if err := os.WriteFile(file, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const body = `umask 000; remote_alpha_write_service_file "$1" svc || exit 7`
	if output, status := runServiceFileWriter(t, envWithPath(killed), []byte("new\n"), body, file); status != 7 || mustRead(t, file) != "old\n" {
		t.Fatalf("status %d, file %q, output %q; want a failure that leaves the old file", status, mustRead(t, file), output)
	}
	left, err := filepath.Glob(filepath.Join(folder, ".svc.json.*.tmp"))
	if err != nil || len(left) != 1 {
		t.Fatalf("the killed run left %q (%v), want one file", left, err)
	}
	if got := rootPathStat(t, left[0]); got.mode != 0o640 || got.gid != gid || got.bytes != "new\n" {
		t.Errorf("the killed run left %+v, want the new content with mode 0640 and gid %d", got, gid)
	}
	if output, status := runServiceFileWriter(t, envWithPath(whole), []byte("newer\n"), body, file); status != 0 || mustRead(t, file) != "newer\n" {
		t.Errorf("the next run: status %d, file %q, output %q; want the newer content", status, mustRead(t, file), output)
	}
	requireFolderHolds(t, folder, "svc.json", filepath.Base(left[0]))
}

// serviceFileTracer looks at the folder before each line of the function's
// program, and before each line of the library code that it calls. It also
// writes down each sync to disk.
const serviceFileTracer = `import os, stat, sys

folder, log_path = os.environ["SERVICE_FILE_TEST_FOLDER"], os.environ["SERVICE_FILE_TEST_LOG"]
program = compile(sys.stdin.read(), "<program>", "exec")
sys.argv = sys.argv[1:]
log = open(log_path, "a", encoding="utf-8")
fsync = os.fsync


def logged_fsync(fd):
    fsync(fd)
    info = os.fstat(fd)
    look(None, None, None)
    log.write("synced folder\n" if stat.S_ISDIR(info.st_mode) else f"synced file {info.st_size}\n")


os.fsync = logged_fsync


def look(frame, event, arg):
    names = os.listdir(folder)
    for name in names:
        info = os.lstat(os.path.join(folder, name))
        log.write(f"{name} {info.st_mode & 0o7777:o} {info.st_gid} {info.st_size}\n")
    if "svc.json" not in names:
        log.write("svc.json none\n")
    log.flush()
    return look


sys.settrace(look)
try:
    exec(program, {"__name__": "__main__"})
finally:
    sys.settrace(None)
`

// TestRemoteAlphaServiceFileIsPrivateFromTheFirstByte looks at the folder
// before every line of the function's program. The new file starts with mode
// 0600, has its final group and mode before it holds anything, and is on disk
// before it gets its name. At that name there is always the old file or the
// complete new one.
func TestRemoteAlphaServiceFileIsPrivateFromTheFirstByte(t *testing.T) {
	for _, tc := range []struct {
		name    string
		old     bool
		content []byte
	}{
		{"a new file, shorter than a write buffer", false, []byte("secret\n")},
		{"over an old file, longer than a write buffer", true, serviceFileContent()},
	} {
		t.Run(tc.name, func(t *testing.T) { checkServiceFileAtEveryLine(t, tc.old, tc.content) })
	}
}

func checkServiceFileAtEveryLine(t *testing.T, old bool, content []byte) {
	gid := serviceFileGroup(t)
	work, folder := t.TempDir(), t.TempDir()
	log, file := filepath.Join(work, "log"), filepath.Join(folder, "svc.json")
	serviceFileGetent(t, work, "svc", gid)
	serviceFilePython(t, work, serviceFileTracer)
	// What the log says about the file's name before and after the write.
	before, after := "svc.json none", fmt.Sprintf("svc.json 640 %d %d", gid, len(content))
	if old {
		if err := os.WriteFile(file, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		before = fmt.Sprintf("svc.json 600 %d 4", rootPathStat(t, file).gid)
	}

	output, status := runServiceFileWriter(t, envWithPath(work,
		"SERVICE_FILE_TEST_FOLDER="+folder, "SERVICE_FILE_TEST_LOG="+log,
	), content, `umask 000; remote_alpha_write_service_file "$1" svc`, file)
	if status != 0 {
		t.Fatalf("status %d: %s", status, output)
	}
	if got := rootPathStat(t, file); got.bytes != string(content) || got.mode != 0o640 || got.gid != gid {
		t.Fatalf("the traced run wrote mode %04o, gid %d and %d bytes", got.mode, got.gid, len(got.bytes))
	}

	var looks, empty, filled int
	var firstMode string
	var synced []string
	named := before
	for _, line := range strings.Split(strings.TrimSpace(mustRead(t, log)), "\n") {
		name, rest, _ := strings.Cut(line, " ")
		switch name {
		case "synced":
			synced = append(synced, rest+", "+named)
		case "svc.json":
			looks++
			if line != named {
				if line != after {
					t.Fatalf("the log has %q; want %q and then %q", line, before, after)
				}
				named = after
			}
		default:
			var mode, group, size int
			if n, err := fmt.Sscanf(rest, "%o %d %d", &mode, &group, &size); n != 3 || err != nil {
				t.Fatalf("log line %q: %v", line, err)
			}
			if firstMode == "" {
				firstMode, _, _ = strings.Cut(rest, " ")
			}
			if size == 0 {
				empty++
			} else {
				filled++
			}
			if mode != 0o600 && mode != 0o640 || size > 0 && (mode != 0o640 || group != gid) {
				t.Fatalf("the new file held %d bytes with mode %04o and gid %d; want mode 0640 and gid %d before the first byte", size, mode, group, gid)
			}
		}
	}
	if want := []string{fmt.Sprintf("file %d, %s", len(content), before), "folder, " + after}; !slices.Equal(synced, want) {
		t.Errorf("synced to disk: %q, want %q", synced, want)
	}
	if firstMode != "600" {
		t.Errorf("the new file started with mode %q, want 600", firstMode)
	}
	if looks < 20 || empty == 0 || filled == 0 {
		t.Fatalf("%d looks saw the new file %d times empty and %d times with content; want each at least once", looks, empty, filled)
	}
}

// serviceFileHelper is one of the helpers that use the function: its TLS and
// config steps, and what they read and write.
type serviceFileHelper struct {
	name   string
	prefix string
	group  string
	run    func(t *testing.T, env []string, body string) ([]byte, error)
	// files maps the field that names a source file, in the config and in
	// the helper's runtime metadata, to the file's name in the TLS folder.
	files []serviceFileSource
}

type serviceFileSource struct {
	configField, metaField, target string
}

var serviceFileHelpers = []serviceFileHelper{
	{
		name: "ARS hardening", prefix: "remote_alpha_ars_hardening", group: "ars", run: runSourcedARSHardeningHelper,
		files: []serviceFileSource{
			{"tls.cert_file", "tls.cert_file", "ars-server-cert.pem"},
			{"tls.key_file", "tls.key_file", "ars-server-key.pem"},
			{"tls.client_ca_file", "tls.client_ca_file", "runtime-ca.pem"},
		},
	},
	{
		name: "EGS hardening", prefix: "remote_alpha_egs_hardening", group: "egs", run: runSourcedEGSHardeningHelper,
		files: []serviceFileSource{
			{"tls.cert_file", "tls.cert_file", "egs-server-cert.pem"},
			{"tls.key_file", "tls.key_file", "egs-server-key.pem"},
			{"tls.client_ca_file", "tls.client_ca_file", "runtime-ca.pem"},
		},
	},
	{
		name: "ES config/TLS preparation", prefix: "remote_alpha_es_config_tls_prep", group: "es", run: runSourcedESConfigTLSPrepHelper,
		files: []serviceFileSource{
			{"tls.cert_file", "tls.cert_file", "es-server-cert.pem"},
			{"tls.key_file", "tls.key_file", "es-server-key.pem"},
			{"tls.client_ca_file", "tls.client_ca_file", "server-client-ca.pem"},
			{"dependencies.artifact_registry.client_cert_file", "artifact_registry.client_cert_file", "artifact-registry-client-cert.pem"},
			{"dependencies.artifact_registry.client_key_file", "artifact_registry.client_key_file", "artifact-registry-client-key.pem"},
			{"dependencies.artifact_registry.root_ca_file", "artifact_registry.root_ca_file", "artifact-registry-root-ca.pem"},
			{"dependencies.execution_governance.client_cert_file", "execution_governance.client_cert_file", "execution-governance-client-cert.pem"},
			{"dependencies.execution_governance.client_key_file", "execution_governance.client_key_file", "execution-governance-client-key.pem"},
			{"dependencies.execution_governance.root_ca_file", "execution_governance.root_ca_file", "execution-governance-root-ca.pem"},
		},
	},
}

// setJSONField sets the dotted field in payload, with the objects above it.
func setJSONField(payload map[string]any, field string, value any) {
	parts := strings.Split(field, ".")
	for _, part := range parts[:len(parts)-1] {
		next, ok := payload[part].(map[string]any)
		if !ok {
			next = map[string]any{}
			payload[part] = next
		}
		payload = next
	}
	payload[parts[len(parts)-1]] = value
}

// serviceFileHelperHost is a stand-in for the host that a helper changes.
type serviceFileHelperHost struct {
	helper                            serviceFileHelper
	gid                               int
	bin, etc, source, tls             string
	config, meta, laterMeta, ownerLog string
}

func newServiceFileHelperHost(t *testing.T, helper serviceFileHelper) *serviceFileHelperHost {
	t.Helper()
	root := t.TempDir()
	h := &serviceFileHelperHost{
		helper: helper, gid: serviceFileGroup(t),
		bin: filepath.Join(root, "bin"), etc: filepath.Join(root, "etc"), source: filepath.Join(root, "source"),
		meta: filepath.Join(root, "meta.json"), laterMeta: filepath.Join(root, "later-meta.json"), ownerLog: filepath.Join(root, "owners.log"),
	}
	h.config, h.tls = filepath.Join(h.etc, "svc.json"), filepath.Join(h.etc, "svc-tls")
	for _, dir := range []string{h.bin, h.etc, h.source} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	serviceFileGetent(t, h.bin, helper.group, h.gid)
	// Only root may give a folder to root, so chown only writes down what it
	// was asked for.
	for name, then := range map[string]string{"chown": "exit 0", "chmod": `exec /bin/chmod "$@"`} {
		writeExecutable(t, h.bin, name, fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "%[1]s $*" >>%[2]q
[ "$SERVICE_FILE_TEST_FAIL" = "%[1]s" ] && exit 1
%[3]s
`, name, h.ownerLog, then))
	}

	config, meta, laterMeta := map[string]any{"signer": map[string]any{"private_key": "secret-signing-key"}}, map[string]any{}, map[string]any{}
	for _, file := range helper.files {
		source := filepath.Join(h.source, file.target)
		if err := os.WriteFile(source, []byte("secret of "+file.target+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		setJSONField(config, file.configField, source)
		setJSONField(meta, file.metaField, source)
		setJSONField(laterMeta, file.metaField, filepath.Join(h.tls, file.target))
	}
	for path, payload := range map[string]any{h.config: config, h.meta: meta, h.laterMeta: laterMeta} {
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// useLongConfig makes the config longer than a pipe holds. The signing key is
// near its end.
func (h *serviceFileHelperHost) useLongConfig(t *testing.T) map[string]any {
	t.Helper()
	config := readJSONFile(t, h.config)
	config["a_long_list"] = strings.Repeat("long ", 40_000)
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.config, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return config
}

// run sources the helper with its paths on this host and runs body, in which
// "tls_step META" and "config_step" are the helper's two steps, called as its
// main calls them.
func (h *serviceFileHelperHost) run(t *testing.T, body string, extraEnv ...string) ([]byte, error) {
	t.Helper()
	return h.helper.run(t, envWithPath(h.bin, extraEnv...), fmt.Sprintf(`
%[1]s_expected_config_path=%[2]q
%[1]s_expected_tls_dir=%[3]q
%[1]s_defaults
tls_step() { %[1]s_prepare_tls_material "$1" || exit 7; }
config_step() { %[1]s_rewrite_config || exit 7; }
`, h.helper.prefix, h.config, h.tls)+body)
}

// serviceFileReader looks at folders without a pause, as another account on
// the host could, until it is stopped.
type serviceFileReader struct {
	stop     chan struct{}
	finished chan struct{}
	rounds   int
	problems []string
}

func startServiceFileReader(gid int, etc, tls string) *serviceFileReader {
	r := &serviceFileReader{stop: make(chan struct{}), finished: make(chan struct{})}
	report := func(format string, args ...any) {
		if problem := fmt.Sprintf(format, args...); !slices.Contains(r.problems, problem) {
			r.problems = append(r.problems, problem)
		}
	}
	go func() {
		defer close(r.finished)
		for {
			select {
			case <-r.stop:
				return
			default:
			}
			r.rounds++
			for _, folder := range []string{etc, tls} {
				entries, err := os.ReadDir(folder)
				if err != nil {
					continue
				}
				if folder == tls && len(entries) > 0 {
					if info, err := os.Lstat(tls); err == nil && info.Mode().Perm() != 0o710 {
						report("the TLS folder has mode %04o and holds files", info.Mode().Perm())
					}
				}
				for _, entry := range entries {
					info, err := os.Lstat(filepath.Join(folder, entry.Name()))
					if err != nil || !info.Mode().IsRegular() {
						continue
					}
					if info.Mode().Perm()&0o007 != 0 {
						report("%s has mode %04o", entry.Name(), info.Mode().Perm())
					}
					if group := int(info.Sys().(*syscall.Stat_t).Gid); info.Mode().Perm()&0o070 != 0 && info.Size() > 0 && group != gid {
						report("%s holds content and gives group %d mode %04o", entry.Name(), group, info.Mode().Perm())
					}
				}
			}
		}
	}()
	return r
}

func (r *serviceFileReader) stopAndCheck(t *testing.T) {
	t.Helper()
	close(r.stop)
	<-r.finished
	for _, problem := range r.problems {
		t.Errorf("a reader saw: %s", problem)
	}
	if r.rounds < 100 {
		t.Errorf("the reader looked only %d times", r.rounds)
	}
}

// TestRemoteAlphaServiceFileHelpersKeepFilesPrivateFromAReader runs the TLS
// and config steps of each helper while a reader looks at the folders, the
// first time with source files elsewhere, and then with the service's own
// files as the source, which is what a later run finds.
func TestRemoteAlphaServiceFileHelpersKeepFilesPrivateFromAReader(t *testing.T) {
	for _, helper := range serviceFileHelpers {
		t.Run(helper.name, func(t *testing.T) {
			h := newServiceFileHelperHost(t, helper)
			reader := startServiceFileReader(h.gid, h.etc, h.tls)
			for _, meta := range []string{h.meta, h.laterMeta} {
				if output, err := h.run(t, "umask 022\ntls_step "+strconv.Quote(meta)+"\nconfig_step"); err != nil || len(output) != 0 {
					t.Fatalf("steps with %s: %v\n%s", filepath.Base(meta), err, output)
				}
			}
			reader.stopAndCheck(t)

			want := map[string]any{"signer": map[string]any{"private_key": "secret-signing-key"}}
			var names []string
			for _, file := range helper.files {
				path := filepath.Join(h.tls, file.target)
				got := rootPathStat(t, path)
				if got.symlink || got.mode != 0o640 || got.gid != h.gid || got.bytes != "secret of "+file.target+"\n" {
					t.Errorf("%s: link %v, mode %04o, gid %d, content %q; want a copy of its source with mode 0640 and gid %d", path, got.symlink, got.mode, got.gid, got.bytes, h.gid)
				}
				setJSONField(want, file.configField, path)
				names = append(names, file.target)
			}
			requireFolderHolds(t, h.tls, names...)
			requireFolderHolds(t, h.etc, "svc.json", "svc-tls")
			if mode := rootPathStat(t, h.tls).mode; mode != 0o710 {
				t.Errorf("%s has mode %04o, want 0710", h.tls, mode)
			}
			// The folder is all that is given an owner or a mode by name.
			if got, want := mustRead(t, h.ownerLog), strings.Repeat(fmt.Sprintf("chown root:%s %s\nchmod 0710 %s\n", helper.group, h.tls, h.tls), 2); got != want {
				t.Errorf("owner and mode changes:\n%swant:\n%s", got, want)
			}

			config := rootPathStat(t, h.config)
			if config.symlink || config.mode != 0o640 || config.gid != h.gid {
				t.Errorf("config: link %v, mode %04o, gid %d; want a file with mode 0640 and gid %d", config.symlink, config.mode, config.gid, h.gid)
			}
			var got map[string]any
			if err := json.Unmarshal([]byte(config.bytes), &got); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("config %s (%v)\nwant %v", config.bytes, err, want)
			}
			if !strings.HasSuffix(config.bytes, "\n}\n") {
				t.Errorf("config does not end with one newline: %q", config.bytes)
			}
		})
	}
}

// TestRemoteAlphaServiceFileHelpersWriteTheConfigWhole kills, just before the
// program that writes the config starts, every other process of the config
// step. The step's own shell stays. The config that the step leaves is whole.
func TestRemoteAlphaServiceFileHelpersWriteTheConfigWhole(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	for _, helper := range serviceFileHelpers {
		t.Run(helper.name, func(t *testing.T) {
			t.Parallel()
			h := newServiceFileHelperHost(t, helper)
			want := h.useLongConfig(t)
			for _, file := range helper.files {
				setJSONField(want, file.configField, filepath.Join(h.tls, file.target))
			}
			started := filepath.Join(h.bin, "started.log")
			writeExecutable(t, h.bin, "python3", fmt.Sprintf(`#!/bin/sh
if [ "$3 $4" = "%[1]s %[2]d" ]; then
  echo started >>%[3]q
  ps -A -o pid= -o ppid= | while read -r pid parent; do
    [ "$parent" = "$SERVICE_FILE_TEST_SHELL" ] && [ "$pid" != "$$" ] && [ "$pid" != "$PPID" ] && kill -KILL "$pid"
  done
fi
exec %[4]q "$@"
`, h.config, h.gid, started, python))
			output, err := h.run(t, "export SERVICE_FILE_TEST_SHELL=$$\nconfig_step")
			if err != nil || len(output) != 0 {
				t.Errorf("the config step: %v\n%s", err, output)
			}
			if got := readIfExists(started); got != "started\n" {
				t.Errorf("the program that writes the config started %d times, want once", strings.Count(got, "\n"))
			}
			var got map[string]any
			text := mustRead(t, h.config)
			if err := json.Unmarshal([]byte(text), &got); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("the config is not the whole new one: %d bytes, %v", len(text), err)
			}
			requireFolderHolds(t, h.etc, "svc.json")
		})
	}
}

// TestRemoteAlphaServiceFileHelpersStopWhenAFileCannotBeWritten takes away
// one source file at a time, and then makes each other part of the two steps
// fail. The step stops there, and every file is complete or not there.
func TestRemoteAlphaServiceFileHelpersStopWhenAFileCannotBeWritten(t *testing.T) {
	for _, helper := range serviceFileHelpers {
		t.Run(helper.name, func(t *testing.T) {
			t.Parallel()
			fails := func(t *testing.T, h *serviceFileHelperHost, body string, extraEnv ...string) {
				t.Helper()
				before := rootPathStat(t, h.config)
				output, err := h.run(t, body, extraEnv...)
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 7 {
					t.Errorf("%v, want exit status 7\n%s", err, output)
				}
				if strings.Contains(string(output), "secret") {
					t.Errorf("the failure prints content: %s", output)
				}
				if after := rootPathStat(t, h.config); after != before {
					t.Errorf("the failed step changed the config: %+v, was %+v", after, before)
				}
			}
			for i, file := range helper.files {
				t.Run("without the source of "+file.target, func(t *testing.T) {
					h := newServiceFileHelperHost(t, helper)
					if err := os.Remove(filepath.Join(h.source, file.target)); err != nil {
						t.Fatal(err)
					}
					fails(t, h, "tls_step "+strconv.Quote(h.meta)+"\nconfig_step")
					var written []string
					for _, earlier := range helper.files[:i] {
						written = append(written, earlier.target)
					}
					requireFolderHolds(t, h.tls, written...)
				})
			}
			for _, command := range []string{"chown", "chmod"} {
				t.Run("when "+command+" of the TLS folder fails", func(t *testing.T) {
					h := newServiceFileHelperHost(t, helper)
					fails(t, h, "tls_step "+strconv.Quote(h.meta)+"\nconfig_step", "SERVICE_FILE_TEST_FAIL="+command)
					requireFolderHolds(t, h.tls)
				})
			}
			t.Run("when there is a file at the TLS folder's name", func(t *testing.T) {
				h := newServiceFileHelperHost(t, helper)
				if err := os.WriteFile(h.tls, []byte("a file\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				fails(t, h, "tls_step "+strconv.Quote(h.meta)+"\nconfig_step")
				if got := mustRead(t, h.tls); got != "a file\n" {
					t.Errorf("the file at the TLS folder's name now holds %q", got)
				}
				if _, err := os.Lstat(h.ownerLog); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("the step went on after mkdir failed: %v, %s", err, readIfExists(h.ownerLog))
				}
			})
			t.Run("when the config is no JSON", func(t *testing.T) {
				h := newServiceFileHelperHost(t, helper)
				if err := os.WriteFile(h.config, []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
				fails(t, h, "config_step")
				requireFolderHolds(t, h.etc, "svc.json")
			})
			t.Run("when the disk has no room for the config", func(t *testing.T) {
				h := newServiceFileHelperHost(t, helper)
				h.useLongConfig(t)
				// The limit is in units of 1024 bytes. A write beyond it fails,
				// as on a full disk, for the shell too.
				fails(t, h, "trap '' XFSZ\nulimit -f 32\nconfig_step")
				requireFolderHolds(t, h.etc, "svc.json")
			})
			t.Run("when the group is unknown", func(t *testing.T) {
				h := newServiceFileHelperHost(t, helper)
				writeExecutable(t, h.bin, "getent", "#!/bin/sh\nexit 2\n")
				fails(t, h, "config_step")
				fails(t, h, "tls_step "+strconv.Quote(h.meta))
				requireFolderHolds(t, h.tls)
			})
		})
	}
}
