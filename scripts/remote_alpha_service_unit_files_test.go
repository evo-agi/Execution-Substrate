package scripts_test

// Tests for the look at a unit's file, its drop-ins and the folders where
// systemd finds them. The tools that change a service or a timer as root have
// it, most of them as a copy, and refuse to go on when another account than
// root could change one of these.

import (
	"cmp"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const remoteAlphaServiceUnitFilesDefinitionPath = "scripts/internal/remote_alpha_service_unit_files.py"

// remoteAlphaServiceUnitFilesText is the part of the script that the copies
// have too.
func remoteAlphaServiceUnitFilesText(t *testing.T, path string) string {
	t.Helper()
	const start, end = "\ndef shell_word(path):\n", "        return f\"cannot read what systemd says about {unit}: {exc}\"\n"
	_, text, found := strings.Cut(mustRead(t, path), start)
	text, _, ends := strings.Cut(text, end)
	if !found || !ends {
		return ""
	}
	return start + text + end
}

func TestRemoteAlphaServiceUnitFileCopiesMatch(t *testing.T) {
	want := remoteAlphaServiceUnitFilesText(t, remoteAlphaServiceUnitFilesDefinitionPath)
	if want == "" {
		t.Fatalf("%s does not have the functions", remoteAlphaServiceUnitFilesDefinitionPath)
	}
	copies := []string{"scripts/internal/remote_alpha_migrate_vault_service_user.sh", "scripts/internal/remote_alpha_spire_agent.py", "scripts/70_linux_setup.sh"}
	for _, helper := range serviceDropinHelpers {
		copies = append(copies, "scripts/internal/remote_alpha_harden_"+helper.service+"_service.sh")
	}
	for _, path := range copies {
		if remoteAlphaServiceUnitFilesText(t, path) != want {
			t.Errorf("%s holds no copy of %s, or one that differs; change it there and copy it here", path, remoteAlphaServiceUnitFilesDefinitionPath)
		}
	}
}

// TestRemoteAlphaUnitFileDocs pins what the docs say about the look in the
// tools that have no section on it. The host firewall's docs have their own test.
func TestRemoteAlphaUnitFileDocs(t *testing.T) {
	const look = "([the look](#how-root-writes-a-services-config-and-tls-files))"
	guide := mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")
	for _, tc := range []struct {
		start, end string
		says       []string
	}{
		{"### How Root Writes A Service's Config And TLS Files", "### Landed ARS De-root Step", []string{
			"Four more tools take the same look at the units that they start or change: the [service upgrade](#remote-service-upgrade) at the service's, the [SPIRE agent tool](#remote-spire-agent-bootstrap-trust-and-recovery-helper) at its refresh timer's two units, the [host firewall](#remote-alpha-host-firewall) at its own unit and those of its rollback timer, and `scripts/70_linux_setup.sh` at `nomad.service`.",
			"They look before they change anything of the unit, and again after each reload of systemd before they start it. All but the service upgrade also enable a unit, on the same two conditions as the three helpers: its files have nothing below `[Install]` but `WantedBy=` with targets, and no link on the way to the unit file ends in another name. Where a tool writes the unit file anew, the old one may be anyone's and say anything, but not be such a link. For a timer, the look has `.timer` where it has `.service` for a service. None of the four looks for a second unit.",
		}},
		{"## Remote Service Upgrade", "\x00", []string{
			"- another account than root could change what systemd runs for the service: its unit file, a drop-in, or a folder where systemd looks for them " + look + ". `rollback` refuses such a host too. After it has systemd read the drop-in, or the drop-ins without it, the ARS upgrade looks again before it starts ARS. When that look finds something while the old files go back, ARS stays stopped, and the report says so;",
		}},
		{"## Remote SPIRE Agent Bootstrap Trust And Recovery Helper", "## Remote Alpha Host Firewall", []string{
			"no other account than root able to change what systemd runs for the two units;",
			"and so is a host where another account than root could change what systemd runs for the two units " + look + ". It then runs `systemctl daemon-reload`, looks at that again, runs `systemctl enable --now execution-substrate-spire-bundle-refresh.timer`,",
		}},
		{"### The one layout", "### Nomad's release", []string{
			"No settings of the window's units have the section `[Install]`.",
			"the folders where systemd looks for units, the folders there that name units which start with Nomad or the window (`.wants`, `.requires`, `.upholds`), and each folder that leads to one of them, from `/` on, are real files and folders, not links or special files.",
		}},
	} {
		start := strings.Index(guide, tc.start+"\n")
		if start < 0 {
			t.Fatalf("the guide has no %q", tc.start)
		}
		section, _, _ := strings.Cut(guide[start:], "\n"+tc.end+"\n")
		assertContainsAll(t, tc.start, compactText(section), tc.says...)
	}
	assertContainsAll(t, "configuration docs", compactText(mustRead(t, ".docs/system_overview/configuration.md")),
		"and it writes and loads Nomad's unit only where nobody else can change [what systemd runs for it](remote_supported_host_alpha.md#how-root-writes-a-services-config-and-tls-files);")
}

// unitFileWord is a path as a word of a shell, as the tools show it.
func unitFileWord(path string) string {
	if !regexp.MustCompile(`^[ -~]*$`).MatchString(path) {
		var word strings.Builder
		for _, char := range []byte(path) {
			if char < ' ' || char > '~' || char == '\\' || char == '\'' {
				fmt.Fprintf(&word, `\x%02x`, char)
			} else {
				word.WriteByte(char)
			}
		}
		return "$'" + word.String() + "'"
	}
	if regexp.MustCompile(`^[\w@%+=:,./-]+$`).MatchString(path) {
		return path
	}
	return "'" + strings.ReplaceAll(path, "'", `'"'"'`) + "'"
}

// makeUnitFiles makes what the lines say, below root: "folder/ 755",
// "file 644" and "link -> target".
func makeUnitFiles(t *testing.T, root string, lines []string) {
	t.Helper()
	for _, line := range lines {
		name, target, link := strings.Cut(line, " -> ")
		if link {
			if err := os.Symlink(strings.ReplaceAll(target, "ROOT", root), filepath.Join(root, name)); err != nil {
				t.Fatal(err)
			}
			continue
		}
		cut := strings.LastIndex(line, " ")
		name = line[:cut]
		path := filepath.Join(root, name)
		var err error
		if strings.HasSuffix(name, "/") {
			err = os.MkdirAll(path, 0o755)
		} else if err = os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
			err = os.WriteFile(path, []byte("[Service]\n"), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
		// chmod(1) knows the sticky bit too.
		chmod := exec.Command("chmod", line[cut+1:], path)
		chmod.Dir = root
		if output, err := chmod.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
	}
}

// What the look finds in a folder of drop-ins has its own tests.
func TestRemoteAlphaServiceUnitFilesAreRootsAlone(t *testing.T) {
	const unit = "units/a-b.service 644"
	instance := []string{"Names=a-b@c-d.service", "FragmentPath=ROOT/units/a-b@.service"}
	for _, tc := range []struct {
		name string
		// files are made below ROOT.
		files []string
		// says is what systemd shows of the unit, a name alone what it does
		// not show, and searched where it looks for units; without them it has
		// a-b.service from ROOT/units.
		says     []string
		searched string
		// other belongs to another account.
		other string
		// unit is another one than a-b.service, and own the unit file that the
		// tool replaces.
		unit, own string
		// Refused is a file, a place where systemd looks, or a folder of
		// drop-ins; without one of them, want is the whole answer. The place
		// is to be left to its owner when it was reached through link.
		file, place, link, folder, want string
	}{
		{name: "files of root's", files: []string{unit, "units/a-b.service.d/50-other.conf 644"}},
		{name: "a unit that only root reads", files: []string{"units/a-b.service 600"}},
		{name: "a unit that everyone can write", files: []string{"units/a-b.service 646"}, file: "units/a-b.service"},
		{name: "a unit that a group can write", files: []string{"units/a-b.service 664"}, file: "units/a-b.service"},
		{name: "a unit of another account", files: []string{unit}, other: "units/a-b.service", file: "units/a-b.service"},
		{name: "a unit that is gone", files: []string{"units/ 755"}},
		{name: "no unit file", files: []string{"units/ 755"}, says: []string{"FragmentPath="}},

		{name: "a link to a file of root's", files: []string{"units/ 755", "far/x.service 644", "units/a-b.service -> ../far/./x.service"}},
		{name: "a link to a file that a group can write", files: []string{"units/ 755", "far/x.service 664", "units/a-b.service -> ../far/x.service"}, file: "far/x.service"},
		{name: "a link to a path from / on", files: []string{"units/ 755", "far/x.service 664", "units/a-b.service -> ROOT/far/x.service"}, file: "far/x.service"},
		{name: "a link into a folder that a group can write", files: []string{"units/ 755", "far/x.service 644", "far/ 775", "units/a-b.service -> ../far/x.service"}, place: "far", link: "units/a-b.service"},
		{name: "a link of another account", files: []string{"units/ 755", "far/x.service 644", "units/a-b.service -> ../far/x.service"}, other: "units/a-b.service", place: "units/a-b.service"},
		{name: "a link into the home of another account", files: []string{"units/ 755", "home/x.service 644", "units/a-b.service -> ../home/x.service"}, other: "home", place: "home", link: "units/a-b.service"},
		{name: "a link to a file that is not there, in a sticky folder", files: []string{"units/ 755", "tmp/ 1777", "units/a-b.service -> ../tmp/x.service"}, place: "tmp", link: "units/a-b.service"},
		{name: "a link into a folder whose name begins like that of systemd's", files: []string{"units/ 755", "more-units/ 755", "more/x.service 644", "more/ 775", "units/a-b.service -> ../more/x.service"}, searched: "ROOT/units ROOT/more-units", place: "more", link: "units/a-b.service"},
		{name: "a link in a folder with a blank in its name", files: []string{"more units/ 755", "far/x.service 644", "far/ 775", "more units/a-b.service -> ../far/x.service"}, says: []string{"FragmentPath=ROOT/more units/a-b.service"}, searched: `"ROOT/more units"`, place: "far", link: "more units/a-b.service"},
		{name: "a link through a link of root's into a folder that a group can write", files: []string{"units/ 755", "far/x.service 644", "far/ 775", "near/ 755", "near/y.service -> ../far/x.service", "units/a-b.service -> ../near/y.service"}, place: "far", link: "near/y.service"},
		{name: "a link to another name of the unit, through a link of another account", files: []string{"units/ 755", "more/c.service 644", "home/ 755", "home/hop -> ../more", "units/a-b.service -> ../home/hop/c.service"}, says: []string{"Names=a-b.service c.service", "FragmentPath=ROOT/more/c.service"}, searched: "ROOT/units ROOT/more", other: "home/hop", place: "home/hop", link: "units/a-b.service"},
		{name: "a link to another name of the unit, through folders of root's", files: []string{"units/ 755", "more/c.service 644", "home/ 755", "home/hop -> ../more", "units/a-b.service -> ../home/hop/c.service"}, says: []string{"Names=a-b.service c.service", "FragmentPath=ROOT/more/c.service"}, searched: "ROOT/units ROOT/more"},
		{name: "a link to a link", files: []string{"units/ 755", "far/x.service 664", "far/y.service -> x.service", "units/a-b.service -> ../far/y.service"}, file: "far/x.service"},
		{name: "a link to itself", files: []string{"units/ 755", "units/a-b.service -> a-b.service"}, want: "cannot look at ROOT/units/a-b.service: Too many levels of symbolic links"},
		{name: "a link to nothing", files: []string{"units/ 755", "units/a-b.service -> /nonexistent/x.service"}},
		{name: "a unit that is switched off", files: []string{"units/ 755", "units/a-b.service -> /dev/null"}},

		{name: "the unit's folder, which a group can write", files: []string{unit, "units/ 775"}, place: "units"},
		{name: "the unit's folder, of another account", files: []string{unit}, other: "units", place: "units"},
		{name: "a folder above the unit's, which everyone can write", files: []string{"up/units/a-b.service 644", "up/ 757"}, says: []string{"FragmentPath=ROOT/up/units/a-b.service"}, searched: "ROOT/up/units", place: "up"},
		{name: "a sticky folder above the unit's", files: []string{"up/units/a-b.service 644", "up/ 1777"}, says: []string{"FragmentPath=ROOT/up/units/a-b.service"}, searched: "ROOT/up/units"},
		{name: "a sticky folder above the unit's, of another account", files: []string{"up/units/a-b.service 644", "up/ 1777"}, says: []string{"FragmentPath=ROOT/up/units/a-b.service"}, searched: "ROOT/up/units", other: "up", place: "up"},
		{name: "a sticky folder as the unit's", files: []string{unit, "units/ 1777"}, place: "units"},
		{name: "a unit elsewhere, in a folder that a group can write", files: []string{"units/ 755", "far/a-b.service 644", "far/ 775"}, says: []string{"FragmentPath=ROOT/far/a-b.service"}, place: "far"},

		{name: "another folder for units, which a group can write", files: []string{unit, "more/ 775"}, searched: "ROOT/units ROOT/more", place: "more"},
		{name: "another folder for units, which is a link of root's", files: []string{unit, "usr/more/ 755", "more -> usr/more"}, searched: "ROOT/more ROOT/units"},
		{name: "another folder for units, which is a link to one that a group can write", files: []string{unit, "usr/more/ 775", "more -> usr/more"}, searched: "ROOT/more ROOT/units", place: "usr/more", link: "more"},
		{name: "a folder above systemd's own, which it also finds through a link", files: []string{"usr/lib/units/a-b.service 644", "usr/ 775", "lib -> usr/lib"}, says: []string{"FragmentPath=ROOT/lib/units/a-b.service"}, searched: "ROOT/lib/units ROOT/usr/lib/units", place: "usr"},
		{name: "a folder in systemd's own, which it also finds through a link", files: []string{"usr/lib/units/a-b.service 644", "usr/lib/units/a-b.service.wants/ 775", "lib -> usr/lib"}, says: []string{"FragmentPath=ROOT/lib/units/a-b.service"}, searched: "ROOT/lib/units ROOT/usr/lib/units", place: "usr/lib/units/a-b.service.wants"},
		{name: "a folder for units that is not there", files: []string{unit}, searched: "ROOT/more/units ROOT/units"},
		{name: "a folder for units that is not there, below one that a group can write", files: []string{unit, "more/ 775"}, searched: "ROOT/more/units ROOT/units", place: "more"},
		{name: "a folder for units that is not there, below a sticky one", files: []string{unit, "more/ 1777"}, searched: "ROOT/more/units ROOT/units", place: "more"},
		{name: "a folder for units that is not there, below a sticky one that only root can write", files: []string{unit, "more/ 1755"}, searched: "ROOT/more/units ROOT/units"},
		{name: "a folder for units behind a link, which a group can write", files: []string{unit, "usr/more/units/ 775", "more -> usr/more"}, searched: "ROOT/more/units ROOT/units", place: "usr/more/units", link: "more"},
		{name: "a folder for units below a file", files: []string{unit, "more 644"}, searched: "ROOT/more/units ROOT/units"},
		{name: "a folder for units with a blank in its name", files: []string{unit, "more units/ 775"}, searched: `"ROOT/more units" ROOT/units`, place: "more units"},

		{name: "a file for the unit that is not loaded yet, which a group can write", files: []string{unit, "more/a-b.service 664"}, searched: "ROOT/more ROOT/units", file: "more/a-b.service"},
		{name: "a file for the unit that is not loaded yet, of root's", files: []string{unit, "more/a-b.service 644"}, searched: "ROOT/more ROOT/units"},
		{name: "a file by another name of the unit, which a group can write", files: []string{unit, "more/c.service 664"}, says: []string{"Names=a-b.service c.service"}, searched: "ROOT/units ROOT/more", file: "more/c.service"},
		{name: "a file for another unit, which a group can write", files: []string{unit, "units/a-.service 664", "units/service 664"}},

		{name: "a folder of units that start with this one", files: []string{unit, "far/x.service 664", "units/a-b.service.wants/ 755", "units/a-b.service.wants/x.service -> ../../far/x.service"}},
		{name: "a folder of units that start with this one, which a group can write", files: []string{unit, "units/a-b.service.wants/ 775"}, place: "units/a-b.service.wants"},
		{name: "a folder of units that start with this one, of another account", files: []string{unit, "units/a-b.service.wants/ 755"}, other: "units/a-b.service.wants", place: "units/a-b.service.wants"},
		{name: "a folder of units that start with this one, a sticky one", files: []string{unit, "units/a-b.service.wants/ 1777"}, place: "units/a-b.service.wants"},
		{name: "a folder of units that start with this one, behind a link", files: []string{unit, "far/ 775", "units/a-b.service.wants -> ../far"}, place: "far", link: "units/a-b.service.wants"},
		{name: "a folder of units that this one needs, which a group can write", files: []string{unit, "more/a-b.service.requires/ 775"}, searched: "ROOT/units ROOT/more", place: "more/a-b.service.requires"},
		{name: "a folder of units that this one keeps up, which a group can write", files: []string{unit, "units/a-b.service.upholds/ 775"}, place: "units/a-b.service.upholds"},
		{name: "a folder of units that start with this one, by the beginning of the name", files: []string{unit, "units/a-.service.wants/ 775"}, place: "units/a-.service.wants"},
		{name: "a folder of units that start with this one, by another name", files: []string{unit, "units/c.service.requires/ 775"}, says: []string{"Names=a-b.service c.service"}, place: "units/c.service.requires"},
		{name: "a folder of units that start with every service", files: []string{unit, "units/service.wants/ 775"}, place: "units/service.wants"},
		{name: "a folder of units that start with another unit", files: []string{unit, "units/d.service.wants/ 775"}},

		{name: "a folder above a drop-in elsewhere", files: []string{unit, "far/x.service.d/50.conf 644", "far/ 775"}, says: []string{"DropInPaths=ROOT/far/x.service.d/50.conf"}, place: "far"},
		{name: "a folder above a drop-in, with odd characters in its name", files: []string{unit, "a\f\x1b'\\\x7f/x.service.d/50.conf 644", "a\f\x1b'\\\x7f/ 775"}, says: []string{"DropInPaths=\"ROOT/a\f\x1b'\\\\\x7f/x.service.d/50.conf\""}, place: "a\f\x1b'\\\x7f"},
		{name: "a folder above a drop-in, with an equals sign in its name", files: []string{unit, "far=x/x.service.d/50.conf 644", "far=x/ 775"}, says: []string{"DropInPaths=ROOT/far=x/x.service.d/50.conf"}, place: "far=x"},
		{name: "a folder above the tool's own drop-in", files: []string{unit, "own/ 775"}, place: "own"},
		{name: "an empty folder for the unit's drop-ins", files: []string{unit, "units/a-b.service.d/ 775"}, folder: "units/a-b.service.d"},
		{name: "a folder for the unit's drop-ins that is a link to one of root's", files: []string{unit, "far/ 755", "units/a-b.service.d -> ../far"}, folder: "units/a-b.service.d"},
		{name: "an empty folder for drop-ins by the beginning of the name", files: []string{unit, "units/a-.service.d/ 775"}, folder: "units/a-.service.d"},
		{name: "an empty folder for drop-ins by the beginning of a name with two dashes", files: []string{unit, "units/a-.service.d/ 775"}, says: []string{"Names=a-b-c.service"}, folder: "units/a-.service.d"},
		{name: "an empty folder for drop-ins by the longer beginning of a name with two dashes", files: []string{unit, "units/a-b-.service.d/ 775"}, says: []string{"Names=a-b-c.service"}, folder: "units/a-b-.service.d"},
		{name: "an empty folder for drop-ins by another name", files: []string{unit, "units/c.service.d/ 775"}, says: []string{"Names=a-b.service c.service"}, folder: "units/c.service.d"},
		{name: "an empty folder for drop-ins by another name with a backslash", files: []string{unit, `units/a\x2dc.service.d/ 775`}, says: []string{`Names=a-b.service "a\\x2dc.service"`}, folder: `units/a\x2dc.service.d`},
		{name: "an empty folder for drop-ins by a name that is not loaded yet", files: []string{unit, "more/ 755", "more/c.service -> ../units/a-b.service", "units/c.service.d/ 775"}, searched: "ROOT/none ROOT/units ROOT/more", folder: "units/c.service.d"},
		{name: "an empty folder for drop-ins by a name of a name", files: []string{unit, "units/c.service -> a-b.service", "units/d.service -> c.service", "units/d.service.d/ 775"}, folder: "units/d.service.d"},
		{name: "an empty folder for drop-ins by a name whose link ends in a slash", files: []string{unit, "units/c.service -> a-b.service/", "units/c.service.d/ 775"}, folder: "units/c.service.d"},
		{name: "an empty folder for drop-ins by a name whose link ends in a dot", files: []string{unit, "units/c.service -> a-b.service/.", "units/c.service.d/ 775"}, folder: "units/c.service.d"},
		{name: "an empty folder for drop-ins of the unit that a new link leads to", files: []string{unit, "units/c.service 644", "more/ 755", "more/a-b.service -> ../units/c.service", "units/c.service.d/ 775"}, searched: "ROOT/more ROOT/units", folder: "units/c.service.d"},
		{name: "an empty folder for drop-ins of another unit that is switched off too", files: []string{"units/ 755", "units/a-b.service -> /dev/null", "units/c.service -> /dev/null", "units/c.service.d/ 775"}},
		{name: "an empty folder for drop-ins by a name of another unit", files: []string{unit, "units/c.service -> d.service", "units/d.service 644", "units/c.service.d/ 775", "units/d.service.d/ 775"}},
		{name: "an empty folder for drop-ins by a name without a link", files: []string{unit, "units/c.service 644", "units/c.service.d/ 775"}},
		{name: "a file for the template, which a group can write", files: []string{"units/a-b@.service 664"}, says: instance, file: "units/a-b@.service"},
		{name: "a file for the instance, which a group can write", files: []string{"units/a-b@.service 644", "units/a-b@c-d.service 664"}, says: instance, file: "units/a-b@c-d.service"},
		{name: "an empty folder for the instance's drop-ins", files: []string{"units/a-b@.service 644", "units/a-b@c-d.service.d/ 775"}, says: instance, folder: "units/a-b@c-d.service.d"},
		{name: "an empty folder for the template's drop-ins", files: []string{"units/a-b@.service 644", "units/a-b@.service.d/ 775"}, says: instance, folder: "units/a-b@.service.d"},
		{name: "an empty folder for the instance's drop-ins by the beginning of the name", files: []string{"units/a-b@.service 644", "units/a-@c-d.service.d/ 775"}, says: instance, folder: "units/a-@c-d.service.d"},
		{name: "an empty folder for the template's drop-ins by the beginning of the name", files: []string{"units/a-b@.service 644", "units/a-@.service.d/ 775"}, says: instance, folder: "units/a-@.service.d"},
		{name: "an empty folder for an instance's drop-ins by the beginning of every name", files: []string{"units/a-b@.service 644", "units/a-.service.d/ 775"}, says: instance, folder: "units/a-.service.d"},
		{name: "an empty folder for an instance's drop-ins, by a link of its own to another template", files: []string{"units/a-b@.service 644", "units/a-b@c-d.service -> e@.service", "units/e@c-d.service.d/ 775"}, says: instance, folder: "units/e@c-d.service.d"},
		{name: "an empty folder for an instance's drop-ins, by a link of its template to another one", files: []string{"units/e@.service 644", "units/a-b@.service -> e@.service", "units/e@c-d.service.d/ 775"}, says: instance, folder: "units/e@c-d.service.d"},
		{name: "empty folders for others than the instance", files: []string{"units/a-b@.service 644", "units/a-b.service.d/ 775", "units/a-b@c-.service.d/ 775", "units/a-b@c.service.d/ 775", "units/c-d.service.d/ 775"}, says: instance},
		{name: "an empty folder for the drop-ins of all services", files: []string{unit, "more/service.d/ 775"}, searched: "ROOT/units ROOT/more", folder: "more/service.d"},
		{name: "an empty folder for another unit's drop-ins", files: []string{unit, "units/d.service.d/ 775"}},

		{name: "the file that the tool replaces, which a group can write", files: []string{"units/a-b.service 664"}, own: "units/a-b.service"},
		{name: "the file that the tool replaces, of another account", files: []string{unit}, other: "units/a-b.service", own: "units/a-b.service"},
		{name: "the file that the tool replaces, a link into a folder that a group can write", files: []string{"units/ 755", "far/x.service 644", "far/ 775", "units/a-b.service -> ../far/x.service"}, own: "units/a-b.service"},
		{name: "the file that the tool replaces, in a folder that a group can write", files: []string{unit, "units/ 775"}, own: "units/a-b.service", place: "units"},
		{name: "the file that the tool replaces, and another one for the unit", files: []string{unit, "more/a-b.service 664"}, searched: "ROOT/units ROOT/more", own: "units/a-b.service", file: "more/a-b.service"},
		{name: "a folder for the drop-ins of the file that the tool replaces", files: []string{unit, "units/a-b.service.d/ 775"}, own: "units/a-b.service", folder: "units/a-b.service.d"},

		{name: "a timer of root's", files: []string{"units/a-b.timer 644", "units/a-b.timer.d/50.conf 644"}, unit: "a-b.timer"},
		{name: "a timer that a group can write", files: []string{"units/a-b.timer 664"}, unit: "a-b.timer", file: "units/a-b.timer"},
		{name: "an empty folder for a timer's drop-ins", files: []string{"units/a-b.timer 644", "units/a-b.timer.d/ 775"}, unit: "a-b.timer", folder: "units/a-b.timer.d"},
		{name: "an empty folder for a timer's drop-ins by the beginning of the name", files: []string{"units/a-b.timer 644", "units/a-.timer.d/ 775"}, unit: "a-b.timer", folder: "units/a-.timer.d"},
		{name: "an empty folder for the drop-ins of all timers", files: []string{"units/a-b.timer 644", "units/timer.d/ 775"}, unit: "a-b.timer", folder: "units/timer.d"},
		{name: "an empty folder for a timer's drop-ins by a name that is not loaded yet", files: []string{"units/a-b.timer 644", "units/c.timer -> a-b.timer", "units/c.timer.d/ 775"}, unit: "a-b.timer", folder: "units/c.timer.d"},
		{name: "a file for the template of a timer, which a group can write", files: []string{"units/a@.timer 664"}, unit: "a@b.timer", file: "units/a@.timer"},
		{name: "a folder of units that start with a timer, which a group can write", files: []string{"units/a-b.timer 644", "units/a-b.timer.wants/ 775"}, unit: "a-b.timer", place: "units/a-b.timer.wants"},
		{name: "folders for the timer's service", files: []string{"units/a-b.timer 644", "units/a-b.service.d/ 775", "units/a-.service.d/ 775", "units/service.d/ 775", "units/a-b.service.wants/ 775"}, unit: "a-b.timer"},

		{name: "systemd has no name", files: []string{unit}, says: []string{"Names="}, want: "systemd does not say which files a-b.service is made of"},
		{name: "systemd has no word on the unit file", files: []string{unit}, says: []string{"FragmentPath"}, want: "systemd does not say which files a-b.service is made of"},
		{name: "systemd has no folder", files: []string{unit}, searched: " ", want: "systemd does not say which files a-b.service is made of"},
		{name: "systemd has another way to list", files: []string{unit}, says: []string{`DropInPaths="/x`}, want: "cannot read what systemd says about a-b.service: No closing quotation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, bin := t.TempDir(), t.TempDir()
			resolved, err := filepath.EvalSymlinks(root)
			if err != nil {
				t.Fatal(err)
			}
			root = resolved
			makeUnitFiles(t, root, tc.files)
			owners := newVaultStorageOwners(t, bin)
			if tc.other != "" {
				owners.giveToOther(t, filepath.Join(root, tc.other))
			}
			asked, own := tc.unit, ""
			if asked == "" {
				asked = "a-b.service"
			}
			if tc.own != "" {
				own = filepath.Join(root, tc.own)
			}
			shown := map[string]string{"Names": asked, "FragmentPath": "ROOT/units/" + asked, "DropInPaths": ""}
			for _, line := range tc.says {
				name, value, found := strings.Cut(line, "=")
				if shown[name] = value; !found {
					delete(shown, name)
				}
			}
			var says strings.Builder
			for name, value := range shown {
				fmt.Fprintf(&says, "%s=%s\n", name, value)
			}
			searched := tc.searched
			if searched == "" {
				searched = "ROOT/units"
			}
			below := strings.NewReplacer("ROOT", root)
			cmd := exec.Command(filepath.Join(bin, "python3"), "-I", "-", asked, below.Replace(says.String()), below.Replace(searched), filepath.Join(root, "own", asked+".d"), own)
			cmd.Dir = root
			cmd.Stdin = strings.NewReader(mustRead(t, remoteAlphaServiceUnitFilesDefinitionPath) + "\nimport sys\nprint(unit_file_problem(*sys.argv[1:]), end='')\n")
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, output)
			}
			want := below.Replace(tc.want)
			const loose = " belongs to another account than root, or can be written by others, and systemd "
			switch {
			case tc.file != "":
				want = serviceUnitFileRefusal(filepath.Join(root, tc.file))
			case tc.link != "":
				want = filepath.Join(root, tc.place) + loose + "looks there for what " + asked + " runs, because the link " + unitFileWord(filepath.Join(root, tc.link)) + " leads there; read what it leads to, then replace the link with a new file or folder of root's that has only what you want, and run this tool again"
			case tc.place != "":
				want = unitFileWord(filepath.Join(root, tc.place)) + loose + "looks there for what " + asked + " runs; look for what root did not put there, then make it root's, so that only root can write it, and run this tool again"
			case tc.folder != "":
				want = serviceDropinRefusal(filepath.Join(root, tc.folder), true, true)
			}
			if got := string(output); got != want {
				t.Errorf("the look says %q, want %q", got, want)
			}
		})
	}
}

// unitFileEnables says that the tool enables the unit.
const unitFileEnables = "enables=True"

// unitFilesProblem is what the look says about the unit with ROOT/units and
// ROOT/more as the folders for units. more has further settings of the look,
// such as unitFileEnables, and before is Python that runs before it.
func unitFilesProblem(t *testing.T, root, unit, dropins, more string, before ...string) string {
	t.Helper()
	cmd := exec.Command("python3", "-I", "-", unit, "Names="+unit+" c.service\nFragmentPath="+filepath.Join(root, "units", unit)+"\nDropInPaths="+dropins, filepath.Join(root, "units")+" "+filepath.Join(root, "more"), filepath.Join(root, "own", unit+".d"))
	cmd.Dir = root
	cmd.Stdin = strings.NewReader(mustRead(t, remoteAlphaServiceUnitFilesDefinitionPath) + strings.Join(before, "") + "\nimport sys\nprint(unit_file_problem(*sys.argv[1:], " + more + "), end='')\n")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	return string(output)
}

// A file system can be mounted on a folder when somebody goes in, so the look
// judges a folder by its name and by its entry ".". Here these two have rights
// and an owner of their own, or the entry gives an error.
func TestRemoteAlphaServiceUnitFilesAreJudgedFromInside(t *testing.T) {
	const looks = `
def two_folders(real):
    def look(path, **more):
        says = {FOLDER: NAME, FOLDER + "/.": INSIDE}.get(os.fspath(path))
        if not says:
            return real(path, **more)
        if says == "gone":
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
        shown = list(real(FOLDER, **more))
        shown[0] = statmod.S_IFDIR | int(says.split()[-1], 8)
        shown[4] += "other" in says
        return os.stat_result(shown)
    return look
os.stat, os.lstat = two_folders(os.stat), two_folders(os.lstat)
`
	const loose = " belongs to another account than root, or can be written by others, and systemd looks there for what a-b.service runs"
	for _, tc := range []struct {
		name, folder string
		// above says that a sticky folder is right there, and dropins that the
		// folder is one of drop-ins.
		above, dropins bool
	}{
		{name: "a folder above", folder: ".", above: true},
		{name: "a folder for units", folder: "units"},
		{name: "a folder of units that start with it", folder: "units/a-b.service.wants"},
		{name: "a folder of drop-ins", folder: "units/a-b.service.d", dropins: true},
	} {
		for _, looked := range []struct {
			name, inside  string
			right, sticky bool
		}{
			{name: "755", inside: "755", right: true},
			{name: "755", inside: "777"},
			{name: "755", inside: "775"},
			{name: "755", inside: "757"},
			{name: "755", inside: "other 755"},
			{name: "755", inside: "1777", sticky: true},
			{name: "755", inside: "gone"},
			{name: "777", inside: "755"},
			{name: "other 755", inside: "755"},
			{name: "1777", inside: "755", sticky: true},
			{name: "1777", inside: "1777", sticky: true},
			{name: "1777", inside: "777"},
			{name: "777", inside: "1777"},
		} {
			t.Run(tc.name+", "+looked.name+" with "+looked.inside+" inside", func(t *testing.T) {
				root, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				makeUnitFiles(t, root, []string{"units/a-b.service 644", "units/a-b.service.wants/ 755", "units/a-b.service.d/ 755", "more/ 755", "own/ 755"})
				folder, want := filepath.Join(root, tc.folder), ""
				switch {
				case looked.right || looked.sticky && tc.above:
				case looked.inside == "gone":
					want = "cannot look at " + folder + "/.: No such file or directory"
				case tc.dropins:
					want = serviceDropinRefusal(folder, true, true)
				default:
					want = folder + loose
				}
				got := unitFilesProblem(t, root, "a-b.service", "", unitFileEnables, fmt.Sprintf("\nFOLDER, NAME, INSIDE = %q, %q, %q", folder, looked.name, looked.inside)+looks)
				if want == "" && got != "" || !strings.HasPrefix(got, want) {
					t.Errorf("the look says %q, want %q", got, want)
				}
			})
		}
	}
}

// What systemctl enable makes of a line below [Install] is a start with a
// target, or the look names the line. It reads a file as systemd does.
func TestRemoteAlphaServiceInstallSectionAsksForTargets(t *testing.T) {
	for _, tc := range []struct{ name, text, line string }{
		{name: "nothing", text: ""},
		{name: "no such section", text: "[Unit]\nAlias=d.service\n[Service]\nAlias=d.service\n"},
		{name: "a line before the first section", text: "Alias=d.service\n[Unit]\n"},
		{name: "a target", text: "[Service]\nType=exec\n[Install]\nWantedBy=multi-user.target\n"},
		{name: "several targets", text: "[Install]\n\n# Alias=d.service\n ; Alias=d.service\n \tWantedBy = a-b.target c@d.target\t%p_x:y.z.target \nWantedBy=\nWantedBy=e.target"},
		{name: "another section after it", text: "[Install]\nWantedBy=a.target\n [Service] \nAlias=d.service\n"},
		{name: "another section with a longer name after it", text: "[Install]\n[X-Other v1.2 part]\nAlias=d.service\n"},
		{name: "a line that only names the section", text: "[Unit]\nDescription=[Install]\nAlias=d.service\n"},

		{name: "another name", text: "[Install]\nAlias=d.service\n", line: "Alias=d.service"},
		{name: "another name, further down", text: "[Install]\nWantedBy=a.target\n[Service]\n[Install]\n \tAlias = d.service \n", line: "Alias = d.service"},
		{name: "another name, after an empty line", text: "[Install]\n\nAlias=d.service\n", line: "Alias=d.service"},
		{name: "no more names", text: "[Install]\nAlias=\n", line: "Alias="},
		{name: "a target that needs it", text: "[Install]\nRequiredBy=a.target\n", line: "RequiredBy=a.target"},
		{name: "a target that keeps it up", text: "[Install]\nUpheldBy=a.target\n", line: "UpheldBy=a.target"},
		{name: "another unit with it", text: "[Install]\nAlso=d.service\n", line: "Also=d.service"},
		{name: "a target with it", text: "[Install]\nAlso=a.target\n", line: "Also=a.target"},
		{name: "an instance", text: "[Install]\nDefaultInstance=d\n", line: "DefaultInstance=d"},
		{name: "a setting that systemd does not have", text: "[Install]\nWantedby=a.target\n", line: "Wantedby=a.target"},
		{name: "a service that starts it", text: "[Install]\nWantedBy=d.service\n", line: "WantedBy=d.service"},
		{name: "a service named like a target", text: "[Install]\nWantedBy=a.target.service\n", line: "WantedBy=a.target.service"},
		{name: "a unit without a kind", text: "[Install]\nWantedBy=a-target\n", line: "WantedBy=a-target"},
		{name: "a service that starts it, after a target", text: "[Install]\nWantedBy=a.target d.service\n", line: "WantedBy=a.target d.service"},
		{name: "a target in quotes", text: "[Install]\nWantedBy=\"a.target\"\n", line: "WantedBy=\"a.target\""},
		{name: "a line that goes on", text: "[Install]\nWantedBy=a.target \\\n d.service\n", line: "WantedBy=a.target \\"},
		{name: "a setting whose line goes on", text: "[Install]\nAlias \\\n=d.service\n", line: "Alias \\"},
		{name: "a section after a line that goes on", text: "[Unit]\nDocumentation=a \\\n[Install]\nAlias=d.service\n", line: "Alias=d.service"},
		{name: "lines that end with a carriage return", text: "[Install]\rWantedBy=a.target\rAlias=d.service\r", line: "Alias=d.service"},
		{name: "lines that end with a zero byte", text: "[Unit]\x00[Install]\x00Alias=d.service", line: "Alias=d.service"},
		{name: "a byte order mark before the section", text: "\ufeff[Install]\nAlias=d.service\n", line: "Alias=d.service"},
		{name: "a byte order mark and blanks before the section", text: "\ufeff \t[Install]\nAlias=d.service\n", line: "Alias=d.service"},
		{name: "a section line that an empty line goes on", text: "[Install] \\\n\nAlias=d.service\n", line: "Alias=d.service"},
		{name: "a section line that goes on from an empty one", text: "\\\n[Install]\nAlias=d.service\n", line: "Alias=d.service"},
		{name: "the section twice in a row", text: "[Install]\n[Install]\nAlias=d.service\n", line: "Alias=d.service"},
		{name: "a second section line that another section goes on", text: "[Install]\n \ufeff[Install] \\\n[Service]\nAlias=d.service\n", line: "\ufeff[Install] \\"},
		{name: "what systemd does not take as another section", text: "[Install]\n\v[Service]\nAlias=d.service\n", line: "\v[Service]"},
		{name: "a section with more behind it", text: "[Install]\n[Service] d\nAlias=d.service\n", line: "[Service] d"},
		{name: "a section without its end", text: "[Install]\n[Service\nAlias=d.service\n", line: "[Service"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			makeUnitFiles(t, root, []string{"units/a-b.service 644"})
			path := filepath.Join(root, "units", "a-b.service")
			if err := os.WriteFile(path, []byte(tc.text), 0o644); err != nil {
				t.Fatal(err)
			}
			want := ""
			if tc.line != "" {
				want = serviceInstallRefusal("a-b.service", path, tc.line)
			}
			if got := unitFilesProblem(t, root, "a-b.service", "", unitFileEnables); got != want {
				t.Errorf("the look says %q, want %q", got, want)
			}
			if got := unitFilesProblem(t, root, "a-b.service", "", ""); got != "" {
				t.Errorf("the look for a tool that does not enable the unit says %q", got)
			}
		})
	}
}

// Each file that systemd takes for the unit can have an [Install] section.
func TestRemoteAlphaServiceInstallSectionIsReadInEachFile(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		// shown says that systemd has loaded the file as a drop-in.
		shown, passes bool
	}{
		{name: "the unit", file: "units/a-b.service"},
		{name: "the unit by another name", file: "units/c.service"},
		{name: "a drop-in", file: "units/a-b.service.d/50-other.conf"},
		{name: "a drop-in with a blank in its name", file: "units/a-b.service.d/50 other.conf"},
		{name: "a drop-in by another name", file: "units/c.service.d/50-other.conf"},
		{name: "a drop-in by the beginning of the name", file: "units/a-.service.d/50-other.conf"},
		{name: "a drop-in of all services", file: "units/service.d/50-other.conf"},
		{name: "the unit in another folder", file: "more/a-b.service"},
		{name: "a drop-in of all services in another folder", file: "more/service.d/50-other.conf"},
		{name: "a drop-in elsewhere", file: "far/x.service.d/50-other.conf", shown: true},
		{name: "a drop-in next to the tool's own", file: "own/a-b.service.d/50-other.conf"},
		{name: "a file in the folder that is no drop-in", file: "units/a-b.service.d/50-other.conf.old", passes: true},
		{name: "another unit", file: "units/d.service", passes: true},
		{name: "a drop-in of another unit", file: "units/d.service.d/50-other.conf", passes: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			makeUnitFiles(t, root, []string{"units/a-b.service 644", tc.file + " 644"})
			path, dropins, want := filepath.Join(root, tc.file), "", ""
			if err := os.WriteFile(path, []byte("[Install]\nAlias=e.service\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.shown {
				dropins = path
			}
			if !tc.passes {
				want = serviceInstallRefusal("a-b.service", path, "Alias=e.service")
			}
			if got := unitFilesProblem(t, root, "a-b.service", dropins, unitFileEnables); got != want {
				t.Errorf("the look says %q, want %q", got, want)
			}
		})
	}
	t.Run("a file where systemd looks for a folder of units", func(t *testing.T) {
		root := t.TempDir()
		makeUnitFiles(t, root, []string{"units/a-b.service 644", "more 644"})
		if got := unitFilesProblem(t, root, "a-b.service", "", unitFileEnables); got != "" {
			t.Errorf("the look says %q", got)
		}
	})
	t.Run("a drop-in that cannot be read", func(t *testing.T) {
		root := t.TempDir()
		makeUnitFiles(t, root, []string{"units/a-b.service 644", "units/a-b.service.d/50-other.conf/ 755"})
		if got, want := unitFilesProblem(t, root, "a-b.service", "", unitFileEnables), "cannot look at "+filepath.Join(root, "units/a-b.service.d/50-other.conf")+": Is a directory"; got != want {
			t.Errorf("the look says %q, want %q", got, want)
		}
	})
	t.Run("a file that a group can write is named first", func(t *testing.T) {
		root := t.TempDir()
		makeUnitFiles(t, root, []string{"units/a-b.service 664"})
		path := filepath.Join(root, "units", "a-b.service")
		if err := os.WriteFile(path, []byte("[Install]\nAlias=e.service\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, want := unitFilesProblem(t, root, "a-b.service", "", unitFileEnables), path+" belongs to another account than root, or can be written by others, "; !strings.HasPrefix(got, want) {
			t.Errorf("the look says %q, want %q", got, want)
		}
	})
}

// serviceUnitFileRefusal is what a tool says about a unit file that another
// account than root can change.
func serviceUnitFileRefusal(path string) string {
	return path + " belongs to another account than root, or can be written by others, and systemd runs what it says as root; read it, then replace it with a new file of root's that says only what you want, and run this tool again"
}

// serviceLinkRefusal is what a tool that enables the unit says about its unit
// file when that is a link over another name.
func serviceLinkRefusal(unit, link string) string {
	return link + " is a link that does not keep the name " + unit + " on the way to its file, so systemctl enable can enable another unit instead, and can have done so before; read the file that it leads to, run systemctl disable " + unit + " while the link is there, then put the file itself in its place, and run this tool again"
}

// systemctl enable follows a link to the unit file, also out of the folders for
// units and back in, and can enable the unit of the name in which a link ends.
func TestRemoteAlphaServiceUnitFileLinksKeepTheName(t *testing.T) {
	const unit = "a-b.service"
	// Linux takes paths of up to 4,095 characters, and macOS of up to 1,023.
	dots := strings.Repeat("./", 350)
	long := []string{"units/d.service 644", "units/a-b.service -> " + dots + "../far/1/a-b.service"}
	for i := range 6 {
		long = append(long, fmt.Sprintf("far/%d/ 755", i+1), fmt.Sprintf("far/%d/a-b.service -> %s../%d/a-b.service", i+1, dots, i+2))
	}
	long = append(long, "far/7/ 755", "far/7/a-b.service -> ../../units/d.service")
	for _, tc := range []struct {
		name string
		// unit is a-b.service when it is empty.
		unit  string
		files []string
		// link is the unit file when one of the links ends in another name.
		link string
		// open says that others can also write to something on the way, which
		// the look names only once the link is right.
		open bool
	}{
		{name: "a file elsewhere of the same name", files: []string{"far/a-b.service 644", "units/a-b.service -> ../far/a-b.service"}},
		{name: "a file elsewhere of the same name, with its full path", files: []string{"far/a-b.service 644", "units/a-b.service -> ROOT/far/a-b.service"}},
		{name: "a file elsewhere, over a folder that is a link", files: []string{"far/v1/a-b.service 644", "far/now -> v1", "units/a-b.service -> ../far/now/../now/a-b.service"}},
		{name: "a file of the same name in another folder of units", files: []string{"more/a-b.service 644", "units/a-b.service -> ../more/a-b.service"}},
		{name: "no file"},
		{name: "a link to no file", files: []string{"units/a-b.service -> ../far/a-b.service"}},
		{name: "another name of the unit", files: []string{"units/a-b.service 644", "units/c.service -> a-b.service"}},
		{name: "another file that a later folder has", files: []string{"units/a-b.service 644", "far/d.service 644", "more/ 755", "more/a-b.service -> ../far/d.service"}},

		{name: "another unit", files: []string{"units/d.service 644", "units/a-b.service -> d.service"}, link: "units/a-b.service"},
		{name: "another unit in the later folder", files: []string{"more/d.service 644", "more/a-b.service -> d.service"}, link: "more/a-b.service"},
		{name: "a file elsewhere of another name", files: []string{"far/d.service 644", "units/a-b.service -> ../far/d.service"}, link: "units/a-b.service"},
		{name: "a file elsewhere with a longer name", files: []string{"far/x-a-b.service 644", "units/a-b.service -> ../far/x-a-b.service"}, link: "units/a-b.service"},
		{name: "another unit, over a file elsewhere", files: []string{"units/d.service 644", "far/ 755", "far/x.service -> ../units/d.service", "units/a-b.service -> ../far/x.service"}, link: "units/a-b.service"},
		{name: "another unit, over a link of the same name", files: []string{"more/d.service 644", "far/ 755", "far/a-b.service -> ../more/d.service", "units/a-b.service -> ROOT/far/a-b.service"}, link: "units/a-b.service"},
		{name: "another unit, over links and a folder that is a link", files: []string{"units/d.service 644", "far/v1/ 755", "far/now -> v1", "far/v1/a-b.service -> ../../units/d.service", "units/a-b.service -> ../far/now/a-b.service"}, link: "units/a-b.service"},
		{name: "another unit, over a folder above the one that a link leads to", files: []string{"units/d.service 644", "far/a-b.service 644", "far/deep/v1/ 755", "far/now -> deep/v1", "far/deep/a-b.service -> ../../units/d.service", "units/a-b.service -> ../far/now/../a-b.service"}, link: "units/a-b.service"},
		{name: "another unit, over a folder that others can write", files: []string{"units/d.service 644", "far/ 777", "far/a-b.service -> ../units/d.service", "units/a-b.service -> ../far/a-b.service"}, link: "units/a-b.service", open: true},
		{name: "another unit, over links that are too long for one path together", files: long, link: "units/a-b.service"},
		{name: "another unit that is not there", files: []string{"far/ 755", "far/a-b.service -> ../units/d.service", "units/a-b.service -> ../far/a-b.service"}, link: "units/a-b.service"},
		{name: "its own file, over another name", files: []string{"far/a-b.service 644", "far/d.service -> a-b.service", "units/a-b.service -> ../far/d.service"}, link: "units/a-b.service"},
		{name: "a link that ends in a slash", files: []string{"far/a-b.service 644", "units/a-b.service -> ../far/a-b.service/"}, link: "units/a-b.service"},
		{name: "no unit", files: []string{"units/a-b.service -> /dev/null"}, link: "units/a-b.service"},

		{name: "an instance", unit: "a@b.service", files: []string{"units/a@.service 644"}},
		{name: "an instance with a file elsewhere", unit: "a@b.service", files: []string{"far/a@.service 644", "far/a@b.service -> a@.service", "units/a@b.service -> ../far/a@b.service"}},
		{name: "an instance of another unit", unit: "a@b.service", files: []string{"units/d@.service 644", "far/ 755", "far/a@.service -> ../units/d@.service", "units/a@.service -> ../far/a@.service"}, link: "units/a@.service"},
		{name: "another instance", unit: "a@b.service", files: []string{"units/a@.service 644", "units/a@b.service -> ../far/a@c.service"}, link: "units/a@b.service"},
		{name: "an instance of a timer", unit: "a@b.timer", files: []string{"far/a@.timer 644", "units/a@b.timer -> ../far/a@.timer"}},
		{name: "an instance of a timer with a service's file", unit: "a@b.timer", files: []string{"far/a@.service 644", "units/a@b.timer -> ../far/a@.service"}, link: "units/a@b.timer"},
		{name: "another instance, in a later folder than the template", unit: "a@b.service", files: []string{"units/a@.service 644", "more/ 755", "more/a@b.service -> ../far/a@c.service"}, link: "more/a@b.service"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			// The $ shows that the look quotes the path.
			root = filepath.Join(root, "$x")
			if err := os.Mkdir(root, 0o755); err != nil {
				t.Fatal(err)
			}
			makeUnitFiles(t, root, append([]string{"units/ 755"}, tc.files...))
			unit, want := cmp.Or(tc.unit, unit), ""
			if tc.link != "" {
				want = serviceLinkRefusal(unit, "'"+filepath.Join(root, tc.link)+"'")
			}
			if got := unitFilesProblem(t, root, unit, "", unitFileEnables); got != want {
				t.Errorf("the look says %q, want %q", got, want)
			}
			if got := unitFilesProblem(t, root, unit, "", ""); (got != "") != tc.open || strings.Contains(got, "systemctl enable") {
				t.Errorf("the look for a tool that does not enable the unit says %q", got)
			}
		})
	}
	for name, files := range map[string][]string{
		"links that never end":                              {"far/ 755", "far/a-b.service -> ../units/a-b.service", "units/a-b.service -> ../far/a-b.service"},
		"a link to itself, over a folder that is not there": {"units/a-b.service -> gone/../a-b.service"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			makeUnitFiles(t, root, append([]string{"units/ 755"}, files...))
			if got, want := unitFilesProblem(t, root, unit, "", unitFileEnables), "cannot look at "+filepath.Join(root, "units/a-b.service")+": Too many levels of symbolic links"; got != want {
				t.Errorf("the look says %q, want %q", got, want)
			}
		})
	}
}

// A tool can write the unit file anew. The old one may then be anyone's and say
// anything, but a link to another unit still tells what was enabled before.
func TestRemoteAlphaUnitFileThatTheToolReplaces(t *testing.T) {
	const own = "units/a-b.service"
	replaces := func(root string) string {
		return fmt.Sprintf("own_file=%q, %s", filepath.Join(root, own), unitFileEnables)
	}
	for _, tc := range []struct {
		name  string
		files []string
		// says is what the look says about path.
		path string
		says func(path string) string
	}{
		{name: "a file that everyone can write", files: []string{own + " 666"}},
		{name: "a link to a file of its name that everyone can write", files: []string{"units/ 755", "far/a-b.service 666", own + " -> ../far/a-b.service"}},
		{name: "a link to another unit", files: []string{"units/d.service 644", own + " -> d.service"}, path: own, says: func(path string) string { return serviceLinkRefusal("a-b.service", path) }},
		{name: "a file next to it for another name of the unit, that everyone can write", files: []string{own + " 666", "units/c.service 666"}, path: "units/c.service", says: serviceUnitFileRefusal},
		{name: "a file for another name of the unit", files: []string{own + " 644", "more/c.service 644"}, path: "more/c.service", says: func(path string) string { return serviceInstallRefusal("a-b.service", path, "Alias=e.service") }},
		{name: "a drop-in", files: []string{own + " 644", "more/a-b.service.d/50.conf 644"}, path: "more/a-b.service.d/50.conf", says: func(path string) string { return serviceInstallRefusal("a-b.service", path, "Alias=e.service") }},
		{name: "a folder for drop-ins that a group can write", files: []string{own + " 666", "units/a-b.service.d/ 775"}, path: "units/a-b.service.d", says: func(path string) string { return serviceDropinRefusal(path, true, true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			makeUnitFiles(t, root, tc.files)
			for _, path := range []string{own, tc.path} {
				if info, err := os.Lstat(filepath.Join(root, path)); err == nil && info.Mode().IsRegular() {
					if err := os.WriteFile(filepath.Join(root, path), []byte("[Install]\nAlias=e.service\n"), 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			want := ""
			if tc.path != "" {
				want = tc.says(filepath.Join(root, tc.path))
			}
			if got := unitFilesProblem(t, root, "a-b.service", "", replaces(root)); got != want {
				t.Errorf("the look says %q, want %q", got, want)
			}
		})
	}
}
