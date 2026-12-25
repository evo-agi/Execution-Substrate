package scripts_test

// Tests for the look at a service's unit file, its drop-ins and the folders
// where systemd finds them. The ARS, EGS and AGS hardening helpers and the
// Vault service-user migration each carry a copy of it, and refuse to go on
// when another account than root could change one of these.

import (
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
	copies := []string{"scripts/internal/remote_alpha_migrate_vault_service_user.sh"}
	for _, helper := range serviceDropinHelpers {
		copies = append(copies, "scripts/internal/remote_alpha_harden_"+helper.service+"_service.sh")
	}
	for _, path := range copies {
		if remoteAlphaServiceUnitFilesText(t, path) != want {
			t.Errorf("%s holds no copy of %s, or one that differs; change it there and copy it here", path, remoteAlphaServiceUnitFilesDefinitionPath)
		}
	}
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
		// Refused is a file, a place where systemd looks, or a folder of
		// drop-ins; without one of them, want is the whole answer.
		file, place, folder, want string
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
		{name: "a link into a folder that a group can write", files: []string{"units/ 755", "far/x.service 644", "far/ 775", "units/a-b.service -> ../far/x.service"}, place: "far"},
		{name: "a link of another account", files: []string{"units/ 755", "far/x.service 644", "units/a-b.service -> ../far/x.service"}, other: "units/a-b.service", place: "units/a-b.service"},
		{name: "a link to a link", files: []string{"units/ 755", "far/x.service 664", "far/y.service -> x.service", "units/a-b.service -> ../far/y.service"}, file: "far/x.service"},
		{name: "a link to itself", files: []string{"units/ 755", "units/a-b.service -> a-b.service"}, want: "cannot look at ROOT/units/a-b.service: Too many levels of symbolic links"},
		{name: "a link to nothing", files: []string{"units/ 755", "units/a-b.service -> /nonexistent/x.service"}},
		{name: "a unit that is switched off", files: []string{"units/ 755", "units/a-b.service -> /dev/null"}},

		{name: "the unit's folder, which a group can write", files: []string{unit, "units/ 775"}, place: "units"},
		{name: "the unit's folder, of another account", files: []string{unit}, other: "units", place: "units"},
		{name: "a folder above the unit's, which everyone can write", files: []string{"up/units/a-b.service 644", "up/ 757"}, says: []string{"FragmentPath=ROOT/up/units/a-b.service"}, searched: "ROOT/up/units", place: "up"},
		{name: "a sticky folder above the unit's", files: []string{"up/units/a-b.service 644", "up/ 1777"}, says: []string{"FragmentPath=ROOT/up/units/a-b.service"}, searched: "ROOT/up/units"},
		{name: "a sticky folder as the unit's", files: []string{unit, "units/ 1777"}, place: "units"},
		{name: "a unit elsewhere, in a folder that a group can write", files: []string{"units/ 755", "far/a-b.service 644", "far/ 775"}, says: []string{"FragmentPath=ROOT/far/a-b.service"}, place: "far"},

		{name: "another folder for units, which a group can write", files: []string{unit, "more/ 775"}, searched: "ROOT/units ROOT/more", place: "more"},
		{name: "another folder for units, which is a link of root's", files: []string{unit, "usr/more/ 755", "more -> usr/more"}, searched: "ROOT/more ROOT/units"},
		{name: "another folder for units, which is a link to one that a group can write", files: []string{unit, "usr/more/ 775", "more -> usr/more"}, searched: "ROOT/more ROOT/units", place: "usr/more"},
		{name: "a folder for units that is not there", files: []string{unit}, searched: "ROOT/more/units ROOT/units"},
		{name: "a folder for units that is not there, below one that a group can write", files: []string{unit, "more/ 775"}, searched: "ROOT/more/units ROOT/units", place: "more"},
		{name: "a folder for units that is not there, below a sticky one", files: []string{unit, "more/ 1777"}, searched: "ROOT/more/units ROOT/units", place: "more"},
		{name: "a folder for units that is not there, below a sticky one that only root can write", files: []string{unit, "more/ 1755"}, searched: "ROOT/more/units ROOT/units"},
		{name: "a folder for units behind a link, which a group can write", files: []string{unit, "usr/more/units/ 775", "more -> usr/more"}, searched: "ROOT/more/units ROOT/units", place: "usr/more/units"},
		{name: "a folder for units below a file", files: []string{unit, "more 644"}, searched: "ROOT/more/units ROOT/units"},
		{name: "a folder for units with a blank in its name", files: []string{unit, "more units/ 775"}, searched: `"ROOT/more units" ROOT/units`, place: "more units"},

		{name: "a folder above a drop-in elsewhere", files: []string{unit, "far/x.service.d/50.conf 644", "far/ 775"}, says: []string{"DropInPaths=ROOT/far/x.service.d/50.conf"}, place: "far"},
		{name: "a folder above a drop-in, with odd characters in its name", files: []string{unit, "a\f\x1b'\\\x7f/x.service.d/50.conf 644", "a\f\x1b'\\\x7f/ 775"}, says: []string{"DropInPaths=\"ROOT/a\f\x1b'\\\\\x7f/x.service.d/50.conf\""}, place: "a\f\x1b'\\\x7f"},
		{name: "a folder above the tool's own drop-in", files: []string{unit, "own/ 775"}, place: "own"},
		{name: "an empty folder for the unit's drop-ins", files: []string{unit, "units/a-b.service.d/ 775"}, folder: "units/a-b.service.d"},
		{name: "an empty folder for drop-ins by the beginning of the name", files: []string{unit, "units/a-.service.d/ 775"}, folder: "units/a-.service.d"},
		{name: "an empty folder for drop-ins by another name", files: []string{unit, "units/c.service.d/ 775"}, says: []string{"Names=a-b.service c.service"}, folder: "units/c.service.d"},
		{name: "an empty folder for drop-ins by another name with a backslash", files: []string{unit, `units/a\x2dc.service.d/ 775`}, says: []string{`Names=a-b.service "a\\x2dc.service"`}, folder: `units/a\x2dc.service.d`},
		{name: "an empty folder for the drop-ins of all services", files: []string{unit, "more/service.d/ 775"}, searched: "ROOT/units ROOT/more", folder: "more/service.d"},
		{name: "an empty folder for another unit's drop-ins", files: []string{unit, "units/d.service.d/ 775"}},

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
			shown := map[string]string{"Names": "a-b.service", "FragmentPath": "ROOT/units/a-b.service", "DropInPaths": ""}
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
			cmd := exec.Command(filepath.Join(bin, "python3"), "-I", "-", "a-b.service", below.Replace(says.String()), below.Replace(searched), filepath.Join(root, "own", "a-b.service.d"))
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
				want = filepath.Join(root, tc.file) + loose + "runs what it says as root; read it, then replace it with a new file of root's that says only what you want, and run this tool again"
			case tc.place != "":
				want = unitFileWord(filepath.Join(root, tc.place)) + loose + "looks there for what a-b.service runs; look for what root did not put there, then make it root's, so that only root can write it, and run this tool again"
			case tc.folder != "":
				want = serviceDropinRefusal(filepath.Join(root, tc.folder), true, true)
			}
			if got := string(output); got != want {
				t.Errorf("the look says %q, want %q", got, want)
			}
		})
	}
}
