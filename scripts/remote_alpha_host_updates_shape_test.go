package scripts_test

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Root runs Nomad, and the tool runs its program too, so an upgrade refuses a
// host where someone else can change that program, its unit, or a folder that
// leads to one of them, to Nomad's configuration and data or to its backups.
// check names it, and take-back ends it.
func TestHostUpdatesWantsWhatLeadsToNomadToBeRoots(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/usr/lib/systemd/system", "/usr/lib/systemd/system/nomad.service",
		"/etc", "/etc/systemd/system", "/opt", "/var/backups", nomadBackups} {
		for _, mode := range []os.FileMode{0o775, 0o757} {
			t.Run(fmt.Sprintf("%s %o", path, mode), func(t *testing.T) {
				t.Parallel()
				h := newUpdatesHost(t)
				if !strings.HasSuffix(path, ".service") {
					if err := os.MkdirAll(h.path(path), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				before := h.files()
				if err := os.Chmod(h.path(path), mode); err != nil {
					t.Fatal(err)
				}
				want := "someone other than root can change " + path + ", and root uses it: run take-back, which makes it root's alone\n"
				open := h.files()
				output, code, log := h.run("upgrade-nomad")
				wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: "+want)
				h.wantLog(log)
				if h.files() != open {
					t.Fatal("the refused upgrade changed the host")
				}
				output, _, _ = h.run("check")
				wantHostUpdates(t, output, 1, 1, "attention  "+want)
				output, code, log = h.run("take-back")
				wantHostUpdates(t, output, code, 0, "someone other than root could change "+path+" (uid ", "only root can change what Nomad and the update window use\n")
				h.wantLog(log)
				if info, err := os.Stat(h.path(path)); err != nil || info.Mode().Perm() != 0o755 {
					t.Fatalf("%v %v, want mode 755", info, err)
				}
				if after := h.files(); after != before && !strings.HasSuffix(path, ".service") {
					t.Fatalf("take-back changed the host from\n%s\nto\n%s", before, after)
				}
				if output, _, _ = h.run("check"); strings.Contains(output, "someone other than root") {
					t.Fatal(output)
				}
				if output, code, _ := h.run("upgrade-nomad"); code != 0 {
					t.Fatal(output)
				}
			})
		}
	}
}

// A program that others could change may be another one by now. Nothing runs
// it, and take-back installs the pinned release again, or, for any other
// program, says what to do.
func TestHostUpdatesNeverRunsAProgramThatOthersCanChange(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	ran := "touch '" + h.path("/fake/ran") + "'\n"
	h.write("/usr/bin/nomad", "#!/bin/bash\n"+ran, 0o775)
	want := "someone other than root can change /usr/bin/nomad, and root uses it: run take-back, which makes it root's alone\n"
	for _, command := range []string{"upgrade-nomad", "run-window"} {
		output, code, log := h.run(command)
		wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: "+want)
		h.wantLog(log)
	}
	output, _, _ := h.run("check")
	wantHostUpdates(t, output, 1, 1, "attention  "+want, "attention  Nomad's version is unknown: /usr/bin/nomad was not asked, because someone other than root can change it\n")
	before := h.files()
	output, code, log := h.run("take-back")
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed: someone other than root can change /usr/bin/nomad, which root runs, so it may be another program by now. "+
		"take-back can install only the pinned release again, and this is not it: install it again from where it came, for HashiCorp's package with sudo apt-get install --reinstall nomad\n")
	h.wantLog(log)
	if h.exists("/fake/ran") || h.files() != before {
		t.Fatal("the program ran, or take-back changed the host")
	}

	h = newUpdatesHost(t)
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	h.write("/usr/local/bin/nomad", "#!/bin/bash\n"+ran, 0o775)
	output, code, log = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed: someone other than root can change /usr/local/bin/nomad, ")
	h.wantLog(log)
	h.write("/fake/fails/curl", "no route", 0o644)
	output, code, _ = h.run("take-back")
	wantHostUpdates(t, output, code, 1, "failed: /usr/bin/bash -euo pipefail failed: no route\n")
	if h.exists(nomadBackups + "/take-back") {
		t.Fatal("the failed download stays")
	}
	output, _, _ = h.run("check")
	wantHostUpdates(t, output, 1, 1, "attention  Nomad's version is unknown: /usr/local/bin/nomad was not asked")
	_ = os.Remove(h.path("/fake/fails/curl"))
	output, code, log = h.run("take-back")
	wantHostUpdates(t, output, code, 0, "/usr/local/bin/nomad is the program of the pinned release again\n")
	h.wantLog(log, nomadArchive)
	if info, err := os.Stat(h.path("/usr/local/bin/nomad")); err != nil || info.Mode().Perm() != 0o755 || h.read("/usr/local/bin/nomad") != updatesHostNomad("2.1.1") {
		t.Fatalf("the program is not the pinned release's: %v %v", info, err)
	}
	if h.exists("/fake/ran") || h.exists(nomadBackups+"/take-back") {
		t.Fatal("the other program ran, or the download stays")
	}
}

// take-back writes the files new: what someone writes through a handle that
// was opened before reaches nothing. That also holds when all of them are
// root's by now, as after a chown.
func TestHostUpdatesTakeBackEndsOldHandles(t *testing.T) {
	t.Parallel()
	for _, mode := range []os.FileMode{0o666, 0o644} {
		h := newUpdatesHost(t)
		if output, code, _ := h.run("install-window"); code != 0 {
			t.Fatal(output)
		}
		files := []string{"/etc/nomad.d/nomad.env", "/etc/nomad.d/tls/server-key.pem", windowLibexec + "/nomad_acl.py"}
		var held []*os.File
		for _, name := range files {
			handle, err := os.OpenFile(h.path(name), os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer handle.Close()
			held = append(held, handle)
			if err := os.Chmod(h.path(name), mode); err != nil {
				t.Fatal(err)
			}
		}
		output, code, log := h.run("take-back")
		wantHostUpdates(t, output, code, 0, "only root can change what Nomad and the update window use\n")
		h.wantLog(log)
		if named := strings.Count(output, "someone other than root could change "); named != map[os.FileMode]int{0o666: 3, 0o644: 0}[mode] {
			t.Fatalf("it names %d files: %s", named, output)
		}
		before := h.files()
		for i, handle := range held {
			if _, err := handle.WriteString("written through an old handle\n"); err != nil {
				t.Fatal(err)
			}
			if info, err := os.Stat(h.path(files[i])); err != nil || info.Mode().Perm() != 0o644 {
				t.Fatalf("%s: %v %v, want mode 644", files[i], info, err)
			}
		}
		if after := h.files(); after != before {
			t.Fatalf("an old handle reaches the host's files:\n%s", after)
		}
	}
}

// take-back gives the folders above Nomad's state their own modes, also on a
// host whose other files are as they should be, and does what is left to do on
// a host without Nomad.
func TestHostUpdatesTakesFoldersBack(t *testing.T) {
	t.Parallel()
	wantModes := func(h *updatesHost, modes map[string]os.FileMode) {
		t.Helper()
		for name := range modes {
			if err := os.Chmod(h.path(name), 0o777); err != nil {
				t.Fatal(err)
			}
		}
		output, code, log := h.run("take-back")
		wantHostUpdates(t, output, code, 0, "only root can change what Nomad and the update window use\n")
		h.wantLog(log)
		for name, want := range modes {
			if info, err := os.Stat(h.path(name)); err != nil || info.Mode().Perm() != want {
				t.Errorf("%s: %v %v, want mode %o", name, info, err, want)
			}
			if !strings.Contains(output, "someone other than root could change "+name+" (") {
				t.Errorf("take-back does not name %s: %s", name, output)
			}
		}
	}
	h := newUpdatesHost(t)
	wantModes(h, map[string]os.FileMode{"/opt/nomad": 0o755, "/opt/nomad/data": 0o700})

	h = newUpdatesHost(t)
	if output, code, _ := h.run("install-window"); code != 0 {
		t.Fatal(output)
	}
	for _, name := range []string{"/usr/lib/systemd/system/nomad.service", "/usr/bin/nomad", "/fake/packages/nomad", "/fake/units/nomad.service", "/etc/nomad.d", "/opt/nomad"} {
		if err := os.RemoveAll(h.path(name)); err != nil {
			t.Fatal(err)
		}
	}
	wantModes(h, map[string]os.FileMode{windowLibexec: 0o755})
	for _, name := range []string{"/etc/nomad.d", "/opt/nomad"} {
		if h.exists(name) {
			t.Errorf("take-back made %s", name)
		}
	}
}

// Nomad's state cannot be written new while Nomad uses it.
func TestHostUpdatesTakesNomadsStateBackWhileNomadIsStopped(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	if err := os.Chmod(h.path("/opt/nomad/data/server/raft/raft.db"), 0o666); err != nil {
		t.Fatal(err)
	}
	const problem = "someone other than root can change /opt/nomad/data/server/raft/raft.db, and root uses it: run take-back, which makes it root's alone"
	output, _, _ := h.run("check")
	wantHostUpdates(t, output, 1, 1, "attention  "+problem+"\n")
	before := h.files()
	output, code, log := h.run("take-back")
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed: "+problem+", but only while Nomad does not run: sudo systemctl stop es nomad, run take-back, and sudo systemctl start nomad es\n")
	h.wantLog(log)
	if h.files() != before {
		t.Fatal("the refused take-back changed the host")
	}
	h.write("/fake/units/nomad.service/ActiveState", "inactive\n", 0o644)
	output, code, log = h.run("take-back")
	wantHostUpdates(t, output, code, 0, "someone other than root could change /opt/nomad/data/server/raft/raft.db (")
	h.wantLog(log)
	if info, err := os.Stat(h.path("/opt/nomad/data/server/raft/raft.db")); err != nil || info.Mode().Perm() != 0o644 || h.read("/opt/nomad/data/server/raft/raft.db") != "raft 2.0.0\n" {
		t.Fatalf("%v %v", info, err)
	}

	// An upgrade stops Nomad itself.
	h = newUpdatesHost(t)
	if err := os.Chmod(h.path("/opt/nomad/data/client/client-id"), 0o622); err != nil {
		t.Fatal(err)
	}
	handle, err := os.OpenFile(h.path("/opt/nomad/data/client/client-id"), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	output, code, _ = h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 0, "someone other than root could change /opt/nomad/data/client/client-id (", "Nomad 2.1.1 runs")
	for _, when := range []string{"upgrade", "rollback"} {
		if _, err := handle.WriteString("written through an old handle\n"); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(h.path("/opt/nomad/data/client/client-id")); err != nil || info.Mode().Perm() != 0o600 || h.read("/opt/nomad/data/client/client-id") != "client\n" {
			t.Fatalf("after the %s: %v %v", when, info, err)
		}
		if output, code, _ := h.run("rollback-nomad", "--backup-dir", h.backup()); code != 0 {
			t.Fatal(output)
		}
	}
}

// take-back needs the shape that the others need, and refuses a link rather
// than remove it.
func TestHostUpdatesTakeBackRefusesWhatIsNoFileOrFolder(t *testing.T) {
	t.Parallel()
	for place, want := range map[string]string{
		"/etc/nomad.d/more.hcl":  "/etc/nomad.d/more.hcl is not a file or a folder, and root uses it; put the file or folder itself there, or remove it if nothing needs it\n",
		windowLibexec + "/x.py":  windowLibexec + "/x.py is not a file or a folder, and root uses it; put the file or folder itself there, or remove it if nothing needs it\n",
		"/opt/nomad/data/server": "/opt/nomad/data/server is not a folder, and root uses it; put the folder itself there\n",
	} {
		h := newUpdatesHost(t)
		if output, code, _ := h.run("install-window"); code != 0 {
			t.Fatal(output)
		}
		_ = os.RemoveAll(h.path(place))
		h.link(place, "/srv/theirs")
		output, _, _ := h.run("check")
		wantHostUpdates(t, output, 1, 1, "attention  "+want)
		before := h.files()
		output, code, log := h.run("take-back")
		wantHostUpdates(t, output, code, 1, "refused, nothing was changed: "+want)
		h.wantLog(log)
		if h.files() != before {
			t.Fatal("the refused take-back changed the host")
		}
	}
}

// The same with other owners, which only root can give: folders and links that
// lead to Nomad's program. The test skips itself otherwise; go.yml runs it as
// root.
func TestHostUpdatesTakesTheWayToNomadBackAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give files to another account")
	}
	for _, theirs := range []string{"/usr/bin", "/usr/bin/nomad", "/usr/lib/nomad", "/usr/lib/nomad/nomad", "/usr/local/bin", nomadBackups} {
		h := newUpdatesHost(t)
		h.ownClone()
		// The program is a link of the administrator's.
		h.write("/usr/lib/nomad/nomad", h.read("/usr/bin/nomad"), 0o755)
		h.link("/usr/bin/nomad", "../lib/nomad/nomad")
		_ = os.Remove(h.path("/fake/packages/nomad"))
		h.nomadRuns("1235", "/usr/lib/nomad/nomad", "/opt/nomad/data")
		for _, folder := range []string{"/usr/local/bin", nomadBackups} {
			if err := os.MkdirAll(h.path(folder), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if output, _, _ := h.run("check"); strings.Contains(output, "someone other than root") {
			t.Fatal(output)
		}
		if err := os.Lchown(h.path(theirs), 65534, 65533); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Lstat(h.path(theirs)); err == nil && info.Mode()&fs.ModeSymlink == 0 {
			if err := os.Chmod(h.path(theirs), info.Mode().Perm()|fs.ModeSetgid); err != nil {
				t.Fatal(err)
			}
		}
		output, code, log := h.run("upgrade-nomad")
		wantHostUpdates(t, output, code, 1, "refused, nothing was changed: someone other than root can change "+theirs+", and root uses it: run take-back")
		h.wantLog(log)
		output, code, _ = h.run("take-back")
		if theirs == "/usr/lib/nomad/nomad" {
			wantHostUpdates(t, output, code, 1, "someone other than root can change /usr/lib/nomad/nomad, which root runs, so it may be another program by now")
			continue
		}
		wantHostUpdates(t, output, code, 0, "someone other than root could change "+theirs+" (uid 65534, gid 65533, ")
		info, err := os.Lstat(h.path(theirs))
		if err != nil || h.group(theirs) != uint32(os.Getegid()) || info.IsDir() && info.Mode()&fs.ModeSetgid == 0 {
			t.Fatalf("%s: %v %v, want root's, with its setgid bit", theirs, info, err)
		}
		if target, err := os.Readlink(h.path("/usr/bin/nomad")); err != nil || target != "../lib/nomad/nomad" {
			t.Fatalf("the link is %q %v", target, err)
		}
		if output, code, _ := h.run("upgrade-nomad"); code != 0 {
			t.Fatal(output)
		}
	}
}

// A file that not even root can replace would stop an upgrade and its
// rollback halfway, so both refuse before they stop anything. Only root can
// give the attribute, and only on some file systems.
func TestHostUpdatesRefusesAnImmutableFileAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to make a file immutable")
	}
	h := newUpdatesHost(t)
	h.ownClone()
	chattr := func(flag, path string) error {
		cmd := exec.Command("chattr", flag, h.path(path))
		cmd.Dir = h.root
		return cmd.Run()
	}
	places := []string{"/etc/nomad.d/nomad.hcl", "/etc/nomad.d", "/usr/bin/nomad", "/usr/bin", "/usr/lib/systemd/system/nomad.service", "/opt/nomad/data/client/client-id", "/opt/nomad", "/opt/nomad/data"}
	refuses := func(args ...string) {
		t.Helper()
		for i, path := range places {
			flag := []string{"i", "a"}[i%2]
			if err := chattr("+"+flag, path); err != nil {
				t.Skipf("this file system has no immutable files: %v", err)
			}
			output, code, log := h.run(args...)
			if err := chattr("-"+flag, path); err != nil {
				t.Fatal(err)
			}
			wantHostUpdates(t, output, code, 1, "refused, nothing was changed: "+path+" is immutable or append-only, so it cannot be replaced; end that with chattr -i -a")
			h.wantLog(log)
		}
	}
	refuses("upgrade-nomad")
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	places = []string{"/etc/nomad.d/nomad.hcl", "/etc/nomad.d", "/usr/local/bin/nomad", "/usr/bin", "/etc/systemd/system/nomad.service", "/usr/local/bin"}
	refuses("rollback-nomad", "--backup-dir", h.backup())
}

// An administrator's links to Nomad's program or unit are no obstacle: the
// backup has what they lead to, so the way back has it too, also when the
// upgrade wrote over it. After it, a file is where the link was.
func TestHostUpdatesBacksUpWhatALinkLeadsTo(t *testing.T) {
	t.Parallel()
	unit := strings.Replace(packagedNomadUnit, "/usr/bin/nomad", "PROGRAM", 1)
	for name, prepare := range map[string]func(h *updatesHost) (program, unit, runs string){
		"a link beside the program": func(h *updatesHost) (string, string, string) {
			h.write("/usr/local/bin/nomad-2.0.0", updatesHostNomad("2.0.0"), 0o755)
			h.link("/usr/local/bin/nomad", "nomad-2.0.0")
			return "/usr/local/bin/nomad", "/etc/systemd/system/nomad.service", "/usr/local/bin/nomad-2.0.0"
		},
		"a link to the place of the pinned release": func(h *updatesHost) (string, string, string) {
			h.write("/usr/local/bin/nomad", updatesHostNomad("2.0.0"), 0o755)
			h.link("/usr/bin/nomad", "/usr/local/bin/nomad")
			return "/usr/bin/nomad", "/etc/systemd/system/nomad.service", "/usr/local/bin/nomad"
		},
		"a link through a folder that is one": func(h *updatesHost) (string, string, string) {
			h.write("/usr/bin/nomad", updatesHostNomad("2.0.0"), 0o755)
			h.link("/bin", "usr/bin")
			return "/bin/nomad", "/etc/systemd/system/nomad.service", "/usr/bin/nomad"
		},
		"a folder that is a link to the place of the pinned release": func(h *updatesHost) (string, string, string) {
			h.write("/usr/local/bin/nomad", updatesHostNomad("2.0.0"), 0o755)
			h.link("/opt/bin", "../usr/local/./bin")
			return "/opt/bin/nomad", "/etc/systemd/system/nomad.service", "/usr/local/bin/nomad"
		},
		"a unit that systemctl linked": func(h *updatesHost) (string, string, string) {
			h.write("/usr/bin/nomad", updatesHostNomad("2.0.0"), 0o755)
			h.link("/etc/systemd/system/nomad.service", "../../../opt/ops.service")
			return "/usr/bin/nomad", "/opt/ops.service", "/usr/bin/nomad"
		},
	} {
		for _, fails := range []string{"", "before it writes the program", "after it"} {
			t.Run(strings.TrimSuffix(name+", fails "+fails, ", fails "), func(t *testing.T) {
				t.Parallel()
				h := newUpdatesHost(t)
				for _, gone := range []string{"/fake/packages/nomad", "/usr/bin/nomad", "/usr/lib/systemd/system/nomad.service"} {
					if err := os.Remove(h.path(gone)); err != nil {
						t.Fatal(err)
					}
				}
				for _, folder := range []string{"/usr/local/bin", "/etc/systemd/system"} {
					if err := os.MkdirAll(h.path(folder), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				program, unitPath, runs := prepare(h)
				h.write(unitPath, strings.Replace(unit, "PROGRAM", program, 1), 0o644)
				h.nomadRuns("1235", runs, "/opt/nomad/data")
				// The link is followed on the stand-in host, too.
				want := updatesHostNomad("2.0.0")
				old := strings.Replace(unit, "PROGRAM", program, 1)
				if fails == "before it writes the program" {
					// The new Nomad's folder cannot be read, so nothing is written.
					h.write("/fake/on/stop-nomad.service", "#!/bin/bash\nrm -f '"+h.root+"'/var/backups/*/*/new/nomad\n", 0o755)
				} else if fails != "" {
					h.write("/fake/on/start-nomad.service", "#!/bin/bash\n[[ ! -e '"+h.path("/fake/once")+"' ]] || exit 0\ntouch '"+h.path("/fake/once")+"'\necho 'it ends' >'"+h.path("/fake/fails/start-nomad.service")+"'\n", 0o755)
					h.write("/fake/on/stop-nomad.service", "#!/bin/bash\nrm -f '"+h.path("/fake/fails/start-nomad.service")+"'\n", 0o755)
				}
				output, code, _ := h.run("upgrade-nomad")
				if fails == "" {
					wantHostUpdates(t, output, code, 0, "Nomad 2.1.1 runs")
					if h.read("/usr/local/bin/nomad") != updatesHostNomad("2.1.1") || strings.Contains(program, "/usr/bin") && h.exists(program) {
						t.Fatalf("the pinned release is not the only one:\n%s", h.files())
					}
					output, code, _ = h.run("rollback-nomad", "--backup-dir", h.backup())
					wantHostUpdates(t, output, code, 0, "the rollback is complete")
				} else {
					wantHostUpdates(t, output, code, 1, "Nomad 2.1.1 did not pass, and Nomad 2.0.0 is back")
				}
				// systemd starts the program at the unit's own path.
				real, err := filepath.EvalSymlinks(filepath.Dir(h.path(program)))
				if err != nil {
					t.Fatal(err)
				}
				if data := mustRead(t, filepath.Join(real, "nomad")); data != want {
					t.Fatalf("after the way back, %s is %s", program, data)
				}
				if h.read("/etc/systemd/system/nomad.service") != old {
					t.Fatal("the old unit is not back")
				}
				for _, path := range []string{filepath.Join(real, "nomad"), h.path("/etc/systemd/system/nomad.service")} {
					if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
						t.Fatalf("%s: %v %v, want a file", path, info, err)
					}
				}
				if output, _, _ := h.run("check"); !strings.Contains(output, "attention  Nomad 2.0.0 ("+program+"); upgrade-nomad moves it") || strings.Contains(output, "inactive") {
					t.Fatal(output)
				}
			})
		}
	}
}

// The backup holds files and folders only, whenever something else came: the
// upgrade refuses an entry that it meets while it copies, and by then it has
// not changed Nomad.
func TestHostUpdatesBacksUpNoLinkThatComesLater(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ on, does, want string }{
		"a link to a file, during the download":     {"curl", "ln -s \"$root/srv/theirs\" \"$root/etc/nomad.d/z.hcl\"", "/etc/nomad.d/z.hcl"},
		"a link to nowhere, during the download":    {"curl", "ln -s /nowhere \"$root/etc/nomad.d/tls/z.txt\"", "/etc/nomad.d/tls/z.txt"},
		"a link for a folder, during the download":  {"curl", "mv \"$root/etc/nomad.d/tls\" \"$root/srv/tls\"; ln -s \"$root/srv/tls\" \"$root/etc/nomad.d/tls\"", "/etc/nomad.d/tls"},
		"a pipe, during the download":               {"curl", "mkfifo \"$root/etc/nomad.d/pipe.hcl\"", "/etc/nomad.d/pipe.hcl"},
		"a link for the whole folder":               {"curl", "mv \"$root/etc/nomad.d\" \"$root/srv/d\"; ln -s \"$root/srv/d\" \"$root/etc/nomad.d\"", "/etc/nomad.d"},
		"a link for the server's state":             {"curl", "mv \"$root/opt/nomad/data/server\" \"$root/srv/server\"; ln -s \"$root/srv/server\" \"$root/opt/nomad/data/server\"", "/opt/nomad/data/server"},
		"a link in the client's state, at the stop": {"stop-nomad.service", "ln -s \"$root/srv/theirs\" \"$root/opt/nomad/data/client/z\"", "/opt/nomad/data/client/z"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write("/srv/theirs", "theirs\n", 0o666)
			h.write("/fake/on/"+test.on, "#!/bin/bash\nroot='"+h.root+"'\n"+test.does+"\n", 0o755)
			output, code, log := h.run("upgrade-nomad")
			wantHostUpdates(t, output, code, 1, ": "+test.want+" is not a file or a folder, and root uses it; put the file or folder itself there, or remove it if nothing needs it\n")
			stops := strings.Contains(test.want, "/data/")
			if stopped := strings.Contains(strings.Join(log, "\n"), "systemctl stop"); stopped != stops || strings.Contains(output, "nothing was changed but the services below") != stops {
				t.Fatalf("the upgrade stopped a service: %v, want %v: %s", stopped, stops, output)
			}
			for _, unit := range []string{"nomad", "es"} {
				if h.read("/fake/units/"+unit+".service/ActiveState") != "active\n" {
					t.Fatalf("%s is down: %s", unit, output)
				}
			}
			if left, _ := filepath.Glob(h.path(nomadBackups) + "/*"); len(left) != 0 || h.exists("/usr/local/bin/nomad") || h.read("/usr/bin/nomad") != updatesHostNomad("2.0.0") {
				t.Fatalf("the refused upgrade left %v:\n%s", left, h.files())
			}
			output, _, _ = h.run("check")
			wantHostUpdates(t, output, 1, 1, "attention  "+test.want+" is not ")
		})
	}
}

// What the tool copies stays what it opened, whatever is put in its place in
// the meantime.
func TestHostUpdatesCopiesWhatItOpened(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	cmd := exec.Command("python3", "-I", "-B", "-c", `
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
top = sys.argv[2]
for name, text in ("from/sub/file", "right"), ("secret/file", "secret"):
    os.makedirs(os.path.dirname(top + "/" + name))
    with open(top + "/" + name, "w") as handle:
        handle.write(text)
os.chmod(top + "/from/sub/file", 0o640)
os.utime(top + "/from/sub/file", ns=(1, 2))
listdir, fstat = os.listdir, os.fstat
def swap(place, target):
    if not os.path.islink(place):
        os.rename(place, place + ".away")
        os.symlink(target, place)
def list_then_swap(fd):
    names = listdir(fd)
    if names == ["file"]:
        swap(top + "/from/sub", "../secret")
    return names
os.listdir = list_then_swap
tool.copy(top + "/from", top + "/to")
os.listdir = listdir
with open(top + "/to/sub/file") as handle:
    print(handle.read(), oct(os.stat(top + "/to/sub/file").st_mode & 0o7777), os.stat(top + "/to/sub/file").st_mtime_ns)
try:
    tool.copy(top + "/from", top + "/again")
except tool.Refusal as exc:
    print(str(exc).replace(top, ""))
# Nomad, which runs while check looks, can remove a folder at any time.
def gone(folder):
    raise FileNotFoundError(folder)
os.listdir = gone
print([path.replace(top, "") for path in tool.below(top + "/to")])
`, repoPath(hostUpdatesTool), folder)
	cmd.Dir = folder
	output, err := cmd.CombinedOutput()
	if want := "right 0o640 2\n/from/sub is not a file or a folder, and root uses it; put the file or folder itself there, or remove it if nothing needs it\n['/to']\n"; err != nil || string(output) != want {
		t.Fatalf("%v %s, want %s", err, output, want)
	}
}

// check names each entry that a backup could not hold, not only the first.
func TestHostUpdatesCheckNamesEachOddEntry(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	places := []string{"/etc/nomad.d/a.hcl", "/etc/nomad.d/tls/b.pem", "/opt/nomad/data/server/c", "/opt/nomad/data/client/d"}
	for _, place := range places {
		h.link(place, "/srv/theirs")
	}
	output, _, _ := h.run("check")
	for _, place := range places {
		wantHostUpdates(t, output, 1, 1, "attention  "+place+" is not a file or a folder, and root uses it; put the file or folder itself there, or remove it if nothing needs it\n")
	}
}

// check asks the Nomad that runs where it keeps its state. A Nomad that is
// down has nothing open, and check says only that it is down.
func TestHostUpdatesCheckLooksWhereNomadKeepsItsState(t *testing.T) {
	t.Parallel()
	const problem = "attention  Nomad keeps no state in /opt/nomad/data/server, the place that a backup takes it from and a rollback puts it back: its configuration must say data_dir = \"/opt/nomad/data\", with the server and the client enabled\n"
	h := newUpdatesHost(t)
	for _, test := range []struct {
		data, pid string
		want      bool
	}{{"/opt/nomad/data", "1234", false}, {"/srv/nomad/data", "1234", true}, {"/srv/nomad/data", "0", false}, {"/srv/nomad/data", "", false}} {
		h.nomadRuns("1234", "/usr/bin/nomad", test.data)
		h.write("/fake/units/nomad.service/MainPID", test.pid+"\n", 0o644)
		output, _, _ := h.run("check")
		if strings.Contains(output, problem) != test.want || strings.Contains(output, "keeps no state") != test.want || !strings.Contains(output, "attention  Nomad 2.0.0 (/usr/bin/nomad); upgrade-nomad moves it") {
			t.Errorf("state in %s, process %q: want the line %v:\n%s", test.data, test.pid, test.want, output)
		}
	}
}

// "Complete" means that the old Nomad runs, on the state of the backup. Any
// other end is a rollback that has to be repeated.
func TestHostUpdatesRollbackLooksAtTheNomadThatRuns(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ start, want string }{
		"another program runs": {"ln -sf /opt/other/nomad exe", "nomad.service starts /usr/bin/nomad, but the program that runs is /opt/other/nomad"},
		"the state is another": {"ln -sf /srv/server/raft/raft.db fd/3", "Nomad keeps no state in /opt/nomad/data/server, the place that a backup takes it from and a rollback puts it back: "},
		"the version is another": {"sed 's/Nomad v[0-9.]*/Nomad v2.1.1/' \"$root/usr/bin/nomad\" >x; cat x >\"$root/usr/bin/nomad\"; rm x",
			"Nomad 2.1.1 runs, not 2.0.0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			if output, code, _ := h.run("upgrade-nomad"); code != 0 {
				t.Fatal(output)
			}
			h.write("/etc/nomad.d/added.hcl", "x {}\n", 0o644)
			h.write("/fake/on/start-nomad.service", "#!/bin/bash\nroot='"+h.root+"'\ncd \"$root/proc/$(cat \"$root/fake/units/nomad.service/MainPID\")\" && "+test.start+"\n", 0o755)
			output, code, log := h.run("rollback-nomad", "--backup-dir", h.backup())
			wantHostUpdates(t, output, code, 1, "failed: putting the Nomad of "+h.backup()+" back failed: "+test.want,
				"; /etc/nomad.d/added.hcl came after this backup, and Nomad 2.0.0 may not understand it. Repeat it: rollback-nomad --backup-dir "+h.backup()+"\n")
			if strings.Contains(output, "complete") {
				t.Fatal(output)
			}
			h.wantLog(log, "systemctl stop es", "systemctl stop nomad", "systemctl daemon-reload", "systemctl reenable nomad", "systemctl start nomad")
			output, _, _ = h.run("check")
			wantHostUpdates(t, output, 1, 1, "attention  an upgrade or its rollback was cut off, or one runs now: rollback-nomad --backup-dir "+h.backup()+"\n")
			_ = os.Remove(h.path("/fake/on/start-nomad.service"))
			output, code, _ = h.run("rollback-nomad", "--backup-dir", h.backup())
			wantHostUpdates(t, output, code, 0, "the rollback is complete")
		})
	}

	// An upgrade looks as well, and goes back.
	h := newUpdatesHost(t)
	h.write("/fake/on/start-nomad.service", "#!/bin/bash\n[[ ! -e '"+h.path("/usr/bin/nomad")+"' ]] || exit 0\ncd '"+h.path("/proc")+"' && ln -sf /usr/bin/other \"$(cat '"+h.path("/fake/units/nomad.service/MainPID")+"')/exe\"\n", 0o755)
	output, code, _ := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "the upgrade failed: nomad.service starts /usr/local/bin/nomad, but the program that runs is /usr/bin/other\n", "Nomad 2.0.0 is back")
}

// A lost data folder is what a backup is for.
func TestHostUpdatesRollbackMakesALostDataFolder(t *testing.T) {
	t.Parallel()
	for _, lost := range []string{"/opt/nomad", "/opt/nomad/data", "/opt/nomad/data/server", "/etc/nomad.d"} {
		h := newUpdatesHost(t)
		before := h.files()
		if output, code, _ := h.run("upgrade-nomad"); code != 0 {
			t.Fatal(output)
		}
		if err := os.RemoveAll(h.path(lost)); err != nil {
			t.Fatal(err)
		}
		for _, unit := range []string{"nomad", "es"} {
			h.write("/fake/units/"+unit+".service/ActiveState", "failed\n", 0o644)
		}
		output, code, _ := h.run("rollback-nomad", "--backup-dir", h.backup())
		wantHostUpdates(t, output, code, 0, "the rollback is complete")
		for name, mode := range map[string]os.FileMode{"/opt/nomad": 0o755, "/opt/nomad/data": 0o700, "/opt/nomad/data/server": 0o710, "/etc/nomad.d": 0o755} {
			if info, err := os.Stat(h.path(name)); err != nil || info.Mode().Perm() != mode {
				t.Fatalf("%s was lost, and %s is %v %v, want mode %o", lost, name, info, err, mode)
			}
		}
		// A backup has no allocation's files.
		alloc := strings.Split(before, "\n")
		for _, line := range alloc {
			if !strings.Contains(line, "/opt/nomad/data/alloc") && !strings.Contains(h.files(), line) {
				t.Fatalf("%s was lost, and the host lacks %s", lost, line)
			}
		}
	}
}

// A rollback says before it stops anything that it could not write a file
// where a folder is now, or the other way round.
func TestHostUpdatesRollbackRefusesAnotherKindOfEntry(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	for path, want := range map[string]string{
		"/etc/nomad.d/nomad.env":                "/etc/nomad.d/nomad.env is a folder, and the backup has a file there; move it away\n",
		"/etc/nomad.d/tls":                      "/etc/nomad.d/tls is a file, and the backup has a folder there; move it away\n",
		"/usr/bin/nomad":                        "/usr/bin/nomad is a folder, where a file belongs; move it away\n",
		"/usr/lib/systemd/system/nomad.service": "/usr/lib/systemd/system/nomad.service is a folder, where a file belongs; move it away\n",
		"/usr/local/bin/nomad":                  "/usr/local/bin/nomad is a folder, where a file belongs; move it away\n",
	} {
		kept := h.exists(path)
		if kept {
			if err := os.Rename(h.path(path), h.path("/away")); err != nil {
				t.Fatal(err)
			}
		}
		if path == "/etc/nomad.d/tls" {
			h.write(path, "", 0o644)
		} else if err := os.MkdirAll(h.path(path), 0o755); err != nil {
			t.Fatal(err)
		}
		before := h.files()
		output, code, log := h.run("rollback-nomad", "--backup-dir", h.backup())
		wantHostUpdates(t, output, code, 1, "refused, nothing was changed: "+want)
		h.wantLog(log)
		if h.files() != before {
			t.Fatal("the refused rollback changed the host")
		}
		if err := os.RemoveAll(h.path(path)); err != nil {
			t.Fatal(err)
		}
		if kept {
			if err := os.Rename(h.path("/away"), h.path(path)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if output, code, _ := h.run("rollback-nomad", "--backup-dir", h.backup()); code != 0 {
		t.Fatal(output)
	}
}

// dpkg that was cut off blocks apt until it has finished. A rollback of a cut
// off upgrade cannot finish it, and says so; so does check.
func TestHostUpdatesNamesACutOffDpkg(t *testing.T) {
	t.Parallel()
	const problem = "dpkg was cut off, or works now, so apt and the daily security updates may refuse to run: sudo dpkg --configure -a finishes its work\n"
	h := newUpdatesHost(t)
	h.write("/fake/on/dpkg", "#!/bin/bash\nmkdir -p '"+h.path("/var/lib/dpkg/updates")+"'\ntouch '"+h.path("/var/lib/dpkg/updates/0000")+"'\necho 'no power' >'"+h.path("/fake/fails/dpkg")+"'\n", 0o755)
	output, code, _ := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "Nomad 2.0.0 is back", "\nattention: "+problem)
	output, code, _ = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 0, "\nattention: "+problem, "the rollback is complete")
	output, _, _ = h.run("check")
	wantHostUpdates(t, output, 1, 1, "attention  "+problem)
	// dpkg and apt keep files with other names there.
	_ = os.Rename(h.path("/var/lib/dpkg/updates/0000"), h.path("/var/lib/dpkg/updates/tmp.i"))
	for _, args := range [][]string{{"check"}, {"rollback-nomad", "--backup-dir", h.backup()}} {
		if output, _, _ := h.run(args...); strings.Contains(output, "dpkg was cut off") {
			t.Fatal(output)
		}
	}
}

// The window restarts Nomad with Docker or containerd: Nomad's answer about
// them can be half a minute old. One that a cut off window left behind counts
// too, but not one of long ago, when Nomad has looked since.
func TestHostUpdatesWindowHasNomadLookAtTheNewDocker(t *testing.T) {
	t.Parallel()
	const recent, older = "900000000000000000\n", "800000000000000000\n"
	starts := func(h *updatesHost, times map[string]string) {
		for name, at := range times {
			h.write("/fake/units/"+name+".service/ExecMainStartTimestampMonotonic", at, 0o644)
		}
	}
	restart := []string{"systemctl stop es", "systemctl restart nomad", "nomad_acl placement", "systemctl start es"}
	for _, test := range []struct {
		name    string
		prepare func(h *updatesHost)
		log     []string
		record  string
	}{
		{"Docker has just started", func(h *updatesHost) { starts(h, map[string]string{"nomad": older, "docker": recent}) }, restart, "restarted nomad, restarted es"},
		{"containerd has just started", func(h *updatesHost) { starts(h, map[string]string{"nomad": older, "containerd": recent}) }, restart, "restarted nomad, restarted es"},
		{"Nomad started after them", func(h *updatesHost) {
			starts(h, map[string]string{"nomad": recent, "docker": older, "containerd": older})
		}, restart[2:3], "nothing to do"},
		{"Docker started long ago", func(h *updatesHost) {
			starts(h, map[string]string{"nomad": "-900000000000000000\n", "docker": "-800000000000000000\n", "containerd": "-800000000000000000\n"})
		}, restart[2:3], "nothing to do"},
		{"the update restarts Docker", func(h *updatesHost) {
			h.write("/fake/packages/docker.io", "29.1", 0o644)
			h.write("/fake/apt-simulation", "Inst docker.io [29.1] (29.2 Ubuntu)\n", 0o644)
			h.write("/fake/dry-run", "Packages that will be upgraded: docker.io\n", 0o644)
			h.write("/fake/on/unattended-upgrade", "#!/bin/bash\necho "+strings.TrimSpace(recent)+" >'"+h.path("/fake/units/docker.service/ExecMainStartTimestampMonotonic")+"'\n", 0o755)
		}, []string{"systemctl stop es", "unattended-upgrade -v (APT_CONFIG unset)", "systemctl restart nomad", "nomad_acl placement", "systemctl start es"},
			"ran unattended-upgrade, restarted nomad, restarted es"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			for _, unit := range []string{"nomad", "docker", "containerd"} {
				starts(h, map[string]string{unit: older})
			}
			test.prepare(h)
			output, code, log := h.run("run-window")
			wantHostUpdates(t, output, code, 0, " "+test.record+"\n")
			h.wantLog(log, test.log...)
			if restarted := strings.Contains(output, "restarting nomad, so that it looks at the containerd and the Docker that run now\n"); restarted != strings.Contains(test.record, "restarted nomad") {
				t.Fatal(output)
			}
		})
	}

	// A window that starts Nomad waits for that Nomad's answer.
	h := newUpdatesHost(t)
	h.write(unfinishedNote, `{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "ready", "running": ["containerd", "docker", "nomad"]}`, 0o600)
	for _, unit := range []string{"nomad", "es"} {
		h.write("/fake/units/"+unit+".service/ActiveState", "inactive\n", 0o644)
	}
	before := time.Now().Unix()
	output, code, log := h.run("run-window")
	wantHostUpdates(t, output, code, 0, "finished the run-window of 2026-12-27T04:00:00-05:00\n")
	h.wantLog(log, "systemctl start containerd", "systemctl start docker", "systemctl start nomad", "nomad_acl placement", "systemctl start es")
	var since int64
	if _, err := fmt.Sscanf(h.read("/fake/nomad_acl-placement")[strings.Index(h.read("/fake/nomad_acl-placement"), "--fresh-after "):], "--fresh-after %d --wait-seconds 120", &since); err != nil || since < before {
		t.Fatalf("placement ran as %s (%v), want an answer since %d", h.read("/fake/nomad_acl-placement"), err, before)
	}
}

// Nomad's node registers a while after Nomad's start. So the proof waits
// longer for a Nomad that has just started, and not for one that runs long.
func TestHostUpdatesGivesAStartingNomadItsTime(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("python3", "-I", "-B", "-c", `
import importlib.util, sys, time
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
tool.WAIT_SECONDS = 120
tool.has_tokens, tool.systemctl, tool.nomad_acl = lambda: True, lambda *args: "@77", lambda *args: " ".join(args[-4:-1]) + " " + str(-(-int(args[-1]) // 5) * 5)
for age in 0, 30, 100, 115, 4000:
    tool.unit = lambda name, prop: str(int((time.monotonic() - age) * 1e6)) if (name, prop) == ("nomad", "ExecMainStartTimestampMonotonic") else "0"
    print(tool.prove_placement(seconds=10), tool.prove_placement()[-3:])
`, repoPath(hostUpdatesTool))
	cmd.Dir = t.TempDir()
	output, err := cmd.CombinedOutput()
	want := ""
	for _, seconds := range []string{"120", "90", "20", "10", "10"} {
		want += "--fresh-after 77 --wait-seconds " + seconds + " 120\n"
	}
	if err != nil || string(output) != want {
		t.Fatalf("%v %s, want %s", err, output, want)
	}
}

// A backup that a killed upgrade had not finished is of no use, and holds
// Nomad's key: the next upgrade and the next window remove it, and nothing
// else.
func TestHostUpdatesForgetsUnfinishedBackups(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"upgrade-nomad", "run-window"} {
		h := newUpdatesHost(t)
		if output, code, _ := h.run("upgrade-nomad"); code != 0 {
			t.Fatal(output)
		}
		whole := h.backup()
		kept := []string{whole + "/manifest.json", whole + "/nomad", nomadBackups + "/20260101T000000Z-1.9.0-to-2.0.0/result", nomadBackups + "/my notes/x", nomadBackups + "/file"}
		for _, name := range kept[2:] {
			h.write(name, "x", 0o600)
		}
		gone := []string{nomadBackups + "/20260102T000000Z-2.0.0-to-2.1.1", nomadBackups + "/take-back"}
		for _, name := range gone {
			h.write(name+"/new/nomad", "x", 0o600)
		}
		output, code, _ := h.run(command)
		wantHostUpdates(t, output, code, 0, "removing "+gone[0]+", which a run that was cut off had not finished\n", "removing "+gone[1]+", ")
		for _, name := range kept {
			if !h.exists(name) {
				t.Fatalf("%s removed %s", command, name)
			}
		}
		for _, name := range gone {
			if h.exists(name) {
				t.Fatalf("%s left %s", command, name)
			}
		}
	}
}

// The window runs from its own copy of the tool, without a clone.
func TestHostUpdatesWindowChecksNomadsProgramWithoutTheClone(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	clone := h.ownClone()
	if err := os.Remove(filepath.Join(clone, "70_linux_setup.sh")); err != nil {
		t.Fatal(err)
	}
	if output, code, _ := h.run("run-window"); code != 0 {
		t.Fatal(output)
	}
	if err := os.Chmod(h.path("/usr/bin"), 0o775); err != nil {
		t.Fatal(err)
	}
	h.replaced("nomad", "10", currentMaps, "/usr/bin/nomad (deleted)")
	output, code, log := h.run("run-window")
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed: someone other than root can change /usr/bin, and root uses it: run take-back, which makes it root's alone\n")
	h.wantLog(log)
	output, _, _ = h.run("check")
	wantHostUpdates(t, output, 1, 1, "attention  someone other than root can change /usr/bin, and root uses it")
}

// The manifest names the places without links, so a later rollback writes
// where the files were.
func TestHostUpdatesManifestNamesPlacesWithoutLinks(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.link("/bin", "usr/bin")
	h.write("/usr/lib/systemd/system/nomad.service", strings.Replace(packagedNomadUnit, "/usr/bin/", "/bin/", 1), 0o644)
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	var manifest struct {
		From struct{ Program, Unit string }
	}
	if err := json.Unmarshal([]byte(h.read(h.backup()+"/manifest.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.From.Program != "/usr/bin/nomad" || manifest.From.Unit != "/usr/lib/systemd/system/nomad.service" {
		t.Fatalf("the manifest has %+v", manifest.From)
	}
}
