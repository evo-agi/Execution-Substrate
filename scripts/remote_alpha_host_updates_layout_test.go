package scripts_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const (
	anotherLayout = "this host does not have the layout that scripts/70_linux_setup.sh makes, the only one that this tool works on " +
		"(section \"Host Updates\" of the contract says what to do): "
	nomadRan = "/fake/nomad-ran"
)

// newInstalledHost is a host with the pinned Nomad, a backup of the older one
// and the update window. Its Nomad notes each time that something runs it.
func newInstalledHost(t *testing.T) *updatesHost {
	t.Helper()
	h := newUpdatesHost(t)
	h.ownClone()
	h.write("/fake/archive-nomad", strings.Replace(updatesHostNomad("2.1.1"), "\ncase ", "\necho ran >>'"+h.path(nomadRan)+"'\ncase ", 1), 0o755)
	for _, command := range []string{"upgrade-nomad", "install-window"} {
		if output, code, _ := h.run(command); code != 0 {
			t.Fatal(output)
		}
	}
	h.write(windowRecord, "x\n", 0o644)
	h.write("/var/lib/apt/periodic/upgrade-stamp", "", 0o644)
	if err := os.Remove(h.path(nomadRan)); err != nil {
		t.Fatal(err)
	}
	return h
}

// wantAnotherLayout wants each command that relies on the layout to refuse
// this host for this one problem, before it stops, changes or runs anything,
// and check to name the problem.
func (h *updatesHost) wantAnotherLayout(problem string) {
	h.t.Helper()
	before := h.files()
	for _, args := range [][]string{{"upgrade-nomad"}, {"rollback-nomad", "--backup-dir", nomadBackups + "/20260101T000000Z-2.0.0-to-2.1.1"}, {"install-window"}, {"run-window"}} {
		output, code, log := h.run(args...)
		if want := "host updates: refused, nothing was changed: " + anotherLayout + problem + "\n"; code != 1 || output != want {
			h.t.Fatalf("%s: exit %d, %s\nwant exit 1, %s", args[0], code, output, want)
		}
		h.wantLog(log)
		if after := h.files(); after != before {
			h.t.Fatalf("the refused %s changed the host from\n%s\nto\n%s", args[0], before, after)
		}
	}
	output, code, _ := h.run("check")
	wantHostUpdates(h.t, output, code, 1, "attention  "+problem+"\n")
	if strings.Contains(output, "Nomad 2.") {
		h.t.Fatalf("check judges a Nomad that it must not run: %s", output)
	}
	if h.files() != before {
		h.t.Fatal("check changed the host")
	}
	if h.exists(nomadRan) {
		h.t.Fatal("Nomad's program ran")
	}
}

// open is the problem of a file or folder that an account other than root can
// change.
func (h *updatesHost) open(path string, uid int, mode os.FileMode, more string) string {
	h.t.Helper()
	return fmt.Sprintf("someone other than root can change %s (uid %d, gid %d, mode %04o%s); make it root's alone, or set the host up again if you do not trust that someone",
		path, uid, h.group(path), mode, more)
}

// Root runs Nomad and the update window. So whatever leads to their files, or
// is one of them, is root's alone.
func TestHostUpdatesRefusesWhatOthersCanChange(t *testing.T) {
	t.Parallel()
	const backup = "BACKUP"
	folders := []string{"/", "/usr", "/usr/local", "/usr/local/bin", "/usr/local/libexec", windowLibexec, "/etc", "/etc/systemd", "/etc/systemd/system", "/etc/nomad.d", "/etc/nomad.d/tls",
		"/opt", "/opt/nomad", "/opt/nomad/data", "/opt/nomad/data/server", "/opt/nomad/data/server/raft", "/opt/nomad/data/client", "/opt/nomad/data/alloc", "/opt/cni", "/opt/cni/bin",
		"/etc/needrestart", "/etc/needrestart/conf.d", "/etc/apt", "/etc/apt/apt.conf.d", "/etc/systemd/system/apt-daily-upgrade.service.d", windowUnit + ".service.d", windowUnit + ".timer.d",
		"/var", "/var/backups", nomadBackups, backup, backup + "/files", backup + "/state/server"}
	files := []string{nomadProgram, nomadUnit, "/etc/nomad.d/nomad.hcl", "/etc/nomad.d/nomad.env", "/etc/nomad.d/tls/server-key.pem", "/etc/nomad.d/notes", "/opt/nomad/data/server/raft/raft.db",
		"/opt/nomad/data/client/client-id", "/opt/nomad/data/checkpoint-signature", windowLibexec + "/remote_alpha_host_updates.py", windowLibexec + "/nomad_acl.py", "/opt/cni/bin/bridge",
		needrestartFile, aptFile, dailyHoldFile, "/etc/systemd/system/apt-daily-upgrade.service.d/execution-substrate.conf", windowUnit + ".service", windowUnit + ".timer", windowUnit + ".timer.d/time.conf",
		backup + "/manifest.json", backup + "/result", backup + "/files/nomad.service", backup + "/state/server/raft/raft.db"}
	for i, path := range append(folders, files...) {
		// The group on one place, everyone on the next.
		extra := []os.FileMode{0o020, 0o002}[i%2]
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			h := newInstalledHost(t)
			path := strings.Replace(path, backup, h.backup(), 1)
			for _, name := range []string{"/etc/nomad.d/notes", "/opt/nomad/data/checkpoint-signature", "/opt/cni/bin/bridge", windowUnit + ".service.d/more.conf", windowUnit + ".timer.d/time.conf"} {
				h.write(name, "", 0o644)
			}
			info, err := os.Stat(h.path(path))
			if err != nil {
				t.Fatal(err)
			}
			mode := info.Mode().Perm() | extra
			if err := os.Chmod(h.path(path), mode); err != nil {
				t.Fatal(err)
			}
			h.wantAnotherLayout(h.open(path, os.Getuid(), mode, ""))
		})
	}
}

// The setup makes real files and folders, in places where root can replace
// them, and no others.
func TestHostUpdatesRefusesAnotherLayout(t *testing.T) {
	t.Parallel()
	type host = updatesHost
	// away moves what is at a path to /srv, and puts a link to it there.
	away := func(path string) func(h *host) string {
		return func(h *host) string {
			if err := os.MkdirAll(h.path("/srv"), 0o755); err != nil {
				h.t.Fatal(err)
			}
			info, err := os.Stat(h.path(path))
			if err != nil {
				h.t.Fatal(err)
			}
			if err := os.Rename(h.path(path), h.path("/srv/moved")); err != nil {
				h.t.Fatal(err)
			}
			h.link(path, h.path("/srv/moved"))
			kind := "file or folder"
			if path == nomadProgram || path == nomadUnit || path == "/etc/nomad.d/nomad.hcl" || path == needrestartFile || strings.HasPrefix(path, windowLibexec+"/") {
				kind = "file"
			} else if info.IsDir() && !strings.HasPrefix(path, "/opt/nomad/data/") && path != "/opt/cni/bin" {
				kind = "folder"
			}
			return path + " is a link; put the " + kind + " itself there"
		}
	}
	mounted := func(path string) func(h *host) string {
		return func(h *host) string {
			h.mounts(path)
			return path + " is a mount point; unmount it, and put what it holds there"
		}
	}
	odd := func(path, shown string) func(h *host) string {
		return func(h *host) string {
			h.write(path, "", 0o644)
			return shown + " is nothing that the setup or Nomad makes; move it away"
		}
	}
	packaged := func(status string) func(h *host) string {
		return func(h *host) string {
			h.write("/fake/packages/nomad", status+" 2.1.1-1", 0o644)
			return "HashiCorp's package nomad is installed, which gives Nomad's folders to another account and restarts Nomad at any time; set the host up again without it"
		}
	}
	unit := func(prop, value, want string) func(h *host) string {
		return func(h *host) string {
			h.write("/fake/units/nomad.service/"+prop, value+"\n", 0o644)
			return want
		}
	}
	for name, prepare := range map[string]func(h *host) string{
		"the program is a link":                  away(nomadProgram),
		"the unit is a link":                     away(nomadUnit),
		"the configuration is a link":            away("/etc/nomad.d/nomad.hcl"),
		"the environment is a link":              away("/etc/nomad.d/nomad.env"),
		"the program's folder is a link":         away("/usr/local/bin"),
		"/usr/local is a link":                   away("/usr/local"),
		"the units' folder is a link":            away("/etc/systemd/system"),
		"the configuration's folder is a link":   away("/etc/nomad.d"),
		"the TLS folder is a link":               away("/etc/nomad.d/tls"),
		"/opt is a link":                         away("/opt"),
		"the data folder is a link":              away("/opt/nomad/data"),
		"the server's state is a link":           away("/opt/nomad/data/server"),
		"a part of the server's state is a link": away("/opt/nomad/data/server/raft"),
		"a file of the client's state is a link": away("/opt/nomad/data/client/client-id"),
		"the allocations are a link":             away("/opt/nomad/data/alloc"),
		"the backups are a link":                 away(nomadBackups),
		"/var/backups is a link":                 away("/var/backups"),
		"the window's folder is a link":          away(windowLibexec),
		"a file of the window is a link":         away(windowLibexec + "/nomad_acl.py"),
		"another file of the window is a link":   away(needrestartFile),
		"the network plugins are a link":         func(h *host) string { h.write("/opt/cni/bin/bridge", "", 0o755); return away("/opt/cni/bin")(h) },
		"a link to nowhere": func(h *host) string {
			h.link("/etc/nomad.d/tls/more", "/nowhere")
			return "/etc/nomad.d/tls/more is a link; put the file or folder itself there"
		},
		"a file of a backup is a link": func(h *host) string {
			return away(h.backup() + "/state/client/client-id")(h)
		},
		"a pipe in the state": func(h *host) string {
			if err := syscall.Mkfifo(h.path("/opt/nomad/data/client/pipe"), 0o600); err != nil {
				h.t.Fatal(err)
			}
			return "/opt/nomad/data/client/pipe is a special file; put the file or folder itself there"
		},
		"a folder where the program belongs": func(h *host) string {
			_ = os.Remove(h.path(nomadProgram))
			_ = os.Mkdir(h.path(nomadProgram), 0o755)
			return nomadProgram + " is a folder; put the file itself there"
		},
		"a file where the TLS folder belongs": func(h *host) string {
			_ = os.RemoveAll(h.path("/etc/nomad.d/tls"))
			h.write("/etc/nomad.d/tls", "", 0o644)
			return "/etc/nomad.d/tls is a file; put the folder itself there"
		},
		"the program is mounted":                           mounted(nomadProgram),
		"the unit is mounted":                              mounted(nomadUnit),
		"the configuration is mounted":                     mounted("/etc/nomad.d/nomad.hcl"),
		"a file beside the configuration is":               mounted("/etc/nomad.d/nomad env"),
		"the client's state is mounted":                    mounted("/opt/nomad/data/client"),
		"a part of the server's state is mounted":          mounted("/opt/nomad/data/server/raft"),
		"the allocations are mounted":                      mounted("/opt/nomad/data/alloc"),
		"another configuration":                            odd("/etc/nomad.d/more.hcl", "/etc/nomad.d/more.hcl"),
		"another configuration in JSON":                    odd("/etc/nomad.d/.json", "/etc/nomad.d/.json"),
		"another folder in Nomad's":                        odd("/opt/nomad/more/x", "/opt/nomad/more"),
		"another folder in Nomad's data":                   odd("/opt/nomad/data/more/x", "/opt/nomad/data/more"),
		"a name that only starts as Nomad's":               odd("/opt/nomad/data/server2", "/opt/nomad/data/server2"),
		"something else among the backups":                 odd(nomadBackups+"/my notes", nomadBackups+"/my notes"),
		"a name that only starts as a backup's":            odd(nomadBackups+"/20260101T000000Z-2.0.0-to-2.1.1.old", nomadBackups+"/20260101T000000Z-2.0.0-to-2.1.1.old"),
		"a backup's name with a second line in it":         odd(nomadBackups+"/20260101T000000Z-2.0.0-to-2.1.1\n", "'"+nomadBackups+"/20260101T000000Z-2.0.0-to-2.1.1\\n'"),
		"a name that would forge a line":                   odd("/etc/nomad.d/a\nok         all is well.hcl", `'/etc/nomad.d/a\nok         all is well.hcl'`),
		"a name that is not ASCII":                         odd("/etc/nomad.d/c\u00e9.hcl", `'/etc/nomad.d/c\xe9.hcl'`),
		"HashiCorp's package":                              packaged("installed"),
		"HashiCorp's package, which dpkg has not finished": packaged("half-configured"),
		"the unit is masked": func(h *host) string {
			h.write("/fake/loaded/nomad.service", nomadUnit+"\n", 0o644) // and so it starts nothing
			return unit("LoadState", "masked", "nomad.service is masked; end that with systemctl unmask nomad")(h)
		},
		"the unit is another package's": func(h *host) string {
			h.write("/usr/lib/systemd/system/nomad.service", h.read(nomadUnit), 0o644)
			_ = os.Remove(h.path(nomadUnit))
			_ = os.RemoveAll(h.path("/fake/loaded"))
			return "nomad.service is /usr/lib/systemd/system/nomad.service, not " + nomadUnit
		},
		"the unit is hand-made": func(h *host) string {
			h.write(nomadUnit, "# mine\n"+h.read(nomadUnit), 0o644)
			return nomadUnit + " is not the one that the setup writes"
		},
		"the unit starts another program": func(h *host) string {
			h.write(nomadUnit, strings.Replace(oldNomadUnit, "=/usr/local/", "=/opt/more/", 1), 0o644)
			_ = os.RemoveAll(h.path("/fake/loaded"))
			return "nomad.service starts /opt/more/bin/nomad, not " + nomadProgram
		},
		"the unit starts nothing": func(h *host) string {
			h.write("/fake/loaded/nomad.service", nomadUnit+"\n", 0o644)
			return "nomad.service starts no program, not " + nomadProgram
		},
		"the unit has more settings": unit("DropInPaths", "/usr/lib/systemd/system/service.d/more.conf",
			"nomad.service has settings beside its unit, and the setup makes none; move them away: /usr/lib/systemd/system/service.d/more.conf"),
		"the unit has settings that systemd has not read": func(h *host) string {
			_ = os.Mkdir(h.path(nomadUnit+".d"), 0o755)
			return "nomad.service has settings beside its unit, and the setup makes none; move them away: " + nomadUnit + ".d"
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newInstalledHost(t)
			h.wantAnotherLayout(prepare(h))
		})
	}
}

// Every difference has its line in check. A refusal names five of them.
func TestHostUpdatesNamesEachDifference(t *testing.T) {
	t.Parallel()
	h := newInstalledHost(t)
	var want []string
	for i := range 7 {
		name := fmt.Sprintf("/etc/nomad.d/%d.hcl", i)
		h.write(name, "", 0o666)
		want = append(want, name+" is nothing that the setup or Nomad makes; move it away")
	}
	output, code, _ := h.run("run-window")
	if refusal := "host updates: refused, nothing was changed: " + anotherLayout + strings.Join(want[:5], "; ") + "; and 2 more, which check names\n"; code != 1 || output != refusal {
		t.Fatalf("exit %d, %s\nwant %s", code, output, refusal)
	}
	output, code, _ = h.run("check")
	wantHostUpdates(t, output, code, 1, "attention  "+strings.Join(want, "\nattention  ")+"\n")
}

// What the setup and Nomad make, what an administrator may keep beside it, and
// folders that are a disk of their own are all right.
func TestHostUpdatesTakesTheSetupsLayout(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(h *updatesHost){
		"as installed": func(h *updatesHost) {},
		"other files beside the configuration": func(h *updatesHost) {
			for _, name := range []string{"nomad.hcl.old", "notes", "old/nomad.hcl", ".hidden", "x.hcl.execution-substrate-new"} {
				h.write("/etc/nomad.d/"+name, "", 0o640)
			}
		},
		"all that Nomad makes": func(h *updatesHost) {
			for _, name := range []string{"alloc_mounts/x", "lost+found/x", "data/alloc_mounts/x", "data/checkpoint-signature", "data/execution-substrate-restart-pending", "data/lost+found/x"} {
				h.write("/opt/nomad/"+name, "", 0o600)
			}
			// An allocation's own files are its own.
			h.write("/opt/nomad/data/alloc/one/theirs", "", 0o666)
			h.link("/opt/nomad/data/alloc/one/link", "/srv/theirs")
		},
		"network plugins of a package": func(h *updatesHost) { h.write("/opt/cni/bin/bridge", "", 0o755) },
		"the window's time is changed": func(h *updatesHost) { h.write(windowUnit+".timer.d/time.conf", "[Timer]\n", 0o644) },
		"/opt is a disk":               func(h *updatesHost) { h.mounts("/opt") },
		"the data folder is a disk":    func(h *updatesHost) { h.mounts("/opt/nomad/data") },
		"the backups are a disk":       func(h *updatesHost) { h.mounts(nomadBackups) },
		"the package was here once":    func(h *updatesHost) { h.write("/fake/packages/nomad", "config-files 2.0.0-1", 0o644) },
		"an earlier start left a file": func(h *updatesHost) { h.write(nomadProgram+".execution-substrate-new", "half", 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newInstalledHost(t)
			prepare(h)
			for _, args := range [][]string{{"check"}, {"upgrade-nomad"}, {"install-window"}, {"run-window"}, {"rollback-nomad", "--backup-dir", h.backup()}, {"upgrade-nomad"}} {
				if output, code, _ := h.run(args...); code != 0 {
					t.Fatalf("%s: exit %d, %s", args[0], code, output)
				}
			}
		})
	}
}

// The upgrade looks once more when nothing runs that could change the files,
// so what it copies is what it looked at.
func TestHostUpdatesLooksAgainOnceNomadIsStopped(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ on, does, want string }{
		"a link during the download":        {"curl", `ln -s /srv/theirs "$root/etc/nomad.d/tls/z.pem"`, "/etc/nomad.d/tls/z.pem is a link; put the file or folder itself there"},
		"a link at the stop":                {"stop-nomad.service", `ln -s /srv/theirs "$root/opt/nomad/data/client/z"`, "/opt/nomad/data/client/z is a link; put the file or folder itself there"},
		"a second configuration":            {"stop-es.service", `echo x >"$root/etc/nomad.d/z.hcl"`, "/etc/nomad.d/z.hcl is nothing that the setup or Nomad makes; move it away"},
		"the data folder becomes a link":    {"stop-nomad.service", `mv "$root/opt/nomad/data" "$root/srv/data"; ln -s "$root/srv/data" "$root/opt/nomad/data"`, "/opt/nomad/data is a link; put the folder itself there"},
		"the package comes in the meantime": {"curl", `echo 2.1.1-1 >"$root/fake/packages/nomad"`, "HashiCorp's package nomad is installed, "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write("/srv/theirs", "theirs\n", 0o600)
			h.write("/fake/on/"+test.on, "#!/bin/bash\nroot='"+h.root+"'\n"+test.does+"\n", 0o755)
			output, code, log := h.run("upgrade-nomad")
			wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed but the services below: "+anotherLayout+test.want,
				"\nhost updates: this run stopped es: it runs again and is ready\nhost updates: this run stopped nomad: it runs again\n")
			h.wantLog(log, append(append([]string{}, updatesHostProof...), nomadArchive, "systemctl stop es", "systemctl stop nomad", "systemctl start nomad", "systemctl start es")...)
			if left, _ := filepath.Glob(h.path(nomadBackups) + "/*"); len(left) != 0 || h.exists(unfinishedNote) || h.read(nomadProgram) != updatesHostNomad("2.0.0") {
				t.Fatalf("the refused upgrade left %v:\n%s", left, h.files())
			}
		})
	}
}

// remove-window needs nothing of Nomad's, so a host with another layout is not
// stuck with the window.
func TestHostUpdatesRemovesTheWindowFromAnyHost(t *testing.T) {
	t.Parallel()
	h := newInstalledHost(t)
	h.write("/etc/nomad.d/more.hcl", "", 0o666)
	output, code, _ := h.run("remove-window")
	wantHostUpdates(t, output, code, 0, "the update window is removed")
}

// A host without Nomad has nothing that differs, and can have the window.
func TestHostUpdatesInstallsTheWindowBeforeNomad(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	for _, name := range []string{nomadProgram, nomadUnit, "/fake/units/nomad.service", "/etc/nomad.d", "/opt/nomad"} {
		if err := os.RemoveAll(h.path(name)); err != nil {
			t.Fatal(err)
		}
	}
	output, code, _ := h.run("install-window")
	wantHostUpdates(t, output, code, 0, "the update window is installed")
	h.write("/fake/packages/nomad", "2.1.1-1", 0o644)
	output, code, _ = h.run("install-window")
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed: "+anotherLayout+"HashiCorp's package nomad is installed, ")
}

// The window runs from its own copy of the tool, without a clone.
func TestHostUpdatesWindowKnowsTheLayoutWithoutTheClone(t *testing.T) {
	t.Parallel()
	h := newInstalledHost(t)
	if err := os.Remove(filepath.Join(filepath.Dir(filepath.Dir(h.tool)), "70_linux_setup.sh")); err != nil {
		t.Fatal(err)
	}
	if output, code, _ := h.run("run-window"); code != 0 {
		t.Fatal(output)
	}
	if err := os.Chmod(h.path("/usr/local/bin"), 0o775); err != nil {
		t.Fatal(err)
	}
	h.replaced("nomad", "10", currentMaps, nomadProgram+" (deleted)")
	output, code, log := h.run("run-window")
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed: "+anotherLayout+h.open("/usr/local/bin", os.Getuid(), 0o775, "")+"\n")
	h.wantLog(log)
}

// The tool names the places of the setup's Nomad and the first line of its
// unit on its own, because the window's copy has no setup beside it.
func TestHostUpdatesKnowsWhereTheSetupPutsNomad(t *testing.T) {
	t.Parallel()
	output, err := setupHarness(t, t.TempDir(), nomadReleaseBlock(t), `printf '%s\n%s\n' "$NOMAD_BINARY" "$NOMAD_UNIT_PATH"; nomad_service_unit | head -n 1`+"\n")
	if err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	cmd := exec.Command("python3", "-I", "-B", "-c", `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
print(tool.NOMAD_PROGRAM, tool.NOMAD_UNIT, tool.NOMAD_UNIT_MARK, sep="\n", end="")
`, repoPath(hostUpdatesTool))
	cmd.Dir = t.TempDir()
	known, err := cmd.CombinedOutput()
	if err != nil || string(known) != output {
		t.Fatalf("%v: the tool has\n%s\nand the setup\n%s", err, known, output)
	}
}

// A folder that root cannot write in would stop an upgrade or its rollback
// halfway. os.statvfs stands in for a mount that is read-only.
func TestHostUpdatesRefusesAReadOnlyFolder(t *testing.T) {
	t.Parallel()
	h := newInstalledHost(t)
	cmd := exec.Command("python3", "-I", "-B", "-u", "-c", `
import importlib.util, os, sys, types
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
root = tool.HOST_ROOT = sys.argv[2]
for folder in "/etc/nomad.d", "/usr/local/bin", "/opt/nomad/data", "/opt/nomad/data/server/raft", "/var/backups":
    # The files in such a folder are on the same mount, and need no line of their own.
    os.statvfs = lambda path: types.SimpleNamespace(f_flag=os.ST_RDONLY | 4096 if root + folder in (path, os.path.isfile(path) and os.path.dirname(path)) else 4096)
    print(*tool.layout_problems(), sep="\n")
print(tool.main(["--host-root", root, "run-window"]))
`, h.tool, h.root)
	cmd.Dir = h.root
	output, err := cmd.CombinedOutput()
	want := ""
	for _, folder := range []string{"/etc/nomad.d", "/usr/local/bin", "/opt/nomad/data", "/opt/nomad/data/server/raft", "/var/backups"} {
		want += folder + " is read-only; mount it so that root can write there\n"
	}
	want += "host updates: refused, nothing was changed: " + anotherLayout + "/var/backups is read-only; mount it so that root can write there\n1\n"
	if err != nil || string(output) != want {
		t.Fatalf("%v\n%s\nwant\n%s", err, output, want)
	}
}

// Other owners and ACLs, which only root can give. The test skips itself
// otherwise; go.yml runs it as root.
func TestHostUpdatesRefusesAnotherOwnerAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give files to another account")
	}
	// An ACL that lets account 65534 write: version 2, then tag, rights and id
	// of the owner, that account, the group, the mask and the others.
	acl := []byte{2, 0, 0, 0,
		1, 0, 7, 0, 255, 255, 255, 255,
		2, 0, 7, 0, 254, 255, 0, 0,
		4, 0, 5, 0, 255, 255, 255, 255,
		16, 0, 5, 0, 255, 255, 255, 255,
		32, 0, 5, 0, 255, 255, 255, 255}
	for _, path := range []string{"/usr/local/bin", nomadProgram, nomadUnit, "/etc/nomad.d", "/etc/nomad.d/nomad.env", "/etc/nomad.d/tls/server-key.pem", "/opt/nomad/data", "/opt/nomad/data/alloc",
		"/opt/nomad/data/client/client-id", nomadBackups, windowLibexec + "/nomad_acl.py"} {
		h := newInstalledHost(t)
		info, err := os.Stat(h.path(path))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(h.path(path), 65534, -1); err != nil {
			t.Fatal(err)
		}
		h.wantAnotherLayout(h.open(path, 65534, info.Mode().Perm(), ""))
		// Another group than root's is all right as long as it cannot write.
		if err := os.Chown(h.path(path), 0, 65533); err != nil {
			t.Fatal(err)
		}
		if output, code, _ := h.run("check"); code != 0 {
			t.Fatal(output)
		}
		if err := os.Remove(h.path(nomadRan)); err != nil {
			t.Fatal(err)
		}
		// A default ACL shows in no mode, and gives away what root puts there later.
		kind := "access"
		if info.IsDir() {
			kind = "default"
		}
		cmd := exec.Command("python3", "-I", "-c", "import os, sys\nos.setxattr(sys.argv[1], sys.argv[2], sys.stdin.buffer.read())", h.path(path), "system.posix_acl_"+kind)
		cmd.Dir = h.root
		cmd.Stdin = bytes.NewReader(acl)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
		if info, err = os.Stat(h.path(path)); err != nil || info.Mode().Perm()&0o022 != 0 {
			t.Fatalf("the mode shows the ACL: %v %v", info, err)
		}
		h.wantAnotherLayout(h.open(path, 0, info.Mode().Perm(), ", with an ACL"))
	}
}

// A file that not even root can replace would stop an upgrade and its
// rollback halfway. Only root can give the attribute, and only on some file
// systems.
func TestHostUpdatesRefusesAnImmutableFileAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to make a file immutable")
	}
	h := newInstalledHost(t)
	chattr := func(flag, path string) error {
		cmd := exec.Command("chattr", flag, h.path(path))
		cmd.Dir = h.root
		return cmd.Run()
	}
	for i, path := range []string{"/etc/nomad.d/nomad.hcl", "/etc/nomad.d", nomadProgram, "/usr/local/bin", nomadUnit, "/opt/nomad/data/client/client-id", "/opt/nomad", "/opt/nomad/data", "/opt/nomad/data/server"} {
		flag := []string{"i", "a"}[i%2]
		if err := chattr("+"+flag, path); err != nil {
			t.Skipf("this file system has no immutable files: %v", err)
		}
		output, code, log := h.run("rollback-nomad", "--backup-dir", h.backup())
		if err := chattr("-"+flag, path); err != nil {
			t.Fatal(err)
		}
		wantHostUpdates(t, output, code, 1, "refused, nothing was changed: "+anotherLayout+path+" is immutable or append-only; end that with chattr -i -a\n")
		h.wantLog(log)
	}
	if output, code, _ := h.run("rollback-nomad", "--backup-dir", h.backup()); code != 0 {
		t.Fatal(output)
	}
}
