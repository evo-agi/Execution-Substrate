package scripts_test

// Tests for the SPIRE agent tool's look at the refresh timer's unit files,
// drop-ins and the folders where systemd finds them. The rule itself has its
// own tests.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoteAlphaSPIREAgentTimerUnitFilesAreRootsAlone(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skipf("needs openssl: %v", err)
	}
	const (
		loose   = " belongs to another account than root, or can be written by others, and systemd "
		dropIns = " is a link, belongs to another account than root, or can be written by others, and systemd runs what the files in it say as root; "
		service = spireAgentHelperRefreshUnit + ".service"
		timer   = spireAgentHelperRefreshUnit + ".timer"
	)
	folder := func(t *testing.T, a *spireAgentGuardRoot, rel string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(a.root, rel)
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		a.chmod(path, mode)
		return path
	}
	noUnits := func(t *testing.T, a *spireAgentGuardRoot) {
		t.Helper()
		for _, suffix := range []string{".service", ".timer"} {
			if _, err := os.Lstat(a.unitPath(suffix)); !os.IsNotExist(err) {
				t.Fatalf("%s is there (%v)", a.unitPath(suffix), err)
			}
		}
	}

	for _, tc := range []struct{ name, folder, says string }{
		{"a folder for the service's drop-ins", "run/systemd/system/" + service + ".d", dropIns},
		{"a folder for the timer's drop-ins", "run/systemd/system/" + timer + ".d", dropIns},
		{"a folder for the drop-ins of all timers", "etc/systemd/system/timer.d", dropIns},
		{"a folder of units that start with the timer", "etc/systemd/system/" + timer + ".requires", loose + "looks there for what " + timer + " runs; "},
		{"a folder where systemd looks for units", "run/systemd/system", loose + "looks there for what " + service + " runs; "},
	} {
		t.Run("install refuses, "+tc.name, func(t *testing.T) {
			a := newSPIREAgentGuardRoot(t, python, openssl)
			path := folder(t, a, tc.folder, 0o775)
			_, doc := a.run("install")
			if doc["kind"] != "Refusal" || !strings.HasPrefix(doc["reason"].(string), path+tc.says) {
				t.Fatalf("the install says %v", doc)
			}
			noUnits(t, a)
		})
		t.Run("status flags it, "+tc.name, func(t *testing.T) {
			a := newSPIREAgentGuardRoot(t, python, openssl)
			a.enabledTimer()
			path := folder(t, a, tc.folder, 0o755)
			_, doc := a.run("timer-check-0644")
			if state, detail := spireAgentGuardCheck(doc, "refresh timer"); state != "ok" {
				t.Fatalf("status with a folder of root's: %s %s", state, detail)
			}
			a.chmod(path, 0o775)
			_, doc = a.run("timer-check")
			if state, detail := spireAgentGuardCheck(doc, "refresh timer"); state != "attention" || !strings.Contains(detail, path+tc.says) {
				t.Fatalf("status says %s %s", state, detail)
			}
		})
	}

	// Pin writes both unit files anew, so what they are now is no problem.
	t.Run("a unit file that others can write is replaced", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		if _, doc := a.run("install"); doc["ok"] != true {
			t.Fatalf("the first install says %v", doc)
		}
		a.enabledTimer()
		a.chmod(a.unitPath(".service"), 0o664)
		if _, doc := a.run("install"); doc["ok"] != true {
			t.Fatalf("the install says %v", doc)
		}
		info, err := os.Stat(a.unitPath(".service"))
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("the unit file is %v (%v)", info, err)
		}
	})

	// Pin would replace the link, but what it had systemctl enable before would
	// stay enabled. Nothing enables the service.
	for _, tc := range []struct{ name, suffix, target, says string }{
		{"a link for the timer's file to another unit", ".timer", "other.timer", " is a link that does not keep the name " + timer + " on the way to its file, so systemctl enable can enable another unit instead, "},
		{"a link for the timer's file to one of its name", ".timer", "ROOT/" + timer, ""},
		{"a link for the service's file to another unit", ".service", "other.service", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newSPIREAgentGuardRoot(t, python, openssl)
			path := a.unitPath(tc.suffix)
			if err := os.Symlink(strings.Replace(tc.target, "ROOT", a.root, 1), path); err != nil {
				t.Fatal(err)
			}
			_, doc := a.run("install")
			if reason, _ := doc["reason"].(string); strings.Contains(reason, "is a link that does not keep the name") != (tc.says != "") || !strings.HasPrefix(reason, path+tc.says) {
				t.Fatalf("the install says %v", doc)
			}
			if target, err := os.Readlink(path); err != nil || target != strings.Replace(tc.target, "ROOT", a.root, 1) {
				t.Fatalf("the link is %q (%v)", target, err)
			}
		})
	}

	t.Run("a link for the timer's file to itself", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		path := a.unitPath(".timer")
		if err := os.Symlink(timer, path); err != nil {
			t.Fatal(err)
		}
		if _, doc := a.run("install"); doc["kind"] != "Refusal" || doc["reason"] != "cannot look at "+path+": Too many levels of symbolic links" {
			t.Fatalf("the install says %v", doc)
		}
	})

	// systemd knows a new name of the unit, or a new drop-in, only after its
	// reload.
	for name, tc := range map[string]struct{ changed, says string }{
		"a new name":    {"Names=" + service + " other.service", "ROOT/run/systemd/system/other.service.d" + dropIns},
		"a new drop-in": {"DropInPaths=/etc/systemd/system/service.d/50.conf", service + " has drop-ins that change it: /etc/systemd/system/service.d/50.conf"},
	} {
		t.Run("the look after the reload, "+name, func(t *testing.T) {
			a := newSPIREAgentGuardRoot(t, python, openssl)
			folder(t, a, "run/systemd/system/other.service.d", 0o775)
			prop, value, _ := strings.Cut(tc.changed, "=")
			a.extra["on_reload"] = map[string]any{service: map[string]string{prop: value}}
			_, doc := a.run("install")
			if doc["kind"] != "Failure" || !strings.Contains(doc["reason"].(string), strings.Replace(tc.says, "ROOT", a.root, 1)) {
				t.Fatalf("the install says %v", doc)
			}
			noUnits(t, a)
			if state := a.state()["units"].(map[string]any)[timer].(map[string]any); state["UnitFileState"] != "disabled" {
				t.Fatalf("the timer is %v", state)
			}
			if calls := mustRead(t, filepath.Join(a.root, "systemd.json.log")); strings.Contains(calls, `"enable"`) {
				t.Fatalf("the timer was started first:\n%s", calls)
			}
		})
	}
}
