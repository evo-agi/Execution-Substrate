package scripts_test

// Tests for the service upgrade's look at the unit's file, its drop-ins and
// the folders where systemd finds them. The rule itself has its own tests.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The binary and the config go to a service that systemd starts as root says.
// So check, apply and rollback refuse while another account than root could
// change that.
func TestServiceUpgradeRefusesUnitFilesThatOthersCanChange(t *testing.T) {
	t.Parallel()
	checkers := map[string]string{}
	for _, service := range []string{"ars", "egs", "ags"} {
		checkers[service] = buildConfigCheck(t, service+"configcheck")
	}
	for _, tc := range []struct {
		name, loose string // SERVICE stands for the service
		folder      bool   // loose is one
		says        string
	}{
		{"the unit file", "etc/systemd/system/SERVICE.service", false, "belongs to another account than root, or can be written by others, and systemd runs what it says as root; "},
		{"a folder for the unit's drop-ins", "run/systemd/system/SERVICE.service.d", true, "is a link, belongs to another account than root, or can be written by others, and systemd runs what the files in it say as root; "},
		{"a folder of units that start with this one", "etc/systemd/system/SERVICE.service.wants", true, "belongs to another account than root, or can be written by others, and systemd looks there for what SERVICE.service runs; "},
	} {
		for service, checker := range checkers {
			t.Run(tc.name+", "+service, func(t *testing.T) {
				t.Parallel()
				h := newHostOf(t, service, checker)
				h.upgrade()
				dir := h.onlyBackup()
				loose := h.path(strings.ReplaceAll(tc.loose, "SERVICE", service))
				folder := loose
				if !tc.folder {
					folder = filepath.Dir(loose)
				}
				if err := os.MkdirAll(folder, 0o755); err != nil {
					t.Fatal(err)
				}
				if !tc.folder {
					if err := os.WriteFile(loose, []byte("[Service]\n"), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Chmod(loose, 0o775); err != nil {
					t.Fatal(err)
				}
				report, _, _ := h.check()
				problems := problemsOf(report)
				if len(problems) != 1 || !strings.HasPrefix(problems[0], loose+" "+strings.ReplaceAll(tc.says, "SERVICE", service)) {
					t.Fatalf("problems %q", problems)
				}
				h.requireRefused(dir, problems[0])
			})
		}
	}
}

// systemd knows only after a reload what changed on disk since the last one.
// So the ARS upgrade, which writes a drop-in, looks again before it restarts
// ARS, also when it puts the old files back.
func TestARSUpgradeLooksAtTheUnitFilesAfterEachReload(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	const folder = "run/systemd/system/ars.service.d"
	prepare := func(t *testing.T) *agsHost {
		h := newARSHost(t, checker)
		if err := os.MkdirAll(h.path(folder), 0o755); err != nil {
			t.Fatal(err)
		}
		return h
	}
	foreign := func(h *agsHost) string {
		return h.path(folder) + " is a link, belongs to another account than root, or can be written by others, and systemd runs what the files in it say as root; "
	}
	t.Run("apply", func(t *testing.T) {
		t.Parallel()
		h := prepare(t)
		h.mark("loosen-at-daemon-reload", h.path(folder))
		report, _, code := h.apply()
		if code != 1 || report["result"] != "rollback_failed" || !strings.HasPrefix(fmt.Sprint(report["failure"]), foreign(h)) ||
			!strings.HasPrefix(fmt.Sprint(report["rollback_failure"]), foreign(h)) || !strings.HasSuffix(fmt.Sprint(report["rollback_failure"]), "; ars is left stopped") {
			t.Fatalf("apply: exit %d result %v failure %v rollback failure %v", code, report["result"], report["failure"], report["rollback_failure"])
		}
		for _, call := range h.serviceCalls() {
			if strings.HasPrefix(call, "restart ") || strings.HasPrefix(call, "start ") {
				t.Fatalf("ARS was started: %q", h.serviceCalls())
			}
		}
	})
	t.Run("rollback", func(t *testing.T) {
		t.Parallel()
		h := prepare(t)
		h.upgrade()
		dir := h.onlyBackup()
		h.mark("calls.log", "")
		h.mark("loosen-at-daemon-reload", h.path(folder))
		report, _, code := h.rollback(dir)
		if code != 1 || report["result"] != "rollback_failed" || !strings.HasPrefix(fmt.Sprint(report["rollback_failure"]), foreign(h)) {
			t.Fatalf("rollback: exit %d result %v failure %v", code, report["result"], report["rollback_failure"])
		}
		for _, call := range h.serviceCalls() {
			if strings.HasPrefix(call, "restart ") || strings.HasPrefix(call, "start ") {
				t.Fatalf("ARS was started: %q", h.serviceCalls())
			}
		}
	})
}
