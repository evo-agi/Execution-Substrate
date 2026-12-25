package scripts_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

const (
	arsBlobMarker  = "/var/lib/execution-substrate/ars/blobs/.ars-sync-failed"
	arsIndexMarker = "/var/lib/execution-substrate/ars/.ars-sync-failed"
	arsRunMark     = "/var/lib/execution-substrate/ars/blobs/.ars-running"
	hostBootID     = "proc/sys/kernel/random/boot_id"
	thisBoot       = "0b1c2d3e-4f50-4a61-8b72-9c83ad94be05"
	earlierBoot    = "f0e1d2c3-b4a5-4968-8778-695a4b3c2d1e"
)

// put writes a file and the folders above it.
func (h *agsHost) put(path, data string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(h.path(path)), 0o755); err != nil {
		h.t.Fatal(err)
	}
	h.write(path, []byte(data), 0o600)
}

// newBootID returns a boot ID as the kernel draws one at a boot.
func newBootID(t *testing.T) string {
	t.Helper()
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

// syncMarker is the marker ARS leaves after a sync that failed in boot.
func syncMarker(boot string) string {
	return `{"boot_id":"` + boot + `","error":"sync /var/lib/execution-substrate/ars/blobs: input/output error"}`
}

func markerProblem(path string) string {
	return "ARS recorded a failed sync in " + path + " and must not write again before the host reboots"
}

func undatedMarkerProblem(path string) string {
	return path + " is ARS's marker of a failed sync and does not tell in which boot of the host that was, so ARS must not write again " +
		"before the host reboots and that file is removed after it"
}

// runMark is the mark an ARS of boot keeps in its storage root while it runs,
// and leaves there when it is killed.
func runMark(boot, record string) string {
	return `{"boot_id":"` + boot + `","runtime_record":"` + record + `"}`
}

const (
	lostRecordProblem = "ARS did not end in order (" + arsRunMark + " is there), and /" + arsRuntimeRecord + " is gone, so a sync may have " +
		"failed unseen, and ARS must not write again before the host reboots"
	undatedRunMarkProblem = "ARS may not have ended in order, and " + arsRunMark + ", which it leaves then, does not tell in which boot of the " +
		"host that was or where its record of its syncs is, so a sync may have failed unseen, and ARS must not write again before the host " +
		"reboots and that file is removed after it"
	otherRecordProblem = arsRunMark + " says that ARS keeps its record of its syncs in /run/other/ars-sync-state, not in /" + arsRuntimeRecord +
		", so a sync may have failed unseen, and ARS must not write again before storage.runtime_dir in /etc/execution-substrate/ars.json is " +
		"/run/ars and the host reboots"
)

// requireRefused requires check, apply and rollback to refuse for one problem
// and to change nothing.
func (h *agsHost) requireRefused(dir, problem string) {
	h.t.Helper()
	h.mark("calls.log", "")
	before := h.tree()
	report, _, code := h.check()
	if code != 1 {
		h.t.Fatalf("check: exit %d", code)
	}
	requireStrings(h.t, "problems", problemsOf(report), []string{problem})
	if _, stderr, code := h.apply(); code != 1 || !strings.HasSuffix(stderr, " upgrade refused: 1 problem(s); nothing was changed\n") {
		h.t.Fatalf("apply: exit %d\n%s", code, stderr)
	}
	if _, stderr, code := h.rollback(dir); code != 1 || !strings.HasSuffix(stderr, " upgrade refused: "+problem+"; nothing was changed\n") {
		h.t.Fatalf("rollback: exit %d\n%s", code, stderr)
	}
	h.requireCalls()
	requireSameTree(h.t, "check, apply and rollback", before, h.tree())
}

// Check 4 of the change for ES PR #227, RS4-LOST-BEFORE. An ARS that starts
// after a failed sync writes nothing and leaves its new runtime record blank.
// When systemd removed the record with the earlier ARS, only the markers that
// ARS leaves in its storage still tell of the failure.
func TestServiceUpgradeReadsTheMarkersOfAFailedSync(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ars", "ags", "egs"} {
		for place, marker := range map[string]string{"the storage root": arsBlobMarker, "the index's folder": arsIndexMarker} {
			t.Run(service+" and a marker in "+place, func(t *testing.T) {
				t.Parallel()
				h := newHostOf(t, service, buildConfigCheckBeforePathRule(t, service+"configcheck"))
				if service != "ars" {
					h.write("etc/execution-substrate/ars.json", arsBoxConfig(t), 0o640)
				}
				h.put(hostBootID, thisBoot+"\n")
				h.upgrade()
				dir := h.onlyBackup()
				h.put(marker, syncMarker(thisBoot))
				h.requireRefused(dir, markerProblem(marker)+": reboot the host first")
				h.reboot()
				if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
					t.Fatalf("rollback after the reboot: exit %d result %v\n%s", code, report["result"], stderr)
				}
			})
		}
	}
}

// What the refusal over RuntimeDirectoryPreserve=no asks for, followed step by
// step after ARS restarted with a failed sync: only the reboot lets the rollback go on.
func TestARSUpgradeRollbackAfterALostRecordNeedsTheReboot(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	oldConfig := h.read(h.config())
	h.put(hostBootID, thisBoot+"\n")
	h.upgrade()
	dir := h.onlyBackup()
	h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryPreserve=no\n")
	h.put(arsBlobMarker, syncMarker(thisBoot))
	h.put(arsIndexMarker, syncMarker(thisBoot))
	if got := string(h.read(arsRuntimeRecord)); strings.TrimSpace(got) != "" {
		t.Fatalf("the restarted ARS's record is not blank: %q", got)
	}
	refused := func() {
		t.Helper()
		h.mark("calls.log", "")
		if _, stderr, code := h.rollback(dir); code != 1 || !strings.HasSuffix(stderr, " upgrade refused: "+markerProblem(arsBlobMarker)+
			": reboot the host first; nothing was changed\n") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		h.requireCalls()
	}
	refused()
	if err := os.Remove(h.path(arsUpgradeDropInDir + "/30-other.conf")); err != nil {
		t.Fatal(err)
	}
	h.loadDropIns()
	refused()
	h.reboot()
	if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("rollback after the reboot: exit %d result %v\n%s", code, report["result"], stderr)
	}
	h.requireOldARS(oldConfig)
}

// ARS restarts, after a sync that failed, between two reads of its record by
// the rollback. The record is blank then, as after a sync that ended well.
func TestARSUpgradeRollbackSeesAMarkerThatAppearsWhileItRuns(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.put(hostBootID, thisBoot+"\n")
	h.upgrade()
	dir := h.onlyBackup()
	h.write(arsRuntimeRecord, []byte(arsMark("/var/lib/execution-substrate/ars/blobs")), 0o600)
	resume := h.pausedRun("sync-under-way", "rollback", "--backup-dir", dir)
	h.put(arsBlobMarker, syncMarker(thisBoot))
	h.overwriteRecord(strings.Repeat(" ", 4096))
	if out, code := resume(); code != 1 || !strings.Contains(out, " upgrade refused: "+markerProblem(arsBlobMarker)+": reboot the host first; nothing was changed\n") {
		t.Fatalf("rollback: exit %d\n%s", code, out)
	}

	// The same after the first look: the upgrade is about to stop ARS.
	if err := os.Remove(h.path(arsBlobMarker)); err != nil {
		t.Fatal(err)
	}
	h.mark("sync-fails-at-stop", strings.Repeat(" ", 4096))
	resume = h.pausedRun("copies-written", "rollback", "--backup-dir", dir)
	h.put(arsBlobMarker, syncMarker(thisBoot))
	// Where the marker is, the upgrade knows from its first look at ars.json.
	h.write(h.config(), nil, 0o640)
	if out, code := resume(); code != 1 || !strings.Contains(out, `"result": "rolled_back_reboot"`) || !strings.Contains(out, markerProblem(arsBlobMarker)) {
		t.Fatalf("rollback: exit %d\n%s", code, out)
	}
	if !h.there(arsHold) || h.runs("ars") || h.runs("es") {
		t.Fatalf("after the rollback, the hold is there: %v, ARS runs: %v, ES runs: %v", h.there(arsHold), h.runs("ars"), h.runs("es"))
	}
}

// Which markers count: as in ARS, every one unless it and the host both name a
// boot, and not the same one.
func TestServiceUpgradeWhichMarkersCount(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "egsconfigcheck")
	marker := func(data string) func(h *agsHost) { return func(h *agsHost) { h.put(arsIndexMarker, data) } }
	link := func(h *agsHost, target, path string) {
		h.t.Helper()
		if err := os.MkdirAll(filepath.Dir(h.path(path)), 0o755); err != nil {
			h.t.Fatal(err)
		}
		if err := os.Symlink(target, h.path(path)); err != nil {
			h.t.Fatal(err)
		}
	}
	const undated = "undated"
	config := func(old, changed string) func(h *agsHost) {
		return func(h *agsHost) {
			text := string(h.read("etc/execution-substrate/ars.json"))
			if strings.Count(text, old) != 1 {
				h.t.Fatalf("ars.json holds %q %d times", old, strings.Count(text, old))
			}
			h.write("etc/execution-substrate/ars.json", []byte(strings.Replace(text, old, changed, 1)), 0o640)
		}
	}
	const unread = "/etc/execution-substrate/ars.json does not say, as this upgrade reads it, where ARS keeps its blobs and its index " +
		"(storage.root_dir and storage.index_file, each a full path), so a marker of a failed sync there would go unseen: mend that file first"
	const rootDir = `"root_dir": "/var/lib/execution-substrate/ars/blobs"`
	for _, tc := range []struct {
		name    string
		prepare func(h *agsHost)
		want    string // the problem, undated, or "" for none
	}{
		{"no marker", func(h *agsHost) {}, ""},
		{"no marker, and the storage is there", func(h *agsHost) { h.put("/var/lib/execution-substrate/ars/blobs/x", "") }, ""},
		{"a file ARS was still writing", func(h *agsHost) { h.put(arsIndexMarker+"-1698042781", "{") }, ""},
		{"of an earlier boot", marker(syncMarker(earlierBoot)), ""},
		{"of an earlier boot, and a second one of this boot", func(h *agsHost) {
			h.put(arsBlobMarker, syncMarker(earlierBoot))
			h.put(arsIndexMarker, syncMarker(thisBoot))
		}, markerProblem(arsIndexMarker) + ": reboot the host first"},
		{"of this boot, and the run mark of an ARS that was killed after it, with its record gone", func(h *agsHost) {
			h.put(arsIndexMarker, syncMarker(thisBoot))
			h.put(arsRunMark, runMark(thisBoot, "/"+arsRuntimeRecord))
		}, markerProblem(arsIndexMarker) + ": reboot the host first"},
		{"of a sync that failed while an artifact was registered", marker(`{"boot_id":"` + thisBoot + `","failed_registration":"sha256:` + strings.Repeat("0", 64) + `","error":"x"}`),
			markerProblem(arsIndexMarker) + ": reboot the host first"},
		{"empty", marker(""), undated},
		{"of an earlier boot, but its group can write it", func(h *agsHost) {
			h.put(arsIndexMarker, syncMarker(earlierBoot))
			if err := os.Chmod(h.path(arsIndexMarker), 0o620); err != nil {
				h.t.Fatal(err)
			}
		}, undated},
		{"cut short", marker(syncMarker(earlierBoot)[:60]), undated},
		{"not UTF-8", marker("\xff" + syncMarker(earlierBoot)), undated},
		{"a list", marker("[]"), undated},
		{"without a boot", marker(`{"error":"x"}`), undated},
		{"with an empty boot, as on a host that gives none", marker(syncMarker("")), undated},
		{"with a boot that is no boot ID", marker(syncMarker("X" + earlierBoot[1:])), undated},
		{"with a boot ID and more", marker(syncMarker(earlierBoot + "0")), undated},
		{"with a boot that is a number", marker(`{"boot_id":1,"error":"x"}`), undated},
		{"with two boots", marker(`{"boot_id":"` + earlierBoot + `","boot_id":"` + thisBoot + `"}`), undated},
		{"with two boots in two letter cases", marker(`{"boot_id":"` + earlierBoot + `","BOOT_ID":"` + thisBoot + `"}`), undated},
		{"a symbolic link", func(h *agsHost) {
			h.put("etc/elsewhere", syncMarker(earlierBoot))
			link(h, h.path("etc/elsewhere"), arsIndexMarker)
		}, undated},
		{"a symbolic link to nothing", func(h *agsHost) { link(h, "/nowhere", arsIndexMarker) }, undated},
		{"a folder", func(h *agsHost) { h.put(arsIndexMarker+"/x", "") }, undated},
		{"of an earlier boot, on a host that does not name its own", func(h *agsHost) {
			h.put(arsIndexMarker, syncMarker(earlierBoot))
			if err := os.Remove(h.path(hostBootID)); err != nil {
				h.t.Fatal(err)
			}
		}, undated},
		{"of an earlier boot, on a host whose own is no boot ID", func(h *agsHost) {
			h.put(arsIndexMarker, syncMarker(earlierBoot))
			h.put(hostBootID, "unknown\n")
		}, undated},
		{"of an earlier boot, on a host whose own is not text", func(h *agsHost) {
			h.put(arsIndexMarker, syncMarker(earlierBoot))
			h.put(hostBootID, "\xff\n")
		}, undated},
		{"no marker, on a host that does not name its boot", func(h *agsHost) {
			if err := os.Remove(h.path(hostBootID)); err != nil {
				h.t.Fatal(err)
			}
		}, ""},
		{"in a storage root that ars.json writes another way", func(h *agsHost) {
			config(rootDir, `"root_dir": "/var/lib/execution-substrate/ars/gone/..//blobs/"`)(h)
			h.put(arsBlobMarker, syncMarker(thisBoot))
		}, markerProblem(arsBlobMarker) + ": reboot the host first"},
		{"the storage root is a file", func(h *agsHost) { h.put(filepath.Dir(arsBlobMarker), "") }, ""},
		{"no ars.json, so that no ARS starts", func(h *agsHost) {
			h.put(arsIndexMarker, syncMarker(thisBoot))
			if err := os.Remove(h.path("etc/execution-substrate/ars.json")); err != nil {
				h.t.Fatal(err)
			}
		}, ""},
		{"ars.json is not JSON", config(rootDir, rootDir+","), unread},
		{"ars.json is a list", func(h *agsHost) { h.write("etc/execution-substrate/ars.json", []byte("[]"), 0o640) }, unread},
		{"ars.json is a link to nothing", func(h *agsHost) {
			if err := os.Remove(h.path("etc/execution-substrate/ars.json")); err != nil {
				h.t.Fatal(err)
			}
			link(h, "/nowhere", "etc/execution-substrate/ars.json")
		}, unread},
		{"ars.json has no storage", config(`"storage"`, `"storage_"`), unread},
		{"ars.json's storage is a list", func(h *agsHost) {
			h.write("etc/execution-substrate/ars.json", []byte(`{"storage":[]}`), 0o640)
		}, unread},
		{"ars.json has no storage root", config(rootDir+",", ""), unread},
		{"ars.json has no index", config(`"index_file"`, `"index_file_"`), unread},
		{"ars.json names the storage root twice", config(rootDir, rootDir+`, "root_dir": "/elsewhere"`), unread},
		{"ars.json names the storage root in two letter cases", config(rootDir, rootDir+`, "Root_Dir": "/elsewhere"`), unread},
		{"ars.json's storage root is no full path", config(rootDir, `"root_dir": "blobs"`), unread},
		{"ars.json's storage root is no path", config(rootDir, `"root_dir": "/a\u0000b"`), unread},
		{"ars.json's storage root is a number", config(rootDir, `"root_dir": 1`), unread},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHostOf(t, "egs", checker)
			h.write("etc/execution-substrate/ars.json", arsBoxConfig(t), 0o640)
			h.put(hostBootID, thisBoot+"\n")
			h.upgrade()
			dir := h.onlyBackup()
			tc.prepare(h)
			switch tc.want {
			case "":
				if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
					t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
				}
			case undated:
				h.requireRefused(dir, undatedMarkerProblem(arsIndexMarker)+": reboot the host first")
			default:
				h.requireRefused(dir, tc.want)
			}
		})
	}
}

// Check 5 of the change for ES PR #227, RS4-LATE-SETTING. ARS was killed in a
// sync, so it left no marker, and systemd removed its runtime record with it.
// Only its run mark tells, until the reboot.
func TestServiceUpgradeReadsTheRunMarkOfAnARSThatWasKilled(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ars", "ags", "egs"} {
		for name, lose := range map[string]func(h *agsHost){
			"no runtime folder": func(h *agsHost) {
				if err := os.RemoveAll(h.path("run/ars")); err != nil {
					h.t.Fatal(err)
				}
			},
			// The next ARS made it, and stopped its writes.
			"an empty record": func(h *agsHost) { h.put(arsRuntimeRecord, "") },
		} {
			t.Run(service+" and "+name, func(t *testing.T) {
				t.Parallel()
				h := newHostOf(t, service, buildConfigCheckBeforePathRule(t, service+"configcheck"))
				if service != "ars" {
					h.write("etc/execution-substrate/ars.json", arsBoxConfig(t), 0o640)
				}
				h.put(hostBootID, thisBoot+"\n")
				h.upgrade()
				dir := h.onlyBackup()
				h.put(arsRunMark, runMark(thisBoot, "/"+arsRuntimeRecord))
				lose(h)
				h.requireRefused(dir, lostRecordProblem+": reboot the host first")
				h.reboot()
				if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
					t.Fatalf("rollback after the reboot: exit %d result %v\n%s", code, report["result"], stderr)
				}
			})
		}
	}
}

// ARS ends in the rollback's own stop: in order, or killed. Its record goes
// with it both times, and then the rollback is killed too. The next one goes on
// only when ARS ended in order.
func TestARSUpgradeRollbackAfterAKilledARSAndAKilledRollback(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
	for _, killed := range []bool{false, true} {
		t.Run(fmt.Sprintf("ARS killed %v", killed), func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			oldConfig := h.read(h.config())
			h.upgrade()
			dir := h.onlyBackup()
			if killed {
				h.mark("killed-at-stop", "")
			}
			// The setting comes in after the rollback's first look at it.
			_, resume := h.pausedProcess("copies-written", "rollback", "--backup-dir", dir)
			h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryPreserve=no\n")
			h.mark("signal-KILL-at-stop-ars", "")
			if out, code := resume(); code != -1 {
				t.Fatalf("the rollback was not killed: exit %d\n%s", code, out)
			}
			if h.there(arsRuntimeRecord) || h.there(arsRunMark) != killed {
				t.Fatalf("the record is there: %v, the run mark: %v", h.there(arsRuntimeRecord), h.there(arsRunMark))
			}
			if err := os.Remove(h.path(arsUpgradeDropInDir + "/30-other.conf")); err != nil {
				t.Fatal(err)
			}
			h.loadDropIns()
			if killed {
				if _, stderr, code := h.rollback(dir); code != 1 || !strings.HasSuffix(stderr, " upgrade refused: "+lostRecordProblem+
					": reboot the host first; nothing was changed\n") {
					t.Fatalf("rollback: exit %d\n%s", code, stderr)
				}
				h.reboot()
			}
			if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
				t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
			}
			h.requireOldARS(oldConfig)
		})
	}
}

// An ARS that starts while the upgrade looks makes its record first and its
// run mark then. The upgrade looks at them the other way around, so it does not
// take that for a record that is gone.
func TestServiceUpgradeLetsAnARSStartWhileItLooks(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "egsconfigcheck")
	for _, point := range []string{"run-mark-read", "record-read"} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			h := newHostOf(t, "egs", checker)
			h.write("etc/execution-substrate/ars.json", arsBoxConfig(t), 0o640)
			h.put(hostBootID, thisBoot+"\n")
			h.upgrade()
			resume := h.pausedRun(point, "rollback", "--backup-dir", h.onlyBackup())
			h.put(arsRuntimeRecord, strings.Repeat(" ", 4096))
			h.put(arsRunMark, runMark(thisBoot, "/"+arsRuntimeRecord))
			if out, code := resume(); code != 0 || !strings.Contains(out, `"result": "rolled_back"`) {
				t.Fatalf("rollback: exit %d\n%s", code, out)
			}
		})
	}
}

// A host that does not name its boot is upgraded and rolled back like any
// other while ARS's record is there: its run mark names no boot then.
func TestARSUpgradeOnAHostThatNamesNoBoot(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	if err := os.Remove(h.path(hostBootID)); err != nil {
		t.Fatal(err)
	}
	oldConfig := h.read(h.config())
	h.upgrade()
	if mark := string(h.read(arsRunMark)); !strings.Contains(mark, `"boot_id":""`) {
		t.Fatalf("ARS's run mark is %s", mark)
	}
	if report, stderr, code := h.rollback(h.onlyBackup()); code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	h.requireOldARS(oldConfig)
}

// Which run marks count: one of this boot, or of a boot that cannot be told,
// when the record it names is gone or is not the one the upgrade reads; and
// one that ARS may not have written, always.
func TestServiceUpgradeWhichRunMarksCount(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "egsconfigcheck")
	blank := strings.Repeat(" ", 4096)
	const record, other = "/" + arsRuntimeRecord, "/run/other/ars-sync-state"
	for _, tc := range []struct {
		name, mark, record string // record is "-" for none
		mode               os.FileMode
		boot               string
		want               string
	}{
		{"of this boot, and its record is there", runMark(thisBoot, record), blank, 0o600, thisBoot, ""},
		{"of this boot, and its record is gone", runMark(thisBoot, record), "-", 0o600, thisBoot, lostRecordProblem},
		{"of this boot, and its record is empty", runMark(thisBoot, record), "", 0o600, thisBoot, lostRecordProblem},
		{"of this boot, with another record", runMark(thisBoot, other), blank, 0o600, thisBoot, otherRecordProblem},
		{"of this boot, with another record, and none is there", runMark(thisBoot, other), "-", 0o600, thisBoot, otherRecordProblem},
		{"of this boot, without a record", `{"boot_id":"` + thisBoot + `"}`, blank, 0o600, thisBoot, undatedRunMarkProblem},
		{"of this boot, with an empty record", runMark(thisBoot, ""), blank, 0o600, thisBoot, undatedRunMarkProblem},
		{"of this boot, with a record that is no text", `{"boot_id":"` + thisBoot + `","runtime_record":[1]}`, "-", 0o600, thisBoot, undatedRunMarkProblem},
		{"of an earlier boot", runMark(earlierBoot, record), "-", 0o600, thisBoot, ""},
		{"of an earlier boot, with another record", runMark(earlierBoot, other), blank, 0o600, thisBoot, ""},
		{"of an earlier boot, without a record", `{"boot_id":"` + earlierBoot + `"}`, blank, 0o600, thisBoot, undatedRunMarkProblem},
		{"of an earlier boot, but others can write it", runMark(earlierBoot, record), blank, 0o602, thisBoot, undatedRunMarkProblem},
		{"of an earlier boot, but its group can write it", runMark(earlierBoot, record), blank, 0o620, thisBoot, undatedRunMarkProblem},
		{"empty, as a power cut can leave it", "", blank, 0o600, thisBoot, ""},
		{"empty, and there is no record", "", "-", 0o600, thisBoot, ""},
		{"empty, but others can write it", "", "-", 0o602, thisBoot, undatedRunMarkProblem},
		{"a line without a word", "\n", blank, 0o600, thisBoot, undatedRunMarkProblem},
		{"cut short", runMark(thisBoot, record)[:20], blank, 0o600, thisBoot, undatedRunMarkProblem},
		{"without a boot, and its record is there", runMark("", record), blank, 0o600, thisBoot, ""},
		{"without a boot, and its record is gone", runMark("", record), "-", 0o600, thisBoot, undatedRunMarkProblem},
		{"without a boot, with another record", runMark("", other), blank, 0o600, thisBoot, undatedRunMarkProblem},
		{"on a host that names no boot, and its record is there", runMark(thisBoot, record), blank, 0o600, "", ""},
		{"on a host that names no boot, and its record is gone", runMark(thisBoot, record), "-", 0o600, "", undatedRunMarkProblem},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHostOf(t, "egs", checker)
			h.write("etc/execution-substrate/ars.json", arsBoxConfig(t), 0o640)
			h.put(hostBootID, tc.boot+"\n")
			h.upgrade()
			dir := h.onlyBackup()
			h.put(arsRunMark, tc.mark)
			if err := os.Chmod(h.path(arsRunMark), tc.mode); err != nil {
				t.Fatal(err)
			}
			if tc.record != "-" {
				h.put(arsRuntimeRecord, tc.record)
			}
			if tc.want != "" {
				h.requireRefused(dir, tc.want+": reboot the host first")
			} else if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
				t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
			}
		})
	}
}

const serviceUpgradeRunMarkStatWrapper = `
import importlib.util, json, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
with open(sys.argv[2], encoding="utf-8") as handle:
    changes = json.load(handle)
targets = {os.path.abspath(path): change for path, change in changes.items()}
orig_stat, orig_lstat, orig_fstat, orig_open = os.stat, os.lstat, os.fstat, os.open
fd_paths = {}

def target(path):
    if not isinstance(path, (str, bytes, os.PathLike)):
        return None
    try:
        return os.path.abspath(os.fspath(path))
    except Exception:
        return None

def fix(st, change):
    if st is None or not change:
        return st
    values = list(st)
    if "uid" in change:
        values[4] = change["uid"]
    if "gid" in change:
        values[5] = change["gid"]
    if "mode" in change:
        values[0] = (st.st_mode & ~0o7777) | change["mode"]
    return os.stat_result(tuple(values))

def stat(path, *args, **kwargs):
    st = orig_stat(path, *args, **kwargs)
    change = targets.get(target(path))
    return fix(st, change) if change else st

def lstat(path, *args, **kwargs):
    st = orig_lstat(path, *args, **kwargs)
    change = targets.get(target(path))
    return fix(st, change) if change else st

def fstat(fd):
    st = orig_fstat(fd)
    change = targets.get(fd_paths.get(fd))
    return fix(st, change) if change else st

def open_(path, *args, **kwargs):
    fd = orig_open(path, *args, **kwargs)
    fd_paths.pop(fd, None)
    key = target(path)
    if key in targets:
        fd_paths[fd] = key
    return fd

os.stat, os.lstat, os.fstat, os.open = stat, lstat, fstat, open_
sys.exit(upgrade.main(sys.argv[3:]))
`

// runMarkStats maps an absolute host path to the uid, gid or mode to present
// for it to the upgrade.
type runMarkStats = map[string]map[string]int

// runUpgradeRunMarkWithStats runs the upgrade with the stat changes.
func runUpgradeRunMarkWithStats(t *testing.T, h *agsHost, changes runMarkStats, args ...string) (string, string, int) {
	t.Helper()
	spec := filepath.Join(t.TempDir(), "stats.json")
	data, err := json.Marshal(changes)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spec, data, 0o600); err != nil {
		t.Fatal(err)
	}
	base := h.command(args...)
	cmdArgs := []string{"-I", "-B", "-c", serviceUpgradeRunMarkStatWrapper, repoPath(upgradeServicePython), spec}
	cmdArgs = append(cmdArgs, base.Args[4:]...)
	cmd := exec.Command(base.Args[0], cmdArgs...)
	cmd.Dir = base.Dir
	cmd.Env = base.Env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run upgrade with stats: %v", err)
		}
		code = exitErr.ExitCode()
	}
	if len(args) > 0 {
		h.noKey("output of wrapped "+args[0], stdout.String()+stderr.String())
	}
	return stdout.String(), stderr.String(), code
}

// requireRunMarkRefusedWithStats requires check, apply and rollback to refuse
// for one problem with the stat changes, and to change nothing.
func requireRunMarkRefusedWithStats(t *testing.T, h *agsHost, dir string, changes runMarkStats, problem string) {
	t.Helper()
	h.mark("calls.log", "")
	before := h.tree()
	stdout, stderr, code := runUpgradeRunMarkWithStats(t, h, changes, "check", "--payload", h.payload, "--commit", agsUpgradeCommit)
	if code != 1 {
		t.Fatalf("check: exit %d\n%s", code, stderr)
	}
	requireStrings(t, "problems", problemsOf(h.report(stdout, stderr, code)), []string{problem})
	_, stderr, code = runUpgradeRunMarkWithStats(t, h, changes, "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
	if code != 1 || !strings.HasSuffix(stderr, " upgrade refused: 1 problem(s); nothing was changed\n") {
		t.Fatalf("apply: exit %d\n%s", code, stderr)
	}
	_, stderr, code = runUpgradeRunMarkWithStats(t, h, changes, "rollback", "--backup-dir", dir)
	if code != 1 || !strings.HasSuffix(stderr, " upgrade refused: "+problem+"; nothing was changed\n") {
		t.Fatalf("rollback: exit %d\n%s", code, stderr)
	}
	h.requireCalls()
	requireSameTree(t, "check, apply and rollback", before, h.tree())
}

func fileGID(t *testing.T, path string) int {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return int(info.Sys().(*syscall.Stat_t).Gid)
}

func undatedRunMarkProblemFor(reason string) string {
	return "ARS may not have ended in order, and " + arsRunMark + ", which it leaves then, does not tell in which boot of the " +
		"host that was or where its record of its syncs is, because " + reason + ", so a sync may have failed unseen, and ARS must " +
		"not write again before the host reboots and that file is removed after it"
}

const (
	unreadableRunMarkReason = "ARS's user may not read it"
	notTextRunMarkReason    = "its boot_id is not text"
)

// The upgrade reads the run mark as ARS does: a boot_id that is not text is
// not a run mark ARS wrote, and a mark that ARS's user may not read by its
// owner, group, mode or the folders above it stops it, even when the record
// is there.
func TestServiceUpgradeRunMarkReadRules(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "egsconfigcheck")
	blank := strings.Repeat(" ", 4096)
	const (
		record     = "/" + arsRuntimeRecord
		unreadable = unreadableRunMarkReason
		notText    = notTextRunMarkReason
	)
	blobs := "var/lib/execution-substrate/ars/blobs"
	markText := func(bootField string) string {
		return `{"boot_id":` + bootField + `,"runtime_record":"` + record + `"}`
	}
	arsEnv := func(uid, gid int) []string {
		return []string{fmt.Sprintf("SERVICE_UPGRADE_TEST_UID_ARS=%d", uid), fmt.Sprintf("SERVICE_UPGRADE_TEST_GID_ARS=%d", gid)}
	}
	for _, tc := range []struct {
		name    string
		mark    string
		mode    os.FileMode
		prepare func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats)
		want    string
	}{
		{"boot_id is a number", markText("1"), 0o600, nil, undatedRunMarkProblemFor(notText)},
		{"boot_id is true", markText("true"), 0o600, nil, undatedRunMarkProblemFor(notText)},
		{"boot_id is a list", markText("[1]"), 0o600, nil, undatedRunMarkProblemFor(notText)},
		{"boot_id is missing", `{"runtime_record":"` + record + `"}`, 0o600, nil, ""},
		{"ARS user, 0600", runMark(thisBoot, record), 0o600, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, 4101), runMarkStats{markPath: {"uid": 4101, "gid": 4101, "mode": 0o600}}
		}, ""},
		{"ARS user, 0000", runMark(thisBoot, record), 0o600, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, 4101), runMarkStats{markPath: {"uid": 4101, "gid": 4101, "mode": 0o000}}
		}, undatedRunMarkProblemFor(unreadable)},
		{"ARS user, 0000, empty mark", "", 0o600, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, 4101), runMarkStats{markPath: {"uid": 4101, "gid": 4101, "mode": 0o000}}
		}, undatedRunMarkProblemFor(unreadable)},
		{"root, 0600", runMark(thisBoot, record), 0o600, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, fileGID(t, markPath)+1), nil
		}, undatedRunMarkProblemFor(unreadable)},
		{"root, 0640, ARS group", runMark(thisBoot, record), 0o640, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, fileGID(t, markPath)), nil
		}, ""},
		{"root, 0640, another group", runMark(thisBoot, record), 0o640, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, fileGID(t, markPath)+1), nil
		}, undatedRunMarkProblemFor(unreadable)},
		{"root, 0644", runMark(thisBoot, record), 0o644, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, fileGID(t, markPath)+1), nil
		}, ""},
		{"another user, 0600", runMark(thisBoot, record), 0o600, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, 4101), runMarkStats{markPath: {"uid": 4242, "gid": 4242, "mode": 0o600}}
		}, undatedRunMarkProblem},
		{"folder only root can enter", runMark(thisBoot, record), 0o644, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, fileGID(t, markPath)+1), runMarkStats{h.path(blobs): {"mode": 0o700}}
		}, undatedRunMarkProblemFor(unreadable)},
		{"folder with the ARS group", runMark(thisBoot, record), 0o644, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, fileGID(t, markPath)), runMarkStats{h.path(blobs): {"mode": 0o750}}
		}, ""},
		{"folder with another group", runMark(thisBoot, record), 0o644, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, fileGID(t, markPath)+1), runMarkStats{h.path(blobs): {"mode": 0o750}}
		}, undatedRunMarkProblemFor(unreadable)},
		{"folder owned by ARS user", runMark(thisBoot, record), 0o644, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, 4101), runMarkStats{h.path(blobs): {"uid": 4101, "gid": 4101, "mode": 0o700}}
		}, ""},
		{"folder higher up only root can enter", runMark(thisBoot, record), 0o644, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			return arsEnv(4101, fileGID(t, markPath)+1), runMarkStats{h.path("var/lib"): {"mode": 0o700}}
		}, undatedRunMarkProblemFor(unreadable)},
		{"folder above is a symbolic link", runMark(thisBoot, record), 0o600, func(t *testing.T, h *agsHost, markPath string) ([]string, runMarkStats) {
			if err := os.Rename(h.path("var/lib"), h.path("var/lib.real")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("lib.real", h.path("var/lib")); err != nil {
				t.Fatal(err)
			}
			return nil, nil
		}, undatedRunMarkProblemFor(unreadable)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHostOf(t, "egs", checker)
			h.write("etc/execution-substrate/ars.json", arsBoxConfig(t), 0o640)
			h.put(hostBootID, thisBoot+"\n")
			h.upgrade()
			dir := h.onlyBackup()
			h.put(arsRunMark, tc.mark)
			if tc.mode != 0 {
				if err := os.Chmod(h.path(arsRunMark), tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			h.put(arsRuntimeRecord, blank)
			var env []string
			var changes runMarkStats
			if tc.prepare != nil {
				env, changes = tc.prepare(t, h, h.path(arsRunMark))
			}
			h.env = append(h.env, env...)
			if tc.want != "" {
				if len(changes) == 0 {
					h.requireRefused(dir, tc.want+": reboot the host first")
				} else {
					requireRunMarkRefusedWithStats(t, h, dir, changes, tc.want+": reboot the host first")
				}
				return
			}
			var stdout, stderr string
			var code int
			if len(changes) == 0 {
				stdout, stderr, code = h.run("rollback", "--backup-dir", dir)
			} else {
				stdout, stderr, code = runUpgradeRunMarkWithStats(t, h, changes, "rollback", "--backup-dir", dir)
			}
			if code != 0 || h.report(stdout, stderr, code)["result"] != "rolled_back" {
				t.Fatalf("rollback: exit %d\n%s", code, stderr)
			}
		})
	}
}

const serviceUpgradeRunMarkACLScript = `
import importlib.util, json, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
root = sys.argv[2]
etc = os.path.join(root, "etc", "execution-substrate")
os.makedirs(etc, exist_ok=True)
with open(os.path.join(etc, "ars.json"), "w", encoding="utf-8") as handle:
    handle.write('{"storage":{"root_dir":"/storage","index_file":"/index/index.json"}}\n')
boot = os.path.join(root, "proc", "sys", "kernel", "random", "boot_id")
os.makedirs(os.path.dirname(boot), exist_ok=True)
with open(boot, "w", encoding="ascii") as handle:
    handle.write("0b1c2d3e-4f50-4a61-8b72-9c83ad94be05\n")
storage = os.path.join(root, "storage")
os.makedirs(storage, exist_ok=True)
mark = os.path.join(storage, ".ars-running")
with open(mark, "w", encoding="utf-8") as handle:
    handle.write('{"boot_id":"0b1c2d3e-4f50-4a61-8b72-9c83ad94be05","runtime_record":"/run/ars/ars-sync-state"}')
os.chmod(mark, 0o600)
runtime = os.path.join(root, "run", "ars")
os.makedirs(runtime, exist_ok=True)
with open(os.path.join(runtime, "ars-sync-state"), "wb") as handle:
    handle.write(b" " * 4096)
os.chmod(os.path.join(runtime, "ars-sync-state"), 0o600)
scenario = sys.argv[3]
real = upgrade.build_acl_problem
seen = []

def acl(path, st, uid, any_list=False):
    target = mark if scenario == "acl-mark" else storage
    if os.path.abspath(path) == os.path.abspath(target):
        seen.append(any_list)
        return "access list" if any_list else None
    return real(path, st, uid, any_list)

if scenario in ("acl-mark", "acl-folder"):
    upgrade.build_acl_problem = acl
elif scenario == "missing-group":
    def missing_group(name):
        raise upgrade.Refusal("no such group")
    upgrade.group_id = missing_group
elif scenario == "unknown-platform":
    upgrade.sys.platform = "plan9"
elif scenario == "folder-lstat-error":
    real_lstat = os.lstat
    def failing_lstat(path, *args, **kwargs):
        if os.path.abspath(os.fspath(path)) == os.path.abspath(storage):
            raise PermissionError(13, "Permission denied", path)
        return real_lstat(path, *args, **kwargs)
    upgrade.os.lstat = failing_lstat
else:
    raise ValueError(scenario)
print(json.dumps({"failed": upgrade.failed_sync_problems(), "seen": seen}))
`

// What the script cannot prove ARS's user may read, an access control list it
// sees or cannot see, a missing group, another system or a failed look at a
// folder, counts as unreadable, so the run mark is refused.
func TestServiceUpgradeRunMarkReadUnknownsAreUnreadable(t *testing.T) {
	t.Parallel()
	const want = "ARS may not have ended in order, and /storage/.ars-running, which it leaves then, does not tell in which boot of the " +
		"host that was or where its record of its syncs is, because ARS's user may not read it, so a sync may have failed unseen, and " +
		"ARS must not write again before the host reboots and that file is removed after it: reboot the host first"
	for _, scenario := range []string{"acl-mark", "acl-folder", "missing-group", "unknown-platform", "folder-lstat-error"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command("python3", "-I", "-B", "-c", serviceUpgradeRunMarkACLScript,
				repoPath(upgradeServicePython), t.TempDir(), scenario)
			cmd.Dir = t.TempDir()
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("failed_sync_problems: %v\n%s", err, out)
			}
			var got struct {
				Failed []string
				Seen   []bool
			}
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("failed_sync_problems output %q: %v", out, err)
			}
			requireStrings(t, "failed_sync_problems", got.Failed, []string{want})
			if scenario == "acl-mark" || scenario == "acl-folder" {
				if len(got.Seen) == 0 || !got.Seen[0] {
					t.Fatalf("failed_sync_problems looked for any access control list: %v", got.Seen)
				}
			}
		})
	}
}

// Since ES PR #221 ARS does not go by a file in its storage that another
// account owns. Only root can make one.
func TestServiceUpgradeDoesNotGoByAnotherAccountsMarksAsRoot(t *testing.T) {
	t.Parallel()
	if os.Geteuid() != 0 {
		t.Skip("only root can give a file to another account")
	}
	// The CI step that runs this test as root has no go command.
	checker := filepath.Join(t.TempDir(), "egsconfigcheck")
	if err := os.WriteFile(checker, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, data string
		owner      int
		group      int
		mode       os.FileMode
		arsGID     string
		want       string
	}{
		{arsBlobMarker, syncMarker(earlierBoot), 4242, -1, 0, "", undatedMarkerProblem(arsBlobMarker)},
		{arsBlobMarker, syncMarker(earlierBoot), 4101, -1, 0, "", ""},
		{arsBlobMarker, syncMarker(earlierBoot), 0, -1, 0, "", ""},
		{arsRunMark, runMark(earlierBoot, "/"+arsRuntimeRecord), 4242, -1, 0, "", undatedRunMarkProblem},
		{arsRunMark, runMark(earlierBoot, "/"+arsRuntimeRecord), 4101, 4101, 0o600, "4101", ""},
		{arsRunMark, runMark(earlierBoot, "/"+arsRuntimeRecord), 0, 4101, 0o600, "4101", undatedRunMarkProblemFor(unreadableRunMarkReason)},
		{arsRunMark, runMark(earlierBoot, "/"+arsRuntimeRecord), 0, 4101, 0o640, "4101", ""},
		{arsRunMark, runMark(earlierBoot, "/"+arsRuntimeRecord), 0, 4102, 0o640, "4101", undatedRunMarkProblemFor(unreadableRunMarkReason)},
		{arsRunMark, runMark(earlierBoot, "/"+arsRuntimeRecord), 0, 4102, 0o644, "4101", ""},
		{arsRunMark, runMark(earlierBoot, "/"+arsRuntimeRecord), 4101, 4101, 0o000, "4101", undatedRunMarkProblemFor(unreadableRunMarkReason)},
	} {
		t.Run(fmt.Sprintf("%s of user %d group %d mode %04o", filepath.Base(tc.path), tc.owner, tc.group, tc.mode), func(t *testing.T) {
			t.Parallel()
			h := newHostOf(t, "egs", checker)
			h.env = append(h.env, "SERVICE_UPGRADE_TEST_UID_ARS=4101")
			if tc.arsGID != "" {
				h.env = append(h.env, "SERVICE_UPGRADE_TEST_GID_ARS="+tc.arsGID)
			}
			h.write("etc/execution-substrate/ars.json", arsBoxConfig(t), 0o640)
			h.put(hostBootID, thisBoot+"\n")
			h.upgrade()
			dir := h.onlyBackup()
			h.put(tc.path, tc.data)
			if err := os.Chown(h.path(tc.path), tc.owner, tc.group); err != nil {
				t.Fatal(err)
			}
			// The rows that name ARS's group set the mode too, also mode 0.
			if tc.arsGID != "" {
				if err := os.Chmod(h.path(tc.path), tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			if tc.want != "" {
				h.requireRefused(dir, tc.want+": reboot the host first")
			} else if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
				t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
			}
		})
	}
}

// The upgrade looks for the markers, the run mark, the record and the host's boot where ARS
// keeps them, and dates a marker by ARS's rule.
func TestServiceUpgradeKnowsHowARSRecordsAFailedSync(t *testing.T) {
	t.Parallel()
	upgrade := mustRead(t, repoPath("scripts/internal/remote_alpha_upgrade_service.py"))
	durable := mustRead(t, repoPath("ars/store/durable.go"))
	value := func(text, pattern string) string {
		t.Helper()
		found := regexp.MustCompile(`(?m)`+pattern).FindAllStringSubmatch(text, -1)
		if len(found) == 0 {
			t.Fatalf("nothing matches %q", pattern)
		}
		for _, other := range found {
			if other[1] != found[0][1] {
				t.Fatalf("%q matches %q and %q", pattern, found[0][1], other[1])
			}
		}
		return found[0][1]
	}
	for _, same := range []struct{ upgrade, durable string }{
		{`^RUNTIME_RECORD = "(.*)"$`, `^\s*(?:const )?runtimeRecordName\s*= "(.*)"$`},
		{`^FAILED_SYNC_MARKER = "(.*)"$`, `^const syncFailureMarkerName = "(.*)"$`},
		{`^BOOT_ID_PATH = "(.*)"$`, `^var bootIDPath = "(.*)"$`},
		{`^SYNC_UNDER_WAY = "(.*)"$`, "^\\s*SyncUnderWay\\s+string `json:\"([a-z_]+),omitempty\"`$"},
		{`^RUN_MARK = "(.*)"$`, `^\s*(?:const )?runMarkName\s*= "(.*)"$`},
		{`^RUN_MARK_RECORD = "(.*)"$`, "^\\s*\\w+\\s+string `json:\"(runtime_record)\"`$"},
		{`^    left_in = content\.get\("(.*)"\)$`, "^\\s*BootID\\s+string `json:\"([a-z_]+)\"`$"},
	} {
		if got, want := value(upgrade, same.upgrade), value(durable, same.durable); got != want {
			t.Errorf("the upgrade has %q where ARS has %q", got, want)
		}
	}
	upgradeID := regexp.MustCompile("^(?:" + value(upgrade, `^BOOT_ID = re\.compile\(r"(.*)"\)$`) + ")$")
	arsID := regexp.MustCompile(value(durable, "^var bootIDPattern = regexp\\.MustCompile\\(`(.*)`\\)$"))
	for _, id := range []string{thisBoot, earlierBoot, strings.ToUpper(thisBoot), thisBoot[1:], thisBoot + "0", strings.ReplaceAll(thisBoot, "-", ""), "g" + thisBoot[1:], ""} {
		if upgradeID.MatchString(id) != arsID.MatchString(id) {
			t.Errorf("the upgrade and ARS do not agree whether %q is a boot ID", id)
		}
	}
	// ARS's configuration names the two folders by these keys.
	for _, key := range []string{"root_dir", "index_file"} {
		if !strings.Contains(mustRead(t, repoPath("ars/config/config.go")), "`json:\""+key+"\"`") {
			t.Errorf("ARS's configuration has no %s", key)
		}
	}
	var example struct {
		Storage map[string]string `json:"storage"`
	}
	if err := json.Unmarshal([]byte(mustRead(t, repoPath(".examples/config/ars.json"))), &example); err != nil {
		t.Fatal(err)
	}
	if example.Storage["root_dir"] == "" || example.Storage["index_file"] == "" {
		t.Error("the example ars.json does not name both")
	}
}
