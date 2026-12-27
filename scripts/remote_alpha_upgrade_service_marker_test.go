package scripts_test

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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

// runMarkWithID is the run mark of this ARS version, with the run ID it
// writes into its runtime record too.
func runMarkWithID(boot, record, id string) string {
	return `{"id":"` + id + `","boot_id":"` + boot + `","runtime_record":"` + record + `"}`
}

// cleanRecord is the clean runtime record of this ARS version, padded to its
// 4096 bytes.
func cleanRecord(id, boot string) string {
	return fmt.Sprintf("%-4096s", `{"id":"`+id+`","boot_id":"`+boot+`"}`)
}

// otherRunIDProblem is the upgrade's refusal of a run mark whose run ID its
// record does not carry.
func otherRunIDProblem(id string) string {
	return "ARS did not end in order (" + arsRunMark + " is there), and /" + arsRuntimeRecord + " does not carry the run ID " + arsRunMark +
		" names (" + id + "), so a sync may have failed unseen, and ARS must not write again before the host reboots"
}

// invalidRunIDProblem is the upgrade's refusal of a run mark whose run ID is
// not hexadecimal text of 16 bytes.
func invalidRunIDProblem() string {
	return "ARS may not have ended in order, and " + arsRunMark + ", which it leaves then, is not a run mark ARS wrote, so ARS must " +
		"not write again before the host reboots and that file is removed after it"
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
				h := newHostOf(t, service, buildConfigCheck(t, service+"configcheck"))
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
	h := newARSHost(t, buildConfigCheck(t, "arsconfigcheck"))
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
	h := newARSHost(t, buildConfigCheck(t, "arsconfigcheck"))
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
	checker := buildConfigCheck(t, "egsconfigcheck")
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
				h := newHostOf(t, service, buildConfigCheck(t, service+"configcheck"))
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
	checker := buildConfigCheck(t, "arsconfigcheck")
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
	checker := buildConfigCheck(t, "egsconfigcheck")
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
	h := newARSHost(t, buildConfigCheck(t, "arsconfigcheck"))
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
	checker := buildConfigCheck(t, "egsconfigcheck")
	blank := strings.Repeat(" ", 4096)
	const record, other = "/" + arsRuntimeRecord, "/run/other/ars-sync-state"
	const runA, runB = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	failedWithID := fmt.Sprintf("%-4096s", `{"id":"`+runA+`","boot_id":"`+thisBoot+`","error":"sync /x: input/output error"}`)
	for _, tc := range []struct {
		name, mark, record string // record is "-" for none
		mode               os.FileMode
		boot               string
		want               string
	}{
		{"of this boot, and its record is there", runMark(thisBoot, record), blank, 0o600, thisBoot, ""},
		{"with its own run ID in the record", runMarkWithID(thisBoot, record, runA), cleanRecord(runA, thisBoot), 0o600, thisBoot, ""},
		{"with another run ID in the record", runMarkWithID(thisBoot, record, runA), cleanRecord(runB, thisBoot), 0o600, thisBoot, otherRunIDProblem(runA)},
		{"with an earlier version's blank record and its run ID", runMarkWithID(thisBoot, record, runA), blank, 0o600, thisBoot, otherRunIDProblem(runA)},
		{"with an earlier version's failed record and its run ID", runMarkWithID(thisBoot, record, runA),
			fmt.Sprintf("%-4096s", `{"boot_id":"`+thisBoot+`","error":"sync x: input/output error"}`), 0o600, thisBoot, otherRunIDProblem(runA)},
		{"with another record, its run ID and a local failed record", runMarkWithID(thisBoot, other, runA), failedWithID, 0o600, thisBoot, otherRecordProblem},
		{"with a clean record with its failed registration", runMarkWithID(thisBoot, record, runA),
			fmt.Sprintf("%-4096s", `{"id":"`+runA+`","boot_id":"`+thisBoot+`","failed_registration":"sha256:`+strings.Repeat("0", 64)+`"}`), 0o600, thisBoot,
			"ARS recorded a failed sync in /run/ars/ars-sync-state and must not write again before the host reboots"},
		{"with a record whose run ID is a number", runMarkWithID(thisBoot, record, runA),
			fmt.Sprintf("%-4096s", `{"id":123,"boot_id":"`+thisBoot+`"}`), 0o600, thisBoot, otherRunIDProblem(runA)},
		{"with a run ID that is a number", `{"id":123,"boot_id":"` + thisBoot + `","runtime_record":"` + record + `"}`, blank, 0o600, thisBoot,
			invalidRunIDProblem()},
		{"with a record that is a list and its run ID", runMarkWithID(thisBoot, record, runA),
			fmt.Sprintf("%-4096s", "[]"), 0o600, thisBoot, otherRunIDProblem(runA)},
		{"with its run ID and its failed record", runMarkWithID(thisBoot, record, runA), failedWithID, 0o600, thisBoot,
			"ARS recorded a failed sync in /run/ars/ars-sync-state and must not write again before the host reboots"},
		{"with its run ID and another record", runMarkWithID(thisBoot, other, runA), blank, 0o600, thisBoot, otherRecordProblem},
		{"with a run ID of another form", runMarkWithID(thisBoot, record, "not-hex"), blank, 0o600, thisBoot, invalidRunIDProblem()},
		{"with a run ID of another form and a failed record", runMarkWithID(thisBoot, record, "not-hex"), failedWithID, 0o600, thisBoot,
			"ARS recorded a failed sync in /run/ars/ars-sync-state and must not write again before the host reboots"},
		{"an earlier boot's mark with its run ID and another failed record", runMarkWithID(earlierBoot, record, runA),
			fmt.Sprintf("%-4096s", `{"id":"`+runB+`","boot_id":"`+thisBoot+`","error":"sync x: input/output error"}`), 0o600, thisBoot,
			"ARS recorded a failed sync in /run/ars/ars-sync-state and must not write again before the host reboots"},
		{"with an empty run ID, as an earlier mark", runMarkWithID(thisBoot, record, ""), blank, 0o600, thisBoot, ""},
		{"with no record and its run ID", runMarkWithID(thisBoot, record, runA), "-", 0o600, thisBoot, lostRecordProblem},
		{"with an empty record and its run ID", runMarkWithID(thisBoot, record, runA), "", 0o600, thisBoot, lostRecordProblem},
		{"an earlier mark with a record carrying a run ID", runMark(thisBoot, record), cleanRecord(runA, thisBoot), 0o600, thisBoot, ""},
		{"an earlier mark with a failed record carrying a run ID", runMark(thisBoot, record), failedWithID, 0o600, thisBoot,
			"ARS recorded a failed sync in /run/ars/ars-sync-state and must not write again before the host reboots"},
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
		want       string
	}{
		{arsBlobMarker, syncMarker(earlierBoot), 4242, undatedMarkerProblem(arsBlobMarker)},
		{arsBlobMarker, syncMarker(earlierBoot), 4101, ""},
		{arsBlobMarker, syncMarker(earlierBoot), 0, ""},
		{arsRunMark, runMark(earlierBoot, "/"+arsRuntimeRecord), 4242, undatedRunMarkProblem},
		{arsRunMark, runMark(earlierBoot, "/"+arsRuntimeRecord), 4101, ""},
	} {
		t.Run(fmt.Sprintf("%s of user %d", filepath.Base(tc.path), tc.owner), func(t *testing.T) {
			t.Parallel()
			h := newHostOf(t, "egs", checker)
			h.env = append(h.env, "SERVICE_UPGRADE_TEST_UID_ARS=4101")
			h.write("etc/execution-substrate/ars.json", arsBoxConfig(t), 0o640)
			h.put(hostBootID, thisBoot+"\n")
			h.upgrade()
			dir := h.onlyBackup()
			h.put(tc.path, tc.data)
			if err := os.Chown(h.path(tc.path), tc.owner, -1); err != nil {
				t.Fatal(err)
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
		{`^RUN_ID = "(.*)"$`, "^\\s*ID\\s+string `json:\"([a-z_]+),omitempty\"`$"},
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
