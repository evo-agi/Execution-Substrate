package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// interruptedSyncChild names the kill point a child process runs, and
// interruptedSyncLayout the directory it keeps its files in.
const (
	interruptedSyncChild  = "ARS_STORE_INTERRUPTED_SYNC_CHILD"
	interruptedSyncLayout = "ARS_STORE_INTERRUPTED_SYNC_LAYOUT"
)

// killPoint is one moment of a write at which an ARS process is killed, and
// what the next one must find.
type killPoint struct {
	// arm makes the child call kill at that moment of the write.
	arm func(kill func())
	// blob makes the child write a blob; otherwise it writes an index that
	// adds registrationA. idle kills it once the write returned.
	blob, idle bool
	// want is what the next ARS process in the same boot starts with:
	// "interrupted", "failed" or "writes".
	want string
	// wantPath is what the refusal names as the sync under way: "new file",
	// "directory", or "" for none, as when the record was cut short.
	wantPath string
	// renamed says that the write had put its new file into place.
	renamed bool
}

// killInSync kills the process in the sync of a file or of a directory.
func killInSync(ofDirectory bool) func(kill func()) {
	return func(kill func()) {
		original := syncFile
		syncFile = func(f *os.File) error {
			if info, err := f.Stat(); err == nil && info.IsDir() == ofDirectory {
				kill()
			}
			return original(f)
		}
	}
}

// failDirectorySync makes the sync of a directory fail, as the kernel reports
// a failure: once, to this process only.
func failDirectorySync() {
	original := syncFile
	syncFile = func(f *os.File) error {
		if info, err := f.Stat(); err == nil && info.IsDir() {
			return errors.New("synthetic sync failure")
		}
		return original(f)
	}
}

// onRecordWrite calls act instead of the n-th write of the runtime record
// (from 1) that matches.
func onRecordWrite(n int, matches func(page []byte) bool, act func(write func([]byte), page []byte)) {
	overwrite := overwriteRuntimeRecord
	overwriteRuntimeRecord = func(record *os.File, page []byte) (int, error) {
		if matches(page) {
			if n--; n == 0 {
				act(func(part []byte) { _, _ = overwrite(record, part) }, page)
			}
		}
		return overwrite(record, page)
	}
}

func isMark(page []byte) bool { return bytes.Contains(page, []byte(`"sync_under_way":`)) }

func isBlank(page []byte) bool {
	if bytes.Equal(page, blankRuntimeRecord()) {
		return true
	}
	var marker syncFailureMarker
	return json.Unmarshal(page, &marker) == nil && marker.clean()
}

func isFailure(page []byte) bool { return !isMark(page) && !isBlank(page) }

var killPoints = map[string]killPoint{
	"before the mark of the first sync": {want: "writes", arm: func(kill func()) {
		onRecordWrite(1, isMark, func(func([]byte), []byte) { kill() })
	}},
	"after the mark, before the sync": {want: "interrupted", wantPath: "new file", arm: func(kill func()) {
		onRecordWrite(1, isMark, func(write func([]byte), page []byte) { write(page); kill() })
	}},
	"while the new index syncs": {want: "interrupted", wantPath: "new file", arm: killInSync(false)},
	"after the new index synced, before the rename": {want: "writes", arm: func(kill func()) {
		onRecordWrite(1, isBlank, func(write func([]byte), page []byte) { write(page); kill() })
	}},
	"while the index directory syncs": {want: "interrupted", wantPath: "directory", renamed: true, arm: killInSync(true)},
	"after the sync of the index directory failed, before the failure is recorded": {want: "interrupted", wantPath: "directory", renamed: true, arm: func(kill func()) {
		failDirectorySync()
		onRecordWrite(1, isFailure, func(func([]byte), []byte) { kill() })
	}},
	"while the failure is being recorded": {want: "interrupted", renamed: true, arm: func(kill func()) {
		failDirectorySync()
		onRecordWrite(1, isFailure, func(write func([]byte), page []byte) {
			write(page[:bytes.Index(page, []byte("synthetic"))+len("synth")])
			kill()
		})
	}},
	"after the failure is in the runtime record, before any marker": {want: "failed", renamed: true, arm: func(kill func()) {
		failDirectorySync()
		writeMarkerFile = func(string, []byte) error { kill(); return nil }
	}},
	"after the last sync succeeded, before its mark is cleared": {want: "interrupted", wantPath: "directory", renamed: true, arm: func(kill func()) {
		onRecordWrite(2, isBlank, func(func([]byte), []byte) { kill() })
	}},
	"after the last mark is cleared, before the write returns": {want: "writes", renamed: true, arm: func(kill func()) {
		onRecordWrite(2, isBlank, func(write func([]byte), page []byte) { write(page); kill() })
	}},
	"after the write returned":             {want: "writes", renamed: true, idle: true},
	"while a new blob syncs":               {blob: true, want: "interrupted", wantPath: "new file", arm: killInSync(false)},
	"while the directory of a blob syncs":  {blob: true, want: "interrupted", wantPath: "directory", renamed: true, arm: killInSync(true)},
	"after a write of a blob had returned": {blob: true, want: "writes", renamed: true, idle: true},
}

// The kernel may report a failed sync once, to the process that asked for
// it. When that process is killed before it recorded the failure, or while
// the sync still ran, nobody can learn any more whether the sync failed. The
// mark that ARS writes before each sync tells the next ARS process in the
// same boot that this may have happened: it starts with its writes stopped,
// names the sync, and withholds the registration that was being written,
// which the index on disk may hold and which ARS never answered with success.
// A process killed at any other moment leaves nothing: every sync it had
// started had succeeded. A reboot clears the stop.
//
// The child process is a real one that kills itself with SIGKILL, so what
// the parent finds is what the killed process had written, no more.
func TestAKilledARSStopsTheNextOneOnlyWhenASyncMayHaveFailed(t *testing.T) {
	if name := os.Getenv(interruptedSyncChild); name != "" {
		runARSUntilKilled(t, os.Getenv(interruptedSyncLayout), killPoints[name])
		return
	}
	for name, point := range killPoints {
		t.Run(name, func(t *testing.T) {
			runtimeDir, storageRoot, indexDir := killARS(t, name)
			indexPath := filepath.Join(indexDir, "index.json")
			written := indexPath
			if point.blob {
				written = filepath.Join(storageRoot, "blob")
			}
			if renamed := readOrAbsent(t, written) == "new content\n"; renamed != point.renamed {
				t.Fatalf("the killed ARS had put its new file into place: %v, want %v", renamed, point.renamed)
			}

			useBootID(t, bootA)
			clearSyncFailure(t)
			// What stopped the writes stays recorded, so each later ARS in the
			// same boot is stopped as the first one is.
			for start := 1; start <= 2; start++ {
				mark, _ := readRuntimeRecordWhateverItHolds(t, runtimeDir)
				logged := captureLog(t)
				if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
					t.Fatal(err)
				}
				refusal := SyncFailure()
				if point.want == "writes" {
					if refusal != nil || logged.String() != "" || len(WithheldRegistrations()) != 0 {
						t.Fatalf("start %d: SyncFailure() = %v, log %q, withheld %v, want writes", start, refusal, logged.String(), WithheldRegistrations())
					}
					if _, found := readRuntimeRecord(t, runtimeDir); found {
						t.Fatalf("start %d: the runtime record holds something", start)
					}
					continue
				}
				wantWithheld := []string{registrationA}
				if point.blob {
					wantWithheld = nil
				}
				of := ""
				switch point.wantPath {
				case "new file":
					if filepath.Dir(mark.SyncUnderWay) != filepath.Dir(written) || !strings.HasPrefix(filepath.Base(mark.SyncUnderWay), ".write-test-") {
						t.Fatalf("start %d: mark = %+v, want the new file beside %s", start, mark, written)
					}
					of = " (" + mark.SyncUnderWay + ")"
				case "directory":
					of = " (" + filepath.Dir(written) + ")"
				}
				want := "ARS stopped writing: an earlier ARS process in this boot ended while a sync of its storage was under way" + of + ", so ARS cannot tell whether that sync failed; reboot the host, then restart ARS"
				if point.want == "failed" {
					want = "ARS stopped writing after a sync of its storage failed (recorded by an earlier ARS process since the host started: synthetic sync failure); reboot the host, then restart ARS"
				}
				var interrupted EarlierSyncInterruptedError
				if refusal == nil || refusal.Error() != want || errors.As(refusal, &interrupted) != (point.want == "interrupted") {
					t.Fatalf("start %d: SyncFailure() = %#v, want %q", start, refusal, want)
				}
				if logged.String() != want+"\n" {
					t.Fatalf("start %d: log = %q, want the one line %q", start, logged.String(), want)
				}
				if got := WithheldRegistrations(); !reflect.DeepEqual(got, wantWithheld) && len(got)+len(wantWithheld) != 0 {
					t.Fatalf("start %d: withheld %v, want %v", start, got, wantWithheld)
				}
				if err := WriteFileAtomically(filepath.Join(storageRoot, "later"), []byte("later\n"), ".write-test-", storageRoot); err == nil || err.Error() != want {
					t.Fatalf("start %d: write = %v, want it refused with %q", start, err, want)
				}
			}

			useBootID(t, bootB)
			if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
				t.Fatal(err)
			}
			if err := SyncFailure(); err != nil || len(WithheldRegistrations()) != 0 {
				t.Fatalf("after a reboot: SyncFailure() = %v, withheld %v, want writes", err, WithheldRegistrations())
			}
			if _, found := readRuntimeRecord(t, runtimeDir); found {
				t.Fatal("after a reboot the runtime record still holds what the killed ARS left")
			}
			if err := WriteFileAtomically(filepath.Join(storageRoot, "later"), []byte("later\n"), ".write-test-", storageRoot); err != nil {
				t.Fatalf("write after a reboot: %v", err)
			}
		})
	}
}

// killARS starts an ARS process in new directories, with an index, and has it
// killed at the kill point called name.
func killARS(t *testing.T, name string) (runtimeDir, storageRoot, indexDir string) {
	t.Helper()
	layout := t.TempDir()
	runtimeDir, storageRoot, indexDir = killedARSLayout(layout)
	for _, dir := range []string{runtimeDir, storageRoot, indexDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(indexDir, "index.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(os.Args[0], "-test.run=^TestAKilledARSStopsTheNextOneOnlyWhenASyncMayHaveFailed$", "-test.count=1", "-test.v")
	command.Dir = layout
	// The child cannot remove its temporary files, so they go with the
	// layout.
	command.Env = append(os.Environ(), interruptedSyncChild+"="+name, interruptedSyncLayout+"="+layout, "TMPDIR="+layout)
	output, err := command.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("the child was not killed at its kill point: %v\n%s", err, output)
	}
	return runtimeDir, storageRoot, indexDir
}

// killedARSLayout is where the killed ARS and the next one keep their files.
func killedARSLayout(dir string) (runtimeDir, storageRoot, indexDir string) {
	return filepath.Join(dir, "runtime"), filepath.Join(dir, "storage"), filepath.Join(dir, "index")
}

// runARSUntilKilled is the child: an ARS process that starts in the layout
// at dir, writes, and is killed at point.
func runARSUntilKilled(t *testing.T, dir string, point killPoint) {
	var err error
	useBootID(t, bootA)
	runtimeDir, storageRoot, indexDir := killedARSLayout(dir)
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	kill := func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {}
	}
	if !point.idle {
		point.arm(kill)
	}
	if point.blob {
		err = WriteFileAtomically(filepath.Join(storageRoot, "blob"), []byte("new content\n"), ".write-test-", storageRoot)
	} else {
		err = WriteIndexAtomically(filepath.Join(indexDir, "index.json"), []byte("new content\n"), ".write-test-", indexDir, registrationA)
	}
	if point.idle && err == nil {
		kill()
	}
	t.Fatalf("the write returned %v without reaching the kill point", err)
}

// readRuntimeRecordWhateverItHolds is readRuntimeRecord for a record that may
// be cut short: then it returns an empty marker and false.
func readRuntimeRecordWhateverItHolds(t *testing.T, dir string) (marker syncFailureMarker, whole bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, runtimeRecordName))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &marker); err != nil {
		return syncFailureMarker{}, false
	}
	return marker, true
}

// Every sync runs under a mark of its own: the runtime record names the host's
// boot, what is being synced and, during an index write, the registration it
// adds, from before the sync starts, and is empty again before the write
// returns. A blob that is written while an index write is under way carries
// that write's registration in its marks too, since a failure would. The boot
// ID is the one ARS read at startup: reading it again could fail, and a
// reboot would not clear a mark or a failure without it.
func TestEverySyncIsMarkedWhileItRuns(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot, indexDir := indexWriteLayout(t)
	shard := filepath.Join(storageRoot, "sha256")
	if err := os.Mkdir(shard, 0o700); err != nil {
		t.Fatal(err)
	}
	var marks []syncFailureMarker
	syncs := recordSyncs(t, filepath.Join(storageRoot, "watched"), nil)
	recorded := syncFile
	syncFile = func(f *os.File) error {
		mark, found := readRuntimeRecord(t, runtimeDir)
		if !found {
			t.Errorf("%s is synced without a mark", f.Name())
		}
		marks = append(marks, mark)
		return recorded(f)
	}
	if err := startARS(runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	useBootID(t, "")
	writeBlob := func() error {
		return WriteFileAtomically(filepath.Join(shard, "blob"), []byte("blob\n"), ".ars-upload-", storageRoot)
	}
	for name, c := range map[string]struct {
		write        func() error
		registration string
		syncs        int
	}{
		"blob": {writeBlob, "", 3},
		"index with a registration": {func() error {
			return WriteIndexAtomically(filepath.Join(indexDir, "index.json"), []byte("{}\n"), ".artifact-index-", indexDir, registrationA)
		}, registrationA, 2},
		"index at startup": {func() error {
			return WriteIndexAtomically(filepath.Join(indexDir, "index.json"), []byte("{}\n"), ".artifact-index-", indexDir, "")
		}, "", 2},
		"blob while a registration is under way": {func() error {
			setPendingRegistration(registrationB)
			defer setPendingRegistration("")
			return writeBlob()
		}, registrationB, 3},
	} {
		marks, *syncs = nil, nil
		if err := c.write(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, found := readRuntimeRecord(t, runtimeDir); found {
			t.Fatalf("%s: a mark is left after the write returned", name)
		}
		if len(marks) != c.syncs {
			t.Fatalf("%s: marks = %+v, want %d", name, marks, c.syncs)
		}
		for i, mark := range marks {
			want := syncFailureMarker{ID: recordRunID, BootID: bootA, SyncUnderWay: (*syncs)[i].name, FailedRegistration: c.registration}
			if mark != want {
				t.Fatalf("%s: mark of sync %d = %+v, want %+v", name, i+1, mark, want)
			}
		}
	}
}

// ARS starts no sync that it cannot mark, and does not report one whose mark
// it cannot clear: either way a later process could not trust the runtime
// record. Both count as a failed sync: the write fails, later ones are
// refused, and the records name the failure and the registration under way.
func TestASyncWhoseMarkCannotBeWrittenOrClearedStopsWrites(t *testing.T) {
	for name, c := range map[string]struct {
		// The nth write of the runtime record that fails chooses fails.
		fails     func(page []byte) bool
		nth       int
		wantSyncs int
		wantStart string
	}{
		"mark of the first sync":  {isMark, 1, 0, "cannot mark the sync of "},
		"clear of the first sync": {isBlank, 1, 1, "cannot clear the mark of the sync of "},
		"mark of the last sync":   {isMark, 2, 1, "cannot mark the sync of "},
		"clear of the last sync":  {isBlank, 2, 2, "cannot clear the mark of the sync of "},
	} {
		t.Run(name, func(t *testing.T) {
			useBootID(t, bootA)
			runtimeDir, storageRoot, indexDir := indexWriteLayout(t)
			indexPath := filepath.Join(indexDir, "index.json")
			syncs := recordSyncs(t, indexPath, nil)
			logged := captureLog(t)
			if err := startARS(runtimeDir, storageRoot, indexDir); err != nil {
				t.Fatal(err)
			}
			overwrite := overwriteRuntimeRecord
			t.Cleanup(func() { overwriteRuntimeRecord = overwrite })
			seen := 0
			overwriteRuntimeRecord = func(record *os.File, page []byte) (int, error) {
				if c.fails(page) {
					if seen++; seen == c.nth {
						return 0, errors.New("synthetic record failure")
					}
				}
				return overwrite(record, page)
			}
			// The first sync is that of the new index, the last one that of
			// its directory, after the rename.
			wantName, wantIndex := filepath.Join(indexDir, ".artifact-index-"), "{}\n"
			if c.nth == 2 {
				wantName, wantIndex = indexDir+" ", "{\"new\": true}\n"
			}
			err := WriteIndexAtomically(indexPath, []byte("{\"new\": true}\n"), ".artifact-index-", indexDir, registrationA)
			recordPath := filepath.Join(runtimeDir, runtimeRecordName)
			if err == nil || !strings.Contains(err.Error(), c.wantStart+wantName) || !strings.HasSuffix(err.Error(), " in "+recordPath+": synthetic record failure") {
				t.Fatalf("write = %v, want it to fail with %q and name the file and %s", err, c.wantStart, recordPath)
			}
			if len(*syncs) != c.wantSyncs {
				t.Fatalf("syncs = %+v, want %d", *syncs, c.wantSyncs)
			}
			if got := readOrAbsent(t, indexPath); got != wantIndex {
				t.Fatalf("index = %q, want %q", got, wantIndex)
			}
			var refusal EarlierSyncFailedError
			if !errors.As(SyncFailure(), &refusal) || !strings.HasPrefix(refusal.Err.Error(), c.wantStart) {
				t.Fatalf("SyncFailure() = %v, want %q", SyncFailure(), c.wantStart)
			}
			if logged.String() != refusal.Error()+"\n" {
				t.Fatalf("log = %q, want only %q", logged.String(), refusal.Error())
			}
			requireFailedRegistration(t, registrationA, runtimeDir, storageRoot, indexDir)
			overwriteRuntimeRecord = overwrite
			if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
				t.Fatal(err)
			}
			if !errors.As(SyncFailure(), &refusal) || !reflect.DeepEqual(WithheldRegistrations(), []string{registrationA}) {
				t.Fatalf("after a restart: SyncFailure() = %v, withheld %v, want the failure and %s withheld", SyncFailure(), WithheldRegistrations(), registrationA)
			}
		})
	}
}

// A kill can cut the overwrite of the runtime record short at any byte. What
// is left never reads as clean unless every sync the killed process had
// started is known to have succeeded or none had: a mark cut short over an
// empty record, a failure cut short over the mark of its sync, and a mark
// cut short while it was cleared all keep writes stopped. Once the boot ID
// is in, a cut-short mark or failure needs no step from the operator beyond
// the reboot. A failure cut short over the mark of its sync still withholds
// the registration that both name.
func TestARuntimeRecordCutShortAtAnyByteIsNotTakenForClean(t *testing.T) {
	const byReboot, byOperator, clean = "by a reboot", "by the operator after a reboot", "clean"
	// IDs with every kind of character that they can hold.
	const boot, laterBoot = "0a1b2c3d-4e5f-6789-abcd-ef0123456789", "f0e1d2c3-b4a5-9687-7869-5a4b3c2d1e0f"
	registration := "sha256:" + strings.Repeat("0123456789abcdef", 4)
	blank := blankRuntimeRecord()
	mark := runtimeRecordPage(syncFailureMarker{BootID: boot, SyncUnderWay: "/index", FailedRegistration: registration})
	failure := runtimeRecordPage(syncFailureMarker{BootID: boot, Error: "sync /index: input/output error", FailedRegistration: registration})
	markLength, failureLength := len(bytes.TrimRight(mark, " ")), len(bytes.TrimRight(failure, " "))
	datedFrom := len(`{"boot_id":"` + boot + `",`)
	namedFrom := len(`{"boot_id":"` + boot + `","failed_registration":"` + registration + `",`)
	notDated := func(cut int) string {
		switch {
		case cut == 0:
			return clean
		case cut < datedFrom:
			return byOperator
		}
		return byReboot
	}
	useBootID(t, boot)
	captureLog(t)
	clearSyncFailure(t)
	storageRoot := t.TempDir()
	start := func(record []byte) (refusal error, kept bool) {
		t.Helper()
		runtimeDir := filepath.Join(storageRoot, "runtime")
		if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := writeRuntimeRecordAt(t, runtimeDir, record)
		if err := os.Remove(filepath.Join(storageRoot, runMarkName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if err := restartARS(t, runtimeDir, storageRoot); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return SyncFailure(), bytes.Equal(after, record)
	}
	for name, c := range map[string]struct {
		before, after []byte
		// want is what clears the stop when only the first cut bytes of
		// after were written.
		want func(cut int) string
		// withheldFrom is the cut from which the record names the
		// registration.
		withheldFrom int
	}{
		"mark over an empty record":    {blank, mark, notDated, namedFrom},
		"failure over an empty record": {blank, failure, notDated, namedFrom},
		"failure over the mark":        {mark, failure, func(int) string { return byReboot }, 0},
		"empty record over the mark": {mark, blank, func(cut int) string {
			switch {
			case cut == 0:
				return byReboot
			case cut < markLength:
				return byOperator
			}
			return clean
		}, math.MaxInt},
	} {
		for cut := 0; cut <= max(markLength, failureLength); cut++ {
			record := append(append([]byte(nil), c.after[:cut]...), c.before[cut:]...)
			want := c.want(cut)
			useBootID(t, boot)
			refusal, kept := start(record)
			got := clean
			if refusal != nil {
				got = byReboot
				if strings.Contains(refusal.Error(), ", then remove ") {
					got = byOperator
				}
			}
			if got != want || (want != clean && !kept) {
				t.Fatalf("%s, %d bytes written: stop cleared %s (%v), record kept %v; want %s", name, cut, got, refusal, kept, want)
			}
			wantWithheld := cut >= c.withheldFrom || (cut == 0 && want == byReboot)
			if withheld := reflect.DeepEqual(WithheldRegistrations(), []string{registration}); withheld != wantWithheld {
				t.Fatalf("%s, %d bytes written: withheld %v, want %s withheld: %v", name, cut, WithheldRegistrations(), registration, wantWithheld)
			}
			useBootID(t, laterBoot)
			if refusal, _ := start(record); (refusal == nil) != (want != byOperator) {
				t.Fatalf("%s, %d bytes written, after a reboot: SyncFailure() = %v, want the stop cleared %s", name, cut, refusal, want)
			}
		}
	}
}

// Only a record that is not JSON was cut short. One that is JSON but not a
// marker of ARS's, here with a wrongly typed field, is not one ARS wrote,
// although it starts as one, and neither is one that has something before that
// start: it stays until the operator removes it, after a reboot too. A marker file is written whole through a rename, so one that
// is not JSON is not ARS's either, however it starts.
func TestARecordARSCouldNotHaveWrittenIsNotTakenForOneCutShort(t *testing.T) {
	captureLog(t)
	clearSyncFailure(t)
	for _, bootID := range []string{bootA, bootB} {
		useBootID(t, bootID)
		storageRoot := t.TempDir()
		var failed EarlierSyncFailedError
		for _, content := range []string{
			`{"boot_id":"` + bootA + `","error":"","sync_under_way":5}`,
			`x{"boot_id":"` + bootA + `","error":"","sync_under_way":"/index"}`,
		} {
			runtimeDir, record := t.TempDir(), blankRuntimeRecord()
			copy(record, content)
			path := writeRuntimeRecordAt(t, runtimeDir, record)
			if err := restartARS(t, runtimeDir, storageRoot); err != nil {
				t.Fatal(err)
			}
			if err := SyncFailure(); !errors.As(err, &failed) || !strings.Contains(err.Error(), path+" is not a marker ARS wrote") || !reflect.DeepEqual(failed.Remove, []string{path}) {
				t.Fatalf("boot %s, record %q: SyncFailure() = %v, want %s to be no marker of ARS's", bootID, content, err, path)
			}
		}

		runtimeDir := t.TempDir()
		path := filepath.Join(storageRoot, syncFailureMarkerName)
		if err := os.WriteFile(path, []byte(`{"boot_id":"`+bootA+`","error":"sy`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := restartARS(t, runtimeDir, storageRoot); err != nil {
			t.Fatal(err)
		}
		if err := SyncFailure(); !errors.As(err, &failed) || !strings.Contains(err.Error(), path+" is not a marker ARS wrote") || !reflect.DeepEqual(failed.Remove, []string{path}) {
			t.Fatalf("boot %s: SyncFailure() = %v, want %s to be no marker of ARS's", bootID, err, path)
		}
	}
}

// When the failure could not overwrite the mark of its sync but reached a
// marker file, the next ARS reports the failure, which is known, rather than
// the interruption, and withholds the registrations of both.
func TestARecordedFailureWinsOverAMark(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	logged := captureLog(t)
	runtimeDir, storageRoot, indexDir := t.TempDir(), t.TempDir(), t.TempDir()
	writeRuntimeRecordAt(t, runtimeDir, runtimeRecordPage(syncFailureMarker{BootID: bootA, SyncUnderWay: indexDir, FailedRegistration: registrationA}))
	payload, err := json.Marshal(syncFailureMarker{BootID: bootA, Error: "sync x: input/output error", FailedRegistration: registrationB})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(indexDir, syncFailureMarkerName), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	want := "ARS stopped writing after a sync of its storage failed (recorded by an earlier ARS process since the host started: sync x: input/output error); reboot the host, then restart ARS"
	if err := SyncFailure(); err == nil || err.Error() != want || logged.String() != want+"\n" {
		t.Fatalf("SyncFailure() = %v, log %q, want only %q", err, logged.String(), want)
	}
	if got := WithheldRegistrations(); !reflect.DeepEqual(got, []string{registrationA, registrationB}) {
		t.Fatalf("withheld %v, want both registrations", got)
	}
}

// A write that waited for its sync while another write's sync failed starts no
// sync and leaves the runtime record alone. A mark written over the failure
// would lose it, and the registration it names.
func TestAWriteThatWaitedForAFailedSyncLeavesTheRecordAlone(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot, indexDir := indexWriteLayout(t)
	syncs := recordSyncs(t, filepath.Join(storageRoot, "blob"), func(string, bool) bool { return true })
	if err := startARS(runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := WriteIndexAtomically(filepath.Join(indexDir, "index.json"), []byte("{}\n"), ".artifact-index-", indexDir, registrationA); err == nil {
		t.Fatal("the write with a failed sync succeeded")
	}
	requireFailedRegistration(t, registrationA, runtimeDir)
	path := filepath.Join(runtimeDir, runtimeRecordName)
	before, started := readOrAbsent(t, path), len(*syncs)

	directory, err := os.Open(storageRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	var refusal EarlierSyncFailedError
	if err := syncOne(directory, false); !errors.As(err, &refusal) {
		t.Fatalf("syncOne after a failed sync = %v, want the refusal", err)
	}
	if len(*syncs) != started {
		t.Fatal("a sync started after a failed one")
	}
	if after := readOrAbsent(t, path); after != before {
		t.Fatalf("runtime record = %q, want the failure %q unchanged", strings.TrimRight(after, " "), strings.TrimRight(before, " "))
	}
}

// Where ARS cannot read a boot ID, a mark names none, and only the operator
// can clear the stop of an interrupted sync, after a reboot.
func TestWithoutABootIDTheOperatorRemovesTheMark(t *testing.T) {
	useBootID(t, "")
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	recordSyncs(t, filepath.Join(storageRoot, "watched"), nil)
	recorded := syncFile
	path := filepath.Join(runtimeDir, runtimeRecordName)
	var mark []byte
	syncFile = func(f *os.File) error {
		if mark == nil {
			mark = []byte(readOrAbsent(t, path))
		}
		return recorded(f)
	}
	if err := startARS(runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".write-test-", storageRoot); err != nil {
		t.Fatal(err)
	}
	writeRuntimeRecordAt(t, runtimeDir, mark)
	marked, found := readRuntimeRecord(t, runtimeDir)
	if !found || marked.BootID != "" || marked.SyncUnderWay == "" {
		t.Fatalf("mark = %+v, %v, want one without a boot ID", marked, found)
	}
	captureLog(t)
	want := "ARS stopped writing: an earlier ARS process ended while a sync of its storage was under way (" + marked.SyncUnderWay + "), so ARS cannot tell whether that sync failed; reboot the host, then remove " + path + " and " + filepath.Join(storageRoot, runMarkName) + " and restart ARS"
	for _, bootID := range []string{"", bootA} {
		useBootID(t, bootID)
		if err := restartARS(t, runtimeDir, storageRoot); err != nil {
			t.Fatal(err)
		}
		if err := SyncFailure(); err == nil || err.Error() != want {
			t.Fatalf("host boot ID %q: SyncFailure() = %v, want %q", bootID, err, want)
		}
	}
	for _, record := range []string{path, filepath.Join(storageRoot, runMarkName)} {
		if err := os.Remove(record); err != nil {
			t.Fatal(err)
		}
	}
	if err := restartARS(t, runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() once the record is removed = %v, want none", err)
	}
}

// A mark whose path does not fit is cut short at the path, at a character
// boundary, and still reads as a mark of its boot that names its
// registration whole.
func TestTheRuntimeRecordHoldsALongMarkCutShort(t *testing.T) {
	for _, unit := range []string{"a", "é", "<"} {
		long := syncFailureMarker{BootID: bootA, SyncUnderWay: "/" + strings.Repeat(unit, runtimeRecordSize), FailedRegistration: registrationA}
		page := runtimeRecordPage(long)
		var decoded syncFailureMarker
		if len(page) != runtimeRecordSize || json.Unmarshal(page, &decoded) != nil {
			t.Fatalf("%q: record of %d bytes does not decode", unit, len(page))
		}
		if decoded.BootID != bootA || decoded.Error != "" || decoded.FailedRegistration != registrationA ||
			len(decoded.SyncUnderWay) < 2 || !strings.HasPrefix(long.SyncUnderWay, decoded.SyncUnderWay) {
			t.Fatalf("%q: record holds %+v, want the start of the path and the rest whole", unit, decoded)
		}
	}
}

// lockedElsewhere reports whether another open file holds a lock on the
// runtime record at path, as another ARS process would see it.
func lockedElsewhere(t *testing.T, path string) bool {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	err = lockExclusively(file)
	if err != nil && !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal(err)
	}
	return err != nil
}

// ARS holds an exclusive lock on its runtime record from before it reads it,
// so that it never takes the mark of an ARS still running for one that a
// dead process left, and two never overwrite each other's marks. A second ARS
// does not start, and leaves the record alone.
func TestASecondARSDoesNotStartOnTheSameRuntimeRecord(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	path := filepath.Join(runtimeDir, runtimeRecordName)
	mark := runtimeRecordPage(syncFailureMarker{BootID: bootB, SyncUnderWay: storageRoot})
	writeRuntimeRecordAt(t, runtimeDir, mark)
	running, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer running.Close()
	if err := lockExclusively(running); err != nil {
		t.Fatal(err)
	}
	read := readRuntimeRecordAt
	t.Cleanup(func() { readRuntimeRecordAt = read })
	readRuntimeRecordAt = func(record *os.File, data []byte) (int, error) {
		if !lockedElsewhere(t, path) {
			t.Error("ARS reads its runtime record before it holds the lock")
		}
		return read(record, data)
	}
	want := "ARS cannot use its runtime record " + path + " (another ARS process or a storage check holds it); stop that one, then start ARS"
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot); err == nil || err.Error() != want {
		t.Fatalf("OpenSyncFailureRecords = %v, want %q", err, want)
	}
	if runtimeRecord != nil || SyncFailure() != nil || readOrAbsent(t, path) != string(mark) {
		t.Fatal("a refused start kept or changed the runtime record, or stopped writes")
	}

	if err := running.Close(); err != nil {
		t.Fatal(err)
	}
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot); err != nil {
		t.Fatalf("OpenSyncFailureRecords once the other ARS has ended = %v", err)
	}
	if !lockedElsewhere(t, path) {
		t.Fatal("ARS does not hold the lock after its start")
	}
	if err := WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".write-test-", storageRoot); err != nil {
		t.Fatal(err)
	}
	if !lockedElsewhere(t, path) {
		t.Fatal("ARS does not hold the lock after a write")
	}
}

// A runtime directory whose file system has no locks cannot hold the marks
// safely: ARS does not start and says why.
func TestARSDoesNotStartWhenItCannotLockItsRuntimeRecord(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	original := lockRuntimeRecord
	lockRuntimeRecord = func(*os.File) error { return syscall.ENOLCK }
	t.Cleanup(func() { lockRuntimeRecord = original })
	runtimeDir := t.TempDir()
	want := fmt.Sprintf("ARS cannot lock its runtime record %s (%v); if an ARS ran since the host started, reboot the host first; give ARS's identity a directory there that only a reboot clears", filepath.Join(runtimeDir, runtimeRecordName), syscall.ENOLCK)
	if err := OpenSyncFailureRecords(runtimeDir, t.TempDir()); err == nil || err.Error() != want {
		t.Fatalf("OpenSyncFailureRecords = %v, want %q", err, want)
	}
	if runtimeRecord != nil || SyncFailure() != nil {
		t.Fatal("a runtime record was kept or writes stopped")
	}
}

// FinishSyncs returns only once the sync under way has ended and its mark is
// gone. No sync starts after it was called, also none that already waited for
// the lock, however many wait: a slow disk would otherwise keep ARS from
// ending until whoever stops it kills it. The writes that need those syncs
// never return, so ARS answers them neither way.
func TestFinishSyncsWaitsForTheSyncUnderWayAndLetsNoOtherStart(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	recordSyncs(t, filepath.Join(storageRoot, "watched"), nil)
	recorded := syncFile
	const waiting = 20
	started, release := make(chan string, 8*waiting), make(chan struct{})
	endSync := sync.OnceFunc(func() { close(release) })
	syncFile = func(f *os.File) error {
		started <- f.Name()
		<-release
		return recorded(f)
	}
	// A write that must not return ends its goroutine here instead of
	// waiting for the process to end.
	unanswered := make(chan struct{}, 2*waiting)
	endlessly := waitForExit
	waitForExit = func() {
		unanswered <- struct{}{}
		runtime.Goexit()
	}
	if err := startARS(runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	var writes sync.WaitGroup
	returned := make(chan error, 2*waiting)
	write := func(name string) {
		writes.Add(1)
		go func() {
			defer writes.Done()
			returned <- WriteFileAtomically(filepath.Join(storageRoot, name), []byte("content\n"), ".write-test-", storageRoot)
		}()
	}
	write("under way")
	<-started
	for i := range waiting {
		write(fmt.Sprintf("waiting %d", i))
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if written, err := filepath.Glob(filepath.Join(storageRoot, ".write-test-*")); err != nil || len(written) == 1+waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the waiting writes did not reach their sync")
		}
	}
	finished := make(chan struct{})
	go func() { FinishSyncs(); close(finished) }()
	// Only a test goes on after FinishSyncs. It gives the lock back for the
	// tests after it, unless it found that FinishSyncs had not kept it.
	kept := true
	defer func() {
		endSync()
		<-finished
		if kept {
			syncLock.Unlock()
		}
		writes.Wait()
		finishingSyncs.Store(false)
		waitForExit = endlessly
	}()
	select {
	case <-finished:
		kept = false
		t.Fatal("FinishSyncs returned while a sync was under way")
	case <-time.After(200 * time.Millisecond):
	}
	if _, found := readRuntimeRecord(t, runtimeDir); !found {
		t.Fatal("the sync under way has no mark")
	}

	endSync()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("FinishSyncs did not return although no sync hangs")
	}
	if _, found := readRuntimeRecord(t, runtimeDir); found {
		t.Fatal("FinishSyncs returned with a mark in the runtime record")
	}
	if syncLock.TryLock() {
		t.Fatal("FinishSyncs gave back the lock that every sync takes")
	}
	syncLock.Unlock()
	kept = false
	writes.Wait()
	if len(started) != 0 {
		t.Fatalf("%d syncs started after FinishSyncs, the first of %s", len(started), <-started)
	}
	if len(returned) != 0 || len(unanswered) != 1+waiting {
		t.Fatalf("%d writes returned (the first: %v) and %d never did, want none of the %d to return", len(returned), firstOf(returned), len(unanswered), 1+waiting)
	}
}

// firstOf returns what channel holds first, or nil when it holds nothing.
func firstOf(channel <-chan error) error {
	select {
	case err := <-channel:
		return err
	default:
		return nil
	}
}

// The runtime record carries ARS's run ID at every byte of an overwrite in
// place, and a cut write with a run ID stops or clears writes by the rules:
// a clean record writes again, a record cut short after its boot ID is
// cleared by a reboot, one cut before it only by the operator, and the
// registration the record names is withheld while writes are stopped. Every
// write of one ARS process starts with the same run ID and boot ID, so the
// start is whole at every byte of an overwrite over a record of the same
// process; over the 4096 spaces of an orderly end it is not, and the stop
// follows the bytes there.
func TestTheRunIDIsInTheRuntimeRecordAtEveryByteOfACutWrite(t *testing.T) {
	const (
		clean      = "clean"
		byReboot   = "by a reboot"
		byOperator = "by the operator after a reboot"
	)
	const runID = "0123456789abcdef0123456789abcdef"
	const laterBoot = "f0e1d2c3-b4a5-9687-7869-5a4b3c2d1e0f"
	registration := "sha256:" + strings.Repeat("0123456789abcdef", 4)
	useBootID(t, bootA)
	captureLog(t)
	clearSyncFailure(t)
	cleanPage := cleanRuntimeRecord(runID, bootA)
	markPage := runtimeRecordPage(syncFailureMarker{
		ID: runID, BootID: bootA, SyncUnderWay: "/index", FailedRegistration: registration,
	})
	failurePage := runtimeRecordPage(syncFailureMarker{
		ID: runID, BootID: bootA, Error: "sync /index: input/output error", FailedRegistration: registration,
	})
	blankPage := blankRuntimeRecord()
	basePrefix := []byte(`{"id":"` + runID + `","boot_id":"` + bootA + `"`)
	baseLen := len(basePrefix)
	namedLen := len(`{"id":"` + runID + `","boot_id":"` + bootA + `","failed_registration":"` + registration + `"`)
	cleanLen := len(bytes.TrimRight(cleanPage, " "))
	markLen := len(bytes.TrimRight(markPage, " "))
	trimmed := func(page []byte) int { return len(bytes.TrimRight(page, " ")) }
	for name, c := range map[string]struct {
		before, after []byte
		sameProcess   bool
		runMark       bool
		want          func(cut int) string
		withheld      func(cut int) bool
	}{
		"the mark over a clean record": {cleanPage, markPage, true, true,
			func(cut int) string {
				if cut <= baseLen {
					return clean
				}
				return byReboot
			},
			func(cut int) bool { return cut >= namedLen },
		},
		"the failure over a mark": {markPage, failurePage, true, true,
			func(int) string { return byReboot },
			func(int) bool { return true },
		},
		"the failure over a clean record": {cleanPage, failurePage, true, true,
			func(cut int) string {
				if cut <= baseLen {
					return clean
				}
				return byReboot
			},
			func(cut int) bool { return cut >= namedLen },
		},
		"the clean record over a mark": {markPage, cleanPage, true, true,
			func(cut int) string {
				if cut >= markLen {
					return clean
				}
				return byReboot
			},
			func(cut int) bool { return cut <= baseLen },
		},
		"the 4096 spaces over a clean record": {cleanPage, blankPage, false, false,
			func(cut int) string {
				if cut == 0 || cut >= cleanLen {
					return clean
				}
				return byOperator
			},
			func(int) bool { return false },
		},
		"the clean record over 4096 spaces": {blankPage, cleanPage, false, false,
			func(cut int) string {
				switch {
				case cut == 0 || cut >= cleanLen:
					return clean
				case cut == baseLen:
					return byReboot
				default:
					return byOperator
				}
			},
			func(int) bool { return false },
		},
	} {
		t.Run(name, func(t *testing.T) {
			runtimeDir, storageRoot := filepath.Join(t.TempDir(), "runtime"), t.TempDir()
			start := func(hostBoot string, record []byte) (refusal error, kept bool) {
				t.Helper()
				if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
					t.Fatal(err)
				}
				path := writeRuntimeRecordAt(t, runtimeDir, record)
				markPath := filepath.Join(storageRoot, runMarkName)
				if c.runMark {
					writeRunMarkWithIDAt(t, storageRoot, bootA, path, runID)
				} else if err := os.Remove(markPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				useBootID(t, hostBoot)
				if err := restartARS(t, runtimeDir, storageRoot); err != nil {
					t.Fatal(err)
				}
				after, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return SyncFailure(), bytes.Equal(after, record)
			}
			for cut := 0; cut <= max(trimmed(c.before), trimmed(c.after)); cut++ {
				record := append(append([]byte(nil), c.after[:cut]...), c.before[cut:]...)
				if c.sameProcess && !bytes.HasPrefix(record, basePrefix) {
					t.Fatalf("%d bytes written: record = %q, want the run ID %s and boot ID %s whole",
						cut, record[:min(len(record), baseLen+32)], runID, bootA)
				}
				want := c.want(cut)
				refusal, kept := start(bootA, record)
				if (want == clean) != (refusal == nil) {
					t.Fatalf("%s, %d bytes written: SyncFailure() = %v, want %s", name, cut, refusal, want)
				}
				if want != clean && !kept {
					t.Fatalf("%s, %d bytes written: the record was not kept, want %s", name, cut, want)
				}
				if want != clean && !json.Valid(bytes.TrimRight(record, " ")) && bytes.HasPrefix(record, basePrefix) {
					var interrupted EarlierSyncInterruptedError
					if !errors.As(refusal, &interrupted) || interrupted.LostRecord != "" || interrupted.Path != "" {
						t.Fatalf("%s, %d bytes written: SyncFailure() = %v, want the stop of a sync a cut-short record marks under way",
							name, cut, refusal)
					}
				}
				wantWithheld := c.withheld(cut)
				if gotWithheld := reflect.DeepEqual(WithheldRegistrations(), []string{registration}); gotWithheld != wantWithheld {
					t.Fatalf("%s, %d bytes written: withheld %v, want %s withheld: %v",
						name, cut, WithheldRegistrations(), registration, wantWithheld)
				}
				refusal, _ = start(laterBoot, record)
				switch want {
				case clean, byReboot:
					if refusal != nil {
						t.Fatalf("%s, %d bytes written: SyncFailure() after a reboot = %v, want none", name, cut, refusal)
					}
				case byOperator:
					if refusal == nil {
						t.Fatalf("%s, %d bytes written: SyncFailure() after a reboot = nil, want the stop still there", name, cut)
					}
				}
			}
		})
	}
}
