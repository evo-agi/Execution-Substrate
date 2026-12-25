package store

import (
	"bytes"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// writeRunMarkAt leaves in dir the run mark of an ARS that did not end in
// order, and returns its path.
func writeRunMarkAt(t *testing.T, dir, bootID, recordPath string) string {
	t.Helper()
	path := filepath.Join(dir, runMarkName)
	must(t, os.WriteFile(path, []byte(`{"boot_id":"`+bootID+`","runtime_record":"`+recordPath+`"}`), 0o600))
	return path
}

// finishARS ends this ARS as cmd/ars does, and lets the test go on after it.
func finishARS() {
	FinishSyncs()
	syncLock.Unlock()
	finishingSyncs.Store(false)
}

// failingRunIDReader never gives a random byte.
type failingRunIDReader struct{}

func (failingRunIDReader) Read([]byte) (int, error) { return 0, errors.New("no random source") }

// parseRunMark reads the run mark at path and checks that it carries a run ID
// in ARS's form.
func parseRunMark(t *testing.T, path string) runMark {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var mark runMark
	if err := json.Unmarshal(data, &mark); err != nil {
		t.Fatalf("run mark %s: %v", path, err)
	}
	if !runIDPattern.MatchString(mark.ID) {
		t.Fatalf("run mark %s = %q, want a run ID in ARS's form", path, data)
	}
	return mark
}

// requireLostRecord checks that this ARS starts with its writes stopped,
// because an earlier one kept its marks in recordPath, and says so once.
func requireLostRecord(t *testing.T, what, logged, recordPath string) {
	t.Helper()
	want := "ARS stopped writing: an earlier ARS process in this boot did not end in order, and ARS does not have its runtime record " + recordPath + ", so ARS cannot tell whether a sync of its storage failed; reboot the host, then restart ARS"
	var lost EarlierSyncInterruptedError
	if err := SyncFailure(); !errors.As(err, &lost) || err.Error() != want || lost.LostRecord != recordPath || lost.Path != "" || len(lost.Remove) != 0 {
		t.Fatalf("%s: SyncFailure() = %v, want %q", what, err, want)
	}
	if logged != want+"\n" {
		t.Fatalf("%s: log = %q, want the one line %q", what, logged, want)
	}
}

// While ARS runs, a run mark in the storage root names its boot and its
// runtime record. It comes once the record is filled, so that a kill between
// the two stops nobody, and is there before the first sync, which is that of
// the mark itself: a file that was never synced can be empty after a power
// loss. When ARS ends in order the mark goes.
func TestTheRunMarkIsThereFromBeforeTheFirstSyncToAnOrderlyEnd(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot, indexDir := t.TempDir(), t.TempDir(), t.TempDir()
	path, recordPath := filepath.Join(storageRoot, runMarkName), filepath.Join(runtimeDir, runtimeRecordName)
	syncs := recordSyncs(t, path, nil)
	recorded := syncFile
	syncFile = func(f *os.File) error {
		if mark, found := readRuntimeRecord(t, runtimeDir); !found || mark.SyncUnderWay != f.Name() {
			t.Errorf("%s is synced under the mark %+v", f.Name(), mark)
		}
		return recorded(f)
	}
	overwrite, filled := overwriteRuntimeRecord, false
	t.Cleanup(func() { overwriteRuntimeRecord = overwrite })
	overwriteRuntimeRecord = func(record *os.File, page []byte) (int, error) {
		if !filled && readOrAbsent(t, path) != absent {
			t.Error("the run mark is there before the runtime record is filled")
		}
		filled = true
		return overwrite(record, page)
	}
	must(t, OpenSyncFailureRecords(runtimeDir+"/", storageRoot, indexDir))
	mark := parseRunMark(t, path)
	if mark.BootID != bootA || mark.RuntimeRecord != recordPath {
		t.Fatalf("run mark = %+v, want boot %s and record %s", mark, bootA, recordPath)
	}
	record, found := readRuntimeRecord(t, runtimeDir)
	if found || record.ID != mark.ID || record.BootID != bootA {
		t.Fatalf("runtime record = %+v, %v, want a clean record with run ID %s", record, found, mark.ID)
	}
	want := `{"id":"` + mark.ID + `","boot_id":"` + bootA + `","runtime_record":"` + recordPath + `"}`
	if len(*syncs) != 2 || (*syncs)[1] != dirRecord(storageRoot, want) {
		t.Fatalf("syncs at startup = %+v, want the run mark and its directory", *syncs)
	}
	requireTemporaryFileRecord(t, (*syncs)[0], storageRoot, runMarkName+"-", want)
	if info, err := os.Stat(path); err != nil || info.Mode() != 0o600 || readOrAbsent(t, path) != want {
		t.Fatalf("run mark = %v, %v, %q, want a file of mode 0600 that holds %q", info, err, readOrAbsent(t, path), want)
	}
	must(t, WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".write-test-", storageRoot))
	if got := readOrAbsent(t, path); got != want {
		t.Fatalf("run mark after a write = %q, want %q", got, want)
	}
	afterWrite, afterFound := readRuntimeRecord(t, runtimeDir)
	if afterFound || afterWrite.ID != mark.ID {
		t.Fatalf("runtime record after a write = %+v, %v, want a clean record with run ID %s", afterWrite, afterFound, mark.ID)
	}

	finishARS()
	for _, dir := range []string{storageRoot, indexDir} {
		requireNoTemporaryFiles(t, dir, runMarkName)
	}
	// So the next ARS may use another runtime directory at once, with a run ID
	// of its own.
	nextRuntimeDir := t.TempDir()
	must(t, restartARS(t, nextRuntimeDir, storageRoot, indexDir))
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() after an orderly end = %v, want none", err)
	}
	next := parseRunMark(t, path)
	if next.ID == mark.ID || next.RuntimeRecord != filepath.Join(nextRuntimeDir, runtimeRecordName) {
		t.Fatalf("run mark after an orderly end = %+v, want a new run ID for %s", next, nextRuntimeDir)
	}
}

// An ARS that was killed at any moment and whose runtime directory went with
// it, as systemd removes one unless RuntimeDirectoryPreserve is set, stops
// every later ARS of the same boot: whether a sync failed is unknown, also
// where the lost record said that one had. The stop does not depend on what
// the later ones find or leave in the new directory. A reboot clears it.
func TestAKilledARSWhoseRuntimeDirectoryWentWithItStopsTheNextOne(t *testing.T) {
	for _, name := range []string{
		"while the index directory syncs",
		"while the failure is being recorded",
		"after the failure is in the runtime record, before any marker",
		"after the write returned",
	} {
		t.Run(name, func(t *testing.T) {
			runtimeDir, storageRoot, indexDir := killARS(t, name)
			recordPath := filepath.Join(runtimeDir, runtimeRecordName)
			must(t, os.RemoveAll(runtimeDir))
			must(t, os.Mkdir(runtimeDir, 0o700))
			useBootID(t, bootA)
			clearSyncFailure(t)
			for start := 1; start <= 3; start++ {
				what := fmt.Sprintf("start %d", start)
				if start == 3 {
					what = "a start in a third directory"
					runtimeDir = t.TempDir()
				}
				logged := captureLog(t)
				must(t, restartARS(t, runtimeDir, storageRoot, indexDir))
				requireLostRecord(t, what, logged.String(), recordPath)
				later := filepath.Join(storageRoot, "later")
				if err := WriteFileAtomically(later, []byte("later\n"), ".write-test-", storageRoot); err == nil || err.Error() != SyncFailure().Error() {
					t.Fatalf("%s: write = %v, want it refused with %v", what, err, SyncFailure())
				}
				// A filled record would pass for the lost one at the next start.
				if got := readOrAbsent(t, filepath.Join(runtimeDir, runtimeRecordName)); got != "" {
					t.Fatalf("%s: the new runtime record holds %q, want it left empty", what, got)
				}
				finishARS()
			}

			useBootID(t, bootB)
			must(t, restartARS(t, runtimeDir, storageRoot, indexDir))
			if err := SyncFailure(); err != nil {
				t.Fatalf("SyncFailure() after a reboot = %v, want none", err)
			}
			mark := parseRunMark(t, filepath.Join(storageRoot, runMarkName))
			if mark.BootID != bootB || mark.RuntimeRecord != filepath.Join(runtimeDir, runtimeRecordName) {
				t.Fatalf("run mark after a reboot = %+v, want boot %s and record %s", mark, bootB, filepath.Join(runtimeDir, runtimeRecordName))
			}
			record, found := readRuntimeRecord(t, runtimeDir)
			if found || record.ID != mark.ID {
				t.Fatalf("runtime record after a reboot = %+v, %v, want a clean record with run ID %s", record, found, mark.ID)
			}
		})
	}
}

// Only the runtime record that the run mark names, filled by ARS, tells how
// the killed ARS ended. Another ARS's record at another path does not, nor
// does an empty file at the same path, which ARS or a storage check has just
// made. What another record says still counts: a failure or a sync that it
// names is reported before the lost record, and stays recorded.
func TestOnlyTheRecordTheRunMarkNamesTellsHowTheKilledARSEnded(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	blank := string(blankRuntimeRecord())
	failure := string(runtimeRecordPage(syncFailureMarker{BootID: bootA, Error: "sync x: input/output error"}))
	mark := string(runtimeRecordPage(syncFailureMarker{BootID: bootA, SyncUnderWay: "/x"}))
	for name, c := range map[string]struct {
		named  bool
		holds  string
		want   string
		marker bool
	}{
		"the record it names, blank":                {named: true, holds: blank},
		"the record it names, empty":                {named: true, want: "lost"},
		"the record it names, empty, with a marker": {named: true, marker: true, want: "recorded by an earlier ARS process since the host started: sync x: input/output error"},
		"another record, blank":                     {holds: blank, want: "lost"},
		"another record, empty":                     {want: "lost"},
		"another record with a failure":             {holds: failure, want: "recorded by an earlier ARS process since the host started: sync x: input/output error"},
		"another record with a mark":                {holds: mark, want: "ended while a sync of its storage was under way (/x)"},
	} {
		runtimeDir, storageRoot := t.TempDir(), t.TempDir()
		recordPath := writeRuntimeRecordAt(t, runtimeDir, []byte(c.holds))
		named := recordPath
		if !c.named {
			named = "/run/another/" + runtimeRecordName
		}
		runMark := writeRunMarkAt(t, storageRoot, bootA, named)
		left := readOrAbsent(t, runMark)
		if c.marker {
			must(t, os.WriteFile(filepath.Join(storageRoot, syncFailureMarkerName), []byte(strings.TrimRight(failure, " ")), 0o600))
		}
		logged := captureLog(t)
		must(t, restartARS(t, runtimeDir, storageRoot))
		switch err := SyncFailure(); {
		case c.want == "":
			if err != nil || logged.String() != "" {
				t.Fatalf("%s: SyncFailure() = %v, log %q, want writes", name, err, logged)
			}
			continue
		case c.want == "lost":
			requireLostRecord(t, name, logged.String(), named)
		case err == nil || !strings.Contains(err.Error(), c.want):
			t.Fatalf("%s: SyncFailure() = %v, want %q", name, err, c.want)
		}
		if got := readOrAbsent(t, recordPath); got != c.holds {
			t.Fatalf("%s: the runtime record holds %q now, want %q", name, got, c.holds)
		}
		finishARS()
		if got := readOrAbsent(t, runMark); got != left {
			t.Fatalf("%s: run mark = %q, want %q kept until the host reboots", name, got, left)
		}
	}
}

// ARS takes away only a run mark that it wrote, and only when its writes were
// not stopped. One whose failure reached no record at all leaves it as the
// last sign of that failure, and one that did not start leaves that of the
// ARS that runs.
func TestARSKeepsTheRunMarkThatTheNextOneNeeds(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	path := filepath.Join(storageRoot, runMarkName)
	failOneSync(t, runtimeDir, storageRoot)
	mark := readOrAbsent(t, path)
	finishARS()
	if got := readOrAbsent(t, path); got != mark || got == absent {
		t.Fatalf("run mark once a sync failed = %q, want %q", got, mark)
	}

	clearSyncFailure(t)
	runtimeDir, storageRoot = t.TempDir(), t.TempDir()
	running, err := os.Create(filepath.Join(runtimeDir, runtimeRecordName))
	must(t, err)
	defer running.Close()
	must(t, lockExclusively(running))
	path = writeRunMarkAt(t, storageRoot, bootA, running.Name())
	mark = readOrAbsent(t, path)
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot); err == nil || !strings.Contains(err.Error(), "(another ARS process or a storage check holds it)") {
		t.Fatalf("OpenSyncFailureRecords while another ARS runs = %v", err)
	}
	finishARS()
	if got := readOrAbsent(t, path); got != mark {
		t.Fatalf("run mark of the ARS that runs = %q, want %q", got, mark)
	}
}

// An ARS that ends decides about its run mark only once the sync under way has
// ended. Killed while it waits, it still leaves the mark, and it leaves it also
// when that sync fails.
func TestARSKeepsTheRunMarkWhileItWaitsForItsLastSync(t *testing.T) {
	useBootID(t, bootA)
	for name, failure := range map[string]error{"the last sync succeeds": nil, "the last sync fails": syscall.EIO} {
		t.Run(name, func(t *testing.T) {
			clearSyncFailure(t)
			captureLog(t)
			runtimeDir, storageRoot := t.TempDir(), t.TempDir()
			must(t, restartARS(t, runtimeDir, storageRoot))
			path := filepath.Join(storageRoot, runMarkName)
			mark := readOrAbsent(t, path)
			started, end := make(chan struct{}), make(chan struct{})
			previous := syncFile
			t.Cleanup(func() { syncFile = previous })
			var once sync.Once
			syncFile = func(*os.File) error {
				once.Do(func() { close(started); <-end })
				return failure
			}
			// The write that succeeds syncs its directory too, which an ARS
			// that ends no longer does: it never returns.
			endlessly := waitForExit
			waitForExit = runtime.Goexit
			t.Cleanup(func() { waitForExit = endlessly })
			written, finished := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(written)
				_ = WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".write-test-", storageRoot)
			}()
			<-started
			go func() { FinishSyncs(); close(finished) }()
			for !finishingSyncs.Load() {
				time.Sleep(time.Millisecond)
			}
			time.Sleep(100 * time.Millisecond)
			if got := readOrAbsent(t, path); got != mark || got == absent {
				t.Errorf("run mark while the last sync is under way = %q, want %q", got, mark)
			}
			close(end)
			<-finished
			want := absent
			if failure != nil {
				want = mark
			}
			if got := readOrAbsent(t, path); got != want {
				t.Errorf("run mark once ARS ended = %q, want %q", got, want)
			}
			syncLock.Unlock()
			<-written
			finishingSyncs.Store(false)
		})
	}
}

// A run mark that ARS cannot take away is logged, since it can stop the next
// ARS. One that is gone already is not.
func TestARunMarkThatCannotBeRemovedIsLogged(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	for _, inItsWay := range []bool{true, false} {
		storageRoot := t.TempDir()
		runtimeDir := t.TempDir()
		path := filepath.Join(storageRoot, runMarkName)
		must(t, restartARS(t, runtimeDir, storageRoot))
		recordBefore, err := os.ReadFile(filepath.Join(runtimeDir, runtimeRecordName))
		if err != nil {
			t.Fatal(err)
		}
		must(t, os.Remove(path))
		if inItsWay {
			must(t, os.MkdirAll(filepath.Join(path, "x"), 0o700))
		}
		logged := captureLog(t)
		finishARS()
		want := ""
		if inItsWay {
			want = "ARS could not remove its run mark (remove " + path + ": directory not empty); an ARS that starts without this one's runtime record keeps its writes stopped until the host reboots\n"
		}
		if logged.String() != want {
			t.Fatalf("log = %q, want %q", logged, want)
		}
		recordAfter, err := os.ReadFile(filepath.Join(runtimeDir, runtimeRecordName))
		wantRecord := blankRuntimeRecord()
		if inItsWay {
			wantRecord = recordBefore
		}
		if err != nil || !bytes.Equal(recordAfter, wantRecord) {
			t.Fatalf("runtime record = %q, %v, want %q", recordAfter, err, wantRecord)
		}
	}
}

// ARS does not start without its run mark: the next one could not know that
// this one ran. When it is the sync of the mark that failed, that is a failed
// sync like any other.
func TestARSDoesNotStartWithoutItsRunMark(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, missing := t.TempDir(), filepath.Join(t.TempDir(), "missing")
	want := "ARS cannot write its run mark " + filepath.Join(missing, runMarkName) + ": "
	if err := OpenSyncFailureRecords(runtimeDir, missing); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("OpenSyncFailureRecords = %v, want it to start %q", err, want)
	}
	if err := SyncFailure(); err != nil || runtimeRecord != nil {
		t.Fatalf("SyncFailure() = %v, runtime record %v, want nothing kept", err, runtimeRecord)
	}

	for _, ofDirectory := range []bool{false, true} {
		runtimeDir, storageRoot := t.TempDir(), t.TempDir()
		recordSyncs(t, filepath.Join(storageRoot, "watched"), func(_ string, isDir bool) bool { return isDir == ofDirectory })
		want := "ARS cannot write its run mark " + filepath.Join(storageRoot, runMarkName) + ": "
		if err := OpenSyncFailureRecords(runtimeDir, storageRoot); err == nil || !strings.HasPrefix(err.Error(), want) || !strings.HasSuffix(err.Error(), ": synthetic sync failure") {
			t.Fatalf("OpenSyncFailureRecords = %v, want it to start %q and name the failed sync", err, want)
		}
		finishARS()
		must(t, restartARS(t, runtimeDir, storageRoot))
		if err := SyncFailure(); err == nil || !strings.Contains(err.Error(), "recorded by an earlier ARS process since the host started: synthetic sync failure") {
			t.Fatalf("SyncFailure() at the next start = %v, want the failed sync", err)
		}
	}
}

// Where ARS cannot read a boot ID, it cannot see a reboot, so the operator
// removes the run mark too: also one of a boot ID, when the host has none
// now, and one without, when the host has one. While the record that it names
// is there and clean, such a mark stops nothing.
func TestWithoutABootIDTheOperatorRemovesTheRunMark(t *testing.T) {
	clearSyncFailure(t)
	for _, c := range []struct{ marked, host string }{{"", ""}, {bootA, ""}, {"", bootA}, {"yesterday", bootA}} {
		what := fmt.Sprintf("mark of boot %q on a host of boot %q", c.marked, c.host)
		useBootID(t, c.host)
		runtimeDir, storageRoot := t.TempDir(), t.TempDir()
		recordPath := writeRuntimeRecordAt(t, runtimeDir, blankRuntimeRecord())
		path := writeRunMarkAt(t, storageRoot, c.marked, recordPath)
		must(t, restartARS(t, runtimeDir, storageRoot))
		if err := SyncFailure(); err != nil {
			t.Fatalf("%s, whose record is there: SyncFailure() = %v, want none", what, err)
		}

		writeRunMarkAt(t, storageRoot, c.marked, recordPath)
		runtimeDir = t.TempDir()
		captureLog(t)
		want := "ARS stopped writing: an earlier ARS process did not end in order, and ARS does not have its runtime record " + recordPath + ", so ARS cannot tell whether a sync of its storage failed; reboot the host, then remove " + path + " and restart ARS"
		for start := 1; start <= 2; start++ {
			must(t, restartARS(t, runtimeDir, storageRoot))
			var lost EarlierSyncInterruptedError
			if err := SyncFailure(); !errors.As(err, &lost) || err.Error() != want || !reflect.DeepEqual(lost.Remove, []string{path}) {
				t.Fatalf("%s, start %d: SyncFailure() = %v, want %q", what, start, err, want)
			}
		}
		must(t, os.Remove(path))
		must(t, restartARS(t, runtimeDir, storageRoot))
		if err := SyncFailure(); err != nil {
			t.Fatalf("%s: SyncFailure() once the mark is removed = %v, want none", what, err)
		}
	}
}

// A run mark that is not one ARS wrote, or that another account could have
// written, stops writes until the operator removes it, whatever the runtime
// record says: ARS cannot tell what it replaced.
func TestARunMarkARSDoesNotBelieveStopsWrites(t *testing.T) {
	useBootID(t, bootB)
	clearSyncFailure(t)
	captureLog(t)
	runtimeDir := t.TempDir()
	recordPath := writeRuntimeRecordAt(t, runtimeDir, blankRuntimeRecord())
	for name, c := range map[string]struct {
		content string
		mode    os.FileMode
		want    string
	}{
		"cut short":           {`{"boot_id":"` + bootA + `","runtime_rec`, 0o600, " is not a run mark ARS wrote"},
		"id of another form":  {`{"id":"not-hex","boot_id":"` + bootA + `","runtime_record":"` + recordPath + `"}`, 0o600, " is not a run mark ARS wrote"},
		"no runtime record":   {`{"boot_id":"` + bootA + `"}`, 0o600, " is not a run mark ARS wrote"},
		"others can write it": {`{"boot_id":"` + bootA + `","runtime_record":"` + recordPath + `"}`, 0o606, " has mode 0606: "},
	} {
		storageRoot := t.TempDir()
		path := filepath.Join(storageRoot, runMarkName)
		must(t, os.WriteFile(path, []byte(c.content), 0o600))
		must(t, os.Chmod(path, c.mode))
		for start := 1; start <= 2; start++ {
			must(t, restartARS(t, runtimeDir, storageRoot))
			var failed EarlierSyncFailedError
			if err := SyncFailure(); !errors.As(err, &failed) || !strings.Contains(err.Error(), path+c.want) || !reflect.DeepEqual(failed.Remove, []string{path}) {
				t.Fatalf("%s, start %d: SyncFailure() = %v, want %s%s, which the operator removes", name, start, err, path, c.want)
			}
		}
		if got := readOrAbsent(t, path); got != c.content {
			t.Fatalf("%s: run mark = %q, want %q left alone", name, got, c.content)
		}
	}
}

// A run mark that ARS cannot read or believe now may be believed later, once a
// disk error passed or the operator took a permission away. So the ARS that it
// stops leaves an empty runtime record empty. Filled, the record would pass
// for the lost one, and the next ARS of the same boot would write again.
func TestAnARSThatDoesNotBelieveTheRunMarkLeavesTheRecordEmpty(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	path := writeRunMarkAt(t, storageRoot, bootA, recordPath)
	must(t, os.Chmod(path, 0o620))
	captureLog(t)
	for start := 1; start <= 2; start++ {
		must(t, restartARS(t, runtimeDir, storageRoot))
		var failed EarlierSyncFailedError
		if err := SyncFailure(); !errors.As(err, &failed) || !strings.Contains(err.Error(), path+" has mode 0620: ") {
			t.Fatalf("start %d: SyncFailure() = %v, want the run mark refused", start, err)
		}
		if got := readOrAbsent(t, recordPath); got != "" {
			t.Fatalf("start %d: the runtime record of the stopped ARS holds %d bytes, want none", start, len(got))
		}
	}
	must(t, os.Chmod(path, 0o600))
	logged := captureLog(t)
	must(t, restartARS(t, runtimeDir, storageRoot))
	requireLostRecord(t, "once the run mark is believed", logged.String(), recordPath)
}

// Only a power loss leaves an empty run mark, so the host booted since, and
// ARS writes again without a step from the operator, also where it can read no
// boot ID. An empty one that others can write is not believed either.
func TestAnEmptyRunMarkCountsAsNone(t *testing.T) {
	clearSyncFailure(t)
	for _, bootID := range []string{bootB, ""} {
		useBootID(t, bootID)
		runtimeDir, storageRoot := t.TempDir(), t.TempDir()
		path := filepath.Join(storageRoot, runMarkName)
		must(t, os.WriteFile(path, nil, 0o600))
		must(t, restartARS(t, runtimeDir, storageRoot))
		if err := SyncFailure(); err != nil {
			t.Fatalf("boot ID %q: SyncFailure() = %v, want none", bootID, err)
		}
		mark := parseRunMark(t, path)
		if mark.BootID != bootID || mark.RuntimeRecord != filepath.Join(runtimeDir, runtimeRecordName) {
			t.Fatalf("boot ID %q: run mark = %+v, want this ARS's own for %s", bootID, mark, runtimeDir)
		}
	}
	storageRoot := t.TempDir()
	path := filepath.Join(storageRoot, runMarkName)
	must(t, os.WriteFile(path, nil, 0o600))
	must(t, os.Chmod(path, 0o606))
	captureLog(t)
	must(t, restartARS(t, t.TempDir(), storageRoot))
	if err := SyncFailure(); err == nil || !strings.Contains(err.Error(), path+" has mode 0606: ") {
		t.Fatalf("SyncFailure() = %v, want an empty run mark that others can write refused", err)
	}
}

// writeRunMarkWithIDAt leaves in dir the run mark of an ARS that did not end
// in order and wrote runID into recordPath.
func writeRunMarkWithIDAt(t *testing.T, dir, bootID, recordPath, runID string) string {
	t.Helper()
	path := filepath.Join(dir, runMarkName)
	payload, err := json.Marshal(runMark{ID: runID, BootID: bootID, RuntimeRecord: recordPath})
	if err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(path, payload, 0o600))
	return path
}

// A run mark with a run ID names its own runtime record. A record with
// another ID, or with none while the mark names one, counts as lost: the
// start stops its writes with the lost record's line and leaves both files.
func TestARecordWithAnotherRunIDCountsAsLost(t *testing.T) {
	const runA, runB = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	useBootID(t, bootA)
	captureLog(t)
	clearSyncFailure(t)
	for name, c := range map[string]struct {
		record string
		named  string
		ok     bool
	}{
		"the record with the same run ID":        {string(cleanRuntimeRecord(runA, bootA)), "", true},
		"the record with another run ID":         {string(cleanRuntimeRecord(runB, bootA)), "", false},
		"an earlier version's blank record":      {string(blankRuntimeRecord()), "", false},
		"the record missing":                     {"", "", false},
		"a failure record of an earlier version": {string(runtimeRecordPage(syncFailureMarker{BootID: bootA, Error: "sync x: input/output error"})), "", false},
		"a failure record with another run ID": {string(runtimeRecordPage(syncFailureMarker{
			ID: runB, BootID: bootA, Error: "sync x: input/output error",
		})), "", false},
		"a record at another path": {string(cleanRuntimeRecord(runA, bootA)), "/run/other/" + runtimeRecordName, false},
		"a local failure record with the mark at another path": {string(runtimeRecordPage(syncFailureMarker{
			ID: runA, BootID: bootA, Error: "sync x: input/output error",
		})), "/run/other/" + runtimeRecordName, false},
	} {
		t.Run(name, func(t *testing.T) {
			runtimeDir, storageRoot := t.TempDir(), t.TempDir()
			recordPath := filepath.Join(runtimeDir, runtimeRecordName)
			named := recordPath
			if c.named != "" {
				named = c.named
			}
			if c.record != "" {
				writeRuntimeRecordAt(t, runtimeDir, []byte(c.record))
			}
			runMarkPath := writeRunMarkWithIDAt(t, storageRoot, bootA, named, runA)
			logged := captureLog(t)
			if err := restartARS(t, runtimeDir, storageRoot); err != nil {
				t.Fatal(err)
			}
			if c.ok {
				if err := SyncFailure(); err != nil || logged.String() != "" {
					t.Fatalf("SyncFailure() = %v, log %q, want writes", err, logged.String())
				}
				finishARS()
				return
			}
			requireLostRecord(t, name, logged.String(), named)
			if len(WithheldRegistrations()) != 0 {
				t.Fatalf("withheld %v, want none from a record that is not this ARS's", WithheldRegistrations())
			}
			later := filepath.Join(storageRoot, "later")
			if err := WriteFileAtomically(later, []byte("later\n"), ".write-test-", storageRoot); err == nil || err.Error() != SyncFailure().Error() {
				t.Fatalf("write = %v, want it refused with %v", err, SyncFailure())
			}
			if c.record != "" && readOrAbsent(t, recordPath) != c.record {
				t.Fatalf("the runtime record changed to %q, want it kept", readOrAbsent(t, recordPath))
			}
			if got := readOrAbsent(t, runMarkPath); got != string(mustJSON(t, runMark{ID: runA, BootID: bootA, RuntimeRecord: named})) {
				t.Fatalf("the run mark changed to %q, want it kept", got)
			}
			finishARS()
		})
	}
}

// mustJSON marshals v for a test.
func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A run mark without a run ID is one of an earlier version: it goes by the
// earlier rule, whatever the record holds. A run mark with a run ID and a
// record of the earlier version counts as lost.
func TestAnEarlierVersionsRunMarkGoesByItsEarlierRule(t *testing.T) {
	const runA, runB = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	useBootID(t, bootA)
	clearSyncFailure(t)
	for name, c := range map[string]struct {
		mark   func(t *testing.T, storageRoot, recordPath string) string
		record string
		want   string // "", "writes", "failure" or "lost"
	}{
		"an earlier mark and an earlier blank record": {
			mark: func(t *testing.T, storageRoot, recordPath string) string {
				return writeRunMarkAt(t, storageRoot, bootA, recordPath)
			},
			record: string(blankRuntimeRecord()), want: "writes",
		},
		"an earlier mark and a record with a run ID": {
			mark: func(t *testing.T, storageRoot, recordPath string) string {
				return writeRunMarkAt(t, storageRoot, bootA, recordPath)
			},
			record: string(cleanRuntimeRecord(runA, bootA)), want: "writes",
		},
		"an earlier mark and a failure record with a run ID": {
			mark: func(t *testing.T, storageRoot, recordPath string) string {
				return writeRunMarkAt(t, storageRoot, bootA, recordPath)
			},
			record: string(runtimeRecordPage(syncFailureMarker{ID: runA, BootID: bootA, Error: "sync x: input/output error"})), want: "failure",
		},
		"a mark with a run ID and an earlier blank record": {
			mark: func(t *testing.T, storageRoot, recordPath string) string {
				return writeRunMarkWithIDAt(t, storageRoot, bootA, recordPath, runA)
			},
			record: string(blankRuntimeRecord()), want: "lost",
		},
		"a mark with a run ID and an earlier failure record": {
			mark: func(t *testing.T, storageRoot, recordPath string) string {
				return writeRunMarkWithIDAt(t, storageRoot, bootA, recordPath, runA)
			},
			record: string(runtimeRecordPage(syncFailureMarker{BootID: bootA, Error: "sync x: input/output error"})), want: "lost",
		},
		"an earlier boot's mark with a run ID and a failure record with another ID": {
			mark: func(t *testing.T, storageRoot, recordPath string) string {
				return writeRunMarkWithIDAt(t, storageRoot, bootB, recordPath, runA)
			},
			record: string(runtimeRecordPage(syncFailureMarker{ID: runB, BootID: bootA, Error: "sync x: input/output error"})),
			want:   "failure",
		},
	} {
		t.Run(name, func(t *testing.T) {
			runtimeDir, storageRoot := t.TempDir(), t.TempDir()
			recordPath := filepath.Join(runtimeDir, runtimeRecordName)
			writeRuntimeRecordAt(t, runtimeDir, []byte(c.record))
			c.mark(t, storageRoot, recordPath)
			logged := captureLog(t)
			if err := restartARS(t, runtimeDir, storageRoot); err != nil {
				t.Fatal(err)
			}
			switch c.want {
			case "writes":
				if err := SyncFailure(); err != nil || logged.String() != "" {
					t.Fatalf("SyncFailure() = %v, log %q, want writes by the earlier rule", err, logged.String())
				}
			case "failure":
				if err := SyncFailure(); err == nil ||
					!strings.Contains(err.Error(), "recorded by an earlier ARS process since the host started: sync x: input/output error") {
					t.Fatalf("SyncFailure() = %v, want the recorded failure by the earlier rule", err)
				}
			case "lost":
				requireLostRecord(t, name, logged.String(), recordPath)
			}
			finishARS()
		})
	}
}

// End to end: two ARS storages share one runtime folder. The first ARS is
// killed in a sync of its index directory, its runtime record is lost, and
// the second ARS, on another storage, fills that folder with a new record.
// The first storage's run mark still names the lost record, so the first ARS
// does not take the second ARS's record for its own and stops its writes.
func TestAnARSLostRecordBesideAnotherARSOnTheSameRuntimeFolderStopsWrites(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot, indexDir := killARS(t, "while the index directory syncs")
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	firstMark := parseRunMark(t, filepath.Join(storageRoot, runMarkName))
	if firstMark.ID == "" || firstMark.RuntimeRecord != recordPath {
		t.Fatalf("run mark of the killed ARS = %+v, want record %s", firstMark, recordPath)
	}
	if err := os.Remove(recordPath); err != nil {
		t.Fatal(err)
	}

	// Another ARS, on another storage, with the same runtime folder, fills a
	// new record with a run ID of its own and ends in order.
	otherStorage, otherRuntime := t.TempDir(), runtimeDir
	if err := restartARS(t, otherRuntime, otherStorage); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err != nil {
		t.Fatalf("the other ARS starts stopped: %v", err)
	}
	otherRecord, found := readRuntimeRecord(t, otherRuntime)
	if found || !runIDPattern.MatchString(otherRecord.ID) || otherRecord.ID == firstMark.ID {
		t.Fatalf("the other ARS's record = %+v, %v, want a clean record with a new run ID", otherRecord, found)
	}
	finishARS()
	keptRecord := readOrAbsent(t, recordPath)

	// The first ARS starts again on its storage, in the same boot. The record
	// the mark names was lost and another ARS's record is there now.
	logged := captureLog(t)
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	requireLostRecord(t, "the first ARS with another ARS's record", logged.String(), recordPath)
	if got := readOrAbsent(t, recordPath); got != keptRecord {
		t.Fatalf("the runtime record changed to %q, want the other ARS's record %q kept", got, keptRecord)
	}
	if got := parseRunMark(t, filepath.Join(storageRoot, runMarkName)); got.ID != firstMark.ID {
		t.Fatalf("the run mark now has ID %s, want the killed ARS's %s kept", got.ID, firstMark.ID)
	}
	later := filepath.Join(storageRoot, "later")
	if err := WriteFileAtomically(later, []byte("later\n"), ".write-test-", storageRoot); err == nil ||
		err.Error() != SyncFailure().Error() {
		t.Fatalf("write = %v, want it refused with %v", err, SyncFailure())
	}
	finishARS()

	// Only after the reboot does the first ARS write again, with a run ID of
	// its own.
	useBootID(t, bootB)
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() after a reboot = %v, want none", err)
	}
	after := parseRunMark(t, filepath.Join(storageRoot, runMarkName))
	record, found := readRuntimeRecord(t, runtimeDir)
	if found || record.ID != after.ID || after.BootID != bootB {
		t.Fatalf("after a reboot: run mark %+v, record %+v, %v, want matching new run ID", after, record, found)
	}
	finishARS()
}

// After an orderly end the runtime record may hold the earlier run ID and the
// run mark is gone. The next start writes its new run ID into the record
// first and then its run mark, so a kill after any step leaves either no run
// mark or a run mark whose ID the record holds, and the next start writes
// again without a step from the operator.
func TestAnOrderlyRestartIsNotRefusedAfterAKillBetweenItsStartupWrites(t *testing.T) {
	const runOld, runNew = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	useBootID(t, bootA)
	clearSyncFailure(t)
	for name, c := range map[string]struct {
		record  []byte
		runMark bool
	}{
		"before the record gets its new run ID":                    {cleanRuntimeRecord(runOld, bootA), false},
		"after the record got its new run ID, before the run mark": {cleanRuntimeRecord(runNew, bootA), false},
		"after the run mark, before it was synced":                 {cleanRuntimeRecord(runNew, bootA), true},
	} {
		t.Run(name, func(t *testing.T) {
			runtimeDir, storageRoot := t.TempDir(), t.TempDir()
			recordPath := filepath.Join(runtimeDir, runtimeRecordName)
			writeRuntimeRecordAt(t, runtimeDir, c.record)
			if c.runMark {
				writeRunMarkWithIDAt(t, storageRoot, bootA, recordPath, runNew)
			}
			logged := captureLog(t)
			if err := restartARS(t, runtimeDir, storageRoot); err != nil {
				t.Fatal(err)
			}
			if err := SyncFailure(); err != nil || logged.String() != "" {
				t.Fatalf("SyncFailure() = %v, log %q, want writes", err, logged.String())
			}
			mark := parseRunMark(t, filepath.Join(storageRoot, runMarkName))
			record, found := readRuntimeRecord(t, runtimeDir)
			if found || record.ID != mark.ID {
				t.Fatalf("record = %+v, %v, run mark = %+v, want matching new run IDs", record, found, mark)
			}
			finishARS()
		})
	}
}

// ARS does not start when it cannot draw a run ID, and leaves no run mark
// and no record written.
func TestARSDoesNotStartWithoutARunID(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	previous := cryptorand.Reader
	cryptorand.Reader = failingRunIDReader{}
	t.Cleanup(func() { cryptorand.Reader = previous })
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	err := OpenSyncFailureRecords(runtimeDir, storageRoot)
	if err == nil || !strings.HasPrefix(err.Error(), "ARS cannot draw a run ID: ") {
		t.Fatalf("OpenSyncFailureRecords = %v, want it to fail drawing the run ID", err)
	}
	if err := SyncFailure(); err != nil || runtimeRecord != nil {
		t.Fatalf("SyncFailure() = %v, runtime record %v, want nothing kept", err, runtimeRecord)
	}
	if _, err := os.Lstat(filepath.Join(storageRoot, runMarkName)); !os.IsNotExist(err) {
		t.Fatalf("the run mark is there after a failed start (%v), want none", err)
	}
	if data := readOrAbsent(t, filepath.Join(runtimeDir, runtimeRecordName)); data != "" {
		t.Fatalf("the runtime record holds %q after a failed start, want it empty", data)
	}
}

// An earlier run mark that ARS cannot remove stops its start before it writes
// the new record or mark.
func TestAnEarlierRunMarkThatCannotBeRemovedStopsStartup(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes a file from a read-only directory")
	}
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	writeRuntimeRecordAt(t, runtimeDir, cleanRuntimeRecord("0123456789abcdef0123456789abcdef", bootA))
	markPath := writeRunMarkWithIDAt(t, storageRoot, bootA, recordPath, "0123456789abcdef0123456789abcdef")
	if err := os.Chmod(storageRoot, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(storageRoot, 0o700); err != nil {
			t.Errorf("restore storage root mode: %v", err)
		}
	})
	err := OpenSyncFailureRecords(runtimeDir, storageRoot)
	want := "ARS cannot remove its earlier run mark " + markPath + ": "
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("OpenSyncFailureRecords = %v, want %q", err, want)
	}
	if err := SyncFailure(); err != nil || runtimeRecord != nil {
		t.Fatalf("SyncFailure() = %v, runtime record %v, want nothing kept", err, runtimeRecord)
	}
}

// At a start with an earlier clean run mark, ARS removes that mark before it
// writes its new run ID into the runtime record, so a kill between the two
// leaves no mark that names another ID.
func TestARestartRemovesTheEarlierRunMarkBeforeItsNewRecord(t *testing.T) {
	const runID = "0123456789abcdef0123456789abcdef"
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	writeRuntimeRecordAt(t, runtimeDir, cleanRuntimeRecord(runID, bootA))
	markPath := writeRunMarkWithIDAt(t, storageRoot, bootA, recordPath, runID)
	overwrite := overwriteRuntimeRecord
	t.Cleanup(func() { overwriteRuntimeRecord = overwrite })
	checked := false
	overwriteRuntimeRecord = func(record *os.File, page []byte) (int, error) {
		if !checked {
			checked = true
			if _, err := os.Lstat(markPath); !os.IsNotExist(err) {
				t.Errorf("the earlier run mark is there when the new record is written (%v)", err)
			}
		}
		return overwrite(record, page)
	}
	if err := restartARS(t, runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	if !checked {
		t.Fatal("the runtime record was not written at startup")
	}
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() = %v, want writes", err)
	}
	finishARS()
}

// At a start after an orderly end, the new start overwrites the earlier
// clean record with its new run ID before it writes its run mark. A kill at
// any byte of that overwrite leaves a clean record with a run ID in ARS's
// form and no run mark, so the next start writes again.
func TestACutCleanRecordAtStartupStillStarts(t *testing.T) {
	const runOld, runNew = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	useBootID(t, bootA)
	clearSyncFailure(t)
	oldClean := cleanRuntimeRecord(runOld, bootA)
	newClean := cleanRuntimeRecord(runNew, bootA)
	for cut := 0; cut <= len(bytes.TrimRight(newClean, " ")); cut++ {
		t.Run(fmt.Sprintf("%d bytes", cut), func(t *testing.T) {
			runtimeDir, storageRoot := t.TempDir(), t.TempDir()
			record := append(append([]byte(nil), newClean[:cut]...), oldClean[cut:]...)
			var decoded syncFailureMarker
			if err := json.Unmarshal(bytes.TrimRight(record, " "), &decoded); err != nil || !runIDPattern.MatchString(decoded.ID) {
				t.Fatalf("the cut record holds no run ID in ARS's form: %q, %v", bytes.TrimRight(record, " "), err)
			}
			writeRuntimeRecordAt(t, runtimeDir, record)
			if err := restartARS(t, runtimeDir, storageRoot); err != nil {
				t.Fatal(err)
			}
			if err := SyncFailure(); err != nil {
				t.Fatalf("SyncFailure() after a kill between the record writes = %v, want writes", err)
			}
			mark := parseRunMark(t, filepath.Join(storageRoot, runMarkName))
			after, found := readRuntimeRecord(t, runtimeDir)
			if found || after.ID != mark.ID {
				t.Fatalf("record = %+v, %v, run mark = %+v, want matching new run IDs", after, found, mark)
			}
			finishARS()
		})
	}
}

// A record with a run ID that names a failed registration is not a clean
// record, even when it names no error and no sync under way.
func TestARecordThatNamesAFailedRegistrationIsNotClean(t *testing.T) {
	record := syncFailureMarker{
		ID:                 "0123456789abcdef0123456789abcdef",
		BootID:             bootA,
		FailedRegistration: registrationA,
	}
	if record.clean() {
		t.Fatalf("record %+v counts as clean, want it a failed record", record)
	}
}

// A failed sync records its run ID in the runtime record too. When no marker
// file can be written, the restart still reports the failed sync, not a lost
// record, because the record carries the run ID of the run mark.
func TestAFailureRecordKeepsItsRunIDWhenNoMarkerCanBeWritten(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	recordSyncs(t, filepath.Join(storageRoot, "watched"), func(name string, isDir bool) bool { return !isDir })
	captureLog(t)
	if err := startARS(runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	previous := writeMarkerFile
	t.Cleanup(func() { writeMarkerFile = previous })
	writeMarkerFile = func(string, []byte) error { return errors.New("synthetic marker failure") }
	if err := WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".write-test-", storageRoot); err == nil {
		t.Fatal("the write with a failed sync succeeded")
	}
	writeMarkerFile = previous
	if err := restartARS(t, runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	want := "ARS stopped writing after a sync of its storage failed " +
		"(recorded by an earlier ARS process since the host started: synthetic sync failure); " +
		"reboot the host, then restart ARS"
	if err := SyncFailure(); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("SyncFailure() = %v, want %q", err, want)
	}
	finishARS()
}

// An orderly end leaves the runtime record exactly as an earlier version left
// it, 4096 spaces, and removes the run mark. The next start writes again with
// a new run ID.
func TestAnOrderlyEndLeavesTheRuntimeRecordSpacesAndTheNextStartWrites(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	must(t, restartARS(t, runtimeDir, storageRoot))
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	runMarkPath := filepath.Join(storageRoot, runMarkName)
	first := parseRunMark(t, runMarkPath)
	finishARS()
	raw, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, blankRuntimeRecord()) {
		t.Fatalf("runtime record after an orderly end = %q, want 4096 spaces", raw)
	}
	if _, err := os.Lstat(runMarkPath); !os.IsNotExist(err) {
		t.Fatalf("the run mark is still there after an orderly end (%v)", err)
	}
	must(t, restartARS(t, runtimeDir, storageRoot))
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() at the next start = %v, want none", err)
	}
	next := parseRunMark(t, runMarkPath)
	if next.ID == first.ID {
		t.Fatalf("the next start kept run ID %s, want a new one", next.ID)
	}
	record, found := readRuntimeRecord(t, runtimeDir)
	if found || record.ID != next.ID {
		t.Fatalf("runtime record = %+v, %v, want a clean record with the new run ID %s", record, found, next.ID)
	}
	finishARS()
}

// FinishSyncs removes the run mark before it empties the runtime record. A
// kill between those two steps leaves no run mark and a clean record with its
// run ID, and the next start writes again.
func TestAKillBetweenTheOrderlyEndStepsStillLetsTheNextStartWrite(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	must(t, restartARS(t, runtimeDir, storageRoot))
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	runMarkPath := filepath.Join(storageRoot, runMarkName)
	first := parseRunMark(t, runMarkPath)
	before, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	overwrite := overwriteRuntimeRecord
	t.Cleanup(func() { overwriteRuntimeRecord = overwrite })
	checked := false
	overwriteRuntimeRecord = func(record *os.File, page []byte) (int, error) {
		if bytes.Equal(page, blankRuntimeRecord()) {
			checked = true
			if _, err := os.Lstat(runMarkPath); !os.IsNotExist(err) {
				t.Errorf("the run mark is there when the record is being emptied (%v)", err)
			}
			if got, err := os.ReadFile(recordPath); err != nil || !bytes.Equal(got, before) {
				t.Errorf("the record is %q, %v when the run mark went, want the clean record with run ID %s", got, err, first.ID)
			}
			return 0, nil
		}
		return overwrite(record, page)
	}
	finishARS()
	overwriteRuntimeRecord = overwrite
	if !checked {
		t.Fatal("FinishSyncs did not empty the runtime record")
	}
	if _, err := os.Lstat(runMarkPath); !os.IsNotExist(err) {
		t.Fatalf("the run mark is still there after the kill between the steps (%v)", err)
	}
	if got, err := os.ReadFile(recordPath); err != nil || !bytes.Equal(got, before) {
		t.Fatalf("the record after the kill between the steps is %q, %v, want the clean record with its run ID", got, err)
	}
	must(t, restartARS(t, runtimeDir, storageRoot))
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() at the next start = %v, want none", err)
	}
	next := parseRunMark(t, runMarkPath)
	if next.ID == first.ID {
		t.Fatalf("the next start kept run ID %s, want a new one", next.ID)
	}
	record, found := readRuntimeRecord(t, runtimeDir)
	if found || record.ID != next.ID {
		t.Fatalf("runtime record = %+v, %v, want a clean record with run ID %s", record, found, next.ID)
	}
	finishARS()
}

// When its writes are stopped, an orderly end changes neither the runtime
// record nor the run mark.
func TestAnOrderlyEndWithStoppedWritesLeavesBothFilesAsTheyAre(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	failOneSync(t, runtimeDir, storageRoot)
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	runMarkPath := filepath.Join(storageRoot, runMarkName)
	recordBefore, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	markBefore, err := os.ReadFile(runMarkPath)
	if err != nil {
		t.Fatal(err)
	}
	logged := captureLog(t)
	finishARS()
	if logged.String() != "" {
		t.Fatalf("log at an orderly end with stopped writes = %q, want nothing", logged.String())
	}
	recordAfter, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	markAfter, err := os.ReadFile(runMarkPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(recordAfter, recordBefore) || !bytes.Equal(markAfter, markBefore) {
		t.Fatalf("an orderly end with stopped writes changed the record or run mark")
	}
}

// A runtime record that cannot be emptied after the run mark went is logged,
// and ARS still ends normally. The clean record keeps its run ID, so an
// earlier version of ARS keeps its writes stopped until the host reboots.
func TestAnOrderlyEndWithARuntimeRecordThatCannotBeEmptiedIsLogged(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	must(t, restartARS(t, runtimeDir, storageRoot))
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	runMarkPath := filepath.Join(storageRoot, runMarkName)
	before, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	logged := captureLog(t)
	overwrite := overwriteRuntimeRecord
	t.Cleanup(func() { overwriteRuntimeRecord = overwrite })
	overwriteRuntimeRecord = func(record *os.File, page []byte) (int, error) {
		if bytes.Equal(page, blankRuntimeRecord()) {
			return 0, errors.New("synthetic record failure")
		}
		return overwrite(record, page)
	}
	finishARS()
	overwriteRuntimeRecord = overwrite
	want := "ARS could not empty its runtime record (synthetic record failure); an earlier version of ARS keeps its writes stopped until the host reboots\n"
	if logged.String() != want {
		t.Fatalf("log = %q, want %q", logged.String(), want)
	}
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() after the end = %v, want none", err)
	}
	if _, err := os.Lstat(runMarkPath); !os.IsNotExist(err) {
		t.Fatalf("the run mark is still there after the record could not be emptied (%v)", err)
	}
	after, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Fatalf("runtime record = %q, want the clean record %q unchanged", after, before)
	}
}
