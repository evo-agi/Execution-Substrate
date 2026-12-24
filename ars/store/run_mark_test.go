package store

import (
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
	want := `{"boot_id":"` + bootA + `","runtime_record":"` + recordPath + `"}`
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

	finishARS()
	for _, dir := range []string{storageRoot, indexDir} {
		requireNoTemporaryFiles(t, dir, runMarkName)
	}
	// So the next ARS may use another runtime directory at once.
	must(t, restartARS(t, t.TempDir(), storageRoot, indexDir))
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() after an orderly end = %v, want none", err)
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
			want := `{"boot_id":"` + bootB + `","runtime_record":"` + filepath.Join(runtimeDir, runtimeRecordName) + `"}`
			if got := readOrAbsent(t, filepath.Join(storageRoot, runMarkName)); got != want {
				t.Fatalf("run mark after a reboot = %q, want %q", got, want)
			}
			if _, found := readRuntimeRecord(t, runtimeDir); found {
				t.Fatal("the runtime record holds something after a reboot")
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
		path := filepath.Join(storageRoot, runMarkName)
		must(t, restartARS(t, t.TempDir(), storageRoot))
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
		want := `{"boot_id":"` + bootID + `","runtime_record":"` + filepath.Join(runtimeDir, runtimeRecordName) + `"}`
		if got := readOrAbsent(t, path); got != want {
			t.Fatalf("boot ID %q: run mark = %q, want this ARS's own, %q", bootID, got, want)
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
