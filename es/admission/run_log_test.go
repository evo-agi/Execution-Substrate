package admission

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"execution-substrate/es/internal/runlog"
	"golang.org/x/sys/unix"
)

// leaveStdoutRecord leaves the record a supervisor would, of a run that printed
// printed.
func leaveStdoutRecord(t *testing.T, stagingRoot string, runID string, allocationID string, printed string) {
	t.Helper()
	log := runlog.NewDockerLog()
	_, _ = log.Write([]byte(printed))
	content, err := json.Marshal(runlog.NewRecord(runID, allocationID, log.End()))
	if err != nil {
		t.Fatal(err)
	}
	writeStdoutRecordContent(t, stagingRoot, runID, string(content))
}

func writeStdoutRecordContent(t *testing.T, stagingRoot string, runID string, content string) string {
	t.Helper()
	folder := filepath.Join(stagingRoot, runID, "run", "platform")
	if err := os.MkdirAll(folder, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(folder, "stdout-record.json")
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}

// logOfRun is a service whose Nomad holds log for the one run of the test.
func logOfRun(t *testing.T, clientStatus string, taskState string, log []byte) *Service {
	t.Helper()
	const job = "/v1/job/exec-" + testLogRunID
	return &Service{
		cfg: minimalLifecycleConfig(t),
		nomadClient: newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case job:
				_, _ = w.Write([]byte(`{"ID":"exec-` + testLogRunID + `","Status":"running",` + testSubmitterJobMeta + `}`))
			case job + "/allocations":
				_, _ = w.Write([]byte(`[{"ID":"alloc-1","ModifyIndex":1}]`))
			case "/v1/allocation/alloc-1":
				_, _ = fmt.Fprintf(w, `{"ID":"alloc-1","ClientStatus":%q,"TaskStates":{"task":{"State":%q}}}`, clientStatus, taskState)
			case "/v1/client/fs/logs/alloc-1":
				_, _ = w.Write(log)
			default:
				t.Errorf("unexpected Nomad path %q", r.URL.Path)
			}
		})),
	}
}

const testLogRunID = "run-0123456789abcdef"

// The caller of a run's log learns whether it is complete, and never gets an
// incomplete one that it did not ask for.
func TestLogsAreCompleteOrSayThatTheyAreNot(t *testing.T) {
	const printed = "one\ntwo\nthree\n"
	tooLong := bytes.Repeat([]byte("0123456789abcde\n"), 64<<20/16+1)
	atLimit := string(tooLong[:64<<20])
	incomplete := func(reason string) *Error {
		return &Error{
			Status:  http.StatusConflict,
			Code:    "logs_incomplete",
			Message: reason + ": ask again with ?allow_incomplete=true to get what is there",
		}
	}
	missing := incomplete("parts of the run's log are missing")
	noRecord := incomplete("ES has no record of what the run printed, so its log may be incomplete")
	overLimit := &Error{
		Status:  http.StatusConflict,
		Code:    "logs_too_large",
		Message: "the run's logs are over 64 MiB: print less, or write the output to /execution/run/result",
	}
	unreadable := &Error{
		Status:  http.StatusConflict,
		Code:    "logs_unavailable",
		Message: "ES could not read its record of what the run printed: ask again",
	}
	leave := func(runID string, allocationID string, printed string) func(*testing.T, string) {
		return func(t *testing.T, stagingRoot string) {
			leaveStdoutRecord(t, stagingRoot, runID, allocationID, printed)
		}
	}
	record := leave(testLogRunID, "alloc-1", printed)
	changed := func(change func(t *testing.T, path string)) func(*testing.T, string) {
		return func(t *testing.T, stagingRoot string) {
			record(t, stagingRoot)
			change(t, filepath.Join(stagingRoot, testLogRunID, "run", "platform", "stdout-record.json"))
		}
	}
	chmod := func(mode os.FileMode, of func(path string) string) func(*testing.T, string) {
		return changed(func(t *testing.T, path string) {
			if err := os.Chmod(of(path), mode); err != nil {
				t.Fatal(err)
			}
		})
	}
	itself := func(path string) string { return path }
	// The test cannot give a file to another user, but to another of its groups.
	giveAway := func(of func(path string) string) func(*testing.T, string) {
		return changed(func(t *testing.T, path string) {
			groups, err := os.Getgroups()
			if err != nil {
				t.Fatal(err)
			}
			for _, group := range groups {
				if group == os.Getegid() || os.Chown(of(path), -1, group) != nil {
					continue
				}
				return
			}
			t.Skip("this user has only one group")
		})
	}

	for _, test := range []struct {
		name   string
		log    string
		record func(t *testing.T, stagingRoot string)
		// clientStatus and taskState are Nomad's, "complete" and "dead" when
		// left out.
		clientStatus, taskState string
		complete                bool
		refusal                 *Error
	}{
		{name: "complete", log: printed, record: record, complete: true},
		{name: "complete while Nomad still ends the run", log: printed, record: record, clientStatus: "running", complete: true},
		{name: "complete with nothing printed", record: leave(testLogRunID, "alloc-1", ""), complete: true},
		{name: "a byte that Docker replaced", log: "one\ntwo\ufffd\nthree\n", record: leave(testLogRunID, "alloc-1", "one\ntwo\xff\nthree\n"), complete: true},
		{name: "characters are missing from a log that Docker made longer", log: "\ufffd\ufffd\n", record: leave(testLogRunID, "alloc-1", "\xff東\xff\n"), refusal: missing},
		{name: "other characters", log: "東\n", record: leave(testLogRunID, "alloc-1", "京\n"), refusal: missing},
		{name: "the end is missing", log: "one\ntwo\n", record: record, refusal: missing},
		{name: "the middle is missing", log: "one\nthree\n", record: record, refusal: missing},
		{name: "the start is missing", log: "two\nthree\n", record: record, refusal: missing},
		{name: "everything is missing", record: record, refusal: missing},
		{name: "more than the run printed", log: printed + "four\n", record: record, refusal: missing},
		{name: "no record", log: printed, record: func(*testing.T, string) {}, refusal: noRecord},
		{name: "no record and no log", record: func(*testing.T, string) {}, refusal: noRecord},
		{name: "the record of another start", log: printed, record: leave(testLogRunID, "alloc-2", printed), refusal: noRecord},
		{name: "the record of another run", log: printed, refusal: noRecord, record: changed(func(t *testing.T, path string) {
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, bytes.ReplaceAll(content, []byte(testLogRunID), []byte("run-fedcba9876543210")), 0o640); err != nil {
				t.Fatal(err)
			}
		})},
		{name: "a damaged record", log: printed, record: changed(func(t *testing.T, path string) {
			if err := os.Truncate(path, 20); err != nil {
				t.Fatal(err)
			}
		}), refusal: noRecord},
		{name: "a record that others can write", log: printed, record: chmod(0o660, itself), refusal: unreadable},
		{name: "a record in a folder that others can write", log: printed, record: chmod(0o770, filepath.Dir), refusal: unreadable},
		{name: "a record of another owner", log: printed, record: giveAway(itself), refusal: unreadable},
		{name: "a record in a folder of another owner", log: printed, record: giveAway(filepath.Dir), refusal: unreadable},
		{name: "a record that is a link", log: printed, record: changed(func(t *testing.T, path string) {
			if err := os.Rename(path, path+".moved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".moved", path); err != nil {
				t.Fatal(err)
			}
		}), refusal: unreadable},
		{name: "a record that is too long", log: printed, record: changed(func(t *testing.T, path string) {
			if err := os.Truncate(path, 4<<10+1); err != nil {
				t.Fatal(err)
			}
		}), refusal: unreadable},
		{name: "at the limit", log: atLimit, record: leave(testLogRunID, "alloc-1", atLimit), complete: true},
		{name: "over the limit", log: string(tooLong), record: leave(testLogRunID, "alloc-1", string(tooLong)), refusal: overLimit},
		{name: "over the limit without a record", log: string(tooLong), record: func(*testing.T, string) {}, refusal: overLimit},
		{name: "over the limit when it was printed", log: printed, record: leave(testLogRunID, "alloc-1", string(tooLong)), refusal: overLimit},
		{name: "a run that goes on", log: "one\n", record: func(*testing.T, string) {}, clientStatus: "running", taskState: "running"},
		{name: "a run that goes on, with its record already there", log: printed, record: record, clientStatus: "running", taskState: "running"},
		{name: "over the limit in a run that goes on", log: string(tooLong), record: func(*testing.T, string) {}, clientStatus: "running", taskState: "running", refusal: overLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.clientStatus == "" {
				test.clientStatus = "complete"
			}
			if test.taskState == "" {
				test.taskState = "dead"
			}
			service := logOfRun(t, test.clientStatus, test.taskState, []byte(test.log))
			test.record(t, service.cfg.Execution.StagingRootDir)

			got, refusal := service.Logs(testCallerContext(), testLogRunID)
			if !reflect.DeepEqual(refusal, test.refusal) {
				t.Fatalf("refusal = %+v, want %+v", refusal, test.refusal)
			}
			allowed, err := service.LogsAllowingIncomplete(testCallerContext(), testLogRunID)
			if err != nil {
				t.Fatalf("with incomplete logs allowed: %+v", err)
			}
			want := test.log[:min(len(test.log), 64<<20)]
			if string(allowed.Payload) != want || allowed.Complete != test.complete {
				t.Fatalf("with incomplete logs allowed: %d bytes, complete = %t, want %d, %t", len(allowed.Payload), allowed.Complete, len(want), test.complete)
			}
			// An incomplete log does not say that the run goes on.
			if ended := allowed.OutcomeEvidence.ProviderTerminalObserved; ended == nil || *ended != (test.taskState == "dead") {
				t.Fatalf("the answer says that the run has ended = %v, and Nomad's task is %s", ended, test.taskState)
			}
			if test.refusal != nil {
				if got.Payload != nil || got.Complete {
					t.Fatalf("a refused log came back: %d bytes, complete = %t", len(got.Payload), got.Complete)
				}
			} else if !reflect.DeepEqual(got, allowed) {
				t.Fatalf("the log depends on what the caller allows: %+v and %+v", got, allowed)
			}
		})
	}
}

func TestReadWithRetries(t *testing.T) {
	changing := errors.New("the mounts change")
	for _, test := range []struct {
		name     string
		failures int
		failure  error
		reads    int
		err      error
	}{
		{"at once", 0, nil, 1, nil},
		{"after four failures", 4, changing, 5, nil},
		{"never", 100, changing, 5, changing},
		{"no file", 100, fmt.Errorf("open: %w", unix.ENOENT), 1, unix.ENOENT},
	} {
		t.Run(test.name, func(t *testing.T) {
			reads := 0
			content, err := readWithRetries(func() ([]byte, error) {
				reads++
				if reads <= test.failures {
					return nil, test.failure
				}
				return []byte("content"), nil
			})
			if !errors.Is(err, test.err) || (err == nil) != (string(content) == "content") || reads != test.reads {
				t.Fatalf("%q, %v after %d reads, want %v after %d", content, err, reads, test.err, test.reads)
			}
		})
	}
}

// A record that ES cannot read for a moment does not cost the caller the log. The
// record becomes readable while ES waits between its tries. On a busy machine
// that can come too late, so the test tries it several times.
func TestLogIsReturnedWhenItsRecordIsReadableALittleLater(t *testing.T) {
	const printed = "one\n"
	service := logOfRun(t, "complete", "dead", []byte(printed))
	leaveStdoutRecord(t, service.cfg.Execution.StagingRootDir, testLogRunID, "alloc-1", printed)
	path := filepath.Join(service.cfg.Execution.StagingRootDir, testLogRunID, "run", "platform", "stdout-record.json")
	var last *Error
	for range 5 {
		if err := os.Chmod(path, 0o666); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		time.AfterFunc(40*time.Millisecond, func() { done <- os.Chmod(path, 0o640) })
		got, err := service.Logs(testCallerContext(), testLogRunID)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if err == nil && got.Complete {
			return
		}
		last = err
	}
	t.Fatalf("the log was refused each time: %+v", last)
}

// A run whose staging folder is gone has no record, and ES does not guess.
func TestLogOfARunWithoutAStagingFolderIsNotCalledComplete(t *testing.T) {
	service := logOfRun(t, "complete", "dead", []byte("one\n"))
	service.cfg.Execution.StagingRootDir = filepath.Join(physicalTestTempDir(t), "gone")
	_, err := service.Logs(testCallerContext(), testLogRunID)
	if err == nil || err.Code != "logs_incomplete" || !strings.HasPrefix(err.Message, "ES has no record") {
		t.Fatalf("err = %+v, want logs_incomplete", err)
	}
}
