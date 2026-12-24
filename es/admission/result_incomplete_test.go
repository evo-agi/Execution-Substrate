package admission

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"execution-substrate/es/internal/ownershipnorm"

	"golang.org/x/sys/unix"
)

type resultRead func(context.Context, string) (ExecutionResultBundle, *Error)

// finishedRunWithEnd is a run that Nomad reports as over, whose supervisor
// handed the files back after the workload ended as end says.
func finishedRunWithEnd(t *testing.T, end ownershipnorm.WorkloadEnd) (*Service, executionLocator) {
	t.Helper()
	service, locator, layout := newResultTestService(t)
	writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("so far\n"), 0o600)
	marker := ownershipnorm.NewNormalizedMarker(locator.RunID, os.Getuid(), os.Getgid(), end, time.Now())
	writeOwnershipNormalizationMarker(t, layout.platformStageDir, marker, 0o600)
	service.nomadClient = terminalFailedNomadClient(t, locator.JobID(), 124)
	return service, locator
}

// requireIncompleteResult checks both reads of a run that did not end by
// itself: the plain one is refused with message, and the other returns the file
// and the end.
func requireIncompleteResult(t *testing.T, service *Service, runID string, end string, message string) {
	t.Helper()
	bundle, err := service.Result(testCallerContext(), runID)
	want := Error{Status: http.StatusConflict, Code: "result_incomplete", Message: message + ": ask again with ?allow_incomplete=true to get what is there"}
	if err == nil || *err != want || bundle.Payload != nil {
		t.Fatalf("a plain read of an incomplete result = %d bytes, %+v, want %+v", len(bundle.Payload), err, want)
	}
	bundle, err = service.ResultAllowingIncomplete(testCallerContext(), runID)
	if err != nil || string(bundle.WorkloadEnd) != end {
		t.Fatalf("the read that allows an incomplete result: end %q, %+v, want end %q", bundle.WorkloadEnd, err, end)
	}
	if got := readAdmissionResultBundleEntries(t, bundle.Payload)["summary.txt"]; got != "so far\n" {
		t.Fatalf("the incomplete result holds %q", got)
	}
}

// Only a workload that ended by itself has a result that a plain read
// returns. Every other end is refused unless the caller asks for it, on the
// read that keeps the result and on every later one.
func TestIncompleteResultIsReturnedOnlyWhenAskedFor(t *testing.T) {
	for end, message := range map[ownershipnorm.WorkloadEnd]string{
		"killed":        "the run was ended by a signal, for example because memory ran out, so its result may be incomplete",
		"timed_out":     "the run was stopped at its time limit, so its result may be incomplete",
		"stopped":       "the run was told to stop, so its result may be incomplete",
		"identity_lost": "the run was stopped because its identity helper ended, so its result may be incomplete",
	} {
		t.Run(string(end), func(t *testing.T) {
			service, locator := finishedRunWithEnd(t, end)
			requireIncompleteResult(t, service, locator.RunID, string(end), message)
			// The kept result says the same without the run's files and Nomad.
			if err := os.RemoveAll(filepath.Join(service.cfg.Execution.StagingRootDir, locator.RunID)); err != nil {
				t.Fatal(err)
			}
			service.nomadClient = (&fakeRunNomad{absent: true}).client(t)
			requireIncompleteResult(t, service, locator.RunID, string(end), message)
		})
	}

	t.Run("exited", func(t *testing.T) {
		service, locator := finishedRunWithEnd(t, "exited")
		for _, read := range []resultRead{service.Result, service.ResultAllowingIncomplete, service.Result} {
			bundle, err := read(testCallerContext(), locator.RunID)
			if err != nil || bundle.WorkloadEnd != "exited" || readAdmissionResultBundleEntries(t, bundle.Payload)["summary.txt"] != "so far\n" {
				t.Fatalf("end %q, %d bytes, %+v", bundle.WorkloadEnd, len(bundle.Payload), err)
			}
		}
	})

	// Status and logs keep a result too, before anyone reads it.
	for name, observe := range map[string]func(*Service, string) *Error{
		"status": func(service *Service, runID string) *Error {
			_, err := service.Status(testCallerContext(), runID)
			return err
		},
		"logs": func(service *Service, runID string) *Error {
			_, err := service.LogsAllowingIncomplete(testCallerContext(), runID)
			return err
		},
	} {
		t.Run("kept by "+name, func(t *testing.T) {
			service, locator := finishedRunWithEnd(t, "timed_out")
			service.nomadClient = runNomad(t, "dead", "failed")
			if err := observe(service, locator.RunID); err != nil {
				t.Fatal(err)
			}
			service.nomadClient = (&fakeRunNomad{absent: true}).client(t)
			requireIncompleteResult(t, service, locator.RunID, "timed_out", "the run was stopped at its time limit, so its result may be incomplete")
		})
	}
}

// runNomad is a Nomad that holds the test run's job in status jobStatus, with
// one allocation in allocationStatus, or none when that is empty.
func runNomad(t *testing.T, jobStatus string, allocationStatus string) *nomadClient {
	t.Helper()
	task := `{"State":"running"}`
	if allocationStatus == "complete" || allocationStatus == "failed" {
		task = `{"State":"dead","Events":[{"Type":"Terminated","ExitCode":1}]}`
	}
	return runNomadWithTask(t, jobStatus, allocationStatus, task)
}

// runNomadWithTask is runNomad with task as Nomad's state of the run's task.
func runNomadWithTask(t *testing.T, jobStatus string, allocationStatus string, task string) *nomadClient {
	t.Helper()
	const job = "/v1/job/exec-run-0123456789abcdef"
	return newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == job:
			_, _ = w.Write([]byte(`{"ID":"exec-run-0123456789abcdef","Status":"` + jobStatus + `",` + testSubmitterJobMeta + `}`))
		case r.URL.Path == job+"/allocations" && allocationStatus == "":
			_, _ = w.Write([]byte(`[]`))
		case r.URL.Path == job+"/allocations":
			_, _ = w.Write([]byte(`[{"ID":"alloc-1","ModifyIndex":1}]`))
		case r.URL.Path == "/v1/allocation/alloc-1":
			_, _ = w.Write([]byte(`{"ID":"alloc-1","ClientStatus":"` + allocationStatus + `","TaskStates":{"task":` + task + `}}`))
		case r.URL.Path == "/v1/client/fs/logs/alloc-1":
			_, _ = w.Write([]byte("logs\n"))
		default:
			t.Errorf("unexpected Nomad path %q", r.URL.Path)
		}
	}))
}

// Without a marker nothing says that the run's files are handed back, however
// finished the run looks. The answer is final only when no supervisor can
// write one any more.
func TestResultWithoutAMarkerIsLostOnlyOnceTheRunIsOver(t *testing.T) {
	for _, test := range []struct {
		job, allocation string
		want            string
	}{
		{"pending", "", "result_unavailable"},
		{"pending", "pending", "result_unavailable"},
		{"running", "", "result_unavailable"},
		{"running", "running", "result_unavailable"},
		{"running", "complete", "result_unavailable"},
		{"running", "failed", "result_unavailable"},
		// Nomad calls a cancelled job dead while its container still runs.
		{"dead", "running", "result_unavailable"},
		{"dead", "pending", "result_unavailable"},
		// The host of a lost allocation can come back with the run on it.
		{"dead", "lost", "result_unavailable"},
		{"dead", "unknown", "result_unavailable"},
		// Nomad removes a lost allocation before its job.
		{"dead", "", "result_unavailable"},
		{"dead", "complete", "result_lost"},
		{"dead", "failed", "result_lost"},
	} {
		t.Run(test.job+" "+test.allocation, func(t *testing.T) {
			service, locator, layout := newResultTestService(t)
			writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("half wri"), 0o600)
			service.nomadClient = runNomad(t, test.job, test.allocation)
			for _, read := range []resultRead{service.Result, service.ResultAllowingIncomplete} {
				bundle, err := read(testCallerContext(), locator.RunID)
				if err == nil || err.Status != http.StatusConflict || err.Code != test.want || bundle.Payload != nil {
					t.Fatalf("%d bytes, %+v, want 409 %s", len(bundle.Payload), err, test.want)
				}
				if test.want == "result_lost" && err.Message != "the run ended without handing its files back, so its result can never come: run it again" {
					t.Fatalf("message = %q", err.Message)
				}
			}
			assertDirectoryEmpty(t, service.cfg.Execution.ResultsRootDir)

			// None of these answers is kept: once the marker is there, the
			// result is too, if Nomad has seen the run end.
			writeOwnershipNormalizationMarker(t, layout.platformStageDir, validOwnershipNormalizationMarker(locator.RunID), 0o600)
			service.nomadClient = runNomad(t, "dead", "complete")
			if bundle, err := service.Result(testCallerContext(), locator.RunID); err != nil || bundle.WorkloadEnd != "exited" {
				t.Fatalf("with the marker: end %q, %+v", bundle.WorkloadEnd, err)
			}
		})
	}
}

// When Nomad has not seen the container of a finished task end, the run can
// still work and hand its files back, so its result is not lost.
func TestResultIsNotLostWhenNomadDidNotSeeTheRunEnd(t *testing.T) {
	const started = `"State":"dead","StartedAt":"2026-12-23T20:00:00Z","FinishedAt":"2026-12-23T20:01:00Z"`
	for name, test := range map[string]struct {
		allocation, task string
		want             string
	}{
		// The first four are Nomad's own answers: its Docker daemon was
		// killed, the same right after a cancel, a process of a run that
		// then ended with 0 was killed for memory, and a cancel. The run's own
		// exit code 0 always comes with a marker, and this run has none.
		"Docker is gone":                {"failed", `{` + started + `,"Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"unexpected EOF","oom_killed":"false","signal":"0"}},{"Type":"Not Restarting","Details":{"fails_task":"true"}}]}`, "result_unavailable"},
		"Docker is gone after a cancel": {"complete", `{` + started + `,"Failed":false,"Events":[{"Type":"Started"},{"Type":"Killing"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"unexpected EOF","oom_killed":"false","signal":"0"}},{"Type":"Killed","Details":{}}]}`, "result_unavailable"},
		"memory ran out, exit code 0":   {"failed", `{` + started + `,"Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"OOM Killed","oom_killed":"true","signal":"0"}},{"Type":"Not Restarting","Details":{"fails_task":"true"}}]}`, "result_unavailable"},
		"cancelled":                     {"complete", `{` + started + `,"Failed":false,"Events":[{"Type":"Started"},{"Type":"Killing"},{"Type":"Terminated","ExitCode":143,"Details":{"exit_code":"143","exit_message":"Docker container exited with non-zero exit code: 143","oom_killed":"false","signal":"0"}},{"Type":"Killed","Details":{}}]}`, "result_lost"},

		"memory ran out, exit code 137": {"failed", `{` + started + `,"Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":137,"Details":{"exit_code":"137","exit_message":"OOM Killed","oom_killed":"true","signal":"0"}},{"Type":"Not Restarting","Details":{"fails_task":"true"}}]}`, "result_lost"},
		"ended with 0":                  {"complete", `{` + started + `,"Failed":false,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","oom_killed":"false","signal":"0"}}]}`, "result_unavailable"},
		"failed with 0, no message":     {"failed", `{` + started + `,"Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0}]}`, "result_unavailable"},
		"started, no end reported":      {"complete", `{` + started + `,"Failed":false,"Events":[{"Type":"Started"},{"Type":"Killing"}]}`, "result_unavailable"},
		"no start, no end reported":     {"complete", `{` + started + `,"Failed":false,"Events":[{"Type":"Killing"}]}`, "result_unavailable"},
		// An end that Nomad saw is not enough while the allocation is not over.
		"a lost allocation":    {"lost", `{` + started + `,"Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":137}]}`, "result_unavailable"},
		"an unknown one":       {"unknown", `{` + started + `,"Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":137}]}`, "result_unavailable"},
		"one that still works": {"running", `{` + started + `,"Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":137}]}`, "result_unavailable"},
		// Docker can have started the container before Nomad reports this.
		"could not be started":       {"failed", `{"State":"dead","Failed":true,"StartedAt":null,"Events":[{"Type":"Received"},{"Type":"Task Setup"},{"Type":"Driver Failure"},{"Type":"Not Restarting"}]}`, "result_unavailable"},
		"could not be started again": {"failed", `{` + started + `,"Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":137},{"Type":"Driver Failure"}]}`, "result_unavailable"},
		"never reached Docker":       {"failed", `{"State":"dead","Failed":true,"StartedAt":null,"Events":[{"Type":"Received"},{"Type":"Setup Failure"}]}`, "result_unavailable"},
		"started again, no end":      {"failed", `{` + started + `,"Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":137},{"Type":"Started"},{"Type":"Killing"}]}`, "result_unavailable"},
		"the last end counts":        {"failed", `{` + started + `,"Failed":true,"Events":[{"Type":"Terminated","ExitCode":7},{"Type":"Started"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_message":"unexpected EOF"}}]}`, "result_unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			service, locator, layout := newResultTestService(t)
			writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("half wri"), 0o600)
			service.nomadClient = runNomadWithTask(t, "dead", test.allocation, test.task)
			for _, read := range []resultRead{service.Result, service.ResultAllowingIncomplete} {
				if bundle, err := read(testCallerContext(), locator.RunID); err == nil || err.Status != http.StatusConflict || err.Code != test.want || bundle.Payload != nil {
					t.Fatalf("%d bytes, %+v, want 409 %s", len(bundle.Payload), err, test.want)
				}
			}
			assertDirectoryEmpty(t, service.cfg.Execution.ResultsRootDir)
		})
	}
}

// A run that starts again takes its marker away and then empties its result
// folder. What ES read of the result meanwhile says nothing, neither a result
// nor that there is none, nor that it is over a limit.
func TestAResultThatWasReadWhileTheRunStartedAgainDoesNotCount(t *testing.T) {
	remove := func(path string) error { return os.Remove(path) }
	replace := func(path string) error {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
			return err
		}
		return os.Rename(path+".tmp", path)
	}
	noFile := func(t *testing.T, resultDir string) {
		if err := os.Remove(filepath.Join(resultDir, "summary.txt")); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		name    string
		prepare func(t *testing.T, resultDir string)
		// reads is how often ES reads the result before the run starts again.
		reads int
		start func(markerPath string) error
	}{
		{"while it is measured", nil, 1, remove},
		{"while it is copied", nil, 2, remove},
		{"with a marker of its own", nil, 2, replace},
		{"no file", noFile, 1, remove},
		{"no folder", func(t *testing.T, resultDir string) {
			noFile(t, resultDir)
			if err := os.Remove(resultDir); err != nil {
				t.Fatal(err)
			}
		}, 1, remove},
		{"over a limit", func(t *testing.T, resultDir string) {
			if err := os.MkdirAll(filepath.Join(resultDir, strings.Repeat("d/", maximumResultFolderLevels+1)), 0o750); err != nil {
				t.Fatal(err)
			}
		}, 1, remove},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, locator := finishedRunWithEnd(t, ownershipnorm.WorkloadExited)
			layout := newExecutionPackageLayout(service.cfg, locator)
			if test.prepare != nil {
				test.prepare(t, layout.resultStageDir)
			}
			reads := 0
			retained, err := service.retainTerminalResultWithHooks(locator, testRunSubmitter, retainedResultInstallHooks{afterResultRead: func() {
				if reads++; reads == test.reads {
					if err := test.start(ownershipnorm.MarkerPath(layout.platformStageDir)); err != nil {
						t.Error(err)
					}
				}
			}})
			// Not errResultNotHandedBack: with that ES can call the result lost.
			if retained || err == nil || errors.Is(err, errResultNotHandedBack) || errors.Is(err, errResultTooLarge) || reads != test.reads {
				t.Fatalf("kept %t, %v after %d reads, want an error of its own after %d", retained, err, reads, test.reads)
			}
			for _, name := range []string{"result.tar.gz", "result.commit.v3"} {
				if _, err := os.Lstat(filepath.Join(service.retainedResultRunDir(locator), name)); !os.IsNotExist(err) {
					t.Fatalf("ES kept %s: %v", name, err)
				}
			}
		})
	}
}

// Until the marker is there, ES does not look at the result at all: the
// workload can still be changing it, so nothing in it says anything yet.
func TestResultIsNotReadBeforeTheMarkerIsThere(t *testing.T) {
	service, locator, layout := newResultTestService(t)
	mkdirWithMode(t, layout.resultStageDir, 0o700)
	if err := unix.Mkfifo(filepath.Join(layout.resultStageDir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := service.retainTerminalResult(locator, testRunSubmitter); !errors.Is(err, errResultNotHandedBack) {
		t.Fatalf("without a marker: %v, want %v", err, errResultNotHandedBack)
	}
	writeOwnershipNormalizationMarker(t, layout.platformStageDir, validOwnershipNormalizationMarker(locator.RunID), 0o600)
	if _, err := service.retainTerminalResult(locator, testRunSubmitter); err == nil || errors.Is(err, errResultNotHandedBack) {
		t.Fatalf("with a marker and a pipe in the result: %v, want a refusal of the pipe", err)
	}
}

// A marker that ES cannot trust is neither a hand-back nor a proof that none
// can come. The workload cannot write one, so this is a fault to look into.
func TestResultWithAnUnusableMarkerIsUnavailable(t *testing.T) {
	valid := validOwnershipNormalizationMarker("run-0123456789abcdef")
	for name, change := range map[string]func(*ownershipNormalizationMarker){
		"another run":      func(marker *ownershipNormalizationMarker) { marker.RunID = "run-deadbeefdeadbeef" },
		"no workload end":  func(marker *ownershipNormalizationMarker) { marker.WorkloadEnd = "" },
		"unknown end":      func(marker *ownershipNormalizationMarker) { marker.WorkloadEnd = "finished" },
		"end not recorded": func(marker *ownershipNormalizationMarker) { marker.WorkloadEnd = "not_recorded" },
		"unknown version": func(marker *ownershipNormalizationMarker) {
			marker.Schema = &ownershipnorm.Schema{Name: marker.Schema.Name, Version: "v3"}
		},
		"no schema":          func(marker *ownershipNormalizationMarker) { marker.Schema = nil },
		"another file owner": func(marker *ownershipNormalizationMarker) { marker.TargetUID = intPtr(os.Getuid() + 1) },
	} {
		t.Run(name, func(t *testing.T) {
			service, locator, layout := newResultTestService(t)
			writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("so far\n"), 0o600)
			marker := valid
			change(&marker)
			writeOwnershipNormalizationMarker(t, layout.platformStageDir, marker, 0o600)
			service.nomadClient = runNomad(t, "dead", "complete")
			for _, read := range []resultRead{service.Result, service.ResultAllowingIncomplete} {
				if bundle, err := read(testCallerContext(), locator.RunID); err == nil || err.Code != codeResultUnavailable || bundle.Payload != nil {
					t.Fatalf("%d bytes, %+v, want result_unavailable", len(bundle.Payload), err)
				}
			}
			assertDirectoryEmpty(t, service.cfg.Execution.ResultsRootDir)
		})
	}
}

// Opening a pipe waits for its writer, and ES must not.
func TestAPipeInPlaceOfTheMarkerDoesNotStopES(t *testing.T) {
	service, locator := finishedRunWithEnd(t, ownershipnorm.WorkloadExited)
	markerPath := ownershipnorm.MarkerPath(newExecutionPackageLayout(service.cfg, locator).platformStageDir)
	if err := os.Remove(markerPath); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(markerPath, 0o600); err != nil {
		t.Fatal(err)
	}
	answer := make(chan *Error, 1)
	go func() {
		_, err := service.Result(testCallerContext(), locator.RunID)
		answer <- err
	}()
	select {
	case err := <-answer:
		if err == nil || err.Code != codeResultUnavailable {
			t.Fatalf("got %+v, want result_unavailable", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ES waits for the pipe")
	}
}

// The supervisor renames the marker into place, so a file under another name
// is no marker.
func TestAMarkerThatIsNotInPlaceDoesNotCount(t *testing.T) {
	service, locator, layout := newResultTestService(t)
	writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("so far\n"), 0o600)
	writeOwnershipNormalizationMarker(t, layout.platformStageDir, validOwnershipNormalizationMarker(locator.RunID), 0o600)
	markerPath := ownershipnorm.MarkerPath(layout.platformStageDir)
	if err := os.Rename(markerPath, markerPath+".tmp"); err != nil {
		t.Fatal(err)
	}
	service.nomadClient = runNomad(t, "dead", "complete")
	if _, err := service.ResultAllowingIncomplete(testCallerContext(), locator.RunID); err == nil || err.Code != codeResultLost {
		t.Fatalf("got %+v, want result_lost", err)
	}
}

// A run that handed back an empty result folder has no result, however it
// ended: there is nothing to mark as incomplete. When its staging folder is
// gone ES cannot tell what the run wrote, and the answer does not claim it.
func TestResultOfARunWithoutFilesIsNotFound(t *testing.T) {
	for _, test := range []struct {
		end  ownershipnorm.WorkloadEnd
		gone string
	}{
		{"exited", "run/result/summary.txt"},
		{"timed_out", "run/result/summary.txt"},
		{"exited", ""},
	} {
		t.Run(string(test.end)+" "+test.gone, func(t *testing.T) {
			service, locator := finishedRunWithEnd(t, test.end)
			if err := os.RemoveAll(filepath.Join(service.cfg.Execution.StagingRootDir, locator.RunID, test.gone)); err != nil {
				t.Fatal(err)
			}
			want := Error{Status: http.StatusNotFound, Code: "result_not_found", Message: "ES has no result of this run: it wrote no file to /execution/run/result, or its staging folder is gone"}
			for _, read := range []resultRead{service.Result, service.ResultAllowingIncomplete} {
				if _, err := read(testCallerContext(), locator.RunID); err == nil || *err != want {
					t.Fatalf("got %+v, want %+v", err, want)
				}
			}
		})
	}
}

const endNotRecordedMessage = "how this run ended was not recorded, so its result may be incomplete"

// The supervisor of a run that an older ES submitted writes version 1 of the
// marker, which does not say how the workload ended.
func TestResultHandedBackByAnOlderSupervisorHasNoRecordedEnd(t *testing.T) {
	service, locator, layout := newResultTestService(t)
	writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("so far\n"), 0o600)
	mkdirWithMode(t, layout.platformStageDir, 0o700)
	marker, err := json.Marshal(map[string]any{
		"schema_version":   "execution-substrate.es.runtime-ownership-normalization.v1",
		"status":           "normalized",
		"run_id":           locator.RunID,
		"target_uid":       os.Getuid(),
		"target_gid":       os.Getgid(),
		"paths_normalized": []string{"run/platform", "run/work", "run/result"},
		"completed_at":     "2026-04-25T12:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFileWithMode(t, filepath.Join(layout.platformStageDir, "ownership-normalization.json"), marker, 0o600)
	service.nomadClient = runNomad(t, "dead", "complete")
	requireIncompleteResult(t, service, locator.RunID, "not_recorded", endNotRecordedMessage)
}

// encodeRetainedResultRecordV2 writes a record the way an ES from before the
// workload's end was recorded wrote it, without the code that reads it.
func encodeRetainedResultRecordV2(auth *retainedResultAuthenticator, record retainedResultRecord) []byte {
	payload := fmt.Sprintf("%s\nstore_id=%s\nkey_id=%s\nrun_id=%s\nsubmitter_sha256=%x\nroot=%s\nrun_dir=%s\nfinal=%s\nlength=%016x\nsha256=%x\n",
		"es-retained-result-commit-v2", record.storeID, record.keyID, record.runID, record.submitter,
		formatRetainedResultIdentity(record.root), formatRetainedResultIdentity(record.run), formatRetainedResultIdentity(record.final),
		record.length, record.digest)
	mac := hmac.New(sha256.New, auth.key[:])
	_, _ = mac.Write([]byte(payload))
	return []byte(payload + "mac=" + hex.EncodeToString(mac.Sum(nil)) + "\n")
}

// A result that an older ES kept has a version 2 record, which does not name
// the workload's end. It stays readable for a caller that allows an incomplete
// result.
func TestResultKeptByAnOlderESHasNoRecordedEnd(t *testing.T) {
	setup := func(t *testing.T) (*Service, executionLocator, retainedResultRecord, string) {
		service, locator := finishedRunWithEnd(t, "exited")
		if _, err := service.Result(testCallerContext(), locator.RunID); err != nil {
			t.Fatal(err)
		}
		service.nomadClient = runNomad(t, "dead", "complete")
		folder := service.retainedResultRunDir(locator)
		data, err := os.ReadFile(filepath.Join(folder, "result.commit.v3"))
		if err != nil {
			t.Fatal(err)
		}
		record, err := service.resultAuth.verifyRecord(retainedResultRecordCurrent, data)
		if err != nil {
			t.Fatal(err)
		}
		return service, locator, record, folder
	}
	write := func(t *testing.T, service *Service, folder string, name string, format retainedResultRecordFormat, record retainedResultRecord) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(folder, name), service.resultAuth.encodeRecord(format, record), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	remove := func(t *testing.T, folder string, name string) {
		t.Helper()
		if err := os.Remove(filepath.Join(folder, name)); err != nil {
			t.Fatal(err)
		}
	}
	requireUnavailable := func(t *testing.T, service *Service, runID string) {
		t.Helper()
		for _, read := range []resultRead{service.Result, service.ResultAllowingIncomplete} {
			if bundle, err := read(testCallerContext(), runID); err == nil || err.Code != codeResultUnavailable || bundle.Payload != nil {
				t.Fatalf("%d bytes, %+v, want result_unavailable", len(bundle.Payload), err)
			}
		}
	}

	t.Run("version 2 record", func(t *testing.T) {
		service, locator, record, folder := setup(t)
		remove(t, folder, "result.commit.v3")
		if err := os.WriteFile(filepath.Join(folder, "result.commit.v2"), encodeRetainedResultRecordV2(service.resultAuth, record), 0o600); err != nil {
			t.Fatal(err)
		}
		requireIncompleteResult(t, service, locator.RunID, "not_recorded", endNotRecordedMessage)
	})
	// Two records can say two things about one result, so neither counts.
	t.Run("both records", func(t *testing.T) {
		service, locator, record, folder := setup(t)
		write(t, service, folder, "result.commit.v2", retainedResultRecordWithoutEnd, record)
		requireUnavailable(t, service, locator.RunID)
	})
	t.Run("both records, version 2 not readable", func(t *testing.T) {
		service, locator, record, folder := setup(t)
		write(t, service, folder, "result.commit.v2", retainedResultRecordWithoutEnd, record)
		if err := os.Chmod(filepath.Join(folder, "result.commit.v2"), 0o644); err != nil {
			t.Fatal(err)
		}
		requireUnavailable(t, service, locator.RunID)
	})
	t.Run("version 2 record under the name of version 3", func(t *testing.T) {
		service, locator, record, folder := setup(t)
		write(t, service, folder, "result.commit.v3", retainedResultRecordWithoutEnd, record)
		requireUnavailable(t, service, locator.RunID)
	})
	t.Run("version 3 record under the name of version 2", func(t *testing.T) {
		service, locator, record, folder := setup(t)
		remove(t, folder, "result.commit.v3")
		write(t, service, folder, "result.commit.v2", retainedResultRecordCurrent, record)
		requireUnavailable(t, service, locator.RunID)
	})
}
