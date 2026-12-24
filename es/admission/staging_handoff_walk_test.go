package admission

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	egscontract "execution-substrate/egs/contract"
	"execution-substrate/internal/callerauth"
)

// steppedContext is a context whose Err calls step with the number of the
// call, from 1. The handoff validation asks Err once for each directory it is
// about to enter or finish, so a test can act between two of its steps.
type steppedContext struct {
	context.Context
	calls int
	step  func(call int) error
}

func (c *steppedContext) Err() error {
	c.calls++
	if c.step == nil {
		return nil
	}
	return c.step(c.calls)
}

// walkFixture claims a run root holding outer/inner/file and outer/other. The
// validation enters root, outer, then inner and other in either order, so
// Err's calls are: 1 enter outer, 2 and 4 enter inner and other, 3 and 5
// finish them, 6 finish outer, 7 finish the root.
func walkFixture(t *testing.T) (*stagingCustody, string) {
	t.Helper()
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	if err := custody.writeFile("outer/inner/file", []byte("held"), stableStageFileMode); err != nil {
		t.Fatal(err)
	}
	if err := custody.ensureDirectory("outer/other", stableStageDirMode); err != nil {
		t.Fatal(err)
	}
	return custody, layout.stageRootDir
}

func TestHandoffValidationChecksEachDirectoryOnceOnTheWayInAndOut(t *testing.T) {
	custody, _ := walkFixture(t)
	ctx := &steppedContext{Context: t.Context()}
	if err := custody.revalidateBeforeHandoff(ctx); err != nil {
		t.Fatal(err)
	}
	if ctx.calls != 7 {
		t.Fatalf("validation of a root with three directories took %d steps, want 7", ctx.calls)
	}
}

// inOwnProcess reports whether the test runs alone in a process. If not, it
// runs the test again in one and reports its outcome. A test that counts open
// descriptors needs that: connections that earlier tests left behind may close
// while it counts.
func inOwnProcess(t *testing.T) bool {
	t.Helper()
	const marker = "ES_HANDOFF_WALK_TEST"
	if os.Getenv(marker) == t.Name() {
		return true
	}
	command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	command.Env = append(os.Environ(), marker+"="+t.Name())
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: "+t.Name()) {
		t.Fatalf("in its own process: %v\n%s", err, output)
	}
	return false
}

// Whatever changes in a directory while the validation is below it is refused
// when the validation comes back to it, and so is a change of the run root or
// of the staging root after everything in it was checked.
func TestHandoffValidationRefusesAChangeMadeWhileItRuns(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	add := func(path string) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			if err := os.WriteFile(filepath.Join(root, path), []byte("new"), 0o600); err != nil {
				t.Error(err)
			}
		}
	}
	replace := func(t *testing.T, path string) {
		if err := os.Rename(path, path+"-moved"); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Error(err)
		}
	}
	const changed = "staging directory changed during handoff validation"
	for _, test := range []struct {
		name   string
		call   int
		change func(*testing.T, string)
		want   string
	}{
		{name: "new file in the root while in outer", call: 2, change: add("new"), want: changed},
		{name: "new file in outer while below it", call: 3, change: add("outer/new"), want: changed},
		{name: "new file in outer after everything below it", call: 6, change: add("outer/new"), want: changed},
		{name: "new file in the root after everything below it", call: 7, change: add("new"), want: changed},
		{name: "outer replaced while below it", call: 3, change: func(t *testing.T, root string) { replace(t, filepath.Join(root, "outer")) }, want: changed},
		{name: "outer's mode changed while below it", call: 3, change: func(t *testing.T, root string) {
			if err := os.Chmod(filepath.Join(root, "outer"), 0o700); err != nil {
				t.Error(err)
			}
		}, want: changed},
		{name: "run root replaced after everything below it", call: 7, change: func(t *testing.T, root string) { replace(t, root) }, want: changed},
	} {
		t.Run(test.name, func(t *testing.T) {
			custody, root := walkFixture(t)
			before := openCustodyTestDescriptorCount(t, custody)
			ctx := &steppedContext{Context: t.Context(), step: func(call int) error {
				if call == test.call {
					test.change(t, root)
				}
				return nil
			}}
			if err := custody.revalidateBeforeHandoff(ctx); err == nil || err.Error() != test.want {
				t.Fatalf("got %v, want %q", err, test.want)
			}
			if after := openCustodyTestDescriptorCount(t, custody); after != before {
				t.Fatalf("a refused validation left descriptors open: %d before, %d after", before, after)
			}
		})
	}
}

// The staging root is the run root's parent. ES gives Nomad the run root's
// path, so the path must still lead there when the validation is done.
func TestHandoffValidationRefusesAStagingRootReplacedWhileItRuns(t *testing.T) {
	custody, root := walkFixture(t)
	stagingRoot := filepath.Dir(root)
	t.Cleanup(func() {
		_ = os.Remove(stagingRoot)
		if err := os.Rename(stagingRoot+"-moved", stagingRoot); err != nil {
			t.Error(err)
		}
	})
	ctx := &steppedContext{Context: t.Context(), step: func(call int) error {
		if call == 7 {
			if err := os.Rename(stagingRoot, stagingRoot+"-moved"); err != nil {
				t.Error(err)
			}
			if err := os.Mkdir(stagingRoot, 0o700); err != nil {
				t.Error(err)
			}
		}
		return nil
	}}
	if err := custody.revalidateBeforeHandoff(ctx); err == nil {
		t.Fatal("a staging root replaced during the validation was accepted")
	}
	if ctx.calls != 7 {
		t.Fatalf("the validation stopped at step %d, want it to finish every directory first", ctx.calls)
	}
}

// A directory's own state can't show every replacement: here its name in the
// parent leads to another directory, and it has not changed since it was
// entered.
func TestHandoffValidationComparesAFinishedDirectoryWithItsName(t *testing.T) {
	custody, root := walkFixture(t)
	open := func(path string) int {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd
	}
	outer := custody.expectedRoot.children["outer"]
	parent, inner := open(filepath.Join(root, "outer")), open(filepath.Join(root, "outer", "inner"))
	finish := func() error {
		directory := &custodyHeldDirectory{custodyExpectedChild: custodyExpectedChild{name: "inner", node: outer.children["inner"]}, fd: inner}
		if err := unix.Fstat(inner, &directory.entered); err != nil {
			t.Fatal(err)
		}
		return custody.revalidateFinishedDirectory(parent, directory)
	}
	if err := finish(); err != nil {
		t.Fatalf("an unchanged directory was refused: %v", err)
	}
	path := filepath.Join(root, "outer", "inner")
	if err := os.Rename(path, path+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := finish(); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("a directory without its name: got %v, want ENOENT", err)
	}
	if err := os.Symlink(path+"-moved", path); err != nil {
		t.Fatal(err)
	}
	const replaced = "staging directory was replaced during handoff validation"
	if err := finish(); err == nil || err.Error() != replaced {
		t.Fatalf("a link in the directory's place: got %v, want %q", err, replaced)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := finish(); err == nil || err.Error() != replaced {
		t.Fatalf("another directory in the directory's place: got %v, want %q", err, replaced)
	}
}

func TestHandoffValidationStopsAtTheNextDirectoryOnceItsContextEnds(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	custody, _ := walkFixture(t)
	for end := 1; end <= 7; end++ {
		before := openCustodyTestDescriptorCount(t, custody)
		ctx := &steppedContext{Context: t.Context(), step: func(call int) error {
			if call == end {
				return context.Canceled
			}
			return nil
		}}
		if err := custody.revalidateBeforeHandoff(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("ended at step %d: got %v, want the context's error", end, err)
		}
		if ctx.calls != end {
			t.Fatalf("ended at step %d, stopped at step %d", end, ctx.calls)
		}
		if after := openCustodyTestDescriptorCount(t, custody); after != before {
			t.Fatalf("ended at step %d: %d descriptors before, %d after", end, before, after)
		}
	}
	// The same claim still validates: an ended validation changes nothing.
	if err := custody.revalidateBeforeHandoff(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The validation holds one descriptor for each directory on its path. For the
// deepest path an archive may have, that is the run root, mounts, the mount's
// number, contents and 63 folders.
func TestHandoffValidationHoldsOneDescriptorForEachDirectoryOnItsPath(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	for _, branch := range []string{"00", "01"} {
		path := "mounts/" + branch + "/contents/" + strings.Repeat("d/", 63) + "f"
		if err := custody.writeFile(path, []byte("deep"), stableStageFileMode); err != nil {
			t.Fatal(err)
		}
	}
	before, most := openCustodyTestDescriptorCount(t, custody), 0
	ctx := &steppedContext{Context: t.Context(), step: func(int) error {
		most = max(most, openCustodyTestDescriptorCount(t, custody)-before)
		return nil
	}}
	if err := custody.revalidateBeforeHandoff(ctx); err != nil {
		t.Fatal(err)
	}
	if most != 67 {
		t.Fatalf("the validation held %d descriptors at once, want 67", most)
	}
	if after := openCustodyTestDescriptorCount(t, custody); after != before {
		t.Fatalf("%d descriptors before, %d after", before, after)
	}
}

func TestMountStagingStopsAtTheNextEntryOnceItsContextEnds(t *testing.T) {
	entries := []validatedMountEntry{
		{name: "a", mode: 0o644, contents: []byte("a")},
		{name: "b", directory: true},
		{name: "c", mode: 0o644, contents: []byte("c")},
		{name: "d", mode: 0o644, contents: []byte("d")},
	}
	for end := 1; end <= len(entries); end++ {
		custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
		ctx := &steppedContext{Context: t.Context(), step: func(call int) error {
			if call >= end {
				return context.Canceled
			}
			return nil
		}}
		plan := resolvedMountPlan{targetPath: "/execution/mounts/config", readOnly: true}
		staged, err := materializeValidatedRuntimeMounts(ctx, custody, layout, []resolvedMountPlan{plan}, []validatedMountArchive{{entries: entries}})
		assertRequestEndedError(t, err)
		if staged != nil {
			t.Fatalf("ended at entry %d: got staged mounts %+v", end, staged)
		}
		created, readErr := os.ReadDir(filepath.Join(layout.mountsStageRootDir, "00", "contents"))
		if readErr != nil || len(created) != end-1 {
			t.Fatalf("ended at entry %d: ES created %d entries, %v; want %d", end, len(created), readErr, end-1)
		}
	}
}

// A mount entry that fails for its own reason keeps its own answer.
func TestMountStagingFailureIsNotReportedAsAnEndedRequest(t *testing.T) {
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	entries := []validatedMountEntry{{name: "a", mode: 0o644}, {name: "a", mode: 0o644}}
	plan := resolvedMountPlan{targetPath: "/execution/mounts/config", readOnly: true}
	_, err := materializeValidatedRuntimeMounts(t.Context(), custody, layout, []resolvedMountPlan{plan}, []validatedMountArchive{{entries: entries}})
	assertAdmissionError(t, err, http.StatusConflict, codeMountArtifactInvalid)
}

func assertRequestEndedError(t *testing.T, err *Error) {
	t.Helper()
	assertSubmitEndedError(t, err, "the request ended before ES sent the run to Nomad, so no run was started: submit again")
}

// The status is 500, not the 503 of a job that Nomad did not confirm, after
// which the run may have started and the caller must look in Nomad.
func assertSubmitEndedError(t *testing.T, err *Error, want string) {
	t.Helper()
	assertAdmissionError(t, err, http.StatusInternalServerError, codeSubmissionFailed)
	if err.Message != want {
		t.Fatalf("message %q, want %q", err.Message, want)
	}
}

// Once the caller has left, a Submit creates no further file, asks for no
// further trust model and registers nothing with Nomad.
func TestSubmitStopsOnceItsRequestEnds(t *testing.T) {
	archive := mustRuntimeMountArchiveBytes(t, numberedMountFiles(50)...)
	mountFiles := func(t *testing.T, f *trustRecheckFixture) int {
		t.Helper()
		files, err := filepath.Glob(filepath.Join(f.stagingRoot, "run-*", "mounts", "00", "contents", "file-*"))
		if err != nil {
			t.Fatal(err)
		}
		return len(files)
	}

	t.Run("while ES stages a mount", func(t *testing.T) {
		f := newTrustRecheckFixtureWithMountArchives(t, [][]byte{archive}, "/execution/mounts/config")
		ctx, leave := context.WithCancel(testCallerContext())
		defer leave()
		beforeStagingChildRegistrationStatForTest = func(path string, _ int, _ bool) {
			if strings.HasSuffix(path, "/file-0009") {
				leave()
			}
		}
		defer func() { beforeStagingChildRegistrationStatForTest = nil }()
		result, err := f.service.Submit(ctx, f.request)
		assertRequestEndedError(t, err)
		if result != (SubmitResult{}) || f.nomad.count() != 0 || f.egs.count() != 1 {
			t.Fatalf("result=%+v nomad=%d trust reads=%d", result, f.nomad.count(), f.egs.count())
		}
		if got := mountFiles(t, f); got != 10 {
			t.Fatalf("ES staged %d of 50 files after the caller left at the tenth", got)
		}
	})

	t.Run("while ES checks the staged files", func(t *testing.T) {
		f := newTrustRecheckFixtureWithMountArchives(t, [][]byte{archive}, "/execution/mounts/config")
		ctx, leave := context.WithCancel(testCallerContext())
		defer leave()
		beforeStagingHandoffValidationForTest = func(*stagingCustody) { leave() }
		defer func() { beforeStagingHandoffValidationForTest = nil }()
		result, err := f.service.Submit(ctx, f.request)
		assertRequestEndedError(t, err)
		if result != (SubmitResult{}) || f.nomad.count() != 0 || f.egs.count() != 1 {
			t.Fatalf("result=%+v nomad=%d trust reads=%d", result, f.nomad.count(), f.egs.count())
		}
		if got := mountFiles(t, f); got != 50 {
			t.Fatalf("control: ES staged %d of 50 files before the check", got)
		}
	})

	// The answer says why the Submit ended, and what to do about it.
	for _, test := range []struct {
		name  string
		cause error
		want  string
	}{
		{name: "out of time", cause: context.DeadlineExceeded, want: "ES ran out of time before it sent the run to Nomad, so no run was started: submit again, with fewer files in the mounts if this repeats"},
		{name: "more data", cause: callerauth.ErrMoreData, want: "more data arrived on the connection before ES answered, so no run was started: submit again, and send nothing more until the answer arrives"},
	} {
		for _, stage := range []string{"staging", "checking"} {
			t.Run(test.name+" while "+stage, func(t *testing.T) {
				f := newTrustRecheckFixtureWithMountArchives(t, [][]byte{archive}, "/execution/mounts/config")
				ctx, end := context.WithCancelCause(testCallerContext())
				defer end(nil)
				switch stage {
				case "staging":
					beforeStagingChildRegistrationStatForTest = func(path string, _ int, _ bool) {
						if strings.HasSuffix(path, "/file-0009") {
							end(test.cause)
						}
					}
					defer func() { beforeStagingChildRegistrationStatForTest = nil }()
				case "checking":
					beforeStagingHandoffValidationForTest = func(*stagingCustody) { end(test.cause) }
					defer func() { beforeStagingHandoffValidationForTest = nil }()
				}
				result, err := f.service.Submit(ctx, f.request)
				assertSubmitEndedError(t, err, test.want)
				if result != (SubmitResult{}) || f.nomad.count() != 0 || f.egs.count() != 1 {
					t.Fatalf("result=%+v nomad=%d trust reads=%d", result, f.nomad.count(), f.egs.count())
				}
			})
		}
	}

	t.Run("control: the caller stays", func(t *testing.T) {
		f := newTrustRecheckFixtureWithMountArchives(t, [][]byte{archive}, "/execution/mounts/config")
		result, err := f.service.Submit(testCallerContext(), f.request)
		if err != nil || !result.Submitted || f.nomad.count() != 1 || mountFiles(t, f) != 50 {
			t.Fatalf("result=%+v err=%+v nomad=%d files=%d", result, err, f.nomad.count(), mountFiles(t, f))
		}
	})
}

// waitingRoundTripper answers no request to path, from the given one on, until
// the request's own context ends, or 10 s have passed.
type waitingRoundTripper struct {
	next http.RoundTripper
	path string
	from int32
	seen atomic.Int32
}

func (w *waitingRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != w.path || w.seen.Add(1) < w.from {
		return w.next.RoundTrip(request)
	}
	select {
	case <-request.Context().Done():
		return nil, request.Context().Err()
	case <-time.After(10 * time.Second):
		return nil, errors.New("the request had no end")
	}
}

// The end of a Submit also ends its wait for EGS, in either trust read, and
// for Nomad's answer to the job. Only after the last may the run have started,
// and only then is the answer 503 submission_failed.
func TestSubmitThatEndsWhileItWaitsStopsWaiting(t *testing.T) {
	for _, test := range []struct {
		name   string
		client func(*trustRecheckFixture) *http.Client
		path   string
		from   int32
		code   string
		reads  int
	}{
		{name: "first trust read", client: func(f *trustRecheckFixture) *http.Client { return f.service.egsClient.client }, path: egscontract.NoncedTrustModelPath, from: 1, code: "trust_model_unavailable"},
		{name: "second trust read", client: func(f *trustRecheckFixture) *http.Client { return f.service.egsClient.client }, path: egscontract.NoncedTrustModelPath, from: 2, code: "trust_model_unavailable", reads: 1},
		{name: "Nomad", client: func(f *trustRecheckFixture) *http.Client { return f.service.nomadClient.client }, path: "/v1/jobs", from: 1, code: codeSubmissionFailed, reads: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newTrustRecheckFixture(t)
			client := test.client(f)
			client.Timeout = 0
			client.Transport = &waitingRoundTripper{next: client.Transport, path: test.path, from: test.from}
			ctx, cancel := context.WithTimeout(testCallerContext(), 700*time.Millisecond)
			defer cancel()
			started := time.Now()
			result, err := f.service.Submit(ctx, f.request)
			assertAdmissionError(t, err, http.StatusServiceUnavailable, test.code)
			if took := time.Since(started); took > 3*time.Second {
				t.Fatalf("the Submit answered after %v, want soon after its end at 700 ms", took)
			}
			if result != (SubmitResult{}) || f.nomad.count() != 0 || f.egs.count() != test.reads {
				t.Fatalf("result=%+v nomad=%d trust reads=%d, want %d", result, f.nomad.count(), f.egs.count(), test.reads)
			}
		})
	}
}
