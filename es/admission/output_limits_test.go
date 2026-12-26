package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A Nomad answer of 128 MiB, twice what ES may read of it, that counts what is
// read.
type longBody struct{ read int64 }

func (body *longBody) Read(buffer []byte) (int, error) {
	if body.read >= 128<<20 {
		return 0, io.EOF
	}
	for i := range buffer {
		buffer[i] = 'x'
	}
	body.read += int64(len(buffer))
	return len(buffer), nil
}

func (*longBody) Close() error { return nil }

func TestFetchedLogStopsAtTheLimit(t *testing.T) {
	fetch := func(body io.ReadCloser) taskLog {
		client := fakeNomadClientWithResponse(t, func(*http.Request) *http.Response {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: body, ContentLength: -1}
		})
		fetched, err := client.fetchTaskLogs(context.Background(), "alloc-1", nomadTaskName)
		if err != nil {
			t.Fatalf("fetch: %+v", err)
		}
		return fetched
	}

	longest := bytes.Repeat([]byte("0123456789abcde\n"), 64<<20/16)
	got := fetch(io.NopCloser(bytes.NewReader(longest)))
	if got.tooLong || !bytes.Equal(got.payload, longest) {
		t.Fatalf("a log of exactly 64 MiB: %d bytes, too long = %t", len(got.payload), got.tooLong)
	}
	got = fetch(io.NopCloser(bytes.NewReader(append(longest, 'x'))))
	if !got.tooLong || !bytes.Equal(got.payload, longest) {
		t.Fatalf("a log of 64 MiB and one byte: %d bytes, too long = %t", len(got.payload), got.tooLong)
	}
	long := &longBody{}
	got = fetch(long)
	if !got.tooLong || len(got.payload) != 64<<20 {
		t.Fatalf("a log of 128 MiB: %d bytes, too long = %t", len(got.payload), got.tooLong)
	}
	if long.read != 64<<20+1 {
		t.Fatalf("ES read %d bytes of a log of 128 MiB, want 64 MiB and one", long.read)
	}
}

// Each case of resultLimitCases is one result just inside a limit and one just over it.
// Each writes into the run's result folder.
var resultLimitCases = []struct {
	name   string
	inside func(t *testing.T, folder string)
	over   func(t *testing.T, folder string)
}{
	{
		// The archive holds one 512-byte header, the file padded to 512
		// bytes, and 1,024 bytes of trailer.
		name:   "bytes",
		inside: func(t *testing.T, folder string) { writeSizedFile(t, folder, 64<<20-512-1024) },
		over:   func(t *testing.T, folder string) { writeSizedFile(t, folder, 64<<20-512-1024+1) },
	},
	{
		// The first file is followed by the 512-byte header of a second.
		name: "bytes with a second file",
		inside: func(t *testing.T, folder string) {
			writeSizedFile(t, folder, 64<<20-2*512-1024)
			writeEmptyFile(t, filepath.Join(folder, "second"))
		},
		over: func(t *testing.T, folder string) {
			writeSizedFile(t, folder, 64<<20-512)
			writeEmptyFile(t, filepath.Join(folder, "second"))
		},
	},
	{
		name: "bytes with a folder",
		inside: func(t *testing.T, folder string) {
			writeSizedFile(t, folder, 64<<20-2*512-1024)
			makeFolder(t, filepath.Join(folder, "second"))
		},
		over: func(t *testing.T, folder string) {
			writeSizedFile(t, folder, 64<<20-512)
			makeFolder(t, filepath.Join(folder, "second"))
		},
	},
	{
		name:   "files and folders",
		inside: func(t *testing.T, folder string) { writeEntries(t, folder, 10_000) },
		over:   func(t *testing.T, folder string) { writeEntries(t, folder, 10_001) },
	},
	{
		name:   "folder levels",
		inside: func(t *testing.T, folder string) { writeNestedFile(t, folder, 128) },
		over:   func(t *testing.T, folder string) { writeNestedFile(t, folder, 129) },
	},
}

func writeEmptyFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeFolder(t *testing.T, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func writeSizedFile(t *testing.T, folder string, size int64) {
	t.Helper()
	path := filepath.Join(folder, "one")
	writeEmptyFile(t, path)
	if err := os.Truncate(path, size); err != nil {
		t.Fatal(err)
	}
}

// writeEntries writes count files and folders: files in the result folder
// itself, one folder, and files in that folder, so that a count kept per
// folder is too low.
func writeEntries(t *testing.T, folder string, count int) {
	t.Helper()
	nested := filepath.Join(folder, "nested")
	makeFolder(t, nested)
	for i := range count - 1 {
		parent := folder
		if i%2 == 0 {
			parent = nested
		}
		writeEmptyFile(t, filepath.Join(parent, fmt.Sprintf("file-%05d", i)))
	}
}

func writeNestedFile(t *testing.T, folder string, levels int) {
	t.Helper()
	path := filepath.Join(folder, strings.Repeat("d/", levels))
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "bottom"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newResultLimitTest is newFinishedRunTestService with a run whose result folder
// exists and is empty.
func newResultLimitTest(t *testing.T) (*Service, executionLocator, string) {
	t.Helper()
	service, locator, layout := newFinishedRunTestService(t)
	if err := os.MkdirAll(layout.resultStageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return service, locator, layout.resultStageDir
}

func TestResultIsRetainedOnlyWithinItsLimits(t *testing.T) {
	for _, test := range resultLimitCases {
		t.Run(test.name, func(t *testing.T) {
			t.Run("inside", func(t *testing.T) {
				service, locator, folder := newResultLimitTest(t)
				test.inside(t, folder)
				if retained, err := service.retainTerminalResult(locator, testRunSubmitter); err != nil || !retained {
					t.Fatalf("retained = %t, %v", retained, err)
				}
				if _, ok, err := service.readRetainedResultBundle(locator, testRunSubmitter); err != nil || !ok {
					t.Fatalf("read back = %t, %+v", ok, err)
				}
			})
			t.Run("over", func(t *testing.T) {
				service, locator, folder := newResultLimitTest(t)
				test.over(t, folder)
				if retained, err := service.retainTerminalResult(locator, testRunSubmitter); retained || !errors.Is(err, errResultTooLarge) {
					t.Fatalf("retained = %t, %v, want the result limit error", retained, err)
				}
				assertDirectoryEmpty(t, service.cfg.Execution.ResultsRootDir)
				// The bundle writer is held to the same limits by itself: a
				// folder that grew after it was measured is still refused.
				if err := writeResultBundle(io.Discard, folder); !errors.Is(err, errResultTooLarge) {
					t.Fatalf("the bundle writer = %v, want the result limit error", err)
				}
			})
		})
	}
}

func TestResultOverALimitIsAnsweredAsTooLarge(t *testing.T) {
	service, locator, folder := newResultLimitTest(t)
	writeSizedFile(t, folder, 64<<20)
	layout := executionPackageLayout{platformStageDir: filepath.Join(filepath.Dir(folder), "platform")}
	writeRunEndRecord(t, layout, runEndRecordForTest(locator.RunID, "alloc-1", "0"))
	service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/job/" + locator.JobID():
			_, _ = fmt.Fprintf(w, `{"ID":%q,"Status":"dead","ModifyIndex":1,%s}`, locator.JobID(), testSubmitterJobMeta)
		case "/v1/job/" + locator.JobID() + "/allocations":
			_, _ = w.Write([]byte(`[]`))
		default:
			t.Errorf("unexpected Nomad path %q", request.URL.Path)
		}
	}))
	want := &Error{
		Status:  http.StatusConflict,
		Code:    "result_too_large",
		Message: "the run's result is over a result limit: write at most 64 MiB, 10,000 files and folders and 128 folder levels to /execution/run/result",
	}
	for range 2 {
		bundle, err := service.Result(testCallerContext(), locator.RunID)
		if !reflect.DeepEqual(err, want) || len(bundle.Payload) != 0 {
			t.Fatalf("result = %d bytes, %+v, want %+v", len(bundle.Payload), err, want)
		}
	}
	assertDirectoryEmpty(t, service.cfg.Execution.ResultsRootDir)
	if info, err := os.Stat(filepath.Join(folder, "one")); err != nil || info.Size() != 64<<20 {
		t.Fatalf("the run's own files changed: %v", err)
	}
}

// The limits are on what ES retains, not on what it reads back: a bundle
// retained before there was a limit stays readable.
func TestARetainedBundleOverTheLimitStaysReadable(t *testing.T) {
	service, locator, _ := newResultTestService(t)
	bundle := bytes.Repeat([]byte("retained before the limit\n"), 64<<20/26+1)
	writeRetainedResultBundleBytes(t, service, locator, bundle)
	got, ok, err := service.readRetainedResultBundle(locator, testRunSubmitter)
	if err != nil || !ok || !bytes.Equal(got.Payload, bundle) {
		t.Fatalf("read back = %t, %d bytes, %+v", ok, len(got.Payload), err)
	}
}
