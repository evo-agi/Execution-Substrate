package api

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/ars/index"
	"execution-substrate/ars/store"
	"execution-substrate/internal/callerauth/callerauthtest"
	"execution-substrate/internal/observability"
)

// failureLineRequest is a request of the tests in this file.
type failureLineRequest struct {
	method string
	target string
	caller string
	body   io.Reader
}

// serveFailureLineRequest sends request to handler, checks that ARS logged
// nothing but failure events and the completion line of the request, and
// returns the answer and the events.
func serveFailureLineRequest(t *testing.T, handler http.Handler, request failureLineRequest) (*httptest.ResponseRecorder, []failureEvent) {
	t.Helper()
	var logged bytes.Buffer
	previousWriter, previousFlags := log.Writer(), log.Flags()
	log.SetOutput(&logged)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	}()

	httpRequest := httptest.NewRequest(request.method, request.target, request.body)
	httpRequest.TLS = callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID(request.caller)))
	httpRequest.Header.Set("X-Failure-Line", "header-marker")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httpRequest)

	lines := strings.Split(strings.TrimSuffix(logged.String(), "\n"), "\n")
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, `{"event":"inbound_request_complete",`) {
		t.Fatalf("the last line is not the completion line: %q", logged.String())
	}
	if strings.Contains(logged.String(), "marker") {
		t.Fatalf("the log carries bytes of a blob or a header: %q", logged.String())
	}
	var events []failureEvent
	for _, line := range lines[:len(lines)-1] {
		decoder := json.NewDecoder(strings.NewReader(line))
		decoder.DisallowUnknownFields()
		var event failureEvent
		if err := decoder.Decode(&event); err != nil {
			t.Fatalf("log line %q is not a failure event: %v", line, err)
		}
		events = append(events, event)
	}
	return recorder, events
}

// wantFailureLine fails the test unless events is exactly want, or empty
// when want is the zero event.
func wantFailureLine(t *testing.T, events []failureEvent, want failureEvent) {
	t.Helper()
	if want == (failureEvent{}) {
		if len(events) != 0 {
			t.Fatalf("logged %+v, want no failure line", events)
		}
		return
	}
	want.Service = "artifact-registry"
	if len(events) != 1 || events[0] != want {
		t.Fatalf("logged %+v, want one line %+v", events, want)
	}
}

// artifactRequest is a request that reads the blobs of an artifact, in this
// order.
type artifactRequest struct {
	name    string
	request func() failureLineRequest
	blobs   []string
}

// artifactRequests returns every read of the artifact of f, and its
// registration without and with a descriptor.
func artifactRequests(t *testing.T, f *RequestRulesArtifactFixture) []artifactRequest {
	t.Helper()
	read := func(kind string) func() failureLineRequest {
		return func() failureLineRequest {
			return failureLineRequest{http.MethodGet, "/v1/artifacts/" + f.ArtifactDigest + "/" + kind, RequestRulesReaderPath, nil}
		}
	}
	register := func(withDescriptor bool) func() failureLineRequest {
		return func() failureLineRequest {
			return failureLineRequest{http.MethodPost, registerPath, RequestRulesWriterPath, bytes.NewReader(f.RequestRulesRegisterRequest(t, withDescriptor))}
		}
	}
	return []artifactRequest{
		{"discovery", read("discovery"), []string{f.DiscoveryDigest}},
		{"descriptor", read("descriptor"), []string{f.DiscoveryDigest, f.DescriptorDigest}},
		{"evidence", read("evidence"), []string{f.DiscoveryDigest, f.EvidenceDigest}},
		{"manifest", read("manifest"), []string{f.DiscoveryDigest, f.DescriptorDigest, f.ManifestDigest}},
		{"registration", register(false), []string{f.DiscoveryDigest, f.EvidenceDigest, f.PayloadDigest}},
		{"registration with descriptor", register(true), []string{f.DiscoveryDigest, f.EvidenceDigest, f.PayloadDigest, f.DescriptorDigest, f.ManifestDigest}},
	}
}

// Whichever blob an artifact read or a registration needs, ARS logs exactly
// one failure line when its store fails there or the blob is damaged, and
// answers as before: 500, or 409 to a registration that names a damaged blob.
// A blob that is not there leaves no line.
func TestArtifactReadsAndRegistrationsLogOneLineForEachBlobStoreFailure(t *testing.T) {
	fixture := newRequestRulesArtifactFixture(t)
	handler := newRequestRulesHandler(fixture.Store, fixture.Index, []string{RequestRulesReaderPath})
	for _, row := range artifactRequests(t, fixture) {
		registration := strings.HasPrefix(row.name, "registration")
		for _, digest := range row.blobs {
			for _, failure := range []struct {
				name       string
				err        error
				answer     string
				status     int
				registered int
				logged     bool
			}{
				{"store failure", errors.New("read blob: input/output error"), "internal server error", 500, 500, true},
				{"damaged blob", store.BlobCorruptError{Digest: digest, Actual: testOtherDigest}, "stored blob digest mismatch", 500, 409, true},
				{"missing blob", store.ErrBlobNotFound, "referenced blob not found", 404, 409, false},
			} {
				t.Run(row.name+" "+digest+" "+failure.name, func(t *testing.T) {
					fixture.Store.readErr, fixture.Store.readErrDigest = failure.err, digest
					recorder, events := serveFailureLineRequest(t, handler, row.request())
					status := failure.status
					if registration {
						status = failure.registered
					}
					if recorder.Code != status || !strings.Contains(recorder.Body.String(), `"error":"`+failure.answer+`"`) || !strings.Contains(recorder.Body.String(), `"digest":"`+digest+`"`) {
						t.Fatalf("answered %d %s, want %d %q for %s", recorder.Code, recorder.Body.String(), status, failure.answer, digest)
					}
					want := failureEvent{}
					if failure.logged {
						want = failureEvent{Event: "blob_store_failure", Operation: "read", Digest: digest, Error: failure.err.Error()}
					}
					wantFailureLine(t, events, want)
				})
			}
		}
	}
}

const testOtherDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"

// The same with ARS's own store and index: a stored blob whose bytes were
// changed, and one that ARS cannot read because a directory is in its place.
func TestStoredBlobsThatFailLeaveOneLine(t *testing.T) {
	for _, damage := range []struct {
		name       string
		spoil      func(t *testing.T, path string)
		status     int
		registered int
		reason     string
	}{
		{"damaged", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("blob-marker"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, 500, 409, "stored blob digest mismatch: expected="},
		{"unreadable", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, 500, 500, "read blob: "},
	} {
		t.Run(damage.name, func(t *testing.T) {
			dir := t.TempDir()
			root := filepath.Join(dir, "blobs")
			if err := os.Mkdir(root, 0o700); err != nil {
				t.Fatal(err)
			}
			indexPath := filepath.Join(dir, "index.json")
			if err := os.WriteFile(indexPath, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			blobs, err := store.NewFilesystemStore(root)
			if err != nil {
				t.Fatal(err)
			}
			artifactIndex, err := index.Load(indexPath)
			if err != nil {
				t.Fatal(err)
			}
			fixture := newRequestRulesArtifactFixture(t)
			for digest, data := range fixture.Store.blobs {
				if _, err := blobs.Write(digest, data); err != nil {
					t.Fatal(err)
				}
			}
			handler := NewServer(blobs, artifactIndex, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, nil).Handler()
			requests := artifactRequests(t, fixture)
			recorder, events := serveFailureLineRequest(t, handler, requests[len(requests)-1].request())
			if recorder.Code != http.StatusCreated {
				t.Fatalf("registration = %d %s, want 201", recorder.Code, recorder.Body.String())
			}
			wantFailureLine(t, events, failureEvent{})

			path, err := store.ResolvePath(root, fixture.DiscoveryDigest)
			if err != nil {
				t.Fatal(err)
			}
			damage.spoil(t, path)
			for _, row := range requests {
				recorder, events := serveFailureLineRequest(t, handler, row.request())
				status := damage.status
				if strings.HasPrefix(row.name, "registration") {
					status = damage.registered
				}
				if recorder.Code != status {
					t.Fatalf("%s = %d %s, want %d", row.name, recorder.Code, recorder.Body.String(), status)
				}
				if len(events) != 1 || !strings.HasPrefix(events[0].Error, damage.reason) {
					t.Fatalf("%s: logged %+v, want one line that begins with %q", row.name, events, damage.reason)
				}
				wantFailureLine(t, events, failureEvent{Event: "blob_store_failure", Operation: "read", Digest: fixture.DiscoveryDigest, Error: events[0].Error})
			}
		})
	}
}

// A registered artifact whose blob is not the JSON it has to be is a failure
// of the index. In a registration the same blob is its caller's fault.
func TestARegisteredBlobThatIsNotItsJSONLeavesOneIndexFailureLine(t *testing.T) {
	const wrongShape, notJSONText = `["marker"]`, `{"marker`
	spoil := map[string]func(f *RequestRulesArtifactFixture, digest string){
		"discovery": func(f *RequestRulesArtifactFixture, digest string) {
			entry := f.Index.entries[f.ArtifactDigest]
			entry.DiscoveryDigest, f.DiscoveryDigest = digest, digest
			f.Index.entries[f.ArtifactDigest] = entry
		},
		"descriptor": func(f *RequestRulesArtifactFixture, digest string) {
			entry := f.Index.entries[f.ArtifactDigest]
			entry.DescriptorDigest, f.DescriptorDigest = digest, digest
			f.Index.entries[f.ArtifactDigest] = entry
		},
		"evidence": func(f *RequestRulesArtifactFixture, digest string) {
			f.Discovery["evidence"].(map[string]any)["digest"] = digest
			f.RequestRulesStoreDiscovery(t)
		},
		"manifest": func(f *RequestRulesArtifactFixture, digest string) {
			f.Descriptor["package"].(map[string]any)["supporting"].([]any)[0].(map[string]any)["digest"] = digest
			f.RequestRulesStoreDescriptor(t)
		},
	}
	for _, row := range []struct{ kind, blob, reason string }{
		{"discovery", notJSONText, "the blob is not valid JSON"},
		{"discovery", wrongShape, "json: cannot unmarshal array into Go value of type contract.ArtifactDiscovery"},
		{"descriptor", notJSONText, "the blob is not valid JSON"},
		{"descriptor", wrongShape, "json: cannot unmarshal array into Go value of type contract.ArtifactDescriptor"},
		{"evidence", notJSONText, "the blob is not valid JSON"},
		{"manifest", notJSONText, "the blob is not valid JSON"},
	} {
		t.Run(row.kind+" "+row.blob, func(t *testing.T) {
			fixture := newRequestRulesArtifactFixture(t)
			digest := store.DigestBytes([]byte(row.blob))
			fixture.Store.blobs[digest] = []byte(row.blob)
			spoil[row.kind](fixture, digest)
			handler := newRequestRulesHandler(fixture.Store, fixture.Index, []string{RequestRulesReaderPath})
			wantBody := RequestRulesArtifactErrorBody(t, "referenced blob is not valid JSON", fixture.ArtifactDigest, digest)

			read := failureLineRequest{http.MethodGet, "/v1/artifacts/" + fixture.ArtifactDigest + "/" + row.kind, RequestRulesReaderPath, nil}
			recorder, events := serveFailureLineRequest(t, handler, read)
			if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != wantBody {
				t.Fatalf("read = %d %s, want 500 %s", recorder.Code, recorder.Body.String(), wantBody)
			}
			wantFailureLine(t, events, failureEvent{Event: "artifact_index_failure", Operation: "read", Digest: digest, Error: row.reason})

			register := failureLineRequest{http.MethodPost, registerPath, RequestRulesWriterPath, bytes.NewReader(fixture.RequestRulesRegisterRequest(t, true))}
			recorder, events = serveFailureLineRequest(t, handler, register)
			if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), `"error":"referenced blob is not valid JSON"`) || !strings.Contains(recorder.Body.String(), `"digest":"`+digest+`"`) {
				t.Fatalf("registration = %d %s, want 409 for %s", recorder.Code, recorder.Body.String(), digest)
			}
			wantFailureLine(t, events, failureEvent{})
		})
	}
}

// A registration that ARS cannot write into its index leaves one line; one
// that conflicts with an earlier registration leaves none.
func TestARegistrationThatTheIndexCannotTakeLeavesOneLine(t *testing.T) {
	fixture := newRequestRulesArtifactFixture(t)
	handler := newRequestRulesHandler(fixture.Store, fixture.Index, nil)
	register := func() failureLineRequest {
		return failureLineRequest{http.MethodPost, registerPath, RequestRulesWriterPath, bytes.NewReader(fixture.RequestRulesRegisterRequest(t, true))}
	}

	fixture.Index.registerErr = errors.New("commit artifact index: no space left on device")
	recorder, events := serveFailureLineRequest(t, handler, register())
	if want := RequestRulesArtifactErrorBody(t, "internal server error", fixture.ArtifactDigest, ""); recorder.Code != http.StatusInternalServerError || recorder.Body.String() != want {
		t.Fatalf("registration = %d %s, want 500 %s", recorder.Code, recorder.Body.String(), want)
	}
	wantFailureLine(t, events, failureEvent{Event: "artifact_index_failure", Operation: "register", Digest: fixture.ArtifactDigest, Error: "commit artifact index: no space left on device"})

	fixture.Index.registerErr = index.ConflictError{ArtifactDigest: fixture.ArtifactDigest}
	recorder, events = serveFailureLineRequest(t, handler, register())
	if recorder.Code != http.StatusConflict {
		t.Fatalf("conflicting registration = %d %s, want 409", recorder.Code, recorder.Body.String())
	}
	wantFailureLine(t, events, failureEvent{})
}

// An upload whose body ends too early, or whose trailer is malformed, leaves
// one line, which does not carry the trailer, although net/http's error quotes
// it.
func TestAnUploadBodyThatARSCannotReadLeavesOneLine(t *testing.T) {
	digest := store.DigestBytes([]byte("upload"))
	for _, row := range []struct{ name, request, reason string }{
		{"cut short", "PUT /v1/blobs/" + digest + " HTTP/1.1\r\nHost: ars\r\nContent-Length: 6\r\n\r\nupl", "unexpected EOF"},
		{"malformed trailer", "PUT /v1/blobs/" + digest + " HTTP/1.1\r\nHost: ars\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nupload\r\n0\r\ntrailer-marker\r\n\r\n", "the request's trailer is malformed"},
	} {
		t.Run(row.name, func(t *testing.T) {
			blobStore := &RequestRulesStore{}
			handler := newRequestRulesHandler(blobStore, &RequestRulesIndex{}, nil)
			parsed, err := http.ReadRequest(bufio.NewReader(strings.NewReader(row.request)))
			if err != nil {
				t.Fatal(err)
			}
			recorder, events := serveFailureLineRequest(t, handler, failureLineRequest{http.MethodPut, "/v1/blobs/" + digest, RequestRulesWriterPath, parsed.Body})
			if want := RequestRulesBlobErrorBody(t, "internal server error", digest); recorder.Code != http.StatusInternalServerError || recorder.Body.String() != want || len(blobStore.writes) != 0 {
				t.Fatalf("upload = %d %s with %d writes, want 500 %s and none", recorder.Code, recorder.Body.String(), len(blobStore.writes), want)
			}
			wantFailureLine(t, events, failureEvent{Event: "request_body_failure", Operation: "upload", Digest: digest, Error: row.reason})
		})
	}
}

// ARS refuses an upload to a path that names no digest and reads none of its
// body, however the body goes on: it has nothing to log about it. What Go's
// HTTP server then reads of the body is no part of this test.
func TestAnUploadToAPathWithoutADigestIsRefusedBeforeItsBody(t *testing.T) {
	digest := store.DigestBytes([]byte("upload"))
	for name, named := range map[string]string{
		"text":              "not a digest",
		"line break":        digest + "\n2026/12/28 00:00:00 not a digest",
		"control character": digest + "\x1b[2J\u009b\u202e\x7f",
		"long":              strings.Repeat(" ", 48<<10) + "not a digest" + strings.Repeat(" ", 48<<10),
		"white space":       digest + " ",
		"empty":             "",
	} {
		t.Run(name, func(t *testing.T) {
			blobStore := &RequestRulesStore{}
			handler := newRequestRulesHandler(blobStore, &RequestRulesIndex{}, nil)
			body := &countingBody{}
			recorder, events := serveFailureLineRequest(t, handler, failureLineRequest{http.MethodPut, "/v1/blobs/" + url.PathEscape(named), RequestRulesWriterPath, body})
			if want := RequestRulesBlobErrorBody(t, "invalid digest", named); recorder.Code != http.StatusBadRequest || recorder.Body.String() != want {
				t.Fatalf("upload = %d %.300q, want 400 %.300q", recorder.Code, recorder.Body.String(), want)
			}
			wantFailureLine(t, events, failureEvent{})
			if body.reads != 0 || len(blobStore.writes) != 0 {
				t.Fatalf("ARS read the body %d times and wrote %d blobs, want neither", body.reads, len(blobStore.writes))
			}
		})
	}
}

// countingBody is a request body that breaks off at once.
type countingBody struct{ reads int }

func (b *countingBody) Read([]byte) (int, error) {
	b.reads++
	return 0, io.ErrUnexpectedEOF
}

// Whatever a digest or an error holds, the failure line stays one short line
// of printable ASCII. Docker cuts a line after 16 KiB, which an error of "<",
// written by JSON as six bytes each, does not reach.
func TestAFailureLineIsOneShortLineOfPrintableASCII(t *testing.T) {
	hostile := "a\nb\x1b[2J\u009b\u202e\u2028\x7f\xff" + strings.Repeat(" ", 48<<10) + "end"
	for name, row := range map[string]struct{ digest, err string }{
		"hostile": {hostile, hostile},
		"longest": {store.DigestBytes(nil), strings.Repeat("<", 48<<10)},
	} {
		t.Run(name, func(t *testing.T) {
			var logged bytes.Buffer
			previousWriter, previousFlags := log.Writer(), log.Flags()
			log.SetOutput(&logged)
			log.SetFlags(0)
			status := logFailure(artifactIndexFailure, operationRegister, row.digest, errors.New(row.err))
			log.SetOutput(previousWriter)
			log.SetFlags(previousFlags)
			if status != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500", status)
			}
			line := strings.TrimSuffix(logged.String(), "\n")
			if len(line) > 15<<10 || strings.ContainsFunc(line, func(character rune) bool { return character < ' ' || character > '~' }) {
				t.Fatalf("logged %d bytes, want one short line of printable ASCII: %.300q", len(line), line)
			}
			var event failureEvent
			if err := json.Unmarshal([]byte(line), &event); err != nil {
				t.Fatal(err)
			}
			if event.Digest != observability.LogText(row.digest) || event.Error != observability.LogText(row.err) {
				t.Fatalf("logged %.300q, want each text as LogText gives it", line)
			}
		})
	}
}

// White space around a digest or around the name of a blob in a record is the
// caller's mistake, and no failure of ARS.
func TestARegistrationWithWhiteSpaceInItsRecordsIsRefused(t *testing.T) {
	identity := func(f *RequestRulesArtifactFixture, record map[string]any) map[string]any {
		return record["artifact"].(map[string]any)
	}
	supporting := func(f *RequestRulesArtifactFixture) map[string]any {
		return f.Descriptor["package"].(map[string]any)["supporting"].([]any)[0].(map[string]any)
	}
	for name, row := range map[string]struct {
		field  func(f *RequestRulesArtifactFixture) (map[string]any, string)
		answer func(t *testing.T, f *RequestRulesArtifactFixture, padded string) string
	}{
		"discovery artifact": {func(f *RequestRulesArtifactFixture) (map[string]any, string) {
			return identity(f, f.Discovery), "artifact_digest"
		}, paddedArtifactDigest},
		"discovery intent": {func(f *RequestRulesArtifactFixture) (map[string]any, string) {
			return identity(f, f.Discovery), "intent_digest"
		}, paddedReferencedDigest},
		"discovery evidence": {func(f *RequestRulesArtifactFixture) (map[string]any, string) {
			return f.Discovery["evidence"].(map[string]any), "digest"
		}, paddedReferencedDigest},
		"discovery payload": {func(f *RequestRulesArtifactFixture) (map[string]any, string) {
			return f.Discovery["payload"].(map[string]any), "digest"
		}, paddedReferencedDigest},
		"descriptor artifact": {func(f *RequestRulesArtifactFixture) (map[string]any, string) {
			return identity(f, f.Descriptor), "artifact_digest"
		}, paddedArtifactDigest},
		"descriptor intent": {func(f *RequestRulesArtifactFixture) (map[string]any, string) {
			return identity(f, f.Descriptor), "intent_digest"
		}, paddedReferencedDigest},
		"descriptor evidence": {func(f *RequestRulesArtifactFixture) (map[string]any, string) {
			return f.Descriptor["package"].(map[string]any)["evidence"].(map[string]any), "digest"
		}, paddedReferencedDigest},
		"descriptor payload": {func(f *RequestRulesArtifactFixture) (map[string]any, string) {
			return f.Descriptor["package"].(map[string]any)["payload"].(map[string]any), "digest"
		}, paddedReferencedDigest},
		"manifest": {func(f *RequestRulesArtifactFixture) (map[string]any, string) { return supporting(f), "digest" }, paddedReferencedDigest},
		"manifest name": {func(f *RequestRulesArtifactFixture) (map[string]any, string) { return supporting(f), "name" }, func(t *testing.T, f *RequestRulesArtifactFixture, _ string) string {
			return RequestRulesArtifactErrorBody(t, "invalid registration request", f.ArtifactDigest, f.DescriptorDigest)
		}},
		"name of another blob": {func(f *RequestRulesArtifactFixture) (map[string]any, string) {
			notes := map[string]any{"name": "notes", "digest": supporting(f)["digest"]}
			pkg := f.Descriptor["package"].(map[string]any)
			pkg["supporting"] = append(pkg["supporting"].([]any), notes)
			return notes, "name"
		}, func(t *testing.T, f *RequestRulesArtifactFixture, _ string) string {
			return RequestRulesArtifactErrorBody(t, "invalid registration request", f.ArtifactDigest, f.DescriptorDigest)
		}},
	} {
		for _, space := range []struct{ name, before, after string }{{"before", "\t", ""}, {"after", "", "\n"}, {"long", "", strings.Repeat("\u2028", 1<<20)}} {
			t.Run(name+" "+space.name, func(t *testing.T) {
				fixture := newRequestRulesArtifactFixture(t)
				record, key := row.field(fixture)
				padded := space.before + record[key].(string) + space.after
				record[key] = padded
				fixture.RequestRulesStoreDiscovery(t)
				fixture.RequestRulesStoreDescriptor(t)
				handler := newRequestRulesHandler(fixture.Store, fixture.Index, nil)
				register := failureLineRequest{http.MethodPost, registerPath, RequestRulesWriterPath, bytes.NewReader(fixture.RequestRulesRegisterRequest(t, true))}
				recorder, events := serveFailureLineRequest(t, handler, register)
				if want := row.answer(t, fixture, padded); recorder.Code != http.StatusBadRequest || recorder.Body.String() != want {
					t.Fatalf("registration = %d %.400q, want 400 %.400q", recorder.Code, recorder.Body.String(), want)
				}
				wantFailureLine(t, events, failureEvent{})
				if len(fixture.Index.registrations) != 0 {
					t.Fatalf("the index got %d registrations, want none", len(fixture.Index.registrations))
				}
			})
		}
	}
}

func paddedArtifactDigest(t *testing.T, _ *RequestRulesArtifactFixture, padded string) string {
	return RequestRulesArtifactErrorBody(t, "invalid artifact digest", padded, "")
}

func paddedReferencedDigest(t *testing.T, f *RequestRulesArtifactFixture, padded string) string {
	return RequestRulesArtifactErrorBody(t, "invalid referenced digest", f.ArtifactDigest, padded)
}

// ARS takes the status 500 from logFailure alone, so an answer 500 always has
// its failure line.
func TestOnlyLogFailureNamesTheStatus500(t *testing.T) {
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var named []string
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			in := "a declaration outside a function"
			if function, ok := declaration.(*ast.FuncDecl); ok {
				in = function.Name.Name
			}
			ast.Inspect(declaration, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.Ident:
					if node.Name == "StatusInternalServerError" {
						named = append(named, in)
					}
				case *ast.BasicLit:
					if node.Value == "500" {
						named = append(named, in)
					}
				}
				return true
			})
		}
	}
	if len(named) != 1 || named[0] != "logFailure" {
		t.Fatalf("the status 500 is named in %q, want only once, in logFailure: call it with the reason and use the status it returns", named)
	}
}
