package admission

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"

	"execution-substrate/es/internal/staticarchive/testcorpus"
	"execution-substrate/internal/contracts/evidence"
)

// testScript is an ordinary entrypoint.
const testScript = "#!/bin/sh\nprintf '%s\\n' policy-fixture-ok\n"

// The payload check and the runtime that unpacks the payload in the job read
// one corpus: es/runtimehelper compares the entrypoint it materializes with
// WantText. So what the check passes is an archive with one meaning.
func TestStaticScriptPayloadCheckAgreesWithTheRuntime(t *testing.T) {
	for _, fixture := range testcorpus.Cases() {
		t.Run(fixture.Name, func(t *testing.T) {
			err := checkStaticScriptPayload(corpusArchive(t, fixture.Entries, nil))
			if fixture.Valid && err != nil {
				t.Fatalf("a payload the runtime runs is refused: %v", err)
			}
			if !fixture.Valid {
				assertPayloadRefused(t, err)
			}
		})
	}
	for _, fixture := range testcorpus.SparseCases() {
		t.Run(fixture.Name, func(t *testing.T) {
			assertPayloadRefused(t, checkStaticScriptPayload(corpusArchive(t, fixture.Entries, nil)))
		})
	}
	for _, fixture := range testcorpus.OnceOnlyCases() {
		t.Run(fixture.Name, func(t *testing.T) {
			if err := checkStaticScriptPayload(corpusArchive(t, fixture.Entries, nil)); err != nil {
				t.Fatalf("a payload the runtime runs is refused: %v", err)
			}
		})
	}
}

func TestStaticScriptPayloadCheckRefusesWhatIsNoStaticScript(t *testing.T) {
	script := []byte(testScript)
	// cutOff is an archive of two entries whose tar stream ends after length
	// bytes. The headers are at 0 and 1024, each 512 bytes long.
	cutOff := func(length int) []byte {
		decoded, err := testcorpus.Tar([]testcorpus.Entry{{Name: "entrypoint", Body: script}, {Name: "late", Body: script}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := testcorpus.Gzip(decoded[:length])
		if err != nil {
			t.Fatal(err)
		}
		return payload
	}
	for name, test := range map[string]struct {
		payload []byte
		want    string
	}{
		"empty":                        {nil, "it is 0 bytes long"},
		"too long":                     {make([]byte, maxStaticScriptPayloadBytes+1), "it is 262145 bytes long"},
		"no archive":                   {[]byte("not a static-script archive"), "open the archive"},
		"path out of the root":         {buildStaticScriptArchive(t, map[string][]byte{"../entrypoint": script}), "archive entry path is outside the work tree"},
		"no archive of the most bytes": {make([]byte, 256<<10), "open the archive"},
		"cut off in a header":          {cutOff(1024 + 100), "read the archive"},
		"cut off in the entrypoint":    {cutOff(512 + 10), "read the entrypoint"},
		"cut off in another entry":     {cutOff(1536 + 10), "read an entry of the archive"},
		"a folder named entrypoint":    {corpusArchive(t, []testcorpus.Entry{{Name: "entrypoint", Type: tar.TypeDir}}, nil), "the archive has no entrypoint"},
		"an entrypoint too long":       {corpusArchive(t, []testcorpus.Entry{{Name: "entrypoint", Body: bytes.Repeat([]byte("a"), 64<<10+1)}}, nil), "the entrypoint is longer than 65536 bytes"},
		"two entrypoints":              {corpusArchive(t, []testcorpus.Entry{{Name: "entrypoint", Body: script}, {Name: "entrypoint", Body: script}}, nil), "archive file destination is duplicated"},
		"no entrypoint":                {buildStaticScriptArchive(t, map[string][]byte{"other.sh": script}), "the archive has no entrypoint"},
		"entrypoint not at the top": {buildStaticScriptArchive(t, map[string][]byte{"bin/entrypoint": script}),
			"the archive has no entrypoint"},
		"entrypoint not UTF-8": {buildStaticScriptArchive(t, map[string][]byte{"entrypoint": []byte("echo \xff")}),
			"the entrypoint is not UTF-8 text"},
		"entrypoint that starts with a NUL": {buildStaticScriptArchive(t, map[string][]byte{"entrypoint": []byte("\x00echo")}),
			"the entrypoint is not UTF-8 text"},
		"entrypoint with a NUL": {buildStaticScriptArchive(t, map[string][]byte{"entrypoint": []byte("echo \x00")}),
			"the entrypoint is not UTF-8 text"},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkStaticScriptPayload(test.payload)
			assertPayloadRefused(t, err)
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("refused with %q, want it to say %q", err, test.want)
			}
		})
	}
}

// ES searches no script for text any more. What a script does is for the owner
// to decide by who published it and who runs it, and a script that would have
// been refused for its text is an ordinary script.
func TestStaticScriptPayloadCheckDoesNotReadWhatTheScriptDoes(t *testing.T) {
	deletes := strings.Join([]string{"rm", "-rf", "/"}, " ")
	if err := checkStaticScriptPayload(buildStaticScriptArchive(t, map[string][]byte{"entrypoint": []byte("#!/bin/sh\n# " + deletes + "\n")})); err != nil {
		t.Fatalf("a script is refused for its text: %v", err)
	}
}

func TestPrepareAndSubmitRefuseAPayloadThatIsNoStaticScript(t *testing.T) {
	for _, fixture := range testcorpus.Cases() {
		if fixture.Valid {
			continue
		}
		for _, operation := range []string{"prepare", "submit"} {
			t.Run(fixture.Name+"/"+operation, func(t *testing.T) {
				payload := corpusArchive(t, fixture.Entries, nil)
				artifact := newPreparedArtifactFixture(t)
				bindSignedPayload(t, &artifact, payload)
				f := newAdmissionReads(t, artifact, payload)
				err := f.run(t, operation, artifact.prepareRequest())
				assertAdmissionError(t, err, http.StatusForbidden, codePayloadInvalid)
				if err.Message != payloadInvalidMessage {
					t.Fatalf("the refusal says %q", err.Message)
				}
				f.assertReads(t, 1)
			})
		}
	}
}

// A payload over the limit is refused as a payload, not as a registry that
// does not answer, and an answer that is not the signed payload is the
// registry's failure.
func TestReadStaticScriptPayloadTellsTheArtifactFromTheRegistry(t *testing.T) {
	payload := buildStaticScriptArchive(t, map[string][]byte{"entrypoint": []byte(testScript)})
	atLimit := make([]byte, maxStaticScriptPayloadBytes)
	for _, test := range []struct {
		name   string
		digest string
		answer func(http.ResponseWriter)
		status int
		code   string
	}{
		{"the payload", digestBytes(payload), func(w http.ResponseWriter) { _, _ = w.Write(payload) }, 0, ""},
		{"at the limit and no archive", digestBytes(atLimit), func(w http.ResponseWriter) { _, _ = w.Write(atLimit) }, http.StatusForbidden, codePayloadInvalid},
		{"over the limit", digestBytes(append(atLimit, 0)), func(w http.ResponseWriter) { _, _ = w.Write(append(atLimit, 0)) }, http.StatusForbidden, codePayloadInvalid},
		{"other bytes", digestBytes([]byte("other")), func(w http.ResponseWriter) { _, _ = w.Write(payload) }, http.StatusServiceUnavailable, codePayloadUnavailable},
		{"no payload", digestBytes(payload), func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }, http.StatusServiceUnavailable, codePayloadUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			reads := 0
			service := &Service{arsClient: newArtifactRegistryTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reads++
				if r.URL.Path != "/v1/blobs/"+test.digest+":bytes" {
					t.Errorf("read %q", r.URL.Path)
				}
				test.answer(w)
			}))}
			got, err := service.readStaticScriptPayload(context.Background(), test.digest)
			if test.code == "" {
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("read %d bytes, %+v", len(got), err)
				}
			} else {
				assertAdmissionError(t, err, test.status, test.code)
				if got != nil {
					t.Fatalf("a refused payload returned %d bytes", len(got))
				}
			}
			if reads != 1 {
				t.Fatalf("read the registry %d times", reads)
			}
		})
	}
}

func TestStaticScriptPayloadCheckBounds(t *testing.T) {
	benign := testcorpus.Entry{Name: "entrypoint", Body: []byte(testcorpus.BenignText)}
	for _, tc := range []struct {
		name     string
		entries  []testcorpus.Entry
		trailing []byte
		valid    bool
	}{
		{"text at limit", []testcorpus.Entry{{Name: "entrypoint", Body: bytes.Repeat([]byte("a"), maxStaticScriptEntrypointBytes)}}, nil, true},
		{"text beyond limit", []testcorpus.Entry{{Name: "entrypoint", Body: bytes.Repeat([]byte("a"), maxStaticScriptEntrypointBytes+1)}}, nil, false},
		{"zero tar tail", []testcorpus.Entry{benign}, []byte{0, 0}, true},
		{"nonzero tar tail", []testcorpus.Entry{benign}, []byte{0, 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkStaticScriptPayload(corpusArchive(t, tc.entries, tc.trailing))
			if tc.valid {
				if err != nil {
					t.Fatalf("valid boundary rejected: %+v", err)
				}
			} else {
				assertPayloadRefused(t, err)
			}
		})
	}
	for _, count := range []int{maxStaticScriptEntries, maxStaticScriptEntries + 1} {
		t.Run(fmt.Sprintf("entry count %d", count), func(t *testing.T) {
			entries := make([]testcorpus.Entry, count)
			entries[0] = benign
			for i := 1; i < count; i++ {
				entries[i] = testcorpus.Entry{Name: "support/" + string(rune('A'+i)), Body: nil}
			}
			err := checkStaticScriptPayload(corpusArchive(t, entries, nil))
			if count == maxStaticScriptEntries {
				if err != nil {
					t.Fatalf("at-limit entry count rejected: %+v", err)
				}
			} else {
				assertPayloadRefused(t, err)
			}
		})
	}
	decoded, err := testcorpus.Tar([]testcorpus.Entry{benign, {Name: "padding", Body: bytes.Repeat([]byte{0}, maxStaticScriptDecodedBytes-2560)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != maxStaticScriptDecodedBytes {
		t.Fatalf("unexpected decoded boundary fixture length %d", len(decoded))
	}
	for _, tc := range []struct {
		name    string
		decoded []byte
		valid   bool
	}{
		{"decoded at limit", decoded, true},
		{"decoded beyond limit", append(bytes.Clone(decoded), 0), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := testcorpus.Gzip(tc.decoded)
			if err != nil {
				t.Fatal(err)
			}
			if len(payload) > maxStaticScriptPayloadBytes {
				t.Fatalf("compressed boundary fixture exceeds compressed cap: %d", len(payload))
			}
			checkErr := checkStaticScriptPayload(payload)
			if tc.valid {
				if checkErr != nil {
					t.Fatalf("decoded limit equality rejected: %+v", checkErr)
				}
			} else {
				assertPayloadRefused(t, checkErr)
			}
		})
	}
	base := corpusArchive(t, []testcorpus.Entry{benign, {Name: "late", Body: bytes.Repeat([]byte("a"), 1024)}}, nil)
	t.Run("truncated late gzip", func(t *testing.T) {
		err := checkStaticScriptPayload(base[:len(base)-5])
		assertPayloadRefused(t, err)
	})
	t.Run("truncated late member with valid gzip", func(t *testing.T) {
		decoded, err := testcorpus.Tar([]testcorpus.Entry{benign, {Name: "late", Body: bytes.Repeat([]byte("a"), 1024)}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := testcorpus.Gzip(decoded[:1536+10])
		if err != nil {
			t.Fatal(err)
		}
		checkErr := checkStaticScriptPayload(payload)
		assertPayloadRefused(t, checkErr)
	})
	t.Run("concatenated gzip", func(t *testing.T) {
		err := checkStaticScriptPayload(append(bytes.Clone(base), base...))
		assertPayloadRefused(t, err)
	})
	t.Run("late unsupported after entrypoint", func(t *testing.T) {
		err := checkStaticScriptPayload(corpusArchive(t, []testcorpus.Entry{benign, {Name: "late-link", Type: tar.TypeSymlink}}, nil))
		assertPayloadRefused(t, err)
	})
}

func corpusArchive(t *testing.T, entries []testcorpus.Entry, trailing []byte) []byte {
	t.Helper()
	payload, err := testcorpus.Archive(entries, trailing)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// assertPayloadRefused also holds the refusal, which goes to ES's log, to
// words about the archive: it never quotes what a script says.
func assertPayloadRefused(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("a payload that is no static-script is accepted")
	}
	if strings.Contains(err.Error(), testcorpus.DeniedText) {
		t.Fatal("the refusal quotes the script")
	}
}

func buildStaticScriptArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()

	var archiveBuffer bytes.Buffer
	gzipWriter := gzip.NewWriter(&archiveBuffer)
	tarWriter := tar.NewWriter(gzipWriter)
	for name, body := range files {
		header := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(body)),
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatalf("write static-script fixture tar header: %v", err)
		}
		if _, err := tarWriter.Write(body); err != nil {
			t.Fatalf("write static-script fixture tar body: %v", err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatalf("close static-script fixture tar writer: %v", err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatalf("close static-script fixture gzip writer: %v", err)
	}
	return archiveBuffer.Bytes()
}

func bindSignedPayload(t *testing.T, fixture *preparedArtifactFixture, payload []byte) {
	t.Helper()
	identity, err := evidence.NewArtifactIdentity(digestBytes(payload), "static-script", fixture.evidence.Claims.Package.Identity.IntentDigest, fixture.evidence.Claims.Package.Identity.PublisherPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	fixture.evidence.Claims.Package.Identity = identity
	fixture.discovery.Artifact.ArtifactDigest = identity.ArtifactDigest
	fixture.discovery.Artifact.ArtifactType = identity.ArtifactType
	fixture.discovery.Artifact.IntentDigest = identity.IntentDigest
	fixture.discovery.Payload.Digest = identity.PayloadDigest
	resignPreparedArtifactFixture(t, fixture)
}

// admissionReads is a Service that admits artifact, with an artifact registry
// that serves it with payload and counts what is read, and a Nomad that may
// not be reached.
type admissionReads struct {
	service                  *Service
	artifact                 preparedArtifactFixture
	stagingRoot, resultsRoot string
	reads                    map[string]int
}

func newAdmissionReads(t *testing.T, artifact preparedArtifactFixture, payload []byte) *admissionReads {
	t.Helper()
	f := &admissionReads{artifact: artifact, reads: map[string]int{}}
	f.service, f.stagingRoot, f.resultsRoot = newAdmissionTestService(t, artifact)
	f.service.arsClient = newArtifactRegistryTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.reads[r.URL.Path]++
		switch r.URL.Path {
		case "/v1/artifacts/" + artifact.discovery.Artifact.ArtifactDigest + "/discovery":
			writeJSONResponse(t, w, http.StatusOK, artifact.discovery)
		case "/v1/blobs/" + artifact.discovery.Evidence.Digest + ":json":
			writeJSONResponse(t, w, http.StatusOK, artifact.evidence)
		case "/v1/blobs/" + testWorkloadZoneVaultConfigDigest + ":json":
			_, _ = w.Write([]byte(validWorkloadZoneVaultConfigBlob))
		case "/v1/blobs/" + artifact.discovery.Payload.Digest + ":bytes":
			_, _ = w.Write(payload)
		default:
			t.Errorf("ES read %q", r.URL.Path)
		}
	}))
	f.service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("ES reached Nomad: %s %q", r.Method, r.URL.Path)
	}))
	return f
}

// run prepares or submits request and fails the test when ES says that it
// succeeded and refused at once.
func (f *admissionReads) run(t *testing.T, operation string, request PrepareRequest) *Error {
	t.Helper()
	if operation == "submit" {
		request.Mode = ExecutionModeAsync
		result, err := f.service.Submit(testCallerContext(), request)
		if err != nil && (result.RunID != "" || result.Submitted) {
			t.Fatalf("a refused submit got the receipt %+v", result)
		}
		return err
	}
	result, err := f.service.Prepare(testCallerContext(), request)
	if (err == nil) != result.Success {
		t.Fatalf("prepare returned %+v and %+v", result, err)
	}
	return err
}

// assertReads fails the test unless ES read the artifact's evidence and the
// workload Vault configuration once, the payload as often as payloads says,
// and nothing else, and left nothing on disk.
func (f *admissionReads) assertReads(t *testing.T, payloads int) {
	t.Helper()
	want := map[string]int{
		"/v1/artifacts/" + f.artifact.discovery.Artifact.ArtifactDigest + "/discovery": 1,
		"/v1/blobs/" + f.artifact.discovery.Evidence.Digest + ":json":                  1,
		"/v1/blobs/" + testWorkloadZoneVaultConfigDigest + ":json":                     1,
	}
	if payloads > 0 {
		want["/v1/blobs/"+f.artifact.discovery.Payload.Digest+":bytes"] = payloads
	}
	if !maps.Equal(f.reads, want) {
		t.Fatalf("ES read %v, want %v", f.reads, want)
	}
	assertDirectoryEmpty(t, f.stagingRoot)
	assertDirectoryEmpty(t, f.resultsRoot)
}
