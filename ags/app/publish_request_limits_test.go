package app_test

// What one publish request may cost AGS, and what AGS publishes, seen from
// outside: AGS runs in this process, against a stand-in registry or the real
// ARS, EGS and ES. Adopted from red-team E's probes on #126 (RT126-1 and
// hypothesis 15).

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"execution-substrate/ags/publish"
	arscontract "execution-substrate/ars/contract"
)

// publishRequestAround is a publish request whose payload is payloadB64 and
// whose policy decisions and environment variable names are the JSON list
// elements given, as they go on the wire.
func publishRequestAround(payloadB64 string, policyDecisions string, environmentVariables string) []byte {
	var body bytes.Buffer
	body.Grow(len(payloadB64) + len(policyDecisions) + len(environmentVariables) + 1024)
	body.WriteString(`{"artifact_payload_b64":"`)
	body.WriteString(payloadB64)
	body.WriteString(`","artifact":{"artifact_type":"static-service","intent_digest":"` + labeledDigest("aa") + `"},`)
	body.WriteString(`"publication":{"policy_decisions":[`)
	body.WriteString(policyDecisions)
	body.WriteString(`],"build_log_digest":"` + labeledDigest("ee") + `"},`)
	body.WriteString(`"admission":{"runtime":{"environment_variables":[`)
	body.WriteString(environmentVariables)
	body.WriteString(`],"required_capabilities":[]},"access":{"network_access":false},`)
	body.WriteString(`"derivation":{"derivation_spec_digest":"` + labeledDigest("bb") + `","output_id":"runtime"},"workload":{"target_platform":"docker"}}}`)
	return body.Bytes()
}

// listOf is count copies of element, comma separated.
func listOf(element string, count int) string {
	if count <= 0 {
		return ""
	}
	return strings.Repeat(element+",", count-1) + element
}

// postPublish sends body to AGS's publish route and returns the status and
// the answer's body.
func postPublish(t *testing.T, fixture *tlsFixture, agsAddr string, body []byte) (int, string) {
	t.Helper()
	client := &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false)}}
	defer client.CloseIdleConnections()
	response, err := client.Post("https://"+agsAddr+"/v1/artifacts:publish", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read the publish answer: %v", err)
	}
	return response.StatusCode, string(answer)
}

// One publish request makes this process, AGS with its client and a
// stand-in registry that keeps nothing, allocate at most six times
// publish.MaxRequestBytes, whatever the request holds: the largest payload,
// or as many empty policy decisions or environment variable names as fit.
// An honest publish of the largest payload allocates about five times it.
// Before AGS measured a request's parts, one request of empty policy
// decisions within the limit made AGS hold 79 times its length (red-team E,
// RT126-1).
func TestOnePublishRequestCostsAGSABoundedAmountOfMemory(t *testing.T) {
	fixture := newTLSFixture(t)
	registry := startScriptedRegistry(t, fixture)
	ags := startAGSWithTimeLimit(t, fixture, registry.addr, 60)

	skeleton := len(publishRequestAround("", "", ""))
	room := int(publish.MaxRequestBytes) - skeleton
	metadataRoom := int(publish.MaxMetadataBytes) - (skeleton - len(`{"artifact_payload_b64":"","artifact":,"publication":,"admission":}`))
	cases := []struct {
		name       string
		body       []byte
		wantStatus int
		wantError  string
	}{
		{"the largest payload", publishRequestAround(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{'p'}, int(arscontract.MaxBlobBytes))), `{"rule":"allow","result":"applied"}`, `"APP_MODE"`), http.StatusOK, ""},
		{"empty policy decisions up to the request limit", publishRequestAround("", listOf("{}", room/3), ""), http.StatusRequestEntityTooLarge, "the artifact, publication and admission of the publish request are longer than"},
		{"empty environment variables up to the request limit", publishRequestAround("", "", listOf(`""`, room/3)), http.StatusRequestEntityTooLarge, "the artifact, publication and admission of the publish request are longer than"},
		{"empty policy decisions up to the metadata limit", publishRequestAround("ZWNobyBvawo=", listOf("{}", metadataRoom/3), ""), http.StatusRequestEntityTooLarge, "the artifact evidence AGS builds from this request is "},
	}
	for _, test := range cases {
		if int64(len(test.body)) > publish.MaxRequestBytes {
			t.Fatalf("%s: the request is %d bytes, over the limit", test.name, len(test.body))
		}
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		status, answer := postPublish(t, fixture, ags.Addr(), test.body)
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s: %d request bytes, answer %d, %d bytes allocated (%.1f times the request limit)", test.name, len(test.body), status, allocated, float64(allocated)/float64(publish.MaxRequestBytes))

		if status != test.wantStatus {
			t.Fatalf("%s: answered %d %.300s, want %d", test.name, status, answer, test.wantStatus)
		}
		if test.wantError != "" {
			var refusal struct {
				Error string `json:"error"`
				Code  string `json:"code"`
			}
			if err := json.Unmarshal([]byte(answer), &refusal); err != nil || refusal.Code != "request_too_large" || !strings.HasPrefix(refusal.Error, test.wantError) {
				t.Fatalf("%s: answered %.300s, want request_too_large starting %q", test.name, answer, test.wantError)
			}
		}
		if allocated > 6*uint64(publish.MaxRequestBytes) {
			t.Fatalf("%s: the request made this process allocate %d bytes, more than six times the request limit", test.name, allocated)
		}
	}
}

// AGS publishes evidence up to arscontract.MaxJSONBlobBytes, and ES prepares
// a run of an artifact whose evidence is exactly that long; evidence a byte
// longer, which ES could not read, AGS refuses with 413 before it uploads
// any blob. Before, AGS published evidence up to 32 MiB and ES answered a
// prepare of such an artifact with 503 artifact_evidence_unavailable
// (backlog MT1-c, red-team E hypothesis 15).
func TestESPreparesTheLongestEvidenceAGSPublishes(t *testing.T) {
	stack := startDependencyStack(t)
	defer stack.shutdownAll(t)

	// Each publish needs its own artifact digest: the artifact types differ
	// in their last letter only, so the evidence grows by one byte for each
	// byte of the long environment variable name alone.
	publishWithName := func(kind string, name string) (int, string) {
		body := buildPublishRequestBody(t, stack)
		body["artifact"].(map[string]any)["artifact_type"] = "static-service-" + kind
		runtimeInterface := body["admission"].(map[string]any)["runtime"].(map[string]any)
		runtimeInterface["environment_variables"] = []string{"APP_MODE", name}
		return postPublish(t, stack.fixture, stack.ags.Addr(), mustMarshalJSON(t, body))
	}
	evidenceSize := func(answer string) int64 {
		var published publishResponse
		if err := json.Unmarshal([]byte(answer), &published); err != nil {
			t.Fatalf("decode publish answer %q: %v", answer, err)
		}
		stack.publishResponse = published
		return blobSize(t, stack.rootDir, published.EvidenceDigest)
	}

	status, answer := publishWithName("a", "N")
	if status != http.StatusOK {
		t.Fatalf("a small publish: %d %s", status, answer)
	}
	name := strings.Repeat("N", int(arscontract.MaxJSONBlobBytes-evidenceSize(answer)+1))

	status, answer = publishWithName("b", name)
	if status != http.StatusOK {
		t.Fatalf("evidence of exactly MaxJSONBlobBytes: %d %.300s", status, answer)
	}
	if size := evidenceSize(answer); size != arscontract.MaxJSONBlobBytes {
		t.Fatalf("the evidence is %d bytes, want exactly %d", size, arscontract.MaxJSONBlobBytes)
	}
	startES(t, stack)
	assertPrepareSuccess(t, stack)

	blobs := countBlobs(t, stack.rootDir)
	status, answer = publishWithName("c", name+"N")
	want := fmt.Sprintf(`"error":"the artifact evidence AGS builds from this request is %d bytes, more than the %d bytes AGS publishes of it, the most ES reads of an artifact's evidence or discovery record; publish with a shorter artifact type, output ID, runtime interface and policy decisions","code":"request_too_large"`, arscontract.MaxJSONBlobBytes+1, arscontract.MaxJSONBlobBytes)
	if status != http.StatusRequestEntityTooLarge || !strings.Contains(answer, want) {
		t.Fatalf("evidence one byte longer: %d %.400s", status, answer)
	}
	if after := countBlobs(t, stack.rootDir); after != blobs {
		t.Fatalf("a refused publish left %d blobs in ARS", after-blobs)
	}
}

// Through AGS's publish route: an output_id of 256 bytes is published and one
// of 257 bytes is refused with 400 invalid_request, the exact JSON body and
// no call to the registry, counting bytes rather than letters.
func TestPublishRefusesAnOutputIDLongerThan256Bytes(t *testing.T) {
	const wantAnswer = `{"success":false,"error":"admission.derivation.output_id is longer than 256 bytes: ` +
		`publish the artifact with a shorter output_id","code":"invalid_request"}` + "\n"
	fixture := newTLSFixture(t)
	registry := startScriptedRegistry(t, fixture)
	ags := startAGSWithTimeLimit(t, fixture, registry.addr, 60)
	var calls atomic.Int64
	registry.set(func(request *http.Request, conn net.Conn) {
		calls.Add(1)
		writeRaw(conn, rawAnswer("201 Created", "", ""))
	})
	template := &publishedStack{intentDigest: labeledDigest("aa"), derivationSpecDigest: labeledDigest("bb")}
	for _, test := range []struct {
		name     string
		outputID string
		accepted bool
	}{
		{name: "256 bytes", outputID: strings.Repeat("o", 256), accepted: true},
		{name: "257 bytes", outputID: strings.Repeat("o", 257)},
		{name: "256 bytes in half as many letters", outputID: strings.Repeat("é", 128), accepted: true},
		{name: "257 bytes in fewer letters", outputID: strings.Repeat("é", 128) + "o"},
	} {
		t.Run(test.name, func(t *testing.T) {
			template.outputID = test.outputID
			before := calls.Load()
			status, answer := postPublish(t, fixture, ags.Addr(), mustMarshalJSON(t, buildPublishRequestBody(t, template)))
			if test.accepted {
				if status != http.StatusOK || calls.Load() != before+6 {
					t.Fatalf("an output_id of %d bytes answered %d %s with %d registry calls", len(test.outputID), status, answer, calls.Load()-before)
				}
				return
			}
			t.Logf("a publish with an output_id of %d bytes answered %d %s", len(test.outputID), status, answer)
			if status != http.StatusBadRequest || answer != wantAnswer {
				t.Fatalf("an output_id of %d bytes answered %d %q, want %d %q", len(test.outputID), status, answer, http.StatusBadRequest, wantAnswer)
			}
			if got := calls.Load(); got != before {
				t.Fatalf("a refused publish made %d registry calls", got-before)
			}
		})
	}
}

// countBlobs counts the blobs in ARS's storage root.
func countBlobs(t *testing.T, rootDir string) int {
	t.Helper()
	return len(storedBlobs(t, rootDir))
}

// blobSize is the length of the one blob named digest in ARS's storage
// root.
func blobSize(t *testing.T, rootDir string, digest string) int64 {
	t.Helper()
	size, ok := storedBlobs(t, rootDir)[digest]
	if !ok {
		t.Fatalf("ARS stores no blob %s", digest)
	}
	return size
}

// storedBlobs are the blobs in ARS's storage root, each named by its digest,
// with their lengths. It reads the files as they lie on disk rather than
// through ARS's store package, which only ARS and the tests the layout rules
// name may import.
func storedBlobs(t *testing.T, rootDir string) map[string]int64 {
	t.Helper()
	blobs := make(map[string]int64)
	err := filepath.WalkDir(filepath.Join(rootDir, "sha256"), func(_ string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "sha256:") {
			return nil
		}
		if _, seen := blobs[entry.Name()]; seen {
			return fmt.Errorf("ARS stores blob %s twice", entry.Name())
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		blobs[entry.Name()] = info.Size()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return blobs
}
