package publish

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"execution-substrate/internal/httpx"
)

// decodeWhole decodes body straight into a PublishRequest with the strict
// decoder, as AGS did before it measured the request's parts.
func decodeWhole(body string) (PublishRequest, error) {
	var request PublishRequest
	err := httpx.DecodeStrictJSON(strings.NewReader(body), &request)
	return request, err
}

// A valid request's artifact, publication and admission, as validRequest
// sends them.
const (
	validArtifact    = `{"artifact_type":"static-service","intent_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`
	validPublication = `{"policy_decisions":[{"rule":"allow","result":"applied"}],"build_log_digest":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}`
	validAdmission   = `{"runtime":{"environment_variables":["APP_MODE"],"required_capabilities":[],"mount_targets":["/data"]},"access":{"network_access":true},"derivation":{"derivation_spec_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","output_id":"runtime"},"workload":{"target_platform":"docker"}}`
)

func validRequest(payload string) string {
	return `{"artifact_payload_b64":"` + payload + `","artifact":` + validArtifact + `,"publication":` + validPublication + `,"admission":` + validAdmission + `}`
}

// DecodeRequest decodes a request as decoding it whole did: the same value
// for every request it accepts, and a refusal for every request that
// decoding whole refused, for keys in any case, parts that are null or
// missing, unknown fields at any depth, values of the wrong type, and
// anything after the document.
func TestDecodeRequestDecodesWhatDecodingItWholeDecodes(t *testing.T) {
	bodies := []string{
		validRequest("ZWNobyBvawo="),
		validRequest(""),
		" \n\t" + validRequest("ZWNobyBvawo=") + " \n\t",
		// So much white space after the document that the decoder, as it
		// checks that nothing follows, slides it over the start of its
		// buffer, where the parts lie: each part must keep its own copy
		// (check 01 of #145, C01-N1).
		validRequest("") + strings.Repeat(" ", 64),
		validRequest("ZWNobyBvawo=") + strings.Repeat(" \n", 2048),
		`{"ARTIFACT_PAYLOAD_B64":"ZWNobyBvawo=","Artifact":` + validArtifact + `,"PUBLICATION":` + validPublication + `,"Admission":` + validAdmission + `}`,
		`{"artifact":` + validArtifact + `}`,
		`{"artifact_payload_b64":null,"artifact":null,"publication":null,"admission":null}`,
		`{}`,
		`null`,
		`{"artifact":{"artifact_type":"a","artifact_type":"b"}}`,
		`{"publication":{"policy_decisions":[{"rule":"a"}],"policy_decisions":[{"result":"b"}]}}`,
		`{"publication":{"policy_decisions":[{}, {"Rule":"r","RESULT":"x"}]}}`,
		`{"admission":{"runtime":{"environment_variables":null}}}`,
		// Refused, whole and in parts.
		``,
		`[]`,
		`"x"`,
		`5`,
		`{"artifact_payload_b64":5}`,
		`{"artifact":5}`,
		`{"artifact":[]}`,
		`{"artifact":"static-service"}`,
		`{"publication":{"policy_decisions":{}}}`,
		`{"publication":{"policy_decisions":[5]}}`,
		`{"admission":{"access":{"network_access":"yes"}}}`,
		`{"other":1}`,
		`{"artifact":{"other":1}}`,
		`{"publication":{"policy_decisions":[{"rule":"a","other":1}]}}`,
		`{"admission":{"workload":{"target_platform":"docker","other":1}}}`,
		validRequest("") + `{}`,
		validRequest("") + `x`,
		`{"artifact":` + validArtifact,
		`{"artifact":{"artifact_type":"a"}`,
		`{"artifact":{"artifact_type":"a"}}}`,
		`{"artifact_payload_b64":"\u00ZZ"}`,
	}
	for _, body := range bodies {
		want, wantErr := decodeWhole(body)
		got, gotErr := DecodeRequest(strings.NewReader(body))
		if (wantErr != nil) != (gotErr != nil) {
			t.Fatalf("body %q: decoding whole gave error %v, DecodeRequest %+v", body, wantErr, gotErr)
		}
		if gotErr != nil {
			if *gotErr != (Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "invalid request body"}) {
				t.Fatalf("body %q: refused with %+v, want 400 invalid_request", body, gotErr)
			}
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("body %q:\n DecodeRequest %+v\n decoding whole %+v", body, got, want)
		}
	}
}

// sentRequest names the same four parts as PublishRequest, so a field added
// to one and not the other fails here instead of being refused as unknown.
func TestTheSentRequestNamesEveryPartOfAPublishRequest(t *testing.T) {
	sent := reflect.TypeOf(sentRequest{})
	request := reflect.TypeOf(PublishRequest{})
	if sent.NumField() != request.NumField() {
		t.Fatalf("sentRequest has %d fields, PublishRequest %d", sent.NumField(), request.NumField())
	}
	for i := 0; i < request.NumField(); i++ {
		if got, want := sent.Field(i).Tag.Get("json"), request.Field(i).Tag.Get("json"); got != want || sent.Field(i).Name != request.Field(i).Name {
			t.Fatalf("field %d: sentRequest %s %q, PublishRequest %s %q", i, sent.Field(i).Name, got, request.Field(i).Name, want)
		}
	}
}

// A request that names one of its parts twice, in any case, is refused:
// decoding it whole would merge the two, and its parts would keep only the
// later one.
func TestDecodeRequestRefusesAPartNamedTwice(t *testing.T) {
	for _, body := range []string{
		`{"artifact_payload_b64":"","artifact_payload_b64":""}`,
		`{"artifact_payload_b64":"","Artifact_Payload_B64":null}`,
		`{"artifact":{"artifact_type":"a"},"artifact":{"intent_digest":"b"}}`,
		`{"artifact":null,"ARTIFACT":null}`,
		`{"publication":{},"publication":{}}`,
		`{"admission":{},"Admission":{}}`,
	} {
		if _, err := decodeWhole(body); err != nil {
			t.Fatalf("body %q: decoding whole refused it (%v); the case shows nothing", body, err)
		}
		if _, err := DecodeRequest(strings.NewReader(body)); err == nil || *err != *invalidRequestBody() {
			t.Fatalf("body %q: DecodeRequest answered %+v, want 400 invalid_request", body, err)
		}
	}
}

// The text of a publication around its policy decisions.
const publicationHead, publicationTail = `{"policy_decisions":[`, `],"build_log_digest":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}`

// filledRequest is validRequest with a publication of exactly size bytes:
// its policy decisions padded with empty ones, and its last decision's rule
// padded to the byte.
func filledRequest(t *testing.T, payload string, publicationSize int) string {
	t.Helper()
	return `{"artifact_payload_b64":"` + payload + `","artifact":` + validArtifact + `,"publication":` + filledPublication(t, publicationSize) + `,"admission":` + validAdmission + `}`
}

// filledPublication is a publication of exactly size bytes, as
// filledRequest sends it.
func filledPublication(t *testing.T, size int) string {
	t.Helper()
	room := size - len(publicationHead) - len(publicationTail) - len(`{"rule":""}`)
	if room < 0 {
		t.Fatalf("a publication of %d bytes is too short", size)
	}
	empties := room / 3
	publication := publicationHead + strings.Repeat(`{},`, empties) + `{"rule":"` + strings.Repeat("r", room-3*empties) + `"}` + publicationTail
	if len(publication) != size {
		t.Fatalf("built a publication of %d bytes, want %d", len(publication), size)
	}
	return publication
}

// DecodeRequest accepts a request whose artifact, publication and admission
// are together MaxMetadataBytes long, or one part alone that long, and
// refuses one a byte longer, as sent, before it decodes them, with 413
// request_too_large. The payload does not count, and neither does white
// space between the parts.
func TestDecodeRequestBoundsTheMetadataBeforeItDecodesIt(t *testing.T) {
	others := len(validArtifact) + len(validAdmission)
	atBound := int(MaxMetadataBytes) - others

	request, err := DecodeRequest(strings.NewReader(filledRequest(t, strings.Repeat("A", 1<<20), atBound)))
	if err != nil {
		t.Fatalf("metadata of exactly MaxMetadataBytes: %+v", err)
	}
	if got := len(request.Publication.PolicyDecisions); got != (atBound-len(publicationHead)-len(publicationTail)-len(`{"rule":""}`))/3+1 {
		t.Fatalf("decoded %d policy decisions", got)
	}
	if _, err := DecodeRequest(strings.NewReader(`{"publication":` + filledPublication(t, int(MaxMetadataBytes)) + `}`)); err != nil {
		t.Fatalf("one part alone of exactly MaxMetadataBytes: %+v", err)
	}
	spaced := strings.ReplaceAll(filledRequest(t, "", atBound), `,"publication":`, ` ,  "publication" :  `)
	if _, err := DecodeRequest(strings.NewReader(spaced)); err != nil {
		t.Fatalf("white space between the parts counted: %+v", err)
	}

	want := Error{
		Status:  http.StatusRequestEntityTooLarge,
		Code:    "request_too_large",
		Message: fmt.Sprintf("the artifact, publication and admission of the publish request are longer than the %d bytes AGS reads of them; publish with a shorter artifact type, output ID, runtime interface and policy decisions", MaxMetadataBytes),
	}
	for name, body := range map[string]string{
		"one byte over, across the parts":  filledRequest(t, "", atBound+1),
		"one part alone over the bound":    filledRequest(t, "", int(MaxMetadataBytes)+1),
		"white space inside a part counts": strings.Replace(filledRequest(t, "", atBound), `"policy_decisions":[`, `"policy_decisions": [`, 1),
	} {
		_, err := DecodeRequest(strings.NewReader(body))
		if err == nil || *err != want {
			t.Fatalf("%s: %+v, want %+v", name, err, want)
		}
	}
}

// The bound holds for a part sent twice: the earlier one is measured too, so
// a long part cannot hide behind a short one of the same name.
func TestDecodeRequestMeasuresAPartSentTwice(t *testing.T) {
	long := `{"policy_decisions":[` + strings.Repeat(`{},`, int(MaxMetadataBytes)/3) + `{}]}`
	_, err := DecodeRequest(strings.NewReader(`{"publication":` + long + `,"publication":{}}`))
	if err == nil || err.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("a long part sent before a short one: %+v, want 413", err)
	}
}

// DecodeRequest answers a body that passes its bound with RequestTooLarge,
// whether the bound falls inside the document or after it.
func TestDecodeRequestRefusesABodyPastItsBound(t *testing.T) {
	body := validRequest("")
	for _, limit := range []int64{int64(len(body) / 2), int64(len(body)) - 1, int64(len(body)) + 1} {
		recorder := new(discardWriter)
		request, _ := http.NewRequest(http.MethodPost, "/", strings.NewReader(body+"   "))
		request.ContentLength = -1
		bounded, err := httpx.LimitBody(recorder, request, limit)
		if err != nil {
			t.Fatal(err)
		}
		_, decodeErr := DecodeRequest(bounded)
		if decodeErr == nil || *decodeErr != *RequestTooLarge() {
			t.Fatalf("limit %d of a %d-byte body: %+v, want RequestTooLarge", limit, len(body)+3, decodeErr)
		}
	}
}

// discardWriter is the least http.ResponseWriter that http.MaxBytesReader
// needs.
type discardWriter struct{ header http.Header }

func (w *discardWriter) Header() http.Header {
	if w.header == nil {
		w.header = http.Header{}
	}
	return w.header
}
func (w *discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *discardWriter) WriteHeader(int)             {}
