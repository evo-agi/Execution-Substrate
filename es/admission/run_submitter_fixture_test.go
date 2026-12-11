package admission

import (
	"net/http"
	"regexp"
	"sync/atomic"
	"testing"
)

// testOtherCaller is an allowed ES caller that submitted none of the
// fixtures' runs.
const testOtherCaller = "spiffe://execution.internal/user/other"

// testRunSubmitter is the run submitter of the lifecycle test fixtures: the
// caller testCallerContext carries, testGrantCaller.
var testRunSubmitter = runSubmitter{principal: testGrantCaller}

// testSubmitterJobMeta is the job meta through which a fake Nomad job names
// testGrantCaller as its run submitter, as buildNomadJobSpec writes it.
const testSubmitterJobMeta = `"Meta":{"` + runSubmitterMetaKey + `":"` + testGrantCaller + `"}`

// submitterJobNomad returns a Nomad client that answers only job lookups
// of ES runs, each with a dead job that names submitter as its run
// submitter (no submitter meta when submitter is ""), and fails the test on
// any other request. It counts the lookups in lookups.
func submitterJobNomad(t *testing.T, submitter string, lookups *atomic.Int32) *nomadClient {
	t.Helper()
	meta := `"Meta":{}`
	if submitter != "" {
		meta = `"Meta":{"` + runSubmitterMetaKey + `":"` + submitter + `"}`
	}
	jobPath := regexp.MustCompile(`^/v1/job/(exec-run-[0-9a-f]{16})$`)
	return newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		match := jobPath.FindStringSubmatch(r.URL.Path)
		if r.Method != http.MethodGet || match == nil {
			t.Errorf("unexpected Nomad request %s %q", r.Method, r.URL.Path)
			http.Error(w, "unexpected", http.StatusInternalServerError)
			return
		}
		lookups.Add(1)
		_, _ = w.Write([]byte(`{"ID":"` + match[1] + `","Status":"dead",` + meta + `}`))
	}))
}

// withSubmitterJob gives service a Nomad that answers only job lookups, each
// naming testGrantCaller as the run's submitter, so a test of an invalid
// retained pair sees the answer the run's submitter gets. It returns the
// lookup count.
func withSubmitterJob(t *testing.T, service *Service) *atomic.Int32 {
	t.Helper()
	var lookups atomic.Int32
	service.nomadClient = submitterJobNomad(t, testGrantCaller, &lookups)
	return &lookups
}

// assertSubmitHasNoCaller fails the test unless err is Submit's refusal of a
// context that carries no usable caller, so no run submitter.
func assertSubmitHasNoCaller(t *testing.T, err *Error) {
	t.Helper()
	if err == nil || err.Status != http.StatusInternalServerError || err.Code != codeSubmissionFailed ||
		err.Message != "execution submission has no authenticated caller" {
		t.Fatalf("error = %+v, want 500 %s: execution submission has no authenticated caller", err, codeSubmissionFailed)
	}
}

// testRunSubmitterDigestOf is the record digest of principal as a run
// submitter.
func testRunSubmitterDigestOf(principal string) []byte {
	digest := runSubmitter{principal: principal}.digest()
	return digest[:]
}
