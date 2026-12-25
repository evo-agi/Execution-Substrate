package admission

import (
	"context"
	"net/http"
	"os"
	"sync/atomic"
	"testing"

	egscontract "execution-substrate/egs/contract"
)

const submitOutOfTimeMessage = "ES ran out of time before it sent the run to Nomad, so no run was started: " +
	"submit again, with fewer files in the mounts if this repeats"

// assertSubmitStartedNothing holds what every Submit that ends early has in
// common: no result, no job at Nomad and no run root.
func assertSubmitStartedNothing(t *testing.T, f *trustRecheckFixture, result SubmitResult) {
	t.Helper()
	if result != (SubmitResult{}) || f.nomad.count() != 0 {
		t.Fatalf("result=%+v jobs at Nomad=%d", result, f.nomad.count())
	}
	entries, err := os.ReadDir(f.stagingRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("the ended Submit claimed a staging root: %v", entries)
	}
}

// The time limit of a Submit cuts off the request that ES is waiting for. The
// refusal of that step stays the answer, whatever its status: advice about files
// in the mounts would send the caller the wrong way.
func TestSubmitOutOfTimeKeepsTheRefusalOfTheStepItCutOff(t *testing.T) {
	for _, step := range []struct {
		name, path, code, message string
		status                    int
		client                    func(*trustRecheckFixture) *http.Client
	}{
		{
			name: "EGS", path: egscontract.NoncedTrustModelPath, status: http.StatusServiceUnavailable,
			code: "trust_model_unavailable", message: "trust model is unavailable",
			client: func(f *trustRecheckFixture) *http.Client { return f.service.egsClient.client },
		},
		{
			name: "ARS", status: http.StatusServiceUnavailable, // the path is the artifact's own, set below
			code: "artifact_evidence_unavailable", message: "artifact discovery read failed",
			client: func(f *trustRecheckFixture) *http.Client { return f.service.arsClient.client },
		},
		{
			name: "ARS, the payload for the admission policy", status: http.StatusForbidden, // set below
			code: codeAdmissionPolicyInputUnavailable, message: admissionPolicyInputUnavailableMessage,
			client: func(f *trustRecheckFixture) *http.Client { return f.service.arsClient.client },
		},
		{
			name: "Nomad's access control", path: "/v1/acl/token/self", status: http.StatusServiceUnavailable,
			code: codeExecutionRuntimeUnavailable, message: "execution runtime is unavailable",
			client: func(f *trustRecheckFixture) *http.Client { return f.service.nomadClient.client },
		},
	} {
		t.Run(step.name, func(t *testing.T) {
			f := newTrustRecheckFixture(t)
			path := step.path
			switch step.name {
			case "ARS":
				path = "/v1/artifacts/" + f.artifact.discovery.Artifact.ArtifactDigest + "/discovery"
			case "ARS, the payload for the admission policy":
				// The fixture's own policy reads no payload. This is ES's default one.
				f.service.admissionPolicyEvaluator = nil
				path = "/v1/blobs/" + f.artifact.discovery.Payload.Digest + ":bytes"
			}
			ctx, end := context.WithCancelCause(testCallerContext())
			defer end(nil)
			var reached atomic.Bool
			client := step.client(f)
			client.Transport = &requestEndingRoundTripper{next: client.Transport, path: path, from: 1, start: func() {
				reached.Store(true)
				end(context.DeadlineExceeded)
			}}
			result, err := f.service.Submit(ctx, f.request)
			assertAdmissionError(t, err, step.status, step.code)
			if err.Message != step.message {
				t.Fatalf("message %q, want %q", err.Message, step.message)
			}
			if !reached.Load() || context.Cause(ctx) != context.DeadlineExceeded {
				t.Fatalf("reached=%t cause=%v", reached.Load(), context.Cause(ctx))
			}
			assertSubmitStartedNothing(t, f, result)
		})
	}
}

// A step that still succeeds when the time is up has no refusal to keep.
func TestSubmitOutOfTimeAfterAStepThatSucceeded(t *testing.T) {
	for _, step := range []struct {
		name, path string
		client     func(*trustRecheckFixture) *http.Client
	}{
		{"resolve", egscontract.NoncedTrustModelPath, func(f *trustRecheckFixture) *http.Client { return f.service.egsClient.client }},
		{"access control", "/v1/acl/policy/anonymous", func(f *trustRecheckFixture) *http.Client { return f.service.nomadClient.client }},
	} {
		t.Run(step.name, func(t *testing.T) {
			f := newTrustRecheckFixture(t)
			ctx, end := context.WithCancelCause(testCallerContext())
			defer end(nil)
			client := step.client(f)
			next := client.Transport
			client.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
				response, err := next.RoundTrip(request)
				if request.URL.Path == step.path {
					end(context.DeadlineExceeded)
				}
				return response, err
			})
			result, err := f.service.Submit(ctx, f.request)
			assertSubmitEndedError(t, err, submitOutOfTimeMessage)
			assertSubmitStartedNothing(t, f, result)
		})
	}
}

// A Submit whose time is up before it begins, for example because its body
// came too late, asks no service and blames none.
func TestSubmitOutOfTimeBeforeItBeginsAsksNoService(t *testing.T) {
	f := newTrustRecheckFixture(t)
	ctx, end := context.WithCancelCause(testCallerContext())
	end(context.DeadlineExceeded)
	var requests atomic.Int32
	for _, client := range []*http.Client{f.service.egsClient.client, f.service.arsClient.client, f.service.nomadClient.client} {
		next := client.Transport
		client.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
			requests.Add(1)
			return next.RoundTrip(request)
		})
	}
	result, err := f.service.Submit(ctx, f.request)
	assertSubmitEndedError(t, err, submitOutOfTimeMessage)
	if requests.Load() != 0 {
		t.Fatalf("ES sent %d requests for a Submit whose time was up", requests.Load())
	}
	assertSubmitStartedNothing(t, f, result)
}
