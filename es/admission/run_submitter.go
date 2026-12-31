package admission

import (
	"context"
	"crypto/sha256"
	"net/http"

	"execution-substrate/es/admission/internal/grantcaller"
)

// runSubmitterMetaKey is the Nomad job meta key under which ES records a
// run's submitter: the canonical SPIFFE ID of the caller that submitted it
// (.docs/execution_lifecycle/contracts.md, section 4, run submitter). Only
// ES's Nomad token, and the host's root-only management token, may write
// jobs in ES's namespace, so the value Nomad returns is the one ES wrote.
const runSubmitterMetaKey = "execution_substrate.run_submitter"

// runSubmitter is the caller a lifecycle request comes from, compared with
// the submitter a run records when no run record decides (run_record_access.go).
// Its principal is the grant caller's canonical SPIFFE ID: the caller the ES
// API authenticated on the request's connection, or a private delivery's
// bound caller. The zero runSubmitter, a request without a caller, submitted
// no run.
type runSubmitter struct {
	principal string
}

// runSubmitterFrom returns the caller ctx carries as a lifecycle requester.
func runSubmitterFrom(ctx context.Context) runSubmitter {
	return runSubmitter{principal: grantcaller.From(ctx).Principal()}
}

// submitted reports whether s is the submitter job records. The comparison
// is byte for byte: ES writes the canonical form and nothing else.
func (s runSubmitter) submitted(job nomadJobSummary) bool {
	recorded, ok := job.Meta[runSubmitterMetaKey]
	return s.principal != "" && ok && recorded == s.principal
}

// digest is what the retained-result record binds: the SHA-256 of the
// submitter's canonical SPIFFE ID. The zero runSubmitter has no digest;
// callers check s.principal first.
func (s runSubmitter) digest() [sha256.Size]byte {
	return sha256.Sum256([]byte(s.principal))
}

// runSubmitterError returns nil when the caller in ctx submitted job, and
// otherwise executionNotFoundError: a caller that is not a run's submitter
// gets exactly the answer for a run that does not exist. A run record that
// names the caller decides first, and a run record of another submitter or a
// request without a caller is refused after the lookup; then this comparison
// does not run.
func runSubmitterError(ctx context.Context, job nomadJobSummary) *Error {
	if runSubmitterFrom(ctx).submitted(job) {
		return nil
	}
	return executionNotFoundError()
}

// executionNotFoundError is the one answer for a run_id that names no run
// Nomad holds and for a run the caller did not submit.
func executionNotFoundError() *Error {
	return &Error{
		Status:  http.StatusNotFound,
		Code:    codeExecutionNotFound,
		Message: "execution was not found",
	}
}
