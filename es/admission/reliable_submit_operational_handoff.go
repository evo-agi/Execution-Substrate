package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"golang.org/x/sys/unix"

	"execution-substrate/es/admission/internal/admissionstate"
	"execution-substrate/es/admission/internal/grantcaller"
	"execution-substrate/es/admission/internal/reliablesubmit"
	"execution-substrate/internal/callerauth"
)

func (s *Service) composeOperationalOriginal(ctx context.Context, delivery privateReplayDelivery, keys operationalOriginalKeys,
	realm operationalRealm) (verifiedOperationalOriginal, error) {
	resolved, resolveErr := s.resolveExecutionForSubmit(ctx, delivery.request)
	if resolveErr != nil || !validateOperationalPlan(delivery, resolved, realm) {
		return verifiedOperationalOriginal{}, errPrivateReplayUnavailable
	}
	assessment, err := buildReliableSubmitAdmissionBinding(resolved, delivery.family, keys.key)
	if err != nil {
		return verifiedOperationalOriginal{}, errPrivateReplayUnavailable
	}
	// The encoder refuses a resolution that carries no evidence record.
	wire, err := encodeOperationalOriginal(delivery, resolved, assessment, keys, realm)
	if err != nil {
		return verifiedOperationalOriginal{}, err
	}
	return verifiedOperationalOriginal{delivery: delivery, resolved: resolved, assessment: assessment, wire: wire}, nil
}

type operationalResultKind uint8

const (
	operationalUnavailable operationalResultKind = iota
	operationalUnauthorized
	operationalConflict
	operationalPending
	operationalAmbiguous
	operationalAccepted
	// operationalNotAccepted: Nomad refused the registration with 401 or 403
	// and the refusal record is stored.
	operationalNotAccepted
	// operationalExpired: the claim is expired; expired carries its class.
	operationalExpired
)

type operationalHandoffResult struct {
	privateExecutionValue
	kind      operationalResultKind
	run       string
	receipt   reliablesubmit.ReceiptRef
	reason    reliablesubmit.OperationalReason
	operation reliablesubmit.OperationalOperation
	write     reliablesubmit.OperationalDisposition
	expired   reliablesubmit.OperationalExpiredClass
}

func operationalExpiredResult(class reliablesubmit.OperationalExpiredClass) operationalHandoffResult {
	return operationalHandoffResult{kind: operationalExpired, expired: class}
}

func operationalFailure(reason reliablesubmit.OperationalReason) operationalHandoffResult {
	return operationalHandoffResult{kind: operationalUnavailable, reason: reason}
}

func operationalFailureAt(ctx context.Context, reason reliablesubmit.OperationalReason) operationalHandoffResult {
	if ctx.Err() != nil {
		reason = reliablesubmit.OperationalCanceled
	}
	return operationalFailure(reason)
}

func (r operationalHandoffResult) withWrite(op reliablesubmit.OperationalOperation, write reliablesubmit.OperationalDisposition) operationalHandoffResult {
	r.operation, r.write = op, write
	return r
}

func (r operationalHandoffResult) withhold(reason reliablesubmit.OperationalReason) operationalHandoffResult {
	r.kind, r.run, r.receipt, r.reason = operationalUnavailable, "", reliablesubmit.ReceiptRef{}, reason
	return r
}

// withholdAt is withhold for a step that an ended context makes fail. The
// store refuses every read and binding of a borrow whose context has ended,
// so such a failure reports the cancellation and not the step's own reason.
func (r operationalHandoffResult) withholdAt(ctx context.Context, reason reliablesubmit.OperationalReason) operationalHandoffResult {
	if ctx.Err() != nil {
		reason = reliablesubmit.OperationalCanceled
	}
	return r.withhold(reason)
}

// Tests can order real collaborators and model the observed cleanup result.
// A nil hook is the ordinary path; none can grant authority.
type operationalHandoffProofHooks struct {
	beforeEstablish   func()
	afterEstablish    func()
	beforePrestage    func()
	beforeStageCreate func()
	beforeMaterialize func()
	beforeStamp       func()
	beforeMarker      func()
	afterStageClose   func(error) error
	beforeConsume     func(*liveSender, *handoffOwner)
	beforeEntrySample func()
	beforeReceipt     func()
	beforeObservation func()
}

type operationalDomain struct {
	privateExecutionValue
	self     *operationalDomain
	custody  *reliablesubmit.OperationalCustody
	provider *operationalProvider
	stage    *qualifiedDirectory
	realm    operationalRealm
	keys     operationalOriginalKeys
	caller   spiffeid.ID
	// callerFact is the run submitter of the jobs expiry projects
	// (operationalJobOf), made once by newOperationalDomain from caller. A
	// delivery does not use it: operatePrivateHandoff makes each delivery's
	// caller fact from the peer it authenticated, which it first requires to
	// be caller.
	callerFact syntheticCallerFact
	proof      *operationalHandoffProofHooks
}

// errOperationalDomainCaller: a domain's caller has no grant caller: the
// caller is not an identity callerauth accepts as a caller, so its domain
// could deliver nothing and expire nothing.
var errOperationalDomainCaller = errors.New("operational domain caller has no grant caller")

func newOperationalDomain(c *reliablesubmit.OperationalCustody, p *operationalProvider, keys operationalOriginalKeys, caller spiffeid.ID) (*operationalDomain, error) {
	if c == nil || p == nil || caller.String() == "" || !keys.key.validated {
		return nil, errPrivateReplayUnavailable
	}
	// A caller that callerauth would not accept, such as one of another
	// trust domain or a workload identity, has no grant caller: its domain
	// could deliver nothing and expire nothing, so it is refused here with
	// an error that names the caller and the kind of identity it needs.
	callerFact, err := newSyntheticCallerFact(caller.String())
	if err != nil || callerFact.grant.Principal() == "" {
		return nil, fmt.Errorf("%w: caller %q needs a canonical SPIFFE ID in trust domain %s with a path "+
			"whose first segment is not workload, in any letter case",
			errOperationalDomainCaller, caller.String(), callerauth.TrustDomain)
	}
	stage, err := openQualifiedDirectoryExact(p.realm.staging)
	if err != nil {
		return nil, errPrivateReplayUnavailable
	}
	if err := qualifyOperationalStageParent(stage, stage.identity, p.realm.owner); err != nil {
		_ = stage.close()
		return nil, errPrivateReplayUnavailable
	}
	d := &operationalDomain{custody: c, provider: p, stage: stage, realm: p.realm, keys: keys, caller: caller, callerFact: callerFact}
	d.self = d
	return d, nil
}

func (d *operationalDomain) eligible() bool {
	if d == nil || d.self != d || d.provider == nil || d.realm != d.provider.realm || d.stage == nil {
		return false
	}
	return qualifyOperationalStageParent(d.stage, d.stage.identity, d.realm.owner) == nil
}

func (d *operationalDomain) close() error {
	if d == nil || d.self != d || d.stage == nil {
		return errPrivateReplayUnavailable
	}
	return d.stage.close()
}

func (s *Service) handoffOperational(ctx context.Context, d *operationalDomain, peer spiffeid.ID, raw []byte) operationalHandoffResult {
	return s.operatePrivateHandoff(ctx, d, peer, raw, false)
}

func (s *Service) recoverOperational(ctx context.Context, d *operationalDomain, peer spiffeid.ID, raw []byte) operationalHandoffResult {
	return s.operatePrivateHandoff(ctx, d, peer, raw, true)
}

func (s *Service) operatePrivateHandoff(ctx context.Context, d *operationalDomain, peer spiffeid.ID, raw []byte, recovery bool) operationalHandoffResult {
	if d == nil || d.self != d || peer.String() == "" || peer != d.caller {
		return operationalHandoffResult{kind: operationalUnauthorized}
	}
	parserCaller, err := newSyntheticCallerFact(peer.String())
	if err != nil {
		return operationalHandoffResult{kind: operationalUnauthorized}
	}
	delivery, err := parsePrivateReplayDelivery(raw, parserCaller)
	if err != nil {
		return operationalFailure(reliablesubmit.OperationalMalformed)
	}
	canonical, err := privateIncomingIntent(delivery)
	if err != nil {
		return operationalFailure(reliablesubmit.OperationalMalformed)
	}
	ctx, cancel := context.WithCancel(withDeliveryCaller(ctx, parserCaller))
	defer cancel()
	outcome := operationalFailure(reliablesubmit.OperationalUnavailable)
	// At most one confirmation with EGS per invocation, and only on a path
	// that is about to attempt a retained first effect.
	confirmed := false
	confirm := func() {
		if !confirmed {
			confirmed = true
			s.confirmOperationalAdmission(ctx)
		}
	}
	withOriginal := func(read reliablesubmit.OperationalOriginalRead, advance, observe bool) reliablesubmit.OperationalCheck {
		var original verifiedOperationalOriginal
		return d.custody.WithOperationalOriginal(ctx, delivery.refs.claimID, d.keys.storage, canonical, read,
			func(view *reliablesubmit.OperationalOriginalView) (reliablesubmit.OperationalOriginalMatch, error) {
				var match reliablesubmit.OperationalOriginalMatch
				var err error
				original, match, err = d.verifyStoredOperationalOriginal(view)
				return match, err
			}, func(access *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection) {
				outcome = s.advanceOperational(ctx, d, access, p, original, advance, observe, confirm)
			})
	}
	existing := withOriginal(reliablesubmit.OperationalRetainedRead, !recovery, true)
	switch existing.Disposition() {
	case reliablesubmit.OperationalCurrent:
		return outcome
	case reliablesubmit.OperationalExpired:
		return operationalExpiredResult(existing.ExpiredClass())
	case reliablesubmit.OperationalConflict:
		return operationalHandoffResult{kind: operationalConflict, reason: existing.Reason()}
	case reliablesubmit.OperationalAbsent:
		if recovery {
			return operationalFailure(reliablesubmit.OperationalUnavailable)
		}
	default:
		return operationalFailure(existing.Reason())
	}
	if !d.eligible() {
		return operationalFailureAt(ctx, reliablesubmit.OperationalIntegrity)
	}
	confirm()
	if _, ok := s.currentOperationalAdmission(d.realm); !ok {
		return operationalFailureAt(ctx, reliablesubmit.OperationalUnavailable)
	}
	if d.proof != nil && d.proof.beforeEstablish != nil {
		d.proof.beforeEstablish()
	}
	original, err := s.composeOperationalOriginal(ctx, delivery, d.keys, d.realm)
	if err != nil {
		return operationalFailureAt(ctx, reliablesubmit.OperationalUnavailable)
	}
	// The job is first projected for real after the run is assigned. A request
	// whose job could not be sent then would hold its claim slot and its
	// reservation for good, so it is refused here, before anything is stored.
	if !d.provider.fits(original.resolved, grantcaller.From(ctx)) {
		return operationalFailure(reliablesubmit.OperationalMalformed)
	}
	view, ok := s.currentOperationalAdmission(d.realm)
	if !ok {
		return operationalFailureAt(ctx, reliablesubmit.OperationalUnavailable)
	}
	// The store compares this token with the admission row inside the
	// establishment turn; a fenced process stores no claim.
	first := d.custody.EstablishOperational(ctx, delivery.refs.claimID, original.assessment.boundPlan, d.keys.storage, original.wire, view.Token())
	if d.proof != nil && d.proof.afterEstablish != nil {
		d.proof.afterEstablish()
	}
	switch first.Disposition() {
	case reliablesubmit.OperationalOccupied:
		winner := withOriginal(reliablesubmit.OperationalRetainedRead, false, false)
		switch winner.Disposition() {
		case reliablesubmit.OperationalCurrent:
			if outcome.reason == reliablesubmit.OperationalReasonNone {
				outcome.reason = first.Reason()
			}
		case reliablesubmit.OperationalConflict:
			outcome = operationalHandoffResult{kind: operationalConflict, reason: winner.Reason()}
		case reliablesubmit.OperationalExpired:
			outcome = operationalExpiredResult(winner.ExpiredClass())
		default:
			outcome = operationalFailure(winner.Reason())
		}
		return outcome.withWrite(reliablesubmit.OperationalEstablish, first.Disposition())
	case reliablesubmit.OperationalApplied, reliablesubmit.OperationalOwnCommitConfirmed:
		released := withOriginal(reliablesubmit.OperationalEstablishmentRead, first.Disposition() == reliablesubmit.OperationalApplied, false)
		if released.Disposition() != reliablesubmit.OperationalCurrent {
			disposition := reliablesubmit.OperationalAppliedReleaseFailed
			if first.Disposition() == reliablesubmit.OperationalOwnCommitConfirmed {
				disposition = reliablesubmit.OperationalUnknown
			}
			return operationalFailureAt(ctx, released.Reason()).withWrite(reliablesubmit.OperationalEstablish, disposition)
		}
		if outcome.operation == 0 {
			return outcome.withWrite(reliablesubmit.OperationalEstablish, first.Disposition())
		}
		return outcome
	default:
		return operationalFailure(first.Reason()).withWrite(reliablesubmit.OperationalEstablish, first.Disposition())
	}
}

// verifyStoredOperationalOriginal authenticates the original a claim's
// custody object holds, under this domain's keys and realm, and names the
// match the store compares with the claim's row.
func (d *operationalDomain) verifyStoredOperationalOriginal(view *reliablesubmit.OperationalOriginalView) (verifiedOperationalOriginal,
	reliablesubmit.OperationalOriginalMatch, error) {
	fields, err := view.Fields()
	if err != nil || len(fields) != 11 {
		return verifiedOperationalOriginal{}, reliablesubmit.OperationalOriginalMatch{}, errPrivateReplayUnavailable
	}
	e := privateReplayEncoder{}
	body := encodeProgressOriginalObject(&e, fields)
	if e.err != nil {
		return verifiedOperationalOriginal{}, reliablesubmit.OperationalOriginalMatch{}, errPrivateReplayUnavailable
	}
	wire := binary.BigEndian.AppendUint16([]byte("ESRSPAY3"), 3)
	wire = binary.BigEndian.AppendUint32(wire, uint32(len(body)))
	original, err := verifyOperationalOriginal(append(wire, body...), d.keys, d.realm)
	if err != nil {
		return verifiedOperationalOriginal{}, reliablesubmit.OperationalOriginalMatch{}, err
	}
	match, err := reliablesubmit.MatchOperationalOriginal(original.delivery.refs.claimID, original.assessment.boundPlan, original.wire)
	return original, match, err
}

// operationalJobOf is the job a claim's stored original projects under the
// run and job ID its row assigned. Its run submitter is the domain's caller
// fact, made from the caller the domain is bound to: a domain hands off only
// that caller's deliveries (operatePrivateHandoff), so every claim it holds
// was delivered under a fact made from the same URI. A claim another caller
// delivered projects another job, and its receipt or refusal record does not
// verify.
func (d *operationalDomain) operationalJobOf(original verifiedOperationalOriginal, p reliablesubmit.OperationalProjection) (operationalJob, bool) {
	runID, jobID, ok := p.Locator()
	if !ok {
		return operationalJob{}, false
	}
	run := newResolvedRunProjection(original.resolved.plan, original.resolved.host, d.callerFact.grant, executionLocator{RunID: runID, jobID: jobID})
	job, err := d.provider.project(run, jobID)
	return job, err == nil
}

// operationalRefusalVerifies checks a refused claim's record against the
// exact registration request its marker sends for job.
func (d *operationalDomain) operationalRefusalVerifies(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, job operationalJob) bool {
	_, _, _, marker, _ := p.Bindings()
	body, err := job.request(job.carrierForMarker(d.keys.key.bytes, p, marker))
	return err == nil && a.VerifyOperationalRefusal(p, job.project, job.locator, sha256.Sum256(body))
}

// expireOperational expires, in one store turn, at most limit claims of this
// domain last written before cutoff (reliablesubmit ExpireOperational). The
// receipt or refusal record of each candidate is verified first, against the
// job its stored original projects, as a delivery verifies it before
// answering. A claim that does not verify is skipped: it is never expired,
// keeps answering an integrity failure, and the claims behind it still
// expire. Each skipped claim is logged on its own line, and a call that
// skips any claim logs their number, so the operator sees it. Nothing calls
// it yet: running expiry, with the health signal for skipped claims, is the
// second part of the retention change.
func (d *operationalDomain) expireOperational(ctx context.Context, cutoff time.Time, limit int) (int, reliablesubmit.OperationalExpirySkips, reliablesubmit.OperationalCheck) {
	expired, skips, check := d.custody.ExpireOperational(ctx, cutoff, limit, d.keys.storage,
		func(view *reliablesubmit.OperationalOriginalView) (reliablesubmit.OperationalOriginalMatch,
			func(*reliablesubmit.OperationalAccess, reliablesubmit.OperationalProjection) bool, error) {
			original, match, err := d.verifyStoredOperationalOriginal(view)
			if err != nil {
				return reliablesubmit.OperationalOriginalMatch{}, nil, err
			}
			return match, func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection) bool {
				job, ok := d.operationalJobOf(original, p)
				switch {
				case !ok:
					return false
				case p.Refused():
					return d.operationalRefusalVerifies(a, p, job)
				default:
					return p.Receipt().Valid() && a.VerifyOperationalReceipt(p, job.project, job.locator)
				}
			}, nil
		})
	for _, skipped := range skips.Claims() {
		log.Printf("es reliable submit expiry skipped claim_rowid=%d run_id=%s: its record could not be verified; the claim stays active",
			skipped.Rowid(), skipped.Run())
	}
	if total := skips.Total(); total > 0 {
		log.Printf("es reliable submit expiry left %d claims active that it cannot verify (%d under keys it cannot use)",
			total, skips.Unverifiable())
	}
	return expired, skips, check
}

func operationalReadProjection(p reliablesubmit.OperationalProjection) operationalHandoffResult {
	if class := p.ExpiredClass(); class != reliablesubmit.OperationalNotExpired {
		return operationalExpiredResult(class)
	}
	if p.Refused() {
		// The refusal is answered only after its record is verified
		// (advanceOperational); unverified, it discloses nothing.
		return operationalFailure(reliablesubmit.OperationalIntegrity)
	}
	run, _, _ := p.Locator()
	_, _, _, marker, _ := p.Bindings()
	if marker != [32]byte{} {
		return operationalHandoffResult{kind: operationalAmbiguous, run: run}
	}
	return operationalHandoffResult{kind: operationalPending, run: run}
}

func (s *Service) advanceOperational(ctx context.Context, d *operationalDomain, a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection,
	original verifiedOperationalOriginal, advance, observe bool, confirm func()) (out operationalHandoffResult) {
	out = operationalReadProjection(p)
	qualificationReason := reliablesubmit.OperationalReasonNone
	// qualify is what every first-effect cut asks. stored is the admission
	// token the store read for that cut. The fence comes first: a process
	// whose view does not carry the stored token judges nothing. The match it
	// returns carries the token of the same view that judged the claim.
	qualify := func(stored reliablesubmit.OperationalAdmissionToken) (reliablesubmit.OperationalOriginalMatch, error) {
		view, ok := s.currentOperationalAdmission(d.realm)
		if !ok || view.Token() != stored {
			qualificationReason = reliablesubmit.OperationalUnavailable
			return reliablesubmit.OperationalOriginalMatch{}, errPrivateReplayUnavailable
		}
		qualificationReason = s.qualifyOperationalRetained(ctx, original, d.realm)
		if qualificationReason != reliablesubmit.OperationalReasonNone {
			return reliablesubmit.OperationalOriginalMatch{}, errPrivateReplayUnavailable
		}
		if !d.eligible() || !validateOperationalPlan(original.delivery, original.resolved, d.realm) {
			qualificationReason = reliablesubmit.OperationalIntegrity
			return reliablesubmit.OperationalOriginalMatch{}, errPrivateReplayUnavailable
		}
		if current, still := s.currentOperationalAdmission(d.realm); !still || current != view {
			qualificationReason = reliablesubmit.OperationalUnavailable
			return reliablesubmit.OperationalOriginalMatch{}, errPrivateReplayUnavailable
		}
		return reliablesubmit.MatchAdmittedOperationalOriginal(original.delivery.refs.claimID, original.assessment.boundPlan,
			original.wire, view.Token())
	}
	// precheck refuses before a writer turn is requested. It confirms with
	// EGS first, then asks the same question as the cut with the admission
	// row read outside a turn. It grants nothing: the cut asks again.
	precheck := func() bool {
		confirm()
		stored, ok := a.AdmissionHint(ctx)
		if !ok {
			// The hint refuses an ended context: the row was not read, so
			// nothing was judged and the cancellation is the answer.
			qualificationReason = reliablesubmit.OperationalUnavailable
			if ctx.Err() != nil {
				qualificationReason = reliablesubmit.OperationalCanceled
			}
			return false
		}
		_, err := qualify(stored)
		return err == nil
	}
	refused := func(result operationalHandoffResult) operationalHandoffResult {
		if qualificationReason != reliablesubmit.OperationalReasonNone {
			return result.withhold(qualificationReason)
		}
		return result
	}
	if p.Revision() == 1 {
		if !advance {
			return out
		}
		if !precheck() {
			return refused(out.withhold(reliablesubmit.OperationalIntegrity))
		}
		m, err := reliablesubmit.NewOperationalMutation()
		if err != nil {
			return out
		}
		command, err := reliablesubmit.NewAssignOperationalRun()
		if err != nil {
			return out
		}
		status, current := a.Apply(ctx, p, m, command, qualify)
		if status != reliablesubmit.OperationalApplied {
			return refused(stoppedOperational(ctx, reliablesubmit.OperationalAssign, status, current))
		}
		p = current
		out = operationalReadProjection(p).withWrite(reliablesubmit.OperationalAssign, status)
	}
	runID, jobID, ok := p.Locator()
	if !ok {
		return out
	}
	run := newResolvedRunProjection(original.resolved.plan, original.resolved.host, grantcaller.From(ctx), executionLocator{RunID: runID, jobID: jobID})
	job, err := d.provider.project(run, jobID)
	if err != nil {
		return out.withhold(reliablesubmit.OperationalIntegrity)
	}
	if p.Refused() {
		if d.operationalRefusalVerifies(a, p, job) {
			return operationalHandoffResult{kind: operationalNotAccepted, reason: reliablesubmit.OperationalRegistrationRefused}
		}
		return operationalFailureAt(ctx, reliablesubmit.OperationalIntegrity)
	}
	if p.Receipt().Valid() {
		if d.proof != nil && d.proof.beforeReceipt != nil {
			d.proof.beforeReceipt()
		}
		if a.VerifyOperationalReceipt(p, job.project, job.locator) {
			return operationalHandoffResult{kind: operationalAccepted, run: runID, receipt: p.Receipt()}
		}
		return operationalFailureAt(ctx, reliablesubmit.OperationalIntegrity)
	}
	originalRef, intent, stamp, marker, _ := p.Bindings()
	wantIntent := append([]byte("ESOHINT1"), originalRef[:]...)
	wantIntent = operationalFrame(wantIntent, []byte(runID))
	intentRef := sha256.Sum256(append(wantIntent, job.locator[:]...))
	if p.Revision() >= 3 && intent != intentRef {
		return operationalFailure(reliablesubmit.OperationalIntegrity)
	}
	if marker != [32]byte{} {
		if observe {
			return d.reconcileOperational(ctx, a, p, job, operationalAck{})
		}
		return out
	}
	if !advance {
		return out
	}
	if !precheck() {
		return refused(out.withhold(reliablesubmit.OperationalIntegrity))
	}
	if p.Revision() == 2 {
		m, err := reliablesubmit.NewOperationalMutation()
		if err != nil {
			return out.withhold(reliablesubmit.OperationalIntegrity)
		}
		command, err := a.BindOperationalIntent(p, job.locator)
		if err != nil {
			return out.withholdAt(ctx, reliablesubmit.OperationalIntegrity)
		}
		status, current := a.Apply(ctx, p, m, command, qualify)
		if status != reliablesubmit.OperationalApplied {
			return refused(stoppedOperational(ctx, reliablesubmit.OperationalIntent, status, current))
		}
		p = current
		out = operationalReadProjection(p).withWrite(reliablesubmit.OperationalIntent, status)
	}
	// Nobody but the holder of the stage lock applies a marker. So a stage that
	// a stopped attempt left is locked first and the row is read after that: a
	// row without a marker then stays without one for as long as this attempt
	// writes in the stage.
	held, err := d.takeOverOperationalStage(runID)
	defer func() {
		if held == nil {
			return
		}
		err := held.close()
		if d.proof != nil && d.proof.afterStageClose != nil {
			err = d.proof.afterStageClose(err)
		}
		if err != nil {
			out = out.withhold(reliablesubmit.OperationalClosed)
		}
	}()
	if errors.Is(err, errOperationalStageOccupied) {
		out.reason = reliablesubmit.OperationalOccupiedReason
		return out
	}
	if err != nil {
		return out.withhold(reliablesubmit.OperationalIntegrity)
	}
	if d.proof != nil && d.proof.beforePrestage != nil {
		d.proof.beforePrestage()
	}
	prestage := a.Prestage(ctx, p, qualify)
	if prestage.Disposition() != reliablesubmit.OperationalNoChange ||
		prestage.Reason() != reliablesubmit.OperationalReasonNone {
		reason := prestage.Reason()
		if reason == reliablesubmit.OperationalReasonNone {
			reason = reliablesubmit.OperationalIntegrity
		}
		return refused(out.withhold(reason))
	}
	if held == nil {
		if d.proof != nil && d.proof.beforeStageCreate != nil {
			d.proof.beforeStageCreate()
		}
		held, err = d.claimOperationalStage(runID, newKeyedRunRoot)
		if errors.Is(err, errOperationalStageOccupied) {
			out.reason = reliablesubmit.OperationalOccupiedReason
			return out
		}
		if err != nil {
			return out.withhold(reliablesubmit.OperationalIntegrity)
		}
	}
	if d.proof != nil && d.proof.beforeMaterialize != nil {
		d.proof.beforeMaterialize()
	}
	if _, failure := materializeExecutionInputs(ctx, held, run, original.resolved.material); failure != nil {
		return out.withhold(reliablesubmit.OperationalIntegrity)
	}
	if d.proof != nil && d.proof.beforeStamp != nil {
		d.proof.beforeStamp()
	}
	first, err := measureOperationalStage(held, original.resolved.material, originalRef, runID, intentRef, job.project, true)
	if err != nil {
		return out.withhold(reliablesubmit.OperationalIntegrity)
	}
	stage, err := a.BindOperationalStage(p, job.project, job.locator, first, func() ([]byte, error) {
		return measureOperationalStage(held, original.resolved.material, originalRef, runID, intentRef, job.project, false)
	})
	if err != nil {
		return out.withholdAt(ctx, reliablesubmit.OperationalIntegrity)
	}
	// A stopped attempt may have stamped the row already. BindOperationalStage
	// then found the same stage ref in it, and only the marker is left.
	if stamp == [32]byte{} {
		move, err := reliablesubmit.NewOperationalMutation()
		if err != nil {
			return out.withhold(reliablesubmit.OperationalIntegrity)
		}
		status, current := a.Apply(ctx, p, move, stage, qualify)
		if status != reliablesubmit.OperationalApplied {
			return refused(stoppedOperational(ctx, reliablesubmit.OperationalStamp, status, current))
		}
		p = current
		out = operationalReadProjection(p).withWrite(reliablesubmit.OperationalStamp, status)
	}
	if d.proof != nil && d.proof.beforeMarker != nil {
		d.proof.beforeMarker()
	}
	move, err := reliablesubmit.NewOperationalMutation()
	if err != nil {
		return out.withhold(reliablesubmit.OperationalIntegrity)
	}
	candidate, err := a.BindOperationalMarker(p, move, stage)
	if err != nil {
		return out.withholdAt(ctx, reliablesubmit.OperationalIntegrity)
	}
	_, _, stamp, _, _ = p.Bindings()
	marker = candidate.Ref()
	body, err := job.request(job.carrierForMarker(d.keys.key.bytes, p, marker))
	if err != nil {
		return out.withhold(reliablesubmit.OperationalIntegrity)
	}
	binding := operationalDispatchBinding{original: originalRef, run: runID, stamp: stamp, marker: marker,
		project: job.project, locator: job.locator, request: sha256.Sum256(body)}
	admission, ok := s.currentOperationalAdmission(d.realm)
	if !ok {
		return out.withhold(reliablesubmit.OperationalUnavailable)
	}
	owner := &handoffOwner{domain: d, service: s, admission: admission, stage: held, proof: stage, context: ctx, binding: binding, open: true}
	var ack operationalAck
	status, current := a.ApplyFirstMarker(ctx, p, move, candidate, qualify, func(applied reliablesubmit.OperationalProjection) {
		actualOriginal, _, stageRef, actual, _ := applied.Bindings()
		actualRun, actualJob, ok := applied.Locator()
		if !ok || actualOriginal != binding.original || actualRun != binding.run || actualJob != job.name || stageRef != binding.stamp || actual != binding.marker {
			return
		}
		sender := &liveSender{owner: owner, issuer: d, prepared: bytes.Clone(body), binding: binding}
		sender.self = sender
		defer owner.close()
		if d.proof != nil && d.proof.beforeConsume != nil {
			d.proof.beforeConsume(sender, owner)
		}
		ack = sender.consume(owner)
	})
	owner.close()
	if status != reliablesubmit.OperationalMarkerDirect {
		return refused(stoppedOperational(ctx, reliablesubmit.OperationalMark, status, current))
	}
	result := d.reconcileOperational(ctx, a, current, job, ack)
	if result.operation == 0 {
		return result.withWrite(reliablesubmit.OperationalMark, status)
	}
	return result
}

func stoppedOperational(ctx context.Context, op reliablesubmit.OperationalOperation, status reliablesubmit.OperationalDisposition,
	current reliablesubmit.OperationalProjection) operationalHandoffResult {
	var out operationalHandoffResult
	switch status {
	case reliablesubmit.OperationalOwnCommitConfirmed, reliablesubmit.OperationalStale, reliablesubmit.OperationalExactReplay,
		reliablesubmit.OperationalDefinitelyNotApplied:
		out = operationalFailureAt(ctx, reliablesubmit.OperationalUnavailable)
		if current.Revision() != 0 {
			out = operationalReadProjection(current)
		}
		if status == reliablesubmit.OperationalStale {
			out.reason = reliablesubmit.OperationalStaleReason
		}
	case reliablesubmit.OperationalConflict:
		out = operationalHandoffResult{kind: operationalConflict, reason: reliablesubmit.OperationalIntentConflict}
	case reliablesubmit.OperationalRefused, reliablesubmit.OperationalAppliedReleaseFailed:
		out = operationalFailureAt(ctx, reliablesubmit.OperationalIntegrity)
	default:
		out = operationalFailureAt(ctx, reliablesubmit.OperationalUnavailable)
	}
	return out.withWrite(op, status)
}

func (d *operationalDomain) reconcileOperational(ctx context.Context, a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection,
	job operationalJob, ack operationalAck) operationalHandoffResult {
	out := operationalReadProjection(p)
	if ack.nomadRefusal != 0 && ctx.Err() == nil {
		return d.recordOperationalRefusal(ctx, a, p, job, ack)
	}
	if ack.collision || ack.refused || ctx.Err() != nil {
		if ack.refused && ack.reason == reliablesubmit.OperationalUnavailable {
			return out.withhold(reliablesubmit.OperationalUnavailable)
		}
		out.reason = ack.reason
		if ctx.Err() != nil {
			out.reason = reliablesubmit.OperationalCanceled
		}
		return out
	}
	result, reason := d.provider.observe(ctx, job, p, d.keys.key.bytes, ack)
	if reason != reliablesubmit.OperationalReasonNone {
		out.reason = reason
		if ack.reason != reliablesubmit.OperationalReasonNone {
			out.reason = ack.reason
		}
		return out
	}
	if d.proof != nil && d.proof.beforeObservation != nil {
		d.proof.beforeObservation()
	}
	proof, err := result.bindOperationalObservation(d.provider, a, p, job, d.keys.key.bytes)
	if err != nil {
		// The marker is durable. As at the entry of this function, a
		// cancellation alone keeps the stored run.
		if ctx.Err() != nil {
			out.reason = reliablesubmit.OperationalCanceled
			return out
		}
		return out.withhold(reliablesubmit.OperationalIntegrity)
	}
	m, err := reliablesubmit.NewOperationalMutation()
	if err != nil {
		return out.withhold(reliablesubmit.OperationalIntegrity)
	}
	status, next := a.Apply(ctx, p, m, proof, nil)
	switch status {
	case reliablesubmit.OperationalApplied, reliablesubmit.OperationalOwnCommitConfirmed,
		reliablesubmit.OperationalStale, reliablesubmit.OperationalExactReplay:
		// As for the refusal record below, a race ends in an answer read
		// from the row the write found: an expiry that won it answers its
		// class (red-team C, RT112-2).
		switch {
		case a.VerifyOperationalReceipt(next, job.project, job.locator):
			run, _, _ := next.Locator()
			return (operationalHandoffResult{kind: operationalAccepted, run: run, receipt: next.Receipt()}).withWrite(reliablesubmit.OperationalAccept, status)
		case next.ExpiredClass() != reliablesubmit.OperationalNotExpired:
			return operationalExpiredResult(next.ExpiredClass()).withWrite(reliablesubmit.OperationalAccept, status)
		}
		return operationalFailureAt(ctx, reliablesubmit.OperationalIntegrity).withWrite(reliablesubmit.OperationalAccept, status)
	}
	return stoppedOperational(ctx, reliablesubmit.OperationalAccept, status, next)
}

// recordOperationalRefusal stores the refusal record (operation 9) for the one
// registration of this marker that Nomad answered 401 or 403. It reads
// nothing from Nomad and never sends the registration again. Any outcome
// other than a stored record keeps the marker and its ambiguity.
func (d *operationalDomain) recordOperationalRefusal(ctx context.Context, a *reliablesubmit.OperationalAccess,
	p reliablesubmit.OperationalProjection, job operationalJob, ack operationalAck) operationalHandoffResult {
	out := operationalReadProjection(p)
	out.reason = reliablesubmit.OperationalRegistrationRefused
	record, err := a.BindOperationalRefusal(p, job.project, job.locator, ack.request, ack.nomadRefusal)
	if err != nil {
		if ctx.Err() != nil {
			out.reason = reliablesubmit.OperationalCanceled
		}
		return out
	}
	m, err := reliablesubmit.NewOperationalMutation()
	if err != nil {
		return out
	}
	status, next := a.Apply(ctx, p, m, record, nil)
	switch status {
	case reliablesubmit.OperationalApplied, reliablesubmit.OperationalOwnCommitConfirmed,
		reliablesubmit.OperationalStale, reliablesubmit.OperationalExactReplay:
		switch {
		case next.Refused() && a.VerifyOperationalRefusal(next, job.project, job.locator, ack.request):
			return (operationalHandoffResult{kind: operationalNotAccepted, reason: reliablesubmit.OperationalRegistrationRefused}).withWrite(reliablesubmit.OperationalRefuse, status)
		case next.ExpiredClass() != reliablesubmit.OperationalNotExpired:
			return operationalExpiredResult(next.ExpiredClass()).withWrite(reliablesubmit.OperationalRefuse, status)
		}
		return operationalFailureAt(ctx, reliablesubmit.OperationalIntegrity).withWrite(reliablesubmit.OperationalRefuse, status)
	}
	return stoppedOperational(ctx, reliablesubmit.OperationalRefuse, status, next)
}

// errOperationalStageOccupied: another live attempt at the same run holds the
// stage.
var errOperationalStageOccupied = errors.New("operational stage occupied")

// takeOverOperationalStage locks the stage that a stopped attempt at run left.
// It returns nil when there is none.
func (d *operationalDomain) takeOverOperationalStage(run string) (*stagingCustody, error) {
	var existing unix.Stat_t
	if err := unix.Fstatat(d.stage.fd, run, &existing, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return nil, nil
	} else if err != nil {
		return nil, errPrivateReplayUnavailable
	}
	return d.claimOperationalStage(run, stoppedKeyedRunRoot)
}

func (d *operationalDomain) claimOperationalStage(run string, claim runRootClaim) (*stagingCustody, error) {
	if !d.eligible() || !validCustodyComponent(run) {
		return nil, errPrivateReplayUnavailable
	}
	parent, err := openQualifiedDirectoryExact(d.stage.path)
	if err != nil {
		return nil, errPrivateReplayUnavailable
	}
	if err := qualifyOperationalStageParent(parent, d.stage.identity, d.realm.owner); err != nil {
		_ = parent.close()
		return nil, errPrivateReplayUnavailable
	}
	stage, err := claimRunRoot(parent, run, d.realm.owner, claim)
	if errors.Is(err, unix.EEXIST) || errors.Is(err, runRootBusyError{}) {
		return nil, errOperationalStageOccupied
	}
	return stage, err
}

type operationalDispatchBinding struct {
	original, stamp, marker, project, locator, request [32]byte
	run                                                string
}

type handoffOwner struct {
	privateExecutionValue
	mu        sync.Mutex
	domain    *operationalDomain
	service   *Service
	admission admissionstate.View
	stage     *stagingCustody
	proof     *reliablesubmit.OperationalStageProof
	context   context.Context
	binding   operationalDispatchBinding
	open      bool
}

func (o *handoffOwner) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.open = false
}

type liveSender struct {
	privateExecutionValue
	self     *liveSender
	owner    *handoffOwner
	issuer   *operationalDomain
	prepared []byte
	binding  operationalDispatchBinding
}

func (s *liveSender) consume(owner *handoffOwner) operationalAck {
	if s == nil || s.self != s || owner == nil || s.owner != owner || s.issuer != owner.domain {
		return operationalAck{refused: true, reason: reliablesubmit.OperationalClosed}
	}
	prepared, err := s.issuer.provider.prepareRegister(owner.context, s.prepared)
	if err == nil {
		defer prepared.cancel()
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if !owner.open {
		return operationalAck{refused: true, reason: reliablesubmit.OperationalClosed}
	}
	owner.open = false
	if err != nil || owner.stage == nil || !owner.domain.eligible() ||
		!owner.domain.keys.key.validated ||
		s.binding != owner.binding || owner.stage.runID != s.binding.run ||
		s.binding.original == [32]byte{} || s.binding.stamp == [32]byte{} || s.binding.marker == [32]byte{} ||
		s.binding.project == [32]byte{} || s.binding.locator == [32]byte{} || len(s.prepared) == 0 ||
		sha256.Sum256(s.prepared) != s.binding.request || !owner.proof.Requalify() {
		return operationalAck{refused: true, reason: reliablesubmit.OperationalIntegrity}
	}
	if proof := owner.domain.proof; proof != nil && proof.beforeEntrySample != nil {
		proof.beforeEntrySample()
	}
	current, admitted := owner.service.currentOperationalAdmission(owner.domain.realm)
	if !admitted || current != owner.admission {
		return operationalAck{refused: true, reason: reliablesubmit.OperationalUnavailable}
	}
	if err := prepared.request.Context().Err(); err != nil {
		return operationalAck{refused: true, reason: operationalExchangeFailure(err)}
	}
	ack := s.issuer.provider.register(prepared)
	if ack.nomadRefusal != 0 {
		ack.request = s.binding.request
	}
	return ack
}
