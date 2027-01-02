package admission

import (
	"context"
	"crypto/sha256"
	"log"
	"net/http"
	"regexp"
	"strings"

	"execution-substrate/es/admission/internal/grantcaller"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
	"execution-substrate/es/ownerpolicy"
	"execution-substrate/internal/observability"
)

// OperationPrepare and OperationSubmit are the two requests that ES decides
// an admission on, as the record of admission decisions names them.
const (
	OperationPrepare = controlstate.DecisionPrepare
	OperationSubmit  = controlstate.DecisionSubmit
)

// The stages an entry of the record names: where ES stopped
// (.docs/execution_lifecycle/contracts.md, section 5C).
const (
	stageRequest       = "request"
	stageRuntime       = "runtime"
	stageTrustModel    = "trust_model"
	stageArtifact      = "artifact"
	stageWorkloadVault = "workload_vault"
	stageNetworkGrant  = "network_grant"
	stageOwnerPolicy   = "owner_policy"
	stagePayload       = "payload"
	stageExecution     = "execution"
	stageMounts        = "mounts"
	stageNomadAccess   = "nomad_access"
	stageStaging       = "staging"
	stageTrustRecheck  = "trust_recheck"
	stageNomadRegister = "nomad_register"
)

const (
	codeDecisionRecordUnavailable    = "decision_record_unavailable"
	decisionRecordUnavailableMessage = "ES could not record its decision, so it admitted nothing: send the request again, and tell the operator if this repeats"
	// decisionRoomWarning is the room left in the record below which ES says
	// in its log, every decisionRoomStep entries, how much there is.
	decisionRoomWarning = controlstate.MaxDecisions / 10
	decisionRoomStep    = 1000
	// callerRoomWarning is the same for the room of one caller.
	callerRoomWarning = controlstate.MaxDecisionsPerCaller / 10
)

// recordedArtifactTypePattern is what an entry holds as the type of an
// artifact. The publisher chose the type, and nothing before ES bounds it. With
// this bound no request makes an entry longer than the record takes, and no
// character of the type needs an escape in JSON.
var recordedArtifactTypePattern = regexp.MustCompile(`^[A-Za-z0-9._+/-]{1,128}$`)

type (
	decisionContextKey    struct{}
	requestBodyContextKey struct{}
)

// WithRequestBody returns ctx carrying the digest of body, the exact bytes of
// the request, for the record of admission decisions.
func WithRequestBody(ctx context.Context, body []byte) context.Context {
	return context.WithValue(ctx, requestBodyContextKey{}, sha256.Sum256(body))
}

// decision is what ES has established about one :prepare or :submit while it
// judges it. Prepare and Submit begin one, hand it down in the context, and
// close it with their answer. Its methods do nothing on nil, which is what a
// context without one gives: the private reliable-submit paths and tests
// that make a Service without NewService.
type decision struct {
	privateExecutionValue
	record controlstate.DecisionRecord
	// runs is the port to the run records of a :submit, when the Service has
	// one, and handoffs stores how the handoff of that run went.
	runs     controlstate.RunRecords
	handoffs *runHandoffs
	// known holds everything but the outcome, the stage and the answer.
	known controlstate.Decision
	// judging is the mount that ES judges now, or nil while it judges the
	// artifact to run.
	judging *controlstate.DecisionMount
	stage   string
	// unrecorded says that the admit could not be written, so the answer
	// already says so and there is nothing further to record.
	unrecorded bool
	// unconfirmed says that Nomad did not confirm the job.
	unconfirmed bool
}

// beginDecision starts the decision on one request and returns the context
// that hands it down.
func (s *Service) beginDecision(ctx context.Context, operation string) (context.Context, *decision) {
	if s.decisions == nil {
		return ctx, nil
	}
	d := &decision{record: s.decisions, runs: s.runs, handoffs: &s.handoffs, stage: stageRequest, known: controlstate.Decision{
		Operation: operation,
		Caller:    grantcaller.From(ctx).Principal(),
		Config:    s.decisionConfig,
		Release:   s.decisionRelease,
	}}
	if body, ok := ctx.Value(requestBodyContextKey{}).([sha256.Size]byte); ok {
		d.known.Request.Digest = controlstate.DigestText(body)
	}
	if trace, ok := observability.TraceContextFromContext(ctx); ok {
		d.known.Request.TraceID = trace.TraceID
	}
	return context.WithValue(ctx, decisionContextKey{}, d), d
}

func decisionFrom(ctx context.Context) *decision {
	d, _ := ctx.Value(decisionContextKey{}).(*decision)
	return d
}

// at names the stage that ES enters.
func (d *decision) at(stage string) {
	if d != nil {
		d.stage = stage
	}
}

// artifact names the artifact that the request asks to run, once its digest
// has the form of one. That form allows nothing beside the digest, so no other
// text of the caller gets into the record with it.
func (d *decision) artifact(digest string) {
	if d != nil {
		d.known.Artifact = &controlstate.DecisionArtifact{Digest: digest}
	}
}

// mounts names every mount of the request, also those that ES never comes to
// judge. The request has been checked against the artifact's evidence by then:
// each digest has the form of one and each target path is one that the evidence
// declares, so neither is free text of the caller.
func (d *decision) mounts(mounts []RuntimeMount) {
	if d == nil {
		return
	}
	for _, mount := range mounts {
		d.known.Mounts = append(d.known.Mounts, controlstate.DecisionMount{
			DecisionArtifact: controlstate.DecisionArtifact{Digest: mount.Source.ArtifactDigest},
			TargetPath:       mount.TargetPath,
		})
	}
}

// judgeMount says that ES now judges the artifact of the mount with this place
// in the request.
func (d *decision) judgeMount(index int) {
	if d != nil {
		d.judging = &d.known.Mounts[index]
	}
}

// judged is the artifact that ES judges now.
func (d *decision) judged() *controlstate.DecisionArtifact {
	if d.judging != nil {
		return &d.judging.DecisionArtifact
	}
	return d.known.Artifact
}

// evidenceRead names the evidence that ES read for the artifact it judges.
func (d *decision) evidenceRead(digest string) {
	if d == nil {
		return
	}
	if judged := d.judged(); judged != nil {
		judged.EvidenceDigest = digest
	}
}

// evidenceVerified records what the evidence says about the artifact ES
// judges, once ES has verified the evidence's signature. A type that does not
// fit recordedArtifactTypePattern is left out: the entry names the evidence,
// which holds it.
func (d *decision) evidenceVerified(artifactType string, facts workloadGrantEvidenceFacts, networkAccess bool) {
	if d == nil {
		return
	}
	if judged := d.judged(); judged != nil {
		if recordedArtifactTypePattern.MatchString(artifactType) {
			judged.Type = artifactType
		}
		judged.Publisher = facts.publisherPrincipal
		judged.SignerKeyID = facts.signerKeyID
		judged.NetworkAccess = networkAccess
	}
}

// profile names the runtime profile the run gets, and its limits.
func (d *decision) profile(name string, limits runLimits) {
	if d != nil {
		d.known.RuntimeProfile = name
		d.known.Limits = &controlstate.DecisionLimits{CPUMHz: limits.cpu, MemoryMB: limits.memoryMB, TimeoutSeconds: limits.timeoutSeconds}
	}
}

// lane names the egress lane the run gets, or none for a run without a network.
func (d *decision) lane(name string) {
	if d != nil {
		d.known.EgressLane = name
	}
}

// askOwner names the revision of the owner's policy that ES asks about the run.
func (d *decision) askOwner(policy *ownerpolicy.Policy) {
	if d == nil {
		return
	}
	d.stage = stageOwnerPolicy
	if policy != nil {
		d.known.Policy = &controlstate.DecisionPolicy{Revision: policy.Revision, Digest: controlstate.DigestText(policy.Digest)}
	}
}

// permitted names the rules that permitted effect, and for a mount the digest
// of the mounted artifact. askOwner has named the policy before: without one
// nothing is permitted.
func (d *decision) permitted(effect, mount string, rules []string) {
	if d == nil {
		return
	}
	permit := controlstate.DecisionPermit{Effect: effect, Mount: mount, Rules: rules}
	if more := len(rules) - controlstate.MaxDecisionRules; more > 0 {
		permit.Rules, permit.MoreRules = rules[:controlstate.MaxDecisionRules], more
	}
	d.known.Policy.Permits = append(d.known.Policy.Permits, permit)
}

// askTrust says that ES asks EGS for its trust model. After the admit it is
// the last check before the run's job is registered. The entry names no trust
// until ES accepts the answer, so that a refusal never names an older one.
func (d *decision) askTrust() {
	if d == nil {
		return
	}
	d.known.Trust = nil
	d.stage = stageTrustModel
	if d.known.Run != nil {
		d.stage = stageTrustRecheck
	}
}

// trusted names the trust model that ES accepted.
func (d *decision) trusted(sequence int64, lists [sha256.Size]byte) {
	if d != nil {
		d.known.Trust = &controlstate.DecisionTrust{Sequence: sequence, ListsDigest: controlstate.DigestText(lists)}
	}
}

// admit records the admit, of run when the request is a :submit. ES acts on
// the admit only when it returns nil: no record, no admission.
func (d *decision) admit(ctx context.Context, run executionLocator) *Error {
	if d == nil {
		return nil
	}
	entry := d.known
	entry.Outcome = controlstate.DecisionAdmit
	if run.RunID != "" {
		entry.Run = &controlstate.DecisionRun{ID: run.RunID}
	}
	if !d.writeAdmit(ctx, entry, run) {
		d.unrecorded = true
		return decisionRecordUnavailableError()
	}
	d.known.Run = entry.Run
	d.stage = stageStaging
	return nil
}

// notConfirmed says that Nomad did not confirm the job of an admitted run, so
// ES cannot say whether it runs.
func (d *decision) notConfirmed() {
	if d != nil {
		d.stage = stageNomadRegister
		d.unconfirmed = true
	}
}

// close records the refusal that ES is about to answer with. When it cannot,
// the answer becomes the refusal that says so, unless the record already
// holds the run's admit: then the refusal says more about the run and stays.
func (d *decision) close(ctx context.Context, refusal **Error) {
	if d == nil || *refusal == nil || d.unrecorded {
		return
	}
	entry := d.known
	entry.Outcome = controlstate.DecisionRefuse
	if d.unconfirmed {
		entry.Outcome = controlstate.DecisionUnknown
	}
	entry.Stage = d.stage
	entry.Answer = &controlstate.DecisionAnswer{Status: (*refusal).Status, Code: (*refusal).Code, Message: (*refusal).recordedMessage()}
	if !d.write(ctx, entry) && entry.Run == nil {
		*refusal = decisionRecordUnavailableError()
	}
}

// write adds entry to the record and says in the log which entry it is: a log
// kept elsewhere can then show that the record was changed or cut later. A
// caller that has left does not stop it.
func (d *decision) write(ctx context.Context, entry controlstate.Decision) bool {
	stored, room, err := d.record.AppendDecision(context.WithoutCancel(ctx), entry)
	if err != nil {
		logDecisionWriteFailure(entry, err)
		return false
	}
	logDecisionEntry(entry, stored, room)
	return true
}

func logDecisionWriteFailure(entry controlstate.Decision, err error) {
	log.Printf("es decision: ES could not record a decision (%s, %s, trace %s): %v",
		entry.Operation, entry.Outcome, entry.Request.TraceID, err)
}

func logDecisionEntry(entry controlstate.Decision, stored controlstate.StoredDecision, room controlstate.DecisionRoom) {
	log.Printf("es decision: entry %d, %s: %s, %s, trace %s",
		stored.Sequence, controlstate.DigestText(stored.Hash), entry.Operation, entry.Outcome, entry.Request.TraceID)
	if room.Record < decisionRoomWarning && room.Record%decisionRoomStep == 0 {
		log.Printf("es decision: the record has room for %d more entries, and without room ES admits nothing: "+
			"copy the oldest entries elsewhere and remove them with es decisions trim "+
			"(.docs/system_overview/configuration.md, \"state\")", max(room.Record, 0))
	}
	if room.Caller < callerRoomWarning && room.Caller%decisionRoomStep == 0 {
		log.Printf("es decision: the record has room for %d more entries of the caller %s, and without room ES refuses that caller: "+
			"check why it sends so many requests, and trim the record with es decisions trim "+
			"(.docs/system_overview/configuration.md, \"state\")", max(room.Caller, 0), entry.Caller)
	}
}

// checkDecisionRecord says why the record takes no entry, or nil when it knows
// of no reason. A caller that has left does not change the answer.
func (s *Service) checkDecisionRecord(ctx context.Context) error {
	if s.decisions == nil {
		return nil
	}
	return s.decisions.CheckDecisionRecord(context.WithoutCancel(ctx))
}

// RefuseRequest records a refusal of a :prepare or :submit whose body ES could
// not read as a request, and returns the refusal to answer with.
func (s *Service) RefuseRequest(ctx context.Context, operation string, refusal *Error) *Error {
	ctx, d := s.beginDecision(ctx, operation)
	d.close(ctx, &refusal)
	return refusal
}

func decisionRecordUnavailableError() *Error {
	return &Error{
		Status:  http.StatusServiceUnavailable,
		Code:    codeDecisionRecordUnavailable,
		Message: decisionRecordUnavailableMessage,
	}
}

// decisionConfigOf names the es.json that cfg was loaded from. A Config made
// without a file, as tests make them, has none.
func decisionConfigOf(cfg esconfig.Config) *controlstate.DecisionConfig {
	digest, ok := cfg.DocumentDigest()
	if !ok {
		return nil
	}
	return &controlstate.DecisionConfig{Digest: controlstate.DigestText(digest)}
}

// decisionReleaseOf reads the git revision and the executable's digest from
// what operationalReleaseOf names the build with. A build without a release
// has neither.
func decisionReleaseOf(release string) *controlstate.DecisionRelease {
	var named controlstate.DecisionRelease
	for line := range strings.Lines(release) {
		line = strings.TrimSuffix(line, "\n")
		if revision, ok := strings.CutPrefix(line, "build\tvcs.revision="); ok {
			named.Revision = revision
		}
		if executable, ok := strings.CutPrefix(line, "exe\t"); ok {
			named.Executable = executable
		}
	}
	if named.Revision == "" || named.Executable == "" {
		return nil
	}
	return &named
}
