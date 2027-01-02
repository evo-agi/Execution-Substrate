package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	egscontract "execution-substrate/egs/contract"
	"execution-substrate/es/admission/internal/admissionstate"
	"execution-substrate/es/admission/internal/grantcaller"
	"execution-substrate/es/admission/internal/reliablesubmit"
	"execution-substrate/es/ownerpolicy"
	"execution-substrate/internal/contracts/evidence"
)

// The evidence cap is the store's: custody and admission refuse the same size.
const maxOperationalEvidenceBytes = reliablesubmit.OperationalEvidenceLimit

var errOperationalAdmissionCommission = errors.New("private operational admission unavailable")

// The view, the withdrawal and supersession latches and the confirmation time
// live in the package admissionstate. This package holds only the handle
// Service.operational and reaches the state through its methods.

// Nil in production. Tests may see each run that the owner's rules are asked
// about and the answer. skew adds elapsed time to the confirmation deadline;
// it cannot remove any. stricter is asked after the rules of the view and only
// when they permit: it can refuse a claim, and it cannot allow what they
// refuse.
type operationalAdmissionProofHooks struct {
	asked     func(ownerpolicy.Run)
	evaluated func(bool)
	skew      func() time.Duration
	stricter  func() bool
}

// operationalProofOf returns the proof hooks a view was installed with.
func operationalProofOf(view admissionstate.View) *operationalAdmissionProofHooks {
	hooks, _ := view.Proof().(*operationalAdmissionProofHooks)
	return hooks
}

// operationalReleaseOf names an ES build in the admission digest
// (CP-RELEASE): the text form of the build information Go records in the
// binary, followed by the SHA-256 of the executable this process runs. The
// build information carries the Go version, the main package and module, the
// dependencies and the build settings with the git revision, but only what Go
// reports: Go reads vcs.modified from git status, which does not show ignored,
// excluded, assume-unchanged or skip-worktree files, and Go does not record
// -overlay, -toolexec, or -ldflags under -trimpath. Nor does it show a
// dependency edited in the module cache, or code that a -toolexec build left
// in the build cache for later builds, and Go stamps a tree inside a
// git-ignored folder of another checkout, a git worktree there with an
// uncommitted edit included, with that checkout's revision. The executable's
// hash is what tells two such builds apart. A build has a release only when
// its build information names a git revision Go saw as clean (vcs=git, a 40-
// or 64-character lowercase hexadecimal vcs.revision that is not all zero,
// vcs.modified=false, each setting present once) and its executable could be
// read. Any other build, a test binary included, gets "", and its admission
// content has no digest. It reads the executable only for a build whose build
// information passes, so a test binary does not hash itself.
func operationalReleaseOf(readBuildInfo func() (*debug.BuildInfo, bool), executableSHA256 func() (string, error)) string {
	info, ok := readBuildInfo()
	if !ok || info == nil {
		return ""
	}
	settings := make(map[string]string, len(info.Settings))
	for _, setting := range info.Settings {
		if _, repeated := settings[setting.Key]; repeated {
			return ""
		}
		settings[setting.Key] = setting.Value
	}
	revision := settings["vcs.revision"]
	if settings["vcs"] != "git" || settings["vcs.modified"] != "false" ||
		(len(revision) != 40 && len(revision) != 64) || strings.Trim(revision, "0") == "" || !lowerHex(revision) {
		return ""
	}
	executable, err := executableSHA256()
	if err != nil || len(executable) != 2*sha256.Size || !lowerHex(executable) {
		return ""
	}
	return info.String() + "exe\tsha256:" + executable + "\n"
}

// lowerHex reports whether s is made of lowercase hexadecimal digits only.
func lowerHex(s string) bool {
	for _, ch := range s {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

// runningExecutableSHA256 returns the SHA-256, in lowercase hexadecimal, of
// the executable this process runs, read through /proc/self/exe. On Linux
// that is the file the process was started from, even after another file is
// renamed over its path or the file is removed. Its bytes are the ones the
// process started from only if nothing changed them since: Linux refuses to
// open a running executable for writing, but below an overlay mount, such as a
// container's root file system, a write to its file in the overlay's lower or
// upper directory goes through and is in the hash.
// Where there is no /proc/self/exe, macOS included, it returns an error, and
// the build has no release.
func runningExecutableSHA256() (string, error) {
	return sha256OfFile("/proc/self/exe")
}

// sha256OfFile returns the SHA-256, in lowercase hexadecimal, of the file at
// path. An error from opening or from reading is returned with no hash.
func sha256OfFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// operationalAdmissionContent copies what this Service would enforce: the
// newest trust lists it accepted, the verifier, the owner's policy and the
// release of its build. A build without a release has no admission content, so it
// asks EGS nothing. The copy carries no sequence yet;
// sequencedOperationalAdmission adds it. The caller holds Service.mu.
func (s *Service) operationalAdmissionContent() (admissionstate.Content, bool) {
	release := s.operationalRelease
	if release == "" {
		return admissionstate.Content{}, false
	}
	if !s.trustModelVerified || s.trustModelOwner != s || s.trustModel == nil || s.provenanceVerifier == nil ||
		s.trustModel.Validate() != nil {
		return admissionstate.Content{}, false
	}
	trustBytes, err := json.Marshal(s.trustModel)
	if err != nil || int64(len(trustBytes)) > maxDependencyJSONResponseBytes {
		return admissionstate.Content{}, false
	}
	configured := s.provenanceVerifier
	if configured.algorithm != "ed25519" || strings.TrimSpace(configured.keyID) == "" ||
		len(configured.publicKey) != ed25519.PublicKeySize {
		return admissionstate.Content{}, false
	}
	if s.ownerPolicy == nil {
		return admissionstate.Content{}, false
	}
	// The view enforces the normalized lists, and the digest is taken over
	// exactly these values. Normalized returns newly allocated lists, and the
	// state copies the content again when it installs it, so the view shares
	// no backing array with the Service's own trust model.
	return admissionstate.Content{
		Trust: s.trustModel.Normalized(),
		Verifier: admissionstate.Verifier{
			Algorithm: configured.algorithm,
			KeyID:     configured.keyID,
			PublicKey: append([]byte(nil), configured.publicKey...),
		},
		OwnerPolicy: bytes.Clone(s.ownerPolicy.Document),
		Release:     release,
	}, true
}

// sequencedOperationalAdmission names the content under the sequence of a
// verified v2 trust model whose lists are the content's own, so one process
// enforces one trust on the ordinary and the private path. It returns the
// content with that sequence, its admission digest and its trust floor.
func sequencedOperationalAdmission(content admissionstate.Content, served egscontract.RuntimeTrustPolicy,
	sequence int64) (admissionstate.Content, [32]byte, reliablesubmit.OperationalTrustFloor, bool) {
	held, heldErr := content.Trust.CanonicalBytes()
	fetched, fetchedErr := served.CanonicalBytes()
	if heldErr != nil || fetchedErr != nil || !bytes.Equal(held, fetched) {
		return admissionstate.Content{}, [32]byte{}, reliablesubmit.OperationalTrustFloor{}, false
	}
	content.Sequence = sequence
	digest, ok := admissionstate.Digest(content)
	if !ok {
		return admissionstate.Content{}, [32]byte{}, reliablesubmit.OperationalTrustFloor{}, false
	}
	floor, ok := admissionstate.FloorOf(content)
	if !ok {
		return admissionstate.Content{}, [32]byte{}, reliablesubmit.OperationalTrustFloor{}, false
	}
	return content, digest, floor, true
}

// installOperationalAdmission is the one place a view is created. It copies
// the Service's content under Service.mu, then fetches a v2 trust model from
// EGS holding no lock, and takes its sequence only when its lists equal the
// copied ones. The store write runs without Service.mu and stores the digest
// with the content's trust floor; the view is installed only after that
// transaction has ended, with the token the store returned for exactly the
// content this Service copied. The state refuses a token that does not name
// this realm and this content, and a second view. Service.mu is held across
// the install, before the state's own lock, and the install is refused when
// a trust load or an admission that accepted newer trust replaced the copied
// trust model in the meantime. It must not be called inside a writer turn.
func (s *Service) installOperationalAdmission(ctx context.Context, d *operationalDomain,
	write func(digest [32]byte, floor reliablesubmit.OperationalTrustFloor) (reliablesubmit.OperationalAdmissionToken, error)) error {
	if s == nil || d == nil || d.self != d || d.custody == nil || write == nil ||
		d.realm.installation == [32]byte{} || d.realm.epoch == 0 || ctx.Err() != nil {
		return errOperationalAdmissionCommission
	}
	s.mu.RLock()
	sampled := s.trustModel
	installable := s.operational.Installable(s)
	content, ok := s.operationalAdmissionContent()
	s.mu.RUnlock()
	if !installable || !ok {
		return errOperationalAdmissionCommission
	}
	served, sequence, err := s.fetchVerifiedNoncedTrustModel(ctx)
	if err != nil {
		return errOperationalAdmissionCommission
	}
	// The answer passes the trust floor first, which stores a higher
	// sequence before the row below can name it.
	s.mu.Lock()
	floorErr := s.holdTrustFloorOf(ctx, served, sequence)
	s.mu.Unlock()
	if floorErr != nil {
		return errOperationalAdmissionCommission
	}
	content, digest, floor, ok := sequencedOperationalAdmission(content, served, sequence)
	if !ok {
		return errOperationalAdmissionCommission
	}
	token, err := write(digest, floor)
	if err != nil || !token.Names(d.realm.installation, d.realm.epoch, digest) {
		return errOperationalAdmissionCommission
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A trust load or an admission that accepted newer trust while the store
	// wrote leaves the row in place and this Service without a view: it stays
	// closed.
	if s.trustModel != sampled || s.trustModelOwner != s || !s.trustModelVerified {
		return errOperationalAdmissionCommission
	}
	hooks := s.operationalProof
	var skew func() time.Duration
	if hooks != nil {
		skew = func() time.Duration {
			if hooks.skew == nil {
				return 0
			}
			return hooks.skew()
		}
	}
	if !s.operational.Install(s, d.realm.installation, d.realm.epoch, token, content, hooks, skew) {
		return errOperationalAdmissionCommission
	}
	return nil
}

// commissionOperationalAdmission is private and has no production caller. It
// creates generation 1 on an empty domain, or joins the stored generation
// when the domain already holds exactly this Service's content.
func (s *Service) commissionOperationalAdmission(ctx context.Context, d *operationalDomain) error {
	return s.installOperationalAdmission(ctx, d, func(digest [32]byte, floor reliablesubmit.OperationalTrustFloor) (reliablesubmit.OperationalAdmissionToken, error) {
		return d.custody.CommissionOperationalAdmission(ctx, d.realm.installation, d.realm.epoch, digest, floor)
	})
}

// advanceOperationalAdmission is private and has no production caller. A
// fresh Service whose content differs from the stored row replaces it at the
// next generation; every process holding the old token is fenced at its next
// first-effect write. The store refuses content whose trust is older than
// the row's floor. A Service that already holds a view cannot advance.
func (s *Service) advanceOperationalAdmission(ctx context.Context, d *operationalDomain, expectedGeneration uint64) error {
	return s.installOperationalAdmission(ctx, d, func(digest [32]byte, floor reliablesubmit.OperationalTrustFloor) (reliablesubmit.OperationalAdmissionToken, error) {
		return d.custody.AdvanceOperationalAdmission(ctx, d.realm.installation, d.realm.epoch, digest, floor, expectedGeneration)
	})
}

// withdrawOperationalEffects is private and has no production caller. It
// stops this process first and the domain second, and reports true only when
// the durable withdrawal is confirmed. After a false result this process
// stays stopped and the call may be repeated. No lock is held across the
// store write, and it must not be called inside a writer turn.
func (s *Service) withdrawOperationalEffects(ctx context.Context, d *operationalDomain) bool {
	if s == nil || d == nil || d.self != d || d.custody == nil {
		return false
	}
	token, ok := s.operational.Withdraw(s, d.realm.installation, d.realm.epoch)
	if !ok {
		return false
	}
	return d.custody.WithdrawOperationalAdmission(ctx, token) == nil
}

// confirmOperationalAdmission asks EGS for a v2 trust model with a new nonce
// and compares its trust and sequence, through the admission digest, with
// the content this process holds. Equal content records the time sampled
// before the request was sent. Different content, the same lists under
// another sequence included, latches supersession for the life of the
// process. A failed request, a replayed answer among them, changes nothing,
// so the deadline keeps running. It performs
// network I/O and is called outside every writer turn, Service.mu, the lock
// of the admission state and the owner mutex. At the two pre-checks the
// caller holds the custody read lock of the borrow across it.
func (s *Service) confirmOperationalAdmission(ctx context.Context) {
	if s == nil {
		return
	}
	view, ok := s.operational.Confirmable(s)
	// A Service that cannot ask EGS cannot confirm; its deadline keeps running.
	if !ok || s.egsClient == nil || s.egsClient.client == nil || s.trustModelVerifier == nil {
		return
	}
	started := time.Now()
	trust, sequence, err := s.fetchVerifiedNoncedTrustModel(ctx)
	if err != nil {
		return
	}
	// The answer passes the trust floor, which stores a higher sequence. An
	// answer the floor could not judge, because it could not read the
	// floor, goes no further. Nor does one under the view's own sequence
	// that the floor refuses as older than the floor, or as under a floor
	// the disk may not hold after a write whose outcome is unknown: the
	// comparison would confirm it, and this installation has seen newer
	// trust or may not have kept it. Every other answer goes on to the
	// comparison, which latches supersession for each one the floor
	// refuses: other lists under the floor's sequence, a higher sequence the
	// floor could not store, and one older than the floor or under a floor
	// the disk may not hold under a sequence other than the view's.
	s.mu.Lock()
	floorErr := s.holdTrustFloorOf(ctx, trust, sequence)
	s.mu.Unlock()
	if errors.Is(floorErr, errTrustFloorUnreadable) ||
		((errors.Is(floorErr, errTrustOlderThanFloor) || errors.Is(floorErr, errTrustFloorUnconfirmed)) && sequence == view.Sequence()) {
		return
	}
	s.operational.Confirm(s, view, trust, sequence, started)
}

// currentOperationalAdmission returns the view only while it may be used: it
// exists for this realm, is neither withdrawn nor superseded, and its last
// confirmation is within the limit. Every sample point inherits all of it.
// The admission state decides all of that under its own lock.
func (s *Service) currentOperationalAdmission(realm operationalRealm) (admissionstate.View, bool) {
	if s == nil {
		return admissionstate.View{}, false
	}
	return s.operational.Current(s, realm.installation, realm.epoch)
}

func decodeOperationalEvidence(record string) (evidence.ArtifactEvidence, error) {
	var artifactEvidence evidence.ArtifactEvidence
	if len(record) == 0 || len(record) > maxOperationalEvidenceBytes || !utf8.ValidString(record) {
		return artifactEvidence, errPrivateReplayUnavailable
	}
	decoder := json.NewDecoder(strings.NewReader(record))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&artifactEvidence); err != nil {
		return evidence.ArtifactEvidence{}, errPrivateReplayUnavailable
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return evidence.ArtifactEvidence{}, errPrivateReplayUnavailable
	}
	encoded, err := json.Marshal(artifactEvidence)
	if err != nil || !bytes.Equal(encoded, []byte(record)) || artifactEvidence.Validate() != nil {
		return evidence.ArtifactEvidence{}, errPrivateReplayUnavailable
	}
	return artifactEvidence, nil
}

func operationalRequestFromIntent(intent privateReplayOriginalIntent) PrepareRequest {
	request := PrepareRequest{SchemaVersion: "v1", Mode: ExecutionMode(intent.mode.value),
		TimeoutSeconds: int(intent.timeout.value), Invocation: ArtifactInvocation{
			SchemaVersion:  intent.invocationSchema.value,
			ArtifactDigest: intent.artifactDigest, DerivationSpecDigest: intent.derivationDigest,
			OutputID: intent.outputID, Argv: slices.Clone(intent.argv.value),
			Env: copyStringMap(intent.env.value), Annotations: copyStringMap(intent.annotations.value),
		}}
	if intent.resources.present {
		resources := intent.resources.value
		request.Resources = &resources
	}
	return request
}

func operationalEvidenceMatchesOriginal(artifactEvidence evidence.ArtifactEvidence, original verifiedOperationalOriginal,
	realm operationalRealm) bool {
	delivery, resolved := original.delivery, original.resolved
	plan := resolved.plan
	identity := artifactEvidence.Claims.Package.Identity
	claims := artifactEvidence.Claims.Admission
	if identity.ArtifactDigest != plan.artifactDigest ||
		identity.ArtifactDigest != delivery.originalIntent.artifactDigest ||
		identity.PayloadDigest != plan.payloadDigest ||
		identity.PayloadDigest != digestBytes(resolved.material.payloadBytes) ||
		claims.Authorization.Derivation.DerivationSpecDigest != plan.derivationSpecDigest ||
		claims.Authorization.Derivation.OutputID != plan.outputID ||
		identity.ArtifactType != "static-script" ||
		len(claims.Execution.Runtime.RequiredCapabilities) != 0 ||
		claims.Execution.Access.NetworkAccess || plan.networkAccess ||
		(claims.Execution.Workload.TargetPlatform != "" && claims.Execution.Workload.TargetPlatform != "docker") ||
		requestedRuntimeProfileName(delivery.request) != plan.runtimeProfile.name ||
		!validateOperationalPlan(delivery, resolved, realm) {
		return false
	}
	return validateInvocationAgainstManifest(delivery.request.Invocation, manifestFromEvidence(artifactEvidence)) == nil
}

// qualifyOperationalRetained judges a retained original under this process's
// own current view. A refusal by the current content, or by a fixed check of
// this ES build, is Denied; an absent, withdrawn, superseded or unconfirmed
// view, and one whose owner policy cannot be read, are Unavailable; evidence
// that contradicts the authenticated original is Integrity.
func (s *Service) qualifyOperationalRetained(ctx context.Context, original verifiedOperationalOriginal,
	realm operationalRealm) reliablesubmit.OperationalReason {
	if ctx.Err() != nil {
		return reliablesubmit.OperationalCanceled
	}
	view, ok := s.currentOperationalAdmission(realm)
	if !ok {
		return reliablesubmit.OperationalUnavailable
	}
	artifactEvidence, err := decodeOperationalEvidence(original.resolved.provenanceRecord)
	if err != nil {
		return reliablesubmit.OperationalIntegrity
	}
	if !operationalEvidenceMatchesOriginal(artifactEvidence, original, realm) {
		return reliablesubmit.OperationalIntegrity
	}
	verifier := view.Verifier()
	if evidence.Verify(artifactEvidence, verifier.KeyID, verifier.Algorithm, verifier.PublicKey) != nil {
		return reliablesubmit.OperationalDenied
	}
	if enforceTrustModel(view.Trust(), artifactEvidence.Seal.KeyID,
		artifactEvidence.Claims.Package.Identity.ArtifactDigest) != nil {
		return reliablesubmit.OperationalDenied
	}
	// The rules are read from the document the view holds, which is the
	// document its digest names.
	policy, err := ownerpolicy.Load(view.OwnerPolicy())
	if err != nil {
		return reliablesubmit.OperationalUnavailable
	}
	if checkStaticScriptPayload(original.resolved.material.payloadBytes) != nil {
		return reliablesubmit.OperationalDenied
	}
	// The run is the one the retained plan starts, for the caller of this
	// delivery, which the claim is bound to. validateOperationalPlan has
	// refused a plan with a mount or the network, so there is one question.
	plan := original.resolved.plan
	run := newOwnerRun(grantcaller.From(ctx), executionRuntimeProfile{name: plan.runtimeProfile.name}, preparedArtifact{
		manifest:   manifestFromEvidence(artifactEvidence),
		grantFacts: workloadGrantEvidenceFactsFrom(artifactEvidence),
	}, PrepareRequest{
		TimeoutSeconds: plan.timeoutSeconds,
		Resources:      &ExecutionResources{CPU: plan.resources.cpu, MemoryMB: plan.resources.memoryMB},
	})
	proof := operationalProofOf(view)
	if proof != nil && proof.asked != nil {
		proof.asked(run)
	}
	_, refused := policy.Rules.PermitRun(run)
	logFailedRule(refused)
	permitted := refused == nil && (proof == nil || proof.stricter == nil || proof.stricter())
	if proof != nil && proof.evaluated != nil {
		proof.evaluated(permitted)
	}
	if !permitted {
		return reliablesubmit.OperationalDenied
	}
	if ctx.Err() != nil {
		return reliablesubmit.OperationalCanceled
	}
	// Withdrawal, supersession or the deadline can arrive during bounded
	// local evaluation.
	if current, still := s.currentOperationalAdmission(realm); !still || current != view {
		return reliablesubmit.OperationalUnavailable
	}
	return reliablesubmit.OperationalReasonNone
}
