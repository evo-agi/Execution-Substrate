package admission

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"execution-substrate/es/admission/internal/grantcaller"
	"execution-substrate/es/controlstate"
	"execution-substrate/es/ownerpolicy"
)

// The owner's signed policy decides what ES may run
// (.docs/execution_lifecycle/contracts.md, section 5D). ES asks its Cedar
// rules one question for each effect a run would have: that it runs, that it
// uses the network, and each artifact it mounts. Every question needs its own
// yes. The checks that no rule can turn off stay in Go around these questions.

const (
	codeOwnerPolicyRefused    = "owner_policy_refused"
	codeOwnerPolicyRuleFailed = "owner_policy_rule_failed"

	ownerPolicyRunRefusedMessage     = "the owner policy does not permit this run: ask the owner of this ES for a rule that permits it"
	ownerPolicyNetworkRefusedMessage = "the owner policy does not permit this run to use the network: ask the owner of this ES for a rule that permits it"
	ownerPolicyMountRefusedMessage   = "the owner policy does not permit this run to mount one of its artifacts: ask the owner of this ES for a rule that permits it"
	ownerPolicyRuleFailedMessage     = "a rule of the owner policy failed on this request, so ES admitted nothing: ask the owner of this ES to correct the rule"
)

// openOwnerPolicy returns the owner's policy that ES decides by, from the
// installation database. It verifies every revision again, from the first,
// and takes the newest. ES does not start without one, or under one older than
// the floor: an ES that started all the same would run under rules the owner
// has already replaced.
func openOwnerPolicy(ctx context.Context, database controlstate.Database, stateDir string) (*ownerpolicy.Policy, error) {
	chain, err := controlstate.OwnerPolicyChain(ctx, database)
	if err != nil {
		return nil, fmt.Errorf("read the owner policy in state.dir %s: %w", stateDir, err)
	}
	newest, document, ok := chain.Current()
	if !ok {
		return nil, fmt.Errorf("state.dir %s has no owner policy, and ES runs nothing that the owner's rules do not permit: install revision 1 with es policy install (.docs/system_overview/configuration.md, \"The owner policy\")", stateDir)
	}
	floor, err := database.Floor(ctx, controlstate.FloorOwnerPolicy)
	if err != nil {
		return nil, fmt.Errorf("read the owner policy's floor in state.dir %s: %w", stateDir, err)
	}
	if newest.Revision < floor.Value {
		return nil, fmt.Errorf("the newest owner policy in state.dir %s is revision %d, and this installation has had revision %d: install the revisions after %d again with es policy install", stateDir, newest.Revision, floor.Value, newest.Revision)
	}
	policy, err := ownerpolicy.Load(document)
	if err != nil {
		return nil, fmt.Errorf("the owner policy in state.dir %s: %w: install a revision that this ES takes with es policy install", stateDir, err)
	}
	if newest.Revision > floor.Value || floor.Digest != policy.Digest {
		return nil, fmt.Errorf("%w: the owner policy in state.dir %s is revision %d with the digest %s, and its floor names revision %d with the digest %s",
			controlstate.ErrCorrupt, stateDir, newest.Revision, controlstate.DigestText(policy.Digest), floor.Value, controlstate.DigestText(floor.Digest))
	}
	// What this process read can be what the kernel holds and the disk does
	// not, after a write whose outcome was unknown. Once the floor is written
	// again, a crash cannot take ES back to an older policy without the floor
	// saying so.
	if _, err := database.ConfirmFloor(ctx, controlstate.FloorOwnerPolicy, floor.Revision); err != nil {
		return nil, fmt.Errorf("write the owner policy's floor in state.dir %s again: %w: check that disk, then start ES again", stateDir, err)
	}
	keys := make([]string, 0, len(newest.OwnerKeys))
	for _, key := range newest.OwnerKeys {
		keys = append(keys, fmt.Sprintf("%s (%s) %s", key.Name, key.Role, key.Fingerprint()))
	}
	log.Printf("es policy: ES decides by revision %d of the owner policy, digest %s, %d rules, owner keys: %s",
		policy.Revision, controlstate.DigestText(policy.Digest), policy.Rules.Count(), strings.Join(keys, ", "))
	return &policy, nil
}

// newOwnerRun states a run for the owner's rules. Its limits are what the run
// gets, also when the request leaves them out: :submit builds the job from
// them, not from the request.
func newOwnerRun(caller grantcaller.Caller, runtimeProfile string, artifact preparedArtifact, req PrepareRequest) ownerpolicy.Run {
	cpu, memoryMB := resolveTaskResources(req.Resources)
	return ownerpolicy.Run{
		Caller:         caller.Principal(),
		Package:        ownerPackage(artifact),
		RuntimeProfile: runtimeProfile,
		CPU:            cpu,
		MemoryMB:       memoryMB,
		TimeoutSeconds: req.TimeoutSeconds,
	}
}

// ownerPackage states an artifact for the owner's rules, from evidence that
// ES has verified.
func ownerPackage(artifact preparedArtifact) ownerpolicy.Package {
	return ownerpolicy.Package{
		Digest:       artifact.manifest.ArtifactDigest,
		ArtifactType: strings.TrimSpace(artifact.manifest.ArtifactType),
		Publisher:    artifact.grantFacts.publisherPrincipal,
		SignerKeyID:  artifact.grantFacts.signerKeyID,
	}
}

// ownerRules are the rules ES decides by. A Service made without NewService
// and without a policy has none, and then nothing is permitted.
func (s *Service) ownerRules() *ownerpolicy.Rules {
	if s.ownerPolicy == nil {
		return nil
	}
	return s.ownerPolicy.Rules
}

// permitRun asks the owner's rules whether the run may run and, when it gets a
// network, whether it may use it through egressLane.
func (s *Service) permitRun(ctx context.Context, run ownerpolicy.Run, networkAccess bool, egressLane string) *Error {
	decision := decisionFrom(ctx)
	decision.askOwner(s.ownerPolicy)
	rules, err := s.ownerRules().PermitRun(run)
	if err != nil {
		return ownerPolicyError(err, ownerPolicyRunRefusedMessage)
	}
	decision.permitted(ownerpolicy.EffectRun, "", rules)
	if !networkAccess {
		return nil
	}
	if rules, err = s.ownerRules().PermitNetwork(run, egressLane); err != nil {
		return ownerPolicyError(err, ownerPolicyNetworkRefusedMessage)
	}
	decision.permitted(ownerpolicy.EffectUseNetwork, "", rules)
	return nil
}

// permitMount asks the owner's rules whether the run may read mounted at
// targetPath.
func (s *Service) permitMount(ctx context.Context, run ownerpolicy.Run, mounted ownerpolicy.Package, targetPath string) *Error {
	rules, err := s.ownerRules().PermitMount(run, mounted, targetPath)
	if err != nil {
		return ownerPolicyError(err, ownerPolicyMountRefusedMessage)
	}
	decisionFrom(ctx).permitted(ownerpolicy.EffectMount, mounted.Digest, rules)
	return nil
}

// ownerPolicyError is the refusal of a question. The caller learns which
// effect was refused and never what the rules say.
func ownerPolicyError(err error, message string) *Error {
	if !logFailedRule(err) {
		return &Error{Status: http.StatusForbidden, Code: codeOwnerPolicyRefused, Message: message}
	}
	return &Error{Status: http.StatusForbidden, Code: codeOwnerPolicyRuleFailed, Message: ownerPolicyRuleFailedMessage}
}

// logFailedRule says whether err, of a question, is a rule that failed, and
// then writes the rule and why it failed to ES's log, for the owner.
func logFailedRule(err error) bool {
	if err == nil || errors.Is(err, ownerpolicy.ErrNotPermitted) {
		return false
	}
	log.Printf("es policy: refused a run: %q", err)
	return true
}
