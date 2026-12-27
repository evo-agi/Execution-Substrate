package admission

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	egscontract "execution-substrate/egs/contract"
	"execution-substrate/es/admission/internal/grantcaller"
	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/pathtrust"
)

const privateExecutionValueRedaction = "<private execution value redacted>"

type privateExecutionValue struct{}

func (privateExecutionValue) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte(privateExecutionValueRedaction))
}

type submitConfigSnapshot struct {
	privateExecutionValue
	stagingRootDir         string
	resultsRootDir         string
	baseImage              string
	runtimeSupportBinary   string
	agentEnabled           bool
	agentImage             string
	agentMaxTimeoutSeconds int
	agentMaxCPU            int
	agentMaxMemoryMB       int
	agentMaxProcesses      int
	datacenter             string
}

type resolvedTaskResources struct {
	privateExecutionValue
	cpu      int
	memoryMB int
}

type resolvedRuntimeProfile struct {
	privateExecutionValue
	name  string
	image string
}

type resolvedMountPlan struct {
	privateExecutionValue
	artifactDigest         string
	verifiedArtifactDigest string
	payloadDigest          string
	targetPath             string
	readOnly               bool
}

type resolvedRestartPolicy struct {
	privateExecutionValue
	attempts int
	mode     string
	interval int64
	delay    int64
}

type resolvedReschedulePolicy struct {
	privateExecutionValue
	attempts      int
	unlimited     bool
	delay         int64
	delayFunction string
	maxDelay      int64
}

// resolvedAgentContainer is what the job of a run on the agent profile sets
// beyond the settings every run has (contracts.md section 6, agent runtime
// profile). Its zero value is the container of every other run: their job
// holds none of these settings.
type resolvedAgentContainer struct {
	privateExecutionValue
	selected            bool
	processLimit        int
	temporaryFilesBytes int64
	maxRunDuration      int64
}

type resolvedJobEnvelope struct {
	privateExecutionValue
	jobType          string
	groupName        string
	groupCount       int
	taskName         string
	driver           string
	user             string
	privileged       bool
	securityOptions  []string
	restartPolicy    resolvedRestartPolicy
	reschedulePolicy resolvedReschedulePolicy
	agentContainer   resolvedAgentContainer
}

// resolvedAuthorityPlan is what a run's authority handoff reports: the
// runtime profile. No run has a workload identity, so there is nothing else.
type resolvedAuthorityPlan struct {
	privateExecutionValue
	runtimeProfileName string
}

type resolvedPlanFacts struct {
	privateExecutionValue
	requestSchemaVersion    string
	invocationSchemaVersion string
	mode                    ExecutionMode
	timeoutSeconds          int
	resources               resolvedTaskResources
	runtimeProfile          resolvedRuntimeProfile
	artifactDigest          string
	payloadDigest           string
	derivationSpecDigest    string
	outputID                string
	runtimeCommand          resolvedRuntimeCommand
	semanticEnvironment     map[string]string
	mounts                  []resolvedMountPlan
	networkAccess           bool
	authority               resolvedAuthorityPlan
	runtimeSupportDigest    string
	jobEnvelope             resolvedJobEnvelope
}

type resolvedExecutionPlan struct {
	privateExecutionValue
	requestSchemaVersion    string
	invocationSchemaVersion string
	mode                    ExecutionMode
	timeoutSeconds          int
	resources               resolvedTaskResources
	runtimeProfile          resolvedRuntimeProfile
	artifactDigest          string
	payloadDigest           string
	derivationSpecDigest    string
	outputID                string
	runtimeCommand          resolvedRuntimeCommand
	semanticEnvironment     map[string]string
	mounts                  []resolvedMountPlan
	networkAccess           bool
	authority               resolvedAuthorityPlan
	runtimeSupportDigest    string
	jobEnvelope             resolvedJobEnvelope
}

type validatedMountEntry struct {
	privateExecutionValue
	name      string
	directory bool
	mode      os.FileMode
	contents  []byte
}

type validatedMountArchive struct {
	privateExecutionValue
	compressedBytes []byte
	entries         []validatedMountEntry
	// countedEntries is what the archive uses of maxRuntimeMountEntries.
	countedEntries int
}

type resolvedMaterialFacts struct {
	privateExecutionValue
	payloadBytes        []byte
	runtimeSupportBytes []byte
	mounts              []validatedMountArchive
}

type resolvedExecutionMaterial struct {
	privateExecutionValue
	payloadBytes        []byte
	runtimeSupportBytes []byte
	mounts              []validatedMountArchive
}

type hostMaterializationContext struct {
	privateExecutionValue
	stagingRootDir string
	owner          executionPlatformStateOwner
	datacenter     string
}

type normalizedSubmitPlacementFacts struct {
	privateExecutionValue
	stagingRootDir string
	resultsRootDir string
	datacenter     string
}

// resolvedCustodyPlacement carries filesystem placement only. It is deliberately
// separate from admitted semantics, host/job projection, and future binding input.
type resolvedCustodyPlacement struct {
	privateExecutionValue
	stagingRootDir string
	resultsRootDir string
}

type resolvedRunProjection struct {
	privateExecutionValue
	runID string
	jobID string
	// submitter is the run's submitter: the caller of the Submit, or the
	// bound caller of a private delivery (contracts section 4, run
	// submitter).
	submitter        grantcaller.Caller
	layout           executionPackageLayout
	runtimeCommand   resolvedRuntimeCommand
	runtimeImage     string
	environment      map[string]string
	mounts           []resolvedMountPlan
	networkMode      string
	resources        resolvedTaskResources
	jobEnvelope      resolvedJobEnvelope
	datacenters      []string
	artifactDigest   string
	derivationDigest string
	outputID         string
	authority        resolvedAuthorityPlan
}

type resolvedNomadJobProjection struct {
	privateExecutionValue
	runID          string
	jobID          string
	submitter      grantcaller.Caller
	layout         executionPackageLayout
	runtimeCommand resolvedRuntimeCommand
	runtimeImage   string
	environment    map[string]string
	stagedMounts   []stagedRuntimeMount
	networkMode    string
	resources      resolvedTaskResources
	jobEnvelope    resolvedJobEnvelope
	datacenters    []string
	artifactDigest string
	// The mounts' artifact digests, sorted, each once, joined by commas;
	// empty for a run without mounts (nomadTaskMetaMountArtifactDigestsKey).
	mountArtifactDigests string
	derivationDigest     string
	outputID             string
	authority            resolvedAuthorityPlan
}

type resolvedExecution struct {
	privateExecutionValue
	plan             resolvedExecutionPlan
	material         resolvedExecutionMaterial
	host             hostMaterializationContext
	custodyPlacement resolvedCustodyPlacement
	// Separate from the plan, material, host context and PB1 input.
	provenanceRecord string
	// What the admission judged under the trust model, the main artifact
	// first and then each mount's in order, for Submit's second trust check.
	// Separate from the plan: the private path's stored original holds none.
	trustSubjects []admittedTrustSubject
}

func snapshotAdmissionRequest(request PrepareRequest) PrepareRequest {
	snapshot := request
	snapshot.Invocation.Argv = copyStringSlice(request.Invocation.Argv)
	snapshot.Invocation.Env = copyStringMap(request.Invocation.Env)
	if request.Invocation.Mounts != nil {
		snapshot.Invocation.Mounts = make([]RuntimeMount, len(request.Invocation.Mounts))
		copy(snapshot.Invocation.Mounts, request.Invocation.Mounts)
	}
	snapshot.Invocation.Annotations = copyStringMap(request.Invocation.Annotations)
	if request.Resources != nil {
		resources := *request.Resources
		snapshot.Resources = &resources
	}
	return snapshot
}

func snapshotRuntimeTrustModel(model egscontract.RuntimeTrustPolicy) egscontract.RuntimeTrustPolicy {
	snapshot := model
	snapshot.SignerPolicy.AllowedSigners = copyStringSlice(model.SignerPolicy.AllowedSigners)
	snapshot.SignerPolicy.RevokedSigners = copyStringSlice(model.SignerPolicy.RevokedSigners)
	snapshot.ArtifactPolicy.RevokedArtifacts = copyStringSlice(model.ArtifactPolicy.RevokedArtifacts)
	return snapshot
}

func newSubmitConfigSnapshot(cfg esconfig.Config) submitConfigSnapshot {
	agent := cfg.Execution.RuntimeProfiles.Agent
	return submitConfigSnapshot{
		stagingRootDir:         cfg.Execution.StagingRootDir,
		resultsRootDir:         cfg.Execution.ResultsRootDir,
		baseImage:              strings.TrimSpace(cfg.Execution.BaseImage),
		runtimeSupportBinary:   cfg.Execution.RuntimeSupportBinary,
		agentEnabled:           agent.Enabled,
		agentImage:             agent.Image,
		agentMaxTimeoutSeconds: agent.MaxTimeoutSeconds,
		agentMaxCPU:            agent.MaxCPU,
		agentMaxMemoryMB:       agent.MaxMemoryMB,
		agentMaxProcesses:      agent.MaxProcesses,
		datacenter:             cfg.Nomad.Datacenter,
	}
}

func (snapshot submitConfigSnapshot) executionConfig() esconfig.ExecutionConfig {
	return esconfig.ExecutionConfig{
		BaseImage: snapshot.baseImage,
		RuntimeProfiles: esconfig.RuntimeProfilesConfig{
			Agent: esconfig.AgentRuntimeProfileConfig{
				Enabled:           snapshot.agentEnabled,
				Image:             snapshot.agentImage,
				MaxTimeoutSeconds: snapshot.agentMaxTimeoutSeconds,
				MaxCPU:            snapshot.agentMaxCPU,
				MaxMemoryMB:       snapshot.agentMaxMemoryMB,
				MaxProcesses:      snapshot.agentMaxProcesses,
			},
		},
	}
}

func newResolvedExecutionPlan(facts resolvedPlanFacts) resolvedExecutionPlan {
	return resolvedExecutionPlan{
		requestSchemaVersion:    facts.requestSchemaVersion,
		invocationSchemaVersion: facts.invocationSchemaVersion,
		mode:                    facts.mode,
		timeoutSeconds:          facts.timeoutSeconds,
		resources:               facts.resources,
		runtimeProfile:          copyResolvedRuntimeProfile(facts.runtimeProfile),
		artifactDigest:          facts.artifactDigest,
		payloadDigest:           facts.payloadDigest,
		derivationSpecDigest:    facts.derivationSpecDigest,
		outputID:                facts.outputID,
		runtimeCommand:          copyResolvedRuntimeCommand(facts.runtimeCommand),
		semanticEnvironment:     copyStringMap(facts.semanticEnvironment),
		mounts:                  copyResolvedMountPlans(facts.mounts),
		networkAccess:           facts.networkAccess,
		authority:               copyResolvedAuthorityPlan(facts.authority),
		runtimeSupportDigest:    facts.runtimeSupportDigest,
		jobEnvelope:             copyResolvedJobEnvelope(facts.jobEnvelope),
	}
}

func newResolvedExecutionMaterial(facts *resolvedMaterialFacts) (resolvedExecutionMaterial, error) {
	if facts == nil {
		return resolvedExecutionMaterial{}, fmt.Errorf("resolved execution material facts are required")
	}
	if err := validateResolvedExecutionMaterialBudget(*facts); err != nil {
		return resolvedExecutionMaterial{}, err
	}
	material := resolvedExecutionMaterial{
		payloadBytes:        facts.payloadBytes,
		runtimeSupportBytes: facts.runtimeSupportBytes,
		mounts:              facts.mounts,
	}
	facts.payloadBytes = nil
	facts.runtimeSupportBytes = nil
	facts.mounts = nil
	return material, nil
}

func normalizeAbsoluteSubmitPath(name string, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	cleaned := filepath.Clean(trimmed)
	if !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("%s must be absolute", name)
	}
	return cleaned, nil
}

func normalizeSubmitPlacementFacts(config submitConfigSnapshot) (normalizedSubmitPlacementFacts, error) {
	stagingRootDir, err := normalizeAbsoluteSubmitPath("execution staging root", config.stagingRootDir)
	if err != nil {
		return normalizedSubmitPlacementFacts{}, err
	}
	resultsRootDir, err := normalizeAbsoluteSubmitPath("execution results root", config.resultsRootDir)
	if err != nil {
		return normalizedSubmitPlacementFacts{}, err
	}
	datacenter := strings.TrimSpace(config.datacenter)
	if datacenter == "" {
		return normalizedSubmitPlacementFacts{}, fmt.Errorf("Nomad datacenter is required")
	}
	return normalizedSubmitPlacementFacts{
		stagingRootDir: stagingRootDir,
		resultsRootDir: resultsRootDir,
		datacenter:     datacenter,
	}, nil
}

func newHostMaterializationContext(stagingRootDir string, _ string, owner executionPlatformStateOwner, datacenter string) hostMaterializationContext {
	return hostMaterializationContext{
		stagingRootDir: stagingRootDir,
		owner:          owner,
		datacenter:     datacenter,
	}
}

func (s *Service) resolveExecutionForSubmit(ctx context.Context, request PrepareRequest) (resolvedExecution, *Error) {
	if s.nomadClient == nil || !s.cfg.SubmitConfigured() {
		return resolvedExecution{}, &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeExecutionRuntimeUnavailable,
			Message: "execution runtime is unavailable",
		}
	}

	prepared, err := s.prepareAdmission(ctx, request, admissionIntentSubmit)
	if err != nil {
		return resolvedExecution{}, err
	}
	config := newSubmitConfigSnapshot(s.cfg)

	if prepared.artifact.manifest.ArtifactType != "static-script" {
		return resolvedExecution{}, &Error{
			Status:  http.StatusBadRequest,
			Code:    codeUnsupportedArtifactType,
			Message: "only static-script artifacts are supported in this execution slice",
		}
	}
	if len(prepared.artifact.manifest.RuntimeInterface.RequiredCapabilities) > 0 {
		return resolvedExecution{}, &Error{
			Status:  http.StatusBadRequest,
			Code:    codeUnsupportedCapabilities,
			Message: "required_capabilities are not supported in this execution slice",
		}
	}
	if targetPlatform := strings.TrimSpace(prepared.artifact.targetPlatform); targetPlatform != "" && targetPlatform != "docker" {
		return resolvedExecution{}, &Error{
			Status:  http.StatusBadRequest,
			Code:    codeUnsupportedArtifactType,
			Message: "only docker target_platform is supported in this execution slice",
		}
	}
	runtimeProfile, profileErr := resolveExecutionRuntimeProfile(config.executionConfig(), prepared.admittedRequest, prepared.artifact)
	if profileErr != nil {
		return resolvedExecution{}, profileErr
	}
	placement, placementErr := normalizeSubmitPlacementFacts(config)
	if placementErr != nil {
		return resolvedExecution{}, &Error{
			Status:  http.StatusInternalServerError,
			Code:    codeSubmissionFailed,
			Message: "derive execution host context failed",
		}
	}
	resources := resolvedTaskResources{}
	resources.cpu, resources.memoryMB = resolveTaskResources(prepared.admittedRequest.Resources)
	timeoutSeconds := prepared.admittedRequest.TimeoutSeconds
	var agentOptions []string
	if runtimeProfile.agent != nil {
		// The run gets the owner's limits.
		resources.cpu, resources.memoryMB = runtimeProfile.agent.cpu, runtimeProfile.agent.memoryMB
		timeoutSeconds = runtimeProfile.agent.timeoutSeconds
		agentOptions = agentSupervisorOptions()
	}

	payloadBytes := prepared.policyPayloadBytes
	prepared.policyPayloadBytes = nil
	if !prepared.policyPayloadBytesAvailable {
		payload, payloadErr := s.fetchPayloadBytes(ctx, prepared.artifact.payloadDigest)
		if payloadErr != nil {
			return resolvedExecution{}, payloadErr
		}
		payloadBytes = payload
	}

	runtimeSupportBytes, runtimeSupportDigest, runtimeSupportErr := captureRuntimeSupport(config.runtimeSupportBinary)
	if runtimeSupportErr != nil {
		return resolvedExecution{}, &Error{
			Status:  http.StatusInternalServerError,
			Code:    codeSubmissionFailed,
			Message: "stage artifact payload failed",
		}
	}

	mountPlans, mountMaterial, mountSubjects, mountErr := s.resolveRuntimeMounts(ctx, prepared.trustModel, prepared.admittedRequest.Invocation.Mounts)
	if mountErr != nil {
		return resolvedExecution{}, mountErr
	}
	if reservedErr := ValidateReservedRuntimePaths(resolvedRuntimeMountTargets(mountPlans)); reservedErr != nil {
		return resolvedExecution{}, &Error{
			Status:  http.StatusConflict,
			Code:    codeMountConflict,
			Message: reservedErr.Error(),
		}
	}

	owner, ownerErr := resolveExecutionPlatformStateOwnerModel(placement.stagingRootDir, placement.resultsRootDir, nil)
	if ownerErr != nil {
		return resolvedExecution{}, &Error{
			Status:  http.StatusInternalServerError,
			Code:    codeSubmissionFailed,
			Message: "derive execution platform state owner failed",
		}
	}

	profile := resolvedRuntimeProfile{
		name:  runtimeProfile.name,
		image: strings.TrimSpace(runtimeProfile.image),
	}
	if profile.image == "" {
		profile.image = config.baseImage
	}
	semanticEnvironment := resolvedSemanticRuntimeEnvironment(prepared.admittedRequest.Invocation.Env, prepared.admittedRequest.Invocation.ArtifactDigest)
	if runtimeProfile.agent != nil {
		semanticEnvironment["HOME"] = executionRuntimeHomeDir
		semanticEnvironment["TMPDIR"] = executionRuntimeTemporaryDir
	}
	plan := newResolvedExecutionPlan(resolvedPlanFacts{
		requestSchemaVersion:    prepared.admittedRequest.SchemaVersion,
		invocationSchemaVersion: prepared.admittedRequest.Invocation.SchemaVersion,
		mode:                    prepared.admittedRequest.Mode,
		timeoutSeconds:          timeoutSeconds,
		resources:               resources,
		runtimeProfile:          profile,
		artifactDigest:          prepared.admittedRequest.Invocation.ArtifactDigest,
		payloadDigest:           prepared.artifact.payloadDigest,
		derivationSpecDigest:    prepared.admittedRequest.Invocation.DerivationSpecDigest,
		outputID:                prepared.admittedRequest.Invocation.OutputID,
		runtimeCommand:          newResolvedRuntimeCommand(prepared.admittedRequest.Invocation.Argv, timeoutSeconds, agentOptions...),
		semanticEnvironment:     semanticEnvironment,
		mounts:                  mountPlans,
		networkAccess:           prepared.artifact.networkAccess,
		authority:               resolvedAuthorityPlan{runtimeProfileName: profile.name},
		runtimeSupportDigest:    runtimeSupportDigest,
		jobEnvelope:             resolvedJobEnvelopeForProfile(runtimeProfile),
	})
	materialFacts := resolvedMaterialFacts{
		payloadBytes:        payloadBytes,
		runtimeSupportBytes: runtimeSupportBytes,
		mounts:              mountMaterial,
	}
	material, materialErr := newResolvedExecutionMaterial(&materialFacts)
	if materialErr != nil {
		return resolvedExecution{}, &Error{
			Status:  http.StatusInternalServerError,
			Code:    codeSubmissionFailed,
			Message: "stage artifact payload failed",
		}
	}
	host := newHostMaterializationContext(
		placement.stagingRootDir,
		placement.resultsRootDir,
		owner,
		placement.datacenter,
	)
	return resolvedExecution{
		plan:             plan,
		material:         material,
		host:             host,
		provenanceRecord: prepared.artifact.provenanceRecord,
		trustSubjects:    append([]admittedTrustSubject{prepared.artifact.trustSubject}, mountSubjects...),
		custodyPlacement: resolvedCustodyPlacement{
			stagingRootDir: placement.stagingRootDir,
			resultsRootDir: placement.resultsRootDir,
		},
	}, nil
}

func captureRuntimeSupport(sourcePath string) ([]byte, string, error) {
	content, err := captureTrustedFile(pathtrust.Path{Name: "execution.runtime_support_binary", Value: sourcePath}, maxRuntimeSupportBytes)
	if err != nil {
		return nil, "", err
	}
	return content, digestBytes(content), nil
}

func validateResolvedExecutionMaterialBudget(facts resolvedMaterialFacts) error {
	var total int64
	components := [][]byte{facts.payloadBytes, facts.runtimeSupportBytes}
	for _, component := range components {
		var ok bool
		total, ok = addWithinLimit(total, int64(len(component)), maxResolvedExecutionMaterialBytes)
		if !ok {
			return fmt.Errorf("resolved execution material exceeds the aggregate limit")
		}
	}
	for _, archive := range facts.mounts {
		var ok bool
		total, ok = addWithinLimit(total, int64(len(archive.compressedBytes)), maxResolvedExecutionMaterialBytes)
		if !ok {
			return fmt.Errorf("resolved execution material exceeds the aggregate limit")
		}
		for _, entry := range archive.entries {
			total, ok = addWithinLimit(total, int64(len(entry.name)), maxResolvedExecutionMaterialBytes)
			if !ok {
				return fmt.Errorf("resolved execution material exceeds the aggregate limit")
			}
			total, ok = addWithinLimit(total, int64(len(entry.contents)), maxResolvedExecutionMaterialBytes)
			if !ok {
				return fmt.Errorf("resolved execution material exceeds the aggregate limit")
			}
		}
	}
	return nil
}

// resolvedSemanticRuntimeEnvironment is the environment of every run, before
// its run ID. No run has a workload identity, so it names no identity endpoint
// and nothing of a Vault, and no variable says so either: the supervisor
// learns it from its arguments (newResolvedRuntimeCommand).
func resolvedSemanticRuntimeEnvironment(invocation map[string]string, artifactDigest string) map[string]string {
	environment := make(map[string]string, len(invocation)+5)
	for key, value := range invocation {
		environment[key] = value
	}
	environment["EXEC_ARTIFACT_DIGEST"] = artifactDigest
	environment["EXEC_WORK_DIR"] = executionRuntimeWorkDir
	environment["SERVICE_ID"] = "execution"
	return environment
}

// agentStartAllowance is how much longer than its time limit Nomad lets a run
// on the agent profile exist. Nomad counts from the allocation's creation, so
// it covers pulling the image and preparing the run's folders, and the
// supervisor stops the workload well before Nomad does.
const agentStartAllowance = 600 * time.Second

// resolvedJobEnvelopeForProfile returns the job settings of a run on profile:
// those of defaultResolvedJobEnvelope, and on the agent profile also the
// agent container.
func resolvedJobEnvelopeForProfile(profile executionRuntimeProfile) resolvedJobEnvelope {
	envelope := defaultResolvedJobEnvelope()
	if profile.agent != nil {
		envelope.agentContainer = resolvedAgentContainer{
			selected:            true,
			processLimit:        profile.agent.maxProcesses,
			temporaryFilesBytes: int64(profile.agent.memoryMB) << 20 / 2,
			maxRunDuration:      int64(time.Duration(profile.agent.timeoutSeconds)*time.Second + agentStartAllowance),
		}
	}
	return envelope
}

func defaultResolvedJobEnvelope() resolvedJobEnvelope {
	return resolvedJobEnvelope{
		jobType:         "batch",
		groupName:       "group",
		groupCount:      1,
		taskName:        "task",
		driver:          "docker",
		user:            "0:0",
		privileged:      false,
		securityOptions: []string{"no-new-privileges"},
		restartPolicy: resolvedRestartPolicy{
			attempts: 0,
			mode:     "fail",
			interval: int64(time.Minute),
			delay:    int64(10 * time.Second),
		},
		reschedulePolicy: resolvedReschedulePolicy{
			attempts:      0,
			unlimited:     false,
			delay:         0,
			delayFunction: "constant",
			maxDelay:      0,
		},
	}
}

// newResolvedRunProjection projects the run of plan for submitter, the
// caller that submits it. Every path that builds a Nomad job passes one:
// Submit the caller its request came from, the private handoff its
// delivery's bound caller.
func newResolvedRunProjection(plan resolvedExecutionPlan, host hostMaterializationContext, submitter grantcaller.Caller, locator executionLocator) resolvedRunProjection {
	layout := newExecutionPackageLayoutFromHost(host, locator)
	environment := copyStringMap(plan.semanticEnvironment)
	if environment == nil {
		environment = make(map[string]string, 5)
	}
	environment[platformStateOwnerUIDEnvKey] = strconv.Itoa(host.owner.UID)
	environment[platformStateOwnerGIDEnvKey] = strconv.Itoa(host.owner.GID)
	environment[platformStateOwnerSchemaEnvKey] = platformStateOwnerSchema
	environment["EXEC_RUN_ID"] = locator.RunID
	// Whatever the plan says, a run on the agent profile stays off the only
	// network there is: it reaches every address the host reaches.
	networkMode := "none"
	if plan.networkAccess && !plan.jobEnvelope.agentContainer.selected {
		networkMode = "bridge"
	}
	return resolvedRunProjection{
		runID:            locator.RunID,
		jobID:            locator.JobID(),
		submitter:        submitter,
		layout:           layout,
		runtimeCommand:   copyResolvedRuntimeCommand(plan.runtimeCommand),
		runtimeImage:     plan.runtimeProfile.image,
		environment:      environment,
		mounts:           copyResolvedMountPlans(plan.mounts),
		networkMode:      networkMode,
		resources:        plan.resources,
		jobEnvelope:      copyResolvedJobEnvelope(plan.jobEnvelope),
		datacenters:      []string{host.datacenter},
		artifactDigest:   plan.artifactDigest,
		derivationDigest: plan.derivationSpecDigest,
		outputID:         plan.outputID,
		authority:        plan.authority,
	}
}

func (run resolvedRunProjection) nomadJobProjection(stagedMounts []stagedRuntimeMount) resolvedNomadJobProjection {
	return resolvedNomadJobProjection{
		runID:                run.runID,
		jobID:                run.jobID,
		submitter:            run.submitter,
		layout:               run.layout,
		runtimeCommand:       copyResolvedRuntimeCommand(run.runtimeCommand),
		runtimeImage:         run.runtimeImage,
		environment:          copyStringMap(run.environment),
		stagedMounts:         copyStagedRuntimeMounts(stagedMounts),
		networkMode:          run.networkMode,
		resources:            run.resources,
		jobEnvelope:          copyResolvedJobEnvelope(run.jobEnvelope),
		datacenters:          copyStringSlice(run.datacenters),
		artifactDigest:       run.artifactDigest,
		mountArtifactDigests: mountArtifactDigestsMeta(run.mounts),
		derivationDigest:     run.derivationDigest,
		outputID:             run.outputID,
		authority:            run.authority,
	}
}

// mountArtifactDigestsMeta is the task meta value that names a run's mount
// artifacts: their digests sorted, each once, joined by commas. A run without
// mounts gets "", and its job has no such key. The revocation runbook's step 5
// matches a revoked digest against it.
func mountArtifactDigestsMeta(mounts []resolvedMountPlan) string {
	digests := make([]string, 0, len(mounts))
	for _, mount := range mounts {
		digests = append(digests, mount.artifactDigest)
	}
	slices.Sort(digests)
	return strings.Join(slices.Compact(digests), ",")
}

func copyResolvedRuntimeProfile(profile resolvedRuntimeProfile) resolvedRuntimeProfile {
	return profile
}

func copyResolvedAuthorityPlan(plan resolvedAuthorityPlan) resolvedAuthorityPlan {
	return plan
}

func copyResolvedJobEnvelope(envelope resolvedJobEnvelope) resolvedJobEnvelope {
	envelope.securityOptions = copyStringSlice(envelope.securityOptions)
	return envelope
}

func copyResolvedMountPlans(mounts []resolvedMountPlan) []resolvedMountPlan {
	if mounts == nil {
		return nil
	}
	result := make([]resolvedMountPlan, len(mounts))
	copy(result, mounts)
	return result
}

func copyStagedRuntimeMounts(mounts []stagedRuntimeMount) []stagedRuntimeMount {
	if mounts == nil {
		return nil
	}
	result := make([]stagedRuntimeMount, len(mounts))
	copy(result, mounts)
	return result
}

func copyStringSlice(values []string) []string {
	if values == nil {
		return nil
	}
	result := make([]string, len(values))
	copy(result, values)
	return result
}

func copyStringMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	result := make(map[string]string, len(values))
	for key, value := range values {
		result[key] = value
	}
	return result
}
