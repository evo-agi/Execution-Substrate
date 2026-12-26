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
	stagingRootDir             string
	resultsRootDir             string
	baseImage                  string
	runtimeIdentityTmpfsSize   int64
	runtimeSupportBinary       string
	spireWorkloadAPISocketPath string
	controlPlaneEnabled        bool
	controlPlaneImage          string
	controlPlaneCodexCLIPath   string
	controlPlaneVaultPath      string
	controlPlaneVaultField     string
	agentEnabled               bool
	agentImage                 string
	agentMaxTimeoutSeconds     int
	agentMaxCPU                int
	agentMaxMemoryMB           int
	agentMaxProcesses          int
	datacenter                 string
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

type resolvedWorkloadVaultPlan struct {
	privateExecutionValue
	mode        string
	address     string
	authMount   string
	authRole    string
	jwtAudience string
}

type resolvedMountPlan struct {
	privateExecutionValue
	artifactDigest         string
	verifiedArtifactDigest string
	payloadDigest          string
	targetPath             string
	readOnly               bool
}

type resolvedRuntimeMountInputs struct {
	privateExecutionValue
	identityTmpfsSize int64
	spireSourceDir    string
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
	killTimeout         int64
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

type resolvedCodexCredentialLocation struct {
	privateExecutionValue
	applicable       bool
	cliPath          string
	credentialSource string
	vaultSecretPath  string
	vaultSecretField string
}

type resolvedAuthorityPlan struct {
	privateExecutionValue
	runtimeProfileName string
	// withoutIdentity says that the run gets no workload identity and nothing
	// of the workload-zone Vault. Every field below it is then empty.
	withoutIdentity               bool
	codexCredential               resolvedCodexCredentialLocation
	workloadVault                 resolvedWorkloadVaultPlan
	workloadZoneVaultConfigDigest string
	trustMaterial                 stagedWorkloadTrustMaterial
}

type resolvedPlanFacts struct {
	privateExecutionValue
	requestSchemaVersion     string
	invocationSchemaVersion  string
	mode                     ExecutionMode
	timeoutSeconds           int
	resources                resolvedTaskResources
	runtimeProfile           resolvedRuntimeProfile
	artifactDigest           string
	payloadDigest            string
	derivationSpecDigest     string
	outputID                 string
	runtimeCommand           resolvedRuntimeCommand
	semanticEnvironment      map[string]string
	mounts                   []resolvedMountPlan
	networkAccess            bool
	authority                resolvedAuthorityPlan
	runtimeSupportDigest     string
	runtimeIdentityTmpfsSize int64
	jobEnvelope              resolvedJobEnvelope
}

type resolvedExecutionPlan struct {
	privateExecutionValue
	requestSchemaVersion     string
	invocationSchemaVersion  string
	mode                     ExecutionMode
	timeoutSeconds           int
	resources                resolvedTaskResources
	runtimeProfile           resolvedRuntimeProfile
	artifactDigest           string
	payloadDigest            string
	derivationSpecDigest     string
	outputID                 string
	runtimeCommand           resolvedRuntimeCommand
	semanticEnvironment      map[string]string
	mounts                   []resolvedMountPlan
	networkAccess            bool
	authority                resolvedAuthorityPlan
	runtimeSupportDigest     string
	runtimeIdentityTmpfsSize int64
	jobEnvelope              resolvedJobEnvelope
}

type resolvedTrustMaterial struct {
	privateExecutionValue
	vaultCACertBytes       []byte
	workloadTLSBundleBytes []byte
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
	trust               resolvedTrustMaterial
}

type resolvedExecutionMaterial struct {
	privateExecutionValue
	payloadBytes        []byte
	runtimeSupportBytes []byte
	mounts              []validatedMountArchive
	trust               resolvedTrustMaterial
}

type hostMaterializationContext struct {
	privateExecutionValue
	stagingRootDir string
	owner          executionPlatformStateOwner
	spireSourceDir string
	datacenter     string
}

type normalizedSubmitPlacementFacts struct {
	privateExecutionValue
	stagingRootDir string
	resultsRootDir string
	spireSourceDir string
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
	submitter          grantcaller.Caller
	layout             executionPackageLayout
	runtimeCommand     resolvedRuntimeCommand
	runtimeImage       string
	environment        map[string]string
	mounts             []resolvedMountPlan
	networkMode        string
	resources          resolvedTaskResources
	runtimeMountInputs resolvedRuntimeMountInputs
	jobEnvelope        resolvedJobEnvelope
	datacenters        []string
	artifactDigest     string
	derivationDigest   string
	outputID           string
	authorityHandoff   executionAuthorityHandoffProjection
}

type resolvedNomadJobProjection struct {
	privateExecutionValue
	runID              string
	jobID              string
	submitter          grantcaller.Caller
	layout             executionPackageLayout
	runtimeCommand     resolvedRuntimeCommand
	runtimeImage       string
	environment        map[string]string
	stagedMounts       []stagedRuntimeMount
	networkMode        string
	resources          resolvedTaskResources
	runtimeMountInputs resolvedRuntimeMountInputs
	jobEnvelope        resolvedJobEnvelope
	datacenters        []string
	artifactDigest     string
	// The mounts' artifact digests, sorted, each once, joined by commas;
	// empty for a run without mounts (nomadTaskMetaMountArtifactDigestsKey).
	mountArtifactDigests string
	derivationDigest     string
	outputID             string
	authorityMetadata    executionAuthorityMetadataProjection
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
	profile := cfg.Execution.RuntimeProfiles.ControlPlaneNormalShell
	agent := cfg.Execution.RuntimeProfiles.Agent
	return submitConfigSnapshot{
		stagingRootDir:             cfg.Execution.StagingRootDir,
		resultsRootDir:             cfg.Execution.ResultsRootDir,
		baseImage:                  strings.TrimSpace(cfg.Execution.BaseImage),
		runtimeIdentityTmpfsSize:   cfg.Execution.EffectiveRuntimeIdentityTmpfsSize(),
		runtimeSupportBinary:       cfg.Execution.RuntimeSupportBinary,
		spireWorkloadAPISocketPath: cfg.Execution.SPIREWorkloadAPISocketPath,
		controlPlaneEnabled:        profile.Enabled,
		controlPlaneImage:          profile.Image,
		controlPlaneCodexCLIPath:   profile.CodexCLIPath,
		controlPlaneVaultPath:      profile.CredentialVaultSecretPath,
		controlPlaneVaultField:     profile.CredentialVaultSecretField,
		agentEnabled:               agent.Enabled,
		agentImage:                 agent.Image,
		agentMaxTimeoutSeconds:     agent.MaxTimeoutSeconds,
		agentMaxCPU:                agent.MaxCPU,
		agentMaxMemoryMB:           agent.MaxMemoryMB,
		agentMaxProcesses:          agent.MaxProcesses,
		datacenter:                 cfg.Nomad.Datacenter,
	}
}

func (snapshot submitConfigSnapshot) executionConfig() esconfig.ExecutionConfig {
	return esconfig.ExecutionConfig{
		BaseImage:                snapshot.baseImage,
		RuntimeIdentityTmpfsSize: snapshot.runtimeIdentityTmpfsSize,
		RuntimeProfiles: esconfig.RuntimeProfilesConfig{
			ControlPlaneNormalShell: esconfig.ControlPlaneNormalShellProfileConfig{
				Enabled:                    snapshot.controlPlaneEnabled,
				Image:                      snapshot.controlPlaneImage,
				CodexCLIPath:               snapshot.controlPlaneCodexCLIPath,
				CredentialVaultSecretPath:  snapshot.controlPlaneVaultPath,
				CredentialVaultSecretField: snapshot.controlPlaneVaultField,
			},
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
		requestSchemaVersion:     facts.requestSchemaVersion,
		invocationSchemaVersion:  facts.invocationSchemaVersion,
		mode:                     facts.mode,
		timeoutSeconds:           facts.timeoutSeconds,
		resources:                facts.resources,
		runtimeProfile:           copyResolvedRuntimeProfile(facts.runtimeProfile),
		artifactDigest:           facts.artifactDigest,
		payloadDigest:            facts.payloadDigest,
		derivationSpecDigest:     facts.derivationSpecDigest,
		outputID:                 facts.outputID,
		runtimeCommand:           copyResolvedRuntimeCommand(facts.runtimeCommand),
		semanticEnvironment:      copyStringMap(facts.semanticEnvironment),
		mounts:                   copyResolvedMountPlans(facts.mounts),
		networkAccess:            facts.networkAccess,
		authority:                copyResolvedAuthorityPlan(facts.authority),
		runtimeSupportDigest:     facts.runtimeSupportDigest,
		runtimeIdentityTmpfsSize: facts.runtimeIdentityTmpfsSize,
		jobEnvelope:              copyResolvedJobEnvelope(facts.jobEnvelope),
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
		trust:               facts.trust,
	}
	facts.payloadBytes = nil
	facts.runtimeSupportBytes = nil
	facts.mounts = nil
	facts.trust = resolvedTrustMaterial{}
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
	spireSocketPath, err := normalizeAbsoluteSubmitPath("SPIRE workload API socket", config.spireWorkloadAPISocketPath)
	if err != nil {
		return normalizedSubmitPlacementFacts{}, err
	}
	spireSourceDir := filepath.Dir(spireSocketPath)
	if !filepath.IsAbs(spireSourceDir) {
		return normalizedSubmitPlacementFacts{}, fmt.Errorf("SPIRE workload API source directory must be absolute")
	}
	datacenter := strings.TrimSpace(config.datacenter)
	if datacenter == "" {
		return normalizedSubmitPlacementFacts{}, fmt.Errorf("Nomad datacenter is required")
	}
	return normalizedSubmitPlacementFacts{
		stagingRootDir: stagingRootDir,
		resultsRootDir: resultsRootDir,
		spireSourceDir: spireSourceDir,
		datacenter:     datacenter,
	}, nil
}

func newHostMaterializationContext(stagingRootDir string, _ string, owner executionPlatformStateOwner, spireSourceDir string, datacenter string) hostMaterializationContext {
	return hostMaterializationContext{
		stagingRootDir: stagingRootDir,
		owner:          owner,
		spireSourceDir: spireSourceDir,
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
	workloadVaultPlan := prepared.workloadVaultPlan
	workloadZoneVaultConfigDigest := strings.TrimSpace(prepared.workloadZoneVaultConfigRef.Digest)
	runtimeIdentityTmpfsSize := config.runtimeIdentityTmpfsSize
	var supervisorOptions []string
	withoutIdentity := runtimeProfile.agent != nil
	if withoutIdentity {
		// The run gets the owner's limits, and from here on nothing of the
		// workload-zone Vault that admission read: every value of the plan
		// that would carry some of it is built from these empty ones.
		resources.cpu, resources.memoryMB = runtimeProfile.agent.cpu, runtimeProfile.agent.memoryMB
		timeoutSeconds = runtimeProfile.agent.timeoutSeconds
		workloadVaultPlan = esconfig.ResolvedWorkloadVaultAuthPlan{}
		workloadZoneVaultConfigDigest = ""
		runtimeIdentityTmpfsSize = 0
		supervisorOptions = agentSupervisorOptions()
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

	trust, trustErr := captureWorkloadTrustMaterial(workloadVaultPlan, s.cfg.SystemCABundleFile)
	if trustErr != nil {
		return resolvedExecution{}, &Error{
			Status:  http.StatusInternalServerError,
			Code:    codeSubmissionFailed,
			Message: "stage workload vault trust material failed",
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
	workloadVault := resolvedWorkloadVaultPlan{
		mode:        strings.TrimSpace(string(workloadVaultPlan.Mode)),
		address:     strings.TrimSpace(workloadVaultPlan.Address),
		authMount:   strings.TrimSpace(workloadVaultPlan.AuthMount),
		authRole:    strings.TrimSpace(workloadVaultPlan.AuthRole),
		jwtAudience: strings.TrimSpace(workloadVaultPlan.JWTAudience),
	}
	trustFlags := stagedWorkloadTrustMaterial{
		vaultCACert:       len(trust.vaultCACertBytes) > 0,
		workloadTLSBundle: len(trust.workloadTLSBundleBytes) > 0,
	}
	authority := resolvedAuthorityPlan{
		runtimeProfileName:            profile.name,
		withoutIdentity:               withoutIdentity,
		codexCredential:               resolveCodexCredentialLocation(runtimeProfile.env),
		workloadVault:                 workloadVault,
		workloadZoneVaultConfigDigest: workloadZoneVaultConfigDigest,
		trustMaterial:                 trustFlags,
	}
	var semanticEnvironment map[string]string
	if withoutIdentity {
		semanticEnvironment = agentSemanticRuntimeEnvironment(prepared.admittedRequest.Invocation.Env, prepared.admittedRequest.Invocation.ArtifactDigest)
	} else {
		semanticEnvironment = resolvedSemanticRuntimeEnvironment(
			prepared.admittedRequest.Invocation.Env,
			runtimeProfile.env,
			prepared.admittedRequest.Invocation.ArtifactDigest,
			workloadVault,
			trustFlags,
		)
	}
	plan := newResolvedExecutionPlan(resolvedPlanFacts{
		requestSchemaVersion:     prepared.admittedRequest.SchemaVersion,
		invocationSchemaVersion:  prepared.admittedRequest.Invocation.SchemaVersion,
		mode:                     prepared.admittedRequest.Mode,
		timeoutSeconds:           timeoutSeconds,
		resources:                resources,
		runtimeProfile:           profile,
		artifactDigest:           prepared.admittedRequest.Invocation.ArtifactDigest,
		payloadDigest:            prepared.artifact.payloadDigest,
		derivationSpecDigest:     prepared.admittedRequest.Invocation.DerivationSpecDigest,
		outputID:                 prepared.admittedRequest.Invocation.OutputID,
		runtimeCommand:           newResolvedRuntimeCommand(prepared.admittedRequest.Invocation.Argv, timeoutSeconds, supervisorOptions...),
		semanticEnvironment:      semanticEnvironment,
		mounts:                   mountPlans,
		networkAccess:            prepared.artifact.networkAccess,
		authority:                authority,
		runtimeSupportDigest:     runtimeSupportDigest,
		runtimeIdentityTmpfsSize: runtimeIdentityTmpfsSize,
		jobEnvelope:              resolvedJobEnvelopeForProfile(runtimeProfile),
	})
	materialFacts := resolvedMaterialFacts{
		payloadBytes:        payloadBytes,
		runtimeSupportBytes: runtimeSupportBytes,
		mounts:              mountMaterial,
		trust:               trust,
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
		placement.spireSourceDir,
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

func captureWorkloadTrustMaterial(plan esconfig.ResolvedWorkloadVaultAuthPlan, systemCABundleFile string) (resolvedTrustMaterial, error) {
	vaultCA := normalizePEMForRuntimeFile(plan.CABundlePEM)
	if len(vaultCA) == 0 {
		return resolvedTrustMaterial{}, nil
	}
	if int64(len(vaultCA)) > maxWorkloadVaultCABytes {
		return resolvedTrustMaterial{}, fmt.Errorf("workload Vault CA bundle exceeds the governed limit")
	}
	systemCA, err := readSystemCABundle(systemCABundleFile)
	if err != nil {
		return resolvedTrustMaterial{}, err
	}
	combined := appendNormalizedPEMBundle(systemCA, vaultCA)
	if int64(len(combined)) > maxWorkloadTLSBundleBytes {
		return resolvedTrustMaterial{}, fmt.Errorf("workload TLS CA bundle exceeds the governed limit")
	}
	return resolvedTrustMaterial{
		vaultCACertBytes:       vaultCA,
		workloadTLSBundleBytes: combined,
	}, nil
}

func validateResolvedExecutionMaterialBudget(facts resolvedMaterialFacts) error {
	var total int64
	components := [][]byte{facts.payloadBytes, facts.runtimeSupportBytes, facts.trust.vaultCACertBytes, facts.trust.workloadTLSBundleBytes}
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

func resolvedSemanticRuntimeEnvironment(invocation map[string]string, profileEnvironment map[string]string, artifactDigest string, vault resolvedWorkloadVaultPlan, trust stagedWorkloadTrustMaterial) map[string]string {
	environment := make(map[string]string, len(invocation)+len(profileEnvironment)+13)
	for key, value := range invocation {
		environment[key] = value
	}
	for key, value := range profileEnvironment {
		environment[key] = value
	}
	environment["EXEC_ARTIFACT_DIGEST"] = artifactDigest
	environment["EXEC_WORK_DIR"] = executionRuntimeWorkDir
	environment["SERVICE_ID"] = "execution"
	environment["VAULT_ADDR"] = vault.address
	if trust.vaultCACert {
		environment["VAULT_CACERT"] = executionRuntimePlatformDir + "/" + executionWorkloadVaultCAName
	}
	if trust.workloadTLSBundle {
		environment["SSL_CERT_FILE"] = executionRuntimePlatformDir + "/" + executionWorkloadTLSBundleName
	}
	environment["EXEC_WORKLOAD_VAULT_AUTH_MODE"] = vault.mode
	environment["EXEC_WORKLOAD_VAULT_AUTH_MOUNT"] = vault.authMount
	environment["EXEC_WORKLOAD_VAULT_AUTH_ROLE"] = vault.authRole
	environment["EXEC_WORKLOAD_VAULT_JWT_AUDIENCE"] = vault.jwtAudience
	return environment
}

// agentSemanticRuntimeEnvironment is the environment of a run on the agent
// profile. It holds nothing of a workload identity or the workload-zone
// Vault, and no variable that says so either: the supervisor learns it from
// its arguments (agentSupervisorOptions).
func agentSemanticRuntimeEnvironment(invocation map[string]string, artifactDigest string) map[string]string {
	environment := make(map[string]string, len(invocation)+5)
	for key, value := range invocation {
		environment[key] = value
	}
	environment["EXEC_ARTIFACT_DIGEST"] = artifactDigest
	environment["EXEC_WORK_DIR"] = executionRuntimeWorkDir
	environment["SERVICE_ID"] = "execution"
	environment["HOME"] = executionRuntimeHomeDir
	environment["TMPDIR"] = executionRuntimeTemporaryDir
	return environment
}

// agentStartAllowance is how much longer than its time limit Nomad lets a run
// on the agent profile exist. Nomad counts from the allocation's creation, so
// it covers pulling the image and preparing the run's folders, and the
// supervisor stops the workload well before Nomad does.
const agentStartAllowance = 600 * time.Second

// An agent's result can be large, so a run on the agent profile that is told to
// stop has agentTimeToFinish before the supervisor kills it. Nomad kills the
// container agentKillTimeout after it told the supervisor to stop: the rest is
// for the supervisor to hand the run's files back. Nomad caps it at the host's
// max_kill_timeout, by default also 30 seconds.
const (
	agentTimeToFinish = 20 * time.Second
	agentKillTimeout  = 30 * time.Second
)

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
			killTimeout:         int64(agentKillTimeout),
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
	mountInputs := resolvedRuntimeMountInputs{}
	networkMode := "none"
	if plan.authority.withoutIdentity {
		// No endpoint, no identity workspace and no SPIRE folder. And no
		// network: until WI-4 the only one there is reaches the workload-zone
		// Vault, so whatever the plan says, this run stays off it.
		layout.runtimeIdentity = runtimeIdentityHandoff{}
	} else {
		environment[layout.runtimeIdentity.endpointEnvKey] = layout.runtimeIdentity.endpointURI
		mountInputs.identityTmpfsSize = plan.runtimeIdentityTmpfsSize
		mountInputs.spireSourceDir = host.spireSourceDir
		if plan.networkAccess {
			networkMode = "bridge"
		}
	}
	authority := newExecutionAuthorityHandoffProjectionFromResolvedPlan(plan.authority, layout.runtimeIdentity)
	return resolvedRunProjection{
		runID:              locator.RunID,
		jobID:              locator.JobID(),
		submitter:          submitter,
		layout:             layout,
		runtimeCommand:     copyResolvedRuntimeCommand(plan.runtimeCommand),
		runtimeImage:       plan.runtimeProfile.image,
		environment:        environment,
		mounts:             copyResolvedMountPlans(plan.mounts),
		networkMode:        networkMode,
		resources:          plan.resources,
		runtimeMountInputs: mountInputs,
		jobEnvelope:        copyResolvedJobEnvelope(plan.jobEnvelope),
		datacenters:        []string{host.datacenter},
		artifactDigest:     plan.artifactDigest,
		derivationDigest:   plan.derivationSpecDigest,
		outputID:           plan.outputID,
		authorityHandoff:   authority,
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
		runtimeMountInputs:   run.runtimeMountInputs,
		jobEnvelope:          copyResolvedJobEnvelope(run.jobEnvelope),
		datacenters:          copyStringSlice(run.datacenters),
		artifactDigest:       run.artifactDigest,
		mountArtifactDigests: mountArtifactDigestsMeta(run.mounts),
		derivationDigest:     run.derivationDigest,
		outputID:             run.outputID,
		authorityMetadata: executionAuthorityMetadataProjection{
			runtimeProfileName:            run.authorityHandoff.runtimeProfileName,
			withoutIdentity:               run.authorityHandoff.withoutIdentity,
			workloadZoneVaultConfigDigest: run.authorityHandoff.workloadZoneVaultConfigDigest,
		},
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
