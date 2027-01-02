package admission

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"execution-substrate/es/admission/internal/grantcaller"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
	"execution-substrate/es/internal/runidentity"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/observability"
)

const (
	defaultSubmitCPU               = 10
	defaultSubmitMemoryMB          = 128
	platformStateOwnerUIDEnvKey    = "EXEC_PLATFORM_STATE_OWNER_UID"
	platformStateOwnerGIDEnvKey    = "EXEC_PLATFORM_STATE_OWNER_GID"
	platformStateOwnerSchemaEnvKey = "EXEC_PLATFORM_STATE_OWNER_SCHEMA"
	platformStateOwnerSchema       = "v1"
)

type nomadClient struct {
	baseURL    *url.URL
	datacenter string
	// token is ES's Nomad ACL client token secret, read once at startup from
	// nomad.token_file. It is sent only in the X-Nomad-Token header.
	token  string
	client *http.Client
}

type nomadJobRegisterResponse struct {
	EvalID string `json:"EvalID"`
}

func (s *Service) Submit(ctx context.Context, req PrepareRequest) (_ SubmitResult, refusal *Error) {
	ctx, decision := s.beginDecision(ctx, OperationSubmit)
	defer decision.close(ctx, &refusal)
	// Every run records its submitter, the caller that submitted it
	// (contracts section 4, run submitter). The ES API always hands
	// admission the caller of the connection; a context without one submits
	// nothing.
	submitter := grantcaller.From(ctx)
	if submitter.Principal() == "" {
		return SubmitResult{}, &Error{
			Status:  http.StatusInternalServerError,
			Code:    codeSubmissionFailed,
			Message: "execution submission has no authenticated caller",
		}
	}
	// A request that ended before ES asked for anything, for example because its
	// body came too late, says nothing about EGS, ARS or Nomad.
	if ctx.Err() != nil {
		return SubmitResult{}, requestEndedSubmissionError(ctx, nil)
	}
	resolved, resolveErr := s.resolveExecutionForSubmit(ctx, req)
	// A refusal returned while the request was still live keeps its own answer.
	if ctx.Err() != nil {
		return SubmitResult{}, requestEndedSubmissionError(ctx, resolveErr)
	}
	if resolveErr != nil {
		return SubmitResult{}, resolveErr
	}
	// Both questions come before the admit, so a run that does not start
	// leaves nothing behind.
	laneNetwork, laneErr := s.readyLane(ctx, resolved.plan.lane)
	if ctx.Err() != nil {
		return SubmitResult{}, requestEndedSubmissionError(ctx, laneErr)
	}
	if laneErr != nil {
		return SubmitResult{}, laneErr
	}
	decision.at(stageNomadAccess)
	accessErr := s.nomadClient.verifyAccessControl(ctx)
	if ctx.Err() != nil {
		return SubmitResult{}, requestEndedSubmissionError(ctx, accessErr)
	}
	if accessErr != nil {
		return SubmitResult{}, accessErr
	}
	locator, locatorErr := newExecutionLocator()
	if locatorErr != nil {
		return SubmitResult{}, &Error{
			Status:  http.StatusInternalServerError,
			Code:    codeSubmissionFailed,
			Message: "generate run id failed",
		}
	}
	// Every check of the request has passed. The record holds the admit before
	// ES does anything for the run.
	if recordErr := decision.admit(ctx, locator); recordErr != nil {
		return SubmitResult{}, recordErr
	}
	submitJobCalled := false
	if decision.hasRunRecords() {
		defer func() {
			recovered := recover()
			if recovered != nil {
				panic(recovered)
			}
			if !submitJobCalled {
				decision.setRunHandoff(controlstate.HandoffNeverTaken)
			}
		}()
	}
	run := newResolvedRunProjection(resolved.plan, resolved.host, submitter, locator)
	run.attachTo(laneNetwork)
	roots, rootsErr := qualifyExecutionRoots(resolved.custodyPlacement.stagingRootDir, resolved.custodyPlacement.resultsRootDir, nil)
	if rootsErr != nil {
		return SubmitResult{}, stagingClaimSubmissionError(rootsErr)
	}
	defer func() {
		_ = roots.close()
	}()
	rootOwner, rootsErr := roots.owner()
	if rootsErr != nil || rootOwner != resolved.host.owner {
		return SubmitResult{}, stagingClaimSubmissionError(rootsErr)
	}
	if rootsErr := roots.reobserve(); rootsErr != nil {
		return SubmitResult{}, stagingClaimSubmissionError(rootsErr)
	}
	stagingRoot, rootsErr := roots.takeStagingQualifiedDirectory()
	if rootsErr != nil {
		return SubmitResult{}, stagingClaimSubmissionError(rootsErr)
	}
	custody, custodyErr := claimStagingCustodyFromQualifiedRoot(stagingRoot, locator.RunID, resolved.host.owner)
	if custodyErr != nil {
		return SubmitResult{}, stagingClaimSubmissionError(custodyErr)
	}
	if closeErr := roots.close(); closeErr != nil {
		_ = custody.close()
		return SubmitResult{}, stagingClaimSubmissionError(closeErr)
	}
	defer func() {
		_ = custody.close()
	}()

	// Every post-claim return closes descriptors and retains the visible run
	// root. Close errors never replace the primary failure or a successful Nomad
	// receipt. The reserved runtime-identity workspace is provisioned as tmpfs
	// and is not host-backed by the submit path.

	stage, stageErr := materializeExecutionInputs(ctx, custody, run, resolved.material)
	if stageErr != nil {
		return SubmitResult{}, stageErr
	}
	authorityHandoff := buildResolvedExecutionAuthorityHandoff(run.authorityHandoff)
	jobSpec := buildNomadJobSpec(run.nomadJobProjection(stage.mounts))
	if err := custody.revalidateBeforeHandoff(ctx); err != nil {
		if ctx.Err() != nil {
			return SubmitResult{}, requestEndedSubmissionError(ctx, nil)
		}
		return SubmitResult{}, &Error{
			Status:  http.StatusInternalServerError,
			Code:    codeSubmissionFailed,
			Message: "stage artifact payload failed",
		}
	}
	// The last step before the register: a revocation EGS started serving
	// since the admission's first trust read stops the run here.
	if trustErr := s.recheckTrustBeforeRegister(ctx, resolved.trustSubjects); trustErr != nil {
		return SubmitResult{}, trustErr
	}

	_, submitErr := s.nomadClient.submitJob(ctx, jobSpec)
	submitJobCalled = true
	if submitErr != nil {
		decision.notConfirmed()
		return SubmitResult{}, &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeSubmissionFailed,
			Message: "execution submission failed",
		}
	}
	decision.setRunHandoff(controlstate.HandoffConfirmed)
	return SubmitResult{
		Success:          true,
		Submitted:        true,
		RunID:            locator.RunID,
		Status:           "submitted",
		AuthorityHandoff: &authorityHandoff,
	}, nil
}

// requestEndedSubmissionError answers a Submit whose context ended while ES
// resolved the run, checked Nomad's access control, staged or checked the run's
// files, or stored the trust floor of its second trust read. ES has sent nothing
// to Nomad by then, so the status is 500: with 503, the caller would have to look
// in Nomad.
//
// stepErr is the refusal of the step that ran when the context ended, or nil.
// It stays the answer when the time limit ended the Submit. If the limit cut off
// a request to EGS, ARS or Nomad, that is the refusal ES gives whenever this
// request fails.
func requestEndedSubmissionError(ctx context.Context, stepErr *Error) *Error {
	message := "the request ended before ES sent the run to Nomad, so no run was started: submit again"
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, context.DeadlineExceeded):
		if stepErr != nil {
			return stepErr
		}
		message = "ES ran out of time before it sent the run to Nomad, so no run was started: submit again, with fewer files in the mounts if this repeats"
	case errors.Is(cause, callerauth.ErrMoreData):
		message = "more data arrived on the connection before ES answered, so no run was started: submit again, and send nothing more until the answer arrives"
	}
	return &Error{
		Status:  http.StatusInternalServerError,
		Code:    codeSubmissionFailed,
		Message: message,
	}
}

func stagingClaimSubmissionError(_ error) *Error {
	return &Error{
		Status:  http.StatusInternalServerError,
		Code:    codeSubmissionFailed,
		Message: "claim execution staging root failed",
	}
}

func (s *Service) fetchPayloadBytes(ctx context.Context, payloadDigest string) ([]byte, *Error) {
	payload, _, publicErr := s.fetchPayloadBytesWithin(ctx, payloadDigest, maxPrimaryPayloadBytes)
	return payload, publicErr
}

// fetchPayloadBytesWithin returns payload bytes only after they hash to the
// signed payload digest; see fetchVerifiedARSBlob.
func (s *Service) fetchPayloadBytesWithin(ctx context.Context, payloadDigest string, limit int64) ([]byte, error, *Error) {
	payload, fetchErr := s.fetchVerifiedARSBlob(ctx, payloadDigest, arsBlobViewBytes, limit)
	if fetchErr == nil {
		return payload, nil, nil
	}
	unavailable := func(message string) *Error {
		return &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codePayloadUnavailable,
			Message: message,
		}
	}
	switch fetchErr.failure {
	case arsBlobRequestFailed, arsBlobReadFailed:
		return nil, fetchErr.cause, unavailable("artifact payload read failed")
	case arsBlobUnexpectedStatus:
		return nil, nil, unavailable(fmt.Sprintf("artifact payload read returned status %d", fetchErr.status))
	case arsBlobDigestMismatch:
		return nil, fetchErr.cause, unavailable(artifactPayloadDigestMismatchMessage)
	default:
		return nil, nil, unavailable("artifact payload is unavailable")
	}
}

func resolveTaskResources(resources *ExecutionResources) (cpu int, memoryMB int) {
	if resources == nil {
		return defaultSubmitCPU, defaultSubmitMemoryMB
	}
	return resources.CPU, resources.MemoryMB
}

func buildNomadJobSpec(projection resolvedNomadJobProjection) map[string]any {
	jobMeta := executionAuthorityMetadata(projection.authorityMetadata)
	jobMeta["run_id"] = projection.runID
	jobMeta[runSubmitterMetaKey] = projection.submitter.Principal()

	taskConfig := map[string]any{
		"image":        projection.runtimeImage,
		"command":      projection.runtimeCommand.executable,
		"args":         copyStringSlice(projection.runtimeCommand.arguments),
		"privileged":   projection.jobEnvelope.privileged,
		"security_opt": copyStringSlice(projection.jobEnvelope.securityOptions),
	}

	taskConfig["mounts"] = projection.layout.runtimeMountSpecs(projection.runtimeMountInputs, projection.stagedMounts)
	taskConfig["network_mode"] = projection.networkMode

	task := map[string]any{
		"Name":   projection.jobEnvelope.taskName,
		"Driver": projection.jobEnvelope.driver,
		"User":   projection.jobEnvelope.user,
		"Config": taskConfig,
		"Env":    copyStringMap(projection.environment),
		"Resources": map[string]any{
			"CPU":      projection.resources.cpu,
			"MemoryMB": projection.resources.memoryMB,
		},
		"Meta": nomadTaskMeta(projection),
	}
	group := map[string]any{
		"Name":  projection.jobEnvelope.groupName,
		"Count": projection.jobEnvelope.groupCount,
		"RestartPolicy": map[string]any{
			"Attempts": projection.jobEnvelope.restartPolicy.attempts,
			"Mode":     projection.jobEnvelope.restartPolicy.mode,
			"Interval": projection.jobEnvelope.restartPolicy.interval,
			"Delay":    projection.jobEnvelope.restartPolicy.delay,
		},
		"ReschedulePolicy": map[string]any{
			"Attempts":      projection.jobEnvelope.reschedulePolicy.attempts,
			"Unlimited":     projection.jobEnvelope.reschedulePolicy.unlimited,
			"Delay":         projection.jobEnvelope.reschedulePolicy.delay,
			"DelayFunction": projection.jobEnvelope.reschedulePolicy.delayFunction,
			"MaxDelay":      projection.jobEnvelope.reschedulePolicy.maxDelay,
		},
		"Tasks": []any{task},
	}
	job := map[string]any{
		"ID":          projection.jobID,
		"Name":        projection.jobID,
		"Namespace":   nomadSubmitNamespace,
		"Meta":        jobMeta,
		"Type":        projection.jobEnvelope.jobType,
		"Datacenters": copyStringSlice(projection.datacenters),
		"TaskGroups":  []any{group},
	}
	if container := projection.jobEnvelope.agentContainer; container.selected {
		applyAgentContainer(job, group, task, taskConfig, container)
	}
	if projection.lane.selected() {
		applyLane(jobMeta, task, projection.lane)
	}
	return map[string]any{"Job": job}
}

// The least Nomad an agent run is placed on, the version every setting of
// applyAgentContainer was checked with. Nomad's API ignores a field it does
// not know, so an older Nomad could start the run without its time limit.
// The constraint is one every Nomad knows, and an older one never places the
// run.
const agentMinimumNomadVersion = "2.1.1"

// applyAgentContainer writes the agent container into the parts of a run's
// job (contracts.md section 6, agent runtime profile). Only a run on the
// agent profile gets it.
func applyAgentContainer(job map[string]any, group map[string]any, task map[string]any, taskConfig map[string]any, container resolvedAgentContainer) {
	job["Constraints"] = []any{
		map[string]any{"LTarget": "${attr.nomad.version}", "Operand": "semver", "RTarget": ">= " + agentMinimumNomadVersion},
	}
	// Nomad kills the run at this age even when the supervisor does not.
	group["MaxRunDuration"] = container.maxRunDuration
	task["KillTimeout"] = container.killTimeout
	// Without it Docker sends the signal that the image names. Programs ignore
	// some of those unless they ask for them, so a stop that comes before the
	// supervisor does would be lost.
	task["KillSignal"] = "SIGTERM"
	task["LogConfig"] = map[string]any{"MaxFiles": 10, "MaxFileSizeMB": 10}

	// The supervisor takes the place of the image's entrypoint, and the
	// image's health check is off, so no program of the image runs as root.
	taskConfig["entrypoint"] = []any{taskConfig["command"]}
	delete(taskConfig, "command")
	taskConfig["healthchecks"] = map[string]any{"disable": true}

	taskConfig["readonly_rootfs"] = true
	// The supervisor needs these as root to prepare the run's folders (chown,
	// dac_override, fowner), to start the workload as its own user without
	// privileges (setgid, setuid, setpcap) and to stop it (kill). The
	// workload has none.
	taskConfig["cap_drop"] = []string{"all"}
	taskConfig["cap_add"] = []string{"chown", "dac_override", "fowner", "kill", "setgid", "setpcap", "setuid"}
	taskConfig["pids_limit"] = container.processLimit
	taskConfig["cpu_hard_limit"] = true
	// An init process reaps finished background processes, which would
	// otherwise count toward the process limit until the run ends.
	taskConfig["init"] = true
	// Docker deletes its older log file when the newer one is full, whether or
	// not Nomad has copied it. These sizes let Nomad fall far behind a run that
	// prints fast. Nomad's Docker driver takes the settings only as a list of
	// maps.
	taskConfig["logging"] = map[string]any{
		"type":   "json-file",
		"config": []any{map[string]any{"max-file": "2", "max-size": "256m"}},
	}
	mounts, _ := taskConfig["mounts"].([]any)
	taskConfig["mounts"] = append(mounts, map[string]any{
		"type":     "tmpfs",
		"target":   "/tmp",
		"readonly": false,
		"tmpfs_options": map[string]any{
			"size": container.temporaryFilesBytes,
			"mode": 0o1777,
		},
	})
}

// runIdentityName is the name of the run identity in a job. Nomad puts the
// identity into the run as NOMAD_TOKEN_ and this name.
const runIdentityName = "run"

// applyLane writes what a run gets from its lane into its job, beside the
// network: the lane's variables, and for an add-on the two facts that the lookup
// reads (contracts.md, section 10A). ES never holds the run identity: a variable
// that refers to it holds a name that Nomad replaces when it starts the run.
func applyLane(jobMeta map[string]any, task map[string]any, lane resolvedLane) {
	if lane.addon != "" {
		jobMeta[runAddonMetaKey] = lane.addon
		jobMeta[runAddonScopeMetaKey] = lane.scope
	}
	environment, _ := task["Env"].(map[string]string)
	if environment == nil {
		environment = map[string]string{}
	}
	for _, variable := range lane.variables {
		switch variable := variable.(type) {
		case esconfig.StaticVariable:
			environment[variable.Name] = variable.Value
		case esconfig.RunIdentityVariable:
			environment[variable.Name] = "${NOMAD_TOKEN_" + runIdentityName + "}"
			task["Identities"] = []any{map[string]any{
				"Name":     runIdentityName,
				"Audience": []string{runidentity.Audience},
				"Env":      true,
			}}
		}
	}
	task["Env"] = environment
}

// nomadTaskMetaMountArtifactDigestsKey names the task meta key that holds a
// run's mount artifact digests (mountArtifactDigestsMeta). Only a run with
// mounts has it.
const nomadTaskMetaMountArtifactDigestsKey = "mount_artifact_digests"

// nomadTaskMeta is the task meta of a run's job: the run ID and the main
// artifact digest, which the revocation runbook's step 5 lists, the
// derivation spec digest and the output ID, and, for a run with mounts, the
// mounts' artifact digests.
func nomadTaskMeta(projection resolvedNomadJobProjection) map[string]any {
	meta := map[string]any{
		"run_id":                 projection.runID,
		"artifact_digest":        projection.artifactDigest,
		"derivation_spec_digest": projection.derivationDigest,
		"output_id":              projection.outputID,
	}
	if projection.mountArtifactDigests != "" {
		meta[nomadTaskMetaMountArtifactDigestsKey] = projection.mountArtifactDigests
	}
	return meta
}

func newNomadClient(cfg esconfig.NomadConfig) (*nomadClient, error) {
	baseURL, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	token, err := loadNomadToken(cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	tlsConfig, err := newNomadTLSConfig(cfg)
	if err != nil {
		return nil, err
	}

	return &nomadClient{
		baseURL:    baseURL,
		datacenter: strings.TrimSpace(cfg.Datacenter),
		token:      token,
		client: &http.Client{
			Timeout: time.Duration(cfg.TimeoutSeconds) * time.Second,
			// TODO: Nomad is treated as an external execution dependency in this
			// 		 slice, so traceparent propagation remains disabled explicitly.
			// 		 Future external dependencies must make the same propagation decision
			// 		 deliberately rather than inheriting internal behavior silently.
			Transport:     observability.WrapRoundTripper("execution", "nomad", false, newNomadTransport(tlsConfig)),
			CheckRedirect: refuseNomadRedirect,
		},
	}, nil
}

// newNomadTransport is the transport for every request that carries ES's
// Nomad token. It uses no proxy, so the token reaches only the configured
// Nomad address, and only over a connection that passed tlsConfig's checks
// (see newNomadTLSConfig).
func newNomadTransport(tlsConfig *tls.Config) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = tlsConfig
	return transport
}

// refuseNomadRedirect keeps a redirect answer as the response instead of
// following it: following would send ES's token to whatever the redirect
// names. Every Nomad call then sees a non-200 status and fails closed.
func refuseNomadRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func (c *nomadClient) submitJob(ctx context.Context, jobSpec map[string]any) (string, error) {
	body, err := json.Marshal(jobSpec)
	if err != nil {
		return "", fmt.Errorf("marshal nomad job: %w", err)
	}

	request, err := c.newJobRequest(ctx, http.MethodPost, "/v1/jobs", nil, strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")

	response, err := c.client.Do(request)
	if err != nil {
		return "", fmt.Errorf("submit nomad job: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("submit nomad job: unexpected status %d", response.StatusCode)
	}

	var payload nomadJobRegisterResponse
	if err := decodeBoundedCompatibleJSONDocumentResponse(response, &payload); err != nil {
		return "", fmt.Errorf("decode nomad submit response: %w", err)
	}
	if strings.TrimSpace(payload.EvalID) == "" {
		return "", fmt.Errorf("submit nomad job: missing eval id")
	}
	return strings.TrimSpace(payload.EvalID), nil
}
