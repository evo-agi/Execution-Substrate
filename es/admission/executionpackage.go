package admission

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
)

const (
	executionPayloadStageDirName   = "payload"
	executionRunStageDirName       = "run"
	executionResultStageDirName    = "result"
	executionMountsStageDirName    = "mounts"
	executionPayloadArchiveName    = "artifact.tar.gz"
	executionRuntimePayloadRoot    = "/execution/staged"
	executionRuntimeRunRoot        = "/execution/run"
	executionRuntimePlatformDir    = executionRuntimeRunRoot + "/platform"
	executionRuntimeWorkDir        = executionRuntimeRunRoot + "/work"
	executionRuntimeResultDir      = executionRuntimeRunRoot + "/result"
	executionRuntimeEntrypointPath = executionRuntimeWorkDir + "/entrypoint"
	executionRuntimeHomeDir        = executionRuntimeRunRoot + "/home"
	executionRuntimeTemporaryDir   = executionRuntimeRunRoot + "/tmp"
	executionRuntimeSupportName    = "es-runtime-support"
	executionRuntimeSupportPath    = executionRuntimePlatformDir + "/" + executionRuntimeSupportName
)

// executionPackageLayout localizes the current ES-owned mapping between a
// run-scoped host staging tree and the container-visible runtime layout used by
// the bounded submit slice.
type executionPackageLayout struct {
	runID              string
	stageRootDir       string
	payloadStageDir    string
	payloadArchivePath string
	runStageDir        string
	platformStageDir   string
	resultStageDir     string
	runtimeSupportPath string
	mountsStageRootDir string
	runtimePayloadRoot string
	runtimeRunRoot     string
	runtimePlatformDir string
	runtimeWorkDir     string
	runtimeResultDir   string
	runtimeEntrypoint  string
}

type stagedExecutionInputs struct {
	layout executionPackageLayout
	mounts []stagedRuntimeMount
}

type resolvedRuntimeCommand struct {
	privateExecutionValue
	executable string
	arguments  []string
}

// newResolvedRuntimeCommand is the supervisor's command line for a run. It
// tells the supervisor that the run has no workload identity, as no run has.
// agentOptions are the options only a run on the agent profile has
// (agentSupervisorOptions).
func newResolvedRuntimeCommand(workloadArgv []string, timeoutSeconds int, agentOptions ...string) resolvedRuntimeCommand {
	arguments := []string{
		"supervisor",
		"--payload-archive", executionRuntimePayloadRoot + "/" + executionPayloadArchiveName,
		"--work-dir", executionRuntimeWorkDir,
		"--result-dir", executionRuntimeResultDir,
		"--entrypoint", executionRuntimeEntrypointPath,
		"--timeout-seconds", strconv.Itoa(timeoutSeconds),
		"--no-identity",
	}
	arguments = append(arguments, agentOptions...)
	arguments = append(arguments, "--")
	return resolvedRuntimeCommand{
		executable: executionRuntimeSupportPath,
		arguments:  append(arguments, workloadArgv...),
	}
}

// agentSupervisorOptions tell the supervisor of a run on the agent profile
// which folders to create for the workload alone, and which to close to it:
// those Nomad's Docker driver mounts into every container. Nomad's own API
// socket is in /secrets.
func agentSupervisorOptions() []string {
	return []string{
		"--private-dir", executionRuntimeHomeDir,
		"--private-dir", executionRuntimeTemporaryDir,
		"--closed-dir", "/alloc",
		"--closed-dir", "/local",
		"--closed-dir", "/secrets",
	}
}

func copyResolvedRuntimeCommand(command resolvedRuntimeCommand) resolvedRuntimeCommand {
	command.arguments = copyStringSlice(command.arguments)
	return command
}

func newExecutionPackageLayoutFromHost(host hostMaterializationContext, locator executionLocator) executionPackageLayout {
	stageRootDir := filepath.Join(host.stagingRootDir, locator.RunID)
	return executionPackageLayout{
		runID:              locator.RunID,
		stageRootDir:       stageRootDir,
		payloadStageDir:    filepath.Join(stageRootDir, executionPayloadStageDirName),
		payloadArchivePath: filepath.Join(stageRootDir, executionPayloadStageDirName, executionPayloadArchiveName),
		runStageDir:        filepath.Join(stageRootDir, executionRunStageDirName),
		platformStageDir:   filepath.Join(stageRootDir, executionRunStageDirName, "platform"),
		resultStageDir:     filepath.Join(stageRootDir, executionRunStageDirName, executionResultStageDirName),
		runtimeSupportPath: filepath.Join(stageRootDir, executionRunStageDirName, "platform", executionRuntimeSupportName),
		mountsStageRootDir: filepath.Join(stageRootDir, executionMountsStageDirName),
		runtimePayloadRoot: executionRuntimePayloadRoot,
		runtimeRunRoot:     executionRuntimeRunRoot,
		runtimePlatformDir: executionRuntimePlatformDir,
		runtimeWorkDir:     executionRuntimeWorkDir,
		runtimeResultDir:   executionRuntimeResultDir,
		runtimeEntrypoint:  executionRuntimeEntrypointPath,
	}
}

func reservedExecutionRuntimePaths() []string {
	return []string{
		executionRuntimePayloadRoot,
		executionRuntimeRunRoot,
		runtimeIdentityWorkspaceRoot,
	}
}

func (l executionPackageLayout) stagePayload(custody *stagingCustody, payloadBytes []byte) error {
	for _, dir := range []string{
		executionPayloadStageDirName,
		executionRunStageDirName,
		executionRunStageDirName + "/platform",
		executionRunStageDirName + "/" + executionResultStageDirName,
	} {
		if err := custody.ensureDirectory(dir, stableStageDirMode); err != nil {
			return err
		}
	}
	return custody.writeFile(executionPayloadStageDirName+"/"+executionPayloadArchiveName, payloadBytes, retainedResultBundleFileMode)
}

func (l executionPackageLayout) mountStageDir(index int) string {
	return filepath.Join(l.mountsStageRootDir, fmt.Sprintf("%02d", index))
}

func (l executionPackageLayout) mountArchivePath(index int) string {
	return filepath.Join(l.mountStageDir(index), executionPayloadArchiveName)
}

func (l executionPackageLayout) mountContentsDir(index int) string {
	return filepath.Join(l.mountStageDir(index), "contents")
}

func (l executionPackageLayout) stageCapturedRuntimeSupportBinary(custody *stagingCustody, content []byte) error {
	return custody.writeFile(executionRunStageDirName+"/platform/"+executionRuntimeSupportName, content, stableStageExecFileMode)
}

func pathJoin(elements ...string) string {
	return filepath.ToSlash(filepath.Join(elements...))
}

func (l executionPackageLayout) runtimeMountSpecs(stagedMounts []stagedRuntimeMount) []any {
	mounts := []any{
		map[string]any{
			"type":     "bind",
			"source":   l.payloadStageDir,
			"target":   l.runtimePayloadRoot,
			"readonly": true,
		},
		map[string]any{
			"type":     "bind",
			"source":   l.runStageDir,
			"target":   l.runtimeRunRoot,
			"readonly": false,
		},
	}
	for _, mount := range stagedMounts {
		mounts = append(mounts, map[string]any{
			"type":     "bind",
			"source":   mount.sourceDir,
			"target":   mount.targetPath,
			"readonly": mount.readOnly,
		})
	}
	return mounts
}

func materializeExecutionInputs(custody *stagingCustody, run resolvedRunProjection, material resolvedExecutionMaterial) (stagedExecutionInputs, *Error) {
	stage := stagedExecutionInputs{layout: run.layout}
	if err := stage.layout.stagePayload(custody, material.payloadBytes); err != nil {
		return stagedExecutionInputs{}, &Error{Status: http.StatusInternalServerError, Code: codeSubmissionFailed, Message: "stage artifact payload failed"}
	}
	if err := stage.layout.stageCapturedRuntimeSupportBinary(custody, material.runtimeSupportBytes); err != nil {
		return stagedExecutionInputs{}, &Error{Status: http.StatusInternalServerError, Code: codeSubmissionFailed, Message: "stage artifact payload failed"}
	}
	mounts, mountErr := materializeValidatedRuntimeMounts(custody, stage.layout, run.mounts, material.mounts)
	if mountErr != nil {
		return stagedExecutionInputs{}, mountErr
	}
	stage.mounts = mounts
	return stage, nil
}
