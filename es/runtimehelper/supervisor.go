package runtimehelper

import (
	"archive/tar"
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"execution-substrate/es/internal/ownershipnorm"
	"execution-substrate/es/internal/runlimit"
	"execution-substrate/es/internal/staticarchive"
)

const (
	helperReadinessTimeout         = 10 * time.Second
	processKillTimeout             = 5 * time.Second
	workloadTimeoutExit            = 124
	runStartedLateExit             = 123
	markerFileMode                 = 0o640
	activeRunTraversalDirMode      = 0o711
	activePlatformTraversalDirMode = 0o711
	activeTrustFileMode            = 0o644
	privateDirMode                 = 0o700
	// How long a workload that is told to stop has to finish its result, when
	// ES names no time (--time-to-finish-seconds). Nomad kills the container 5
	// seconds after it told the supervisor to stop, and the files must be
	// handed back by then.
	defaultTimeToFinish            = 5 * time.Second
	defaultTimeToFinishWhenStopped = 2 * time.Second
	maximumTimeToFinishSeconds     = 600
	// stopNoticeTime is how long after the workload's own end a stop still
	// counts as the cause of it.
	stopNoticeTime = 250 * time.Millisecond
	// workloadOOMScoreAdjustment is the oom_score_adj of the workload.
	workloadOOMScoreAdjustment = "500"
	// workloadGoneTimeout is how long the workload's processes may take to
	// be gone once they are killed.
	workloadGoneTimeout        = 5 * time.Second
	workloadGonePollInterval   = 10 * time.Millisecond
	workloadFinishPollInterval = 100 * time.Millisecond
	signalPollInterval         = time.Millisecond
	// supervisorProcs and reservedThreads are for reserveThreads. The
	// supervisor does one thing at a time. Beside it, it waits for two
	// processes, a signal and a timer, and passes on what the run prints.
	supervisorProcs                = 2
	reservedThreads                = 9
	normalizedDirMode              = 0o750
	normalizedFileMode             = 0o640
	normalizedExecFileMode         = 0o750
	platformStateOwnerUIDEnvKey    = "EXEC_PLATFORM_STATE_OWNER_UID"
	platformStateOwnerGIDEnvKey    = "EXEC_PLATFORM_STATE_OWNER_GID"
	platformStateOwnerSchemaEnvKey = "EXEC_PLATFORM_STATE_OWNER_SCHEMA"
	platformStateOwnerSchema       = "v1"
)

var (
	writeMarkerFile = writeNewFile
	signalWorkload  = signalWorkloadProcesses

	// stopSignals are the signals that tell the supervisor to stop the run.
	// Docker sends the stop signal that the image names, SIGTERM if it names
	// none, and the image is the owner's choice. The last one is SIGRTMIN+3,
	// which images with systemd name.
	stopSignals = []os.Signal{
		syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2,
		syscall.SIGTERM, syscall.SIGWINCH, syscall.Signal(37),
	}

	errToldToStop = newExitError(128+int(syscall.SIGTERM), errors.New("told to stop"))
)

func runSupervisor(args []string) error {
	// The Go runtime ignores some of these signals until a program asks for
	// them, and the workload of a run that is told to stop must not start.
	signalCh := make(chan os.Signal, 1)
	signal.Notify(signalCh, stopSignals...)
	defer signal.Stop(signalCh)

	cfg, err := parseSupervisorArgs(args)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		return fmt.Errorf("runtime supervisor must start as 0:0")
	}

	var paths runtimePaths
	if cfg.noIdentity {
		if err := refuseIdentityEnvironment(os.Environ()); err != nil {
			return err
		}
	} else {
		var err error
		if paths, err = runtimePathsFromEnvironment(); err != nil {
			return err
		}
	}
	executablePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve runtime support path: %w", err)
	}
	platformDir := platformDirectory(cfg)
	if err := claimOnlyStart(platformDir, executablePath); err != nil {
		return err
	}
	stdout, stopped, outcome := superviseRun(cfg, paths, executablePath, signalCh)
	// The end goes on record before the log. Something can kill the supervisor
	// while it waits for the log, and that must not change how the run ended.
	ended := recordEnd(platformDir, outcome)
	if stdout != nil {
		if err := finishRunLog(stdout, platformDir, stopped, signalCh); err != nil {
			reportLogError(err)
		}
	}
	return ended
}

// superviseRun prepares the run's folders, starts the workload and returns once
// it has ended and the supervisor has done everything for it but the records of
// its end and of its log. stdout is nil when the workload cannot have printed
// anything. stopped says that Nomad told the supervisor to stop, and kills the
// container soon.
func superviseRun(cfg supervisorConfig, paths runtimePaths, executablePath string, signalCh <-chan os.Signal) (stdout *stdoutRelay, stopped bool, outcome error) {
	if err := unlessToldToStop(signalCh, func() error { return prepareRuntimeFilesystem(cfg, paths) }); err != nil {
		return nil, errors.Is(err, errToldToStop), err
	}
	reserveThreads()
	stdout, err := startStdoutRelay(os.Stdout)
	if err != nil {
		return nil, false, err
	}
	stopped, outcome = superviseWorkload(cfg, paths, executablePath, stdout.writer, signalCh)
	return stdout, stopped, outcome
}

// superviseWorkload starts the workload and returns once it has ended and its
// files are handed back.
func superviseWorkload(cfg supervisorConfig, paths runtimePaths, executablePath string, stdout *os.File, signalCh <-chan os.Signal) (stopped bool, outcome error) {
	// Without an identity there is no helper: its channel stays nil, which no
	// receive below ever gets a value from, stopHelper has nothing to do, and
	// no token can be missing.
	var helperErrCh chan error
	var askForToken func() error
	stopHelper := func() {}
	if !cfg.noIdentity {
		helperCmd := exec.Command(executablePath, "helper")
		helperCmd.Stdout = stdout
		helperCmd.Stderr = os.Stderr
		helperCmd.Env = os.Environ()
		if err := helperCmd.Start(); err != nil {
			return false, fmt.Errorf("start runtime identity helper: %w", err)
		}
		helperErrCh = make(chan error, 1)
		go func() {
			helperErrCh <- helperCmd.Wait()
			close(helperErrCh)
		}()
		stopHelper = func() {
			terminateProcess(helperCmd.Process)
			<-helperErrCh
		}

		if err := unlessToldToStop(signalCh, func() error { return waitForHelperReadiness(paths.endpointPath, helperErrCh) }); err != nil {
			terminateProcess(helperCmd.Process)
			return errors.Is(err, errToldToStop), err
		}
		askForToken = func() error { return askIdentityEndpointForToken(paths.endpointPath) }
	}

	workloadArgs := append([]string{"exec-workload", "--entrypoint", cfg.entrypoint, "--work-dir", cfg.workDir, "--"}, cfg.workloadArgv...)
	workloadCmd := exec.Command(executablePath, workloadArgs...)
	workloadCmd.Stdout = stdout
	workloadCmd.Stderr = os.Stderr
	workloadCmd.Env = os.Environ()
	if err := workloadCmd.Start(); err != nil {
		stopHelper()
		return false, fmt.Errorf("start workload process: %w", err)
	}
	workloadErrCh := make(chan error, 1)
	go func() {
		workloadErrCh <- workloadCmd.Wait()
	}()

	var timeoutCh <-chan time.Time
	if cfg.timeoutSeconds > 0 {
		timeoutCh = time.After(time.Duration(cfg.timeoutSeconds) * time.Second)
	}

	end, stopped, outcome := waitForWorkloadEnd(cfg, workloadCmd.Process, workloadErrCh, askForToken, helperErrCh, signalCh, timeoutCh)
	handBackErr := handBackRun(cfg, end)
	stopHelper()
	return stopped, combineWorkloadAndNormalizationError(outcome, handBackErr)
}

// unlessToldToStop does a step that a stop makes pointless. It returns the
// step's error, or errToldToStop once it took a stop signal from signalCh. The
// step then goes on beside the supervisor, which ends soon.
func unlessToldToStop(signalCh <-chan os.Signal, step func() error) error {
	done := make(chan error, 1)
	go func() { done <- step() }()
	select {
	case <-signalCh:
		return errToldToStop
	case err := <-done:
		return err
	}
}

// toldToStopWithin says whether a stop signal is there or comes within wait.
// Whoever stops a whole host signals the supervisor and the workload at once,
// and the supervisor can learn of the workload's end first. That workload has
// not finished its work, so its end is not one by itself.
func toldToStopWithin(signalCh <-chan os.Signal, wait time.Duration) bool {
	select {
	case <-signalCh:
		return true
	case <-time.After(wait):
	}
	// Both can be ready when the supervisor got no CPU time for a while.
	select {
	case <-signalCh:
		return true
	default:
		return false
	}
}

// toldToStopBefore says whether the supervisor was told to stop before the call.
// The signal can still be on its way to signalCh. When the supervisor cannot
// tell, it was told to stop.
func toldToStopBefore(signalCh <-chan os.Signal) bool {
	if err := waitForSignalsUnderWay(); err != nil {
		fmt.Fprintf(os.Stderr, "count the run as told to stop, because that cannot be ruled out: %v\n", err)
		return true
	}
	return toldToStopWithin(signalCh, 0)
}

// waitForWorkloadEnd waits until the workload's first process has ended by
// itself, or the run has to stop and the workload has had its time to finish.
// It returns how the workload ended, whether Nomad has told the supervisor to
// stop, which it can do after another end too, and the supervisor's own outcome.
// The first process has ended by then; others of the workload can be left.
// askForToken returns an error when the run's identity endpoint has no token,
// and is nil for a run without an identity.
func waitForWorkloadEnd(
	cfg supervisorConfig,
	workload *os.Process,
	workloadErrCh <-chan error,
	askForToken func() error,
	helperErrCh <-chan error,
	signalCh <-chan os.Signal,
	timeoutCh <-chan time.Time,
) (end ownershipnorm.WorkloadEnd, stopped bool, outcome error) {
	timeToFinish := cfg.timeToFinish
	var workloadErr error
	firstProcessEnded := false
	select {
	case workloadErr = <-workloadErrCh:
		firstProcessEnded = true
	case helperErr := <-helperErrCh:
		// Whoever stops a whole host stops the helper too.
		if stopped = toldToStopWithin(signalCh, stopNoticeTime); stopped {
			break
		}
		end = ownershipnorm.WorkloadIdentityLost
		outcome = fmt.Errorf("runtime identity helper exited unexpectedly")
		if helperErr != nil {
			outcome = fmt.Errorf("runtime identity helper exited: %w", helperErr)
		}
	case <-signalCh:
		stopped = true
	case <-timeoutCh:
		end = ownershipnorm.WorkloadTimedOut
		outcome = newExitError(workloadTimeoutExit, fmt.Errorf("workload timed out after %d seconds", cfg.timeoutSeconds))
	}
	if !firstProcessEnded && !stopped {
		// A select with several ready cases picks any, and a workload that has
		// ended already did so by itself.
		select {
		case workloadErr = <-workloadErrCh:
			firstProcessEnded = true
		default:
		}
	}
	if firstProcessEnded {
		stopped = toldToStopWithin(signalCh, stopNoticeTime)
		if !stopped {
			// The workload ended by itself, as far as the supervisor knows, and
			// what is left of it has no more time. Its processes can use up the
			// CPU time that the supervisor needs to learn of an earlier stop. So
			// they are killed before it looks for one. When that fails,
			// handBackRun fails too and says why.
			_ = signalWorkload(syscall.SIGKILL)
			if toldToStopBefore(signalCh) {
				return ownershipnorm.WorkloadStopped, true, errToldToStop
			}
		}
		if !stopped && askForToken != nil {
			// The workload can have ended because it got no token, and the
			// helper ends only later. Once a request got none, no later one
			// gets one.
			err := unlessToldToStop(signalCh, askForToken)
			if stopped = errors.Is(err, errToldToStop); !stopped && err != nil {
				return ownershipnorm.WorkloadIdentityLost, false, fmt.Errorf("the workload ended without its identity: %w", err)
			}
		}
		if !stopped {
			return workloadEndedByItself(workloadErr), false, workloadExitError(workloadErr)
		}
	}
	if stopped {
		end = ownershipnorm.WorkloadStopped
		outcome = errToldToStop
		timeToFinish = cfg.timeToFinishWhenStopped
	}

	askWorkloadToFinish(workload)
	deadline := time.Now().Add(timeToFinish)
	poll := time.NewTicker(workloadFinishPollInterval)
	defer poll.Stop()
	for time.Now().Before(deadline) {
		select {
		case <-workloadErrCh:
			firstProcessEnded = true
		case <-signalCh:
			// Nomad now waits for the supervisor too, so the workload has no
			// more time than after any other stop.
			stopped = true
			if sooner := time.Now().Add(cfg.timeToFinishWhenStopped); sooner.Before(deadline) {
				deadline = sooner
			}
		case <-poll.C:
		}
		// The first process is often a shell, which SIGTERM ends at once while
		// the program it started still finishes its result.
		if firstProcessEnded {
			if left, err := workloadProcessesLeft(); err != nil || !left {
				return end, stopped, outcome
			}
		}
	}
	if !firstProcessEnded {
		_ = workload.Kill()
		<-workloadErrCh
	}
	return end, stopped, outcome
}

// workloadEndedByItself is the end of a workload that the supervisor did not
// stop. A signal then came from somewhere else, such as the kernel when memory
// ran out.
func workloadEndedByItself(workloadErr error) ownershipnorm.WorkloadEnd {
	var exitErr *exec.ExitError
	if errors.As(workloadErr, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); !ok || status.Signaled() {
			return ownershipnorm.WorkloadKilled
		}
	}
	return ownershipnorm.WorkloadExited
}

// askWorkloadToFinish sends SIGTERM to every process of the workload. A signal
// to its first process alone would not reach the program a shell waits for. A
// failure is no reason to stop: the workload is killed when its time to finish
// is over.
func askWorkloadToFinish(workload *os.Process) {
	// Until the first process becomes the workload user, it is alone and the
	// signal to that user's processes does not reach it.
	if status, err := readProcessStatus(workload.Pid); err == nil && !status.ofWorkloadUser {
		_ = workload.Signal(syscall.SIGTERM)
	}
	if err := signalWorkload(syscall.SIGTERM); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

// handBackRun kills what is left of the workload, gives the run's files back
// to the platform state owner and then writes the marker. The workload's first
// process has ended.
func handBackRun(cfg supervisorConfig, end ownershipnorm.WorkloadEnd) error {
	if err := endWorkloadProcesses(); err != nil {
		return err
	}
	return postWorkloadNormalizationPhase(cfg, end)
}

// endWorkloadProcesses kills every process of the workload and returns once
// none is left. While one is left, it could change a file that root is handing
// back, or a result that ES already keeps.
func endWorkloadProcesses() error {
	if err := signalWorkload(syscall.SIGKILL); err != nil {
		return err
	}
	deadline := time.Now().Add(workloadGoneTimeout)
	for {
		left, err := workloadProcessesLeft()
		if err != nil {
			return err
		}
		if !left {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("a workload process is still there %s after it was killed", workloadGoneTimeout)
		}
		time.Sleep(workloadGonePollInterval)
	}
}

// reserveThreads makes the Go runtime start the threads the supervisor can need
// until the run ends, and keep them. Threads count toward the container's
// process limit. A workload can use that up, and the runtime ends a program
// that needs a thread and cannot start one: the run's files would then never
// be handed back.
func reserveThreads() {
	runtime.GOMAXPROCS(supervisorProcs)
	var started, ended sync.WaitGroup
	release := make(chan struct{})
	started.Add(reservedThreads)
	ended.Add(reservedThreads)
	for range reservedThreads {
		go func() {
			defer ended.Done()
			// A goroutine that waits while it is locked to its thread keeps the
			// thread to itself, so each of them needs one of its own.
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			started.Done()
			<-release
		}()
	}
	started.Wait()
	close(release)
	ended.Wait()
}

type supervisorConfig struct {
	payloadArchive string
	workDir        string
	resultDir      string
	entrypoint     string
	timeoutSeconds int
	// timeToFinish is how long the workload has after SIGTERM before it is
	// killed, and timeToFinishWhenStopped the same when Nomad waits for the
	// supervisor.
	timeToFinish            time.Duration
	timeToFinishWhenStopped time.Duration
	// noIdentity says that the run has no workload identity: the supervisor
	// starts no identity helper, and no workload when its environment holds
	// part of an identity.
	noIdentity bool
	// privateDirs are created empty for the workload alone.
	privateDirs []string
	// closedDirs are closed to the workload before it starts.
	closedDirs   []string
	workloadArgv []string
}

func parseSupervisorArgs(args []string) (supervisorConfig, error) {
	fs := flag.NewFlagSet("supervisor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	cfg := supervisorConfig{timeToFinish: defaultTimeToFinish, timeToFinishWhenStopped: defaultTimeToFinishWhenStopped}
	timeToFinishSeconds := 0
	fs.StringVar(&cfg.payloadArchive, "payload-archive", "", "path to the staged workload archive")
	fs.StringVar(&cfg.workDir, "work-dir", "", "path to the workload runtime directory")
	fs.StringVar(&cfg.resultDir, "result-dir", "", "path to the workload result directory")
	fs.StringVar(&cfg.entrypoint, "entrypoint", "", "path to the runtime entrypoint")
	fs.IntVar(&cfg.timeoutSeconds, "timeout-seconds", 0, "maximum workload execution time in seconds")
	fs.IntVar(&timeToFinishSeconds, "time-to-finish-seconds", 0, "time a workload that is told to stop has before it is killed, in seconds")
	fs.BoolVar(&cfg.noIdentity, "no-identity", false, "run the workload without a workload identity")
	fs.Func("private-dir", "path to a directory to create for the workload alone; may be repeated", appendDirectoryArgument(&cfg.privateDirs))
	fs.Func("closed-dir", "path to a directory to close to the workload; may be repeated", appendDirectoryArgument(&cfg.closedDirs))
	if err := fs.Parse(args); err != nil {
		return supervisorConfig{}, err
	}
	if strings.TrimSpace(cfg.payloadArchive) == "" {
		return supervisorConfig{}, fmt.Errorf("--payload-archive is required")
	}
	if strings.TrimSpace(cfg.workDir) == "" {
		return supervisorConfig{}, fmt.Errorf("--work-dir is required")
	}
	if strings.TrimSpace(cfg.resultDir) == "" {
		return supervisorConfig{}, fmt.Errorf("--result-dir is required")
	}
	if strings.TrimSpace(cfg.entrypoint) == "" {
		return supervisorConfig{}, fmt.Errorf("--entrypoint is required")
	}
	if cfg.timeoutSeconds < 0 || cfg.timeoutSeconds > runlimit.Maximum {
		return supervisorConfig{}, fmt.Errorf("--timeout-seconds must be from 0 to %d", runlimit.Maximum)
	}
	if timeToFinishSeconds < 0 || timeToFinishSeconds > maximumTimeToFinishSeconds {
		return supervisorConfig{}, fmt.Errorf("--time-to-finish-seconds must be from 0 to %d", maximumTimeToFinishSeconds)
	}
	if timeToFinishSeconds > 0 {
		cfg.timeToFinish = time.Duration(timeToFinishSeconds) * time.Second
		cfg.timeToFinishWhenStopped = cfg.timeToFinish
	}
	cfg.workloadArgv = fs.Args()
	return cfg, nil
}

func appendDirectoryArgument(directories *[]string) func(string) error {
	return func(value string) error {
		if !filepath.IsAbs(value) {
			return fmt.Errorf("directory %q must be an absolute path", value)
		}
		*directories = append(*directories, value)
		return nil
	}
}

// platformDirectory is the folder of the run in which ES and the supervisor
// leave each other files. The workload cannot write there.
func platformDirectory(cfg supervisorConfig) string {
	return filepath.Join(filepath.Dir(cfg.workDir), "platform")
}

// refuseIdentityEnvironment ends a run without an identity whose environment
// still holds part of one: a workload identity endpoint or a workload-zone
// Vault setting. ES sets neither for such a run, so one that is there comes
// from the image, or shows a fault in ES.
func refuseIdentityEnvironment(environment []string) error {
	for _, entry := range environment {
		key, _, _ := strings.Cut(entry, "=")
		if key == identityEndpointEnvKey ||
			strings.HasPrefix(key, "EXEC_WORKLOAD_VAULT_") ||
			strings.HasPrefix(key, "VAULT_") {
			return fmt.Errorf("a run without an identity must not have the environment variable %s: remove it from the image", key)
		}
	}
	return nil
}

func prepareRuntimeFilesystem(cfg supervisorConfig, paths runtimePaths) error {
	targetUID, targetGID, err := runtimePlatformStateOwner()
	if err != nil {
		return err
	}
	if !cfg.noIdentity {
		if err := prepareIdentityWorkspace(paths); err != nil {
			return err
		}
	}

	platformDir := platformDirectory(cfg)
	if err := validateStablePlatformDir(platformDir, targetUID, targetGID); err != nil {
		return fmt.Errorf("validate platform runtime dir: %w", err)
	}
	if err := removeEarlierMarker(platformDir); err != nil {
		return fmt.Errorf("remove earlier ownership-normalization marker: %w", err)
	}
	if err := prepareActiveWorkloadVisibility(cfg.workDir, platformDir, !cfg.noIdentity); err != nil {
		return err
	}
	for _, dir := range cfg.closedDirs {
		if err := closeToWorkload(dir); err != nil {
			return fmt.Errorf("close directory to workload: %w", err)
		}
	}

	if err := prepareWorkloadOwnedDir(cfg.resultDir, 0o755); err != nil {
		return fmt.Errorf("prepare workload result dir: %w", err)
	}
	for _, dir := range cfg.privateDirs {
		if err := prepareWorkloadOwnedDir(dir, privateDirMode); err != nil {
			return fmt.Errorf("prepare private workload dir %s: %w", dir, err)
		}
	}

	if err := os.RemoveAll(cfg.workDir); err != nil {
		return fmt.Errorf("clear workload runtime dir: %w", err)
	}
	if err := os.MkdirAll(cfg.workDir, 0o755); err != nil {
		return fmt.Errorf("create workload runtime dir: %w", err)
	}
	if err := extractWorkloadArchive(cfg.payloadArchive, cfg.workDir); err != nil {
		return err
	}
	if err := sanitizeWorkloadTree(cfg.workDir); err != nil {
		return err
	}
	if err := os.Chmod(cfg.entrypoint, 0o755); err != nil {
		return fmt.Errorf("chmod workload entrypoint: %w", err)
	}
	return nil
}

func prepareIdentityWorkspace(paths runtimePaths) error {
	if err := os.MkdirAll(paths.workspaceRoot, 0o711); err != nil {
		return fmt.Errorf("create runtime identity workspace root: %w", err)
	}
	if err := os.Chown(paths.workspaceRoot, 0, 0); err != nil {
		return fmt.Errorf("chown runtime identity workspace root: %w", err)
	}
	if err := os.Chmod(paths.workspaceRoot, 0o711); err != nil {
		return fmt.Errorf("chmod runtime identity workspace root: %w", err)
	}
	if err := os.MkdirAll(paths.workspaceDir, 0o711); err != nil {
		return fmt.Errorf("create runtime identity workspace: %w", err)
	}
	if err := os.Chown(paths.workspaceDir, 0, 0); err != nil {
		return fmt.Errorf("chown runtime identity workspace: %w", err)
	}
	if err := os.Chmod(paths.workspaceDir, 0o711); err != nil {
		return fmt.Errorf("chmod runtime identity workspace: %w", err)
	}
	if err := os.MkdirAll(paths.internalDir, 0o700); err != nil {
		return fmt.Errorf("create runtime identity internal dir: %w", err)
	}
	if err := os.Chown(paths.internalDir, 0, 0); err != nil {
		return fmt.Errorf("chown runtime identity internal dir: %w", err)
	}
	if err := os.Chmod(paths.internalDir, 0o700); err != nil {
		return fmt.Errorf("chmod runtime identity internal dir: %w", err)
	}
	return materializeHelperPrivateSPIRESocket(paths)
}

// prepareWorkloadOwnedDir creates dir empty, for the workload to write.
func prepareWorkloadOwnedDir(dir string, mode os.FileMode) error {
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("clear: %w", err)
	}
	if err := os.MkdirAll(dir, mode); err != nil {
		return fmt.Errorf("create: %w", err)
	}
	if err := os.Chown(dir, workloadUID, workloadGID); err != nil {
		return fmt.Errorf("chown: %w", err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	return nil
}

// closeToWorkload closes the folder dir to everyone but its owner and root.
// It leaves the owner in place: Nomad's folders belong to the user Nomad runs
// as, which reads a run's logs there and need not be root. A folder that is
// not there is an error like any other: the container is then not the one
// this supervisor was told to prepare.
func closeToWorkload(dir string) error {
	owner, err := directoryOwner(dir)
	if err != nil {
		return err
	}
	if owner == workloadUID {
		return fmt.Errorf("%s belongs to the workload user %d", dir, workloadUID)
	}
	return os.Chmod(dir, privateDirMode)
}

// takeBackPrivateDir gives a private folder of the workload to uid and gid
// and closes it to everyone else. It does not look inside: the content is the
// workload's, and nothing of it is retained.
func takeBackPrivateDir(dir string, uid int, gid int) error {
	if _, err := directoryOwner(dir); err != nil {
		return err
	}
	if err := os.Lchown(dir, uid, gid); err != nil {
		return err
	}
	return os.Chmod(dir, privateDirMode)
}

// directoryOwner is the user ID that the folder dir belongs to. A link to a
// folder is an error.
func directoryOwner(dir string) (int, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() {
		return 0, fmt.Errorf("%s is not a directory", dir)
	}
	return int(stat.Uid), nil
}

// prepareActiveWorkloadVisibility opens the run root to the workload, and
// with trustFiles also the trust files that the environment names. Without
// them the platform folder stays closed.
func prepareActiveWorkloadVisibility(workDir string, platformDir string, trustFiles bool) error {
	runRoot := filepath.Dir(workDir)
	if err := os.Chmod(runRoot, activeRunTraversalDirMode); err != nil {
		return fmt.Errorf("prepare workload traversal for run root: %w", err)
	}
	if !trustFiles {
		return nil
	}

	workloadTrustPaths, err := workloadVisibleTrustPaths(platformDir)
	if err != nil {
		return err
	}
	if len(workloadTrustPaths) == 0 {
		return nil
	}
	if err := os.Chmod(platformDir, activePlatformTraversalDirMode); err != nil {
		return fmt.Errorf("prepare workload traversal for platform dir: %w", err)
	}
	for _, trustPath := range workloadTrustPaths {
		info, err := os.Lstat(trustPath)
		if err != nil {
			return fmt.Errorf("prepare workload trust file %s: %w", trustPath, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("prepare workload trust file %s: symlinks are unsupported", trustPath)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("prepare workload trust file %s: path is not a regular file", trustPath)
		}
		if err := os.Chmod(trustPath, activeTrustFileMode); err != nil {
			return fmt.Errorf("prepare workload trust file %s: %w", trustPath, err)
		}
	}
	return nil
}

func workloadVisibleTrustPaths(platformDir string) ([]string, error) {
	cleanPlatformDir := filepath.Clean(platformDir)
	seen := map[string]struct{}{}
	paths := make([]string, 0, 2)
	for _, envKey := range []string{"VAULT_CACERT", "SSL_CERT_FILE"} {
		value := strings.TrimSpace(os.Getenv(envKey))
		if value == "" {
			continue
		}
		cleanValue := filepath.Clean(value)
		if cleanValue == cleanPlatformDir {
			continue
		}
		if filepath.Dir(cleanValue) != cleanPlatformDir {
			return nil, fmt.Errorf("%s must remain under %s", envKey, cleanPlatformDir)
		}
		if _, ok := seen[cleanValue]; ok {
			continue
		}
		seen[cleanValue] = struct{}{}
		paths = append(paths, cleanValue)
	}
	sort.Strings(paths)
	return paths, nil
}

// postWorkloadNormalizationPhase gives the run's files back to the platform
// state owner, and writes the marker once every one of them is back.
func postWorkloadNormalizationPhase(cfg supervisorConfig, end ownershipnorm.WorkloadEnd) error {
	targetUID, targetGID, err := runtimePlatformStateOwner()
	if err != nil {
		return err
	}
	if targetUID < 0 || targetGID < 0 {
		return fmt.Errorf("runtime normalization target owner is invalid")
	}

	runID, err := requireEnv("EXEC_RUN_ID")
	if err != nil {
		return err
	}
	platformDir := platformDirectory(cfg)
	if err := normalizePostWorkloadTree(platformDir, targetUID, targetGID, refuseSpecialFiles); err != nil {
		return fmt.Errorf("normalize platform runtime dir: %w", err)
	}
	if err := normalizePostWorkloadTree(cfg.workDir, targetUID, targetGID, leaveSpecialFiles); err != nil {
		return fmt.Errorf("normalize workload runtime dir: %w", err)
	}
	if err := normalizePostWorkloadTree(cfg.resultDir, targetUID, targetGID, refuseSpecialFiles); err != nil {
		return fmt.Errorf("normalize workload result dir: %w", err)
	}
	for _, dir := range cfg.privateDirs {
		if err := takeBackPrivateDir(dir, targetUID, targetGID); err != nil {
			return fmt.Errorf("take back private workload dir: %w", err)
		}
	}
	if err := restoreStableRunRoot(filepath.Dir(cfg.workDir), targetUID, targetGID); err != nil {
		return fmt.Errorf("normalize runtime run dir: %w", err)
	}
	if err := syncTree(cfg.resultDir); err != nil {
		return fmt.Errorf("write workload result dir to disk: %w", err)
	}
	if err := syncPath(filepath.Dir(cfg.workDir)); err != nil {
		return fmt.Errorf("write runtime run dir to disk: %w", err)
	}
	if err := writeOwnershipNormalizationMarker(platformDir, strings.TrimSpace(runID), targetUID, targetGID, end); err != nil {
		return fmt.Errorf("write ownership-normalization marker: %w", err)
	}
	return nil
}

func restoreStableRunRoot(runRoot string, targetUID int, targetGID int) error {
	info, err := os.Lstat(runRoot)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("path is not a directory")
	}
	if err := os.Lchown(runRoot, targetUID, targetGID); err != nil {
		return fmt.Errorf("set ownership on %s: %w", runRoot, err)
	}
	if err := os.Chmod(runRoot, normalizedDirMode); err != nil {
		return fmt.Errorf("set directory mode on %s: %w", runRoot, err)
	}
	return nil
}

func runtimePlatformStateOwner() (int, int, error) {
	targetUID := os.Geteuid()
	targetGID := os.Getegid()

	schemaValue := strings.TrimSpace(os.Getenv(platformStateOwnerSchemaEnvKey))
	uidValue := strings.TrimSpace(os.Getenv(platformStateOwnerUIDEnvKey))
	gidValue := strings.TrimSpace(os.Getenv(platformStateOwnerGIDEnvKey))
	if schemaValue == "" && uidValue == "" && gidValue == "" {
		return targetUID, targetGID, nil
	}
	if schemaValue != platformStateOwnerSchema {
		return 0, 0, fmt.Errorf("runtime platform state owner schema must be %q", platformStateOwnerSchema)
	}
	if uidValue == "" || gidValue == "" {
		return 0, 0, fmt.Errorf("runtime platform state owner uid and gid are required together")
	}

	parsedUID, err := strconv.Atoi(uidValue)
	if err != nil || parsedUID < 0 {
		return 0, 0, fmt.Errorf("runtime platform state owner uid is invalid")
	}
	parsedGID, err := strconv.Atoi(gidValue)
	if err != nil || parsedGID < 0 {
		return 0, 0, fmt.Errorf("runtime platform state owner gid is invalid")
	}
	return parsedUID, parsedGID, nil
}

func validateStablePlatformDir(platformDir string, targetUID int, targetGID int) error {
	info, err := os.Stat(platformDir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("platform runtime dir is not a directory")
	}
	uid, gid, err := fileOwnerIDs(info)
	if err != nil {
		return err
	}
	if uid != targetUID || gid != targetGID {
		return fmt.Errorf("platform runtime dir is not owned by target uid:gid %d:%d (got %d:%d)", targetUID, targetGID, uid, gid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("platform runtime dir must not be group- or world-writable")
	}
	return nil
}

// specialFiles says what normalizePostWorkloadTree does with a file that is no
// regular file, folder or link, such as a socket.
type specialFiles int

const (
	// refuseSpecialFiles is for a folder ES reads, which holds only files,
	// folders and links.
	refuseSpecialFiles specialFiles = iota
	// leaveSpecialFiles is for the workload's own folder: programs leave
	// sockets there, above all when they are stopped, and ES never reads it.
	leaveSpecialFiles
)

func normalizePostWorkloadTree(root string, targetUID int, targetGID int, special specialFiles) error {
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("path is not a directory")
	}

	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}

		if err := os.Lchown(path, targetUID, targetGID); err != nil {
			return fmt.Errorf("set ownership on %s: %w", path, err)
		}
		switch {
		case info.IsDir():
			if err := os.Chmod(path, normalizedDirMode); err != nil {
				return fmt.Errorf("set directory mode on %s: %w", path, err)
			}
		case info.Mode().IsRegular():
			if err := os.Chmod(path, normalizedRegularMode(info.Mode())); err != nil {
				return fmt.Errorf("set file mode on %s: %w", path, err)
			}
		case info.Mode()&os.ModeSymlink != 0 || special == leaveSpecialFiles:
			return nil
		default:
			return fmt.Errorf("path %s uses unsupported file mode %s", path, info.Mode().String())
		}
		return nil
	})
}

// temporaryMarkerPath is the marker's name while it is being written.
func temporaryMarkerPath(platformDir string) string {
	return ownershipnorm.MarkerPath(platformDir) + ".tmp"
}

// removeEarlierMarker removes what has one of the marker's two names before this
// start touches the result: it says nothing about the result of this start. The
// run starts only once, so there should be nothing.
func removeEarlierMarker(platformDir string) error {
	for _, path := range []string{ownershipnorm.MarkerPath(platformDir), temporaryMarkerPath(platformDir)} {
		if err := os.Remove(path); err != nil && !isNotExist(err) {
			return err
		}
	}
	return nil
}

// writeOwnershipNormalizationMarker writes the marker beside its final name
// and renames it, so that ES sees either no marker or the whole one.
func writeOwnershipNormalizationMarker(platformDir string, runID string, targetUID int, targetGID int, end ownershipnorm.WorkloadEnd) error {
	markerPath := ownershipnorm.MarkerPath(platformDir)
	temporaryPath := temporaryMarkerPath(platformDir)
	marker := ownershipnorm.NewNormalizedMarker(runID, targetUID, targetGID, end, time.Now())
	if err := ownershipnorm.Validate(marker, ownershipnorm.ValidationOptions{
		RunID:       runID,
		ExpectedUID: &targetUID,
		ExpectedGID: &targetGID,
	}); err != nil {
		return err
	}

	if err := ensureMarkerAuthorityBoundary(platformDir, "", workloadUID, workloadGID); err != nil {
		return err
	}

	payload, err := json.Marshal(marker)
	if err != nil {
		return fmt.Errorf("marshal marker: %w", err)
	}
	if err := writeMarkerFile(temporaryPath, append(payload, '\n'), markerFileMode, targetUID, targetGID); err != nil {
		return err
	}
	if err := ensureMarkerAuthorityBoundary(platformDir, temporaryPath, workloadUID, workloadGID); err != nil {
		return err
	}
	return os.Rename(temporaryPath, markerPath)
}

func ensureMarkerAuthorityBoundary(platformDir string, markerPath string, uid int, gid int) error {
	platformInfo, err := os.Stat(platformDir)
	if err != nil {
		return fmt.Errorf("stat platform marker directory: %w", err)
	}
	if !platformInfo.IsDir() {
		return fmt.Errorf("platform marker directory is not a directory")
	}
	if err := ensurePathIsNotWorkloadForgeable(platformDir, platformInfo, uid, gid, true); err != nil {
		return err
	}
	if strings.TrimSpace(markerPath) == "" {
		return nil
	}

	markerInfo, err := os.Lstat(markerPath)
	if err != nil {
		return fmt.Errorf("stat ownership-normalization marker: %w", err)
	}
	if !markerInfo.Mode().IsRegular() {
		return fmt.Errorf("ownership-normalization marker is not a regular file")
	}
	return ensurePathIsNotWorkloadForgeable(markerPath, markerInfo, uid, gid, false)
}

func ensurePathIsNotWorkloadForgeable(path string, info os.FileInfo, uid int, gid int, directory bool) error {
	pathUID, pathGID, err := fileOwnerIDs(info)
	if err != nil {
		return fmt.Errorf("read ownership for %s: %w", path, err)
	}
	if pathUID == uid || pathGID == gid {
		return fmt.Errorf("%s must not be workload-owned", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must not be group- or world-writable", path)
	}
	if directory {
		if directoryWritableByUser(info, pathUID, pathGID, uid, gid) {
			return fmt.Errorf("%s remains workload-writable", path)
		}
		return nil
	}
	if fileWritableByUser(info, pathUID, pathGID, uid, gid) {
		return fmt.Errorf("%s remains workload-writable", path)
	}
	return nil
}

func fileOwnerIDs(info os.FileInfo) (int, int, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return 0, 0, fmt.Errorf("unsupported file ownership metadata")
	}
	return int(stat.Uid), int(stat.Gid), nil
}

func directoryWritableByUser(info os.FileInfo, pathUID int, pathGID int, uid int, gid int) bool {
	perm := info.Mode().Perm()
	switch {
	case pathUID == uid:
		return perm&0o300 == 0o300
	case pathGID == gid:
		return perm&0o030 == 0o030
	default:
		return perm&0o003 == 0o003
	}
}

func fileWritableByUser(info os.FileInfo, pathUID int, pathGID int, uid int, gid int) bool {
	perm := info.Mode().Perm()
	switch {
	case pathUID == uid:
		return perm&0o200 != 0
	case pathGID == gid:
		return perm&0o020 != 0
	default:
		return perm&0o002 != 0
	}
}

func normalizedRegularMode(mode os.FileMode) os.FileMode {
	if mode.Perm()&0o111 != 0 {
		return normalizedExecFileMode
	}
	return normalizedFileMode
}

func combineWorkloadAndNormalizationError(workloadErr error, normalizationErr error) error {
	if normalizationErr == nil {
		return workloadErr
	}
	if workloadErr == nil {
		return newExitError(1, fmt.Errorf("post-workload normalization failed: %w", normalizationErr))
	}

	var exitErr *exitError
	if errors.As(workloadErr, &exitErr) {
		return newExitError(exitErr.code, fmt.Errorf("%s; post-workload normalization failed: %v", exitErr.Error(), normalizationErr))
	}
	return fmt.Errorf("%w; post-workload normalization failed: %v", workloadErr, normalizationErr)
}

func materializeHelperPrivateSPIRESocket(paths runtimePaths) error {
	entries, err := os.ReadDir(paths.spireSourceDir)
	if err != nil {
		return fmt.Errorf("read mounted spire source dir: %w", err)
	}

	candidates := make([]string, 0, len(entries))
	for _, entry := range entries {
		info, infoErr := os.Stat(filepath.Join(paths.spireSourceDir, entry.Name()))
		if infoErr != nil {
			continue
		}
		if info.Mode()&os.ModeSocket != 0 {
			candidates = append(candidates, entry.Name())
		}
	}
	if len(candidates) == 0 {
		return fmt.Errorf("mounted spire source dir does not contain a unix socket")
	}
	sort.Strings(candidates)

	selected := ""
	for _, candidate := range candidates {
		if candidate == spireSocketName {
			selected = candidate
			break
		}
	}
	if selected == "" {
		if len(candidates) != 1 {
			return fmt.Errorf("mounted spire source dir contains multiple unix sockets: %s", strings.Join(candidates, ", "))
		}
		selected = candidates[0]
	}

	if err := os.Remove(paths.spireSocket); err != nil && !isNotExist(err) {
		return fmt.Errorf("remove stale helper-private spire socket path: %w", err)
	}
	if err := os.Symlink(filepath.Join(paths.spireSourceDir, selected), paths.spireSocket); err != nil {
		return fmt.Errorf("link helper-private spire socket path: %w", err)
	}
	return nil
}

func extractWorkloadArchive(archivePath string, destinationRoot string) error {
	file, err := os.Open(filepath.Clean(archivePath))
	if err != nil {
		return fmt.Errorf("open workload archive: %w", err)
	}
	defer file.Close()

	archive, err := staticarchive.Open(file, 0)
	if err != nil {
		return fmt.Errorf("open workload archive gzip stream: %w", err)
	}
	defer archive.Close()

	var namespace staticarchive.Namespace
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read workload archive: %w", err)
		}

		name, err := namespace.Add(header)
		if err != nil {
			return fmt.Errorf("invalid workload archive entry: %w", err)
		}
		destinationPath, err := canonicalArchiveDestinationPath(destinationRoot, name)
		if err != nil {
			return err
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(destinationPath, 0o755); err != nil {
				return fmt.Errorf("create workload directory %s: %w", header.Name, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(destinationPath), 0o755); err != nil {
				return fmt.Errorf("create workload parent directory %s: %w", header.Name, err)
			}
			destinationFile, err := os.OpenFile(destinationPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(header.Mode)&0o777)
			if err != nil {
				return fmt.Errorf("create workload file %s: %w", header.Name, err)
			}
			if _, err := io.Copy(destinationFile, archive); err != nil {
				destinationFile.Close()
				return fmt.Errorf("write workload file %s: %w", header.Name, err)
			}
			if err := destinationFile.Close(); err != nil {
				return fmt.Errorf("close workload file %s: %w", header.Name, err)
			}
		}
	}
	if err := archive.Finish(); err != nil {
		return fmt.Errorf("finish workload archive: %w", err)
	}
	return nil
}

func archiveDestinationPath(root string, headerName string) (string, error) {
	cleanName, err := staticarchive.CleanName(headerName)
	if err != nil {
		return "", fmt.Errorf("invalid workload archive path: %w", err)
	}
	return canonicalArchiveDestinationPath(root, cleanName)
}

// canonicalArchiveDestinationPath receives the name returned by Namespace.Add.
// Do not trim or clean it again: cleaning may expose significant component
// whitespace that a second trim would incorrectly remove.
func canonicalArchiveDestinationPath(root string, canonicalName string) (string, error) {
	if canonicalName == "" || canonicalName == "." || filepath.IsAbs(canonicalName) ||
		canonicalName == ".." || strings.HasPrefix(canonicalName, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("workload archive entry %s escapes the work tree", canonicalName)
	}
	destinationPath := filepath.Join(root, filepath.FromSlash(canonicalName))
	relativePath, err := filepath.Rel(root, destinationPath)
	if err != nil {
		return "", fmt.Errorf("resolve workload archive entry %s: %w", canonicalName, err)
	}
	if relativePath == ".." || strings.HasPrefix(relativePath, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("workload archive entry %s escapes the work tree", canonicalName)
	}
	return destinationPath, nil
}

func sanitizeWorkloadTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("workload tree must not contain symlinks: %s", path)
		}
		mode := info.Mode().Perm()
		if info.Mode()&os.ModeSetuid != 0 || info.Mode()&os.ModeSetgid != 0 {
			mode = info.Mode().Perm() &^ 0o6000
		}
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("sanitize workload mode for %s: %w", path, err)
		}
		if err := os.Lchown(path, workloadUID, workloadGID); err != nil {
			return fmt.Errorf("sanitize workload ownership for %s: %w", path, err)
		}
		return nil
	})
}

func waitForHelperReadiness(endpointPath string, helperErrCh <-chan error) error {
	deadline := time.Now().Add(helperReadinessTimeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-helperErrCh:
			if err == nil {
				return fmt.Errorf("runtime identity helper exited before readiness")
			}
			return fmt.Errorf("runtime identity helper failed before readiness: %w", err)
		default:
		}

		if askIdentityEndpointForToken(endpointPath) == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("runtime identity helper did not become ready")
}

// askIdentityEndpointForToken asks as the workload does. It returns an error
// when it gets no token.
func askIdentityEndpointForToken(endpointPath string) error {
	response, err := callIdentityEndpoint(endpointPath, endpointRequest{
		Kind:   endpointRequestKindJWTSVID,
		Target: endpointRequestTargetWorkload,
	})
	if err != nil {
		return fmt.Errorf("ask the identity endpoint for a token: %w", err)
	}
	if strings.TrimSpace(response.JWT) == "" {
		return errors.New("the identity endpoint has no token")
	}
	return nil
}

func callIdentityEndpoint(endpointPath string, request endpointRequest) (endpointResponse, error) {
	connection, err := net.DialTimeout("unix", endpointPath, time.Second)
	if err != nil {
		return endpointResponse{}, err
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))

	body, err := json.Marshal(request)
	if err != nil {
		return endpointResponse{}, err
	}
	if _, err := connection.Write(append(body, '\n')); err != nil {
		return endpointResponse{}, err
	}

	responseLine, err := bufio.NewReader(connection).ReadString('\n')
	if err != nil {
		return endpointResponse{}, err
	}
	var response endpointResponse
	if err := json.Unmarshal([]byte(strings.TrimSpace(responseLine)), &response); err != nil {
		return endpointResponse{}, err
	}
	if strings.TrimSpace(response.Error) != "" {
		return endpointResponse{}, errors.New(response.Error)
	}
	return response, nil
}

func terminateProcess(process *os.Process) {
	if process == nil {
		return
	}
	_ = process.Signal(syscall.SIGTERM)
	time.AfterFunc(processKillTimeout, func() {
		_ = process.Kill()
	})
}

func workloadExitError(err error) error {
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return newExitError(1, err)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok {
		return newExitError(1, err)
	}
	if status.Signaled() {
		return newExitError(128+int(status.Signal()), fmt.Errorf("workload terminated by signal %s", status.Signal().String()))
	}
	return newExitError(status.ExitStatus(), fmt.Errorf("workload exited with code %d", status.ExitStatus()))
}

func runExecWorkload(args []string) error {
	fs := flag.NewFlagSet("exec-workload", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var entrypoint string
	var workDir string
	fs.StringVar(&entrypoint, "entrypoint", "", "path to workload entrypoint")
	fs.StringVar(&workDir, "work-dir", "", "path to workload working directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(entrypoint) == "" {
		return fmt.Errorf("--entrypoint is required")
	}
	if strings.TrimSpace(workDir) == "" {
		return fmt.Errorf("--work-dir is required")
	}

	// When memory runs out, the kernel ends the process with the most memory and
	// adds half of the limit to the workload's processes for this value. Many
	// small ones would otherwise leave the supervisor as the largest, and
	// without it the run's files are never handed back. The workload can lower
	// the value again, but not below the supervisor's.
	if err := os.WriteFile("/proc/self/oom_score_adj", []byte(workloadOOMScoreAdjustment), 0); err != nil {
		return fmt.Errorf("let the workload end before the supervisor when memory runs out: %w", err)
	}
	snapshot, err := prepareWorkloadBoundary(workloadUID, workloadGID)
	if err != nil {
		return err
	}
	fmt.Printf("%s uid=%d gid=%d groups=%v cap_eff=%s cap_prm=%s cap_amb=%s cap_bnd=%s no_new_privs=%t\n",
		workloadBoundaryLogPrefix, os.Geteuid(), os.Getegid(), snapshot.SuppGroups, snapshot.CapEff, snapshot.CapPrm, snapshot.CapAmb, snapshot.CapBnd, snapshot.NoNewPrivs)

	if err := os.Chdir(workDir); err != nil {
		return fmt.Errorf("chdir workload work dir: %w", err)
	}

	argv := append([]string{entrypoint}, fs.Args()...)
	return syscall.Exec(entrypoint, argv, os.Environ())
}
