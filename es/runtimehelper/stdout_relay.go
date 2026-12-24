package runtimehelper

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"execution-substrate/es/internal/runlog"
	"golang.org/x/sys/unix"
)

const (
	stdoutRelayBufferBytes = 64 << 10

	// How long the supervisor waits at the end of a run until its output is
	// copied. When Nomad has told it to stop, Nomad kills the container soon.
	logCopyTimeout            = 30 * time.Second
	logCopyTimeoutWhenStopped = 2 * time.Second
	// logCopyStallTimeout ends the wait for a copy that does not grow: its
	// missing part is then lost.
	logCopyStallTimeout = 5 * time.Second
	logCopyPollInterval = 50 * time.Millisecond

	nomadAllocationIDEnvKey        = "NOMAD_ALLOC_ID"
	nomadAllocationDirectoryEnvKey = "NOMAD_ALLOC_DIR"
	nomadTaskNameEnvKey            = "NOMAD_TASK_NAME"
)

// stdoutRelay passes what the run prints on to the supervisor's own stdout,
// from where Docker and then Nomad copy it, and sums it up. ES needs the sum to
// tell whether Nomad's copy is complete (contracts.md section 8).
type stdoutRelay struct {
	// writer is the stdout of the helper and the workload. It stays open.
	writer *os.File
	reader *os.File
	// output is what reader gives, byte for byte.
	output io.ReadCloser
	target *os.File
	log    *runlog.DockerLog
	// err is why the log may not have everything that was printed. It and the log
	// are read once done is closed.
	err  error
	done chan struct{}
}

func startStdoutRelay(stdout *os.File) (*stdoutRelay, error) {
	// Go ends a program that writes to a closed pipe as descriptor 1. Under
	// another number the write only fails, and the supervisor can still hand
	// the run's files back.
	targetFD, err := unix.FcntlInt(stdout.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, fmt.Errorf("duplicate the supervisor's stdout: %w", err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		_ = unix.Close(targetFD)
		return nil, fmt.Errorf("create the workload's stdout: %w", err)
	}
	output, err := pipeOutput(reader)
	if err != nil {
		_ = unix.Close(targetFD)
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("read the workload's stdout: %w", err)
	}
	relay := &stdoutRelay{
		writer: writer,
		reader: reader,
		output: output,
		target: os.NewFile(uintptr(targetFD), "stdout"),
		log:    runlog.NewDockerLog(),
		done:   make(chan struct{}),
	}
	go func() {
		defer close(relay.done)
		defer output.Close()
		relay.err = relay.copyOutput()
	}()
	return relay, nil
}

// copyOutput copies until finish sets the reader's deadline, and then what is
// still in the pipe.
func (relay *stdoutRelay) copyOutput() error {
	buffer := make([]byte, stdoutRelayBufferBytes)
	for {
		count, err := relay.output.Read(buffer)
		relay.pass(buffer[:count])
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		// The relay's own writer stays open, so the output has no other end.
		if err != nil {
			return err
		}
	}

	// A process that the workload left behind can hold the pipe open and go on
	// printing, so this reads what the pipe holds at the workload's end and
	// waits for nothing more.
	held, err := bytesInPipe(relay.reader)
	if err != nil {
		return err
	}
	if err := relay.reader.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	for drained := 0; drained < held; {
		count, err := relay.output.Read(buffer)
		relay.pass(buffer[:count])
		if err != nil {
			return err
		}
		drained += count
	}
	return nil
}

func bytesInPipe(reader *os.File) (int, error) {
	connection, err := reader.SyscallConn()
	if err != nil {
		return 0, err
	}
	var count int
	var countErr error
	err = connection.Control(func(fd uintptr) {
		count, countErr = unix.IoctlGetInt(int(fd), bytesInPipeRequest)
	})
	return count, errors.Join(err, countErr)
}

// pass counts output that does not reach the target too: the run printed it, so
// a log without it is incomplete.
func (relay *stdoutRelay) pass(output []byte) {
	_, _ = relay.log.Write(output)
	_, _ = relay.target.Write(output)
}

// finish returns the log of what the run printed until now. The workload has
// ended.
func (relay *stdoutRelay) finish(deadline time.Time) (*runlog.DockerLog, error) {
	if err := relay.reader.SetReadDeadline(time.Now()); err != nil {
		return nil, err
	}
	select {
	case <-relay.done:
		return relay.log, relay.err
	case <-time.After(time.Until(deadline)):
		return nil, fmt.Errorf("the container's log did not take the run's output in time")
	}
}

// finishRunLog leaves the record of the run's log and waits until Nomad has
// copied that: once the supervisor is gone, Nomad stops copying. It returns an
// error when the run's log will be incomplete, or ES cannot tell.
func finishRunLog(relay *stdoutRelay, platformDir string, stopped bool, signalCh <-chan os.Signal) error {
	deadline := time.Now().Add(maximumLogCopyWait(stopped))
	log, err := relay.finish(deadline)
	if err != nil {
		return fmt.Errorf("read the run's stdout: %w", err)
	}
	runID, err := requireEnv("EXEC_RUN_ID")
	if err != nil {
		return err
	}
	allocationID, err := requireEnv(nomadAllocationIDEnvKey)
	if err != nil {
		return err
	}
	// Docker passes the rest on only when the container ends.
	beforeTheEnd := log.Sum()
	record := runlog.NewRecord(runID, allocationID, log.End())
	if err := writeStdoutRecord(platformDir, record); err != nil {
		return fmt.Errorf("write stdout record: %w", err)
	}
	if record.Log.Bytes > runlog.MaximumBytes {
		// ES returns no log this long.
		return nil
	}
	logDirectory, err := requireEnv(nomadAllocationDirectoryEnvKey)
	if err != nil {
		return err
	}
	taskName, err := requireEnv(nomadTaskNameEnvKey)
	if err != nil {
		return err
	}
	nomadLog := newNomadLog(filepath.Join(logDirectory, "logs", taskName+".stdout."))
	defer nomadLog.close()
	return waitForLogCopy(beforeTheEnd, nomadLog, deadline, signalCh)
}

func maximumLogCopyWait(stopped bool) time.Duration {
	if stopped {
		return logCopyTimeoutWhenStopped
	}
	return logCopyTimeout
}

// waitForLogCopy returns nil once Nomad's copy is what want sums up, or so long
// that ES does not return it.
func waitForLogCopy(want runlog.Sum, nomadLog *nomadLog, deadline time.Time, signalCh <-chan os.Signal) error {
	lastProgress := time.Now()
	for {
		progress, err := nomadLog.readMore()
		if err != nil {
			return fmt.Errorf("read Nomad's copy of the run's stdout: %w", err)
		}
		copied := nomadLog.tally.Sum()
		if copied == want || copied.Bytes > runlog.MaximumBytes {
			return nil
		}
		now := time.Now()
		if progress {
			lastProgress = now
		}
		if now.After(deadline) || now.Sub(lastProgress) > logCopyStallTimeout {
			return fmt.Errorf("the run's log is incomplete: Nomad copied %d of %d bytes", copied.Bytes, want.Bytes)
		}
		poll := logCopyPollInterval
		if progress {
			poll = 0
		}
		select {
		case <-signalCh:
			if stopped := now.Add(logCopyTimeoutWhenStopped); stopped.Before(deadline) {
				deadline = stopped
			}
		case <-time.After(poll):
		}
	}
}

// nomadLog reads the files Nomad copies a run's stdout to, in their order.
// Nomad starts a new one before a file gets over 10 MB, and drops the first
// when there are more than 10, which is far over runlog.MaximumBytes. On a
// profile that leaves Nomad's folders open the workload can put files of its own
// there, so a file can be anything.
type nomadLog struct {
	pathPrefix string
	index      int
	file       *os.File
	tally      *runlog.Tally
	buffer     []byte
}

func newNomadLog(pathPrefix string) *nomadLog {
	return &nomadLog{
		pathPrefix: pathPrefix,
		tally:      runlog.NewTally(),
		buffer:     make([]byte, stdoutRelayBufferBytes),
	}
}

// readMore sums up the next part of the files, or goes on to the next file. It
// returns false when nothing new is there.
func (log *nomadLog) readMore() (bool, error) {
	if log.file == nil {
		file, err := openNomadLogFile(log.path(log.index))
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		log.file = file
	}
	// Nomad writes no more to a file once the next one is there, so look for
	// the next one before reading this one to its end.
	_, err := os.Lstat(log.path(log.index + 1))
	last := errors.Is(err, os.ErrNotExist)
	if err != nil && !last {
		return false, err
	}
	count, err := log.file.Read(log.buffer)
	_, _ = log.tally.Write(log.buffer[:count])
	if count > 0 {
		return true, nil
	}
	if err != io.EOF {
		return false, err
	}
	if last {
		return false, nil
	}
	log.close()
	log.index++
	return true, nil
}

func openNomadLogFile(path string) (*os.File, error) {
	// O_NONBLOCK: opening a named pipe would otherwise wait for its writer.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func (log *nomadLog) path(index int) string {
	return log.pathPrefix + strconv.Itoa(index)
}

func (log *nomadLog) close() {
	if log.file != nil {
		_ = log.file.Close()
		log.file = nil
	}
}

// writeStdoutRecord writes the record beside its final name and renames it, so
// that ES sees either no record of this start or the whole one.
func writeStdoutRecord(platformDir string, record runlog.Record) error {
	targetUID, targetGID, err := runtimePlatformStateOwner()
	if err != nil {
		return err
	}
	if err := ensureMarkerAuthorityBoundary(platformDir, "", workloadUID, workloadGID); err != nil {
		return err
	}
	content, err := json.Marshal(record)
	if err != nil {
		return err
	}
	path := filepath.Join(platformDir, runlog.RecordFileName)
	temporaryPath := path + ".tmp"
	// A supervisor that was killed can have left this.
	if err := os.Remove(temporaryPath); err != nil && !isNotExist(err) {
		return err
	}
	if err := writeNewFile(temporaryPath, append(content, '\n'), markerFileMode, targetUID, targetGID); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

// writeNewFile creates a file with this content, mode and owner, and returns
// once it is on disk. It fails when anything has the file's name already.
func writeNewFile(path string, content []byte, mode os.FileMode, uid int, gid int) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	if err == nil {
		err = file.Chown(uid, gid)
	}
	if err == nil {
		// The umask can have taken something from the mode.
		err = file.Chmod(mode)
	}
	if err == nil {
		err = syncFile(file)
	}
	return errors.Join(err, file.Close())
}
