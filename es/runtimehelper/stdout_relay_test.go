package runtimehelper

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/es/internal/runlog"
)

func sumOf(log string) runlog.Sum {
	return runlog.Sum{Bytes: int64(len(log)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(log)))}
}

func stdoutRecordOf(log string) runlog.Record {
	return runlog.NewRecord("run-0123456789abcdef", "allocation-1", sumOf(log))
}

// relayTo starts a relay whose target is a pipe, and returns the pipe's other
// end.
func relayTo(t *testing.T) (*stdoutRelay, *os.File) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	relay, err := startStdoutRelay(writer)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reader.Close()
		_ = relay.reader.Close()
		<-relay.done
		_ = relay.writer.Close()
		_ = relay.target.Close()
	})
	return relay, reader
}

// startPrinter starts a shell that prints to the relay. What it leaves behind
// ends with the test.
func startPrinter(t *testing.T, relay *stdoutRelay, script string) *exec.Cmd {
	t.Helper()
	command := exec.Command("sh", "-c", script)
	command.Stdout = relay.writer
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL) })
	return command
}

func TestRelayPassesOnAndCountsWhatIsPrinted(t *testing.T) {
	const size = 3_000_000
	relay, reader := relayTo(t)
	// The program prints far more than the pipes hold while nobody reads, so it
	// has to wait. A stdout that returns an error instead would end it.
	command := startPrinter(t, relay, fmt.Sprintf("head -c %d /dev/zero | tr '\\0' x || exit 9; printf end", size))
	time.Sleep(200 * time.Millisecond)
	copied := make(chan []byte)
	go func() {
		output, _ := io.ReadAll(reader)
		copied <- output
	}()
	if err := command.Wait(); err != nil {
		t.Fatalf("the program: %v", err)
	}
	log, err := relay.finish(time.Now().Add(10 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	_ = relay.target.Close()
	want := strings.Repeat("x", size) + "end"
	if got := <-copied; string(got) != want {
		t.Fatalf("%d bytes came through, want %d", len(got), len(want))
	}
	if got := log.End(); got != sumOf(want) {
		t.Fatalf("the log is %+v, want %+v", got, sumOf(want))
	}
}

// What the workload printed last can still be in the pipe when it has ended.
func TestRelayCountsWhatIsStillInThePipe(t *testing.T) {
	output := strings.Repeat("0123456789abcde\n", 60_000/16)
	for range 300 {
		relay, reader := relayTo(t)
		go func() { _, _ = io.Copy(io.Discard, reader) }()
		if _, err := relay.writer.WriteString(output); err != nil {
			t.Fatal(err)
		}
		log, err := relay.finish(time.Now().Add(10 * time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if got := log.End(); got != sumOf(output) {
			t.Fatalf("the log is %+v, want %+v", got, sumOf(output))
		}
	}
}

// A process that the workload leaves behind keeps the pipe open.
func TestRelayDoesNotWaitForProcessesLeftBehind(t *testing.T) {
	for _, test := range []struct{ name, script string }{
		{"silent", "printf end; sleep 60 & exit 0"},
		{"printing", "printf end; yes & exit 0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			relay, reader := relayTo(t)
			// Slow, so that the pipe is full again after each read.
			go func() {
				for buffer := make([]byte, 16<<10); ; time.Sleep(time.Millisecond) {
					if _, err := reader.Read(buffer); err != nil {
						return
					}
				}
			}()
			if err := startPrinter(t, relay, test.script).Wait(); err != nil {
				t.Fatal(err)
			}
			// What is left behind has started by then.
			time.Sleep(200 * time.Millisecond)
			started := time.Now()
			log, err := relay.finish(started.Add(5 * time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if got := log.End(); got.Bytes < 3 {
				t.Fatalf("the log is %+v", got)
			}
		})
	}
}

// brokenOutput returns its errors one after the other.
type brokenOutput []error

func (output *brokenOutput) Read([]byte) (int, error) {
	err := (*output)[0]
	*output = (*output)[1:]
	return 0, err
}

func (*brokenOutput) Close() error { return nil }

// stepOutput returns its reads one after the other.
type stepOutput []struct {
	data string
	err  error
}

func (output *stepOutput) Read(buffer []byte) (int, error) {
	step := (*output)[0]
	*output = (*output)[1:]
	return copy(buffer, step.data), step.err
}

func (*stepOutput) Close() error { return nil }

// A read that returns no bytes and no error does not end the copy or lose what
// comes after it.
func TestRelayGoesOnAfterAReadOfNoBytes(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Errorf("close reader: %v", err)
		}
		if err := writer.Close(); err != nil {
			t.Errorf("close writer: %v", err)
		}
	})
	target, err := os.CreateTemp(t.TempDir(), "target")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := target.Close(); err != nil {
			t.Errorf("close target: %v", err)
		}
	})
	const want = "one\ntwo\n"
	output := stepOutput{
		{data: "one\n"},
		{data: ""},
		{data: "two\n"},
		{err: io.EOF},
	}
	relay := &stdoutRelay{writer: writer, reader: reader, output: &output, target: target, log: runlog.NewDockerLog()}
	if err := relay.copyOutput(); !errors.Is(err, io.EOF) {
		t.Fatalf("copyOutput = %v, want %v", err, io.EOF)
	}
	if _, err := target.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("the target holds %q, want %q", got, want)
	}
	if sum := relay.log.End(); sum != sumOf(want) {
		t.Fatalf("the log is %+v, want %+v", sum, sumOf(want))
	}
}

// A relay that cannot read everything says so: what it has is then not all that
// the run printed.
func TestRelaySaysWhenItCannotReadEverything(t *testing.T) {
	for _, test := range []struct {
		name string
		// reads are what the relay gets when it reads.
		reads brokenOutput
		// noPipe gives the relay a file that has no length in place of its pipe.
		noPipe bool
		// error is left out when it is a number that differs between systems.
		error error
	}{
		{name: "while the workload runs", reads: brokenOutput{syscall.EIO}, error: syscall.EIO},
		{name: "at its end", reads: brokenOutput{os.ErrDeadlineExceeded, syscall.EIO}, error: syscall.EIO},
		{name: "because it does not learn how much there is", reads: brokenOutput{os.ErrDeadlineExceeded}, noPipe: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			defer writer.Close()
			if _, err := writer.WriteString("still in the pipe"); err != nil {
				t.Fatal(err)
			}
			if test.noPipe {
				if reader, err = os.Open(os.DevNull); err != nil {
					t.Fatal(err)
				}
				defer reader.Close()
			}
			relay := &stdoutRelay{writer: writer, reader: reader, output: &test.reads, target: writer, log: runlog.NewDockerLog()}
			err = relay.copyOutput()
			var number syscall.Errno
			if !errors.As(err, &number) || test.error != nil && err != test.error {
				t.Fatalf("err = %v, want %v", err, test.error)
			}
		})
	}

	t.Run("because nothing writes to the pipe any more", func(t *testing.T) {
		relay, _ := relayTo(t)
		if err := relay.writer.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-relay.done:
		case <-time.After(10 * time.Second):
			t.Fatal("the relay goes on")
		}
		if _, err := relay.finish(time.Now().Add(10 * time.Second)); err != io.EOF {
			t.Fatalf("err = %v, want %v", err, io.EOF)
		}
	})
}

func TestRelayGivesUpWhenNobodyTakesTheOutput(t *testing.T) {
	relay, _ := relayTo(t)
	go func() { _, _ = relay.writer.Write(make([]byte, 200_000)) }()
	time.Sleep(100 * time.Millisecond)
	if log, err := relay.finish(time.Now().Add(100 * time.Millisecond)); err == nil {
		t.Fatalf("the log is %+v, and nobody took it", log.End())
	}
}

const relayToClosedStdoutEnvKey = "TEST_RELAY_TO_CLOSED_STDOUT"

// The supervisor has to outlive its stdout: it still hands the run's files back.
func TestRelayOutlivesItsStdout(t *testing.T) {
	const output = "nobody reads this\n"
	if os.Getenv(relayToClosedStdoutEnvKey) != "" {
		relay, err := startStdoutRelay(os.Stdout)
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			if _, err := relay.writer.Write([]byte(output)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		log, err := relay.finish(time.Now().Add(10 * time.Second))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(os.Stderr, "a log of %d bytes\n", log.End().Bytes)
		os.Exit(0)
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	command := exec.Command(os.Args[0], "-test.run=^TestRelayOutlivesItsStdout$")
	command.Env = append(os.Environ(), relayToClosedStdoutEnvKey+"=1")
	command.Stdout = writer
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Run(); err != nil || !strings.Contains(stderr.String(), fmt.Sprintf("a log of %d bytes\n", 3*len(output))) {
		t.Fatalf("the process without a stdout: %v, %q", err, stderr.String())
	}
}

// nomadLogFolder is Nomad's folder for a run's logs, with the environment that
// tells the supervisor of it.
func nomadLogFolder(t *testing.T) string {
	t.Helper()
	folder := t.TempDir()
	t.Setenv("EXEC_RUN_ID", "run-0123456789abcdef")
	t.Setenv("NOMAD_ALLOC_ID", "allocation-1")
	t.Setenv("NOMAD_ALLOC_DIR", folder)
	t.Setenv("NOMAD_TASK_NAME", "task")
	if err := os.Mkdir(filepath.Join(folder, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(folder, "logs")
}

func appendTo(t *testing.T, path string, content string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

// finishedRelay is a relay that has passed output on.
func finishedRelay(t *testing.T, output string) *stdoutRelay {
	t.Helper()
	relay, reader := relayTo(t)
	go func() { _, _ = io.Copy(io.Discard, reader) }()
	if _, err := relay.writer.WriteString(output); err != nil {
		t.Fatal(err)
	}
	return relay
}

func TestSupervisorLeavesTheRecordAndWaitsForNomadsCopy(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	_, platformDir := newPostWorkloadNormalizationFixture(t, "run-0123456789abcdef")
	folder := nomadLogFolder(t)
	const first, second, third = "one\n", "two\xff\n", "three\n"
	relay := finishedRelay(t, first+second+third)

	recordPath := filepath.Join(platformDir, "stdout-record.json")
	go func() {
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if _, err := os.Lstat(recordPath); err == nil {
				break
			}
		}
		// Nomad's copy comes in parts and in two files, and has U+FFFD in place
		// of a byte that is not UTF-8.
		time.Sleep(150 * time.Millisecond)
		appendTo(t, filepath.Join(folder, "task.stdout.0"), first)
		time.Sleep(150 * time.Millisecond)
		appendTo(t, filepath.Join(folder, "task.stdout.0"), "two\ufffd\n")
		appendTo(t, filepath.Join(folder, "task.stdout.1"), "thr")
		time.Sleep(150 * time.Millisecond)
		appendTo(t, filepath.Join(folder, "task.stdout.1"), "ee\n")
	}()
	if err := finishRunLog(relay, platformDir, false, nil); err != nil {
		t.Fatal(err)
	}
	if last, err := os.ReadFile(filepath.Join(folder, "task.stdout.1")); err != nil || string(last) != third {
		t.Fatalf("the supervisor did not wait for Nomad's copy: its second file holds %q (%v)", last, err)
	}

	content, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	record, err := runlog.ParseRecord(content, "run-0123456789abcdef", "allocation-1")
	if err != nil || record != stdoutRecordOf("one\ntwo\ufffd\nthree\n") {
		t.Fatalf("record %s (%v)", content, err)
	}
	info, err := os.Lstat(recordPath)
	if err != nil || info.Mode() != 0o640 {
		t.Fatalf("record mode %v (%v), want 0640", info.Mode(), err)
	}
	entries, err := filepath.Glob(filepath.Join(platformDir, "stdout-record*"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("the platform folder holds %q (%v)", entries, err)
	}
}

// A run that prints nothing still has a whole log: its record is the sum of no
// bytes, and Nomad's empty copy of it matches.
func TestSupervisorCountsAnEmptyRunAsComplete(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	for _, test := range []struct {
		name string
		copy bool
	}{
		{name: "no copy of the log", copy: false},
		{name: "an empty copy of the log", copy: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, platformDir := newPostWorkloadNormalizationFixture(t, "run-0123456789abcdef")
			folder := nomadLogFolder(t)
			if test.copy {
				appendTo(t, filepath.Join(folder, "task.stdout.0"), "")
			}
			if err := finishRunLog(finishedRelay(t, ""), platformDir, false, nil); err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(stdoutRecordOf(""))
			if err != nil {
				t.Fatal(err)
			}
			requireFile(t, filepath.Join(platformDir, "stdout-record.json"), string(want)+"\n", 0o640)
		})
	}
}

// Docker passes the end of a last line without a line break on only when the
// container ends, so the supervisor does not wait for that.
func TestSupervisorDoesNotWaitForAnUnfinishedLine(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	_, platformDir := newPostWorkloadNormalizationFixture(t, "run-0123456789abcdef")
	appendTo(t, filepath.Join(nomadLogFolder(t), "task.stdout.0"), "one\n")
	started := time.Now()
	if err := finishRunLog(finishedRelay(t, "one\ntwo"), platformDir, false, nil); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("the wait took %s", took)
	}
	want, err := json.Marshal(stdoutRecordOf("one\ntwo"))
	if err != nil {
		t.Fatal(err)
	}
	requireFile(t, filepath.Join(platformDir, "stdout-record.json"), string(want)+"\n", 0o640)
}

// The record is always a file of its own, whatever has its name. Nothing can have
// the name that it has while it is being written, because a run starts only once:
// if something has it all the same, there is no record, and the log is incomplete.
func TestRecordIsANewFile(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	other := strings.Repeat("another file, longer than a record\n", 100)
	for kind, put := range otherFileKinds {
		for _, name := range []string{"stdout-record.json", "stdout-record.json.tmp"} {
			t.Run(kind+" at "+name, func(t *testing.T) {
				_, platformDir := newPostWorkloadNormalizationFixture(t, "run-0123456789abcdef")
				otherPath := filepath.Join(filepath.Dir(platformDir), "other")
				if err := os.WriteFile(otherPath, []byte(other), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := put(otherPath, filepath.Join(platformDir, name)); err != nil {
					t.Fatal(err)
				}

				want := stdoutRecordOf("one\n")
				err := writeStdoutRecord(platformDir, want)
				requireFile(t, otherPath, other, 0o600)
				recordPath := filepath.Join(platformDir, "stdout-record.json")
				if name != "stdout-record.json" {
					if !errors.Is(err, os.ErrExist) {
						t.Errorf("err = %v, want that the name is taken", err)
					}
					if _, err := os.Lstat(recordPath); !os.IsNotExist(err) {
						t.Errorf("there is a record (%v)", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				content, err := json.Marshal(want)
				if err != nil {
					t.Fatal(err)
				}
				requireFile(t, recordPath, string(content)+"\n", 0o640)
				if _, err := os.Lstat(recordPath + ".tmp"); !os.IsNotExist(err) {
					t.Errorf("the temporary file is still there (%v)", err)
				}
			})
		}
	}
}

// Docker can stop reading what the container prints. By the time the supervisor
// says what is wrong with the log, the end of the run is on record, so it must
// not wait for that.
func TestTheSupervisorDoesNotWaitLongToReportAnErrorOfTheLog(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stderr
	os.Stderr = writer
	defer func() { os.Stderr = previous }()

	if err := reader.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reportLogError(errors.New("Nomad copied half of it"))
	line, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil || line != "Nomad copied half of it\n" {
		t.Fatalf("stderr says %q (%v)", line, err)
	}

	if err := writer.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	for err == nil {
		_, err = writer.Write(make([]byte, 4096))
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if err := writer.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		reportLogError(errors.New("nobody reads this"))
	}()
	select {
	case <-returned:
	case <-time.After(20 * time.Second):
		t.Error("the supervisor waits for a Docker that does not read")
	}
	// This ends the write that still waits.
	_ = reader.Close()
	<-returned
	_ = writer.Close()
}

func TestWriteNewFileFailsWhenItCannotFinishTheFile(t *testing.T) {
	t.Run("no room", func(t *testing.T) {
		signal.Ignore(syscall.SIGXFSZ)
		defer signal.Reset(syscall.SIGXFSZ)
		var limit syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 2, Max: limit.Max}); err != nil {
			t.Fatal(err)
		}
		err := writeNewFile(filepath.Join(t.TempDir(), "new"), []byte("new"), 0o640, os.Getuid(), os.Getgid())
		if restoreErr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); restoreErr != nil {
			t.Fatal(restoreErr)
		}
		if !errors.Is(err, syscall.EFBIG) {
			t.Fatalf("err = %v, want %v", err, syscall.EFBIG)
		}
	})
	t.Run("an owner it cannot give", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can give a file to anyone")
		}
		err := writeNewFile(filepath.Join(t.TempDir(), "new"), []byte("new"), 0o640, 0, 0)
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("err = %v, want %v", err, os.ErrPermission)
		}
	})
}

// otherFileKinds are the ways in which a name can be taken by the file other.
var otherFileKinds = map[string]func(other string, path string) error{
	"a symbolic link": os.Symlink,
	"a hard link":     os.Link,
	"a file": func(_ string, path string) error {
		return os.WriteFile(path, []byte("half"), 0o600)
	},
}

func requireFile(t *testing.T, path string, content string, mode os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != mode {
		t.Errorf("%s has the mode %v, want %v", path, info.Mode(), mode)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != content {
		t.Errorf("%s holds %q (%v), want %q", path, got, err, content)
	}
}

func TestSupervisorSaysWhyARunsLogWillBeIncomplete(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	for _, test := range []struct {
		name string
		// change changes the run from a good one, given its platform folder.
		change  func(t *testing.T, platformDir string)
		error   string
		records int
	}{
		{"complete", func(*testing.T, string) {}, "", 1},
		{"no allocation", func(t *testing.T, _ string) { t.Setenv("NOMAD_ALLOC_ID", "") }, "NOMAD_ALLOC_ID", 0},
		{"no run", func(t *testing.T, _ string) { t.Setenv("EXEC_RUN_ID", "") }, "EXEC_RUN_ID", 0},
		{"no log folder", func(t *testing.T, _ string) { t.Setenv("NOMAD_ALLOC_DIR", "") }, "NOMAD_ALLOC_DIR", 1},
		{"no task", func(t *testing.T, _ string) { t.Setenv("NOMAD_TASK_NAME", "") }, "NOMAD_TASK_NAME", 1},
		{"a platform folder that others can write", func(t *testing.T, platformDir string) {
			if err := os.Chmod(platformDir, 0o777); err != nil {
				t.Fatal(err)
			}
		}, "write stdout record", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, platformDir := newPostWorkloadNormalizationFixture(t, "run-0123456789abcdef")
			appendTo(t, filepath.Join(nomadLogFolder(t), "task.stdout.0"), "one\n")
			test.change(t, platformDir)
			err := finishRunLog(finishedRelay(t, "one\n"), platformDir, true, nil)
			if (err == nil) != (test.error == "") || err != nil && !strings.Contains(err.Error(), test.error) {
				t.Fatalf("err = %v, want %q", err, test.error)
			}
			records, err := filepath.Glob(filepath.Join(platformDir, "stdout-record.json"))
			if err != nil || len(records) != test.records {
				t.Fatalf("%d records (%v), want %d", len(records), err, test.records)
			}
		})
	}
}

func TestWaitForNomadsCopyIsAsLongAsTheContractSays(t *testing.T) {
	if got := maximumLogCopyWait(false); got != 30*time.Second {
		t.Errorf("a run that ends by itself: %s, want 30s", got)
	}
	if got := maximumLogCopyWait(true); got != 2*time.Second {
		t.Errorf("a run that is stopped: %s, want 2s", got)
	}
}

// Each wait ends by itself, whatever is in Nomad's folder.
func TestWaitForNomadsCopyEnds(t *testing.T) {
	const second = time.Second
	path := func(folder string, index int) string {
		return filepath.Join(folder, fmt.Sprintf("task.stdout.%d", index))
	}
	for _, test := range []struct {
		name    string
		prepare func(t *testing.T, folder string)
		timeout time.Duration
		signal  bool
		error   string
		// least and most are how long the wait takes.
		least, most time.Duration
	}{
		{name: "the copy is there", timeout: 30 * second, most: second,
			prepare: func(t *testing.T, folder string) { appendTo(t, path(folder, 0), "one\ntwo\n") }},
		{name: "the copy is in many files", timeout: 30 * second, most: second,
			prepare: func(t *testing.T, folder string) {
				for index, part := range []string{"one\n", "", "t", "w", "o", "\n"} {
					appendTo(t, path(folder, index), part)
				}
			}},
		{name: "the copy comes slowly", timeout: 30 * second, least: 6 * second, most: 12 * second,
			prepare: func(t *testing.T, folder string) {
				copied := make(chan struct{})
				go func() {
					defer close(copied)
					for _, part := range strings.Split("one\ntwo\n", "") {
						time.Sleep(900 * time.Millisecond)
						appendTo(t, path(folder, 0), part)
					}
				}()
				t.Cleanup(func() { <-copied })
			}},
		{name: "no copy", timeout: 30 * second, least: 5 * second, most: 8 * second, prepare: func(*testing.T, string) {},
			error: "the run's log is incomplete: Nomad copied 0 of 8 bytes"},
		{name: "a part is missing", timeout: 30 * second, least: 5 * second, most: 8 * second,
			prepare: func(t *testing.T, folder string) { appendTo(t, path(folder, 0), "one\n") }, error: "Nomad copied 4 of 8 bytes"},
		{name: "another line of the same length", timeout: 30 * second, least: 5 * second, most: 8 * second,
			prepare: func(t *testing.T, folder string) { appendTo(t, path(folder, 0), "one\nsix\n") }, error: "Nomad copied 8 of 8 bytes"},
		{name: "more than the run printed", timeout: 30 * second, least: 5 * second, most: 8 * second,
			prepare: func(t *testing.T, folder string) { appendTo(t, path(folder, 0), "one\ntwo\nsix\n") }, error: "Nomad copied 12 of 8 bytes"},
		{name: "a file is missing", timeout: 30 * second, least: 5 * second, most: 8 * second,
			prepare: func(t *testing.T, folder string) {
				appendTo(t, path(folder, 0), "one\n")
				appendTo(t, path(folder, 2), "two\n")
			}, error: "Nomad copied 4 of 8 bytes"},
		{name: "the time is over", timeout: second, least: second, most: 3 * second, prepare: func(*testing.T, string) {},
			error: "Nomad copied 0 of 8 bytes"},
		{name: "Nomad stops the run during the wait", timeout: 30 * second, signal: true, least: 2 * second, most: 4 * second,
			prepare: func(*testing.T, string) {}, error: "Nomad copied 0 of 8 bytes"},
		{name: "a stop does not make the wait longer", timeout: second, signal: true, least: second, most: 1900 * time.Millisecond,
			prepare: func(*testing.T, string) {}, error: "Nomad copied 0 of 8 bytes"},
		// The workload can write to Nomad's folder on some profiles.
		{name: "a named pipe", timeout: 30 * second, most: second,
			prepare: func(t *testing.T, folder string) {
				if err := syscall.Mkfifo(path(folder, 0), 0o666); err != nil {
					t.Fatal(err)
				}
			}, error: "is not a regular file"},
		{name: "a folder", timeout: 30 * second, most: second,
			prepare: func(t *testing.T, folder string) {
				if err := os.Mkdir(path(folder, 0), 0o755); err != nil {
					t.Fatal(err)
				}
			}, error: "is not a regular file"},
		{name: "a link", timeout: 30 * second, most: second,
			prepare: func(t *testing.T, folder string) {
				appendTo(t, filepath.Join(folder, "other"), "one\ntwo\n")
				if err := os.Symlink("other", path(folder, 0)); err != nil {
					t.Fatal(err)
				}
			}, error: "read Nomad's copy"},
		{name: "a file without an end", timeout: 30 * second, most: 5 * second,
			prepare: func(t *testing.T, folder string) {
				appendTo(t, path(folder, 0), "")
				if err := os.Truncate(path(folder, 0), 1<<40); err != nil {
					t.Fatal(err)
				}
			}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			folder := t.TempDir()
			test.prepare(t, folder)
			signals := make(chan os.Signal, 1)
			if test.signal {
				signals <- syscall.SIGTERM
			}
			log := newNomadLog(filepath.Join(folder, "task.stdout."))
			defer log.close()
			started := time.Now()
			err := waitForLogCopy(sumOf("one\ntwo\n"), log, started.Add(test.timeout), signals)
			took := time.Since(started)
			if (err == nil) != (test.error == "") || err != nil && !strings.Contains(err.Error(), test.error) {
				t.Errorf("err = %v, want %q", err, test.error)
			}
			if took < test.least || took > test.most {
				t.Errorf("the wait took %s, want %s to %s", took, test.least, test.most)
			}
		})
	}
}

// ES returns no log over its limit, so the run does not wait for its copy.
func TestSupervisorDoesNotWaitForALogOverTheLimit(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	_, platformDir := newPostWorkloadNormalizationFixture(t, "run-0123456789abcdef")
	nomadLogFolder(t)
	relay := finishedRelay(t, strings.Repeat("0123456789abcde\n", runlog.MaximumBytes/16)+"x")
	started := time.Now()
	if err := finishRunLog(relay, platformDir, false, nil); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(started); took > 4*time.Second {
		t.Fatalf("the wait took %s", took)
	}
	var record runlog.Record
	content, err := os.ReadFile(filepath.Join(platformDir, "stdout-record.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(content, &record); err != nil || record.Log.Bytes != runlog.MaximumBytes+1 {
		t.Fatalf("record %s (%v)", content, err)
	}
}

// ES returns a log of exactly its limit, so the run waits for Nomad's copy of
// it to finish.
func TestSupervisorWaitsForALogAtTheLimit(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	_, platformDir := newPostWorkloadNormalizationFixture(t, "run-0123456789abcdef")
	folder := nomadLogFolder(t)
	output := strings.Repeat("x", runlog.MaximumBytes)
	want := sumOf(output)
	relay := finishedRelay(t, output)
	recordPath := filepath.Join(platformDir, "stdout-record.json")
	copied := make(chan struct{})
	t.Cleanup(func() { <-copied })
	go func() {
		defer close(copied)
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if _, err := os.Lstat(recordPath); err == nil {
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
		appendTo(t, filepath.Join(folder, "task.stdout.0"), output)
	}()
	if err := finishRunLog(relay, platformDir, false, nil); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(filepath.Join(folder, "task.stdout.0"))
	if err != nil {
		t.Fatalf("the supervisor did not wait for Nomad's copy: %v", err)
	}
	tally := runlog.NewTally()
	if _, err := io.Copy(tally, file); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if got := tally.Sum(); got != want {
		t.Fatalf("Nomad's copy is %+v, want %+v", got, want)
	}
	content, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	var record runlog.Record
	if err := json.Unmarshal(content, &record); err != nil || record.Log != want {
		t.Fatalf("record %s (%v), want log %+v", content, err, want)
	}
}
