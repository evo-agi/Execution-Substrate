package app_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	ossignal "os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"execution-substrate/ars/store"
)

// holdSyncsVariable names, for the ARS binary these tests build, a file that
// holds every sync while it exists, and beside it a file that names each sync
// ARS starts.
const holdSyncsVariable = "ARS_TEST_HOLD_SYNCS"

// holdSyncsSource is the one file that the tests add to package store in that
// build: a sync that starts while the file named by holdSyncsVariable exists
// writes what it syncs to <file>.under-way and runs only once the file is
// gone, as on a disk that hangs. Every sync adds a line to <file>.started. It
// changes nothing else of ARS.
const holdSyncsSource = `package store

import (
	"os"
	"time"
)

func init() {
	hold := os.Getenv("` + holdSyncsVariable + `")
	held := func() bool { _, err := os.Stat(hold); return err == nil }
	sync := syncFile
	syncFile = func(file *os.File) error {
		started, err := os.OpenFile(hold+".started", os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return err
		}
		if _, err := started.WriteString(file.Name() + "\n"); err != nil {
			return err
		}
		started.Close()
		if held() {
			if err := os.WriteFile(hold+".under-way", []byte(file.Name()), 0o600); err != nil {
				return err
			}
			for held() {
				time.Sleep(5 * time.Millisecond)
			}
		}
		return sync(file)
	}
}
`

// buildARSWithHeldSyncs builds cmd/ars with holdSyncsSource added.
func buildARSWithHeldSyncs(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot find this test file")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	dir := t.TempDir()
	source := filepath.Join(dir, "hold_syncs.go")
	if err := os.WriteFile(source, []byte(holdSyncsSource), 0o600); err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(root, "ars", "store", "hold_syncs.go"): source}})
	if err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "ars")
	command := exec.Command("go", "build", "-overlay", overlayPath, "-o", binary, "./cmd/ars")
	command.Dir = root
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/ars: %v\n%s", err, output)
	}
	return binary
}

// arsProcess is one running ARS.
type arsProcess struct {
	command *exec.Cmd
	log     *syncedBuffer
	exited  chan struct{}
}

type syncedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *syncedBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(data)
}

func (b *syncedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

// arsProcessLayout is one ARS's files, and the file that holds its syncs.
type arsProcessLayout struct {
	binary, configPath, recordPath, runMarkPath, hold string
	fixture                                           tlsFixture
	seeded                                            seededStorage
}

func newARSProcessLayout(t *testing.T, binary string, shutdownTimeoutSeconds int) arsProcessLayout {
	t.Helper()
	fixture, seeded := newTLSFixture(t), seedStorageFixture(t)
	runtimeDir := t.TempDir()
	cfg := buildConfig(fixture, seeded.RootDir, seeded.IndexPath, runtimeDir)
	cfg.HTTP.ShutdownTimeoutSeconds = shutdownTimeoutSeconds
	// A held upload must outlast the shutdown timeout.
	cfg.HTTP.ReadTimeoutSeconds, cfg.HTTP.WriteTimeoutSeconds = 60, 60
	configPath := filepath.Join(t.TempDir(), "ars.json")
	if err := os.WriteFile(configPath, mustMarshalJSON(t, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return arsProcessLayout{
		binary: binary, configPath: configPath, recordPath: filepath.Join(runtimeDir, "ars-sync-state"),
		runMarkPath: filepath.Join(seeded.RootDir, ".ars-running"),
		hold:        filepath.Join(t.TempDir(), "hold"), fixture: fixture, seeded: seeded,
	}
}

func (l arsProcessLayout) start(t *testing.T) *arsProcess {
	t.Helper()
	return l.startAs(t, l.binary, "-config", l.configPath)
}

// startAs starts the ARS through the command line given.
func (l arsProcessLayout) startAs(t *testing.T, name string, arguments ...string) *arsProcess {
	t.Helper()
	log := &syncedBuffer{}
	return l.startLoggingTo(t, log, log, name, arguments...)
}

// startLoggingTo starts the ARS through the command line given, with output as
// its standard output and error. log is what the test reads of that output.
func (l arsProcessLayout) startLoggingTo(t *testing.T, output io.Writer, log *syncedBuffer, name string, arguments ...string) *arsProcess {
	t.Helper()
	process := &arsProcess{log: log, exited: make(chan struct{})}
	process.command = exec.Command(name, arguments...)
	process.command.Dir = t.TempDir()
	process.command.Env = append(os.Environ(), holdSyncsVariable+"="+l.hold)
	process.command.Stdout, process.command.Stderr = output, output
	if err := process.command.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = process.command.Wait(); close(process.exited) }()
	t.Cleanup(func() { _ = process.command.Process.Kill(); <-process.exited })
	return process
}

// holdSyncs makes the next sync wait until release is called.
func (l arsProcessLayout) holdSyncs(t *testing.T) (release func()) {
	t.Helper()
	_ = os.Remove(l.hold + ".under-way")
	if err := os.WriteFile(l.hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(l.hold); err != nil {
			t.Fatal(err)
		}
	}
}

// waitForHeldSync waits until a sync is under way and held, and returns what
// it syncs.
func (l arsProcessLayout) waitForHeldSync(t *testing.T, process *arsProcess) string {
	t.Helper()
	var held string
	waitFor(t, "a sync under way", process, func() bool {
		data, err := os.ReadFile(l.hold + ".under-way")
		held = string(data)
		return err == nil && held != ""
	})
	return held
}

// startedSyncs returns what ARS synced so far, one line for each sync.
func (l arsProcessLayout) startedSyncs(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(l.hold + ".started")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (l arsProcessLayout) record(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(l.recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 4096 {
		t.Fatalf("the runtime record holds %d bytes", len(data))
	}
	return strings.TrimRight(string(data), " ")
}

// arsRunIDPattern is the form of the run ID that ARS writes into its run mark
// and its runtime record.
var arsRunIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// requireOrderlyEnd checks that nothing is left of an ARS that ended in
// order: neither a mark in its runtime record nor its run mark.
func (l arsProcessLayout) requireOrderlyEnd(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(l.recordPath)
	if err != nil {
		t.Fatalf("runtime record after an orderly end: %v", err)
	}
	if len(raw) != 4096 || len(bytes.TrimRight(raw, " ")) != 0 {
		t.Fatalf("runtime record after an orderly end = %q, want 4096 spaces", raw)
	}
	if _, err := os.Lstat(l.runMarkPath); !os.IsNotExist(err) {
		t.Fatalf("the run mark is still there after an orderly end (%v)", err)
	}
}

// requireRunMark checks that the run mark of an ARS that runs, or that did
// not end in order, names its boot, its runtime record and the run ID that
// record carries.
func (l arsProcessLayout) requireRunMark(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(l.runMarkPath)
	if err != nil {
		t.Fatalf("run mark: %v", err)
	}
	var mark struct {
		ID            string `json:"id"`
		BootID        string `json:"boot_id"`
		RuntimeRecord string `json:"runtime_record"`
	}
	if err := json.Unmarshal(data, &mark); err != nil {
		t.Fatalf("run mark = %q: %v", data, err)
	}
	if !arsRunIDPattern.MatchString(mark.ID) {
		t.Fatalf("run mark = %q, want a run ID in ARS's form", data)
	}
	if mark.BootID != hostBootID() || mark.RuntimeRecord != l.recordPath {
		t.Fatalf("run mark = %q, want boot %q and record %q", data, hostBootID(), l.recordPath)
	}
	var record struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(l.record(t)), &record); err != nil {
		t.Fatalf("runtime record beside the run mark: %v", err)
	}
	if record.ID != mark.ID {
		t.Fatalf("run mark names run ID %s and runtime record holds %s", mark.ID, record.ID)
	}
}

// address waits until the ARS listens and returns where.
func (p *arsProcess) address(t *testing.T) string {
	t.Helper()
	listening := regexp.MustCompile(`artifact-registry listening on (\S+)`)
	var address string
	waitFor(t, "ARS to listen", p, func() bool {
		if match := listening.FindStringSubmatch(p.log.String()); match != nil {
			address = match[1]
		}
		return address != ""
	})
	return address
}

func (p *arsProcess) signal(t *testing.T, signal os.Signal) {
	t.Helper()
	if err := p.command.Process.Signal(signal); err != nil {
		t.Fatal(err)
	}
}

// requireRunning checks that the process is still there after d.
func (p *arsProcess) requireRunning(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case <-p.exited:
		t.Fatalf("ARS ended (%v) although it should still run:\n%s", p.command.ProcessState, p.log)
	case <-time.After(d):
	}
}

func (p *arsProcess) requireExit(t *testing.T, code int) {
	t.Helper()
	select {
	case <-p.exited:
	case <-time.After(60 * time.Second):
		t.Fatalf("ARS did not end:\n%s", p.log)
	}
	if got := p.command.ProcessState.ExitCode(); got != code {
		t.Fatalf("ARS ended with %v, want exit status %d:\n%s", p.command.ProcessState, code, p.log)
	}
}

func waitFor(t *testing.T, what string, process *arsProcess, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for !done() {
		select {
		case <-process.exited:
			t.Fatalf("ARS ended (%v) before %s:\n%s", process.command.ProcessState, what, process.log)
		case <-time.After(5 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("waited 60 s for %s:\n%s", what, process.log)
		}
	}
}

// startUpload uploads content and returns the answer's status, or 0 when the
// connection ended without one.
func (l arsProcessLayout) startUpload(t *testing.T, address string, content string) <-chan int {
	t.Helper()
	client := makeClient(l.fixture.clientTLSConfig(t, "service/artifact-governance"))
	client.Timeout = 60 * time.Second
	request, err := http.NewRequest(http.MethodPut, "https://"+address+"/v1/blobs/"+store.DigestBytes([]byte(content)), strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	status := make(chan int, 1)
	go func() {
		response, err := client.Do(request)
		if err != nil {
			status <- 0
			return
		}
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		status <- response.StatusCode
	}()
	return status
}

// The real ARS program, on a disk that hangs: SIGTERM, SIGINT and SIGHUP never
// leave the mark of a sync under way, because ARS waits for the sync before it
// ends, also while it starts and also past its shutdown timeout, and a second
// signal does not cut that short. An upload whose syncs end within that
// timeout is still stored and answered. Past it ARS starts no other sync, also
// none that already waited. A start that fails ends in order too. An ARS
// started with SIGHUP ignored, as nohup does, still ignores it. An ARS whose
// log goes to a pipe that nobody reads any more goes on, also when it logs
// during a sync. SIGKILL does leave the mark, and the next ARS in the same boot
// starts with its writes stopped and says that the sync was interrupted.
// SIGKILL at another moment stops the next ARS only when the runtime record is
// gone with the killed one. While one ARS runs, another does not start on its
// runtime record.
func TestHowTheARSProgramEndsDecidesWhetherItsMarkStays(t *testing.T) {
	binary := buildARSWithHeldSyncs(t)

	for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		t.Run(signal.String()+" during the sync at startup", func(t *testing.T) {
			l := newARSProcessLayout(t, binary, 1)
			release := l.holdSyncs(t)
			// Tests started with nohup ignore SIGHUP, and an ARS they start
			// would inherit that. A signal they catch it does not inherit.
			caught := make(chan os.Signal, 1)
			ossignal.Notify(caught, signal)
			process := l.start(t)
			ossignal.Stop(caught)
			held := l.waitForHeldSync(t, process)
			if record := l.record(t); !strings.Contains(record, `"sync_under_way":"`+held+`"`) {
				t.Fatalf("runtime record = %q, want the mark of %s", record, held)
			}
			process.signal(t, signal)
			process.requireRunning(t, 300*time.Millisecond)
			release()
			process.requireExit(t, 0)
			l.requireOrderlyEnd(t)
		})
	}

	t.Run("SIGTERM during the sync of an upload that ends within the shutdown timeout", func(t *testing.T) {
		l := newARSProcessLayout(t, binary, 30)
		process := l.start(t)
		address := process.address(t)
		release := l.holdSyncs(t)
		upload := l.startUpload(t, address, "an upload that ends within the shutdown timeout")
		l.waitForHeldSync(t, process)
		l.requireRunMark(t)
		process.signal(t, syscall.SIGTERM)
		process.requireRunning(t, 300*time.Millisecond)
		release()
		if status := <-upload; status != http.StatusCreated {
			t.Fatalf("the upload was answered %d, want 201:\n%s", status, process.log)
		}
		process.requireExit(t, 0)
		l.requireOrderlyEnd(t)
	})

	t.Run("SIGTERM during the sync of an upload", func(t *testing.T) {
		l := newARSProcessLayout(t, binary, 1)
		process := l.start(t)
		address := process.address(t)
		release := l.holdSyncs(t)
		l.startUpload(t, address, "an upload that outlasts the shutdown timeout")
		l.waitForHeldSync(t, process)
		process.signal(t, syscall.SIGTERM)
		// The shutdown timeout is 1 s.
		process.requireRunning(t, 1500*time.Millisecond)
		process.signal(t, syscall.SIGTERM)
		process.requireRunning(t, 300*time.Millisecond)
		release()
		process.requireExit(t, 1)
		if !strings.Contains(process.log.String(), "shutdown app: context deadline exceeded") {
			t.Fatalf("log = %q, want the shutdown timeout reported", process.log)
		}
		l.requireOrderlyEnd(t)
	})

	t.Run("SIGTERM while uploads wait for their sync", func(t *testing.T) {
		l := newARSProcessLayout(t, binary, 1)
		process := l.start(t)
		address := process.address(t)
		release := l.holdSyncs(t)
		const uploads = 8
		var answers []<-chan int
		for i := range uploads {
			answers = append(answers, l.startUpload(t, address, fmt.Sprintf("upload %d", i)))
		}
		l.waitForHeldSync(t, process)
		waitFor(t, "every upload to wait for its sync", process, func() bool {
			waiting, err := filepath.Glob(filepath.Join(l.seeded.RootDir, "sha256", "*", "*", ".ars-upload-*"))
			return err == nil && len(waiting) == uploads
		})
		before := l.startedSyncs(t)
		process.signal(t, syscall.SIGTERM)
		// The shutdown timeout is 1 s. The rest is for ARS to get past it on
		// a busy host.
		process.requireRunning(t, 4*time.Second)
		release()
		process.requireExit(t, 1)
		if after := l.startedSyncs(t); after != before {
			t.Fatalf("ARS started these syncs after its shutdown timeout:\n%s", strings.TrimPrefix(after, before))
		}
		for _, answer := range answers {
			if status := <-answer; status != 0 {
				t.Fatalf("an upload that ARS did not sync was answered %d", status)
			}
		}
		l.requireOrderlyEnd(t)
	})

	t.Run("SIGHUP to an ARS started with it ignored", func(t *testing.T) {
		l := newARSProcessLayout(t, binary, 1)
		process := l.startAs(t, "/bin/sh", "-c", `trap "" HUP; exec "$0" -config "$1"`, l.binary, l.configPath)
		address := process.address(t)
		process.signal(t, syscall.SIGHUP)
		process.requireRunning(t, 300*time.Millisecond)
		if status := <-l.startUpload(t, address, "an upload after the terminal closed"); status != http.StatusCreated {
			t.Fatalf("an upload after SIGHUP was answered %d, want 201", status)
		}
		process.signal(t, syscall.SIGTERM)
		process.requireExit(t, 0)
	})

	t.Run("a log line to a pipe that nobody reads any more, during the sync of an upload", func(t *testing.T) {
		l := newARSProcessLayout(t, binary, 30)
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		log := &syncedBuffer{}
		process := l.startLoggingTo(t, writer, log, l.binary, "-config", l.configPath)
		// Only ARS holds the pipe's other end now.
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		copied := make(chan struct{})
		go func() { _, _ = io.Copy(log, reader); close(copied) }()
		address := process.address(t)

		// ARS logs a line for each connection that speaks no TLS.
		speakNoTLS := func() {
			t.Helper()
			response, err := http.Get("http://" + address + "/health")
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusBadRequest {
				t.Fatalf("a request without TLS was answered %d, want 400", response.StatusCode)
			}
		}
		speakNoTLS()
		waitFor(t, "the log line of a request without TLS", process, func() bool {
			return strings.Contains(log.String(), "client sent an HTTP request to an HTTPS server")
		})

		release := l.holdSyncs(t)
		upload := l.startUpload(t, address, "an upload while nobody reads the log")
		l.waitForHeldSync(t, process)
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
		<-copied
		speakNoTLS()
		process.requireRunning(t, 300*time.Millisecond)
		release()
		if status := <-upload; status != http.StatusCreated {
			t.Fatalf("the upload was answered %d, want 201", status)
		}
		// ARS did not begin to end either.
		if status := <-l.startUpload(t, address, "an upload after the log lost its reader"); status != http.StatusCreated {
			t.Fatalf("the next upload was answered %d, want 201", status)
		}
		process.signal(t, syscall.SIGTERM)
		process.requireExit(t, 0)
		l.requireOrderlyEnd(t)
	})

	for _, test := range []struct {
		name, refusal string
		broken        func(arsProcessLayout) string
	}{
		{"an index it cannot read", "build app: ", func(l arsProcessLayout) string { return l.seeded.IndexPath }},
		{"a server key it cannot read", "start app: ", func(l arsProcessLayout) string { return l.fixture.serverKeyPath }},
	} {
		t.Run("a start that fails once ARS has synced, on "+test.name, func(t *testing.T) {
			l := newARSProcessLayout(t, binary, 1)
			if err := os.WriteFile(test.broken(l), []byte("broken\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			process := l.start(t)
			process.requireExit(t, 1)
			if !strings.Contains(process.log.String(), test.refusal) || !strings.Contains(l.startedSyncs(t), "/.ars-running-") {
				t.Fatalf("log = %q, syncs = %q, want a start that failed with %q after ARS wrote its run mark", process.log, l.startedSyncs(t), test.refusal)
			}
			l.requireOrderlyEnd(t)
		})
	}

	t.Run("a runtime record it cannot empty at an orderly end", func(t *testing.T) {
		l := newARSProcessLayout(t, binary, 1)
		process := l.start(t)
		process.address(t)
		if err := os.Remove(l.recordPath); err != nil {
			t.Fatal(err)
		}
		process.signal(t, syscall.SIGTERM)
		process.requireExit(t, 0)
		wantPrefix := "ARS could not empty its runtime record ("
		wantSuffix := "); an earlier version of ARS keeps its writes stopped until the host reboots\n"
		if got := process.log.String(); !strings.Contains(got, wantPrefix) || !strings.Contains(got, wantSuffix) {
			t.Fatalf("log = %q, want %q ... %q", got, wantPrefix, wantSuffix)
		}
		if _, err := os.Lstat(l.runMarkPath); !os.IsNotExist(err) {
			t.Fatalf("the run mark is still there after the record could not be emptied (%v)", err)
		}
	})

	t.Run("SIGKILL while no sync is under way", func(t *testing.T) {
		if hostBootID() == "" {
			t.Skip("this host has no boot ID that ARS can read")
		}
		l := newARSProcessLayout(t, binary, 1)
		process := l.start(t)
		process.address(t)
		process.signal(t, syscall.SIGKILL)
		<-process.exited
		l.requireRunMark(t)

		// The runtime record is there and clean, so the next ARS writes.
		next := l.start(t)
		if status := <-l.startUpload(t, next.address(t), "an upload after a kill"); status != http.StatusCreated {
			t.Fatalf("an upload after a kill while no sync was under way answered %d, want 201:\n%s", status, next.log)
		}
		next.signal(t, syscall.SIGKILL)
		<-next.exited
		killedMark, readErr := os.ReadFile(l.runMarkPath)
		if readErr != nil {
			t.Fatalf("run mark that the killed ARS left: %v", readErr)
		}

		// Without the record, ARS cannot know that no sync was under way.
		if err := os.Remove(l.recordPath); err != nil {
			t.Fatal(err)
		}
		want := "ARS stopped writing: an earlier ARS process in this boot did not end in order, and ARS does not have its runtime record " + l.recordPath + ", so ARS cannot tell whether a sync of its storage failed; reboot the host, then restart ARS\n"
		for start := 1; start <= 2; start++ {
			next = l.start(t)
			address := next.address(t)
			if got := next.log.String(); strings.Count(got, want) != 1 {
				t.Fatalf("start %d: log = %q, want once %q", start, got, want)
			}
			response := doRequest(t, address, http.MethodGet, "/health", l.fixture.clientTLSConfig(t, "service/execution"))
			health, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || !bytes.Contains(health, []byte(`"storage":"interrupted"`)) || !bytes.Contains(health, []byte(`"index":"interrupted"`)) {
				t.Fatalf("start %d: health = %s, %v, want storage and index interrupted", start, health, err)
			}
			if status := <-l.startUpload(t, address, "an upload without the record"); status != http.StatusInternalServerError {
				t.Fatalf("start %d: an upload answered %d, want 500", start, status)
			}
			next.signal(t, syscall.SIGTERM)
			next.requireExit(t, 0)
			record, err := os.ReadFile(l.recordPath)
			if err != nil {
				t.Fatalf("start %d: runtime record: %v", start, err)
			}
			if len(record) != 0 {
				t.Fatalf("start %d: runtime record holds %d bytes, want 0", start, len(record))
			}
			gotMark, err := os.ReadFile(l.runMarkPath)
			if err != nil {
				t.Fatalf("start %d: run mark: %v", start, err)
			}
			if !bytes.Equal(gotMark, killedMark) {
				t.Fatalf("start %d: run mark = %q, want the killed ARS's mark %q", start, gotMark, killedMark)
			}
		}
	})

	t.Run("SIGKILL during the sync of an upload", func(t *testing.T) {
		if hostBootID() == "" {
			t.Skip("this host has no boot ID that ARS can read")
		}
		l := newARSProcessLayout(t, binary, 1)
		process := l.start(t)
		address := process.address(t)

		second := l.start(t)
		second.requireExit(t, 1)
		if want := "ARS cannot use its runtime record " + l.recordPath + " (another ARS process or a storage check holds it); stop that one, then start ARS\n"; !strings.HasSuffix(second.log.String(), want) {
			t.Fatalf("a second ARS on the same runtime record logs %q, want %q", second.log, want)
		}
		l.requireRunMark(t)

		release := l.holdSyncs(t)
		upload := l.startUpload(t, address, "an upload cut short")
		held := l.waitForHeldSync(t, process)
		process.signal(t, syscall.SIGKILL)
		<-process.exited
		release()
		if status := <-upload; status != 0 {
			t.Fatalf("the upload was answered %d although its sync never ended", status)
		}

		next := l.start(t)
		address = next.address(t)
		want := "ARS stopped writing: an earlier ARS process in this boot ended while a sync of its storage was under way (" + held + "), so ARS cannot tell whether that sync failed; reboot the host, then restart ARS\n"
		if got := next.log.String(); strings.Count(got, want) != 1 || strings.Contains(got, "a sync of its storage failed") {
			t.Fatalf("log = %q, want once %q", got, want)
		}
		response := doRequest(t, address, http.MethodGet, "/health", l.fixture.clientTLSConfig(t, "service/execution"))
		health, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || !bytes.Contains(health, []byte(`"storage":"interrupted"`)) || !bytes.Contains(health, []byte(`"index":"interrupted"`)) {
			t.Fatalf("health = %s, %v, want storage and index interrupted", health, err)
		}
		if status := <-l.startUpload(t, address, "an upload cut short"); status != http.StatusInternalServerError {
			t.Fatalf("an upload after the interrupted sync answered %d, want 500", status)
		}
		next.signal(t, syscall.SIGTERM)
		next.requireExit(t, 0)
		if record := l.record(t); !strings.Contains(record, `"sync_under_way":"`+held+`"`) {
			t.Fatalf("runtime record = %q, want the mark kept until the host reboots", record)
		}
	})
}
