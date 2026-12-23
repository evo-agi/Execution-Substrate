package app_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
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
// holds every sync while it exists.
const holdSyncsVariable = "ARS_TEST_HOLD_SYNCS"

// holdSyncsSource is the one file that the tests add to package store in that
// build: a sync that starts while the file named by holdSyncsVariable exists
// writes what it syncs to <file>.under-way and runs only once the file is
// gone, as on a disk that hangs. It changes nothing else of ARS.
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
	binary, configPath, recordPath, hold string
	fixture                              tlsFixture
	seeded                               seededStorage
}

func newARSProcessLayout(t *testing.T, binary string) arsProcessLayout {
	t.Helper()
	fixture, seeded := newTLSFixture(t), seedStorageFixture(t)
	runtimeDir := t.TempDir()
	cfg := buildConfig(fixture, seeded.RootDir, seeded.IndexPath, runtimeDir)
	cfg.HTTP.ShutdownTimeoutSeconds = 1
	// A held upload must outlast the shutdown timeout.
	cfg.HTTP.ReadTimeoutSeconds, cfg.HTTP.WriteTimeoutSeconds = 60, 60
	configPath := filepath.Join(t.TempDir(), "ars.json")
	if err := os.WriteFile(configPath, mustMarshalJSON(t, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return arsProcessLayout{
		binary: binary, configPath: configPath, recordPath: filepath.Join(runtimeDir, "ars-sync-state"),
		hold: filepath.Join(t.TempDir(), "hold"), fixture: fixture, seeded: seeded,
	}
}

func (l arsProcessLayout) start(t *testing.T) *arsProcess {
	t.Helper()
	process := &arsProcess{log: &syncedBuffer{}, exited: make(chan struct{})}
	process.command = exec.Command(l.binary, "-config", l.configPath)
	process.command.Dir = t.TempDir()
	process.command.Env = append(os.Environ(), holdSyncsVariable+"="+l.hold)
	process.command.Stdout, process.command.Stderr = process.log, process.log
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
		t.Fatalf("ARS ended (%v) while a sync was under way:\n%s", p.command.ProcessState, p.log)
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

// The real ARS program, on a disk that hangs: SIGTERM and SIGINT never leave
// the mark of a sync under way, because ARS waits for the sync before it ends,
// also while it starts and also past its shutdown timeout, and a second
// signal does not cut that short. SIGKILL does leave it, and the next ARS in
// the same boot starts with its writes stopped and says that the sync was
// interrupted. While one ARS runs, another does not start on its runtime
// record.
func TestHowTheARSProgramEndsDecidesWhetherItsMarkStays(t *testing.T) {
	binary := buildARSWithHeldSyncs(t)

	for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(signal.String()+" during the sync at startup", func(t *testing.T) {
			l := newARSProcessLayout(t, binary)
			release := l.holdSyncs(t)
			process := l.start(t)
			held := l.waitForHeldSync(t, process)
			if record := l.record(t); !strings.Contains(record, `"sync_under_way":"`+held+`"`) {
				t.Fatalf("runtime record = %q, want the mark of %s", record, held)
			}
			process.signal(t, signal)
			process.requireRunning(t, 300*time.Millisecond)
			release()
			process.requireExit(t, 0)
			if record := l.record(t); record != "" {
				t.Fatalf("runtime record after an orderly end = %q, want it empty", record)
			}
		})
	}

	t.Run("SIGTERM during the sync of an upload", func(t *testing.T) {
		l := newARSProcessLayout(t, binary)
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
		if record := l.record(t); record != "" {
			t.Fatalf("runtime record after an orderly end = %q, want it empty", record)
		}
	})

	t.Run("SIGKILL during the sync of an upload", func(t *testing.T) {
		if hostBootID() == "" {
			t.Skip("this host has no boot ID that ARS can read")
		}
		l := newARSProcessLayout(t, binary)
		process := l.start(t)
		address := process.address(t)

		second := l.start(t)
		second.requireExit(t, 1)
		if want := "ARS cannot use its runtime record " + l.recordPath + " (another ARS process holds it); stop that process, then start ARS\n"; !strings.HasSuffix(second.log.String(), want) {
			t.Fatalf("a second ARS on the same runtime record logs %q, want %q", second.log, want)
		}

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
