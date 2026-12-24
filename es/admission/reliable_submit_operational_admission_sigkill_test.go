package admission

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"execution-substrate/es/admission/internal/reliablesubmit"
)

// Written by the red-team of the combined change of PR #12 and its fix PR #13
// (report 13-red-team.md, attack A-13) and adopted as a permanent test.
//
// A second process continues a retained claim through every writer to the
// POST and the receipt, and is killed
// with SIGKILL at a random instant. Whatever instant it dies at, the store
// opens again, its integrity check passes, the receiver saw at most one POST,
// and the surviving process of the same generation completes the claim with
// exactly one POST. The one exception is a marker without its sender: that
// claim stays without a POST. Nothing ever sends twice.
func TestOperationalAdmissionSIGKILLAtRandomInstants(t *testing.T) {
	if os.Getenv("ES_OPERATIONAL_CHILD_FIXTURE") != "" {
		t.Skip("parent only")
	}
	rounds := 24
	if testing.Short() {
		rounds = 6
	}
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)
	random := rand.New(rand.NewSource(seed))
	// After the barrier the child needs some tens of milliseconds for the
	// whole handoff; the window spans it (calibrated on linux/amd64).
	low, span := 0, 60
	if v := os.Getenv("ES_TEST_KILL_WINDOW_MS"); v != "" {
		if _, err := fmt.Sscan(v, &low, &span); err != nil {
			t.Fatal(err)
		}
	}
	outcomes := map[string]int{}
	for round := 0; round < rounds; round++ {
		delay := time.Duration(low+random.Intn(span)) * time.Millisecond
		t.Run(fmt.Sprintf("round %d after %v", round, delay), func(t *testing.T) {
			// The child has no resolver: it continues a retained claim from
			// its establishment to the POST and the receipt.
			f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalEstablish)
			raw, err := json.Marshal(f.childFixture())
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "child.json")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, kill := context.WithCancel(context.Background())
			child := startOperationalChild(t, ctx, path)
			select {
			case <-child.ready:
			case logs := <-child.result:
				t.Fatalf("child stopped before readiness:\n%s", logs)
			case <-time.After(30 * time.Second):
				t.Fatal("child readiness timeout")
			}
			if _, err := fmt.Fprintln(child.input, "go"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(delay)
			kill() // exec.CommandContext sends SIGKILL
			logs := <-child.result
			died := !strings.Contains(logs, "--- PASS: TestOperationalHandoffChildProcess")
			var integrity string
			if err := f.db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
				t.Fatalf("integrity after SIGKILL: %q %v", integrity, err)
			}
			killed := operationalPrestageStateAt(t, f)
			if killed.Posts > 1 || killed.Claims > 1 {
				t.Fatalf("after SIGKILL: %+v", killed)
			}
			out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
			after := operationalPrestageStateAt(t, f)
			if after.Posts > 1 {
				t.Fatalf("a second POST after SIGKILL: before=%+v after=%+v out=%s", killed, after, operationalResultText(out))
			}
			var outcome string
			switch {
			case out.kind == operationalAccepted:
				if after.Posts != 1 || !after.Receipt {
					t.Fatalf("accepted without exactly one POST: %+v", after)
				}
				outcome = "completed"
			case after.Posts == 0 && after.Marker:
				outcome = "marker without sender"
			case after.Posts == 1:
				// The child sent; the survivor reconciles on a later call.
				again := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
				if final := operationalPrestageStateAt(t, f); final.Posts != 1 {
					t.Fatalf("reconciliation sent again: %+v", final)
				}
				outcome = "sent by the child, " + fmt.Sprint(again.kind)
			default:
				t.Fatalf("unexpected state after SIGKILL (child died=%t): out=%s killed=%+v after=%+v", died, operationalResultText(out), killed, after)
			}
			if os.Getenv("ES_TEST_KILL_LOGS") != "" {
				t.Logf("child logs:\n%s", logs)
			}
			outcomes[outcome]++
			t.Logf("child died=%t killed-state=%+v outcome=%s", died, killed, outcome)
		})
	}
	t.Logf("outcomes: %v", outcomes)
}

// TestOperationalAdmissionSIGKILLAtNamedWindows kills a child process at
// instants that the random-instant tests reach only by chance: the two
// of the dispatch window, after the first marker's COMMIT and before the
// registration POST, and after Nomad stored the job and before the child
// stored its receipt; and the three that leave a stage, with nothing staged,
// before the stamp, and after the stamp's COMMIT and before the first marker.
// Each window has one required outcome, so a change of timing cannot silently
// stop testing it.
func TestOperationalAdmissionSIGKILLAtNamedWindows(t *testing.T) {
	if os.Getenv("ES_OPERATIONAL_CHILD_FIXTURE") != "" {
		t.Skip("parent only")
	}
	t.Run("marker committed before the POST", func(t *testing.T) {
		f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalEstablish)
		fixture := f.childFixture()
		fixture.HoldBeforePost = true
		child, kill := startNamedWindowChild(t, fixture)
		select {
		case <-child.held:
		case logs := <-child.result:
			t.Fatalf("child stopped before its hold:\n%s", logs)
		case <-time.After(60 * time.Second):
			t.Fatal("child hold timeout")
		}
		kill() // exec.CommandContext sends SIGKILL
		logs := <-child.result
		if strings.Contains(logs, "--- PASS: TestOperationalHandoffChildProcess") {
			t.Fatalf("child survived its kill:\n%s", logs)
		}
		killed := operationalStateAfterKill(t, f)
		if killed.Claims != 1 || !killed.Marker || killed.Receipt || killed.Posts != 0 {
			t.Fatalf("not killed between the marker and the POST: %+v", killed)
		}
		stored, gets := operationalStoredRun(t, f), killed.Gets
		// The marker's owner is gone: a later owner never sends, and an
		// absent job is no proof that none was registered.
		for i := 0; i < 2; i++ {
			out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
			after := operationalPrestageStateAt(t, f)
			if out.kind != operationalAmbiguous || out.run != stored || out.receipt.Valid() ||
				after.Posts != 0 || !after.Marker || after.Receipt || after.Gets <= gets {
				t.Fatalf("survivor %d after a kill before the POST: out=%s after=%+v", i, operationalResultText(out), after)
			}
			gets = after.Gets
		}
	})
	for _, window := range []struct {
		name         string
		hold         func(*operationalChildFixture)
		stamp        bool
		materialized bool
	}{
		{"stage created and nothing staged", func(c *operationalChildFixture) { c.HoldBeforeMaterialize = true }, false, false},
		{"everything staged before the stamp", func(c *operationalChildFixture) { c.HoldBeforeStamp = true }, false, true},
		{"stamp committed before the marker", func(c *operationalChildFixture) { c.HoldBeforeMarker = true }, true, true},
	} {
		t.Run(window.name, func(t *testing.T) {
			f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalEstablish)
			fixture := f.childFixture()
			window.hold(&fixture)
			child, kill := startNamedWindowChild(t, fixture)
			select {
			case <-child.held:
			case logs := <-child.result:
				t.Fatalf("child stopped before its hold:\n%s", logs)
			case <-time.After(60 * time.Second):
				t.Fatal("child hold timeout")
			}
			held := operationalPrestageStateAt(t, f)
			if held.Claims != 1 || held.Stamp != window.stamp || held.Marker || held.StageEntries != 1 ||
				held.Materialized != window.materialized || held.Posts != 0 || held.Gets != 0 {
				t.Fatalf("child holds at another window: %+v", held)
			}
			stored, stage := operationalStoredRun(t, f), operationalStageTree(t, f)
			// While the child lives it owns the stage: another process with the
			// same key says pending, for that reason, and changes nothing.
			for i := 0; i < 2; i++ {
				out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
				if out.kind != operationalPending || out.reason != reliablesubmit.OperationalOccupiedReason || out.run != stored ||
					out.receipt.Valid() || out.operation != 0 || out.write != 0 {
					t.Fatalf("submit %d beside a live owner: %s", i, operationalResultText(out))
				}
				if after := operationalPrestageStateAt(t, f); after != held {
					t.Fatalf("submit %d beside a live owner changed the claim: before=%+v after=%+v", i, held, after)
				}
				if now := operationalStageTree(t, f); now != stage {
					t.Fatalf("submit %d beside a live owner changed its stage:\nbefore:\n%s\nnow:\n%s", i, stage, now)
				}
			}
			kill() // exec.CommandContext sends SIGKILL
			logs := <-child.result
			if strings.Contains(logs, "--- PASS: TestOperationalHandoffChildProcess") {
				t.Fatalf("child survived its kill:\n%s", logs)
			}
			if killed := operationalStateAfterKill(t, f); killed != held {
				t.Fatalf("the kill changed the claim: before=%+v after=%+v", held, killed)
			}
			// The owner is gone, and with it the lock of its stage. The next
			// submit with the same key finishes that same run.
			out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
			assertOperationalCompleted(t, f, out, "the submit after the kill")
			if after := operationalPrestageStateAt(t, f); out.run != stored || operationalStoredRun(t, f) != stored || after.Grants != held.Grants {
				t.Fatalf("the submit after the kill did not finish the same run: %s after=%+v", operationalResultText(out), after)
			}
		})
	}
	t.Run("job registered before the receipt", func(t *testing.T) {
		f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalEstablish)
		// Buffered, so a POST that arrives after the parent gave up does not
		// block the fake Nomad's handler and hang the server's close.
		registered, release := make(chan struct{}, 1), make(chan struct{})
		f.receiver.mu.Lock()
		f.receiver.registered, f.receiver.registeredRelease = registered, release
		f.receiver.mu.Unlock()
		released := false
		defer func() {
			if !released {
				close(release)
			}
		}()
		child, kill := startNamedWindowChild(t, f.childFixture())
		select {
		case <-registered:
		case logs := <-child.result:
			t.Fatalf("child stopped before Nomad stored its job:\n%s", logs)
		case <-time.After(60 * time.Second):
			t.Fatal("registration timeout")
		}
		kill()
		logs := <-child.result
		f.receiver.mu.Lock()
		storedJob := append([]byte(nil), f.receiver.job...)
		f.receiver.mu.Unlock()
		if len(storedJob) == 0 {
			t.Fatal("killed before the fake Nomad stored the job")
		}
		// Only now may the fake Nomad answer, to a connection nobody holds.
		released = true
		close(release)
		f.receiver.mu.Lock()
		f.receiver.registered, f.receiver.registeredRelease = nil, nil
		f.receiver.mu.Unlock()
		if strings.Contains(logs, "--- PASS: TestOperationalHandoffChildProcess") || strings.Contains(logs, "ES_OPERATIONAL_CHILD_RESULT") {
			t.Fatalf("child survived its kill:\n%s", logs)
		}
		killed := operationalStateAfterKill(t, f)
		if killed.Claims != 1 || !killed.Marker || killed.Receipt || killed.Posts != 1 {
			t.Fatalf("not killed between the registration and the receipt: %+v", killed)
		}
		stored := operationalStoredRun(t, f)
		var job struct{ Meta map[string]string }
		if err := json.Unmarshal(storedJob, &job); err != nil || job.Meta["run_id"] != stored {
			t.Fatalf("the job Nomad stored is not the killed child's run %q: %v %q", stored, err, job.Meta["run_id"])
		}
		// A later owner observes the registered job and records the receipt
		// for the same run, without a second POST.
		first := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
		after := operationalPrestageStateAt(t, f)
		if first.kind != operationalAccepted || first.run != stored || !first.receipt.Valid() ||
			after.Posts != 1 || !after.Receipt || after.Gets == 0 {
			t.Fatalf("survivor after a kill before the receipt: out=%s after=%+v", operationalResultText(first), after)
		}
		again := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
		if final := operationalPrestageStateAt(t, f); again.kind != operationalAccepted || again.run != first.run ||
			!again.receipt.Equal(first.receipt) || final.Posts != 1 {
			t.Fatalf("replay after recovery: out=%s final=%+v", operationalResultText(again), final)
		}
	})
}

// startNamedWindowChild writes the fixture, starts the child, waits at its
// barrier and lets it pass. The returned function kills it with SIGKILL.
func startNamedWindowChild(t *testing.T, fixture operationalChildFixture) (operationalChild, context.CancelFunc) {
	t.Helper()
	raw, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "child.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, kill := context.WithCancel(context.Background())
	t.Cleanup(kill)
	child := startOperationalChild(t, ctx, path)
	select {
	case <-child.ready:
	case logs := <-child.result:
		t.Fatalf("child stopped before readiness:\n%s", logs)
	case <-time.After(60 * time.Second):
		t.Fatal("child readiness timeout")
	}
	if _, err := fmt.Fprintln(child.input, "go"); err != nil {
		t.Fatal(err)
	}
	return child, kill
}

// operationalStateAfterKill checks the store's integrity after a kill and
// returns its state.
func operationalStateAfterKill(t *testing.T, f *operationalFixture) operationalPrestageState {
	t.Helper()
	var integrity string
	if err := f.db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity after SIGKILL: %q %v", integrity, err)
	}
	return operationalPrestageStateAt(t, f)
}

// operationalStoredRun returns the run the killed child assigned and stored:
// the name of the one stage it created for that run.
func operationalStoredRun(t *testing.T, f *operationalFixture) string {
	t.Helper()
	entries, err := os.ReadDir(f.domain.realm.staging)
	if err != nil || len(entries) != 1 {
		t.Fatalf("stage inventory after SIGKILL: %d %v", len(entries), err)
	}
	return entries[0].Name()
}

// operationalStageTree describes every entry under the staging folder, the
// folder included, links not followed, with the fields the stage custody check
// compares (platformStatSnapshotStable) and more: path, device, inode, type and
// permission bits, owner, link count, size, modification and change time, and
// a file's SHA-256. Any write to an entry's bytes or inode moves its change
// time, which no system call sets back, so two equal descriptions mean no entry
// was added, removed, replaced, written or otherwise changed in between.
func operationalStageTree(t *testing.T, f *operationalFixture) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(f.domain.realm.staging, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		var st unix.Stat_t
		if err := unix.Lstat(path, &st); err != nil {
			return err
		}
		line := fmt.Sprintf("%s dev=%d inode=%d mode=%o uid=%d gid=%d links=%d size=%d modified=%d.%09d changed=%d.%09d",
			path, st.Dev, st.Ino, st.Mode, st.Uid, st.Gid, st.Nlink, st.Size, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec)
		if entry.Type().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			line += fmt.Sprintf(" sha256=%x", sha256.Sum256(raw))
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}
