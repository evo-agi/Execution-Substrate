package vendorkeys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"execution-substrate/addons/mags/anthropicmessages"
	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/secretstoretest"
)

const (
	first  = "sk-ant-api00-first-key-of-the-tests"
	second = "sk-ant-api00-second-key-of-the-tests"
)

var use = Use{API: anthropicmessages.API{}, Name: "agent-runs"}

func fixture() (*secretstoretest.Memory, *Keys) {
	store := secretstoretest.NewMemory()
	store.PutSecret(use.Name, first)
	return store, New(store, []Use{use})
}

func reads(t *testing.T, keys *Keys, why, want string) {
	t.Helper()
	if key, err := keys.Read(t.Context(), use); err != nil || key != want {
		t.Errorf("%s: %q, %v", why, key, err)
	}
}

func TestAReplacedKeyServesTheNextRead(t *testing.T) {
	t.Parallel()

	store, keys := fixture()
	reads(t, keys, "at first", first)
	store.PutSecret(use.Name, second)
	reads(t, keys, "after the owner has replaced it", second)
}

func TestTheLastKeyServesWhileTheStoreIsAway(t *testing.T) {
	t.Parallel()

	store, keys := fixture()
	store.SetAvailable(false)
	if key, err := keys.Read(t.Context(), use); key != "" || !errors.Is(err, secretstore.ErrUnavailable) {
		t.Errorf("before the first read: %q, %v", key, err)
	}
	if keys.Ready(t.Context()) {
		t.Error("ready without a key")
	}
	store.SetAvailable(true)
	reads(t, keys, "at first", first)
	store.PutSecret(use.Name, second)
	store.SetAvailable(false)
	reads(t, keys, "while the store is away", first)
	store.SetAvailable(true)
	reads(t, keys, "after that", second)
}

// refusing is a store that does not let MAGS read.
type refusing struct{ secretstore.Store }

func (refusing) Read(context.Context, string) (string, error) {
	return "", fmt.Errorf("%w: no", secretstore.ErrRefused)
}

// What the store says is final: MAGS does not go on with a key that is gone,
// also when the store is away after that.
func TestAKeyThatIsGoneIsDropped(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(store *secretstoretest.Memory, keys *Keys){
		"removed": func(_ *secretstoretest.Memory, keys *Keys) { keys.store = secretstoretest.NewMemory() },
		"refused": func(_ *secretstoretest.Memory, keys *Keys) { keys.store = refusing{} },
		"not a key": func(store *secretstoretest.Memory, _ *Keys) {
			store.PutSecret(use.Name, "sk-ant-oat01-a-login-of-the-tests")
		},
		"empty":       func(store *secretstoretest.Memory, _ *Keys) { store.PutSecret(use.Name, "") },
		"with a line": func(store *secretstoretest.Memory, _ *Keys) { store.PutSecret(use.Name, first+"\n") },
	} {
		store, keys := fixture()
		reads(t, keys, name+", at first", first)
		change(store, keys)
		key, err := keys.Read(t.Context(), use)
		if err == nil || key != "" || errors.Is(err, secretstore.ErrUnavailable) {
			t.Errorf("%s: %q, %v", name, key, err)
		} else if strings.Contains(err.Error(), "of-the-tests") {
			t.Errorf("%s: the error shows the key: %v", name, err)
		}
		store.SetAvailable(false)
		keys.store = store
		if key, err := keys.Read(t.Context(), use); key != "" || !errors.Is(err, secretstore.ErrUnavailable) {
			t.Errorf("%s, and then the store is away: %q, %v", name, key, err)
		}
	}
}

func TestACallerThatGivesUpChangesNothing(t *testing.T) {
	t.Parallel()

	store, keys := fixture()
	reads(t, keys, "at first", first)
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	late, cancel := context.WithDeadline(t.Context(), time.Now())
	defer cancel()
	for _, ctx := range []context.Context{gone, late} {
		if key, err := keys.Read(ctx, use); key != "" || !errors.Is(err, ctx.Err()) {
			t.Errorf("%v: %q, %v", ctx.Err(), key, err)
		}
	}
	store.SetAvailable(false)
	reads(t, keys, "after that, while the store is away", first)
}

// slow is a store whose answers a test holds back.
type slow struct {
	secretstore.Store
	begun   chan struct{}
	release chan struct{}
}

func (s *slow) Read(ctx context.Context, name string) (string, error) {
	key, err := s.Store.Read(ctx, name)
	s.begun <- struct{}{}
	<-s.release
	return key, err
}

// An answer to an earlier read that comes after that to a later one does not
// bring the old key back.
func TestALateAnswerDoesNotBringAKeyBack(t *testing.T) {
	t.Parallel()

	store, keys := fixture()
	held := &slow{Store: store, begun: make(chan struct{}), release: make(chan struct{})}
	keys.store = held
	var wait sync.WaitGroup
	wait.Go(func() { reads(t, keys, "the earlier read", first) })
	<-held.begun
	keys.store = store
	store.PutSecret(use.Name, second)
	reads(t, keys, "the later read", second)
	close(held.release)
	wait.Wait()
	store.SetAvailable(false)
	reads(t, keys, "while the store is away", second)
}

func TestReadAllNeedsEveryKey(t *testing.T) {
	t.Parallel()

	store := secretstoretest.NewMemory()
	other := Use{API: use.API, Name: "research"}
	keys := New(store, []Use{use, other})
	for _, test := range []struct{ name, want string }{{use.Name, `"agent-runs"`}, {other.Name, `"research"`}} {
		if err := keys.ReadAll(t.Context()); !errors.Is(err, secretstore.ErrNotFound) || !strings.Contains(err.Error(), test.want) {
			t.Errorf("without %s: %v", test.name, err)
		}
		if keys.Ready(t.Context()) {
			t.Errorf("ready without %s", test.name)
		}
		store.PutSecret(test.name, first)
		keys.checked = time.Time{}
	}
	if err := keys.ReadAll(t.Context()); err != nil {
		t.Error(err)
	}
	if !keys.Ready(t.Context()) {
		t.Error("not ready with every key")
	}
}

// counting counts the reads of a store.
type counting struct {
	secretstore.Store
	mu    sync.Mutex
	reads int
}

func (c *counting) Read(ctx context.Context, name string) (string, error) {
	c.mu.Lock()
	c.reads++
	c.mu.Unlock()
	return c.Store.Read(ctx, name)
}

func TestReadyAsksTheStoreOnceInTenSeconds(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		store := secretstoretest.NewMemory()
		store.PutSecret(use.Name, first)
		counted := &counting{Store: store}
		keys := New(counted, []Use{use})
		is := func(ready bool, reads int) {
			t.Helper()
			var wait sync.WaitGroup
			for range 5 {
				wait.Go(func() { keys.Ready(t.Context()) })
			}
			wait.Wait()
			if got := keys.Ready(t.Context()); got != ready || counted.reads != reads {
				t.Errorf("ready is %v after %d reads, want %v after %d", got, counted.reads, ready, reads)
			}
		}
		is(true, 1)
		counted.Store = secretstoretest.NewMemory()
		time.Sleep(10*time.Second - time.Nanosecond)
		is(true, 1)
		time.Sleep(time.Nanosecond)
		is(false, 2)
		counted.Store = store
		is(false, 2)
		// What a request finds out counts at once.
		reads(t, keys, "a request", first)
		is(true, 3)
		time.Sleep(10 * time.Second)
		store.SetAvailable(false)
		is(true, 4)
	})
}

// Without t.Parallel, no other test writes to the log.
func TestWhatOnlyTheLogSays(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	store, keys := fixture()
	reads(t, keys, "at first", first)
	keys.Ready(t.Context())
	for range 2 {
		store.SetAvailable(false)
		reads(t, keys, "away", first)
		reads(t, keys, "away", first)
		store.SetAvailable(true)
		reads(t, keys, "back", first)
	}
	if got := strings.Count(logged.String(), `mags: the vendor key "agent-runs" is the one that the secret store gave out last: `); got != 2 || strings.Count(logged.String(), "\n") != 2 {
		t.Errorf("the log says %s", logged.String())
	}
	logged.Reset()
	New(secretstoretest.NewMemory(), []Use{use}).Ready(t.Context())
	if !strings.HasPrefix(logged.String(), `2`) || !strings.Contains(logged.String(), `mags: the vendor key "agent-runs" cannot be used: `) || strings.Contains(logged.String(), first) {
		t.Errorf("the log says %s", logged.String())
	}
}
