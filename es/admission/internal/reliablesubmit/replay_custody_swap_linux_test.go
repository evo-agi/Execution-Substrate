package reliablesubmit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReplayCustodyCheckPublishedRefConcurrentSwap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	custody, record, keys, frozen, root := a1ReadCustodyFixture(t)
	grant, err := custody.ReserveSealUse(ctx, frozen)
	replayRequireOK(t, err)
	pub, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
	replayRequireOK(t, err)
	object := filepath.Join(root, filepath.FromSlash(pub.descriptor.ref))
	sealed, err := os.ReadFile(object)
	replayRequireOK(t, err)
	other := filepath.Join(root, "objects", "v1", "swap-other")
	replayRequireOK(t, os.WriteFile(other, sealed, 0o600))
	stop := make(chan struct{})
	ready := make(chan struct{})
	swapErr := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		first := true
		for {
			select {
			case <-stop:
				return
			default:
			}
			err := unix.Renameat2(unix.AT_FDCWD, object, unix.AT_FDCWD, other, unix.RENAME_EXCHANGE)
			if err != nil {
				swapErr <- err
				return
			}
			if first {
				first = false
				close(ready)
			}
		}
	}()
	select {
	case <-ready:
	case err := <-swapErr:
		close(stop)
		wg.Wait()
		t.Fatalf("swap setup: %v", err)
	case <-ctx.Done():
		close(stop)
		wg.Wait()
		t.Fatalf("swap did not start: %v", ctx.Err())
	}
	var checkErr error
	for ctx.Err() == nil {
		_, checkErr = custody.checkPublishedRef(ctx, record.claim, record.plan, keys, pub.descriptor)
		if checkErr != nil {
			break
		}
	}
	close(stop)
	wg.Wait()
	select {
	case err := <-swapErr:
		t.Fatalf("swap failed: %v", err)
	default:
	}
	if ctx.Err() != nil || checkErr == nil {
		t.Fatalf("swap was not refused before the deadline: error=%v deadline=%v", checkErr, ctx.Err())
	}
	t.Logf("concurrent swap refusal: %v", checkErr)
	if !errors.Is(checkErr, errClaimStoreUnavailable) {
		t.Fatalf("concurrent swap refusal error = %v", checkErr)
	}
}
