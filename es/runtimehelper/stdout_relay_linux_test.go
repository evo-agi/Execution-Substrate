package runtimehelper

import (
	"io"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The workload can make its stdout hold more than one read takes, and still have
// all of it there when it ends.
func TestRelayCountsAllThatALargePipeHolds(t *testing.T) {
	relay, reader := relayTo(t)
	capacity, err := unix.FcntlInt(relay.writer.Fd(), unix.F_SETPIPE_SZ, maximumPipeBytes)
	if err != nil {
		t.Fatal(err)
	}
	// Nobody takes the relay's output yet, so it stops with one buffer in the
	// target's pipe and one in its hand.
	output := make([]byte, 2*stdoutRelayBufferBytes+capacity)
	if _, err := relay.writer.Write(output); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(200*time.Millisecond, func() { _, _ = io.Copy(io.Discard, reader) })
	tally, err := relay.finish(time.Now().Add(10 * time.Second))
	if err != nil || tally.Bytes() != int64(len(output)) {
		t.Fatalf("counted %+v (%v), want %d bytes", tally, err, len(output))
	}
}
