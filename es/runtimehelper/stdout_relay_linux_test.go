package runtimehelper

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"execution-substrate/es/internal/runlog"
	"golang.org/x/sys/unix"
)

// largePipeBytes is what a program without privileges can make its stdout hold
// on most hosts (fs.pipe-max-size).
const largePipeBytes = 1 << 20

// The workload can make its stdout hold more than one read takes, and still have
// all of it there when it ends.
func TestRelayCountsAllThatALargePipeHolds(t *testing.T) {
	line := []byte("0123456789abcde\n")
	for _, test := range []struct {
		name string
		// fill prints the start of output to the relay until its pipe is full,
		// and returns how much that was.
		fill func(t *testing.T, relay *stdoutRelay, output []byte) int
		// least is what the pipe then holds.
		least int
	}{
		{"written", func(t *testing.T, relay *stdoutRelay, output []byte) int {
			// Nobody takes the relay's output yet, so it stops with one buffer in
			// the target's pipe and one in its hand.
			count, err := relay.writer.Write(output[:2*stdoutRelayBufferBytes+largePipeBytes])
			if err != nil {
				t.Fatal(err)
			}
			return count
		}, largePipeBytes},
		// The pipe then takes over the socket's buffers, which are larger than
		// its own.
		{"moved from a socket", moveFromSocket, largePipeBytes + 2*stdoutRelayBufferBytes},
	} {
		t.Run(test.name, func(t *testing.T) {
			relay, reader := relayTo(t)
			if _, err := unix.FcntlInt(relay.writer.Fd(), unix.F_SETPIPE_SZ, largePipeBytes); err != nil {
				t.Fatal(err)
			}
			output := bytes.Repeat(line, 8*largePipeBytes/len(line))
			output = output[:test.fill(t, relay, output)]
			if held, err := unix.IoctlGetInt(int(relay.writer.Fd()), unix.TIOCINQ); err != nil || held < test.least {
				t.Fatalf("the pipe holds %d bytes (%v), want at least %d", held, err, test.least)
			}

			time.AfterFunc(200*time.Millisecond, func() { _, _ = io.Copy(io.Discard, reader) })
			tally, err := relay.finish(time.Now().Add(10 * time.Second))
			if err != nil || tally.Bytes() != int64(len(output)) || !stdoutRecordOf(output).Complete(tally) {
				t.Fatalf("counted %+v (%v), want %d bytes", tally, err, len(output))
			}
		})
	}
}

func moveFromSocket(t *testing.T, relay *stdoutRelay, output []byte) int {
	t.Helper()
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	source := os.NewFile(uintptr(sockets[1]), "source")
	written := make(chan struct{})
	go func() {
		defer close(written)
		_, _ = source.Write(output)
	}()
	defer func() {
		_ = unix.Close(sockets[0])
		<-written
		_ = source.Close()
	}()

	moved := 0
	// A full pipe and an empty socket give the same error, so the pipe is full
	// when that goes on.
	for lastProgress := time.Now(); time.Since(lastProgress) < 500*time.Millisecond; {
		count, err := unix.Splice(sockets[0], nil, int(relay.writer.Fd()), nil, largePipeBytes, unix.SPLICE_F_NONBLOCK)
		switch {
		case err == unix.EAGAIN || err == unix.EINTR:
			time.Sleep(time.Millisecond)
		case err != nil:
			t.Fatal(err)
		default:
			moved += int(count)
			lastProgress = time.Now()
		}
	}
	return moved
}

// relayBetween starts a relay from reader, in place of the pipe's end, and
// returns the end of its target.
func relayBetween(t *testing.T, readerFD int, writerFD int) (*stdoutRelay, *os.File) {
	t.Helper()
	reader, target, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	relay := &stdoutRelay{
		writer: os.NewFile(uintptr(writerFD), "writer"),
		reader: os.NewFile(uintptr(readerFD), "reader"),
		target: target,
		tally:  runlog.NewTally(),
		done:   make(chan struct{}),
	}
	go func() {
		defer close(relay.done)
		relay.err = relay.copyOutput()
	}()
	t.Cleanup(func() {
		_ = reader.Close()
		_ = relay.reader.Close()
		<-relay.done
		_ = relay.writer.Close()
		_ = target.Close()
	})
	return relay, reader
}

// messageSockets are two connected sockets that keep messages apart. A read
// returns nothing for an empty message, and a pipe's reader can see the same.
func messageSockets(t *testing.T) (readerFD int, writerFD int) {
	t.Helper()
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	return sockets[0], sockets[1]
}

func send(t *testing.T, fd int, messages ...[]byte) {
	t.Helper()
	for _, message := range messages {
		if err := unix.Send(fd, message, 0); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRelayGoesOnAfterAnEmptyRead(t *testing.T) {
	readerFD, writerFD := messageSockets(t)
	relay, reader := relayBetween(t, readerFD, writerFD)
	// The relay reads the first empty message while the workload runs. The two
	// full buffers then stop it, so it finds the second one at the end.
	full := bytes.Repeat([]byte("x"), stdoutRelayBufferBytes)
	messages := [][]byte{[]byte("one\n"), nil, full, full, nil, []byte("end\n")}
	send(t, writerFD, messages...)
	output := bytes.Join(messages, nil)
	time.AfterFunc(200*time.Millisecond, func() { _, _ = io.Copy(io.Discard, reader) })
	tally, err := relay.finish(time.Now().Add(10 * time.Second))
	if err != nil || tally.Bytes() != int64(len(output)) || !stdoutRecordOf(output).Complete(tally) {
		t.Fatalf("counted %+v (%v), want %d bytes", tally, err, len(output))
	}
}

// A relay that cannot read everything says so: what it counted is then not all
// that the run printed.
func TestRelaySaysWhenItCannotRead(t *testing.T) {
	// breakOff closes the writer while a message for it is unread. The next read
	// of the relay then fails.
	breakOff := func(t *testing.T, relay *stdoutRelay, readerFD int) {
		t.Helper()
		send(t, readerFD, []byte("unread"))
		if err := relay.writer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		name  string
		relay func(t *testing.T) (*stdoutRelay, *os.File)
		error error
	}{
		{"while the workload runs", func(t *testing.T) (*stdoutRelay, *os.File) {
			readerFD, writerFD := messageSockets(t)
			relay, reader := relayBetween(t, readerFD, writerFD)
			breakOff(t, relay, readerFD)
			select {
			case <-relay.done:
			case <-time.After(10 * time.Second):
				t.Fatal("the relay goes on")
			}
			return relay, reader
		}, unix.ECONNRESET},
		{"at the end", func(t *testing.T) (*stdoutRelay, *os.File) {
			readerFD, writerFD := messageSockets(t)
			relay, reader := relayBetween(t, readerFD, writerFD)
			full := make([]byte, stdoutRelayBufferBytes)
			send(t, writerFD, full, full, []byte("end\n"))
			// Both full buffers have left the socket, and the relay waits.
			time.Sleep(200 * time.Millisecond)
			breakOff(t, relay, readerFD)
			return relay, reader
		}, unix.ECONNRESET},
		{"because it does not learn how much there is", func(t *testing.T) (*stdoutRelay, *os.File) {
			var fds [2]int
			for i := range fds {
				fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
				if err != nil {
					t.Fatal(err)
				}
				fds[i] = fd
			}
			return relayBetween(t, fds[0], fds[1])
		}, unix.ENOTTY},
	} {
		t.Run(test.name, func(t *testing.T) {
			relay, reader := test.relay(t)
			time.AfterFunc(200*time.Millisecond, func() { _, _ = io.Copy(io.Discard, reader) })
			if tally, err := relay.finish(time.Now().Add(10 * time.Second)); !errors.Is(err, test.error) {
				t.Fatalf("counted %+v, err = %v, want %v", tally, err, test.error)
			}
		})
	}
}
