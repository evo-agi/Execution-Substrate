package runtimehelper

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// largePipeBytes is what a program without privileges can make its stdout
	// hold on most hosts (fs.pipe-max-size).
	largePipeBytes = 1 << 20
	// packetBytes is the longest packet of a pipe on most hosts.
	packetBytes = 4 << 10
	// nearlyOneRead is so much that a read that starts with it ends inside the
	// packet after it.
	nearlyOneRead = stdoutRelayBufferBytes - packetBytes/2
)

// pipePrinter prints to a pipe in each way that Linux has.
type pipePrinter struct {
	t       *testing.T
	stdout  int
	printed bytes.Buffer
	lines   int
}

// next is the next size bytes of numbered lines, so that no part of what is
// printed is like another.
func (printer *pipePrinter) next(size int) []byte {
	var output bytes.Buffer
	for output.Len() < size {
		printer.lines++
		fmt.Fprintf(&output, "line %09d\n", printer.lines)
	}
	output.Truncate(size)
	_, _ = printer.printed.Write(output.Bytes())
	return output.Bytes()
}

func (printer *pipePrinter) write(size int) {
	printer.t.Helper()
	if count, err := unix.Write(printer.stdout, printer.next(size)); err != nil || count != size {
		printer.t.Fatalf("wrote %d of %d bytes: %v", count, size, err)
	}
}

// inPackets calls print while each write makes a packet of its own.
func (printer *pipePrinter) inPackets(print func()) {
	printer.t.Helper()
	printer.setStdoutFlags(unix.O_DIRECT)
	print()
	printer.setStdoutFlags(0)
}

func (printer *pipePrinter) setStdoutFlags(flags int) {
	printer.t.Helper()
	if _, err := unix.FcntlInt(uintptr(printer.stdout), unix.F_SETFL, flags); err != nil {
		printer.t.Fatal(err)
	}
}

// moveFromSocket prints size bytes through a socket. The pipe then takes over
// the socket's buffers, which are larger than its own.
func (printer *pipePrinter) moveFromSocket(size int) {
	printer.t.Helper()
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		printer.t.Fatal(err)
	}
	printer.moveThrough(sockets[1], sockets[0], size)
}

// movePacket prints a packet through another pipe.
func (printer *pipePrinter) movePacket() {
	printer.t.Helper()
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_DIRECT|unix.O_CLOEXEC); err != nil {
		printer.t.Fatal(err)
	}
	printer.moveThrough(pipe[1], pipe[0], packetBytes)
}

// moveThrough prints size bytes by writing them to one end of something and
// moving them from its other end to the pipe. It closes both ends.
func (printer *pipePrinter) moveThrough(writer int, reader int, size int) {
	printer.t.Helper()
	defer unix.Close(writer)
	defer unix.Close(reader)
	if count, err := unix.Write(writer, printer.next(size)); err != nil || count != size {
		printer.t.Fatalf("wrote %d of %d bytes: %v", count, size, err)
	}
	for moved := 0; moved < size; {
		count, err := unix.Splice(reader, nil, printer.stdout, nil, size-moved, unix.SPLICE_F_NONBLOCK)
		if err != nil {
			printer.t.Fatalf("moved %d of %d bytes: %v", moved, size, err)
		}
		moved += int(count)
	}
}

// failToWrite writes size bytes from an address where nothing is. Some versions
// of Linux then leave an empty piece in the pipe.
func (printer *pipePrinter) failToWrite(size int) {
	printer.t.Helper()
	if _, _, err := unix.Syscall(unix.SYS_WRITE, uintptr(printer.stdout), 1, uintptr(size)); err != unix.EFAULT {
		printer.t.Fatalf("err = %v, want %v", err, unix.EFAULT)
	}
}

// Whatever way the workload prints, the relay passes on every byte, both while
// the workload runs and of what is still in the pipe at its end.
func TestRelayPassesOnEveryPieceInThePipe(t *testing.T) {
	times := func(count int, print func(printer *pipePrinter)) func(*pipePrinter) {
		return func(printer *pipePrinter) {
			for range count {
				print(printer)
			}
		}
	}
	for _, test := range []struct {
		name string
		// print prints more than one read takes, and no more than the pipe holds.
		print func(printer *pipePrinter)
	}{
		{"writes", func(printer *pipePrinter) { printer.write(largePipeBytes) }},
		{"a socket's buffers", times(9, func(printer *pipePrinter) {
			printer.moveFromSocket(largePipeBytes / 8)
		})},
		{"packets after writes", times(12, func(printer *pipePrinter) {
			printer.write(nearlyOneRead)
			printer.inPackets(func() { printer.write(packetBytes) })
		})},
		{"packets of another pipe after writes", times(12, func(printer *pipePrinter) {
			printer.write(nearlyOneRead)
			printer.movePacket()
		})},
		{"packets after a socket's buffers", times(8, func(printer *pipePrinter) {
			printer.moveFromSocket(nearlyOneRead)
			printer.inPackets(func() { printer.write(packetBytes) })
		})},
		{"small packets", func(printer *pipePrinter) {
			printer.inPackets(func() { times(250, func(printer *pipePrinter) { printer.write(700) })(printer) })
		}},
		{"writes that fail", times(4, func(printer *pipePrinter) {
			printer.write(100)
			// More than the pipe of the relay has room for.
			times(20, func(printer *pipePrinter) { printer.failToWrite(packetBytes) })(printer)
			printer.write(nearlyOneRead)
			printer.inPackets(func() {
				times(20, func(printer *pipePrinter) { printer.failToWrite(1) })(printer)
				printer.write(100)
				printer.failToWrite(1)
			})
		})},
	} {
		for when, atTheEnd := range map[string]bool{"while the workload runs": false, "at its end": true} {
			t.Run(test.name+", "+when, func(t *testing.T) {
				relay, reader := relayTo(t)
				stdout := int(relay.writer.Fd())
				if _, err := unix.FcntlInt(uintptr(stdout), unix.F_SETPIPE_SZ, largePipeBytes); err != nil {
					t.Fatal(err)
				}
				// Nobody takes the relay's output yet, so it stops with one read in
				// the pipe to its target and one in its hand.
				printer := &pipePrinter{t: t, stdout: stdout}
				printer.write(2 * stdoutRelayBufferBytes)
				waitUntilPipeHolds(t, stdout, func(held int) bool { return held < stdoutRelayBufferBytes })
				test.print(printer)
				waitUntilPipeHolds(t, stdout, func(held int) bool { return held > stdoutRelayBufferBytes })

				var passedOn bytes.Buffer
				read := make(chan struct{})
				take := func() {
					defer close(read)
					_, _ = io.Copy(&passedOn, reader)
				}
				if atTheEnd {
					time.AfterFunc(100*time.Millisecond, take)
				} else {
					go take()
					waitUntilPipeHolds(t, stdout, func(held int) bool { return held == 0 })
				}
				log, err := relay.finish(time.Now().Add(10 * time.Second))
				if err != nil {
					t.Fatal(err)
				}
				if err := relay.target.Close(); err != nil {
					t.Fatal(err)
				}
				<-read
				if !bytes.Equal(passedOn.Bytes(), printer.printed.Bytes()) {
					t.Errorf("%d bytes came through, want the %d that were printed", passedOn.Len(), printer.printed.Len())
				}
				if got, want := log.End(), sumOf(printer.printed.String()); got != want {
					t.Errorf("the log is %+v, want %+v", got, want)
				}
			})
		}
	}
}

// While a workload prints nothing, its supervisor uses no processor time.
func TestRelaySleepsUntilThereIsOutput(t *testing.T) {
	relay, _ := relayTo(t)
	if _, err := relay.writer.WriteString("one\n"); err != nil {
		t.Fatal(err)
	}
	waitUntilPipeHolds(t, int(relay.writer.Fd()), func(held int) bool { return held == 0 })
	processorTime := func() time.Duration {
		var usage unix.Rusage
		if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
			t.Fatal(err)
		}
		return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
	}
	before := processorTime()
	time.Sleep(500 * time.Millisecond)
	if used := processorTime() - before; used > 200*time.Millisecond {
		t.Fatalf("the relay used %s of 500ms", used)
	}
}

// A signal can end poll(2), and pieces that the supervisor then overlooks could
// keep it waiting. Here a file limit of zero makes poll(2) fail.
func TestRelayLooksAgainWhenItCannotLookIntoThePipe(t *testing.T) {
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = unix.Close(pipe[0]), unix.Close(pipe[1]) }()
	// A signal can end some of these looks too: Go sends them to its threads.
	for looks := 1; holdsPieces(pipe[0]); looks++ {
		if looks == 100 {
			t.Fatal("an empty pipe holds something")
		}
	}
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 0, Max: limit.Max}); err != nil {
		t.Fatal(err)
	}
	looksAgain := holdsPieces(pipe[0])
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	if !looksAgain {
		t.Fatal("the supervisor takes a failed look for an empty pipe")
	}
}

func TestHoldsPiecesSaysWhetherAPipeHoldsAnything(t *testing.T) {
	for _, test := range []struct {
		name        string
		content     string
		closeWriter bool
		want        bool
	}{
		{"an empty pipe", "", false, false},
		{"a pipe with one byte", "x", false, true},
		{"a pipe whose writer is closed", "", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var pipe [2]int
			if err := unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
				t.Fatal(err)
			}
			writerOpen := true
			t.Cleanup(func() {
				if err := unix.Close(pipe[0]); err != nil {
					t.Errorf("close reader: %v", err)
				}
				if writerOpen {
					if err := unix.Close(pipe[1]); err != nil {
						t.Errorf("close writer: %v", err)
					}
				}
			})
			if test.content != "" {
				count, err := unix.Write(pipe[1], []byte(test.content))
				if err != nil || count != len(test.content) {
					t.Fatalf("wrote %d of %d bytes: %v", count, len(test.content), err)
				}
			}
			if test.closeWriter {
				if err := unix.Close(pipe[1]); err != nil {
					t.Fatal(err)
				}
				writerOpen = false
			}
			if got := holdsPieces(pipe[0]); got != test.want {
				t.Fatalf("holdsPieces = %t, want %t", got, test.want)
			}
		})
	}
}

func TestRelayKeepsItsOwnPipeToItself(t *testing.T) {
	relay, _ := relayTo(t)
	own := relay.output.(*splicedOutput).own
	for _, fd := range own {
		if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("a program that the supervisor starts gets the pipe: flags %#x (%v)", flags, err)
		}
	}
	if _, err := relay.finish(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, fd := range own {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != unix.EBADF {
			t.Errorf("the pipe is still open: err = %v", err)
		}
	}
}

func TestRelaySaysWhenItCannotMoveTheOutput(t *testing.T) {
	folder, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()
	output, err := pipeOutput(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	// Which number it is differs between versions of Linux.
	var number unix.Errno
	if count, err := output.Read(make([]byte, 10)); !errors.As(err, &number) {
		t.Fatalf("read %d bytes from a folder, err = %v", count, err)
	}
}

func waitUntilPipeHolds(t *testing.T, pipe int, enough func(held int) bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		held, err := unix.IoctlGetInt(pipe, unix.TIOCINQ)
		if err != nil {
			t.Fatal(err)
		}
		if enough(held) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the pipe holds %d bytes", held)
		}
	}
}
