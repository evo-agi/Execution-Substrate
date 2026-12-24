package runtimehelper

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// bytesInPipeRequest is FIONREAD, which Linux also calls TIOCINQ.
const bytesInPipeRequest = unix.TIOCINQ

// pipeOutput returns what comes out of the pipe that reader is the end of. A
// Linux pipe holds pieces, and a program chooses how it writes them (pipe(2),
// O_DIRECT). splice(2) moves them to another pipe as they are and splits one
// that is too long, so what is read from there is every byte.
func pipeOutput(reader *os.File) (io.ReadCloser, error) {
	output := &splicedOutput{reader: reader}
	if err := unix.Pipe2(output.own[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		return nil, err
	}
	return output, nil
}

type splicedOutput struct {
	reader *os.File
	// own are the two ends of the other pipe, which nothing else uses. It never
	// holds more than one read takes.
	own [2]int
}

// Read must get a buffer of the same length each time. It returns no bytes and
// no error for a piece that is empty.
func (output *splicedOutput) Read(buffer []byte) (int, error) {
	for {
		count, err := unix.Read(output.own[0], buffer)
		if err != unix.EAGAIN {
			return max(count, 0), err
		}
		if err := output.move(len(buffer)); err != nil {
			return 0, err
		}
	}
}

// move waits until there is output and moves at most size bytes of it to the own
// pipe, which holds none. It can also move nothing.
func (output *splicedOutput) move(size int) error {
	connection, err := output.reader.SyscallConn()
	if err != nil {
		return err
	}
	var moveErr error
	err = connection.Read(func(fd uintptr) bool {
		count, err := unix.Splice(int(fd), nil, output.own[1], nil, size, unix.SPLICE_F_NONBLOCK)
		switch {
		case err == unix.EAGAIN || err == unix.EINTR:
			// Without output this waits. When empty pieces fill the own pipe
			// instead, reading that makes room.
			return holdsPieces(int(fd))
		case err == nil && count == 0:
			moveErr = io.EOF
		default:
			moveErr = err
		}
		return true
	})
	if err != nil {
		return err
	}
	return moveErr
}

// holdsPieces says whether anything is in a pipe, also when that is empty.
func holdsPieces(fd int) bool {
	count, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
	// A signal can end the call, so an error means to try again.
	return err != nil || count > 0
}

func (output *splicedOutput) Close() error {
	return errors.Join(unix.Close(output.own[0]), unix.Close(output.own[1]))
}
