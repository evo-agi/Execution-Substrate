package runtimehelper

import (
	"io"
	"os"
)

// bytesInPipeRequest is macOS's FIONREAD, which x/sys does not define.
const bytesInPipeRequest = 0x4004667f

// pipeOutput returns what comes out of the pipe that reader is the end of. On
// macOS a pipe holds bytes and no pieces, so a read gives every one of them.
func pipeOutput(reader *os.File) (io.ReadCloser, error) {
	return io.NopCloser(reader), nil
}
