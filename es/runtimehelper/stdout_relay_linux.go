package runtimehelper

import "golang.org/x/sys/unix"

// bytesInPipeRequest is FIONREAD, which Linux also calls TIOCINQ.
const bytesInPipeRequest = unix.TIOCINQ
