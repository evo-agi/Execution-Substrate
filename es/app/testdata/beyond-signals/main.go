//go:build linux

// Command beyond-signals is a process that can change the workload's files and
// that no signal of the supervisor reaches: only its effective user ID is the
// workload's, and a signal goes by the real and the saved one. No workload can
// start such a process. It stands for one that the kernel cannot end, for
// example while a disk does not answer.
package main

import (
	"log"
	"os"
	"syscall"
	"time"
)

func main() {
	if err := syscall.Setresuid(0, 10000, 0); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("/execution/run/result/beyond-signals", nil, 0o644); err != nil {
		log.Fatal(err)
	}
	time.Sleep(time.Hour)
}
