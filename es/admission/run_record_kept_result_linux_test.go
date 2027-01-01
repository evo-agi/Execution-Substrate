package admission

import (
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"execution-substrate/es/controlstate"
)

// ES opens nothing of a kept result for a caller who is not the run's
// submitter. A read that ES throws away would change no answer, but a disk that
// hangs under that one folder would then show that the run is there. The kernel
// reports each open here, of the folder and of every file in it.
func TestAnotherCallerMakesESOpenNoKeptResult(t *testing.T) {
	for _, handoff := range everyHandoff {
		t.Run(string(handoff), func(t *testing.T) {
			records := newAccessRunRecords()
			records.put(accessRecord(accessRunID, testGrantCaller, handoff))
			service, locator := newAccessRouteFixture(t, records, newAccessNomad())

			watch, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(watch) }()
			if _, err := unix.InotifyAddWatch(watch, filepath.Dir(service.retainedResultBundlePath(locator)), unix.IN_OPEN|unix.IN_ONLYDIR); err != nil {
				t.Fatal(err)
			}
			opened := func() []string {
				var names []string
				for buffer := make([]byte, 1<<16); ; {
					n, err := unix.Read(watch, buffer)
					if err == unix.EAGAIN {
						return names
					}
					if err != nil {
						t.Fatal(err)
					}
					for offset := 0; offset < n; {
						length := int(binary.NativeEndian.Uint32(buffer[offset+12:]))
						name := buffer[offset+unix.SizeofInotifyEvent : offset+unix.SizeofInotifyEvent+length]
						names = append(names, strings.TrimRight("/"+string(name), "\x00"))
						offset += unix.SizeofInotifyEvent + length
					}
				}
			}

			for who, caller := range notTheSubmitter {
				for _, route := range lifecycleRoutes {
					_, refusal := callSettled(t, route, service, contextOf(caller), locator.RunID)
					assertAccessError(t, refusal, executionNotFoundError())
					if names := opened(); len(names) != 0 {
						t.Errorf("%s of %s opened %q in the folder of the kept result", route.name, who, names)
					}
				}
			}
			records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffConfirmed))
			bundle, refusal := service.Result(testCallerContext(), locator.RunID)
			settleRunHandoffs(t, service)
			if refusal != nil || string(bundle.Payload) != accessKeptResult {
				t.Fatalf("control: the submitter's result = %q, %+v, want the kept one", bundle.Payload, refusal)
			}
			if names := opened(); len(names) == 0 {
				t.Fatal("control: the kernel reported no open for the submitter's result")
			}
		})
	}
}
