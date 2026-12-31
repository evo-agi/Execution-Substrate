// Package testports hands out TCP ports to tests that start real services. It
// is test support: only test files of this module import it, and no command
// or service links it.
//
// Tests that start real services (ARS, EGS, AGS, ES, Nomad, a mock Vault)
// have to write each service's port into its configuration before the
// service starts, often from a script that the test does not control. A port
// chosen by listening on port 0 and closing the listener again comes from the
// kernel's ephemeral range, which the kernel also hands to every other
// socket that binds port 0 and to the local end of outgoing connections. In
// the time between the check and the service's own bind, the port can be
// taken, and the service then fails to start. Two such reservations in a row
// can also return the same port.
//
// Reserve therefore hands out ports from testPortRangeLow to
// testPortRangeHigh-1 instead. The range lies below the kernel's ephemeral
// range (Linux's default is 32768-60999; macOS and Windows use 49152-65535)
// and below Nomad's default range for dynamic task ports (20000-32000), so
// nothing takes one of these ports unless it binds that exact port. Each
// port is handed out at most once at a time per test process, and only when
// nothing listens on it over TCP or UDP (Nomad's Serf port uses both); a
// test releases a port once the service that used it has stopped, and a
// later Reserve may hand it out again. Before it hands out any port, it
// reads the kernel's actual ephemeral range and refuses if that range
// overlaps the ports it hands out from or cannot be read.
//
// go test runs the tests of each package in a process of its own, and runs
// those processes side by side. A process does not know which ports another
// process handed out: a port whose service has not bound it yet, or is
// restarting, looks free to every other process. The test port range is
// therefore split into parts, one for each test package that uses it, and a
// package's tests draw only from their own part. parts holds every part.
// Reserve and Release refuse any other range, and a part that belongs to a
// package other than the one whose code called them.
package testports

import (
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	testPortRangeLow  = 10000
	testPortRangeHigh = 20000
)

// Range is one part of the test port range: the ports from low to high-1,
// which only the tests of the package in the directory owner use. Only this
// package makes one.
type Range struct {
	low, high int
	owner     string
}

func (r Range) String() string {
	return fmt.Sprintf("test ports %d-%d of %s", r.low, r.high-1, r.owner)
}

// The parts of the test port range. No part reaches the default ports of the
// supported-local setup, which start at SUPPORTED_LOCAL_PORT_BASE (18440 in
// scripts/72_supported_local_setup.sh): the es/app test of that setup leaves
// its SPIRE server on the default port 18470.
var (
	ESApp  = Range{low: 10000, high: 15000, owner: "es/app"}
	AGSApp = Range{low: 15000, high: 16000, owner: "ags/app"}
	// ownTests is the part of this package's own tests.
	ownTests = Range{low: 16000, high: 16500, owner: "internal/testports"}
	// Scripts is the part of the tests of the scripts package.
	Scripts = Range{low: 16500, high: 17000, owner: "scripts"}
	// SecretStores is the part of the tests that run every secret store.
	SecretStores = Range{low: 17000, high: 17200, owner: "internal/secretstore/secretstoretest"}
	// MAGSCommand is the part of the test that runs MAGS as a program.
	MAGSCommand = Range{low: 17200, high: 17300, owner: "addons/mags/cmd/mags"}
)

// parts holds every part. Its test checks that each lies inside the test port
// range and below the supported-local default ports, and that no two
// overlap.
var parts = []Range{ESApp, AGSApp, ownTests, Scripts, SecretStores, MAGSCommand}

var testPorts = struct {
	sync.Mutex
	handedOut map[int]bool
}{handedOut: map[int]bool{}}

// Reserve returns a port from the part r that this process has not handed
// out at that moment and that nothing listens on, and fails t when it cannot.
// A port released with Release can be handed out again. The code that calls
// it must lie in the directory of r's package.
func Reserve(t testing.TB, r Range) int {
	t.Helper()

	port, err := reserveFor(callerDir(), r)
	if err != nil {
		t.Fatalf("reserve tcp port: %v", err)
	}
	return port
}

// ReserveValue is Reserve for a caller that handles the error itself.
func ReserveValue(r Range) (int, error) {
	return reserveFor(callerDir(), r)
}

// Release hands port back to the part r, so that a later Reserve in this
// process can hand it out again once nothing listens on it. A test releases
// a port only after the service that used it has stopped. The code that
// calls it must lie in the directory of r's package.
func Release(t testing.TB, r Range, port int) {
	t.Helper()

	if err := releaseFor(callerDir(), r, port); err != nil {
		t.Fatalf("release tcp port: %v", err)
	}
}

// callerDir returns the directory of the source file of the code that called
// Reserve, ReserveValue or Release, as the compiler recorded it: an absolute
// path, or, in a build with -trimpath, one that starts with the module path.
func callerDir() string {
	_, file, _, ok := runtime.Caller(2)
	if !ok {
		return ""
	}
	return filepath.ToSlash(filepath.Dir(file))
}

func reserveFor(dir string, r Range) (int, error) {
	if !strings.HasSuffix(dir, "/"+r.owner) {
		return 0, fmt.Errorf("%v belongs to the tests of %s, and the code in %q asked for it; draw from the part of your own package", r, r.owner, dir)
	}
	return reserveTestPort(r, ephemeralPortRange)
}

func releaseFor(dir string, r Range, port int) error {
	if !strings.HasSuffix(dir, "/"+r.owner) {
		return fmt.Errorf("%v belongs to the tests of %s, and the code in %q asked for it; draw from the part of your own package", r, r.owner, dir)
	}
	if !isPart(r) {
		return fmt.Errorf("%v is not a part of the test port range: add it to parts in internal/testports", r)
	}
	if port < r.low || port >= r.high {
		return fmt.Errorf("port %d is outside %v", port, r)
	}
	testPorts.Lock()
	defer testPorts.Unlock()
	if !testPorts.handedOut[port] {
		return fmt.Errorf("port %d is not handed out", port)
	}
	delete(testPorts.handedOut, port)
	return nil
}

// reserveTestPort hands out a port from the part r, but only after r is
// shown to be one of parts and the ephemeral range, as ephemeralRange
// reports it, is shown to lie outside r.
func reserveTestPort(r Range, ephemeralRange func() (portRange, error)) (int, error) {
	if !isPart(r) {
		return 0, fmt.Errorf("%v is not a part of the test port range: add it to parts in internal/testports", r)
	}
	ephemeral, err := ephemeralRange()
	if err != nil {
		return 0, err
	}
	if err := checkTestPortRangeOutside(ephemeral, r.low, r.high); err != nil {
		return 0, err
	}
	return reserveTestPortIn(r.low, r.high, rand.IntN(r.high-r.low))
}

func isPart(r Range) bool {
	for _, part := range parts {
		if r == part {
			return true
		}
	}
	return false
}

// portRange is an inclusive port range first-last, read from source.
type portRange struct {
	first, last int
	source      string
}

// ephemeralPortRange reads the kernel's ephemeral port range once per test
// process, from the first of these resources that exists: the procfs file
// that Linux publishes it in, or the net.inet.ip.portrange sysctl keys that
// macOS and the BSDs publish it under. When neither exists, or the one that
// exists cannot be read or parsed, it returns an error: the test range cannot
// then be shown to be outside the ephemeral range.
var ephemeralPortRange = sync.OnceValues(func() (portRange, error) {
	return readEphemeralPortRange("/proc/sys/net/ipv4/ip_local_port_range", func() ([]byte, error) {
		return exec.Command("sysctl", "-n", "net.inet.ip.portrange.first", "net.inet.ip.portrange.last").Output()
	})
})

// readEphemeralPortRange reads the ephemeral port range from the file at
// procPath, or, only when that file does not exist, from the output of
// sysctl.
func readEphemeralPortRange(procPath string, sysctl func() ([]byte, error)) (portRange, error) {
	raw, err := os.ReadFile(procPath)
	if err == nil {
		first, last, err := parsePortRange(string(raw))
		if err != nil {
			return portRange{}, fmt.Errorf("%s: %w", procPath, err)
		}
		return portRange{first, last, procPath}, nil
	}
	if !os.IsNotExist(err) {
		return portRange{}, fmt.Errorf("read the kernel's ephemeral port range: %w", err)
	}
	const sysctlSource = "sysctl net.inet.ip.portrange.first net.inet.ip.portrange.last"
	output, sysctlErr := sysctl()
	if sysctlErr != nil {
		return portRange{}, fmt.Errorf("cannot read the kernel's ephemeral port range: %s does not exist (%v) and %s failed (%v), so the test port range cannot be shown to be outside it", procPath, err, sysctlSource, sysctlErr)
	}
	first, last, err := parsePortRange(string(output))
	if err != nil {
		return portRange{}, fmt.Errorf("%s: %w", sysctlSource, err)
	}
	return portRange{first, last, sysctlSource}, nil
}

// parsePortRange reads a port range written as two numbers separated by
// white space, as the procfs file and the two sysctl values are.
func parsePortRange(text string) (int, int, error) {
	fields := strings.Fields(text)
	if len(fields) != 2 {
		return 0, 0, fmt.Errorf("ephemeral port range %q is not two numbers", text)
	}
	first, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, 0, fmt.Errorf("ephemeral port range %q: %w", text, err)
	}
	last, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, fmt.Errorf("ephemeral port range %q: %w", text, err)
	}
	if first > last {
		return 0, 0, fmt.Errorf("ephemeral port range %q starts after it ends", text)
	}
	return first, last, nil
}

// checkTestPortRangeOutside refuses a test port range [low, high) that
// overlaps the ephemeral range.
func checkTestPortRangeOutside(ephemeral portRange, low, high int) error {
	if ephemeral.first < high && ephemeral.last >= low {
		return fmt.Errorf("the kernel's ephemeral port range %d-%d (from %s) overlaps the test port range %d-%d, so a test port could be taken before its service binds it; move the ephemeral range to start at %d or above", ephemeral.first, ephemeral.last, ephemeral.source, low, high-1, testPortRangeHigh)
	}
	return nil
}

// reserveTestPortIn returns the first port in [low, high), starting at
// low+offset and wrapping around, that this process has not handed out at
// that moment and that is free for TCP and UDP on all addresses. A released
// port can be handed out again.
func reserveTestPortIn(low, high, offset int) (int, error) {
	testPorts.Lock()
	defer testPorts.Unlock()

	size := high - low
	for i := 0; i < size; i++ {
		port := low + (offset+i)%size
		if testPorts.handedOut[port] || !testPortFree(port) {
			continue
		}
		testPorts.handedOut[port] = true
		return port, nil
	}
	return 0, fmt.Errorf("no free port left in the test port range %d-%d", low, high-1)
}

func testPortFree(port int) bool {
	address := net.JoinHostPort("0.0.0.0", strconv.Itoa(port))
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return false
	}
	defer listener.Close()
	packetConn, err := net.ListenPacket("udp4", address)
	if err != nil {
		return false
	}
	defer packetConn.Close()
	return true
}
