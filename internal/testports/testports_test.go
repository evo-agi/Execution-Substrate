package testports

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestReserveValueHandsOutDistinctPortsOutsideTheEphemeralRange(t *testing.T) {
	ephemeral, err := ephemeralPortRange()
	if err != nil {
		t.Fatalf("read ephemeral port range: %v", err)
	}
	t.Logf("ephemeral port range %d-%d from %s", ephemeral.first, ephemeral.last, ephemeral.source)

	seen := map[int]bool{}
	for i := 0; i < 200; i++ {
		port, err := ReserveValue(ownTests)
		if err != nil {
			t.Fatalf("reserve port %d: %v", i, err)
		}
		if port < ownTests.low || port >= ownTests.high {
			t.Fatalf("port %d is outside the part %v", port, ownTests)
		}
		if port >= ephemeral.first && port <= ephemeral.last {
			t.Fatalf("port %d is in the kernel's ephemeral range %d-%d", port, ephemeral.first, ephemeral.last)
		}
		if seen[port] {
			t.Fatalf("port %d was handed out twice", port)
		}
		seen[port] = true
	}
	if port := Reserve(t, ownTests); seen[port] || port < ownTests.low || port >= ownTests.high {
		t.Fatalf("Reserve returned port %d, which is outside %v or was handed out before", port, ownTests)
	}
}

func TestReserveTestPortInSkipsPortsInUse(t *testing.T) {
	// Find two adjacent ports that are free for this test, then occupy the
	// first over TCP and check that it is skipped; then the same over UDP.
	for _, network := range []string{"tcp4", "udp4"} {
		t.Run(network, func(t *testing.T) {
			low, err := ReserveValue(ownTests)
			if err != nil {
				t.Fatalf("reserve first port: %v", err)
			}
			address := net.JoinHostPort("0.0.0.0", strconv.Itoa(low))
			var closer interface{ Close() error }
			if network == "tcp4" {
				closer, err = net.Listen(network, address)
			} else {
				closer, err = net.ListenPacket(network, address)
			}
			if err != nil {
				t.Fatalf("occupy %s port %d: %v", network, low, err)
			}
			defer closer.Close()

			// Unmark the occupied port for the call below, so that only the
			// listener above can make the allocator skip it; mark it again
			// afterwards so that no later test gets it.
			testPorts.Lock()
			delete(testPorts.handedOut, low)
			testPorts.Unlock()
			defer func() {
				testPorts.Lock()
				testPorts.handedOut[low] = true
				testPorts.Unlock()
			}()

			port, err := reserveTestPortIn(low, low+1, 0)
			if err == nil {
				t.Fatalf("reserveTestPortIn returned port %d, which is in use over %s", port, network)
			}
		})
	}
}

func TestReserveTestPortInNeverHandsOutAPortTwice(t *testing.T) {
	first, err := ReserveValue(ownTests)
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	if port, err := reserveTestPortIn(first, first+1, 0); err == nil {
		t.Fatalf("reserveTestPortIn handed out port %d a second time", port)
	}
}

func TestReleaseReturnsAPortToItsPart(t *testing.T) {
	port, err := ReserveValue(ownTests)
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	Release(t, ownTests, port)
	got, err := reserveTestPortIn(port, port+1, 0)
	if err != nil {
		t.Fatalf("reserve released port %d: %v", port, err)
	}
	if got != port {
		t.Fatalf("reserveTestPortIn returned port %d, want the released port %d", got, port)
	}
}

func TestReleaseRefusesAPortThatIsNotHandedOut(t *testing.T) {
	port, err := ReserveValue(ownTests)
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	Release(t, ownTests, port)
	recorder := &releaseRecorder{TB: t}
	Release(recorder, ownTests, port)
	if recorder.fatal == "" || !strings.Contains(recorder.fatal, fmt.Sprintf("port %d", port)) || !strings.Contains(recorder.fatal, "not handed out") {
		t.Fatalf("releasing port %d twice: Release reported %q, want an error naming port %d that is not handed out", port, recorder.fatal, port)
	}
}

func TestReleaseLeavesOtherHandedOutPortsAlone(t *testing.T) {
	first, err := ReserveValue(ownTests)
	if err != nil {
		t.Fatalf("reserve first port: %v", err)
	}
	second, err := ReserveValue(ownTests)
	if err != nil {
		t.Fatalf("reserve second port: %v", err)
	}
	if first == second {
		t.Fatalf("ReserveValue handed out port %d twice", first)
	}
	Release(t, ownTests, first)
	if got, err := reserveTestPortIn(second, second+1, 0); err == nil {
		t.Fatalf("releasing port %d also released port %d, which was handed out as %d again", first, second, got)
	}
}

func TestReleaseAcceptsTheLowestPortOfAPart(t *testing.T) {
	port := ownTests.low
	testPorts.Lock()
	testPorts.handedOut[port] = true
	testPorts.Unlock()
	defer func() {
		testPorts.Lock()
		delete(testPorts.handedOut, port)
		testPorts.Unlock()
	}()
	Release(t, ownTests, port)
	testPorts.Lock()
	handedOut := testPorts.handedOut[port]
	testPorts.Unlock()
	if handedOut {
		t.Fatalf("Release left the lowest port %d of %v handed out", port, ownTests)
	}
}

// TestReleaseRefusesAPartOfAnotherPackage checks that Release asks on behalf
// of its caller, not of the part it is given.
func TestReleaseRefusesAPartOfAnotherPackage(t *testing.T) {
	port, err := reserveTestPortIn(Scripts.low, Scripts.high, 0)
	if err != nil {
		t.Fatalf("reserve port from %v: %v", Scripts, err)
	}
	recorder := &releaseRecorder{TB: t}
	Release(recorder, Scripts, port)
	if recorder.fatal == "" || !strings.Contains(recorder.fatal, "belongs to the tests of "+Scripts.owner) {
		t.Fatalf("Release(%v, %d) from internal/testports reported %q, want the refusal of another package's part", Scripts, port, recorder.fatal)
	}
	if got, err := reserveTestPortIn(port, port+1, 0); err == nil {
		t.Fatalf("a refused Release released port %d, which was handed out again as %d", port, got)
	}
}

// releaseRecorder stands in for the testing.TB of Release, so that a test can
// see what Release reports instead of ending the test.
type releaseRecorder struct {
	testing.TB
	fatal string
}

func (recorder *releaseRecorder) Helper() {}

func (recorder *releaseRecorder) Fatalf(format string, args ...any) {
	recorder.fatal = fmt.Sprintf(format, args...)
}

func TestReleaseRefusesARangeOfAnotherPackageOrAPortOutsideIt(t *testing.T) {
	port, err := ReserveValue(ownTests)
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	for _, tc := range []struct {
		dir  string
		r    Range
		port int
		want string
	}{
		{"/work/execution-substrate/scripts", ownTests, port, "belongs to the tests of internal/testports"},
		{"/work/execution-substrate/internal/testports", Range{low: ownTests.low, high: ownTests.high - 1, owner: ownTests.owner}, port, "is not a part of the test port range"},
		{"/work/execution-substrate/internal/testports", ownTests, ownTests.low - 1, "is outside"},
		{"/work/execution-substrate/internal/testports", ownTests, ownTests.high, "is outside"},
	} {
		err := releaseFor(tc.dir, tc.r, tc.port)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("releaseFor(%q, %v, %d) = %v, want an error naming %q", tc.dir, tc.r, tc.port, err, tc.want)
		}
	}
	if got, err := reserveTestPortIn(port, port+1, 0); err == nil {
		t.Fatalf("a refused release handed port %d out again as %d", port, got)
	}
}

func TestCheckTestPortRangeOutsideRefusesAnOverlap(t *testing.T) {
	cases := []struct {
		text string
		ok   bool
	}{
		{"32768\t60999\n", true},
		{"49152\n65535\n", true},
		{"20000 60999", true},
		{"1024 9999", true},
		{"19999 60999", false},
		{"1024 65535", false},
		{"15000 16000", false},
		{"1024 10000", false},
	}
	for _, tc := range cases {
		first, last, err := parsePortRange(tc.text)
		if err != nil {
			t.Fatalf("parsePortRange(%q): %v", tc.text, err)
		}
		err = checkTestPortRangeOutside(portRange{first, last, "test"}, testPortRangeLow, testPortRangeHigh)
		if (err == nil) != tc.ok {
			t.Errorf("checkTestPortRangeOutside(%q) = %v, want ok=%v", tc.text, err, tc.ok)
		}
	}
	for _, text := range []string{"32768", "a b", "1 2 3", "", "60999 32768"} {
		if _, _, err := parsePortRange(text); err == nil {
			t.Errorf("parsePortRange(%q) accepted malformed text", text)
		}
	}
}

func TestReadEphemeralPortRangeProbesProcfsThenSysctlAndFailsWithoutEither(t *testing.T) {
	dir := t.TempDir()
	procFile := filepath.Join(dir, "ip_local_port_range")
	if err := os.WriteFile(procFile, []byte("32768\t60999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	malformedFile := filepath.Join(dir, "malformed")
	if err := os.WriteFile(malformedFile, []byte("32768\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	sysctlCalled := false
	sysctlOK := func() ([]byte, error) {
		sysctlCalled = true
		return []byte("49152\n65535\n"), nil
	}
	sysctlMissing := func() ([]byte, error) {
		sysctlCalled = true
		return nil, exec.ErrNotFound
	}
	sysctlMalformed := func() ([]byte, error) {
		sysctlCalled = true
		return []byte("unknown oid\n"), nil
	}

	cases := []struct {
		name       string
		procPath   string
		sysctl     func() ([]byte, error)
		want       portRange
		wantSysctl bool
		wantErr    bool
	}{
		{"procfs file is used and sysctl is not run", procFile, sysctlOK, portRange{32768, 60999, procFile}, false, false},
		{"sysctl is used when the procfs file does not exist", missing, sysctlOK, portRange{49152, 65535, "sysctl net.inet.ip.portrange.first net.inet.ip.portrange.last"}, true, false},
		{"neither resource fails", missing, sysctlMissing, portRange{}, true, true},
		{"unreadable procfs path fails without falling back", dir, sysctlOK, portRange{}, false, true},
		{"malformed procfs file fails without falling back", malformedFile, sysctlOK, portRange{}, false, true},
		{"malformed sysctl output fails", missing, sysctlMalformed, portRange{}, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sysctlCalled = false
			got, err := readEphemeralPortRange(tc.procPath, tc.sysctl)
			if (err != nil) != tc.wantErr {
				t.Fatalf("readEphemeralPortRange() error = %v, want error %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("readEphemeralPortRange() = %+v, want %+v", got, tc.want)
			}
			if sysctlCalled != tc.wantSysctl {
				t.Fatalf("sysctl run = %v, want %v", sysctlCalled, tc.wantSysctl)
			}
		})
	}
}

// The ephemeral range is checked against the part that a port comes from:
// an overlap with that part, or a range that cannot be read, refuses, and an
// overlap with another part only does not.
func TestReserveTestPortRefusesWhenTheEphemeralRangeOverlapsThePartOrCannotBeRead(t *testing.T) {
	for _, overlap := range []portRange{
		{ownTests.low, ownTests.low, "fake"},
		{ownTests.high - 1, 60999, "fake"},
		{1024, 65535, "fake"},
	} {
		overlapping := func() (portRange, error) { return overlap, nil }
		if port, err := reserveTestPort(ownTests, overlapping); err == nil {
			t.Fatalf("reserveTestPort handed out port %d while the ephemeral range %d-%d overlaps %v", port, overlap.first, overlap.last, ownTests)
		}
	}
	unreadable := func() (portRange, error) { return portRange{}, fmt.Errorf("fake: cannot read") }
	if port, err := reserveTestPort(ownTests, unreadable); err == nil {
		t.Fatalf("reserveTestPort handed out port %d while the ephemeral range cannot be read", port)
	}
	for _, outside := range []portRange{
		{32768, 60999, "fake"},
		{ownTests.high, 60999, "fake"},
		{1024, ownTests.low - 1, "fake"},
		{ESApp.low, ESApp.high - 1, "fake"},
	} {
		port, err := reserveTestPort(ownTests, func() (portRange, error) { return outside, nil })
		if err != nil {
			t.Fatalf("reserveTestPort with the ephemeral range %d-%d outside %v: %v", outside.first, outside.last, ownTests, err)
		}
		if port < ownTests.low || port >= ownTests.high {
			t.Fatalf("port %d is outside the part %v", port, ownTests)
		}
	}
}

// Only the parts in parts are handed out from, even when another range lies
// inside the test port range.
func TestReserveTestPortRefusesARangeThatIsNotAPart(t *testing.T) {
	outside := func() (portRange, error) { return portRange{32768, 60999, "fake"}, nil }
	for _, r := range []Range{
		{},
		{low: ownTests.low, high: ownTests.low + 100, owner: ownTests.owner},
		{low: Scripts.low, high: Scripts.low + 100, owner: Scripts.owner},
		{low: ownTests.low, high: ownTests.high, owner: "es/app"},
		{low: 17000, high: 17100, owner: "internal/testports"},
	} {
		if port, err := reserveTestPort(r, outside); err == nil || !strings.Contains(err.Error(), "is not a part of the test port range") {
			t.Errorf("reserveTestPort(%v) = %d, %v; want the refusal of a range that is not a part", r, port, err)
		}
	}
}

// A part is handed out only to code in the directory of the package it
// belongs to, as the compiler recorded that directory: an absolute path, or
// one that starts with the module path in a build with -trimpath.
func TestReserveRefusesAPartOfAnotherPackage(t *testing.T) {
	for _, r := range []Range{ESApp, AGSApp, Scripts} {
		if port, err := ReserveValue(r); err == nil || !strings.Contains(err.Error(), "belongs to the tests of "+r.owner) {
			t.Errorf("ReserveValue(%v) from internal/testports = %d, %v; want the refusal of another package's part", r, port, err)
		}
	}
	// callerDir, reached through one function as Reserve and ReserveValue
	// reach it, reports this test's own file and not the function between
	// or the testing package that runs the test.
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller information")
	}
	if got := callerDirThroughOneFunction(); got != filepath.ToSlash(filepath.Dir(self)) {
		t.Fatalf("callerDir = %q, want the directory of this test file %q", got, filepath.Dir(self))
	}
	for _, tc := range []struct {
		dir string
		r   Range
		ok  bool
	}{
		{"/work/execution-substrate/es/app", ESApp, true},
		{"execution-substrate/es/app", ESApp, true},
		{"/work/execution-substrate/ags/app", AGSApp, true},
		{"execution-substrate/ags/app", AGSApp, true},
		{"/work/execution-substrate/scripts", Scripts, true},
		{"execution-substrate/scripts", Scripts, true},
		{"/work/execution-substrate/ags/app", ESApp, false},
		{"/work/execution-substrate/es/app", AGSApp, false},
		{"/work/execution-substrate/scripts", ESApp, false},
		{"/work/execution-substrate/es/app/sub", ESApp, false},
		{"/work/execution-substrate/scripts/sub", Scripts, false},
		{"/work/execution-substrate/es/app2", ESApp, false},
		{"/work/execution-substrate/res/app", ESApp, false},
		{"/work/execution-substrate/internal/testports", ESApp, false},
		{"es/app", ESApp, false},
		{"", ESApp, false},
	} {
		_, err := reserveFor(tc.dir, tc.r)
		refused := err != nil && strings.Contains(err.Error(), "belongs to the tests of "+tc.r.owner)
		if refused == tc.ok {
			t.Errorf("reserveFor(%q, %v) = %v, want ok=%v", tc.dir, tc.r, err, tc.ok)
		}
	}
}

// The scripts part is the ports from 16500 to 16999, directly above this
// package's own part.
func TestScriptsPartLiesDirectlyAboveOwnTests(t *testing.T) {
	if ownTests.high != 16500 || Scripts.owner != "scripts" || Scripts.low != ownTests.high || Scripts.high != 17000 || !isPart(Scripts) {
		t.Errorf("the scripts part is %v and the own tests part is %v, want the scripts part to be test ports 16500-16999 of scripts directly above ownTests", Scripts, ownTests)
	}
}

// callerDirThroughOneFunction calls callerDir as Reserve and ReserveValue do.
func callerDirThroughOneFunction() string { return callerDir() }

// supportedLocalPortBase matches the line of a supported-local script that
// sets its default port base.
var supportedLocalPortBase = regexp.MustCompile(`(?m)^(?:SUPPORTED_LOCAL_)?PORT_BASE="\$\{SUPPORTED_LOCAL_PORT_BASE:-([0-9]+)\}"$`)

// Every part lies inside the test port range, ends at or below the default
// port base of the supported-local scripts, and overlaps no other part, and
// each belongs to a package directory of its own that exists.
func TestPartsLieInsideTheTestPortRangeBelowTheSupportedLocalPortsAndApart(t *testing.T) {
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller information")
	}
	root := filepath.Join(filepath.Dir(self), "..", "..")
	base := 0
	for _, script := range []string{"scripts/72_supported_local_setup.sh", "scripts/73_supported_local_proof.sh"} {
		data, err := os.ReadFile(filepath.Join(root, script))
		if err != nil {
			t.Fatal(err)
		}
		found := supportedLocalPortBase.FindAllSubmatch(data, -1)
		if len(found) != 1 {
			t.Fatalf("%s sets its default port base %d times, want once", script, len(found))
		}
		value, err := strconv.Atoi(string(found[0][1]))
		if err != nil {
			t.Fatal(err)
		}
		if base == 0 || value < base {
			base = value
		}
	}
	if base < testPortRangeLow {
		t.Fatalf("the supported-local default port base %d lies below the test port range", base)
	}

	if len(parts) < 4 {
		t.Fatalf("parts = %v, want at least the parts of es/app, ags/app, this package and scripts", parts)
	}
	owners := map[string]bool{}
	for i, r := range parts {
		if r.low < testPortRangeLow || r.high > testPortRangeHigh || r.low >= r.high {
			t.Errorf("%v does not lie inside the test port range %d-%d", r, testPortRangeLow, testPortRangeHigh-1)
		}
		if r.high > base {
			t.Errorf("%v reaches the supported-local default ports, which start at %d", r, base)
		}
		if owners[r.owner] {
			t.Errorf("%s owns more than one part", r.owner)
		}
		owners[r.owner] = true
		if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(r.owner))); err != nil || !info.IsDir() {
			t.Errorf("%v belongs to %s, which is not a directory of the repository: %v", r, r.owner, err)
		}
		for _, other := range parts[:i] {
			if r.low < other.high && other.low < r.high {
				t.Errorf("%v overlaps %v", r, other)
			}
		}
	}
}
