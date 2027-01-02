package door

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// address is a remote address of a connection that a test makes up.
type address string

func (address) Network() string  { return "tcp" }
func (a address) String() string { return string(a) }

func TestWhichConnectionsAScopeTakes(t *testing.T) {
	t.Parallel()

	newListener := func(clients string) *limitedListener {
		return Limit(nil, netip.MustParsePrefix(clients)).(*limitedListener)
	}
	scope := newListener("10.0.0.0/24")
	for remote, want := range map[address]bool{
		"10.0.0.1:1": true, "10.0.0.255:1": true, "[::ffff:10.0.0.2]:1": true,
		"10.0.1.1:1": false, "127.0.0.1:1": false, "[::1]:1": false, "10.0.0.1": false, "": false, "@": false,
	} {
		if _, ok := scope.admit(remote); ok != want {
			t.Errorf("%q: %v", remote, ok)
		}
	}
	if _, ok := newListener("fd00::/64").admit(address("[fd00::1]:1")); !ok {
		t.Error("an IPv6 scope refuses its client")
	}

	scope = newListener("10.0.0.0/24")
	first := netip.MustParseAddr("10.0.0.1")
	for range maxConnectionsPerClient {
		if _, ok := scope.admit(address("10.0.0.1:1")); !ok {
			t.Fatal("a connection under the limit of its address is refused")
		}
	}
	if _, ok := scope.admit(address("10.0.0.1:1")); ok {
		t.Error("one connection more than the limit of its address")
	}
	for client := 2; scope.total < maxConnections; client++ {
		for range maxConnectionsPerClient {
			if _, ok := scope.admit(&net.TCPAddr{IP: net.IPv4(10, 0, 0, byte(client)), Port: 1}); !ok {
				t.Fatal("a connection under the limit of the scope is refused")
			}
		}
	}
	if _, ok := scope.admit(address("10.0.0.99:1")); ok {
		t.Error("one connection more than the limit of the scope")
	}
	scope.release(first)
	if _, ok := scope.admit(address("10.0.0.99:1")); !ok {
		t.Error("no room after a connection has closed")
	}
	for range maxConnectionsPerClient - 1 {
		scope.release(first)
	}
	if _, ok := scope.open[first]; ok {
		t.Error("an address without connections stays in memory")
	}
	// The connections that stay open still count.
	for range maxConnectionsPerClient {
		scope.release(netip.MustParseAddr("10.0.0.2"))
		if _, ok := scope.admit(address("10.0.0.2:1")); !ok {
			t.Fatal("no room for an address after one of its connections has closed")
		}
	}
	scope.release(netip.MustParseAddr("10.0.0.99"))
	if _, ok := scope.admit(address("10.0.0.2:1")); ok {
		t.Error("one connection more than the limit of an address that had closed one")
	}
	if maxConnections != 64 || maxConnectionsPerClient != 16 {
		t.Errorf("limits %d and %d", maxConnections, maxConnectionsPerClient)
	}
}

func TestAConnectionThatIsNotTakenIsClosed(t *testing.T) {
	t.Parallel()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	limited := Limit(listener, netip.MustParsePrefix("127.0.0.0/8")).(*limitedListener)
	defer limited.Close()
	var taken []net.Conn
	accepted := make(chan net.Conn)
	go func() {
		for {
			connection, err := limited.Accept()
			if err != nil {
				return
			}
			accepted <- connection
		}
	}()
	dial := func() net.Conn {
		t.Helper()
		connection, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { connection.Close() })
		return connection
	}
	for range maxConnectionsPerClient {
		dial()
		taken = append(taken, <-accepted)
	}
	extra := dial()
	_ = extra.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || err != io.EOF && !isReset(err) {
		t.Fatalf("the connection that is one too many: %v", err)
	}
	// Closing twice gives back one place.
	taken[0].Close()
	taken[0].Close()
	dial()
	<-accepted
	if limited.total != maxConnectionsPerClient {
		t.Errorf("%d connections", limited.total)
	}
}

// strangers is a listener with one connection, from outside the scope.
type strangers struct {
	net.Listener
	accepted, closed bool
}

type stranger struct {
	net.Conn
	from *strangers
}

func (l *strangers) Accept() (net.Conn, error) {
	if l.accepted {
		return nil, io.EOF
	}
	l.accepted = true
	return stranger{from: l}, nil
}

func (stranger) RemoteAddr() net.Addr { return address("10.0.1.1:1") }
func (s stranger) Close() error       { s.from.closed = true; return nil }

func TestAConnectionFromOutsideIsClosedAtOnce(t *testing.T) {
	t.Parallel()

	listener := &strangers{}
	if _, err := Limit(listener, netip.MustParsePrefix("10.0.0.0/24")).Accept(); err != io.EOF || !listener.closed {
		t.Errorf("%v, closed %v", err, listener.closed)
	}
}

func isReset(err error) bool {
	timeout, ok := err.(net.Error)
	return !ok || !timeout.Timeout()
}
