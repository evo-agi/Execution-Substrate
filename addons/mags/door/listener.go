package door

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	// maxConnections is how many connections a scope has at the same time, and
	// maxConnectionsPerClient how many of them one address has, so that one
	// run cannot take them all.
	maxConnections          = 64
	maxConnectionsPerClient = 16

	headerTimeout = 10 * time.Second
	idleTimeout   = 2 * time.Minute
	// The server adds 4 KiB to maxHeaderBytes, which makes 32 KiB.
	maxHeaderBytes = 28 << 10
)

// NewServer returns the HTTP server of a scope's door. It serves on a listener
// that Limit returned.
func NewServer(door *Door) *http.Server {
	return &http.Server{
		Handler: door,
		// The server alone does not always notice that a connection is gone.
		BaseContext:                  func(net.Listener) context.Context { return door.open },
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            headerTimeout,
		IdleTimeout:                  idleTimeout,
		MaxHeaderBytes:               maxHeaderBytes,
	}
}

// Limit returns a listener that closes a connection at once when it comes
// from outside clients or is one too many.
func Limit(listener net.Listener, clients netip.Prefix) net.Listener {
	return &limitedListener{Listener: listener, clients: clients, open: map[netip.Addr]int{}}
}

type limitedListener struct {
	net.Listener
	clients netip.Prefix

	mu    sync.Mutex
	total int
	open  map[netip.Addr]int
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		connection, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		client, ok := l.admit(connection.RemoteAddr())
		if !ok {
			connection.Close()
			continue
		}
		return &limitedConnection{Conn: connection, release: sync.OnceFunc(func() { l.release(client) })}, nil
	}
}

func (l *limitedListener) admit(remote net.Addr) (netip.Addr, bool) {
	address, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return netip.Addr{}, false
	}
	client := address.Addr().Unmap()
	if !l.clients.Contains(client) {
		return netip.Addr{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxConnections || l.open[client] >= maxConnectionsPerClient {
		return netip.Addr{}, false
	}
	l.total++
	l.open[client]++
	return client, true
}

func (l *limitedListener) release(client netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.open[client]--; l.open[client] == 0 {
		delete(l.open, client)
	}
}

type limitedConnection struct {
	net.Conn
	release func()
}

func (c *limitedConnection) Close() error {
	defer c.release()
	return c.Conn.Close()
}
