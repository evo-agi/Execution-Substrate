// Package callerauth authenticates the caller of a request to an ES service
// (ARS, AGS, EGS and ES). It reads the caller's SPIFFE ID from the
// verified TLS client certificate and refuses the request when that identity
// is missing, ambiguous, malformed, outside the ES trust domain or a workload
// identity, when the verified chain is no longer (or not yet) within its
// validity period, when the certificate is not an end-entity certificate,
// when the certificate was issued by the configured bootstrap issuer, or
// when a namespace issuer binding ties the caller's path namespace and its
// issuing CA together and the certificate does not keep to it.
//
// The package owns authentication only: who is calling. Which authenticated
// callers may use which route (authorization) stays with each service. Because
// it alone reads the connections ES accepts, it also tells ES when a caller
// sends more before its request is answered (UntilMoreData).
//
// ES reads its caller from the TLS connection its server accepted, not from
// the request: its server accepts connections through NewListener, which
// does each connection's TLS handshake in this package and hands that
// connection's TLS state to no other code, and sets ConnContext as its
// ConnContext hook; its API calls AuthenticateConnection, which returns a
// ConnectionCaller. Only this package can make a ConnectionCaller, and only
// from a connection that NewListener accepted and ConnContext kept, so no
// code elsewhere can build one from a SPIFFE ID, a string, a connection
// state or a request, or change the certificates it is read from.
//
// Because no other package may read an identity out of a certificate, it also
// answers, for ES's client of an add-on, whether a server has the SPIFFE ID
// that the client expects (ServerHasID).
//
// The rules are the contract in .docs/system_overview/contracts.md, section
// "3A. Caller Authentication". The four services use this package and keep
// no copy of these rules.
package callerauth

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"execution-substrate/internal/httpx"
)

// TrustDomain is the only SPIFFE trust domain whose identities the ES
// services accept from callers.
const TrustDomain = "execution.internal"

const (
	spiffeScheme = "spiffe://"

	// The refusal bodies are part of every service's public contract.
	unauthenticatedBody = "Authenticated caller identity required"
	bootstrapIssuerBody = "Bootstrap PKI callers are not accepted; use a SPIRE-issued identity"
)

// Each refusal reason has its own error. The HTTP response does not say
// which one applied: every one of them is answered with the same 401.
var (
	ErrNoVerifiedCertificate = errors.New("callerauth: no verified client certificate")
	ErrOutsideValidity       = errors.New("callerauth: no verified client certificate chain is within its validity period now")
	ErrNotEndEntity          = errors.New("callerauth: client certificate is a CA certificate or may sign certificates or CRLs")
	ErrNoURISAN              = errors.New("callerauth: client certificate carries no URI SAN")
	ErrMultipleURISANs       = errors.New("callerauth: client certificate carries more than one URI SAN")
	ErrMalformedSPIFFEID     = errors.New("callerauth: URI SAN is not a conforming SPIFFE ID with a path")
	ErrForeignTrustDomain    = errors.New("callerauth: SPIFFE ID is outside trust domain " + TrustDomain)
	ErrWorkloadIdentity      = errors.New("callerauth: SPIFFE ID is a workload identity, and workload identities are never callers")
	ErrIssuerNamespace       = errors.New("callerauth: the certificate's issuing CA and its path namespace do not keep to a namespace issuer binding")
)

// ErrMoreData is the cause of the end of an UntilMoreData context whose caller
// sent more before it was answered.
var ErrMoreData = errors.New("callerauth: the caller sent more on the connection before its request was answered")

// workloadPathSegment is the first path segment of every workload identity:
// the named identities spiffe://execution.internal/workload/<name>, the
// per-run identities reserved below them, and the shared ID
// spiffe://execution.internal/workload. Workload identities exist so that
// workloads can log in to the workload-zone Vault; no service accepts one as
// a caller. The rule is in .docs/system_overview/contracts.md, section 3A,
// and the identity layout in .docs/system_overview/runtime_identity_handoff.md,
// section 11.2.
const workloadPathSegment = "workload"

// SPIFFEID is a SPIFFE ID in TrustDomain that passed ParseSPIFFEID. Its
// zero value is not a valid ID.
type SPIFFEID struct {
	path string
}

// ParseSPIFFEID accepts raw only when it is exactly a SPIFFE ID of the form
// spiffe://execution.internal/<segment>[/<segment>...], where every segment
// is one or more of the characters A-Z, a-z, 0-9, ".", "-" and "_" and is
// not "." or "..". Anything else is refused: another scheme or letter case
// of the scheme, user information, a port, a query, a fragment, percent
// encoding, an empty segment, a trailing slash, or no path at all. A
// well-formed ID in another trust domain returns ErrForeignTrustDomain. A
// well-formed ID in the trust domain whose first path segment is "workload",
// in any letter case, returns ErrWorkloadIdentity: workload identities are
// never callers. Every other refusal returns ErrMalformedSPIFFEID.
//
// These are the SPIFFE ID rules of the SPIFFE standard, plus the
// requirement of a path, because the trust domain's own ID names no
// workload, plus the refusal of workload identities. Callers use
// ParseSPIFFEID for caller identities only: an authenticated caller, an
// allowlist prefix, or a principal that a workload grant names.
func ParseSPIFFEID(raw string) (SPIFFEID, error) {
	if !strings.HasPrefix(raw, spiffeScheme) {
		return SPIFFEID{}, ErrMalformedSPIFFEID
	}
	domain, path, hasPath := strings.Cut(raw[len(spiffeScheme):], "/")
	if !validTrustDomainName(domain) || !hasPath {
		return SPIFFEID{}, ErrMalformedSPIFFEID
	}
	for _, segment := range strings.Split(path, "/") {
		if !validPathSegment(segment) {
			return SPIFFEID{}, ErrMalformedSPIFFEID
		}
	}
	if domain != TrustDomain {
		return SPIFFEID{}, ErrForeignTrustDomain
	}
	// Letter case is compared loosely on purpose: "Workload" is a different
	// SPIFFE ID, but no caller needs a path that differs from a workload
	// identity only in case, and refusing it leaves no letter-case variant
	// for a configuration to confuse with a workload identity. A different
	// word, such as "workloads", is a different identity and is not refused.
	if first, _, _ := strings.Cut(path, "/"); strings.EqualFold(first, workloadPathSegment) {
		return SPIFFEID{}, ErrWorkloadIdentity
	}
	return SPIFFEID{path: path}, nil
}

// String returns the ID in its only accepted form, for example
// "spiffe://execution.internal/operator/local".
func (id SPIFFEID) String() string {
	if id.path == "" {
		return ""
	}
	return spiffeScheme + TrustDomain + "/" + id.path
}

// Path returns the ID's path without its leading slash, for example
// "operator/local". The services' path-prefix authorization matches it.
func (id SPIFFEID) Path() string {
	return id.path
}

// Caller is an authenticated caller.
type Caller struct {
	id               SPIFFEID
	issuerCommonName string
}

// ID returns the caller's SPIFFE ID.
func (c Caller) ID() SPIFFEID {
	return c.id
}

// CallerFromConnectionState returns the caller identified, at time now, by
// the verified client certificate of a TLS connection. It reads the leaf of
// the first verified chain; Go's TLS server puts the peer's leaf first in
// every verified chain. At least one verified chain that starts with that
// leaf must have every certificate within its validity period at now: Go
// checks the chains once, at the handshake, and a connection can outlive
// them. The leaf must be an end-entity certificate: not a CA, and with
// neither the keyCertSign nor the cRLSign key usage. It must carry exactly
// one URI SAN, and that URI must pass ParseSPIFFEID. Other SAN types (DNS
// names, IP addresses, e-mail addresses) are not read.
//
// It does not apply the bootstrap-issuer rule; Authenticator does.
func CallerFromConnectionState(state *tls.ConnectionState, now time.Time) (Caller, error) {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return Caller{}, ErrNoVerifiedCertificate
	}
	leaf := state.VerifiedChains[0][0]
	if leaf == nil {
		return Caller{}, ErrNoVerifiedCertificate
	}
	if !verifiedChainValidAt(state.VerifiedChains, leaf, now) {
		return Caller{}, ErrOutsideValidity
	}
	// X.509-SVID section 5.2: a validator refuses a leaf whose basic
	// constraints mark it as a CA, or whose key usage includes keyCertSign
	// or cRLSign. Go's verifier lets such a certificate stand as the client
	// certificate when it has no extended key usage, which CA certificates
	// usually lack.
	if leaf.IsCA || leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return Caller{}, ErrNotEndEntity
	}
	switch len(leaf.URIs) {
	case 0:
		return Caller{}, ErrNoURISAN
	case 1:
	default:
		return Caller{}, ErrMultipleURISANs
	}
	uri := leaf.URIs[0]
	if uri == nil {
		return Caller{}, ErrMalformedSPIFFEID
	}
	// The certificate parser keeps the URI parsed. Its String form must pass
	// the same strict text rule as any other SPIFFE ID; the rule refuses
	// every character that a user, port, query, fragment or percent
	// encoding would need.
	id, err := ParseSPIFFEID(uri.String())
	if err != nil {
		return Caller{}, err
	}
	return Caller{id: id, issuerCommonName: leaf.Issuer.CommonName}, nil
}

// ServerHasID reports whether the server that presented the leaf of
// verifiedChains has the SPIFFE ID id at time now. verifiedChains is what
// Go's verifier returned for the server's certificate, so the function checks
// no signature itself. The rules for a certificate are those of
// CallerFromConnectionState: an end-entity leaf within its validity period,
// with exactly one URI SAN that passes ParseSPIFFEID. The zero SPIFFEID is
// the ID of no server.
//
// It is for a client that knows which service it wants to reach and asks
// only whether this is the one. It returns no Caller, and only the add-on
// client may use it (caller_authentication_typed_guard_test.go).
func ServerHasID(verifiedChains [][]*x509.Certificate, id SPIFFEID, now time.Time) bool {
	server, err := CallerFromConnectionState(&tls.ConnectionState{VerifiedChains: verifiedChains}, now)
	return err == nil && server.ID() == id
}

// verifiedChainAnchors returns the SHA-256 of the last certificate of every
// verified chain of state that starts with its leaf: the trust anchors from
// the client CA pool that vouch for the caller.
func verifiedChainAnchors(state *tls.ConnectionState) [][sha256.Size]byte {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 || state.VerifiedChains[0][0] == nil {
		return nil
	}
	leaf := state.VerifiedChains[0][0]
	var anchors [][sha256.Size]byte
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || (chain[0] != leaf && !chain[0].Equal(leaf)) || chain[len(chain)-1] == nil {
			continue
		}
		anchors = append(anchors, sha256.Sum256(chain[len(chain)-1].Raw))
	}
	return anchors
}

// NamespaceIssuer binds a SPIFFE ID path namespace to the one CA that may
// vouch for identities in it, and that CA to that namespace. A CA in a
// service's client CA pool otherwise vouches for any path in the trust
// domain: an X.509 URI name constraint can hold a CA to the trust domain
// but not to a path inside it. Make one with ParseNamespaceIssuer.
type NamespaceIssuer struct {
	pathPrefix string
	caSHA256   [sha256.Size]byte
}

// PathPrefix returns the bound namespace, for example "user".
func (n NamespaceIssuer) PathPrefix() string {
	return n.pathPrefix
}

// CASHA256 returns the SHA-256 of the bound CA certificate's DER encoding,
// as lower-case hex.
func (n NamespaceIssuer) CASHA256() string {
	return hex.EncodeToString(n.caSHA256[:])
}

// within reports whether path is the bound namespace or lies below it.
func (n NamespaceIssuer) within(path string) bool {
	return path == n.pathPrefix || strings.HasPrefix(path, n.pathPrefix+"/")
}

// ParseNamespaceIssuer accepts pathPrefix only when it is a SPIFFE ID path
// that ParseSPIFFEID would accept, written without a leading or trailing
// slash, for example "user" or "user/team" (so never a workload identity),
// and caSHA256 only when it is exactly 64 lower-case hexadecimal
// characters: the SHA-256 of the CA certificate's DER encoding.
func ParseNamespaceIssuer(pathPrefix, caSHA256 string) (NamespaceIssuer, error) {
	if _, err := ParseSPIFFEID(spiffeScheme + TrustDomain + "/" + pathPrefix); errors.Is(err, ErrWorkloadIdentity) {
		return NamespaceIssuer{}, fmt.Errorf("path_prefix %q names workload identities, which are never callers", pathPrefix)
	} else if err != nil {
		return NamespaceIssuer{}, fmt.Errorf("path_prefix %q is not a SPIFFE ID path such as \"user\"", pathPrefix)
	}
	if len(caSHA256) != 2*sha256.Size || strings.ToLower(caSHA256) != caSHA256 {
		return NamespaceIssuer{}, fmt.Errorf("issuer_certificate_sha256 %q is not 64 lower-case hexadecimal characters", caSHA256)
	}
	var digest [sha256.Size]byte
	if _, err := hex.Decode(digest[:], []byte(caSHA256)); err != nil {
		return NamespaceIssuer{}, fmt.Errorf("issuer_certificate_sha256 %q is not 64 lower-case hexadecimal characters", caSHA256)
	}
	return NamespaceIssuer{pathPrefix: pathPrefix, caSHA256: digest}, nil
}

// CheckNamespaceIssuers refuses a list in which an entry is not one that
// ParseNamespaceIssuer returned, two entries name the same CA, or one
// entry's namespace equals or lies within another's: each CA vouches for
// one namespace, and each path has at most one CA that may vouch for it.
func CheckNamespaceIssuers(issuers []NamespaceIssuer) error {
	for i, issuer := range issuers {
		if _, err := ParseNamespaceIssuer(issuer.pathPrefix, issuer.CASHA256()); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		for j := 0; j < i; j++ {
			other := issuers[j]
			if other.caSHA256 == issuer.caSHA256 {
				return fmt.Errorf("entries %d and %d bind the same CA", j, i)
			}
			if other.within(issuer.pathPrefix) || issuer.within(other.pathPrefix) {
				return fmt.Errorf("entries %d and %d bind overlapping namespaces %q and %q", j, i, other.pathPrefix, issuer.pathPrefix)
			}
		}
	}
	return nil
}

// NamespaceIssuerConfig is the configuration form of one NamespaceIssuer,
// as AGS and ES read it from security.namespace_issuers.
type NamespaceIssuerConfig struct {
	PathPrefix              string `json:"path_prefix"`
	IssuerCertificateSHA256 string `json:"issuer_certificate_sha256"`
}

// ParseNamespaceIssuers parses and checks a configured list. field names the
// list in error messages, for example "security.namespace_issuers".
func ParseNamespaceIssuers(field string, entries []NamespaceIssuerConfig) ([]NamespaceIssuer, error) {
	issuers := make([]NamespaceIssuer, 0, len(entries))
	for i, entry := range entries {
		issuer, err := ParseNamespaceIssuer(entry.PathPrefix, entry.IssuerCertificateSHA256)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", field, i, err)
		}
		issuers = append(issuers, issuer)
	}
	if err := CheckNamespaceIssuers(issuers); err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	return issuers, nil
}

// namespaceIssuerError returns ErrIssuerNamespace unless the caller keeps to
// every binding of issuers: when a verified chain of its certificate ends at
// a bound CA, its path is in that CA's namespace, and when its path is in a
// bound namespace, every verified chain ends at that namespace's CA.
func namespaceIssuerError(caller Caller, state *tls.ConnectionState, issuers []NamespaceIssuer) error {
	if len(issuers) == 0 {
		return nil
	}
	anchors := verifiedChainAnchors(state)
	if len(anchors) == 0 {
		return ErrIssuerNamespace
	}
	for _, anchor := range anchors {
		for _, issuer := range issuers {
			if (anchor == issuer.caSHA256) != issuer.within(caller.id.path) {
				return ErrIssuerNamespace
			}
		}
	}
	return nil
}

// Authenticator applies the caller authentication rules to requests. Make
// one with NewAuthenticator.
type Authenticator struct {
	bootstrapIssuerCommonName string
	namespaceIssuers          []NamespaceIssuer
	// invalidNamespaceIssuers is set when WithNamespaceIssuers was given a
	// list that CheckNamespaceIssuers refuses; the Authenticator then
	// refuses every request.
	invalidNamespaceIssuers bool
	now                     func() time.Time
}

// NewAuthenticator returns an Authenticator that refuses callers whose
// client certificate names bootstrapIssuerCommonName as its issuer common
// name. Surrounding white space is ignored. Every service's startup
// configuration refuses an empty value; an Authenticator made with an empty
// value, and the zero Authenticator, refuse every request.
func NewAuthenticator(bootstrapIssuerCommonName string) Authenticator {
	return Authenticator{bootstrapIssuerCommonName: strings.TrimSpace(bootstrapIssuerCommonName), now: time.Now}
}

// WithNamespaceIssuers returns a copy of a that also applies issuers (see
// Authenticate). AGS and ES read them from security.namespace_issuers; with
// none, a behaves as before. A list that CheckNamespaceIssuers refuses makes
// the returned Authenticator refuse every request.
func (a Authenticator) WithNamespaceIssuers(issuers ...NamespaceIssuer) Authenticator {
	if err := CheckNamespaceIssuers(issuers); err != nil {
		a.namespaceIssuers = nil
		a.invalidNamespaceIssuers = true
		return a
	}
	a.namespaceIssuers = append([]NamespaceIssuer(nil), issuers...)
	a.invalidNamespaceIssuers = false
	return a
}

// Authenticate returns the authenticated caller of r and true. Otherwise it
// writes the refusal and returns false:
//
//   - 401 "Authenticated caller identity required" when r has no acceptable
//     caller identity at the time of the request (see
//     CallerFromConnectionState), and when the Authenticator has no
//     bootstrap issuer;
//   - 403 "Bootstrap PKI callers are not accepted; use a SPIRE-issued
//     identity" when the client certificate's issuer common name is the
//     bootstrap issuer;
//   - 401 "Authenticated caller identity required" when the caller does not
//     keep to a namespace issuer binding: a verified chain of its
//     certificate ends at a bound CA while its path is outside that CA's
//     namespace, or its path is in a bound namespace while a verified chain
//     ends at any other certificate (ErrIssuerNamespace), and when the
//     Authenticator was given namespace issuers that CheckNamespaceIssuers
//     refuses.
//
// Both bodies are plain text. Authenticate reads r.TLS, the connection state
// Go's TLS server records on the request.
func (a Authenticator) Authenticate(w http.ResponseWriter, r *http.Request) (Caller, bool) {
	return a.authenticateState(w, r.TLS)
}

// NewListener returns a listener that accepts connections from inner and
// serves TLS on each with config, as tls.NewListener does, except that the
// handshake and the connection's TLS state stay in this package: the
// connection it returns is not a *tls.Conn and has no method that returns
// its TLS state, its certificates or the connection beneath it. Go's HTTP
// server therefore leaves r.TLS nil for its requests, and Hijack hands out
// only this connection, so no code outside this package can read or change
// the certificates its handshake verified. AuthenticateConnection reads the
// caller from them.
//
// NewListener keeps its own copy of config and of the CA pool that
// config.ClientCAs names, so later changes to either do not reach the
// listener. It refuses a config:
//   - that names no ClientCAs, with which Go would verify client
//     certificates against the system's roots;
//   - that sets GetConfigForClient, VerifyPeerCertificate or
//     VerifyConnection, which see the verified chains during the handshake
//     and could change them;
//   - that sets WrapSession or UnwrapSession, which see the verified chains
//     when a session is saved and decide them when it is resumed;
//   - that offers an ALPN protocol other than http/1.1, which Go's HTTP
//     server would not speak on this connection.
//
// Its copy turns session tickets off, whatever config says, so no
// connection is resumed and every connection's verified chains come from
// its own full handshake. On resumption Go re-checks a session's chains
// only for their validity periods and, on Linux, for ending in a trusted
// CA, not for their signatures, so a ticket that a stored or leaked ticket
// key opens could name any caller. Which CAs config trusts stays ES's
// server setup, reviewed as the trust root. Whether config verifies a
// client certificate, and at what time, cannot make a caller:
// AuthenticateConnection refuses a connection whose chain was not
// verified, and checks every certificate's validity again at the time of
// each request.
//
// Each connection's handshake runs at its first read or write. NewListener
// treats it as Go's HTTP server treats the handshakes it runs itself,
// taking from server, the server that will serve the listener, its
// ErrorLog and its timeouts as they are when NewListener is called: the
// handshake must end within the smallest positive of ReadHeaderTimeout,
// ReadTimeout and WriteTimeout, or within an earlier deadline set on the
// connection, after which the connection's own deadlines apply again; a
// failed handshake is logged to ErrorLog, or to the standard logger when
// ErrorLog is nil; and a client that sent plain HTTP gets a 400 response.
// With a nil server, the handshake has no time bound of its own and a
// failure is logged to the standard logger.
func NewListener(inner net.Listener, config *tls.Config, server *http.Server) (net.Listener, error) {
	switch {
	case inner == nil:
		return nil, errors.New("callerauth: no listener")
	case config == nil:
		return nil, errors.New("callerauth: no TLS configuration")
	case config.ClientCAs == nil:
		return nil, errors.New("callerauth: the TLS configuration names no client CAs")
	case config.GetConfigForClient != nil || config.VerifyPeerCertificate != nil || config.VerifyConnection != nil:
		return nil, errors.New("callerauth: the TLS configuration sets a callback that sees the verified chains")
	case config.WrapSession != nil || config.UnwrapSession != nil:
		return nil, errors.New("callerauth: the TLS configuration sets a session callback, which sees or decides the verified chains")
	}
	for _, protocol := range config.NextProtos {
		if protocol != "http/1.1" {
			return nil, errors.New("callerauth: the TLS configuration offers the ALPN protocol " + protocol)
		}
	}
	own := config.Clone()
	own.ClientCAs = config.ClientCAs.Clone()
	own.SessionTicketsDisabled = true
	l := &listener{inner: inner, config: own}
	if server != nil {
		l.errorLog = server.ErrorLog
		for _, timeout := range []time.Duration{server.ReadHeaderTimeout, server.ReadTimeout, server.WriteTimeout} {
			if timeout > 0 && (l.handshakeTimeout == 0 || timeout < l.handshakeTimeout) {
				l.handshakeTimeout = timeout
			}
		}
	}
	return l, nil
}

type listener struct {
	inner            net.Listener
	config           *tls.Config
	errorLog         *log.Logger
	handshakeTimeout time.Duration
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.inner.Accept()
	if err != nil {
		return nil, err
	}
	return &serverConn{tls: tls.Server(c, l.config), errorLog: l.errorLog, handshakeTimeout: l.handshakeTimeout}, nil
}

func (l *listener) Close() error   { return l.inner.Close() }
func (l *listener) Addr() net.Addr { return l.inner.Addr() }

// serverConn is a connection NewListener accepted. It keeps its *tls.Conn in
// an unexported field and forwards only the net.Conn methods and CloseWrite,
// so neither its TLS state nor the connection beneath it leaves this
// package. It records the deadlines set on it, so that it can set them
// again after a handshake with a time bound.
type serverConn struct {
	tls              *tls.Conn
	errorLog         *log.Logger
	handshakeTimeout time.Duration
	handshook        sync.Once
	refused          error

	deadlines     sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time

	// endRequest ends the context UntilMoreData made for the request being
	// answered. It is nil while there is none.
	watch      sync.Mutex
	endRequest context.CancelCauseFunc
}

// handshake runs the connection's TLS handshake once, as Go's HTTP server
// runs the handshake of a *tls.Conn: within handshakeTimeout, when it is
// positive, after which the deadlines set on the connection apply again;
// and, when it fails, answering a client that sent plain HTTP with 400 and
// logging the failure.
func (c *serverConn) handshake() error {
	c.handshook.Do(func() {
		if c.handshakeTimeout > 0 {
			c.deadlines.Lock()
			bound := time.Now().Add(c.handshakeTimeout)
			_ = c.tls.SetReadDeadline(earlierDeadline(bound, c.readDeadline))
			_ = c.tls.SetWriteDeadline(earlierDeadline(bound, c.writeDeadline))
			c.deadlines.Unlock()
		}
		err := c.tls.Handshake()
		if c.handshakeTimeout > 0 {
			c.deadlines.Lock()
			_ = c.tls.SetReadDeadline(c.readDeadline)
			_ = c.tls.SetWriteDeadline(c.writeDeadline)
			c.deadlines.Unlock()
		}
		if err == nil {
			return
		}
		c.refused = err
		reason := err.Error()
		var header tls.RecordHeaderError
		if errors.As(err, &header) && header.Conn != nil && recordHeaderLooksLikeHTTP(header.RecordHeader) {
			_, _ = io.WriteString(header.Conn, "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
			_ = header.Conn.Close()
			reason = "client sent an HTTP request to an HTTPS server"
		}
		if c.errorLog != nil {
			c.errorLog.Printf("http: TLS handshake error from %s: %v", c.tls.RemoteAddr(), reason)
		} else {
			log.Printf("http: TLS handshake error from %s: %v", c.tls.RemoteAddr(), reason)
		}
	})
	return c.refused
}

// earlierDeadline returns set when it is a deadline earlier than bound, and
// bound otherwise.
func earlierDeadline(bound, set time.Time) time.Time {
	if !set.IsZero() && set.Before(bound) {
		return set
	}
	return bound
}

// recordHeaderLooksLikeHTTP reports whether the first five bytes a client
// sent begin a plain HTTP request, as net/http decides it.
func recordHeaderLooksLikeHTTP(header [5]byte) bool {
	switch string(header[:]) {
	case "GET /", "HEAD ", "POST ", "PUT /", "OPTIO":
		return true
	}
	return false
}

func (c *serverConn) Read(b []byte) (int, error) {
	if err := c.handshake(); err != nil {
		return 0, err
	}
	n, err := c.tls.Read(b)
	if n > 0 && len(b) == 1 {
		// Go's HTTP server reads a single byte only to notice, while a
		// request is answered, that its caller has left. The byte it got
		// ends that watch.
		c.watch.Lock()
		if c.endRequest != nil {
			c.endRequest(ErrMoreData)
		}
		c.watch.Unlock()
	}
	return n, err
}

func (c *serverConn) Write(b []byte) (int, error) {
	if err := c.handshake(); err != nil {
		return 0, err
	}
	return c.tls.Write(b)
}

func (c *serverConn) Close() error         { return c.tls.Close() }
func (c *serverConn) CloseWrite() error    { return c.tls.CloseWrite() }
func (c *serverConn) LocalAddr() net.Addr  { return c.tls.LocalAddr() }
func (c *serverConn) RemoteAddr() net.Addr { return c.tls.RemoteAddr() }

// The deadline setters record the deadline and set it on the connection at
// once, during a handshake too, so that a deadline set to end a blocked
// read or write does so.

func (c *serverConn) SetDeadline(t time.Time) error {
	c.deadlines.Lock()
	defer c.deadlines.Unlock()
	c.readDeadline, c.writeDeadline = t, t
	return c.tls.SetDeadline(t)
}

func (c *serverConn) SetReadDeadline(t time.Time) error {
	c.deadlines.Lock()
	defer c.deadlines.Unlock()
	c.readDeadline = t
	return c.tls.SetReadDeadline(t)
}

func (c *serverConn) SetWriteDeadline(t time.Time) error {
	c.deadlines.Lock()
	defer c.deadlines.Unlock()
	c.writeDeadline = t
	return c.tls.SetWriteDeadline(t)
}

// connectionKey is the context key under which ConnContext keeps the
// connection a server accepted. It is unexported, so no code outside this
// package can put a connection, or anything else, there.
type connectionKey struct{}

// ConnContext is the ConnContext hook of an http.Server whose handler calls
// AuthenticateConnection. The server calls it once for each connection it
// accepts, before the TLS handshake, and every request on that connection
// carries the context it returns. When c is a connection that NewListener
// accepted, ConnContext keeps c in the context; otherwise, a *tls.Conn
// included, it returns ctx unchanged, and requests on c have no caller
// identity.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if conn, ok := c.(*serverConn); ok && conn != nil {
		return context.WithValue(ctx, connectionKey{}, conn)
	}
	return ctx
}

// UntilMoreData returns r's context, ended with the cause ErrMoreData once the
// caller sends anything more on r's connection. Go's HTTP server ends r's
// context when the caller closes the connection, but stops watching for that
// at the first byte after the request, so a caller who sends one and leaves
// would otherwise go unnoticed. Call it before r's body is read, and call stop
// when r is answered. A request on a connection that ConnContext did not keep
// gets its own context.
func UntilMoreData(r *http.Request) (ctx context.Context, stop context.CancelFunc) {
	ctx, end := context.WithCancelCause(r.Context())
	conn, ok := r.Context().Value(connectionKey{}).(*serverConn)
	if !ok || conn == nil {
		return ctx, func() { end(nil) }
	}
	conn.setEndRequest(end)
	return ctx, func() {
		conn.setEndRequest(nil)
		end(nil)
	}
}

func (c *serverConn) setEndRequest(end context.CancelCauseFunc) {
	c.watch.Lock()
	defer c.watch.Unlock()
	c.endRequest = end
}

// ConnectionCaller is a caller that AuthenticateConnection read from the TLS
// connection a server accepted. Its field is unexported and
// AuthenticateConnection is the only code that makes a non-zero one, so the
// Go compiler keeps code outside this package from making one from a SPIFFE
// ID, a string, a Caller, a connection state or a request. The zero
// ConnectionCaller is no caller: its ID is the zero SPIFFEID.
type ConnectionCaller struct {
	caller Caller
}

// ID returns the caller's SPIFFE ID.
func (c ConnectionCaller) ID() SPIFFEID {
	return c.caller.id
}

// AuthenticateConnection is Authenticate for a server that accepts
// connections through NewListener and sets ConnContext: it reads the caller
// from the TLS state of the connection that ConnContext kept in r's context,
// at the time of the request, and never reads r.TLS. That state is set by
// the connection's own handshake, and no code outside this package can reach
// it, so the caller is the identity whose certificate chain the server
// verified on that connection. A request whose context holds no such
// connection, or whose connection has not completed its handshake, has no
// caller identity. The refusals are Authenticate's.
func (a Authenticator) AuthenticateConnection(w http.ResponseWriter, r *http.Request) (ConnectionCaller, bool) {
	var state *tls.ConnectionState
	if conn, ok := r.Context().Value(connectionKey{}).(*serverConn); ok && conn != nil {
		if current := conn.tls.ConnectionState(); current.HandshakeComplete {
			state = &current
		}
	}
	caller, ok := a.authenticateState(w, state)
	if !ok {
		return ConnectionCaller{}, false
	}
	return ConnectionCaller{caller: caller}, true
}

// authenticateState applies the caller authentication rules to state, the
// TLS connection state of a request, and writes the refusal when they refuse
// it (see Authenticate).
func (a Authenticator) authenticateState(w http.ResponseWriter, state *tls.ConnectionState) (Caller, bool) {
	if a.bootstrapIssuerCommonName == "" || a.invalidNamespaceIssuers {
		httpx.WriteText(w, http.StatusUnauthorized, unauthenticatedBody)
		return Caller{}, false
	}
	now := time.Now
	if a.now != nil {
		now = a.now
	}
	caller, err := CallerFromConnectionState(state, now())
	if err != nil {
		httpx.WriteText(w, http.StatusUnauthorized, unauthenticatedBody)
		return Caller{}, false
	}
	if caller.issuerCommonName == a.bootstrapIssuerCommonName {
		httpx.WriteText(w, http.StatusForbidden, bootstrapIssuerBody)
		return Caller{}, false
	}
	if namespaceIssuerError(caller, state, a.namespaceIssuers) != nil {
		httpx.WriteText(w, http.StatusUnauthorized, unauthenticatedBody)
		return Caller{}, false
	}
	return caller, true
}

// verifiedChainValidAt reports whether one of chains starts with leaf and
// has every certificate within its validity period at now. Like Go's
// verifier, it counts a certificate as valid from its NotBefore through its
// NotAfter, both included.
func verifiedChainValidAt(chains [][]*x509.Certificate, leaf *x509.Certificate, now time.Time) bool {
	for _, chain := range chains {
		if len(chain) == 0 || (chain[0] != leaf && !chain[0].Equal(leaf)) {
			continue
		}
		valid := true
		for _, cert := range chain {
			if cert == nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				valid = false
				break
			}
		}
		if valid {
			return true
		}
	}
	return false
}

// validTrustDomainName reports whether name is a non-empty trust domain name
// of lowercase letters, digits, ".", "-" and "_".
func validTrustDomainName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// validPathSegment reports whether segment is a non-empty SPIFFE ID path
// segment of letters, digits, ".", "-" and "_" that is not "." or "..".
func validPathSegment(segment string) bool {
	if segment == "" || segment == "." || segment == ".." {
		return false
	}
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}
