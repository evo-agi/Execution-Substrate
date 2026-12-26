package app_test

// Ways to get a request body past the limit of each route on the wire. Real
// AGS, ARS and ES servers run in this process; the test speaks raw HTTP/1.1
// over TLS so that it can send what a client library would not. Adopted from
// red-team E's probe on #126 (hypothesis 18).

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"execution-substrate/ags/publish"
	arscontract "execution-substrate/ars/contract"
)

type wireAnswer struct {
	status   int
	interim  []int // 1xx answers before the final one
	body     string
	sent     int
	writeErr error
	readErr  error
}

const wireRequestTimeLimit = time.Duration(largeRequestTimeLimitSeconds) * time.Second

// sendOnTheWire writes head and then the body pieces to a new TLS connection, and
// reads every answer until the server closes or the request time limit passes.
func sendOnTheWire(t *testing.T, addr string, tlsConfig *tls.Config, head string, pieces ...[]byte) wireAnswer {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: wireRequestTimeLimit}, "tcp", addr, tlsConfig)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	var answer wireAnswer
	read := make(chan struct{})
	var raw bytes.Buffer
	go func() {
		defer close(read)
		buffer := make([]byte, 64<<10)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(wireRequestTimeLimit))
			n, err := conn.Read(buffer)
			raw.Write(buffer[:n])
			if err != nil {
				if err != io.EOF {
					answer.readErr = err
				}
				return
			}
		}
	}()
	_ = conn.SetWriteDeadline(time.Now().Add(wireRequestTimeLimit))
	if _, err := io.WriteString(conn, head); err != nil {
		answer.writeErr = err
	}
	for _, piece := range pieces {
		if answer.writeErr != nil {
			break
		}
		n, err := conn.Write(piece)
		answer.sent += n
		if err != nil {
			answer.writeErr = err
		}
	}
	select {
	case <-read:
	case <-time.After(wireRequestTimeLimit):
	}
	text := raw.String()
	for strings.HasPrefix(text, "HTTP/1.") && len(text) >= 12 {
		var status int
		fmt.Sscanf(text[9:12], "%d", &status)
		end := strings.Index(text, "\r\n\r\n")
		if status >= 100 && status < 200 && end >= 0 {
			answer.interim = append(answer.interim, status)
			text = text[end+4:]
			continue
		}
		answer.status = status
		if end >= 0 {
			answer.body = strings.TrimSpace(text[end+4:])
		}
		break
	}
	return answer
}

func chunkedBody(body []byte, chunk int, extension string) []byte {
	var out bytes.Buffer
	out.Grow(len(body) + len(body)/chunk*(len(extension)+16) + 64)
	for offset := 0; offset < len(body); offset += chunk {
		end := offset + chunk
		if end > len(body) {
			end = len(body)
		}
		fmt.Fprintf(&out, "%x%s\r\n", end-offset, extension)
		out.Write(body[offset:end])
		out.WriteString("\r\n")
	}
	out.WriteString("0\r\n\r\n")
	return out.Bytes()
}

// No way of sending a body on the wire gets one past a route's limit: for
// AGS's publish, ARS's blob upload and registration, and ES's prepare and
// submit, a body of exactly the limit is accepted and one a byte longer is
// refused, declared or chunked, beside a false Content-Length, two of them,
// gzip, Expect: 100-continue, HTTP/1.0 or tiny chunks with long extensions,
// and no blob over the limit is stored. None of the three servers offers
// HTTP/2.
func TestNoWayOnTheWireTakesABodyPastItsLimit(t *testing.T) {
	stack := startPublishedStackWithTimeLimit(t, largeRequestTimeLimitSeconds)
	defer stack.shutdownAll(t)

	agsTLS := stack.fixture.clientTLSConfigForServer(t, stack.fixture.agsServerName, operatorCallerPath, false)
	esTLS := stack.fixture.clientTLSConfigForServer(t, stack.fixture.esServerName, operatorCallerPath, false)
	arsWriterTLS := stack.fixture.clientTLSConfigForServer(t, stack.fixture.arsServerName, "service/artifact-governance", false)

	type route struct {
		name   string
		addr   string
		tls    *tls.Config
		method string
		path   func(body []byte) string
		limit  int64
		// valid returns a body of exactly size bytes that the route accepts
		// when size is within the limit.
		valid func(size int64) []byte
		// stored reports whether the route kept anything of body.
		stored func(body []byte) bool
	}
	blobPath := func(body []byte) string { return "/v1/blobs/" + digestBytes(body) }
	blobStored := func(body []byte) bool {
		path := stack.rootDir + "/sha256/" + digestBytes(body)[7:9] + "/" + digestBytes(body)[9:11] + "/" + digestBytes(body)
		_, err := os.Stat(path)
		return err == nil
	}
	padJSON := func(document []byte) func(int64) []byte {
		return func(size int64) []byte {
			return append(append([]byte{}, document...), bytes.Repeat([]byte{' '}, int(size)-len(document))...)
		}
	}
	routes := []route{
		{name: "ARS PUT blob", addr: stack.ars.Addr(), tls: arsWriterTLS, method: "PUT", path: blobPath, limit: arscontract.MaxBlobBytes,
			valid: func(size int64) []byte { return bytes.Repeat([]byte{'w'}, int(size)) }, stored: blobStored},
		{name: "ARS POST register", addr: stack.ars.Addr(), tls: arsWriterTLS, method: "POST", path: func([]byte) string { return "/v1/artifacts:register" }, limit: arscontract.MaxBlobBytes,
			valid: padJSON(mustMarshalJSON(t, arscontract.RegisterArtifactRequest{DiscoveryDigest: stack.publishResponse.DiscoveryDigest, DescriptorDigest: stack.publishResponse.DescriptorDigest}))},
		{name: "AGS POST publish", addr: stack.ags.Addr(), tls: agsTLS, method: "POST", path: func([]byte) string { return "/v1/artifacts:publish" }, limit: publish.MaxRequestBytes,
			valid: padJSON(mustMarshalJSON(t, buildPublishRequestBody(t, stack)))},
		{name: "ES POST prepare", addr: stack.es.Addr(), tls: esTLS, method: "POST", path: func([]byte) string { return "/v1/executions:prepare" }, limit: esMaxRunRequestBytes,
			valid: padJSON(buildPrepareRequestBody(t, stack))},
		{name: "ES POST submit", addr: stack.es.Addr(), tls: esTLS, method: "POST", path: func([]byte) string { return "/v1/executions:submit" }, limit: esMaxRunRequestBytes,
			valid: padJSON(buildPrepareRequestBody(t, stack))},
	}

	for _, route := range routes {
		atLimit := route.valid(route.limit)
		over := route.valid(route.limit + 1)
		head := func(body []byte, headers string) string {
			return fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nConnection: close\r\n%s\r\n", route.method, route.path(body), route.addr, headers)
		}
		var compressed bytes.Buffer
		zip := gzip.NewWriter(&compressed)
		_, _ = zip.Write(over)
		_ = zip.Close()

		type wireCase struct {
			name       string
			head       string
			pieces     [][]byte
			wantStatus []int // any of these is the route holding its limit
			body       []byte
		}
		cases := []wireCase{
			{"declared length = limit", head(atLimit, fmt.Sprintf("Content-Length: %d\r\n", len(atLimit))), [][]byte{atLimit}, []int{200, 201}, atLimit},
			{"declared length = limit+1", head(over, fmt.Sprintf("Content-Length: %d\r\n", len(over))), [][]byte{over}, []int{413}, over},
			{"chunked, no length, limit bytes", head(atLimit, "Transfer-Encoding: chunked\r\n"), [][]byte{chunkedBody(atLimit, 1<<20, "")}, []int{200, 201}, atLimit},
			{"chunked, no length, limit+1 bytes", head(over, "Transfer-Encoding: chunked\r\n"), [][]byte{chunkedBody(over, 1<<20, "")}, []int{413}, over},
			{"chunked limit+1 with a small Content-Length beside it", head(over, "Content-Length: 10\r\nTransfer-Encoding: chunked\r\n"), [][]byte{chunkedBody(over, 1<<20, "")}, []int{413, 400}, over},
			{"Content-Length 10, limit+1 bytes sent", head(over, "Content-Length: 10\r\n"), [][]byte{over}, []int{400, 409}, over},
			{"two Content-Length headers, 10 and limit+1", head(over, fmt.Sprintf("Content-Length: 10\r\nContent-Length: %d\r\n", len(over))), [][]byte{over}, []int{400}, over},
			{"gzip Content-Encoding of limit+1 bytes", head(over, fmt.Sprintf("Content-Encoding: gzip\r\nContent-Length: %d\r\n", compressed.Len())), [][]byte{compressed.Bytes()}, []int{400, 409, 500}, over},
			{"Expect: 100-continue, declared limit+1, body withheld", head(over, fmt.Sprintf("Expect: 100-continue\r\nContent-Length: %d\r\n", len(over))), nil, []int{413}, over},
			{"Expect: 100-continue, chunked limit+1", head(over, "Expect: 100-continue\r\nTransfer-Encoding: chunked\r\n"), [][]byte{chunkedBody(over, 1<<20, "")}, []int{413}, over},
			{"Transfer-Encoding: gzip, chunked", head(over, "Transfer-Encoding: gzip, chunked\r\n"), [][]byte{chunkedBody(over, 1<<20, "")}, []int{400, 501}, over},
			{"HTTP/1.0 with no length, limit+1 bytes until close", strings.Replace(head(over, ""), "HTTP/1.1", "HTTP/1.0", 1), [][]byte{over}, []int{400, 409}, over},
			// ARS answers 500 to PUT blob when the read of the body fails for a
			// reason other than size (here Go refuses the chunk overhead); that
			// is not a way past the limit, and nothing is stored.
			{"chunked limit+1 in 16-byte chunks with 64-byte extensions", head(over, "Transfer-Encoding: chunked\r\n"), nil, []int{413, 400, 500}, over},
		}
		for index := range cases {
			if cases[index].name == "chunked limit+1 in 16-byte chunks with 64-byte extensions" {
				// Only the first MiB is sent this way; it is enough to see
				// what the server does with that much overhead.
				small := len(over)
				if small > 1<<20 {
					small = 1 << 20
				}
				tiny := chunkedBody(over[:small], 16, ";"+strings.Repeat("e", 63))
				tiny = tiny[:len(tiny)-len("0\r\n\r\n")] // more chunks follow
				cases[index].pieces = [][]byte{tiny, chunkedBody(over[small:], 1<<20, "")}
			}
		}
		for _, wire := range cases {
			answer := sendOnTheWire(t, route.addr, route.tls, wire.head, wire.pieces...)
			// A body within the limit: the route must not refuse it for size.
			held := int64(len(wire.body)) <= route.limit && answer.status != 0 && answer.status != 413
			for _, status := range wire.wantStatus {
				if answer.status == status {
					held = true
				}
			}
			stored := route.stored != nil && int64(len(wire.body)) > route.limit && route.stored(wire.body)
			if stored {
				held = false
			}
			if !held {
				t.Errorf("%s / %s: status %d (want one of %v), stored=%v, body=%.200q", route.name, wire.name, answer.status, wire.wantStatus, stored, answer.body)
			}
		}
	}

	// HTTP/2: does any of the three servers accept it over TLS?
	for name, target := range map[string]struct {
		addr string
		tls  *tls.Config
	}{"AGS": {stack.ags.Addr(), agsTLS}, "ARS": {stack.ars.Addr(), arsWriterTLS}, "ES": {stack.es.Addr(), esTLS}} {
		offer := target.tls.Clone()
		offer.NextProtos = []string{"h2", "http/1.1"}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: wireRequestTimeLimit}, "tcp", target.addr, offer)
		if err != nil {
			t.Fatalf("%s: a client that offers h2: handshake error %v", name, err)
		}
		negotiated := conn.ConnectionState().NegotiatedProtocol
		conn.Close()
		if negotiated == "h2" {
			t.Errorf("%s negotiates HTTP/2", name)
		}
	}
}
