package observability

import (
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A server that sends something no request asked for gets it into the log of
// the service that called it, by a line of Go's HTTP client. Docker cuts a
// line after 16 KiB, so the line has to stay below that whatever the server
// sends. A zero byte is the worst: the line writes it as four.
func TestAnUnaskedAnswerLeavesALineThatDockerDoesNotCut(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	answered := make(chan struct{})
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = connection.Read(make([]byte, 4096))
		_, _ = io.WriteString(connection, "HTTP/1.1 204 No Content\r\n\r\n")
		<-answered
		_, _ = io.WriteString(connection, strings.Repeat("\x00", 64<<10))
	}()

	lines := make(firstLine, 1)
	previous := log.Writer()
	log.SetOutput(lines)
	defer log.SetOutput(previous)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{ReadBufferSize: ClientReadBufferBytes}}
	response, err := client.Get("http://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	close(answered)

	select {
	case line := <-lines:
		if !strings.Contains(line, `Unsolicited response received on idle HTTP channel starting with "\x00`) {
			t.Fatalf("logged %.200q, want Go's line about the unasked answer", line)
		}
		if len(line) >= 16<<10 {
			t.Fatalf("the line has %d bytes, want fewer than %d", len(line), 16<<10)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Go's HTTP client logged nothing about the unasked answer; if it no longer does, ClientReadBufferBytes has no use any more")
	}
}

// firstLine is a log's output that keeps the first line.
type firstLine chan string

func (l firstLine) Write(line []byte) (int, error) {
	select {
	case l <- string(line):
	default:
	}
	return len(line), nil
}
