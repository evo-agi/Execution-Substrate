package vendorclient_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"execution-substrate/addons/mags/vendorclient"
	"execution-substrate/addons/mags/vendorclient/standin"
	"execution-substrate/internal/testutil"
)

const url = "https://" + standin.Host + "/v1/messages?beta=true"

func header() http.Header {
	return http.Header{"X-Api-Key": {"key"}, "Content-Type": {"application/json"}}
}

func notSent(err error) bool {
	var target *vendorclient.NotSentError
	return errors.As(err, &target)
}

func TestARequestReachesTheVendorAsItIs(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	// A machine can exempt the vendor from its proxy, which would hide one here.
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	var seen *http.Request
	var body []byte
	service := standin.Start(t, standin.Host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Request-Id", "req_1")
		_, _ = io.WriteString(w, "answer")
	}))
	answer, err := service.Client().Post(t.Context(), url, header(), []byte("body"))
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	text, err := io.ReadAll(answer.Body)
	if err != nil || string(text) != "answer" || answer.Header.Get("Request-Id") != "req_1" {
		t.Fatalf("answer %q, %v", text, err)
	}
	if seen.Method != "POST" || seen.Host != standin.Host || seen.RequestURI != "/v1/messages?beta=true" || string(body) != "body" || seen.ContentLength != 4 {
		t.Errorf("%s %s at %s with %q", seen.Method, seen.RequestURI, seen.Host, body)
	}
	if seen.ProtoMajor != 1 || seen.TLS == nil || seen.TLS.ServerName != standin.Host || !seen.Close {
		t.Errorf("%s, TLS %+v, close %v", seen.Proto, seen.TLS, seen.Close)
	}
	want := map[string]string{"X-Api-Key": "key", "Content-Type": "application/json", "Accept-Encoding": "identity", "Content-Length": "4", "Connection": "close", "User-Agent": "Go-http-client/1.1"}
	for name, values := range seen.Header {
		if len(values) != 1 || want[name] != values[0] {
			t.Errorf("header %s: %q", name, values)
		}
	}
	if dialed := service.Dialed(); len(dialed) != 1 || dialed[0] != standin.Host+":443" {
		t.Errorf("dialed %q", dialed)
	}
}

func TestARedirectIsAnAnswerAndNotFollowed(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	service := standin.Start(t, standin.Host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Redirect(w, r, "https://"+standin.Host+"/elsewhere", http.StatusTemporaryRedirect)
	}))
	answer, err := service.Client().Post(t.Context(), url, header(), nil)
	if err != nil {
		t.Fatal(err)
	}
	answer.Body.Close()
	if answer.StatusCode != http.StatusTemporaryRedirect || requests.Load() != 1 {
		t.Fatalf("status %d after %d requests", answer.StatusCode, requests.Load())
	}
}

func TestNothingIsSentWithoutAVerifiedConnection(t *testing.T) {
	t.Parallel()

	never := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a request arrived") })
	right := standin.Start(t, standin.Host, never)
	other := standin.Start(t, standin.Host, never)
	// The name on a certificate can be the key too.
	wrongName := standin.Start(t, "the-key.example.com", never)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()

	for name, client := range map[string]*vendorclient.Client{
		"another issuer": vendorclient.NewStandIn(other.Issuers, right.Dial),
		"another name":   wrongName.Client(),
		"no listener": vendorclient.NewStandIn(right.Issuers, func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, closed.Addr().String())
		}),
	} {
		answer, err := client.Post(t.Context(), url, header(), []byte("body"))
		if err == nil {
			answer.Body.Close()
			t.Errorf("%s: an answer", name)
		} else if !notSent(err) || strings.Contains(err.Error(), "key") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if answer, err := right.Client().Post(t.Context(), "://", header(), nil); err == nil {
		answer.Body.Close()
		t.Error("an address that is none: an answer")
	} else if !notSent(err) || !strings.Contains(err.Error(), "missing protocol scheme") {
		t.Errorf("an address that is none: %v", err)
	}
}

// The client that MAGS runs with refuses the stand-in even when the
// environment names its issuer. Go reads that part of the environment once,
// so each case needs a process of its own.
func TestTheEnvironmentAddsNoIssuer(t *testing.T) {
	t.Parallel()

	if address := os.Getenv("MAGS_TEST_VENDOR"); address != "" {
		client, err := vendorclient.New()
		if err != nil {
			t.Fatal(err)
		}
		vendorclient.SetDial(client, func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		})
		answer, err := client.Post(t.Context(), url, header(), nil)
		if err == nil {
			answer.Body.Close()
			t.Fatal("the environment added an issuer")
		}
		if !notSent(err) || !errors.As(err, new(x509.UnknownAuthorityError)) {
			t.Fatal(err)
		}
		return
	}
	service := standin.Start(t, standin.Host, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a request arrived") }))
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	file := filepath.Join(folder, "issuer.pem")
	if err := os.WriteFile(file, service.IssuerPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, variable := range []string{"SSL_CERT_FILE=" + file, "SSL_CERT_DIR=" + folder} {
		command := exec.Command(self, "-test.run=^TestTheEnvironmentAddsNoIssuer$", "-test.v")
		command.Dir = folder
		command.Env = append(os.Environ(), "MAGS_TEST_VENDOR="+service.Address, variable)
		if output, err := command.CombinedOutput(); err != nil || !strings.Contains(string(output), "--- PASS") {
			t.Errorf("%s: %v: %s", variable, err, output)
		}
	}
}

func TestARequestThatWasSentIsNotCalledUnsent(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	service := standin.Start(t, standin.Host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		panic(http.ErrAbortHandler)
	}))
	answer, err := service.Client().Post(t.Context(), url, header(), []byte("body"))
	if err == nil {
		answer.Body.Close()
		t.Fatal("an answer")
	}
	if notSent(err) {
		t.Errorf("%v is called unsent", err)
	}
	if requests.Load() != 1 {
		t.Errorf("%d requests arrived", requests.Load())
	}
}

// An error of a request that was sent ends in the log. net/http quotes there
// what it cannot read, and the vendor knows the key.
func TestNoErrorQuotesTheVendor(t *testing.T) {
	t.Parallel()

	const key = "sk-ant-api00-stand-in-key"
	const broken, short, late = "the server's answer cannot be read", "the connection ended before the whole answer was there", "there was no answer in time"
	for _, test := range []struct{ name, sends, want string }{
		{"the first line", key + "\r\n\r\n", broken},
		{"the status", "HTTP/1.1 " + key + " OK\r\n\r\n", broken},
		{"the version", "HTTP/" + key + " 200 OK\r\n\r\n", broken},
		{"a header", "HTTP/1.1 200 OK\r\n" + key + "\r\n\r\n", broken},
		{"the length", "HTTP/1.1 200 OK\r\nContent-Length: " + key + "\r\n\r\n", broken},
		{"the form of the body", "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + key + "\r\n\r\n", broken},
		{"a piece of the body", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + key + "\r\n", broken},
		{"a header after the body", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + key + "\r\n\r\n", broken},
		{"nothing", "", short},
		{"a part of the headers", "HTTP/1.1 200 OK\r\nA: " + key, short},
		{"a part of the body", "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + key, short},
		{"nothing for a long time", "wait", late},
		{"a reset", "reset", "connection reset by peer"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			service := standin.Start(t, standin.Host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				connection, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer connection.Close()
				switch test.sends {
				case "wait":
					_, _ = connection.Read(make([]byte, 1)) // until the client hangs up
					return
				case "reset":
					// Closed below TLS, which would say goodbye first.
					below := connection.(*tls.Conn).NetConn().(*net.TCPConn)
					if err := errors.Join(below.SetLinger(0), below.Close()); err != nil {
						t.Error(err)
					}
					return
				}
				_, _ = io.WriteString(connection, test.sends)
			}))
			client := service.Client()
			if test.sends == "wait" {
				vendorclient.SetFirstAnswerLimit(client, 100*time.Millisecond)
			}
			answer, err := client.Post(t.Context(), url, header(), nil)
			if err == nil {
				_, err = io.ReadAll(answer.Body)
				answer.Body.Close()
			}
			// The system says itself what happened to a connection.
			if err == nil || !strings.HasSuffix(err.Error(), test.want) || test.sends != "reset" && err.Error() != test.want || notSent(err) {
				t.Errorf("%v, want %s", err, test.want)
			}
		})
	}
}

func TestACanceledRequestEnds(t *testing.T) {
	t.Parallel()

	arrived := make(chan struct{})
	gone := make(chan struct{})
	service := standin.Start(t, standin.Host, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(arrived)
		<-r.Context().Done()
		close(gone)
	}))
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		<-arrived
		cancel()
	}()
	if answer, err := service.Client().Post(ctx, url, header(), []byte("body")); err == nil {
		answer.Body.Close()
		t.Fatal("an answer")
	} else if notSent(err) || !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	<-gone
}

func TestTheLimitsOfTheClient(t *testing.T) {
	t.Parallel()

	connect, handshake, silence, first, headerBytes := vendorclient.Limits(vendorclient.NewStandIn(nil, nil))
	if connect != 10*time.Second || handshake != connect || silence != 5*time.Minute || first != 10*time.Minute || headerBytes != 64<<10 {
		t.Fatalf("connect %v, handshake %v, silence %v, first answer %v, headers %d", connect, handshake, silence, first, headerBytes)
	}
}

// A vendor address that accepts a connection and then says nothing gets no
// request, and costs no connection that stays. net/http does not end one that
// it is making when the request has ended, so the test waits for the end of
// each of them.
func TestAVendorThatDoesNotFinishTheHandshake(t *testing.T) {
	t.Parallel()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const requests = 20
	ended := make(chan struct{}, requests)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, connection)
				connection.Close()
				ended <- struct{}{}
			}()
		}
	}()
	client := vendorclient.NewStandIn(nil, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	})
	vendorclient.SetLimits(client, 50*time.Millisecond, time.Hour)
	var wait sync.WaitGroup
	for range requests {
		wait.Go(func() {
			answer, err := client.Post(t.Context(), url, header(), []byte("body"))
			if err == nil {
				answer.Body.Close()
				t.Error("an answer")
			} else if !notSent(err) {
				t.Errorf("%v", err)
			}
		})
	}
	wait.Wait()
	for i := range requests {
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			t.Fatalf("%d of %d connections stay open", requests-i, requests)
		}
	}
}

// The same for an address that never accepts: the limit reaches the dial
// although net/http hides the end of the request from it.
func TestAnAddressThatDoesNotAnswer(t *testing.T) {
	t.Parallel()

	ended := make(chan error, 1)
	client := vendorclient.NewStandIn(nil, func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		ended <- ctx.Err()
		return nil, ctx.Err()
	})
	vendorclient.SetLimits(client, 50*time.Millisecond, time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if answer, err := client.Post(ctx, url, header(), nil); err == nil {
		answer.Body.Close()
		t.Fatal("an answer")
	} else if !notSent(err) {
		t.Errorf("%v", err)
	}
	if answer, err := client.Post(t.Context(), url, header(), nil); err == nil {
		answer.Body.Close()
		t.Fatal("an answer")
	} else if !notSent(err) {
		t.Errorf("%v", err)
	}
	select {
	case err := <-ended:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("the dial ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the dial goes on")
	}
}

func TestTheConnectLimitDoesNotCutAnAnswer(t *testing.T) {
	t.Parallel()

	service := standin.Start(t, standin.Host, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(1200 * time.Millisecond)
		_, _ = io.WriteString(w, "late")
	}))
	client := service.Client()
	vendorclient.SetLimits(client, time.Second, time.Hour)
	answer, err := client.Post(t.Context(), url, header(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	if text, err := io.ReadAll(answer.Body); err != nil || string(text) != "late" {
		t.Fatalf("%q, %v", text, err)
	}
}

// Go hands over nearly every answer whose first byte comes with the cancel.
func TestThereIsNoAnswerOnceCanceled(t *testing.T) {
	t.Parallel()

	client := standin.Start(t, standin.Host, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "whole")
	})).Client()
	cutOff := errors.New("cut off")
	for range 50 {
		ctx, cancel := context.WithCancelCause(t.Context())
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotFirstResponseByte: func() { cancel(cutOff) },
		})
		answer, err := client.Post(ctx, url, header(), nil)
		if err == nil {
			answer.Body.Close()
			t.Fatal("an answer")
		}
		if notSent(err) || !errors.Is(err, cutOff) {
			t.Fatalf("%v", err)
		}
	}
}

func TestABodyThatEndsAfterTheCancelNeverLooksWhole(t *testing.T) {
	t.Parallel()

	cutOff := errors.New("cut off")
	for name, body := range map[string]io.Reader{
		"the end comes alone":          strings.NewReader("piece"),
		"the end comes with the piece": iotest.DataErrReader(strings.NewReader("piece")),
	} {
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(cutOff)
		text, err := io.ReadAll(vendorclient.AnswerBody(ctx, io.NopCloser(body)))
		if string(text) != "piece" || !errors.Is(err, cutOff) {
			t.Errorf("%s: %q, %v", name, text, err)
		}
	}
	if text, err := io.ReadAll(vendorclient.AnswerBody(t.Context(), io.NopCloser(strings.NewReader("whole")))); string(text) != "whole" || err != nil {
		t.Errorf("without a cancel: %q, %v", text, err)
	}
}

// The same over a connection. The stand-in ends its answer in order when the
// client hangs up, but only a busy machine lets that end reach the client.
func TestAnAnswerThatIsCutOffNeverLooksWhole(t *testing.T) {
	t.Parallel()

	client := standin.Start(t, standin.Host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "piece")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})).Client()
	cutOff := errors.New("cut off")
	for range 100 {
		ctx, cancel := context.WithCancelCause(t.Context())
		answer, err := client.Post(ctx, url, header(), nil)
		if err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(time.Millisecond, func() { cancel(cutOff) })
		if text, err := io.ReadAll(answer.Body); string(text) != "piece" || !errors.Is(err, cutOff) {
			t.Fatalf("%q, %v", text, err)
		}
		answer.Body.Close()
	}
}

func TestSilenceEndsAnAnswer(t *testing.T) {
	t.Parallel()

	service := standin.Start(t, standin.Host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 6 {
			_, _ = io.WriteString(w, "piece\n")
			_ = http.NewResponseController(w).Flush()
			time.Sleep(200 * time.Millisecond)
		}
		<-r.Context().Done()
	}))
	client := service.Client()
	vendorclient.SetLimits(client, time.Hour, time.Second)
	answer, err := client.Post(t.Context(), url, header(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	// The pieces together take longer than the limit, and each of them is in
	// time. A reader that takes its time does not count as silence.
	pieces := 0
	lines := bufio.NewScanner(answer.Body)
	for lines.Scan() {
		if pieces++; pieces == 1 {
			time.Sleep(1100 * time.Millisecond)
		}
	}
	if err := lines.Err(); err == nil || !strings.Contains(err.Error(), "stopped sending") || pieces != 6 {
		t.Fatalf("%d pieces, then %v", pieces, err)
	}
}

func TestTheLimitsOnTheContractPage(t *testing.T) {
	t.Parallel()

	// TestTheLimitsOfTheClient holds the code to the same values.
	const page = ".docs/system_overview/model_access_governance.md"
	testutil.ContainsAll(t, page, testutil.Read(t, page),
		"| Time to connect to the vendor, name lookup and TLS handshake included | 10 seconds |",
		"| Wait for the vendor's first answer, from when the request is sent | 10 minutes |",
		"| Silence within an answer | 5 minutes |",
		"| Headers of the vendor's answer | 64 KiB |",
	)
}

// Only tests may send a client elsewhere or make it trust another issuer. So
// no other file names NewStandIn or imports the stand-in, which itself is for
// tests.
func TestOnlyTestsUseAStandIn(t *testing.T) {
	t.Parallel()

	var read int
	err := filepath.WalkDir(testutil.Root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != testutil.Root && strings.HasPrefix(entry.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		relative, err := filepath.Rel(testutil.Root, path)
		if err != nil {
			return err
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		read++
		text := testutil.Read(t, path)
		if strings.Contains(text, "NewStandIn") && relative != "addons/mags/vendorclient/vendorclient.go" && relative != "addons/mags/vendorclient/standin/standin.go" {
			t.Errorf("%s names NewStandIn", relative)
		}
		if strings.Contains(text, "mags/vendorclient/standin\"") {
			t.Errorf("%s imports the stand-in of the vendor", relative)
		}
		return nil
	})
	if err != nil || read < 100 {
		t.Fatalf("read %d files: %v", read, err)
	}
	if uses := strings.Count(testutil.Read(t, "addons/mags/vendorclient/vendorclient.go"), "NewStandIn("); uses != 1 {
		t.Errorf("vendorclient.go has NewStandIn( %d times, want its declaration only", uses)
	}
}
