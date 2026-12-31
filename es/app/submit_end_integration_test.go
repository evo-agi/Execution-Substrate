package app_test

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"execution-substrate/es/admission"
)

// A caller who leaves while ES stages its mount starts no run, also when it
// sent a byte too many first, after which Go's HTTP server no longer notices
// that it leaves. One who sends that byte and stays gets the refusal. ES and
// the connection are real; Nomad is a stand-in that counts registrations.
func TestSubmitWhoseCallerIsGoneStartsNoRun(t *testing.T) {
	const files, target = 1500, "/execution/mounts/config"
	for _, test := range []struct {
		name   string
		more   string
		leaves bool
		status int
		code   string
	}{
		{name: "control: the caller waits", status: http.StatusAccepted},
		{name: "the caller leaves", leaves: true},
		{name: "the caller sends a byte and leaves", more: "\n", leaves: true},
		{name: "the caller sends a byte and waits", more: "\n", status: http.StatusInternalServerError, code: "submission_failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var registrations atomic.Int32
			stack := startResolvedPlanCustodyHermeticStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/v1/jobs" {
					t.Errorf("unexpected fake Nomad request %s %q", r.Method, r.URL.Path)
				}
				registrations.Add(1)
				_, _ = io.WriteString(w, `{"EvalID":"eval-request-end"}`)
			}))
			publishSubmitArtifactArchiveWithOptions(t, stack, buildArchiveFromScript(t, "#!/bin/sh\necho ok\n"),
				publishSubmitArtifactOptions{mountTargets: []string{target}})
			entries := make([]archiveEntry, files)
			for index := range entries {
				entries[index] = archiveEntry{Name: fmt.Sprintf("file-%04d", index), Mode: 0o644}
			}
			mount := publishAuxiliaryArtifactArchive(t, stack, buildArchiveWithEntries(t, entries), "runtime-mount")
			body := buildSubmitRequestBodyWithMounts(t, stack, []admission.RuntimeMount{{
				Source: admission.MountSource{ArtifactDigest: mount.ArtifactDigest}, TargetPath: target, ReadOnly: true,
			}})

			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", stack.es.Addr(),
				stack.fixture.clientTLSConfigForServer(t, stack.fixture.esServerName, "operator/local", false))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if _, err := fmt.Fprintf(conn, "POST /v1/executions:submit HTTP/1.1\r\nHost: es\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body); err != nil {
				t.Fatal(err)
			}
			staged := func(name string) int {
				t.Helper()
				found, err := filepath.Glob(filepath.Join(stack.rootDir, "es-stage", "run-*", "mounts", "00", "contents", name))
				if err != nil {
					t.Fatal(err)
				}
				return len(found)
			}
			for deadline := time.Now().Add(20 * time.Second); staged("file-0000") == 0; {
				if time.Now().After(deadline) {
					t.Fatal("ES did not begin to stage the mount within 20 s")
				}
				time.Sleep(time.Millisecond)
			}
			if _, err := io.WriteString(conn, test.more); err != nil {
				t.Fatal(err)
			}
			if test.leaves {
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := conn.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
					t.Fatal(err)
				}
				response, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatalf("the caller got no answer: %v", err)
				}
				var answer struct {
					Code string `json:"code"`
				}
				err = json.NewDecoder(response.Body).Decode(&answer)
				_ = response.Body.Close()
				if err != nil || response.StatusCode != test.status || answer.Code != test.code {
					t.Fatalf("answer %d %q, %v; want %d %q", response.StatusCode, answer.Code, err, test.status, test.code)
				}
			}
			// Shutdown waits for the Submit that ES is still working on.
			stack.shutdownAll(t)
			wantRegistrations := int32(0)
			if test.status == http.StatusAccepted {
				wantRegistrations = 1
			}
			if got := registrations.Load(); got != wantRegistrations {
				t.Fatalf("ES sent Nomad %d jobs, want %d", got, wantRegistrations)
			}
			if got := staged("file-*"); (got == files) != (wantRegistrations == 1) {
				t.Fatalf("ES staged %d of %d files", got, files)
			}
		})
	}
}
