package api

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/ars/contract"
	"execution-substrate/ars/index"
	"execution-substrate/ars/store"
	"execution-substrate/internal/callerauth/callerauthtest"
)

const (
	RequestRulesWriterPath      = "service/artifact-governance"
	RequestRulesReaderPath      = "service/execution"
	RequestRulesBootstrapIssuer = "bootstrap-ca"
)

type RequestRulesWrite struct {
	Digest string
	Data   []byte
}

type RequestRulesStore struct {
	rootDir       string
	blobs         map[string][]byte
	readErr       error
	readErrDigest string
	writeErr      error
	writes        []RequestRulesWrite
}

func (s *RequestRulesStore) RootDir() string {
	return s.rootDir
}

func (s *RequestRulesStore) Exists(digest string) (bool, error) {
	if err := store.ValidateDigest(digest); err != nil {
		return false, err
	}
	_, ok := s.blobs[digest]
	return ok, nil
}

func (s *RequestRulesStore) Read(digest string) ([]byte, error) {
	if s.readErr != nil && (s.readErrDigest == "" || s.readErrDigest == digest) {
		return nil, s.readErr
	}
	if err := store.ValidateDigest(digest); err != nil {
		return nil, store.InvalidDigestError{Digest: digest}
	}
	data, ok := s.blobs[digest]
	if !ok {
		return nil, store.ErrBlobNotFound
	}
	return append([]byte(nil), data...), nil
}

func (s *RequestRulesStore) Write(digest string, data []byte) (bool, error) {
	s.writes = append(s.writes, RequestRulesWrite{Digest: digest, Data: append([]byte(nil), data...)})
	if s.writeErr != nil {
		return false, s.writeErr
	}
	if err := store.ValidateDigest(digest); err != nil {
		return false, store.InvalidDigestError{Digest: digest}
	}
	if s.blobs == nil {
		s.blobs = map[string][]byte{}
	}
	_, existed := s.blobs[digest]
	s.blobs[digest] = append([]byte(nil), data...)
	return !existed, nil
}

type RequestRulesIndex struct {
	path            string
	entries         map[string]index.Entry
	lookupErr       error
	registerErr     error
	registerCreated bool
	registrations   []index.Entry
}

func (i *RequestRulesIndex) Path() string {
	return i.path
}

func (i *RequestRulesIndex) Count() int {
	return len(i.entries)
}

func (i *RequestRulesIndex) Lookup(artifactDigest string) (index.Entry, bool, error) {
	if err := store.ValidateDigest(artifactDigest); err != nil {
		return index.Entry{}, false, err
	}
	if i.lookupErr != nil {
		return index.Entry{}, false, i.lookupErr
	}
	entry, found := i.entries[artifactDigest]
	return entry, found, nil
}

func (i *RequestRulesIndex) Register(entry index.Entry) (bool, error) {
	i.registrations = append(i.registrations, entry)
	if i.registerErr != nil {
		return false, i.registerErr
	}
	return i.registerCreated, nil
}

type RequestRulesFailingBody struct {
	err error
}

func (b RequestRulesFailingBody) Read([]byte) (int, error) {
	return 0, b.err
}

func (b RequestRulesFailingBody) Close() error {
	return nil
}

type RequestRulesArtifactFixture struct {
	Store            *RequestRulesStore
	Index            *RequestRulesIndex
	ArtifactDigest   string
	DiscoveryDigest  string
	DescriptorDigest string
	EvidenceDigest   string
	PayloadDigest    string
	ManifestDigest   string
	Discovery        map[string]any
	Descriptor       map[string]any
}

func RequestRulesState(t *testing.T, path string) *tls.ConnectionState {
	t.Helper()
	certificate := callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID(path))
	return callerauthtest.State(certificate)
}

func RequestRulesDo(handler http.Handler, method string, target string, body []byte, state *tls.ConnectionState) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request := httptest.NewRequest(method, target, reader)
	if body != nil {
		request.ContentLength = int64(len(body))
	}
	request.TLS = state
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func newRequestRulesHandler(blobStore *RequestRulesStore, artifactIndex *RequestRulesIndex, prefixes []string) http.Handler {
	return NewServer(blobStore, artifactIndex, prefixes, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
}

func RequestRulesQuote(t *testing.T, value string) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func RequestRulesArtifactErrorBody(t *testing.T, errorText string, artifactDigest string, digest string) string {
	t.Helper()
	quotedError := RequestRulesQuote(t, errorText)
	quotedArtifact := RequestRulesQuote(t, artifactDigest)
	if digest == "" {
		return fmt.Sprintf("{\"error\":%s,\"artifact_digest\":%s}\n", quotedError, quotedArtifact)
	}
	quotedDigest := RequestRulesQuote(t, digest)
	return fmt.Sprintf("{\"error\":%s,\"artifact_digest\":%s,\"digest\":%s}\n", quotedError, quotedArtifact, quotedDigest)
}

func RequestRulesBlobErrorBody(t *testing.T, errorText string, digest string) string {
	t.Helper()
	quotedError := RequestRulesQuote(t, errorText)
	quotedDigest := RequestRulesQuote(t, digest)
	return fmt.Sprintf("{\"error\":%s,\"digest\":%s}\n", quotedError, quotedDigest)
}

func RequestRulesRegisterResponseBody(t *testing.T, created bool, artifactDigest string, discoveryDigest string, descriptorDigest string) string {
	t.Helper()
	quotedArtifact := RequestRulesQuote(t, artifactDigest)
	quotedDiscovery := RequestRulesQuote(t, discoveryDigest)
	quotedDescriptor := RequestRulesQuote(t, descriptorDigest)
	return fmt.Sprintf(
		"{\"registered\":true,\"created\":%t,\"artifact_digest\":%s,\"discovery_digest\":%s,\"descriptor_digest\":%s}\n",
		created, quotedArtifact, quotedDiscovery, quotedDescriptor)
}

func RequestRulesEncodedDigest(digest string) string {
	return strings.ReplaceAll(digest, ":", "%3A")
}

func RequestRulesMarshal(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func newRequestRulesArtifactFixture(t *testing.T) *RequestRulesArtifactFixture {
	t.Helper()
	dir := t.TempDir()
	evidence := []byte(`{"claims":{}}`)
	payload := []byte("payload bytes")
	manifest := []byte(`{"schema_version":"v1","name":"manifest"}`)
	artifactDigest := store.DigestBytes([]byte("request rules artifact identity"))
	intentDigest := store.DigestBytes([]byte("request rules intent"))
	evidenceDigest := store.DigestBytes(evidence)
	payloadDigest := store.DigestBytes(payload)
	manifestDigest := store.DigestBytes(manifest)
	discovery := map[string]any{
		"schema_version": "v1",
		"artifact": map[string]any{
			"artifact_digest": artifactDigest,
			"artifact_type":   "static-script",
			"intent_digest":   intentDigest,
		},
		"evidence": map[string]any{"digest": evidenceDigest, "media_type": "application/json"},
		"payload":  map[string]any{"digest": payloadDigest, "media_type": "application/octet-stream"},
	}
	descriptor := map[string]any{
		"schema_version": "v1",
		"artifact": map[string]any{
			"artifact_digest": artifactDigest,
			"artifact_type":   "static-script",
			"intent_digest":   intentDigest,
		},
		"package": map[string]any{
			"evidence": map[string]any{"digest": evidenceDigest, "media_type": "application/json"},
			"payload":  map[string]any{"digest": payloadDigest, "media_type": "application/octet-stream"},
			"supporting": []any{
				map[string]any{"name": "manifest", "digest": manifestDigest, "media_type": "application/json"},
			},
		},
	}
	fixture := &RequestRulesArtifactFixture{
		Store: &RequestRulesStore{
			rootDir: filepath.Join(dir, "blobs"),
			blobs: map[string][]byte{
				evidenceDigest: append([]byte(nil), evidence...),
				payloadDigest:  append([]byte(nil), payload...),
				manifestDigest: append([]byte(nil), manifest...),
			},
		},
		Index: &RequestRulesIndex{
			path:            filepath.Join(dir, "index.json"),
			entries:         map[string]index.Entry{},
			registerCreated: true,
		},
		ArtifactDigest: artifactDigest,
		EvidenceDigest: evidenceDigest,
		PayloadDigest:  payloadDigest,
		ManifestDigest: manifestDigest,
		Discovery:      discovery,
		Descriptor:     descriptor,
	}
	fixture.RequestRulesStoreDiscovery(t)
	fixture.RequestRulesStoreDescriptor(t)
	fixture.Index.entries[artifactDigest] = index.Entry{
		ArtifactDigest:   artifactDigest,
		DiscoveryDigest:  fixture.DiscoveryDigest,
		DescriptorDigest: fixture.DescriptorDigest,
		CreatedAt:        "2026-12-24T00:00:00Z",
	}
	return fixture
}

func (f *RequestRulesArtifactFixture) RequestRulesStoreDiscovery(t *testing.T) {
	t.Helper()
	data := RequestRulesMarshal(t, f.Discovery)
	f.DiscoveryDigest = store.DigestBytes(data)
	f.Store.blobs[f.DiscoveryDigest] = data
	if entry, ok := f.Index.entries[f.ArtifactDigest]; ok {
		entry.DiscoveryDigest = f.DiscoveryDigest
		f.Index.entries[f.ArtifactDigest] = entry
	}
}

func (f *RequestRulesArtifactFixture) RequestRulesStoreDescriptor(t *testing.T) {
	t.Helper()
	data := RequestRulesMarshal(t, f.Descriptor)
	f.DescriptorDigest = store.DigestBytes(data)
	f.Store.blobs[f.DescriptorDigest] = data
	if entry, ok := f.Index.entries[f.ArtifactDigest]; ok {
		entry.DescriptorDigest = f.DescriptorDigest
		f.Index.entries[f.ArtifactDigest] = entry
	}
}

func (f *RequestRulesArtifactFixture) RequestRulesRegisterRequest(t *testing.T, includeDescriptor bool) []byte {
	t.Helper()
	request := contract.RegisterArtifactRequest{DiscoveryDigest: f.DiscoveryDigest}
	if includeDescriptor {
		request.DescriptorDigest = f.DescriptorDigest
	}
	return RequestRulesMarshal(t, request)
}

func TestRequestRulesRoutesAndMethods(t *testing.T) {
	fixture := newRequestRulesArtifactFixture(t)
	handler := NewServer(fixture.Store, fixture.Index, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
	reader := RequestRulesState(t, RequestRulesReaderPath)
	writer := RequestRulesState(t, RequestRulesWriterPath)
	blobDigest := store.DigestBytes([]byte("route blob"))
	fixture.Store.blobs[blobDigest] = []byte("route blob")
	artifactBase := "/v1/artifacts/" + fixture.ArtifactDigest
	escapedSlashBody := RequestRulesBlobErrorBody(t, "invalid digest", "a/b")
	rows := []struct {
		name       string
		method     string
		target     string
		body       []byte
		state      *tls.ConnectionState
		wantStatus int
		wantBody   string
		wantAllow  string
	}{
		{"health prefix", http.MethodGet, "/health/x", nil, nil, http.StatusNotFound, "404 page not found\n", ""},
		{"health suffix", http.MethodGet, "/healthz", nil, nil, http.StatusNotFound, "404 page not found\n", ""},
		{"unknown root", http.MethodGet, "/", nil, nil, http.StatusNotFound, "404 page not found\n", ""},
		{"register prefix", http.MethodPost, "/v1/artifacts:register/x", []byte("{}"), writer, http.StatusNotFound, "404 page not found\n", ""},
		{"register method", http.MethodGet, "/v1/artifacts:register", nil, nil, http.StatusMethodNotAllowed, "", "POST"},
		{"blob multi segment", http.MethodGet, "/v1/blobs/a/b", nil, reader, http.StatusNotFound, "404 page not found\n", ""},
		{"blob multi segment head", http.MethodHead, "/v1/blobs/a/b", nil, reader, http.StatusNotFound, "404 page not found\n", ""},
		{"bytes multi segment", http.MethodGet, "/v1/blobs/a/b:bytes", nil, reader, http.StatusNotFound, "404 page not found\n", ""},
		{"bare blob get", http.MethodGet, "/v1/blobs/" + blobDigest, nil, reader, http.StatusMethodNotAllowed, "", "HEAD, PUT"},
		{"bare blob post", http.MethodPost, "/v1/blobs/" + blobDigest, nil, reader, http.StatusMethodNotAllowed, "", "HEAD, PUT"},
		{"bytes head", http.MethodHead, "/v1/blobs/" + blobDigest + ":bytes", nil, reader, http.StatusMethodNotAllowed, "", "GET"},
		{"artifact head", http.MethodHead, "/v1/artifacts/" + fixture.ArtifactDigest + "/discovery", nil, reader, http.StatusMethodNotAllowed, "", "GET"},
		{"artifact post", http.MethodPost, "/v1/artifacts/" + fixture.ArtifactDigest + "/discovery", nil, reader, http.StatusMethodNotAllowed, "", "GET"},
		{"unknown artifact kind", http.MethodGet, artifactBase + "/provenance", nil, nil, http.StatusNotFound, "404 page not found\n", ""},
		{"artifact extra segment", http.MethodGet, artifactBase + "/discovery/extra", nil, reader, http.StatusNotFound, "404 page not found\n", ""},
		{"escaped slash digest", http.MethodGet, "/v1/blobs/a%2Fb:bytes", nil, reader, http.StatusBadRequest, escapedSlashBody, ""},
		{"encoded colon head", http.MethodHead, "/v1/blobs/" + RequestRulesEncodedDigest(blobDigest), nil, reader, http.StatusOK, "", ""},
	}
	for _, row := range rows {
		recorder := RequestRulesDo(handler, row.method, row.target, row.body, row.state)
		t.Logf("%s: %d %q allow %q", row.name, recorder.Code, recorder.Body.String(), recorder.Header().Get("Allow"))
		if row.wantStatus == http.StatusOK {
			if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Digest") != blobDigest {
				t.Fatalf("%s: answered %d with Content-Digest %q, want 200 and %s", row.name, recorder.Code, recorder.Header().Get("Content-Digest"), blobDigest)
			}
			continue
		}
		if recorder.Code != row.wantStatus || recorder.Body.String() != row.wantBody {
			t.Fatalf("%s: answered %d %q, want %d %q", row.name, recorder.Code, recorder.Body.String(), row.wantStatus, row.wantBody)
		}
		if row.wantAllow != "" && recorder.Header().Get("Allow") != row.wantAllow {
			t.Fatalf("%s: Allow header %q, want %q", row.name, recorder.Header().Get("Allow"), row.wantAllow)
		}
	}
}

func TestRequestRulesAllowlistSliceIsCopied(t *testing.T) {
	blobStore := &RequestRulesStore{rootDir: t.TempDir(), blobs: map[string][]byte{}}
	artifactIndex := &RequestRulesIndex{path: filepath.Join(t.TempDir(), "index.json"), entries: map[string]index.Entry{}}
	prefixes := []string{RequestRulesReaderPath}
	server := NewServer(blobStore, artifactIndex, prefixes, RequestRulesBootstrapIssuer, func() bool { return true })
	prefixes[0] = "operator/local"
	handler := server.Handler()
	reader := RequestRulesState(t, RequestRulesReaderPath)
	missing := store.DigestBytes(nil)
	allowed := RequestRulesDo(handler, http.MethodGet, "/v1/blobs/"+RequestRulesEncodedDigest(missing)+":bytes", nil, reader)
	wantAllowed := RequestRulesBlobErrorBody(t, "blob not found", missing)
	if allowed.Code != http.StatusNotFound || allowed.Body.String() != wantAllowed {
		t.Fatalf("original caller after slice change: %d %q, want 404 %q", allowed.Code, allowed.Body.String(), wantAllowed)
	}
	other := RequestRulesState(t, "operator/local")
	refused := RequestRulesDo(handler, http.MethodGet, "/v1/blobs/"+missing+":bytes", nil, other)
	t.Logf("unauthorized caller: %d %q", refused.Code, refused.Body.String())
	if refused.Code != http.StatusForbidden || refused.Body.String() != "Caller not authorized for this operation" {
		t.Fatalf("new caller after slice change: %d %q, want 403", refused.Code, refused.Body.String())
	}
}

func TestRequestRulesHealthReadinessAndSyncFailure(t *testing.T) {
	validDir := func(t *testing.T) string {
		t.Helper()
		return t.TempDir()
	}
	regularFile := func(t *testing.T) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	missingPath := func(t *testing.T) string {
		t.Helper()
		return filepath.Join(t.TempDir(), "missing")
	}
	trueFunc := func() bool { return true }
	falseFunc := func() bool { return false }
	var nilFunc func() bool
	stopped := store.EarlierSyncFailedError{Err: errors.New("synthetic sync failure")}
	interrupted := store.EarlierSyncInterruptedError{Path: "/storage/sha256"}
	wrappedInterrupted := fmt.Errorf("wrapped: %w", interrupted)
	rows := []struct {
		name              string
		rootDir           func(*testing.T) string
		indexPath         func(*testing.T) string
		isStarted         func() bool
		syncFailure       func() error
		wantStatus        string
		wantReady         bool
		wantStorageDep    string
		wantIndexDep      string
		wantStorageReady  string
		wantIndexReady    string
		wantServerStarted string
	}{
		{
			name: "healthy", rootDir: validDir, indexPath: regularFile, isStarted: trueFunc,
			syncFailure: func() error { return nil }, wantStatus: "healthy", wantReady: true,
			wantStorageDep: "healthy", wantIndexDep: "healthy", wantStorageReady: "ready", wantIndexReady: "ready", wantServerStarted: "ready",
		},
		{
			name: "not started", rootDir: validDir, indexPath: regularFile, isStarted: falseFunc,
			syncFailure: func() error { return nil }, wantStatus: "unhealthy", wantReady: false,
			wantStorageDep: "healthy", wantIndexDep: "healthy", wantStorageReady: "ready", wantIndexReady: "ready", wantServerStarted: "missing",
		},
		{
			name: "nil start check", rootDir: validDir, indexPath: regularFile, isStarted: nilFunc,
			syncFailure: func() error { return nil }, wantStatus: "unhealthy", wantReady: false,
			wantStorageDep: "healthy", wantIndexDep: "healthy", wantStorageReady: "ready", wantIndexReady: "ready", wantServerStarted: "missing",
		},
		{
			name: "storage is a file", rootDir: regularFile, indexPath: regularFile, isStarted: trueFunc,
			syncFailure: func() error { return nil }, wantStatus: "unhealthy", wantReady: false,
			wantStorageDep: "unhealthy", wantIndexDep: "healthy", wantStorageReady: "missing", wantIndexReady: "ready", wantServerStarted: "ready",
		},
		{
			name: "index is a directory", rootDir: validDir, indexPath: validDir, isStarted: trueFunc,
			syncFailure: func() error { return nil }, wantStatus: "unhealthy", wantReady: false,
			wantStorageDep: "healthy", wantIndexDep: "unhealthy", wantStorageReady: "ready", wantIndexReady: "missing", wantServerStarted: "ready",
		},
		{
			name: "index missing", rootDir: validDir, indexPath: missingPath, isStarted: trueFunc,
			syncFailure: func() error { return nil }, wantStatus: "unhealthy", wantReady: false,
			wantStorageDep: "healthy", wantIndexDep: "unhealthy", wantStorageReady: "ready", wantIndexReady: "missing", wantServerStarted: "ready",
		},
		{
			name: "failed sync", rootDir: validDir, indexPath: regularFile, isStarted: trueFunc,
			syncFailure: func() error { return stopped }, wantStatus: "unhealthy", wantReady: false,
			wantStorageDep: "unhealthy", wantIndexDep: "unhealthy", wantStorageReady: "stopped", wantIndexReady: "stopped", wantServerStarted: "ready",
		},
		{
			name: "interrupted sync", rootDir: validDir, indexPath: regularFile, isStarted: trueFunc,
			syncFailure: func() error { return interrupted }, wantStatus: "unhealthy", wantReady: false,
			wantStorageDep: "unhealthy", wantIndexDep: "unhealthy", wantStorageReady: "interrupted", wantIndexReady: "interrupted", wantServerStarted: "ready",
		},
		{
			name: "wrapped interrupted sync", rootDir: validDir, indexPath: regularFile, isStarted: trueFunc,
			syncFailure: func() error { return wrappedInterrupted }, wantStatus: "unhealthy", wantReady: false,
			wantStorageDep: "unhealthy", wantIndexDep: "unhealthy", wantStorageReady: "interrupted", wantIndexReady: "interrupted", wantServerStarted: "ready",
		},
		{
			name: "failed sync with index missing", rootDir: validDir, indexPath: missingPath, isStarted: trueFunc,
			syncFailure: func() error { return stopped }, wantStatus: "unhealthy", wantReady: false,
			wantStorageDep: "unhealthy", wantIndexDep: "unhealthy", wantStorageReady: "stopped", wantIndexReady: "missing", wantServerStarted: "ready",
		},
	}
	for _, row := range rows {
		blobStore := &RequestRulesStore{rootDir: row.rootDir(t)}
		artifactIndex := &RequestRulesIndex{path: row.indexPath(t)}
		server := NewServer(blobStore, artifactIndex, nil, RequestRulesBootstrapIssuer, row.isStarted)
		server.syncFailure = row.syncFailure
		got := healthOf(t, server)
		want := contract.HealthResponse{
			Status:  row.wantStatus,
			Ready:   row.wantReady,
			Service: serviceName,
			AdditionalProperties: contract.HealthAdditionalProperties{
				Dependencies: contract.HealthDependencies{Storage: row.wantStorageDep, Index: row.wantIndexDep},
				Readiness:    contract.HealthReadiness{Storage: row.wantStorageReady, Index: row.wantIndexReady, ServerStarted: row.wantServerStarted},
			},
		}
		if got != want {
			t.Fatalf("%s: health = %+v, want %+v", row.name, got, want)
		}
	}
	blobStore := &RequestRulesStore{rootDir: validDir(t)}
	artifactIndex := &RequestRulesIndex{path: regularFile(t)}
	healthyServer := NewServer(blobStore, artifactIndex, nil, RequestRulesBootstrapIssuer, trueFunc)
	healthyServer.syncFailure = func() error { return nil }
	healthyRecorder := RequestRulesDo(healthyServer.Handler(), http.MethodGet, "/health", nil, nil)
	healthyBody := "{\"status\":\"healthy\",\"ready\":true,\"service\":\"artifact-registry\"," +
		"\"additional_properties\":{\"dependencies\":{\"storage\":\"healthy\",\"index\":\"healthy\"}," +
		"\"readiness\":{\"storage\":\"ready\",\"index\":\"ready\",\"server_started\":\"ready\"}}}\n"
	if healthyRecorder.Code != http.StatusOK || healthyRecorder.Body.String() != healthyBody {
		t.Fatalf("healthy health body: %d %q, want 200 %q", healthyRecorder.Code, healthyRecorder.Body.String(), healthyBody)
	}
	notStarted := NewServer(&RequestRulesStore{rootDir: validDir(t)}, &RequestRulesIndex{path: regularFile(t)}, nil, RequestRulesBootstrapIssuer, falseFunc)
	notStarted.syncFailure = func() error { return nil }
	notStartedRecorder := RequestRulesDo(notStarted.Handler(), http.MethodGet, "/health", nil, nil)
	notStartedBody := "{\"status\":\"unhealthy\",\"ready\":false,\"service\":\"artifact-registry\"," +
		"\"additional_properties\":{\"dependencies\":{\"storage\":\"healthy\",\"index\":\"healthy\"}," +
		"\"readiness\":{\"storage\":\"ready\",\"index\":\"ready\",\"server_started\":\"missing\"}}}\n"
	if notStartedRecorder.Code != http.StatusOK || notStartedRecorder.Body.String() != notStartedBody {
		t.Fatalf("not-started health body: %d %q, want 200 %q", notStartedRecorder.Code, notStartedRecorder.Body.String(), notStartedBody)
	}
}

func TestRequestRulesBlobHeadReadAndUploadErrors(t *testing.T) {
	dir := t.TempDir()
	digest := store.DigestBytes([]byte("blob body"))
	jsonDigest := store.DigestBytes([]byte(`{"value":"json"}`))
	blobStore := &RequestRulesStore{
		rootDir: dir,
		blobs: map[string][]byte{
			digest:     []byte("blob body"),
			jsonDigest: []byte(`{"value":"json"}`),
		},
	}
	artifactIndex := &RequestRulesIndex{path: filepath.Join(dir, "index.json")}
	handler := NewServer(blobStore, artifactIndex, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
	reader := RequestRulesState(t, RequestRulesReaderPath)
	writer := RequestRulesState(t, RequestRulesWriterPath)
	missingDigest := store.DigestBytes([]byte("missing blob"))
	missing := RequestRulesDo(handler, http.MethodHead, "/v1/blobs/"+missingDigest, nil, reader)
	t.Logf("missing HEAD blob: %d %q", missing.Code, missing.Body.String())
	if missing.Code != http.StatusNotFound || missing.Body.Len() != 0 {
		t.Fatalf("HEAD missing blob = %d %q, want 404 with empty body", missing.Code, missing.Body.String())
	}
	failingErr := errors.New("read /host/secret/blobs: disk failure")
	blobStore.readErr = failingErr
	blobStore.readErrDigest = digest
	failedHead := RequestRulesDo(handler, http.MethodHead, "/v1/blobs/"+digest, nil, reader)
	t.Logf("generic HEAD error: %d %q", failedHead.Code, failedHead.Body.String())
	if failedHead.Code != http.StatusInternalServerError || failedHead.Body.Len() != 0 {
		t.Fatalf("HEAD generic read error = %d %q, want 500 with empty body", failedHead.Code, failedHead.Body.String())
	}
	failedBytes := RequestRulesDo(handler, http.MethodGet, "/v1/blobs/"+digest+":bytes", nil, reader)
	wantFailedBytes := RequestRulesBlobErrorBody(t, "internal server error", digest)
	t.Logf("generic bytes error: %d %q", failedBytes.Code, failedBytes.Body.String())
	if failedBytes.Code != http.StatusInternalServerError || failedBytes.Body.String() != wantFailedBytes {
		t.Fatalf("generic :bytes error = %d %q, want 500 %q", failedBytes.Code, failedBytes.Body.String(), wantFailedBytes)
	}
	blobStore.readErr = nil
	encodedHead := RequestRulesDo(handler, http.MethodHead, "/v1/blobs/"+RequestRulesEncodedDigest(digest), nil, reader)
	if encodedHead.Code != http.StatusOK || encodedHead.Header().Get("Content-Digest") != digest || encodedHead.Body.Len() != 0 {
		t.Fatalf("encoded HEAD = %d header %q body %q, want 200 %s", encodedHead.Code, encodedHead.Header().Get("Content-Digest"), encodedHead.Body.String(), digest)
	}
	jsonRead := RequestRulesDo(handler, http.MethodGet, "/v1/blobs/"+jsonDigest+":json", nil, reader)
	if jsonRead.Code != http.StatusOK || jsonRead.Header().Get("Content-Type") != "application/json" {
		t.Fatalf(":json read = %d content type %q, want 200 application/json", jsonRead.Code, jsonRead.Header().Get("Content-Type"))
	}
	if jsonRead.Header().Get("Content-Digest") != jsonDigest || jsonRead.Body.String() != `{"value":"json"}` {
		t.Fatalf(":json body = %q digest %q, want stored JSON and %s", jsonRead.Body.String(), jsonRead.Header().Get("Content-Digest"), jsonDigest)
	}
	escapedSlash := RequestRulesDo(handler, http.MethodGet, "/v1/blobs/a%2Fb:bytes", nil, reader)
	wantEscapedSlash := RequestRulesBlobErrorBody(t, "invalid digest", "a/b")
	t.Logf("escaped slash: %d %q", escapedSlash.Code, escapedSlash.Body.String())
	if escapedSlash.Code != http.StatusBadRequest || escapedSlash.Body.String() != wantEscapedSlash {
		t.Fatalf("escaped slash = %d %q, want 400 %q", escapedSlash.Code, escapedSlash.Body.String(), wantEscapedSlash)
	}

	uploadDigest := store.DigestBytes([]byte("upload body"))
	uploadStore := &RequestRulesStore{rootDir: dir}
	uploadIndex := &RequestRulesIndex{path: filepath.Join(dir, "index.json")}
	uploadHandler := newRequestRulesHandler(uploadStore, uploadIndex, nil)
	bodyErr := errors.New("read /host/secret/request: broken body")
	request := httptest.NewRequest(http.MethodPut, "/v1/blobs/"+uploadDigest, nil)
	request.Body = RequestRulesFailingBody{err: bodyErr}
	request.ContentLength = -1
	request.TLS = writer
	recorder := httptest.NewRecorder()
	uploadHandler.ServeHTTP(recorder, request)
	wantUploadBody := RequestRulesBlobErrorBody(t, "internal server error", uploadDigest)
	t.Logf("upload body error: %d %q", recorder.Code, recorder.Body.String())
	if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != wantUploadBody || len(uploadStore.writes) != 0 {
		t.Fatalf("upload body error = %d %q writes %d, want 500 %q and no write", recorder.Code, recorder.Body.String(), len(uploadStore.writes), wantUploadBody)
	}
	corruptDigest := store.DigestBytes([]byte("corrupt upload"))
	corruptStore := &RequestRulesStore{
		rootDir:  dir,
		writeErr: store.BlobCorruptError{Digest: corruptDigest, Actual: store.DigestBytes([]byte("other"))},
	}
	corruptIndex := &RequestRulesIndex{path: filepath.Join(dir, "index.json")}
	corruptHandler := newRequestRulesHandler(corruptStore, corruptIndex, nil)
	corruptRecorder := RequestRulesDo(corruptHandler, http.MethodPut, "/v1/blobs/"+corruptDigest, []byte("upload"), writer)
	wantCorrupt := RequestRulesBlobErrorBody(t, "stored blob digest mismatch", corruptDigest)
	t.Logf("upload corrupt error: %d %q", corruptRecorder.Code, corruptRecorder.Body.String())
	if corruptRecorder.Code != http.StatusInternalServerError || corruptRecorder.Body.String() != wantCorrupt {
		t.Fatalf("upload corrupt error = %d %q, want 500 %q", corruptRecorder.Code, corruptRecorder.Body.String(), wantCorrupt)
	}
	genericDigest := store.DigestBytes([]byte("generic upload"))
	genericStore := &RequestRulesStore{rootDir: dir, writeErr: errors.New("write /host/secret/blobs: disk failure")}
	genericIndex := &RequestRulesIndex{path: filepath.Join(dir, "index.json")}
	genericHandler := newRequestRulesHandler(genericStore, genericIndex, nil)
	genericRecorder := RequestRulesDo(genericHandler, http.MethodPut, "/v1/blobs/"+genericDigest, []byte("upload"), writer)
	wantGeneric := RequestRulesBlobErrorBody(t, "internal server error", genericDigest)
	t.Logf("upload generic error: %d %q", genericRecorder.Code, genericRecorder.Body.String())
	if genericRecorder.Code != http.StatusInternalServerError || genericRecorder.Body.String() != wantGeneric {
		t.Fatalf("upload generic error = %d %q, want 500 %q", genericRecorder.Code, genericRecorder.Body.String(), wantGeneric)
	}
	if strings.Contains(genericRecorder.Body.String(), "/host/secret") {
		t.Fatalf("upload error leaks a host path: %q", genericRecorder.Body.String())
	}
	encodedUploadDigest := store.DigestBytes([]byte("encoded upload"))
	encodedStore := &RequestRulesStore{rootDir: dir}
	encodedIndex := &RequestRulesIndex{path: filepath.Join(dir, "index.json")}
	encodedHandler := newRequestRulesHandler(encodedStore, encodedIndex, nil)
	encodedUpload := RequestRulesDo(encodedHandler, http.MethodPut, "/v1/blobs/"+RequestRulesEncodedDigest(encodedUploadDigest), []byte("encoded upload"), writer)
	if encodedUpload.Code != http.StatusCreated || encodedUpload.Header().Get("Content-Digest") != encodedUploadDigest {
		t.Fatalf("encoded upload = %d header %q, want 201 %s", encodedUpload.Code, encodedUpload.Header().Get("Content-Digest"), encodedUploadDigest)
	}
	if len(encodedStore.writes) != 1 || encodedStore.writes[0].Digest != encodedUploadDigest {
		t.Fatalf("encoded upload writes = %+v, want digest %s", encodedStore.writes, encodedUploadDigest)
	}
}

func TestRequestRulesArtifactReadRefusalsAndErrors(t *testing.T) {
	reader := RequestRulesState(t, RequestRulesReaderPath)
	t.Run("RequestRules missing descriptor", func(t *testing.T) {
		fixture := newRequestRulesArtifactFixture(t)
		entry := fixture.Index.entries[fixture.ArtifactDigest]
		entry.DescriptorDigest = ""
		fixture.Index.entries[fixture.ArtifactDigest] = entry
		handler := NewServer(fixture.Store, fixture.Index, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
		recorder := RequestRulesDo(handler, http.MethodGet, "/v1/artifacts/"+fixture.ArtifactDigest+"/descriptor", nil, reader)
		want := RequestRulesArtifactErrorBody(t, "artifact data not registered", fixture.ArtifactDigest, "")
		t.Logf("missing descriptor: %d %s", recorder.Code, recorder.Body.String())
		if recorder.Code != http.StatusNotFound || recorder.Body.String() != want {
			t.Fatalf("missing descriptor = %d %q, want 404 %q", recorder.Code, recorder.Body.String(), want)
		}
	})
	t.Run("RequestRules descriptor without manifest", func(t *testing.T) {
		fixture := newRequestRulesArtifactFixture(t)
		pkg := fixture.Descriptor["package"].(map[string]any)
		pkg["supporting"] = []any{}
		fixture.RequestRulesStoreDescriptor(t)
		handler := NewServer(fixture.Store, fixture.Index, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
		recorder := RequestRulesDo(handler, http.MethodGet, "/v1/artifacts/"+fixture.ArtifactDigest+"/manifest", nil, reader)
		want := RequestRulesArtifactErrorBody(t, "artifact data not registered", fixture.ArtifactDigest, "")
		t.Logf("descriptor without manifest: %d %s", recorder.Code, recorder.Body.String())
		if recorder.Code != http.StatusNotFound || recorder.Body.String() != want {
			t.Fatalf("descriptor without manifest = %d %q, want 404 %q", recorder.Code, recorder.Body.String(), want)
		}
	})
	t.Run("RequestRules padded manifest support name", func(t *testing.T) {
		fixture := newRequestRulesArtifactFixture(t)
		pkg := fixture.Descriptor["package"].(map[string]any)
		pkg["supporting"] = []any{
			map[string]any{"name": " manifest ", "digest": fixture.ManifestDigest, "media_type": "application/json"},
		}
		fixture.RequestRulesStoreDescriptor(t)
		handler := NewServer(fixture.Store, fixture.Index, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
		recorder := RequestRulesDo(handler, http.MethodGet, "/v1/artifacts/"+fixture.ArtifactDigest+"/manifest", nil, reader)
		wantManifest := `{"schema_version":"v1","name":"manifest"}`
		if recorder.Code != http.StatusOK || recorder.Body.String() != wantManifest {
			t.Fatalf("padded manifest = %d %q, want 200 %q", recorder.Code, recorder.Body.String(), wantManifest)
		}
	})
	t.Run("RequestRules evidence not json", func(t *testing.T) {
		fixture := newRequestRulesArtifactFixture(t)
		badEvidence := []byte("not json evidence")
		badDigest := store.DigestBytes(badEvidence)
		fixture.Store.blobs[badDigest] = badEvidence
		evidence := fixture.Discovery["evidence"].(map[string]any)
		evidence["digest"] = badDigest
		fixture.RequestRulesStoreDiscovery(t)
		handler := NewServer(fixture.Store, fixture.Index, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
		recorder := RequestRulesDo(handler, http.MethodGet, "/v1/artifacts/"+fixture.ArtifactDigest+"/evidence", nil, reader)
		want := RequestRulesArtifactErrorBody(t, "referenced blob is not valid JSON", fixture.ArtifactDigest, badDigest)
		t.Logf("evidence not json: %d %s", recorder.Code, recorder.Body.String())
		if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != want {
			t.Fatalf("evidence not json = %d %q, want 500 %q", recorder.Code, recorder.Body.String(), want)
		}
	})
	t.Run("RequestRules discovery wrong shape", func(t *testing.T) {
		fixture := newRequestRulesArtifactFixture(t)
		wrong := []byte(`["wrong","shape"]`)
		wrongDigest := store.DigestBytes(wrong)
		fixture.Store.blobs[wrongDigest] = wrong
		entry := fixture.Index.entries[fixture.ArtifactDigest]
		entry.DiscoveryDigest = wrongDigest
		fixture.Index.entries[fixture.ArtifactDigest] = entry
		handler := NewServer(fixture.Store, fixture.Index, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
		recorder := RequestRulesDo(handler, http.MethodGet, "/v1/artifacts/"+fixture.ArtifactDigest+"/discovery", nil, reader)
		want := RequestRulesArtifactErrorBody(t, "referenced blob is not valid JSON", fixture.ArtifactDigest, wrongDigest)
		t.Logf("discovery wrong shape: %d %s", recorder.Code, recorder.Body.String())
		if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != want {
			t.Fatalf("discovery wrong shape = %d %q, want 500 %q", recorder.Code, recorder.Body.String(), want)
		}
	})
	t.Run("RequestRules descriptor wrong shape", func(t *testing.T) {
		fixture := newRequestRulesArtifactFixture(t)
		wrong := []byte(`["wrong","shape"]`)
		wrongDigest := store.DigestBytes(wrong)
		fixture.Store.blobs[wrongDigest] = wrong
		entry := fixture.Index.entries[fixture.ArtifactDigest]
		entry.DescriptorDigest = wrongDigest
		fixture.Index.entries[fixture.ArtifactDigest] = entry
		handler := NewServer(fixture.Store, fixture.Index, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
		recorder := RequestRulesDo(handler, http.MethodGet, "/v1/artifacts/"+fixture.ArtifactDigest+"/descriptor", nil, reader)
		want := RequestRulesArtifactErrorBody(t, "referenced blob is not valid JSON", fixture.ArtifactDigest, wrongDigest)
		t.Logf("descriptor wrong shape: %d %s", recorder.Code, recorder.Body.String())
		if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != want {
			t.Fatalf("descriptor wrong shape = %d %q, want 500 %q", recorder.Code, recorder.Body.String(), want)
		}
	})
	t.Run("RequestRules generic referenced blob error", func(t *testing.T) {
		fixture := newRequestRulesArtifactFixture(t)
		fixture.Store.readErr = errors.New("read /host/secret/blobs: disk failure")
		fixture.Store.readErrDigest = fixture.DiscoveryDigest
		handler := NewServer(fixture.Store, fixture.Index, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
		recorder := RequestRulesDo(handler, http.MethodGet, "/v1/artifacts/"+fixture.ArtifactDigest+"/discovery", nil, reader)
		want := RequestRulesArtifactErrorBody(t, "internal server error", fixture.ArtifactDigest, fixture.DiscoveryDigest)
		t.Logf("generic referenced blob error: %d %s", recorder.Code, recorder.Body.String())
		if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != want {
			t.Fatalf("generic referenced blob error = %d %q, want 500 %q", recorder.Code, recorder.Body.String(), want)
		}
		if strings.Contains(recorder.Body.String(), "/host/secret") {
			t.Fatalf("generic referenced blob error leaks a host path: %q", recorder.Body.String())
		}
	})
	t.Run("RequestRules descriptor artifact mismatch", func(t *testing.T) {
		fixture := newRequestRulesArtifactFixture(t)
		other := store.DigestBytes([]byte("other artifact"))
		fixture.Descriptor["artifact"].(map[string]any)["artifact_digest"] = other
		fixture.RequestRulesStoreDescriptor(t)
		handler := NewServer(fixture.Store, fixture.Index, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
		recorder := RequestRulesDo(handler, http.MethodGet, "/v1/artifacts/"+fixture.ArtifactDigest+"/descriptor", nil, reader)
		want := RequestRulesArtifactErrorBody(t, "artifact data not registered", fixture.ArtifactDigest, "")
		t.Logf("descriptor artifact mismatch: %d %s", recorder.Code, recorder.Body.String())
		if recorder.Code != http.StatusNotFound || recorder.Body.String() != want {
			t.Fatalf("descriptor artifact mismatch = %d %q, want 404 %q", recorder.Code, recorder.Body.String(), want)
		}
	})
	t.Run("RequestRules html in error digest", func(t *testing.T) {
		fixture := newRequestRulesArtifactFixture(t)
		handler := NewServer(fixture.Store, fixture.Index, []string{RequestRulesReaderPath}, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
		recorder := RequestRulesDo(handler, http.MethodGet, "/v1/artifacts/%3Cx%3E/discovery", nil, reader)
		want := "{\"error\":\"invalid artifact digest\",\"artifact_digest\":\"<x>\"}\n"
		t.Logf("html error digest: %d %q", recorder.Code, recorder.Body.String())
		if recorder.Code != http.StatusBadRequest || recorder.Body.String() != want {
			t.Fatalf("html error digest = %d %q, want 400 %q", recorder.Code, recorder.Body.String(), want)
		}
	})
}

type RequestRulesValidationRow struct {
	Name        string
	Prepare     func(t *testing.T, f *RequestRulesArtifactFixture)
	MakeRequest func(t *testing.T, f *RequestRulesArtifactFixture) []byte
	WantStatus  int
	WantBody    func(t *testing.T, f *RequestRulesArtifactFixture) string
	After       func(t *testing.T, f *RequestRulesArtifactFixture, recorder *httptest.ResponseRecorder)
}

func RequestRulesDiscoveryOnlyRequest(t *testing.T, f *RequestRulesArtifactFixture) []byte {
	t.Helper()
	return f.RequestRulesRegisterRequest(t, false)
}

func RequestRulesBothRequest(t *testing.T, f *RequestRulesArtifactFixture) []byte {
	t.Helper()
	return f.RequestRulesRegisterRequest(t, true)
}

func TestRequestRulesRegistrationValidationRefusals(t *testing.T) {
	writer := RequestRulesState(t, RequestRulesWriterPath)
	rows := []RequestRulesValidationRow{
		{
			Name:    "malformed request",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {},
			MakeRequest: func(t *testing.T, f *RequestRulesArtifactFixture) []byte {
				return []byte("{")
			},
			WantStatus: http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", "", "")
			},
		},
		{
			Name:    "unknown request field",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {},
			MakeRequest: func(t *testing.T, f *RequestRulesArtifactFixture) []byte {
				return []byte(`{"discovery_digest":"` + f.DiscoveryDigest + `","extra":true}`)
			},
			WantStatus: http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", "", "")
			},
		},
		{
			Name:    "trailing request document",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {},
			MakeRequest: func(t *testing.T, f *RequestRulesArtifactFixture) []byte {
				return []byte(`{"discovery_digest":"` + f.DiscoveryDigest + `"}{"discovery_digest":"` + f.DiscoveryDigest + `"}`)
			},
			WantStatus: http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", "", "")
			},
		},
		{
			Name: "discovery evidence not json",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				bad := []byte("not json evidence")
				f.EvidenceDigest = store.DigestBytes(bad)
				f.Store.blobs[f.EvidenceDigest] = bad
				f.Discovery["evidence"].(map[string]any)["digest"] = f.EvidenceDigest
				f.RequestRulesStoreDiscovery(t)
			},
			MakeRequest: RequestRulesDiscoveryOnlyRequest,
			WantStatus:  http.StatusConflict,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "referenced blob is not valid JSON", f.ArtifactDigest, f.EvidenceDigest)
			},
		},
		{
			Name: "non manifest supporting blob is not json",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				support := []byte("supporting bytes")
				supportDigest := store.DigestBytes(support)
				f.Store.blobs[supportDigest] = support
				pkg := f.Descriptor["package"].(map[string]any)
				pkg["supporting"] = []any{
					map[string]any{"name": "other", "digest": supportDigest, "media_type": "application/octet-stream"},
				}
				f.RequestRulesStoreDescriptor(t)
			},
			MakeRequest: RequestRulesBothRequest,
			WantStatus:  http.StatusCreated,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesRegisterResponseBody(t, true, f.ArtifactDigest, f.DiscoveryDigest, f.DescriptorDigest)
			},
			After: func(t *testing.T, f *RequestRulesArtifactFixture, recorder *httptest.ResponseRecorder) {
				if len(f.Index.registrations) != 1 {
					t.Fatalf("supporting blob success registered %d entries, want 1", len(f.Index.registrations))
				}
				if f.Index.registrations[0].DescriptorDigest != f.DescriptorDigest {
					t.Fatalf("registered descriptor %q, want %q", f.Index.registrations[0].DescriptorDigest, f.DescriptorDigest)
				}
			},
		},
		{
			Name: "evidence does not decode",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				bad := []byte(`{"claims":{"a":1e400}}`)
				f.EvidenceDigest = store.DigestBytes(bad)
				f.Store.blobs[f.EvidenceDigest] = bad
				f.Discovery["evidence"].(map[string]any)["digest"] = f.EvidenceDigest
				f.Descriptor["package"].(map[string]any)["evidence"].(map[string]any)["digest"] = f.EvidenceDigest
				f.RequestRulesStoreDiscovery(t)
				f.RequestRulesStoreDescriptor(t)
			},
			MakeRequest: RequestRulesBothRequest,
			WantStatus:  http.StatusConflict,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "referenced blob is not valid JSON", f.ArtifactDigest, f.EvidenceDigest)
			},
		},
		{
			Name: "discovery schema invalid",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				f.Discovery["schema_version"] = "v2"
				f.RequestRulesStoreDiscovery(t)
			},
			MakeRequest: RequestRulesDiscoveryOnlyRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", "", f.DiscoveryDigest)
			},
		},
		{
			Name: "discovery evidence digest invalid",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				f.Discovery["evidence"].(map[string]any)["digest"] = "bad"
				f.RequestRulesStoreDiscovery(t)
			},
			MakeRequest: RequestRulesDiscoveryOnlyRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid referenced digest", f.ArtifactDigest, "bad")
			},
		},
		{
			Name: "discovery evidence digest empty",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				f.Discovery["evidence"].(map[string]any)["digest"] = ""
				f.RequestRulesStoreDiscovery(t)
			},
			MakeRequest: RequestRulesDiscoveryOnlyRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", f.ArtifactDigest, f.DiscoveryDigest)
			},
		},
		{
			Name: "descriptor package evidence digest invalid",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				f.Descriptor["package"].(map[string]any)["evidence"].(map[string]any)["digest"] = "bad2"
				f.RequestRulesStoreDescriptor(t)
			},
			MakeRequest: RequestRulesBothRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid referenced digest", f.ArtifactDigest, "bad2")
			},
		},
		{
			Name: "supporting name blank",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				f.Descriptor["package"].(map[string]any)["supporting"] = []any{
					map[string]any{"name": "   ", "digest": f.ManifestDigest, "media_type": "application/json"},
				}
				f.RequestRulesStoreDescriptor(t)
			},
			MakeRequest: RequestRulesBothRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", f.ArtifactDigest, f.DescriptorDigest)
			},
		},
		{
			Name: "duplicate supporting names",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				f.Descriptor["package"].(map[string]any)["supporting"] = []any{
					map[string]any{"name": "manifest", "digest": f.ManifestDigest, "media_type": "application/json"},
					map[string]any{"name": "manifest", "digest": f.ManifestDigest, "media_type": "application/json"},
				}
				f.RequestRulesStoreDescriptor(t)
			},
			MakeRequest: RequestRulesBothRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", f.ArtifactDigest, f.DescriptorDigest)
			},
		},
		{
			Name: "descriptor artifact digest mismatch",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				f.Descriptor["artifact"].(map[string]any)["artifact_digest"] = store.DigestBytes([]byte("other artifact"))
				f.RequestRulesStoreDescriptor(t)
			},
			MakeRequest: RequestRulesBothRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", f.ArtifactDigest, f.DescriptorDigest)
			},
		},
		{
			Name: "descriptor artifact type mismatch",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				f.Descriptor["artifact"].(map[string]any)["artifact_type"] = "other-type"
				f.RequestRulesStoreDescriptor(t)
			},
			MakeRequest: RequestRulesBothRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", f.ArtifactDigest, f.DescriptorDigest)
			},
		},
		{
			Name: "descriptor intent digest mismatch",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				f.Descriptor["artifact"].(map[string]any)["intent_digest"] = store.DigestBytes([]byte("other intent"))
				f.RequestRulesStoreDescriptor(t)
			},
			MakeRequest: RequestRulesBothRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", f.ArtifactDigest, f.DescriptorDigest)
			},
		},
		{
			Name: "descriptor evidence digest mismatch",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				evidence := []byte(`{"claims":{"other":true}}`)
				digest := store.DigestBytes(evidence)
				f.Store.blobs[digest] = evidence
				f.Descriptor["package"].(map[string]any)["evidence"].(map[string]any)["digest"] = digest
				f.RequestRulesStoreDescriptor(t)
			},
			MakeRequest: RequestRulesBothRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", f.ArtifactDigest, f.DescriptorDigest)
			},
		},
		{
			Name: "descriptor payload digest mismatch",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				payload := []byte("other payload")
				digest := store.DigestBytes(payload)
				f.Store.blobs[digest] = payload
				f.Descriptor["package"].(map[string]any)["payload"].(map[string]any)["digest"] = digest
				f.RequestRulesStoreDescriptor(t)
			},
			MakeRequest: RequestRulesBothRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", f.ArtifactDigest, f.DescriptorDigest)
			},
		},
		{
			Name: "descriptor schema invalid",
			Prepare: func(t *testing.T, f *RequestRulesArtifactFixture) {
				f.Descriptor["schema_version"] = "v9"
				f.RequestRulesStoreDescriptor(t)
			},
			MakeRequest: RequestRulesBothRequest,
			WantStatus:  http.StatusBadRequest,
			WantBody: func(t *testing.T, f *RequestRulesArtifactFixture) string {
				return RequestRulesArtifactErrorBody(t, "invalid registration request", "", f.DescriptorDigest)
			},
		},
	}
	for _, row := range rows {
		fixture := newRequestRulesArtifactFixture(t)
		row.Prepare(t, fixture)
		handler := NewServer(fixture.Store, fixture.Index, nil, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
		body := row.MakeRequest(t, fixture)
		recorder := RequestRulesDo(handler, http.MethodPost, "/v1/artifacts:register", body, writer)
		t.Logf("%s: answer %d %s", row.Name, recorder.Code, recorder.Body.String())
		if recorder.Code != row.WantStatus {
			t.Fatalf("%s: answered %d %q, want %d", row.Name, recorder.Code, recorder.Body.String(), row.WantStatus)
		}
		want := row.WantBody(t, fixture)
		if recorder.Body.String() != want {
			t.Fatalf("%s: answered %q, want %q", row.Name, recorder.Body.String(), want)
		}
		if row.After != nil {
			row.After(t, fixture, recorder)
		}
	}
}

func TestRequestRulesRegistrationValidatesArtifactType(t *testing.T) {
	writer := RequestRulesState(t, RequestRulesWriterPath)
	accepted := []struct {
		name         string
		artifactType string
	}{
		{"longest artifact type", strings.Repeat("t", 128)},
		{"each allowed sign once", "AZaz09._+/-"},
		{"longest artifact type with white space around it", " \t" + strings.Repeat("t", 128) + "\n "},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRequestRulesArtifactFixture(t)
			fixture.Discovery["artifact"].(map[string]any)["artifact_type"] = tc.artifactType
			fixture.RequestRulesStoreDiscovery(t)
			handler := NewServer(fixture.Store, fixture.Index, nil, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
			recorder := RequestRulesDo(handler, http.MethodPost, "/v1/artifacts:register", RequestRulesDiscoveryOnlyRequest(t, fixture), writer)
			want := RequestRulesRegisterResponseBody(t, true, fixture.ArtifactDigest, fixture.DiscoveryDigest, "")
			if recorder.Code != http.StatusCreated || recorder.Body.String() != want {
				t.Fatalf("registration answered %d %q, want 201 %q", recorder.Code, recorder.Body.String(), want)
			}
			if len(fixture.Index.registrations) != 1 {
				t.Fatalf("registration made %d index registrations, want 1", len(fixture.Index.registrations))
			}
		})
	}

	refused := []struct {
		name         string
		artifactType string
	}{
		{"one character over the longest", strings.Repeat("t", 129)},
		{"padded one character over the longest", "  " + strings.Repeat("t", 129) + "\n"},
		{"control character", "static\x00script"},
		{"line break in the middle", "static\nscript"},
		{"space in the middle", "static script"},
		{"character that is not ASCII", "static-é"},
		{"double quote", `static"script`},
		{"single quote", "static'script"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRequestRulesArtifactFixture(t)
			fixture.Discovery["artifact"].(map[string]any)["artifact_type"] = tc.artifactType
			fixture.RequestRulesStoreDiscovery(t)
			handler := NewServer(fixture.Store, fixture.Index, nil, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
			recorder := RequestRulesDo(handler, http.MethodPost, "/v1/artifacts:register", RequestRulesDiscoveryOnlyRequest(t, fixture), writer)
			t.Logf("%s: %d %s", tc.name, recorder.Code, recorder.Body.String())
			want := RequestRulesArtifactErrorBody(t, "invalid registration request", fixture.ArtifactDigest, fixture.DiscoveryDigest)
			if recorder.Code != http.StatusBadRequest || recorder.Body.String() != want {
				t.Fatalf("registration answered %d %q, want 400 %q", recorder.Code, recorder.Body.String(), want)
			}
			if len(fixture.Index.registrations) != 0 {
				t.Fatalf("refused registration made %d index registrations", len(fixture.Index.registrations))
			}
		})
	}
}

func TestRequestRulesRegistrationErrorsAndDescriptorTrimming(t *testing.T) {
	writer := RequestRulesState(t, RequestRulesWriterPath)
	fixture := newRequestRulesArtifactFixture(t)
	fixture.Index.entries = map[string]index.Entry{}
	handler := NewServer(fixture.Store, fixture.Index, nil, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
	requestBody := []byte(`{"discovery_digest":"` + fixture.DiscoveryDigest + `","descriptor_digest":"  ` + fixture.DescriptorDigest + `  "}`)
	recorder := RequestRulesDo(handler, http.MethodPost, "/v1/artifacts:register", requestBody, writer)
	wantCreated := RequestRulesRegisterResponseBody(t, true, fixture.ArtifactDigest, fixture.DiscoveryDigest, fixture.DescriptorDigest)
	if recorder.Code != http.StatusCreated || recorder.Body.String() != wantCreated {
		t.Fatalf("padded descriptor = %d %q, want 201 %q", recorder.Code, recorder.Body.String(), wantCreated)
	}
	if len(fixture.Index.registrations) != 1 || fixture.Index.registrations[0].DescriptorDigest != fixture.DescriptorDigest {
		t.Fatalf("padded descriptor registered %+v, want trimmed %s", fixture.Index.registrations, fixture.DescriptorDigest)
	}
	fixture.Index.registrations = nil
	whitespaceBody := []byte(`{"discovery_digest":"` + fixture.DiscoveryDigest + `","descriptor_digest":"   "}`)
	whitespaceRecorder := RequestRulesDo(handler, http.MethodPost, "/v1/artifacts:register", whitespaceBody, writer)
	wantWhitespace := RequestRulesRegisterResponseBody(t, true, fixture.ArtifactDigest, fixture.DiscoveryDigest, "")
	if whitespaceRecorder.Code != http.StatusCreated || whitespaceRecorder.Body.String() != wantWhitespace {
		t.Fatalf("whitespace descriptor = %d %q, want 201 %q", whitespaceRecorder.Code, whitespaceRecorder.Body.String(), wantWhitespace)
	}

	indexErr := errors.New("index /host/secret/index.json: disk full")
	errFixture := newRequestRulesArtifactFixture(t)
	errFixture.Index.registerErr = indexErr
	errHandler := NewServer(errFixture.Store, errFixture.Index, nil, RequestRulesBootstrapIssuer, func() bool { return true }).Handler()
	errRecorder := RequestRulesDo(errHandler, http.MethodPost, "/v1/artifacts:register", errFixture.RequestRulesRegisterRequest(t, false), writer)
	wantErr := RequestRulesArtifactErrorBody(t, "internal server error", errFixture.ArtifactDigest, "")
	t.Logf("generic index error: %d %s", errRecorder.Code, errRecorder.Body.String())
	if errRecorder.Code != http.StatusInternalServerError || errRecorder.Body.String() != wantErr {
		t.Fatalf("generic index error = %d %q, want 500 %q", errRecorder.Code, errRecorder.Body.String(), wantErr)
	}
	if strings.Contains(errRecorder.Body.String(), "/host/secret") {
		t.Fatalf("generic index error leaks a host path: %q", errRecorder.Body.String())
	}
}
