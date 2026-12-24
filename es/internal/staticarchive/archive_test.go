package staticarchive_test

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"testing"

	"execution-substrate/es/internal/staticarchive"
	"execution-substrate/es/internal/staticarchive/testcorpus"
)

func TestCleanNameAcceptsOnlyBoundedRelativePaths(t *testing.T) {
	for _, tc := range []struct{ header, want string }{
		{"entrypoint", "entrypoint"}, {"./entrypoint", "entrypoint"},
		{"support/../entrypoint", "entrypoint"}, {" entrypoint ", "entrypoint"},
		{"support//data.txt", "support/data.txt"}, {"support /data.txt", "support /data.txt"},
	} {
		name, err := staticarchive.CleanName(tc.header)
		if err != nil || name != tc.want {
			t.Errorf("CleanName(%q) = %q, %v; want %q", tc.header, name, err, tc.want)
		}
	}
	for _, header := range []string{"", " \t", ".", "./", "/entrypoint", "//entrypoint", "..", "../entrypoint", "support/../../entrypoint", "entry\x00point"} {
		name, err := staticarchive.CleanName(header)
		if err == nil || name != "" {
			t.Errorf("CleanName(%q) = %q, %v; want error and empty name", header, name, err)
		}
	}
}

func TestNamespaceAddAcceptsSupportedEntryTypesAndPAXMetadata(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header *tar.Header
		want   string
	}{
		{"old regular", &tar.Header{Name: "old", Typeflag: tar.TypeRegA}, "old"}, {"ordinary PAX metadata", &tar.Header{Name: "pax", Typeflag: tar.TypeReg, PAXRecords: map[string]string{"comment": "ok"}}, "pax"},
	} {
		var namespace staticarchive.Namespace
		name, err := namespace.Add(tc.header)
		if err != nil || name != tc.want {
			t.Errorf("%s: Add = %q, %v; want %q", tc.name, name, err, tc.want)
		}
	}
}

func TestNamespaceAddRejectsMissingUnsupportedAndInvalidEntries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header *tar.Header
	}{
		{"nil header", nil}, {"symlink", &tar.Header{Name: "entry", Typeflag: tar.TypeSymlink}},
		{"absolute path", reg("/entry")}, {"traversal", reg("../entry")},
	} {
		var namespace staticarchive.Namespace
		name, err := namespace.Add(tc.header)
		if err == nil || name != "" {
			t.Errorf("%s: Add = %q, %v; want error and empty name", tc.name, name, err)
		}
	}
}

func TestNamespaceAddRejectsConflictingDestinations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries []*tar.Header
	}{
		{"duplicate file", []*tar.Header{reg("entrypoint"), reg("entrypoint")}}, {"duplicate cleaned alias", []*tar.Header{reg("entrypoint"), reg("./entrypoint")}},
		{"directory over file", []*tar.Header{reg("entrypoint"), dir("entrypoint")}}, {"file over explicit directory", []*tar.Header{dir("support"), reg("support")}},
		{"file over implicit directory", []*tar.Header{reg("a/b/c"), reg("a")}}, {"file over implicit intermediate directory", []*tar.Header{reg("a/b/c"), reg("a/b")}},
		{"child file under file", []*tar.Header{reg("a/b"), reg("a/b/c")}}, {"directory under file", []*tar.Header{reg("a"), dir("a/b")}},
	} {
		var namespace staticarchive.Namespace
		for i, header := range tc.entries {
			name, err := namespace.Add(header)
			if i < len(tc.entries)-1 && err != nil {
				t.Fatalf("%s: earlier Add(%q) failed: %v", tc.name, header.Name, err)
			}
			if i == len(tc.entries)-1 && (err == nil || name != "") {
				t.Fatalf("%s: conflicting Add(%q) = %q, %v; want error", tc.name, header.Name, name, err)
			}
		}
	}
}

func TestReaderReadsArchiveAndEnforcesDecodedBound(t *testing.T) {
	small := []testcorpus.Entry{{Name: "entrypoint", Body: []byte("ok")}}
	for _, maxDecoded := range []int64{0, -1} {
		reader, err := staticarchive.Open(bytes.NewReader(archivePayload(t, small, []byte{0, 0})), maxDecoded)
		if err != nil {
			t.Fatalf("Open(maxDecoded=%d) rejected archive: %v", maxDecoded, err)
		}
		body, err := readArchive(reader)
		if err != nil || body != "ok" {
			t.Fatalf("read(maxDecoded=%d) = %q, %v; want ok", maxDecoded, body, err)
		}
		if err := reader.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
	if reader, err := staticarchive.Open(bytes.NewReader([]byte("not gzip")), 0); err == nil || reader != nil {
		t.Fatalf("Open accepted non-gzip input: %v", err)
	}
	decoded, err := testcorpus.Tar(small, nil)
	if err != nil {
		t.Fatal(err)
	}
	bound := int64(len(decoded) + 512)
	atLimit := append(bytes.Clone(decoded), make([]byte, 512)...)
	for _, tc := range []struct {
		name    string
		payload []byte
		wantErr bool
	}{
		{"decoded at limit", gzipBytes(t, atLimit), false},
		{"decoded beyond limit by one", gzipBytes(t, append(bytes.Clone(atLimit), 0)), true},
		{"file body beyond limit", archivePayload(t, []testcorpus.Entry{{Name: "big", Body: bytes.Repeat([]byte("a"), int(bound)+1)}}, nil), true},
	} {
		reader, err := staticarchive.Open(bytes.NewReader(tc.payload), bound)
		if err != nil {
			t.Fatalf("%s: Open: %v", tc.name, err)
		}
		_, err = readArchive(reader)
		if (err != nil) != tc.wantErr {
			t.Fatalf("%s: read error = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestFinishRejectsBrokenTail(t *testing.T) {
	base := archivePayload(t, []testcorpus.Entry{{Name: "entrypoint", Body: []byte("ok")}}, nil)
	secondMember := gzipBytes(t, []byte{0, 0})
	corrupt := bytes.Clone(base)
	corrupt[len(corrupt)-1] ^= 0xff
	for _, tc := range []struct {
		name   string
		source io.Reader
	}{
		{"nonzero decoded tail", bytes.NewReader(archivePayload(t, []testcorpus.Entry{{Name: "entrypoint", Body: []byte("ok")}}, []byte{1}))},
		{"trailing compressed byte", bytes.NewReader(append(bytes.Clone(base), 0))},
		{"second zero gzip member", bytes.NewReader(append(bytes.Clone(base), secondMember...))},
		{"corrupt gzip checksum", bytes.NewReader(corrupt)},
		{"truncated gzip trailer", bytes.NewReader(base[:len(base)-4])},
		{"source read error after member", &tailErrorReader{data: base, err: errors.New("tail read failed")}},
	} {
		reader, err := staticarchive.Open(tc.source, 0)
		if err != nil {
			t.Fatalf("%s: Open: %v", tc.name, err)
		}
		if _, err := readArchive(reader); err == nil {
			t.Fatalf("%s: broken tail accepted", tc.name)
		}
	}
}

type tailErrorReader struct {
	data []byte
	err  error
}

func (r *tailErrorReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func reg(name string) *tar.Header { return &tar.Header{Name: name, Typeflag: tar.TypeReg} }
func dir(name string) *tar.Header { return &tar.Header{Name: name, Typeflag: tar.TypeDir} }

func archivePayload(t *testing.T, entries []testcorpus.Entry, trailing []byte) []byte {
	t.Helper()
	payload, err := testcorpus.Archive(entries, trailing)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func gzipBytes(t *testing.T, decoded []byte) []byte {
	t.Helper()
	payload, err := testcorpus.Gzip(decoded)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func readArchive(reader *staticarchive.Reader) (string, error) {
	var body bytes.Buffer
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return body.String(), reader.Finish()
		}
		if err != nil {
			return body.String(), err
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			continue
		}
		if _, err := io.Copy(&body, reader); err != nil {
			return body.String(), err
		}
	}
}
