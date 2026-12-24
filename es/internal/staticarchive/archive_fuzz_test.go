package staticarchive_test

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"execution-substrate/es/internal/staticarchive"
	"execution-substrate/es/internal/staticarchive/testcorpus"
)

const fuzzArchiveDecodedLimit = int64(16 * 1024)
const fuzzArchiveFixtureBytes = 8 * 1024

type fuzzArchiveEntry struct {
	HeaderName string
	Name       string
	Typeflag   byte
	Body       []byte
}

type fuzzArchiveOutcome struct {
	entries       []fuzzArchiveEntry
	bytesReturned int64
	overflow      bool
	openErr       string
	stopErr       string
	finishErr     string
}

// FuzzStaticArchiveReader checks that Open, its reader, Namespace and
// CleanName do not panic, hang or allocate out of proportion to the input and
// the decoded limit; that the reader returns no more body bytes than the
// limit; that every returned name is the name CleanName gives for its tar
// header; and that a source delivering one to five bytes at a time yields the
// same entries in the same order as the whole source. Valid testcorpus cases
// are checked before f.Fuzz to read to their end with every entry and body.
// Entries are admitted through Namespace as both production callers do, so
// sparse metadata, unsupported types and bad names stop the read before any
// logical body is requested.
func FuzzStaticArchiveReader(f *testing.F) {
	for _, fixture := range testcorpus.Cases() {
		compressed, err := testcorpus.Archive(fixture.Entries, nil)
		if err != nil {
			f.Fatalf("case %s: %v", fixture.Name, err)
		}
		f.Add(compressed)
		for _, entry := range fixture.Entries {
			f.Add([]byte(entry.Name))
		}
	}
	for _, name := range []string{
		"entrypoint", "./entrypoint", "support/../entrypoint", " entrypoint ",
		"./ entrypoint", "support/../ support.txt", "support /.", "support /data.txt",
		".", "..", "", "/", "/x", "../x", "a//b", "a/./b", "a/", "./ x", " ./x",
		"./ .", " ./ .", "\x00", "a\x00b", "\xff",
	} {
		f.Add([]byte(name))
	}
	overLimit, err := testcorpus.Archive([]testcorpus.Entry{
		{Name: "entrypoint", Body: bytes.Repeat([]byte{'a'}, int(2*fuzzArchiveDecodedLimit))},
	}, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(overLimit)
	f.Add(append(bytes.Clone(overLimit), overLimit...))
	emptyGzip, err := testcorpus.Gzip(nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(emptyGzip)
	notTar, err := testcorpus.Gzip([]byte("not a tar archive"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(notTar)
	for _, seed := range [][]byte{nil, {}, []byte("not gzip"), {0xff}, {0x1f, 0x8b, 0x08}} {
		f.Add(seed)
	}
	if _, err := staticarchive.Open(fuzzFailingReader{}, fuzzArchiveDecodedLimit); err != nil {
		// Refusal is required for an unreadable source.
	} else {
		f.Fatal("Open accepted an unreadable source")
	}
	fuzzCheckValidArchiveCases(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		generated, generatedErr := fuzzGeneratedArchive(data)
		if generatedErr != nil {
			// An arbitrary generated name can be unusable as a tar header; the
			// direct raw input is still checked below.
			generated = nil
		}
		before := fuzzAllocatedBytes()
		cleaned, cleanErr := staticarchive.CleanName(string(data))
		if cleanErr == nil && cleaned == "" {
			t.Fatalf("CleanName returned an empty name without an error: %s", fuzzDataSummary(data))
		}

		whole := fuzzReadArchive(bytes.NewReader(data), fuzzArchiveDecodedLimit)
		pieces := fuzzReadArchive(&fuzzPieceReader{data: data, step: 1}, fuzzArchiveDecodedLimit)
		fuzzCheckArchiveOutcome(t, data, "raw archive", whole)
		fuzzCheckArchiveOutcome(t, data, "raw archive in small pieces", pieces)
		if !reflect.DeepEqual(whole, pieces) {
			t.Fatalf("raw archive changed with small pieces: whole %s; pieces %s; input %s",
				fuzzOutcomeSummary(whole), fuzzOutcomeSummary(pieces), fuzzDataSummary(data))
		}

		if generated != nil {
			wholeGenerated := fuzzReadArchive(bytes.NewReader(generated), fuzzArchiveDecodedLimit)
			piecesGenerated := fuzzReadArchive(&fuzzPieceReader{data: generated, step: 1}, fuzzArchiveDecodedLimit)
			fuzzCheckArchiveOutcome(t, data, "generated archive", wholeGenerated)
			fuzzCheckArchiveOutcome(t, data, "generated archive in small pieces", piecesGenerated)
			if !reflect.DeepEqual(wholeGenerated, piecesGenerated) {
				t.Fatalf("generated archive changed with small pieces: whole %s; pieces %s; input %s",
					fuzzOutcomeSummary(wholeGenerated), fuzzOutcomeSummary(piecesGenerated), fuzzDataSummary(data))
			}
		}

		allocated := fuzzAllocatedBytes() - before
		if allowed := fuzzArchiveAllocationLimit(len(data), len(generated)); allocated > allowed {
			t.Fatalf("reading %d input bytes allocated %d bytes, more than %d: input %s",
				len(data), allocated, allowed, fuzzDataSummary(data))
		}
	})
}

func fuzzCheckValidArchiveCases(f *testing.F) {
	for _, fixture := range testcorpus.Cases() {
		if !fixture.Valid {
			continue
		}
		compressed, err := testcorpus.Archive(fixture.Entries, nil)
		if err != nil {
			f.Fatalf("valid case %s archive: %v", fixture.Name, err)
		}
		outcome := fuzzReadArchive(bytes.NewReader(compressed), fuzzArchiveDecodedLimit)
		if outcome.openErr != "" || outcome.stopErr != "" || outcome.finishErr != "" || outcome.overflow {
			f.Fatalf("valid case %s was not read to its end: open=%q stop=%q finish=%q overflow=%t",
				fixture.Name, outcome.openErr, outcome.stopErr, outcome.finishErr, outcome.overflow)
		}
		if len(outcome.entries) != len(fixture.Entries) {
			f.Fatalf("valid case %s returned %d entries, want %d",
				fixture.Name, len(outcome.entries), len(fixture.Entries))
		}
		for i, entry := range fixture.Entries {
			got := outcome.entries[i]
			wantName, cleanErr := staticarchive.CleanName(entry.Name)
			if cleanErr != nil {
				f.Fatalf("valid case %s entry %d name refused: %v", fixture.Name, i, cleanErr)
			}
			wantType := entry.Type
			if wantType == 0 {
				wantType = tar.TypeReg
			}
			if got.Name != wantName || got.Typeflag != wantType || !bytes.Equal(got.Body, entry.Body) {
				f.Fatalf("valid case %s entry %d = name %q type %d body %d; want name %q type %d body %d",
					fixture.Name, i, got.Name, got.Typeflag, len(got.Body), wantName, wantType, len(entry.Body))
			}
		}
	}
}

func fuzzAllocatedBytes() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}

func fuzzArchiveAllocationLimit(inputLen, generatedLen int) uint64 {
	return uint64(4<<20) + 64*(uint64(inputLen)+uint64(generatedLen)+uint64(fuzzArchiveDecodedLimit))
}

func fuzzDataSummary(data []byte) string {
	if len(data) <= 256 {
		return fmt.Sprintf("%q", data)
	}
	return fmt.Sprintf("len=%d prefix=%q", len(data), data[:256])
}

type fuzzFailingReader struct{}

func (fuzzFailingReader) Read([]byte) (int, error) {
	return 0, errors.New("source read failed")
}

type fuzzPieceReader struct {
	data   []byte
	offset int
	step   int
}

func (r *fuzzPieceReader) Read(out []byte) (int, error) {
	if r.offset >= len(r.data) {
		return 0, io.EOF
	}
	if len(out) == 0 {
		return 0, nil
	}
	n := len(out)
	if n > r.step {
		n = r.step
	}
	if n > len(r.data)-r.offset {
		n = len(r.data) - r.offset
	}
	copy(out, r.data[r.offset:r.offset+n])
	r.offset += n
	r.step = r.step%5 + 1
	return n, nil
}

func fuzzGeneratedArchive(data []byte) ([]byte, error) {
	fixture := data
	if len(fixture) > fuzzArchiveFixtureBytes {
		fixture = fixture[:fuzzArchiveFixtureBytes]
	}
	decoded, err := testcorpus.Tar([]testcorpus.Entry{
		{Name: string(fixture), Body: fixture},
		{Name: "entrypoint", Body: fixture},
	}, nil)
	if err != nil {
		return nil, err
	}
	return testcorpus.Gzip(decoded)
}

func fuzzReadArchive(source io.Reader, maxDecoded int64) (outcome fuzzArchiveOutcome) {
	archive, err := staticarchive.Open(source, maxDecoded)
	if err != nil {
		outcome.openErr = err.Error()
		return outcome
	}
	defer func() {
		closeErr := archive.Close()
		if closeErr != nil {
			if outcome.finishErr == "" {
				outcome.finishErr = "close: " + closeErr.Error()
			} else {
				outcome.finishErr += "; close: " + closeErr.Error()
			}
		}
	}()

	var namespace staticarchive.Namespace
	var total int64
	for {
		header, err := archive.Next()
		if err == io.EOF {
			outcome.bytesReturned = total
			outcome.finishErr = fuzzErrorText(archive.Finish())
			return outcome
		}
		if err != nil {
			outcome.bytesReturned = total
			outcome.stopErr = err.Error()
			return outcome
		}
		name, err := namespace.Add(header)
		if err != nil {
			outcome.bytesReturned = total
			outcome.stopErr = "namespace: " + err.Error()
			return outcome
		}
		entry := fuzzArchiveEntry{HeaderName: header.Name, Name: name, Typeflag: header.Typeflag}
		if header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA {
			var body []byte
			var buffer [1024]byte
			for {
				n, readErr := archive.Read(buffer[:])
				if n > 0 {
					total += int64(n)
					if maxDecoded > 0 && total > maxDecoded {
						outcome.bytesReturned = total
						outcome.overflow = true
						return outcome
					}
					body = append(body, buffer[:n]...)
				}
				if readErr == io.EOF {
					break
				}
				if readErr != nil {
					entry.Body = body
					outcome.entries = append(outcome.entries, entry)
					outcome.bytesReturned = total
					outcome.stopErr = readErr.Error()
					return outcome
				}
			}
			entry.Body = body
		}
		outcome.entries = append(outcome.entries, entry)
		outcome.bytesReturned = total
	}
}

func fuzzErrorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func fuzzCheckArchiveOutcome(t *testing.T, data []byte, label string, outcome fuzzArchiveOutcome) {
	t.Helper()
	if outcome.overflow || outcome.bytesReturned > fuzzArchiveDecodedLimit {
		t.Fatalf("%s returned %d body bytes, beyond the %d byte limit: input %s",
			label, outcome.bytesReturned, fuzzArchiveDecodedLimit, fuzzDataSummary(data))
	}
	for _, entry := range outcome.entries {
		cleaned, err := staticarchive.CleanName(entry.HeaderName)
		if err != nil || cleaned != entry.Name {
			t.Fatalf("%s returned name %q for header %q; CleanName gives %q, %v: input %s",
				label, entry.Name, entry.HeaderName, cleaned, err, fuzzDataSummary(data))
		}
	}
}

func fuzzOutcomeSummary(outcome fuzzArchiveOutcome) string {
	var out strings.Builder
	fmt.Fprintf(&out, "bytes=%d overflow=%t open=%q stop=%q finish=%q entries=[",
		outcome.bytesReturned, outcome.overflow, outcome.openErr, outcome.stopErr, outcome.finishErr)
	for i, entry := range outcome.entries {
		if i > 0 {
			out.WriteByte(' ')
		}
		fmt.Fprintf(&out, "{name=%q header=%q type=%d body=%d}", entry.Name, entry.HeaderName, entry.Typeflag, len(entry.Body))
	}
	out.WriteByte(']')
	return out.String()
}
