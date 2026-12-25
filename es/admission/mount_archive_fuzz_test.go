package admission

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// mountArchiveFuzzSeed is one first input of FuzzMountArchiveReader.
type mountArchiveFuzzSeed struct {
	spec   []byte
	raw    []byte
	cut    int
	limits uint16
}

type mountArchiveFuzzEntry struct {
	name string
	body []byte
	dir  bool
	mode os.FileMode
}

type mountArchiveFuzzBuilt struct {
	stream  []byte
	archive []byte
}

func mountArchiveFuzzByte(spec []byte, at *int) byte {
	if *at >= len(spec) {
		return 0
	}
	value := spec[*at]
	*at = *at + 1
	return value
}

func mountArchiveFuzzName(spec []byte, at *int) string {
	const firstAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.- +@=,;'"
	depth := 1 + int(mountArchiveFuzzByte(spec, at)%3)
	components := make([]string, 0, depth)
	for d := 0; d < depth; d++ {
		length := 1 + int(mountArchiveFuzzByte(spec, at)%8)
		var component strings.Builder
		for j := 0; j < length; j++ {
			if j == 0 {
				index := int(mountArchiveFuzzByte(spec, at)) % len(firstAlphabet)
				component.WriteByte(firstAlphabet[index])
				continue
			}
			ch := alphabet[int(mountArchiveFuzzByte(spec, at))%len(alphabet)]
			if j == length-1 && ch == ' ' {
				ch = '_'
			}
			component.WriteByte(ch)
		}
		components = append(components, component.String())
	}
	return strings.Join(components, "/")
}

func mountArchiveFuzzTarStream(spec []byte) ([]byte, error) {
	var stream bytes.Buffer
	writer := tar.NewWriter(&stream)
	at := 0
	count := int(mountArchiveFuzzByte(spec, &at) % 7)
	names := make([]string, 0, count)
	for index := 0; index < count; index++ {
		name := ""
		if index > 0 && mountArchiveFuzzByte(spec, &at)%4 == 0 {
			name = names[int(mountArchiveFuzzByte(spec, &at))%len(names)]
		} else {
			name = mountArchiveFuzzName(spec, &at)
		}
		names = append(names, name)
		kind := mountArchiveFuzzByte(spec, &at) % 8
		mode := int64(mountArchiveFuzzByte(spec, &at))
		header := &tar.Header{Name: name, Mode: mode}
		switch kind {
		case 0:
			header.Typeflag = tar.TypeDir
		case 1, 2, 3, 4, 5:
			header.Typeflag = tar.TypeReg
		case 6:
			header.Typeflag = tar.TypeSymlink
			header.Linkname = "fuzz-link"
		case 7:
			header.Typeflag = tar.TypeFifo
		}
		if header.Typeflag == tar.TypeReg {
			header.Size = int64(int(mountArchiveFuzzByte(spec, &at)) % 256)
		}
		if err := writer.WriteHeader(header); err != nil {
			return nil, err
		}
		if header.Typeflag == tar.TypeReg {
			body := make([]byte, int(header.Size))
			for i := range body {
				body[i] = mountArchiveFuzzByte(spec, &at)
			}
			if _, err := writer.Write(body); err != nil {
				return nil, err
			}
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return stream.Bytes(), nil
}

func mountArchiveFuzzGzip(stream []byte) ([]byte, error) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(stream); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}

// mountArchiveFuzzBuiltArchive builds the structured archive and applies cut:
// cut > 0 cuts the compressed archive bytes, cut < 0 cuts the tar stream
// before compression, and cut == 0 leaves the archive whole.
func mountArchiveFuzzBuiltArchive(spec []byte, cut int) (mountArchiveFuzzBuilt, error) {
	stream, err := mountArchiveFuzzTarStream(spec)
	if err != nil {
		return mountArchiveFuzzBuilt{}, err
	}
	if cut < 0 {
		magnitude := uint64(-(cut + 1)) + 1
		offset := int(magnitude % uint64(len(stream)+1))
		stream = stream[:offset]
	}
	archive, err := mountArchiveFuzzGzip(stream)
	if err != nil {
		return mountArchiveFuzzBuilt{}, err
	}
	if cut > 0 {
		offset := cut % (len(archive) + 1)
		archive = archive[:offset]
	}
	return mountArchiveFuzzBuilt{stream: stream, archive: archive}, nil
}

func mountArchiveFuzzLimits(limitSeed uint16) (int64, int64) {
	perMount := int64(limitSeed&0xff) * 1024
	remaining := int64(limitSeed>>8) * 1024
	return perMount, remaining
}

func mountArchiveFuzzAllocatedBytes() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}

func mountArchiveFuzzAllocationLimit(inputLen int) uint64 {
	return uint64(64<<20) + 256*uint64(inputLen)
}

// mountArchiveFuzzWriteStats records the fuzz counters while fuzzing when
// ES_FUZZ_ACCEPT_STATS names a directory for the report's accepted share.
func mountArchiveFuzzWriteStats(total *atomic.Uint64, acceptedAny *atomic.Uint64, acceptedRaw *atomic.Uint64, acceptedBuilt *atomic.Uint64) {
	dir := os.Getenv("ES_FUZZ_ACCEPT_STATS")
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "mount archive fuzz stats directory: %v\n", err)
		return
	}
	path := filepath.Join(dir, fmt.Sprintf("archive-%d.stats", os.Getpid()))
	write := func() {
		text := fmt.Sprintf("total=%d accepted_any=%d accepted_raw=%d accepted_built=%d\n",
			total.Load(), acceptedAny.Load(), acceptedRaw.Load(), acceptedBuilt.Load())
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "mount archive fuzz stats file: %v\n", err)
		}
	}
	write()
	go func() {
		for {
			time.Sleep(100 * time.Millisecond)
			write()
		}
	}()
}

func mountArchiveFuzzMakeRaw(t testing.TB, entries ...mountArchiveFuzzEntry) []byte {
	t.Helper()
	var stream bytes.Buffer
	writer := tar.NewWriter(&stream)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Mode: int64(entry.mode.Perm())}
		if entry.dir {
			header.Typeflag = tar.TypeDir
		} else {
			header.Typeflag = tar.TypeReg
			header.Size = int64(len(entry.body))
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatalf("write raw seed tar header: %v", err)
		}
		if len(entry.body) > 0 {
			if _, err := writer.Write(entry.body); err != nil {
				t.Fatalf("write raw seed tar body: %v", err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close raw seed tar writer: %v", err)
	}
	archive, err := mountArchiveFuzzGzip(stream.Bytes())
	if err != nil {
		t.Fatalf("gzip raw seed archive: %v", err)
	}
	return archive
}

func mountArchiveFuzzSeeds(t testing.TB) []mountArchiveFuzzSeed {
	t.Helper()
	pattern := make([]byte, 0, 160)
	for i := 0; i < 20; i++ {
		pattern = append(pattern, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x08)
	}
	specOne := append([]byte{0xff, 0xff, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17}, pattern...)
	specTwo := append([]byte{0xff, 0xff, 2, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39}, pattern...)
	rawValid := mountArchiveFuzzMakeRaw(t,
		mountArchiveFuzzEntry{name: "config", dir: true, mode: governedMountDirMode},
		mountArchiveFuzzEntry{name: "config/settings.env", body: []byte("KEY=value\n"), mode: governedMountFileMode},
	)
	rawDuplicate := mountArchiveFuzzMakeRaw(t,
		mountArchiveFuzzEntry{name: "dup", body: []byte("one"), mode: governedMountFileMode},
		mountArchiveFuzzEntry{name: "dup", body: []byte("two"), mode: governedMountFileMode},
	)
	rawTraversal := mountArchiveFuzzMakeRaw(t,
		mountArchiveFuzzEntry{name: "../escape", body: []byte("x"), mode: governedMountFileMode},
	)
	rawLink := mountArchiveFuzzRawSymlink(t)
	rawConflict := mountArchiveFuzzMakeRaw(t,
		mountArchiveFuzzEntry{name: "node", dir: true, mode: governedMountDirMode},
		mountArchiveFuzzEntry{name: "node", body: []byte("x"), mode: governedMountFileMode},
	)
	rawFileUnderFile := mountArchiveFuzzMakeRaw(t,
		mountArchiveFuzzEntry{name: "node", body: []byte("x"), mode: governedMountFileMode},
		mountArchiveFuzzEntry{name: "node/child", body: []byte("y"), mode: governedMountFileMode},
	)
	rawConflictFileFirst := mountArchiveFuzzMakeRaw(t,
		mountArchiveFuzzEntry{name: "node", body: []byte("x"), mode: governedMountFileMode},
		mountArchiveFuzzEntry{name: "node", dir: true, mode: governedMountDirMode},
	)
	rawAbsolute := mountArchiveFuzzMakeRaw(t,
		mountArchiveFuzzEntry{name: "/absolute", body: []byte("x"), mode: governedMountFileMode},
	)
	rawExec := mountArchiveFuzzMakeRaw(t,
		mountArchiveFuzzEntry{name: "bin", dir: true, mode: governedMountDirMode},
		mountArchiveFuzzEntry{name: "bin/tool", body: []byte("#!/bin/sh\n"), mode: governedMountExecFileMode},
	)
	smallLimitSpec := []byte{1, 0, 0, 0, 1, 0, 10, 120, 120, 120, 120, 120, 120, 120, 120, 120, 120}
	halfCut := len(rawValid) / 2
	return []mountArchiveFuzzSeed{
		{spec: specOne, raw: rawValid, cut: 0, limits: 0xffff},
		{spec: specTwo, raw: rawValid, cut: 0, limits: 0xffff},
		{spec: specOne, raw: []byte("not gzip"), cut: 0, limits: 0xffff},
		{spec: specTwo, raw: rawDuplicate, cut: 0, limits: 0xffff},
		{spec: specOne, raw: rawTraversal, cut: 0, limits: 0xffff},
		{spec: specTwo, raw: rawLink, cut: 0, limits: 0xffff},
		{spec: specOne, raw: rawConflict, cut: 0, limits: 0xffff},
		{spec: specTwo, raw: rawFileUnderFile, cut: 0, limits: 0xffff},
		{spec: specOne, raw: rawConflictFileFirst, cut: 0, limits: 0xffff},
		{spec: specTwo, raw: rawAbsolute, cut: 0, limits: 0xffff},
		{spec: specOne, raw: rawExec, cut: 0, limits: 0xffff},
		{spec: smallLimitSpec, raw: rawValid, cut: 0, limits: 0},
		{spec: smallLimitSpec, raw: rawValid, cut: 0, limits: 0x00ff},
		{spec: smallLimitSpec, raw: rawValid, cut: 0, limits: 0xff00},
		{spec: specOne, raw: rawValid[:halfCut], cut: 0, limits: 0xffff},
		{spec: specTwo, raw: rawValid, cut: 1, limits: 0xffff},
		{spec: specOne, raw: rawValid, cut: 5, limits: 0xffff},
		{spec: specTwo, raw: rawValid, cut: -1, limits: 0xffff},
		{spec: specOne, raw: rawValid, cut: -512, limits: 0xffff},
		{spec: []byte{0xff, 0xff}, raw: rawValid, cut: 0, limits: 0xffff},
	}
}

// mountArchiveFuzzRawSymlink turns the single regular entry of archive into a
// symlink entry by rebuilding its tar stream as a symlink.
func mountArchiveFuzzRawSymlink(t testing.TB) []byte {
	t.Helper()
	var stream bytes.Buffer
	writer := tar.NewWriter(&stream)
	if err := writer.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "target", Mode: 0o777}); err != nil {
		t.Fatalf("write raw symlink header: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close raw symlink tar writer: %v", err)
	}
	archive, err := mountArchiveFuzzGzip(stream.Bytes())
	if err != nil {
		t.Fatalf("gzip raw symlink archive: %v", err)
	}
	return archive
}

func mountArchiveFuzzNormalizedName(name string) string {
	trimmed := strings.TrimSpace(name)
	trimmed = strings.TrimPrefix(trimmed, "./")
	return path.Clean(trimmed)
}

func mountArchiveFuzzReadTar(t *testing.T, archiveBytes []byte) []mountArchiveFuzzEntry {
	t.Helper()
	reader, err := gzip.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		t.Fatalf("accepted archive gzip reader: %v", err)
	}
	tarReader := tar.NewReader(reader)
	var entries []mountArchiveFuzzEntry
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("accepted archive tar next: %v", err)
		}
		if header == nil {
			continue
		}
		entry := mountArchiveFuzzEntry{name: mountArchiveFuzzNormalizedName(header.Name)}
		switch header.Typeflag {
		case tar.TypeDir:
			entry.dir = true
			entry.mode = governedMountDirMode
		case tar.TypeReg, tar.TypeRegA:
			entry.mode = governedMountFileMode
			if header.FileInfo().Mode().Perm()&0o111 != 0 {
				entry.mode = governedMountExecFileMode
			}
			content, readErr := io.ReadAll(tarReader)
			if readErr != nil {
				t.Fatalf("accepted archive tar body read: %v", readErr)
			}
			entry.body = content
		default:
			t.Fatalf("accepted archive contains tar entry %q of type %d", header.Name, header.Typeflag)
		}
		entries = append(entries, entry)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("accepted archive gzip close: %v", err)
	}
	return entries
}

func mountArchiveFuzzCheckAccepted(
	t *testing.T,
	label string,
	archiveBytes []byte,
	archive validatedMountArchive,
	extracted int64,
	perMountLimit int64,
	remainingTotalLimit int64,
) {
	t.Helper()
	tarEntries := mountArchiveFuzzReadTar(t, archiveBytes)
	if len(tarEntries) != len(archive.entries) {
		t.Fatalf("%s accepted archive has %d tar entries and %d validated entries", label, len(tarEntries), len(archive.entries))
	}
	files := make(map[string]mountArchiveFuzzEntry)
	dirs := make(map[string]bool)
	var totalSize int64
	for index, tarEntry := range tarEntries {
		validated := archive.entries[index]
		if tarEntry.name != validated.name {
			t.Fatalf("%s accepted archive entry %d name %q, validated name %q", label, index, tarEntry.name, validated.name)
		}
		if tarEntry.dir != validated.directory {
			t.Fatalf("%s accepted archive entry %q type dir=%t, validated dir=%t", label, tarEntry.name, tarEntry.dir, validated.directory)
		}
		if tarEntry.name == "" || path.IsAbs(tarEntry.name) || path.Clean(tarEntry.name) != tarEntry.name {
			t.Fatalf("%s accepted archive entry name %q is not relative and clean", label, tarEntry.name)
		}
		if tarEntry.name == "." || tarEntry.name == ".." || strings.HasPrefix(tarEntry.name, "../") {
			t.Fatalf("%s accepted archive entry name %q leaves the destination folder", label, tarEntry.name)
		}
		parts := strings.Split(tarEntry.name, "/")
		for prefixIndex := 1; prefixIndex < len(parts); prefixIndex++ {
			dirs[strings.Join(parts[:prefixIndex], "/")] = true
		}
		if tarEntry.dir {
			if _, isFile := files[tarEntry.name]; isFile {
				t.Fatalf("%s accepted archive name %q is both a file and a folder", label, tarEntry.name)
			}
			dirs[tarEntry.name] = true
			if validated.mode != governedMountDirMode {
				t.Fatalf("%s accepted archive folder %q mode %04o, want %04o", label, tarEntry.name, validated.mode, governedMountDirMode)
			}
			continue
		}
		if dirs[tarEntry.name] {
			t.Fatalf("%s accepted archive name %q is both a file and a folder", label, tarEntry.name)
		}
		for prefix := range files {
			if strings.HasPrefix(tarEntry.name, prefix+"/") {
				t.Fatalf("%s accepted archive file %q lies below file %q", label, tarEntry.name, prefix)
			}
		}
		if _, duplicate := files[tarEntry.name]; duplicate {
			t.Fatalf("%s accepted archive file %q comes twice", label, tarEntry.name)
		}
		if !bytes.Equal(tarEntry.body, validated.contents) {
			t.Fatalf("%s accepted archive file %q content differs from validated content", label, tarEntry.name)
		}
		if tarEntry.mode != validated.mode {
			t.Fatalf("%s accepted archive file %q mode %04o, validated mode %04o", label, tarEntry.name, tarEntry.mode, validated.mode)
		}
		files[tarEntry.name] = tarEntry
		totalSize += int64(len(tarEntry.body))
	}
	if extracted != totalSize {
		t.Fatalf("%s accepted archive extracted %d bytes, entries hold %d bytes", label, extracted, totalSize)
	}
	if extracted > perMountLimit || extracted > remainingTotalLimit {
		t.Fatalf("%s accepted archive extracted %d bytes beyond limits %d and %d", label, extracted, perMountLimit, remainingTotalLimit)
	}
	if perMountLimit-extracted < 0 || remainingTotalLimit-extracted < 0 {
		t.Fatalf("%s accepted archive remaining limits are negative for extracted %d from %d and %d",
			label, extracted, perMountLimit, remainingTotalLimit)
	}

	root := physicalTestTempDir(t)
	custody, layout := claimTestStagingCustody(t, root, "run-0123456789abcdef")
	destinationRoot := "mount"
	if err := custody.ensureDirectory(destinationRoot, governedMountDirMode); err != nil {
		t.Fatalf("%s accepted archive create destination root: %v", label, err)
	}
	if err := materializeValidatedMountEntries(t.Context(), custody, destinationRoot, archive.entries); err != nil {
		t.Fatalf("%s accepted archive materialization failed: %v", label, err)
	}
	foundFiles := make(map[string][]byte)
	foundDirs := make(map[string]bool)
	walkErr := filepath.WalkDir(layout.stageRootDir, func(current string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(layout.stageRootDir, current)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if relative == "." {
			return nil
		}
		if relative == destinationRoot {
			if !entry.IsDir() {
				return fmt.Errorf("destination root is not a directory")
			}
			return nil
		}
		if !strings.HasPrefix(relative, destinationRoot+"/") {
			return fmt.Errorf("materialized path %q lies outside the destination folder", relative)
		}
		inside := strings.TrimPrefix(relative, destinationRoot+"/")
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("materialized path %q is a symbolic link", inside)
		}
		if entry.IsDir() {
			if _, expected := dirs[inside]; !expected {
				return fmt.Errorf("materialized unexpected folder %q", inside)
			}
			assertStagedExactMode(t, current, governedMountDirMode, true)
			foundDirs[inside] = true
			return nil
		}
		expected, ok := files[inside]
		if !ok {
			return fmt.Errorf("materialized unexpected file %q", inside)
		}
		assertStagedExactMode(t, current, expected.mode, false)
		content, err := os.ReadFile(current)
		if err != nil {
			return err
		}
		foundFiles[inside] = content
		return nil
	})
	if walkErr != nil {
		t.Fatalf("%s materialized tree walk: %v", label, walkErr)
	}
	if len(foundFiles) != len(files) {
		t.Fatalf("%s materialized %d files, archive holds %d", label, len(foundFiles), len(files))
	}
	for name, expected := range files {
		content, ok := foundFiles[name]
		if !ok {
			t.Fatalf("%s materialized tree lacks file %q", label, name)
		}
		if !bytes.Equal(content, expected.body) {
			t.Fatalf("%s materialized file %q content %q, archive holds %q", label, name, content, expected.body)
		}
	}
	if len(foundDirs) != len(dirs) {
		t.Fatalf("%s materialized %d folders, archive names %d", label, len(foundDirs), len(dirs))
	}
	for name := range dirs {
		if !foundDirs[name] {
			t.Fatalf("%s materialized tree lacks folder %q", label, name)
		}
	}
}

func mountArchiveFuzzSeedResult(t testing.TB, seed mountArchiveFuzzSeed) (bool, bool) {
	t.Helper()
	rawAccepted := false
	if _, _, err := validateRuntimeMountArchive(seed.raw, maxRuntimeMountBytes, maxRuntimeMountTotalBytes); err == nil {
		rawAccepted = true
	}
	built, err := mountArchiveFuzzBuiltArchive(seed.spec, seed.cut)
	if err != nil {
		t.Fatalf("build seed archive: %v", err)
	}
	perMount, remaining := mountArchiveFuzzLimits(seed.limits)
	builtAccepted := false
	if _, _, err := validateRuntimeMountArchive(built.archive, perMount, remaining); err == nil {
		builtAccepted = true
	}
	return rawAccepted, builtAccepted
}

// FuzzMountArchiveReader checks the runtime mount archive reader and the
// materializer that writes its validated entries into staging:
//
//   - no raw or built archive makes them panic, hang or allocate out of
//     proportion to the input and the mount limits;
//   - for every accepted archive, no name leaves the destination folder, no
//     file comes twice and no name is both a file and a folder, every entry is
//     a plain file or folder, the file sizes fit the limits and the extracted
//     byte count tells the truth, and the materialized folder holds exactly
//     the archived files byte for byte and nothing else.
func FuzzMountArchiveReader(f *testing.F) {
	seeds := mountArchiveFuzzSeeds(f)
	acceptedSeeds := 0
	for _, seed := range seeds {
		f.Add(seed.spec, seed.raw, seed.cut, seed.limits)
		rawAccepted, builtAccepted := mountArchiveFuzzSeedResult(f, seed)
		if rawAccepted || builtAccepted {
			acceptedSeeds++
		}
	}
	if acceptedSeeds == 0 {
		f.Fatal("no first mount archive was accepted")
	}

	var totalInputs atomic.Uint64
	var acceptedRaw atomic.Uint64
	var acceptedBuilt atomic.Uint64
	var acceptedAny atomic.Uint64
	mountArchiveFuzzWriteStats(&totalInputs, &acceptedAny, &acceptedRaw, &acceptedBuilt)
	f.Fuzz(func(t *testing.T, spec []byte, raw []byte, cut int, limitSeed uint16) {
		totalInputs.Add(1)
		before := mountArchiveFuzzAllocatedBytes()
		rawAccepted, builtAccepted := false, false
		if archive, extracted, err := validateRuntimeMountArchive(raw, maxRuntimeMountBytes, maxRuntimeMountTotalBytes); err == nil {
			rawAccepted = true
			mountArchiveFuzzCheckAccepted(t, "raw", raw, archive, extracted, maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
		}
		built, err := mountArchiveFuzzBuiltArchive(spec, cut)
		if err != nil {
			t.Fatalf("build archive from spec %x with cut %d: %v", spec, cut, err)
		}
		perMount, remaining := mountArchiveFuzzLimits(limitSeed)
		if archive, extracted, err := validateRuntimeMountArchive(built.archive, perMount, remaining); err == nil {
			builtAccepted = true
			mountArchiveFuzzCheckAccepted(t, "built", built.archive, archive, extracted, perMount, remaining)
		}
		allocated := mountArchiveFuzzAllocatedBytes() - before
		if allowed := mountArchiveFuzzAllocationLimit(len(spec) + len(raw) + len(built.stream)); allocated > allowed {
			t.Fatalf("reading %d bytes of spec and %d bytes of raw archive allocated %d bytes, more than %d",
				len(spec), len(raw), allocated, allowed)
		}
		if rawAccepted {
			acceptedRaw.Add(1)
		}
		if builtAccepted {
			acceptedBuilt.Add(1)
		}
		if rawAccepted || builtAccepted {
			acceptedAny.Add(1)
		}
	})
}
