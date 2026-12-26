package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"testing"
)

const writeChildStoreRules = "ARS_STORE_RULES_WRITE_CHILD"

var storeRulesRunIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func requireStoreRulesError(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: want an error, got nil", what)
	}
	t.Logf("%s: %v", what, err)
}

// requireStoreRulesCleanRuntimeRecord checks that the runtime record in
// runtimeDir is the 4096-byte clean record for bootID: one JSON
// object with the keys id and boot_id, then spaces only. It returns the ID.
func requireStoreRulesCleanRuntimeRecord(t *testing.T, runtimeDir string, bootID string) string {
	t.Helper()
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	data, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatalf("runtime record at %s: %v", recordPath, err)
	}
	const idPrefix = `{"id":"`
	bootSuffix := `","boot_id":"` + bootID + `"}`
	trimmed := strings.TrimRight(string(data), " ")
	if !strings.HasPrefix(trimmed, idPrefix) || !strings.HasSuffix(trimmed, bootSuffix) {
		t.Fatalf("runtime record = %q, want a clean record for boot %q", trimmed, bootID)
	}
	id := strings.TrimSuffix(strings.TrimPrefix(trimmed, idPrefix), bootSuffix)
	if len(data) != 4096 || !storeRulesRunIDPattern.MatchString(id) {
		t.Fatalf("runtime record holds %d bytes with id %q, want 4096 bytes and a run ID", len(data), id)
	}
	return id
}

func TestStoreRulesNewFilesystemStoreRefusesInvalidRoots(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("not a folder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name string
		root string
	}{
		{"empty root", ""},
		{"whitespace root", "   "},
		{"missing root", missing},
		{"file root", file},
	}
	for _, row := range rows {
		blobStore, err := NewFilesystemStore(row.root)
		requireStoreRulesError(t, row.name, err)
		if blobStore != nil {
			t.Fatalf("%s: NewFilesystemStore returned a store along with an error", row.name)
		}
	}
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if blobStore.RootDir() != root {
		t.Fatalf("RootDir = %q, want %q", blobStore.RootDir(), root)
	}
}

func TestStoreRulesDigestIsSHA256OfTheBytes(t *testing.T) {
	const want = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := DigestBytes([]byte("abc")); got != want {
		t.Fatalf("DigestBytes(abc) = %q, want %q", got, want)
	}
	const empty = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := DigestBytes(nil); got != empty {
		t.Fatalf("DigestBytes(nil) = %q, want %q", got, empty)
	}
}

func TestStoreRulesValidateDigestAcceptsOnlyLowercaseSHA256Hex(t *testing.T) {
	valid := "sha256:" + strings.Repeat("0123456789abcdef", 4)
	if err := ValidateDigest(valid); err != nil {
		t.Fatalf("ValidateDigest(%q) = %v, want nil", valid, err)
	}
	rows := []struct {
		name   string
		digest string
	}{
		{"empty digest", ""},
		{"no prefix", strings.Repeat("a", 64)},
		{"other algorithm", "sha512:" + strings.Repeat("a", 64)},
		{"short hex", "sha256:" + strings.Repeat("a", 63)},
		{"long hex", "sha256:" + strings.Repeat("a", 65)},
		{"uppercase hex", "sha256:" + strings.Repeat("A", 64)},
		{"non-hex character", "sha256:" + strings.Repeat("g", 64)},
		{"leading garbage", "xsha256:" + strings.Repeat("a", 64)},
		{"trailing newline", "sha256:" + strings.Repeat("a", 64) + "\n"},
	}
	for _, row := range rows {
		err := ValidateDigest(row.digest)
		requireStoreRulesError(t, row.name, err)
		var invalid InvalidDigestError
		if !errors.As(err, &invalid) {
			t.Fatalf("%s: error type = %T, want InvalidDigestError", row.name, err)
		}
		if invalid.Digest != row.digest {
			t.Fatalf("%s: InvalidDigestError.Digest = %q, want %q", row.name, invalid.Digest, row.digest)
		}
	}
}

func TestStoreRulesResolvePathUsesTheDocumentedBlobLayout(t *testing.T) {
	root := t.TempDir()
	digest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	got, err := ResolvePath(root, digest)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(root, "sha256", "01", "23", digest)
	if got != want {
		t.Fatalf("ResolvePath = %q, want %q", got, want)
	}
	for _, invalid := range []string{"sha512:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("g", 64)} {
		path, err := ResolvePath(root, invalid)
		requireStoreRulesError(t, "ResolvePath("+invalid+")", err)
		if path != "" {
			t.Fatalf("ResolvePath(%q) = %q along with an error", invalid, path)
		}
		var invalidErr InvalidDigestError
		if !errors.As(err, &invalidErr) {
			t.Fatalf("ResolvePath(%q) error type = %T, want InvalidDigestError", invalid, err)
		}
	}
}

func TestStoreRulesEveryBlobOperationRefusesAnInvalidDigest(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	bad := "sha256:not-a-digest"
	exists, err := blobStore.Exists(bad)
	requireStoreRulesError(t, "Exists of an invalid digest", err)
	if exists {
		t.Fatal("Exists returned true for an invalid digest")
	}
	var invalid InvalidDigestError
	if !errors.As(err, &invalid) {
		t.Fatalf("Exists error type = %T, want InvalidDigestError", err)
	}
	data, err := blobStore.Read(bad)
	requireStoreRulesError(t, "Read of an invalid digest", err)
	if data != nil {
		t.Fatalf("Read returned %q for an invalid digest", data)
	}
	if !errors.As(err, &invalid) {
		t.Fatalf("Read error type = %T, want InvalidDigestError", err)
	}
	created, err := blobStore.Write(bad, []byte("data"))
	requireStoreRulesError(t, "Write of an invalid digest", err)
	if created {
		t.Fatal("Write created a blob under an invalid digest")
	}
	if !errors.As(err, &invalid) {
		t.Fatalf("Write error type = %T, want InvalidDigestError", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("invalid digest operations left %d storage entries, want none", len(entries))
	}
}

func TestStoreRulesBlobReadReportsMissingAndCorruptBlobs(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	missing := DigestBytes([]byte("missing blob\n"))
	data, err := blobStore.Read(missing)
	requireStoreRulesError(t, "Read of a missing blob", err)
	if data != nil {
		t.Fatalf("Read of a missing blob returned %q", data)
	}
	if !errors.Is(err, ErrBlobNotFound) {
		t.Fatalf("Read of a missing blob = %v, want ErrBlobNotFound", err)
	}
	content := []byte("stored bytes\n")
	digest := DigestBytes(content)
	created, err := blobStore.Write(digest, content)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("Write of a new blob did not report it created")
	}
	path, err := ResolvePath(root, digest)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := []byte("different bytes\n")
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := blobStore.Read(digest)
	requireStoreRulesError(t, "Read of a corrupted blob", err)
	if got != nil {
		t.Fatalf("Read of a corrupted blob returned %q", got)
	}
	var corruptErr BlobCorruptError
	if !errors.As(err, &corruptErr) {
		t.Fatalf("Read of a corrupted blob error type = %T, want BlobCorruptError", err)
	}
	if corruptErr.Digest != digest {
		t.Fatalf("BlobCorruptError.Digest = %q, want %q", corruptErr.Digest, digest)
	}
	if corruptErr.Actual != DigestBytes(corrupt) {
		t.Fatalf("BlobCorruptError.Actual = %q, want %q", corruptErr.Actual, DigestBytes(corrupt))
	}
}

func TestStoreRulesBlobWriteRefusesMismatchAndReplacesDamagedStoredBlob(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	requested := DigestBytes([]byte("requested bytes\n"))
	uploaded := []byte("different bytes\n")
	created, err := blobStore.Write(requested, uploaded)
	requireStoreRulesError(t, "Write of bytes that do not match the digest", err)
	if created {
		t.Fatal("Write reported a created blob for mismatched bytes")
	}
	var mismatch BlobDigestMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("mismatch error type = %T, want BlobDigestMismatchError", err)
	}
	if mismatch.Digest != requested {
		t.Fatalf("BlobDigestMismatchError.Digest = %q, want %q", mismatch.Digest, requested)
	}
	if mismatch.Actual != DigestBytes(uploaded) {
		t.Fatalf("BlobDigestMismatchError.Actual = %q, want %q", mismatch.Actual, DigestBytes(uploaded))
	}
	exists, err := blobStore.Exists(requested)
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("Write stored mismatched bytes under the requested digest")
	}
	stored := []byte("good bytes\n")
	digest := DigestBytes(stored)
	created, err = blobStore.Write(digest, stored)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("Write of the good blob did not report it created")
	}
	path, err := ResolvePath(root, digest)
	if err != nil {
		t.Fatal(err)
	}
	damaged := []byte("damaged bytes\n")
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	wrong := []byte("bytes with another digest\n")
	created, err = blobStore.Write(digest, wrong)
	requireStoreRulesError(t, "Write of bytes that do not match the digest over a damaged stored blob", err)
	if created {
		t.Fatal("Write reported a created blob for mismatched bytes over a damaged stored blob")
	}
	var damagedMismatch BlobDigestMismatchError
	if !errors.As(err, &damagedMismatch) {
		t.Fatalf("mismatch over a damaged stored blob error type = %T, want BlobDigestMismatchError", err)
	}
	if damagedMismatch.Digest != digest {
		t.Fatalf("BlobDigestMismatchError.Digest = %q, want %q", damagedMismatch.Digest, digest)
	}
	if damagedMismatch.Actual != DigestBytes(wrong) {
		t.Fatalf("BlobDigestMismatchError.Actual = %q, want %q", damagedMismatch.Actual, DigestBytes(wrong))
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, damaged) {
		t.Fatalf("damaged stored blob after a mismatched Write = %q, want %q", got, damaged)
	}
	created, err = blobStore.Write(digest, stored)
	if err != nil {
		t.Fatalf("Write over a damaged stored blob: %v", err)
	}
	if created {
		t.Fatal("Write reported a created blob over a damaged stored blob")
	}
	got, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, stored) {
		t.Fatalf("stored blob after Write over a damaged stored blob = %q, want %q", got, stored)
	}
}

func TestStoreRulesBlobStoreCreatesOwnerOnlyFilesAndUnwritableFolders(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	previous := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(previous) })
	content := []byte("blob bytes\n")
	digest := DigestBytes(content)
	created, err := blobStore.Write(digest, content)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("Write of a new blob did not report it created")
	}
	path, err := ResolvePath(root, digest)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("blob mode = %v, want 0600", info.Mode().Perm())
	}
	for dir := filepath.Dir(path); dir != root; dir = filepath.Dir(dir) {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("blob folder %s mode = %v, want 0755", dir, info.Mode().Perm())
		}
	}
}

func TestStoreRulesCheckFoldersRefusesAnUnlistableBlobFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists a folder without read permission anyway")
	}
	blobStore, _, path := storedBlob(t, "blob content\n")
	folder := filepath.Dir(filepath.Dir(filepath.Dir(path)))
	if err := os.Chmod(folder, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(folder, 0o755) })
	err := blobStore.CheckFolders()
	requireStoreRulesError(t, "CheckFolders of an unlistable blob folder", err)
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("CheckFolders error = %v, want the permission refusal", err)
	}
}

func TestStoreRulesWithheldRegistrationsReturnsACopy(t *testing.T) {
	clearSyncFailure(t)
	withheldRegistrations = []string{registrationA}
	first := WithheldRegistrations()
	if len(first) != 1 || first[0] != registrationA {
		t.Fatalf("WithheldRegistrations() = %v, want [%s]", first, registrationA)
	}
	first[0] = registrationB
	second := WithheldRegistrations()
	if len(second) != 1 || second[0] != registrationA {
		t.Fatalf("WithheldRegistrations() after a caller changed the result = %v, want [%s]", second, registrationA)
	}
}

func TestStoreRulesStopRefusalUnwrapsTheSyncError(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	captureLog(t)
	if err := startARS(runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("store rules sentinel failure")
	previous := syncFile
	t.Cleanup(func() { syncFile = previous })
	syncFile = func(*os.File) error { return sentinel }
	err := WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".store-rules-", storageRoot)
	requireStoreRulesError(t, "write with a failing sync", err)
	refusal := SyncFailure()
	requireStoreRulesError(t, "SyncFailure after a failed sync", refusal)
	if !errors.Is(refusal, sentinel) {
		t.Fatalf("errors.Is(SyncFailure(), sentinel) = false, SyncFailure() = %v", refusal)
	}
	var failed EarlierSyncFailedError
	if !errors.As(refusal, &failed) {
		t.Fatalf("SyncFailure type = %T, want EarlierSyncFailedError", refusal)
	}
}

func TestStoreRulesRecordFilesUseDocumentedNamesAndSize(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot, indexDir := t.TempDir(), t.TempDir(), t.TempDir()
	recordSyncs(t, filepath.Join(storageRoot, "watched"), func(_ string, isDir bool) bool { return !isDir })
	if err := startARS(runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	id := requireStoreRulesCleanRuntimeRecord(t, runtimeDir, bootA)
	runMark := filepath.Join(storageRoot, ".ars-running")
	if got := readOrAbsent(t, runMark); got == absent {
		t.Fatal("the run mark .ars-running is missing at startup")
	}
	if mark := parseRunMark(t, runMark); mark.ID != id {
		t.Fatalf("run mark holds run ID %s, want %s from the runtime record", mark.ID, id)
	}
	err := WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".store-rules-", storageRoot)
	if err == nil {
		t.Fatal("the write with a failing sync succeeded")
	}
	for _, dir := range []string{storageRoot, indexDir} {
		markerPath := filepath.Join(dir, ".ars-sync-failed")
		if _, err := os.Lstat(markerPath); err != nil {
			t.Fatalf("the marker .ars-sync-failed is missing in %s: %v", dir, err)
		}
	}
}

func TestStoreRulesRuntimeRecordIsCreatedOwnerOnly(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	previous := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(previous) })
	if err := startARS(runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(runtimeDir, runtimeRecordName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("new runtime record mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestStoreRulesRuntimeRecordKeepsTheLongestErrorThatFits(t *testing.T) {
	base, err := json.Marshal(syncFailureMarker{BootID: bootA})
	if err != nil {
		t.Fatal(err)
	}
	fits := 4096 - len(base)
	whole := syncFailureMarker{BootID: bootA, Error: strings.Repeat("a", fits)}
	encoded, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) != 4096 {
		t.Fatalf("the exact-fit marker encodes to %d bytes, want 4096", len(encoded))
	}
	long := syncFailureMarker{BootID: bootA, Error: strings.Repeat("a", fits+1)}
	page := runtimeRecordPage(long)
	if len(page) != 4096 {
		t.Fatalf("page holds %d bytes, want 4096", len(page))
	}
	var decoded syncFailureMarker
	if err := json.Unmarshal(page, &decoded); err != nil {
		t.Fatalf("page does not decode: %v", err)
	}
	if decoded.BootID != bootA {
		t.Fatalf("page boot ID = %q, want %q", decoded.BootID, bootA)
	}
	if decoded.Error != whole.Error {
		t.Fatalf("page holds %d bytes of the error, want the %d that fit", len(decoded.Error), len(whole.Error))
	}
}

func TestStoreRulesSharedLockKeepsARSOutOfItsRuntimeRecord(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	file, err := os.OpenFile(recordPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot); err == nil {
		t.Fatal("ARS started while another open file held a shared lock on its runtime record")
	}
	if runtimeRecord != nil || SyncFailure() != nil {
		t.Fatal("a refused start kept its runtime record or stopped writes")
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := startARS(runtimeDir, storageRoot); err != nil {
		t.Fatalf("start once the shared lock was released: %v", err)
	}
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure after the start = %v, want none", err)
	}
}

func TestStoreRulesWriteFileAtomicallyRenameFailureKeepsTarget(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(target, "old")
	if err := os.WriteFile(inner, []byte("old content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recordSyncs(t, filepath.Join(root, "watched"), nil)
	err := WriteFileAtomically(target, []byte("new content\n"), ".store-rules-", root)
	requireStoreRulesError(t, "rename onto a directory", err)
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatalf("%s is no longer a directory after a refused rename", target)
	}
	if got := readOrAbsent(t, inner); got != "old content\n" {
		t.Fatalf("%s holds %q after a refused rename", inner, got)
	}
	requireNoTemporaryFiles(t, root, ".store-rules-")
}

func TestStoreRulesWriteFileAtomicallyWriteFailureKeepsOldFile(t *testing.T) {
	if root := os.Getenv(writeChildStoreRules); root != "" {
		clearSyncFailure(t)
		var limit syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		limit.Cur = 4
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "file")
		err := WriteFileAtomically(path, []byte("new content\n"), ".store-rules-", root)
		requireStoreRulesError(t, "write under a small file size limit", err)
		if got := readOrAbsent(t, path); got != "old content\n" {
			t.Fatalf("%s holds %q after a failed write", path, got)
		}
		requireNoTemporaryFiles(t, root, ".store-rules-")
		return
	}
	root := t.TempDir()
	path := filepath.Join(root, "file")
	if err := os.WriteFile(path, []byte("old content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(os.Args[0], "-test.run=^TestStoreRulesWriteFileAtomicallyWriteFailureKeepsOldFile$", "-test.count=1", "-test.v")
	command.Dir = t.TempDir()
	command.Env = append(os.Environ(), writeChildStoreRules+"="+root)
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: TestStoreRulesWriteFileAtomicallyWriteFailureKeepsOldFile ") {
		t.Fatalf("child process: %v\n%s", err, output)
	}
}

func TestStoreRulesRemovedRuntimeRecordIsReportedAsMissing(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	captureLog(t)
	if err := startARS(runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(runtimeDir, runtimeRecordName)); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(storageRoot, "file")
	err := WriteFileAtomically(target, []byte("content\n"), ".store-rules-", storageRoot)
	requireStoreRulesError(t, "write after the runtime record path was removed", err)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("write error = %v, want the missing runtime record to be reported as not existing", err)
	}
	if got := readOrAbsent(t, target); got != absent {
		t.Fatalf("%s holds %q after the refused write", target, got)
	}
	requireNoTemporaryFiles(t, storageRoot, ".store-rules-")
}

func TestStoreRulesRuntimeDirRefusedAddsRebootAdvice(t *testing.T) {
	base := errors.New("runtime directory refusal")
	err := RuntimeDirRefused(base)
	requireStoreRulesError(t, "RuntimeDirRefused", err)
	if !errors.Is(err, base) {
		t.Fatalf("RuntimeDirRefused = %v, want the original refusal wrapped", err)
	}
	if !strings.Contains(err.Error(), "make a new runtime directory") {
		t.Fatalf("RuntimeDirRefused = %v, want the advice about a new runtime directory", err)
	}
}

func TestStoreRulesStorageDirectoriesAreCleanedAndNamedOnce(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	recordSyncs(t, filepath.Join(storageRoot, "watched"), func(string, bool) bool { return true })
	if err := startARS(runtimeDir, storageRoot+"/", storageRoot); err != nil {
		t.Fatal(err)
	}
	if len(markerDirs) != 1 || markerDirs[0] != storageRoot {
		t.Fatalf("marker directories = %v, want [%s]", markerDirs, storageRoot)
	}
	var markerWrites []string
	previous := writeMarkerFile
	t.Cleanup(func() { writeMarkerFile = previous })
	writeMarkerFile = func(path string, payload []byte) error {
		markerWrites = append(markerWrites, path)
		return previous(path, payload)
	}
	err := WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".store-rules-", storageRoot)
	requireStoreRulesError(t, "write with a failing sync", err)
	wantMarker := filepath.Join(storageRoot, syncFailureMarkerName)
	if len(markerWrites) != 1 || markerWrites[0] != wantMarker {
		t.Fatalf("marker writes = %v, want [%s]", markerWrites, wantMarker)
	}
}

func TestStoreRulesRuntimeRecordHoldsRunIDAndBootIDWithoutStorageDirs(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir := t.TempDir()
	if err := OpenSyncFailureRecords(runtimeDir); err != nil {
		t.Fatal(err)
	}
	requireStoreRulesCleanRuntimeRecord(t, runtimeDir, bootA)
}

func TestStoreRulesStartRefusalNamesEachRecordedFailure(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	writeRuntimeRecordAt(t, runtimeDir, runtimeRecordPage(syncFailureMarker{BootID: bootA, Error: "first failure"}))
	payload, err := json.Marshal(syncFailureMarker{BootID: bootA, Error: "second failure"})
	if err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(storageRoot, syncFailureMarkerName)
	if err := os.WriteFile(second, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	logged := captureLog(t)
	if err := restartARS(t, runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	err = SyncFailure()
	requireStoreRulesError(t, "start with two recorded failures", err)
	if !strings.Contains(err.Error(), "first failure; second failure") {
		t.Fatalf("SyncFailure() = %v, want both failures joined with a semicolon", err)
	}
	if !strings.Contains(logged.String(), "first failure; second failure") {
		t.Fatalf("log = %q, want both failures joined with a semicolon", logged.String())
	}
}

func TestStoreRulesFailedWriteClosesItsTemporaryFile(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	captureLog(t)
	previousSyncFile := syncFile
	t.Cleanup(func() { syncFile = previousSyncFile })
	syncFailure := errors.New("synthetic sync failure")
	syncFile = func(*os.File) error { return syncFailure }
	runtime.GC()
	previousGC := debug.SetGCPercent(-1)
	t.Cleanup(func() { debug.SetGCPercent(previousGC) })
	var saved syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &saved); err != nil {
		t.Fatal(err)
	}
	lowered := saved
	if lowered.Cur > 64 {
		lowered.Cur = 64
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lowered); err != nil {
		t.Fatal(err)
	}
	var fillers []*os.File
	release := func() {
		for _, file := range fillers {
			_ = file.Close()
		}
		fillers = nil
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &saved)
	}
	t.Cleanup(release)
	for {
		file, err := os.Open(os.DevNull)
		if err != nil {
			if !errors.Is(err, syscall.EMFILE) {
				t.Fatalf("filling descriptors: %v", err)
			}
			break
		}
		fillers = append(fillers, file)
	}
	if len(fillers) == 0 {
		t.Fatal("no descriptor was opened for the filler files")
	}
	if err := fillers[0].Close(); err != nil {
		t.Fatal(err)
	}
	fillers = fillers[1:]
	for attempt := 1; attempt <= 2; attempt++ {
		clearSyncFailure(t)
		err := WriteFileAtomically(filepath.Join(root, "file"), []byte("new content\n"), ".store-rules-", root)
		requireStoreRulesError(t, "failed write attempt", err)
		if !errors.Is(err, syncFailure) {
			t.Fatalf("attempt %d: error = %v, want the sync failure sentinel", attempt, err)
		}
	}
	release()
	requireNoTemporaryFiles(t, root, ".store-rules-")
}

func TestStoreRulesDirectorySyncConfirmsOnlyWhenToldTo(t *testing.T) {
	clearSyncFailure(t)
	dir := t.TempDir()
	setPendingRegistration(registrationA)
	t.Cleanup(func() { setPendingRegistration("") })
	if err := syncDirectory(dir, true); err != nil {
		t.Fatal(err)
	}
	if got := pendingRegistration; got != "" {
		t.Fatalf("pending registration after a confirming sync = %q, want empty", got)
	}
	setPendingRegistration(registrationA)
	if err := syncDirectory(dir, false); err != nil {
		t.Fatal(err)
	}
	if got := pendingRegistration; got != registrationA {
		t.Fatalf("pending registration after a non-confirming sync = %q, want %q", got, registrationA)
	}
}

func TestStoreRulesWriteRuntimeRecordReportsAStatFailure(t *testing.T) {
	openedPath := filepath.Join(t.TempDir(), "opened")
	if err := os.WriteFile(openedPath, []byte("record\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	record, err := os.OpenFile(openedPath, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := record.Close(); err != nil {
		t.Fatal(err)
	}
	targetPath := filepath.Join(t.TempDir(), runtimeRecordName)
	previous := overwriteRuntimeRecord
	t.Cleanup(func() { overwriteRuntimeRecord = previous })
	overwriteRuntimeRecord = func(_ *os.File, page []byte) (int, error) { return len(page), nil }
	err = writeRuntimeRecord(record, targetPath, blankRuntimeRecord())
	requireStoreRulesError(t, "writeRuntimeRecord with a record whose Stat fails", err)
	if !errors.Is(err, os.ErrClosed) {
		t.Fatalf("writeRuntimeRecord error = %v, want the closed record's Stat error", err)
	}
}

func TestStoreRulesEarlierBootRuntimeRecordIsClearedWithoutStorageDirs(t *testing.T) {
	useBootID(t, bootB)
	clearSyncFailure(t)
	runtimeDir := t.TempDir()
	stale := syncFailureMarker{BootID: bootA, Error: "earlier boot failure"}
	writeRuntimeRecordAt(t, runtimeDir, runtimeRecordPage(stale))
	if err := OpenSyncFailureRecords(runtimeDir); err != nil {
		t.Fatal(err)
	}
	if refusal := SyncFailure(); refusal != nil {
		t.Fatalf("SyncFailure after an earlier boot's record = %v, want none", refusal)
	}
	id := requireStoreRulesCleanRuntimeRecord(t, runtimeDir, bootB)
	marker, found := readRuntimeRecord(t, runtimeDir)
	if found {
		t.Fatalf("runtime record still holds %+v after an earlier boot's record was cleared", marker)
	}
	if marker.ID != id {
		t.Fatalf("runtime record = %+v, want the clean record with run ID %s", marker, id)
	}
}

func TestStoreRulesPendingRegistrationClearsBeforeTheLastSyncUnlocks(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	path := filepath.Join(root, "index.json")
	previous := syncFile
	t.Cleanup(func() { syncFile = previous })
	previousProcs := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(previousProcs) })
	for attempt := 1; attempt <= 5; attempt++ {
		started := make(chan struct{})
		read := make(chan string, 1)
		done := make(chan struct{})
		inserted := false
		syncFile = func(f *os.File) error {
			info, err := f.Stat()
			if err != nil {
				return err
			}
			if info.IsDir() && !inserted {
				inserted = true
				go func() {
					attempted := syncLock.TryLock()
					close(started)
					for !attempted {
						attempted = syncLock.TryLock()
					}
					read <- pendingRegistration
					syncLock.Unlock()
					close(done)
				}()
				<-started
			}
			return nil
		}
		err := writeFileAtomically(path, []byte("{}\n"), ".store-rules-", root, registrationA)
		if err != nil {
			t.Fatal(err)
		}
		seen := <-read
		<-done
		if seen != "" {
			t.Fatalf("attempt %d: pending registration after the last sync unlocked = %q, want empty", attempt, seen)
		}
	}
}

func TestStoreRulesSyncDirectoriesRefusesARootItCannotReach(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	previous := syncFile
	t.Cleanup(func() { syncFile = previous })
	syncFile = func(*os.File) error { return nil }
	err := syncDirectoriesUpTo(string(filepath.Separator), root, false)
	requireStoreRulesError(t, "syncDirectoriesUpTo with a root below the directory", err)
}

func TestStoreRulesTemporaryFileCloseErrorFailsTheWrite(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	target := filepath.Join(root, "file")
	previous := syncFile
	t.Cleanup(func() { syncFile = previous })
	syncFile = func(f *os.File) error {
		if err := f.Close(); err != nil {
			return err
		}
		return nil
	}
	err := WriteFileAtomically(target, []byte("content\n"), ".store-rules-", root)
	requireStoreRulesError(t, "write when closing the temporary file fails", err)
	if !errors.Is(err, os.ErrClosed) {
		t.Fatalf("WriteFileAtomically error = %v, want the close error", err)
	}
	if got := readOrAbsent(t, target); got != absent {
		t.Fatalf("%s holds %q after a failed close", target, got)
	}
	requireNoTemporaryFiles(t, root, ".store-rules-")
}

func TestStoreRulesDirectoryCloseErrorDoesNotFailTheSync(t *testing.T) {
	clearSyncFailure(t)
	dir := t.TempDir()
	previous := syncFile
	t.Cleanup(func() { syncFile = previous })
	syncFile = func(f *os.File) error {
		if err := f.Close(); err != nil {
			return err
		}
		return nil
	}
	if err := syncDirectory(dir, false); err != nil {
		t.Fatalf("syncDirectory with a close error = %v, want nil", err)
	}
}
