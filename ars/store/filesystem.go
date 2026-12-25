package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"execution-substrate/internal/pathtrust"
)

var sha256DigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type FilesystemStore struct {
	rootDir string
}

func NewFilesystemStore(rootDir string) (*FilesystemStore, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, fmt.Errorf("storage.root_dir is required")
	}

	info, err := os.Stat(rootDir)
	if err != nil {
		return nil, fmt.Errorf("stat storage root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("storage.root_dir must be a directory")
	}

	return &FilesystemStore{rootDir: rootDir}, nil
}

// The blobs lie blobFolderLevels folders below the storage root:
// sha256/<two hexadecimal digits>/<two more> (ResolvePath).
const blobFolderLevels = 3

var blobFolderPattern = regexp.MustCompile(`^[0-9a-f]{2}$`)

// CheckFolders holds the folders of the blobs that exist to the rule for the
// paths a service trusts (internal/pathtrust). ARS calls it once when it
// starts, after it accepted the storage root: a user who could write the
// root before then may have left a folder there that is still theirs, and
// could take blobs out of it.
func (s *FilesystemStore) CheckFolders() error {
	err := checkBlobFolder(filepath.Join(s.rootDir, "sha256"), blobFolderLevels)
	if errors.Is(err, os.ErrNotExist) {
		return nil // no blob was stored yet
	}
	return err
}

func checkBlobFolder(folder string, levels int) error {
	if err := pathtrust.Service("ARS").CheckItself(pathtrust.Path{Name: "the blob folder", Value: folder, Folder: true}); err != nil {
		return err
	}
	if levels == 1 {
		return nil
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		return fmt.Errorf("list the blob folder: %w", err)
	}
	for _, entry := range entries {
		if !blobFolderPattern.MatchString(entry.Name()) {
			continue // ARS never looks there
		}
		if err := checkBlobFolder(filepath.Join(folder, entry.Name()), levels-1); err != nil {
			return err
		}
	}
	return nil
}

// checkBlob holds the file of a blob to the same rule. ARS does so each time
// it looks at one: a link, a named pipe or a file of another user that was
// left in a blob folder holds no blob of ARS's.
func checkBlob(path string) error {
	return pathtrust.Service("ARS").CheckItself(pathtrust.Path{Name: "the blob", Value: path})
}

func readBlob(path string) ([]byte, error) {
	if err := checkBlob(path); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

func (s *FilesystemStore) RootDir() string {
	return s.rootDir
}

func (s *FilesystemStore) Exists(digest string) (bool, error) {
	blobPath, err := ResolvePath(s.rootDir, digest)
	if err != nil {
		return false, err
	}

	err = checkBlob(blobPath)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("look for blob: %w", err)
}

func (s *FilesystemStore) Read(digest string) ([]byte, error) {
	blobPath, err := ResolvePath(s.rootDir, digest)
	if err != nil {
		return nil, err
	}

	// TODO: This slice fully buffers blobs into memory and verifies integrity by
	// 		 hashing the entire byte stream on every read. That keeps the current
	// 		 read-only ARS contract correct for small blobs, but it is not the intended
	// 		 long-term scaling strategy. Revisit with streaming verification or explicit
	// 		 read limits before supporting larger runtime artifacts.
	data, err := readBlob(blobPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrBlobNotFound
		}
		return nil, fmt.Errorf("read blob: %w", err)
	}

	actual := DigestBytes(data)
	if actual != digest {
		return nil, BlobCorruptError{
			Digest: digest,
			Actual: actual,
		}
	}

	return data, nil
}

func (s *FilesystemStore) Write(digest string, data []byte) (bool, error) {
	blobPath, err := ResolvePath(s.rootDir, digest)
	if err != nil {
		return false, err
	}

	actual := DigestBytes(data)
	if actual != digest {
		return false, BlobDigestMismatchError{
			Digest: digest,
			Actual: actual,
		}
	}

	existing, err := readBlob(blobPath)
	if err == nil {
		existingDigest := DigestBytes(existing)
		damaged := existingDigest != digest

		// A blob is already stored at this digest, or the bytes there do not
		// match it (the blob is damaged). The content-addressed contract
		// treats the digest as authoritative, so this is an idempotent
		// success. An earlier ARS process may have stopped before syncing the
		// stored blob, or its sync may have failed, and a sync of the stored
		// file now could succeed without writing it (see durable.go). So ARS
		// writes the blob again from the uploaded bytes before it reports it
		// as stored, replacing a damaged file the same way.
		if err := WriteFileAtomically(blobPath, data, ".ars-upload-", s.rootDir); err != nil {
			return false, fmt.Errorf("store blob again: %w", err)
		}
		if damaged {
			logDamagedBlobReplaced(digest, existingDigest)
		}
		return false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("read existing blob: %w", err)
	}

	// Once writes are stopped, a new blob changes nothing on the disk, not
	// even its shard directories.
	if err := SyncFailure(); err != nil {
		return false, fmt.Errorf("store blob: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(blobPath), 0o755); err != nil {
		return false, fmt.Errorf("create blob directory: %w", err)
	}

	// The syncs reach up to the storage root, because MkdirAll may just have
	// created the shard directories.
	if err := WriteFileAtomically(blobPath, data, ".ars-upload-", s.rootDir); err != nil {
		return false, fmt.Errorf("store blob: %w", err)
	}
	return true, nil
}

type damagedBlobReplacedEvent struct {
	Event        string `json:"event"`
	Service      string `json:"service"`
	Digest       string `json:"digest"`
	ActualDigest string `json:"actual_digest"`
}

// logDamagedBlobReplaced records that an upload replaced a stored file whose
// bytes did not match the requested digest. It carries only the digests, no
// blob bytes and no caller identity, and runs after the new file is in place.
func logDamagedBlobReplaced(digest string, actualDigest string) {
	event := damagedBlobReplacedEvent{
		Event:        "damaged_blob_replaced",
		Service:      "artifact-registry",
		Digest:       digest,
		ActualDigest: actualDigest,
	}
	line, err := json.Marshal(event)
	if err != nil {
		return
	}
	log.Print(string(line))
}

func ValidateDigest(digest string) error {
	if !sha256DigestPattern.MatchString(digest) {
		return InvalidDigestError{Digest: digest}
	}
	return nil
}

func ResolvePath(rootDir string, digest string) (string, error) {
	if err := ValidateDigest(digest); err != nil {
		return "", err
	}

	sum := strings.TrimPrefix(digest, "sha256:")
	return filepath.Join(rootDir, "sha256", sum[:2], sum[2:4], digest), nil
}

func DigestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
