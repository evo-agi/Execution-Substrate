package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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

func (s *FilesystemStore) RootDir() string {
	return s.rootDir
}

func (s *FilesystemStore) Exists(digest string) (bool, error) {
	blobPath, err := ResolvePath(s.rootDir, digest)
	if err != nil {
		return false, err
	}

	_, err = os.Stat(blobPath)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("stat blob: %w", err)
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
	data, err := os.ReadFile(blobPath)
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

	existing, err := os.ReadFile(blobPath)
	if err == nil {
		existingDigest := DigestBytes(existing)
		if existingDigest != digest {
			return false, BlobCorruptError{
				Digest: digest,
				Actual: existingDigest,
			}
		}

		// A valid blob is already stored at this digest. The content-addressed
		// contract treats the digest as authoritative, so this is an idempotent
		// success. An earlier ARS process may have stopped before syncing the
		// stored blob, or its sync may have failed, and a sync of the stored
		// file now could succeed without writing it (see durable.go). So ARS
		// writes the blob again from the uploaded bytes, which equal the stored
		// ones, before it reports it as stored.
		if err := WriteFileAtomically(blobPath, data, ".ars-upload-", s.rootDir); err != nil {
			return false, fmt.Errorf("store blob again: %w", err)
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
