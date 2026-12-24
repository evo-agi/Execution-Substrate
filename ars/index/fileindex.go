package index

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"execution-substrate/ars/store"
)

// writeIndexFile is how the index reaches the disk, through ars/store's
// durable writes, syncFailure says whether those writes have stopped after a
// failed or interrupted sync, and withheldRegistrations names the
// registrations that were being written then and that ARS did not answer with
// success. Tests replace them to see that the index uses them.
var (
	writeIndexFile        = store.WriteIndexAtomically
	syncFailure           = store.SyncFailure
	withheldRegistrations = store.WithheldRegistrations
)

type FileIndex struct {
	path    string
	entries map[string]Entry
	mu      sync.RWMutex
}

// Read returns the entries of the artifact index at path, by artifact digest,
// checked as Load checks them. It writes nothing, unlike Load, so a command
// that only looks at an index uses Read: one that runs as root would leave
// ARS an index of root's.
func Read(path string) (map[string]Entry, error) {
	_, entries, err := readIndexFile(path)
	return entries, err
}

// readIndexFile returns the bytes of the artifact index at path and the
// entries they hold.
func readIndexFile(path string) ([]byte, map[string]Entry, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil, fmt.Errorf("storage.index_file is required")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open artifact index: %w", err)
	}

	var entries map[string]Entry
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&entries); err != nil {
		return nil, nil, fmt.Errorf("decode artifact index: %w", err)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, nil, fmt.Errorf("decode artifact index: trailing data after first JSON document")
	}

	if entries == nil {
		entries = map[string]Entry{}
	}

	for artifactDigest, entry := range entries {
		if err := validateEntry(artifactDigest, entry); err != nil {
			return nil, nil, err
		}
	}
	return data, entries, nil
}

// Load reads the artifact index at path for ARS to serve, and writes it
// again.
func Load(path string) (*FileIndex, error) {
	data, entries, err := readIndexFile(path)
	if err != nil {
		return nil, err
	}

	// An earlier ARS process may have renamed a new index into place and
	// stopped before syncing it, or its sync may have failed. This process
	// serves that index, and answers a registration it already holds as
	// registered, so the index must be on stable storage first. Syncing the
	// file found could succeed without writing it (see ars/store/durable.go),
	// so ARS writes the same bytes again as a new index and renames it into
	// place. That also proves at startup that ARS can write and open the index
	// directory, which every registration does. When ARS starts with its
	// writes stopped because an earlier process's sync failed or was
	// interrupted, it writes nothing: it serves the index for reading and
	// refuses every registration. It does not serve the registration that
	// the earlier process was writing then: that process answered it with a
	// failure or not at all, but its rename may have put it in the index
	// found.
	if syncFailure() == nil {
		if err := writeIndexFile(path, data, ".artifact-index-", filepath.Dir(path), ""); err != nil {
			return nil, fmt.Errorf("write artifact index again: %w", err)
		}
	} else {
		for _, artifactDigest := range withheldRegistrations() {
			if _, held := entries[artifactDigest]; held {
				delete(entries, artifactDigest)
				log.Printf("ARS does not serve the registration of %s, which it did not answer with success before its writes stopped; publish it again once the host rebooted", artifactDigest)
			}
		}
	}

	return &FileIndex{
		path:    path,
		entries: entries,
	}, nil
}

func (f *FileIndex) Path() string {
	return f.path
}

func (f *FileIndex) Count() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.entries)
}

func (f *FileIndex) Lookup(artifactDigest string) (Entry, bool, error) {
	if err := store.ValidateDigest(artifactDigest); err != nil {
		return Entry{}, false, err
	}

	f.mu.RLock()
	defer f.mu.RUnlock()
	entry, found := f.entries[artifactDigest]
	return entry, found, nil
}

func (f *FileIndex) Register(entry Entry) (bool, error) {
	if strings.TrimSpace(entry.CreatedAt) == "" {
		entry.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if err := validateEntry(entry.ArtifactDigest, entry); err != nil {
		return false, err
	}

	// Once a sync has failed, ARS answers no registration with success, not
	// even one it already holds: that entry may come from an index whose
	// rename never reached the disk (see ars/store/durable.go).
	if err := syncFailure(); err != nil {
		return false, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	existing, found := f.entries[entry.ArtifactDigest]
	if found {
		if sameDigestTuple(existing, entry) {
			return false, nil
		}
		return false, ConflictError{ArtifactDigest: entry.ArtifactDigest}
	}

	next := make(map[string]Entry, len(f.entries)+1)
	for artifactDigest, storedEntry := range f.entries {
		next[artifactDigest] = storedEntry
	}
	next[entry.ArtifactDigest] = entry

	if err := persistEntries(f.path, next, entry.ArtifactDigest); err != nil {
		return false, err
	}

	f.entries = next
	return true, nil
}

func validateEntry(key string, entry Entry) error {
	if err := store.ValidateDigest(key); err != nil {
		return fmt.Errorf("validate artifact index key: %w", err)
	}
	if strings.TrimSpace(entry.ArtifactDigest) == "" {
		return fmt.Errorf("artifact index entry %s is missing artifact_digest", key)
	}
	if entry.ArtifactDigest != key {
		return fmt.Errorf("artifact index entry %s has mismatched artifact_digest", key)
	}

	if strings.TrimSpace(entry.DescriptorDigest) == "" {
		entry.DescriptorDigest = ""
	} else if err := store.ValidateDigest(entry.DescriptorDigest); err != nil {
		return fmt.Errorf("artifact index entry %s has invalid descriptor_digest: %w", key, err)
	}

	if strings.TrimSpace(entry.DiscoveryDigest) == "" {
		return fmt.Errorf("artifact index entry %s is missing discovery_digest", key)
	}
	if err := store.ValidateDigest(entry.DiscoveryDigest); err != nil {
		return fmt.Errorf("artifact index entry %s has invalid discovery_digest: %w", key, err)
	}

	if strings.TrimSpace(entry.CreatedAt) == "" {
		return fmt.Errorf("artifact index entry %s is missing created_at", key)
	}

	return nil
}

func sameDigestTuple(left Entry, right Entry) bool {
	return left.ArtifactDigest == right.ArtifactDigest &&
		left.DiscoveryDigest == right.DiscoveryDigest &&
		left.DescriptorDigest == right.DescriptorDigest
}

// persistEntries writes entries as the new index, which adds the registration
// of artifactDigest.
func persistEntries(path string, entries map[string]Entry, artifactDigest string) error {
	payload, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal artifact index: %w", err)
	}
	payload = append(payload, '\n')

	if err := writeIndexFile(path, payload, ".artifact-index-", filepath.Dir(path), artifactDigest); err != nil {
		return fmt.Errorf("commit artifact index: %w", err)
	}
	return nil
}
