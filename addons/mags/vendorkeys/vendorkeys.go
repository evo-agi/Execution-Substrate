// Package vendorkeys keeps the keys of model vendors, each in a file that only
// MAGS can read: <folder>/<model API>/<key name>
// (.docs/system_overview/egress_lanes.md, section 8, "Vendor keys").
package vendorkeys

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"

	"execution-substrate/es/contract"
	"execution-substrate/addons/mags/durable"
	"execution-substrate/addons/mags/modelapi"
)

// maxKeyBytes is the longest key of any vendor.
const maxKeyBytes = 512

// formats are what a key of each model API looks like. Anthropic's keys for
// its API start with sk-ant-api; the tokens of a subscription login start
// differently, and MAGS does not take them.
var formats = map[string]*regexp.Regexp{
	modelapi.AnthropicMessages: regexp.MustCompile(`^sk-ant-api[A-Za-z0-9_-]{16,256}$`),
}

// Store is a folder of vendor keys.
type Store struct{ folder string }

// New returns the store in folder.
func New(folder string) *Store { return &Store{folder: folder} }

func (s *Store) path(api, name string) (string, error) {
	if !slices.Contains(modelapi.Known, api) {
		return "", fmt.Errorf("model API %q is unknown: use one of %q", api, modelapi.Known)
	}
	if !contract.ValidName(name) {
		return "", errors.New("a key name holds only lower-case letters, digits and hyphens, and at most 63 of them")
	}
	return filepath.Join(s.folder, api, name), nil
}

// Read returns a key. It reads the file each time, so that a replaced key
// serves the next request. An error never holds a part of the key.
func (s *Store) Read(api, name string) (string, error) {
	path, err := s.path(api, name)
	if err != nil {
		return "", err
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	owner := info.Sys().(*syscall.Stat_t).Uid
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || int(owner) != os.Geteuid() {
		return "", fmt.Errorf("%s must be a regular file of the account that runs MAGS, with mode 0600: import the key again", path)
	}
	content, err := io.ReadAll(io.LimitReader(file, maxKeyBytes+1))
	if err != nil {
		return "", err
	}
	if !formats[api].Match(content) {
		return "", fmt.Errorf("%s does not hold a key of %s: import the key again", path, api)
	}
	return string(content), nil
}

// Import stores the key that from holds, in place of an earlier key of the
// same name, and returns its fingerprint. When it returns, the key is on disk
// and serves every request that starts afterwards.
func (s *Store) Import(api, name string, from io.Reader) (string, error) {
	path, err := s.path(api, name)
	if err != nil {
		return "", err
	}
	content, err := io.ReadAll(io.LimitReader(from, maxKeyBytes+1))
	if err != nil {
		return "", fmt.Errorf("read the key: %w", err)
	}
	if n := len(content); n > 0 && content[n-1] == '\n' {
		content = content[:n-1]
	}
	if !formats[api].Match(content) {
		return "", fmt.Errorf("the input is not an API key of %s: pass the key itself, on one line, through standard input", api)
	}
	for _, folder := range []string{s.folder, filepath.Dir(path)} {
		if err := makeFolder(folder); err != nil {
			return "", err
		}
	}
	if err := durable.ReplaceFile(path, content); err != nil {
		return "", err
	}
	return Fingerprint(content), nil
}

// makeFolder makes a folder for keys unless it is there. MAGS must own it, or
// it could not read what an import by another account leaves there.
func makeFolder(folder string) error {
	if err := durable.MakeFolder(folder); err != nil {
		return err
	}
	info, err := os.Stat(folder)
	if err != nil {
		return err
	}
	if owner := info.Sys().(*syscall.Stat_t).Uid; int(owner) != os.Geteuid() {
		return fmt.Errorf("%s belongs to another account: run the import as the account that runs MAGS", folder)
	}
	return nil
}

// Missing reports whether an error of Read says that there is no such key.
func Missing(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// Fingerprint names a key without giving it away.
func Fingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return "sha256:" + hex.EncodeToString(sum[:])[:16]
}
