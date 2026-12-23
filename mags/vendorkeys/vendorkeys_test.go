package vendorkeys

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/internal/testroot"
	"execution-substrate/mags/contract"
)

// testKey has the form of a key and is none.
const testKey = "sk-ant-api00-stand-in-key-for-tests"

const api = contract.AnthropicMessages

func TestAnImportedKeyServesTheNextRead(t *testing.T) {
	t.Parallel()

	folder := filepath.Join(t.TempDir(), "keys")
	store := New(folder)
	if _, err := store.Read(api, "dev"); !Missing(err) {
		t.Fatalf("a key before its import: %v", err)
	}
	fingerprint, err := store.Import(api, "dev", strings.NewReader(testKey+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint != Fingerprint([]byte(testKey)) || len(fingerprint) != len("sha256:")+16 {
		t.Errorf("fingerprint %q", fingerprint)
	}
	if got, err := store.Read(api, "dev"); err != nil || got != testKey {
		t.Fatalf("Read = %q, %v", got, err)
	}
	if _, err := store.Import(api, "dev", strings.NewReader(testKey+"-2")); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Read(api, "dev"); err != nil || got != testKey+"-2" {
		t.Fatalf("Read after a second import = %q, %v", got, err)
	}
	if _, err := store.Read(api, "other"); !Missing(err) {
		t.Fatalf("a key of another name: %v", err)
	}
	for path, mode := range map[string]os.FileMode{
		folder: os.ModeDir | 0o700, filepath.Join(folder, api): os.ModeDir | 0o700, filepath.Join(folder, api, "dev"): 0o600,
	} {
		if info, err := os.Lstat(path); err != nil || info.Mode() != mode {
			t.Errorf("%s: %v, %v", path, info, err)
		}
	}
}

func TestWhatIsNotAKeyIsNotImported(t *testing.T) {
	t.Parallel()

	for name, input := range map[string]string{
		"nothing":                 "",
		"a line break":            "\n",
		"a subscription token":    "sk-ant-oat01-stand-in-token-for-tests",
		"an administration key":   "sk-ant-admin01-stand-in-key-for-tests",
		"another vendor's key":    "sk-stand-in-key-for-tests-of-another-vendor",
		"a short key":             "sk-ant-api00-short",
		"two lines":               testKey + "\n" + testKey + "\n",
		"two line breaks":         testKey + "\n\n",
		"a carriage return":       testKey + "\r\n",
		"a space before":          " " + testKey,
		"a space after":           testKey + " ",
		"a header after":          testKey + "\r\nX-Other: 1",
		"quotes":                  `"` + testKey + `"`,
		"a key without an end":    "sk-ant-api" + strings.Repeat("a", 257),
		"a very long line of key": "sk-ant-api" + strings.Repeat("a", 1<<20),
	} {
		store := New(filepath.Join(t.TempDir(), "keys"))
		_, err := store.Import(api, "dev", strings.NewReader(input))
		if err == nil {
			t.Errorf("%s: imported", name)
			continue
		}
		if strings.Contains(err.Error(), "stand-in") {
			t.Errorf("%s: the error shows the input: %v", name, err)
		}
		if _, err := store.Read(api, "dev"); !Missing(err) {
			t.Errorf("%s: left a file: %v", name, err)
		}
	}
}

func TestNamesNeverLeaveTheFolder(t *testing.T) {
	t.Parallel()

	store := New(filepath.Join(t.TempDir(), "keys"))
	for _, place := range []struct{ api, name string }{{"other", "dev"}, {"..", "dev"}, {"", "dev"}, {api, "../dev"}, {api, ""}, {api, ".."}, {api, "dev.new"}, {api, "Dev"}} {
		if _, err := store.Import(place.api, place.name, strings.NewReader(testKey)); err == nil {
			t.Errorf("%q/%q: imported", place.api, place.name)
		}
		if _, err := store.Read(place.api, place.name); err == nil || Missing(err) {
			t.Errorf("%q/%q: %v", place.api, place.name, err)
		}
	}
}

func TestAKeyFileThatOthersCouldHaveIsNotUsed(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(path string) error{
		"readable by the group": func(path string) error { return os.Chmod(path, 0o640) },
		"readable by others":    func(path string) error { return os.Chmod(path, 0o604) },
		"writable by the group": func(path string) error { return os.Chmod(path, 0o620) },
		"a link": func(path string) error {
			return errors.Join(os.Rename(path, path+"x"), os.Symlink(path+"x", path))
		},
		"a folder":     func(path string) error { return errors.Join(os.Remove(path), os.Mkdir(path, 0o700)) },
		"empty":        func(path string) error { return os.WriteFile(path, nil, 0o600) },
		"another text": func(path string) error { return os.WriteFile(path, []byte("private text"), 0o600) },
		"a line break": func(path string) error { return os.WriteFile(path, []byte(testKey+"\n"), 0o600) },
	} {
		folder := filepath.Join(t.TempDir(), "keys")
		store := New(folder)
		if _, err := store.Import(api, "dev", strings.NewReader(testKey)); err != nil {
			t.Fatal(err)
		}
		if err := change(filepath.Join(folder, api, "dev")); err != nil {
			t.Fatal(err)
		}
		if got, err := store.Read(api, "dev"); err == nil {
			t.Errorf("%s: read %q", name, got)
		} else if strings.Contains(err.Error(), "stand-in") || strings.Contains(err.Error(), "private") {
			t.Errorf("%s: the error shows the content: %v", name, err)
		}
	}
}

func TestAKeyOfAnotherAccountIsNotUsed(t *testing.T) {
	// Only root can give a file away.
	if !testroot.ContinueAsRoot(t) {
		return
	}

	folder := filepath.Join(t.TempDir(), "keys")
	store := New(folder)
	if _, err := store.Import(api, "dev", strings.NewReader(testKey)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join(folder, api, "dev"), 12345, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(api, "dev"); err == nil {
		t.Error("a key file of another account is used")
	}
	for _, path := range []string{filepath.Join(folder, api), folder} {
		if err := os.Chown(path, 12345, -1); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Import(api, "dev", strings.NewReader(testKey)); err == nil || !strings.Contains(err.Error(), "belongs to another account") {
			t.Errorf("an import into %s of another account: %v", path, err)
		}
		if err := os.Chown(path, 0, -1); err != nil {
			t.Fatal(err)
		}
	}
}
