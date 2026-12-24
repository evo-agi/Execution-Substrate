package index

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"execution-substrate/ars/store"
)

const (
	descriptorDigestIndexRules = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	otherDiscoveryIndexRules   = "sha256:5555555555555555555555555555555555555555555555555555555555555555"
	otherDescriptorIndexRules  = "sha256:6666666666666666666666666666666666666666666666666666666666666666"
)

func requireIndexRulesError(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: want an error, got nil", what)
	}
	t.Logf("%s: %v", what, err)
}

func writeIndexRulesFile(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func entryJSONIndexRules(t *testing.T, entries map[string]Entry) string {
	t.Helper()
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestIndexRulesReadAndLoadRefuseMissingOrBlankIndexPath(t *testing.T) {
	calls := replaceIndexWrite(t, true)
	missing := filepath.Join(t.TempDir(), "missing.json")
	rows := []struct {
		name string
		path string
		want string
	}{
		{"blank path", "", "storage.index_file"},
		{"whitespace path", "   ", "storage.index_file"},
		{"missing file", missing, missing},
	}
	for _, row := range rows {
		entries, err := Read(row.path)
		requireIndexRulesError(t, "Read of a "+row.name, err)
		if entries != nil {
			t.Fatalf("%s: Read returned entries along with an error", row.name)
		}
		if !strings.Contains(err.Error(), row.want) {
			t.Fatalf("%s: Read error = %v, want %q", row.name, err, row.want)
		}
		loaded, err := Load(row.path)
		requireIndexRulesError(t, "Load of a "+row.name, err)
		if loaded != nil {
			t.Fatalf("%s: Load returned an index along with an error", row.name)
		}
		if !strings.Contains(err.Error(), row.want) {
			t.Fatalf("%s: Load error = %v, want %q", row.name, err, row.want)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("refused Loads called writeIndexFile %d times, want none", len(*calls))
	}
}

func TestIndexRulesIndexDecodeRejectsUnknownFieldsAndMalformedTrailingData(t *testing.T) {
	entry := Entry{
		ArtifactDigest:   testArtifactDigest,
		DiscoveryDigest:  testDiscoveryDigest,
		DescriptorDigest: descriptorDigestIndexRules,
		CreatedAt:        "2026-12-23T00:00:00Z",
	}
	doc := map[string]any{
		testArtifactDigest: map[string]any{
			"artifact_digest":   entry.ArtifactDigest,
			"discovery_digest":  entry.DiscoveryDigest,
			"descriptor_digest": entry.DescriptorDigest,
			"created_at":        entry.CreatedAt,
			"extra":             1,
		},
	}
	unknown, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name    string
		content string
		want    string
	}{
		{"unknown field", string(unknown), "unknown field"},
		{"malformed trailing data", "{}\n{\"broken\":", "trailing data"},
		{"trailing object", "{} {}", "trailing data"},
	}
	calls := replaceIndexWrite(t, true)
	for _, row := range rows {
		path := filepath.Join(t.TempDir(), "index.json")
		writeIndexRulesFile(t, path, row.content)
		entries, err := Read(path)
		requireIndexRulesError(t, "Read of "+row.name, err)
		if entries != nil {
			t.Fatalf("%s: Read returned entries along with an error", row.name)
		}
		if !strings.Contains(err.Error(), row.want) {
			t.Fatalf("%s: Read error = %v, want %q", row.name, err, row.want)
		}
		loaded, err := Load(path)
		requireIndexRulesError(t, "Load of "+row.name, err)
		if loaded != nil {
			t.Fatalf("%s: Load returned an index along with an error", row.name)
		}
		if !strings.Contains(err.Error(), row.want) {
			t.Fatalf("%s: Load error = %v, want %q", row.name, err, row.want)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("refused Loads called writeIndexFile %d times, want none", len(*calls))
	}
}

func TestIndexRulesLookupReturnsStoredEntryAndRefusesInvalidDigest(t *testing.T) {
	path := writeEmptyIndex(t)
	fileIndex, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{
		ArtifactDigest:   testArtifactDigest,
		DiscoveryDigest:  testDiscoveryDigest,
		DescriptorDigest: descriptorDigestIndexRules,
		CreatedAt:        "2026-12-23T00:00:00Z",
	}
	created, err := fileIndex.Register(entry)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("Register of a new entry did not report it created")
	}
	got, found, err := fileIndex.Lookup(testArtifactDigest)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("Lookup did not find the registered entry")
	}
	if got != entry {
		t.Fatalf("Lookup = %+v, want %+v", got, entry)
	}
	if fileIndex.Path() != path {
		t.Fatalf("Path = %q, want %q", fileIndex.Path(), path)
	}
	empty, found, err := fileIndex.Lookup("not-a-digest")
	requireIndexRulesError(t, "Lookup of an invalid digest", err)
	if found {
		t.Fatal("Lookup found an entry for an invalid digest")
	}
	if empty != (Entry{}) {
		t.Fatalf("Lookup returned %+v along with an error", empty)
	}
	var invalid store.InvalidDigestError
	if !errors.As(err, &invalid) {
		t.Fatalf("Lookup error type = %T, want InvalidDigestError", err)
	}
}

func TestIndexRulesRegisterReportsIdempotentRegistrationAndConflicts(t *testing.T) {
	path := writeEmptyIndex(t)
	fileIndex, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	calls := replaceIndexWrite(t, false)
	first := Entry{
		ArtifactDigest:   testArtifactDigest,
		DiscoveryDigest:  testDiscoveryDigest,
		DescriptorDigest: descriptorDigestIndexRules,
		CreatedAt:        "2026-12-23T00:00:00Z",
	}
	created, err := fileIndex.Register(first)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("Register of a new entry did not report it created")
	}
	if len(*calls) != 1 {
		t.Fatalf("writes = %d, want 1", len(*calls))
	}
	same := first
	same.CreatedAt = "2026-12-24T00:00:00Z"
	created, err = fileIndex.Register(same)
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatal("idempotent Register reported a new entry")
	}
	if len(*calls) != 1 {
		t.Fatalf("idempotent Register wrote the index (%d writes), want none", len(*calls))
	}
	got, found, err := fileIndex.Lookup(testArtifactDigest)
	if err != nil {
		t.Fatal(err)
	}
	if !found || got != first {
		t.Fatalf("Lookup after idempotent Register = %+v, %v, want %+v", got, found, first)
	}
	conflicts := []struct {
		name  string
		entry Entry
	}{
		{
			"different discovery digest",
			Entry{
				ArtifactDigest:   testArtifactDigest,
				DiscoveryDigest:  otherDiscoveryIndexRules,
				DescriptorDigest: descriptorDigestIndexRules,
				CreatedAt:        first.CreatedAt,
			},
		},
		{
			"different descriptor digest",
			Entry{
				ArtifactDigest:   testArtifactDigest,
				DiscoveryDigest:  testDiscoveryDigest,
				DescriptorDigest: otherDescriptorIndexRules,
				CreatedAt:        first.CreatedAt,
			},
		},
	}
	for _, row := range conflicts {
		created, err := fileIndex.Register(row.entry)
		requireIndexRulesError(t, row.name, err)
		if created {
			t.Fatalf("%s: Register reported a new entry", row.name)
		}
		var conflict ConflictError
		if !errors.As(err, &conflict) {
			t.Fatalf("%s: error type = %T, want ConflictError", row.name, err)
		}
		if conflict.ArtifactDigest != testArtifactDigest {
			t.Fatalf("%s: ConflictError.ArtifactDigest = %q, want %q", row.name, conflict.ArtifactDigest, testArtifactDigest)
		}
		wantMessage := "artifact " + testArtifactDigest + " already registered with different digests"
		if err.Error() != wantMessage {
			t.Fatalf("%s: error = %q, want %q", row.name, err.Error(), wantMessage)
		}
		if len(*calls) != 1 {
			t.Fatalf("%s: Register wrote the index (%d writes), want none", row.name, len(*calls))
		}
		got, found, err := fileIndex.Lookup(testArtifactDigest)
		if err != nil {
			t.Fatal(err)
		}
		if !found || got != first {
			t.Fatalf("%s: Lookup = %+v, %v, want original %+v", row.name, got, found, first)
		}
	}
	second := Entry{
		ArtifactDigest:  testOtherDigest,
		DiscoveryDigest: testDiscoveryDigest,
		CreatedAt:       "2026-12-23T00:00:00Z",
	}
	created, err = fileIndex.Register(second)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("Register of a second entry did not report it created")
	}
	if len(*calls) != 2 {
		t.Fatalf("writes = %d, want 2", len(*calls))
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Count() != 2 {
		t.Fatalf("reloaded Count = %d, want 2", reloaded.Count())
	}
	gotFirst, foundFirst, err := reloaded.Lookup(first.ArtifactDigest)
	if err != nil {
		t.Fatal(err)
	}
	gotSecond, foundSecond, err := reloaded.Lookup(second.ArtifactDigest)
	if err != nil {
		t.Fatal(err)
	}
	if !foundFirst || gotFirst != first {
		t.Fatalf("reloaded first entry = %+v, %v, want %+v", gotFirst, foundFirst, first)
	}
	if !foundSecond || gotSecond != second {
		t.Fatalf("reloaded second entry = %+v, %v, want %+v", gotSecond, foundSecond, second)
	}
}

func TestIndexRulesRegisterRefusesInvalidEntriesBeforeWriting(t *testing.T) {
	path := writeEmptyIndex(t)
	fileIndex, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	calls := replaceIndexWrite(t, true)
	rows := []struct {
		name         string
		entry        Entry
		want         string
		invalidError bool
	}{
		{
			"invalid artifact digest",
			Entry{
				ArtifactDigest:   "bad",
				DiscoveryDigest:  testDiscoveryDigest,
				DescriptorDigest: descriptorDigestIndexRules,
				CreatedAt:        "2026-12-23T00:00:00Z",
			},
			"validate artifact index key",
			true,
		},
		{
			"invalid descriptor digest",
			Entry{
				ArtifactDigest:   testArtifactDigest,
				DiscoveryDigest:  testDiscoveryDigest,
				DescriptorDigest: "bad",
				CreatedAt:        "2026-12-23T00:00:00Z",
			},
			"descriptor_digest",
			true,
		},
		{
			"invalid discovery digest",
			Entry{
				ArtifactDigest:   testArtifactDigest,
				DiscoveryDigest:  "bad",
				DescriptorDigest: descriptorDigestIndexRules,
				CreatedAt:        "2026-12-23T00:00:00Z",
			},
			"discovery_digest",
			true,
		},
		{
			"missing discovery digest",
			Entry{
				ArtifactDigest:   testArtifactDigest,
				DiscoveryDigest:  "",
				DescriptorDigest: descriptorDigestIndexRules,
				CreatedAt:        "2026-12-23T00:00:00Z",
			},
			"discovery_digest",
			false,
		},
	}
	for _, row := range rows {
		created, err := fileIndex.Register(row.entry)
		requireIndexRulesError(t, row.name, err)
		if created {
			t.Fatalf("%s: Register reported a new entry", row.name)
		}
		if !strings.Contains(err.Error(), row.want) {
			t.Fatalf("%s: Register error = %v, want %q", row.name, err, row.want)
		}
		if row.invalidError {
			var invalid store.InvalidDigestError
			if !errors.As(err, &invalid) {
				t.Fatalf("%s: error type = %T, want InvalidDigestError", row.name, err)
			}
		}
		if fileIndex.Count() != 0 {
			t.Fatalf("%s: Count = %d, want 0", row.name, fileIndex.Count())
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("refused Registrations called writeIndexFile %d times, want none", len(*calls))
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("index on disk changed after refused Registrations: %q, want %q", after, before)
	}
}

func TestIndexRulesRegisterFillsBlankCreatedAtWithUTCRFC3339(t *testing.T) {
	previousLocal := time.Local
	time.Local = time.FixedZone("StoreRules", 2*60*60)
	t.Cleanup(func() { time.Local = previousLocal })
	rows := []struct {
		name      string
		digest    string
		createdAt string
	}{
		{"empty created_at", testArtifactDigest, ""},
		{"whitespace created_at", testOtherDigest, "   "},
	}
	for _, row := range rows {
		path := writeEmptyIndex(t)
		fileIndex, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		calls := replaceIndexWrite(t, false)
		entry := Entry{
			ArtifactDigest:  row.digest,
			DiscoveryDigest: testDiscoveryDigest,
			CreatedAt:       row.createdAt,
		}
		created, err := fileIndex.Register(entry)
		if err != nil {
			t.Fatal(err)
		}
		if !created {
			t.Fatalf("%s: Register did not report the entry created", row.name)
		}
		if len(*calls) != 1 {
			t.Fatalf("%s: writes = %d, want 1", row.name, len(*calls))
		}
		got, found, err := fileIndex.Lookup(row.digest)
		if err != nil {
			t.Fatal(err)
		}
		if !found {
			t.Fatalf("%s: Lookup did not find the registered entry", row.name)
		}
		if got.CreatedAt == "" || strings.TrimSpace(got.CreatedAt) == "" {
			t.Fatalf("%s: CreatedAt = %q, want a timestamp", row.name, got.CreatedAt)
		}
		parsed, err := time.Parse(time.RFC3339, got.CreatedAt)
		if err != nil {
			t.Fatalf("%s: CreatedAt %q does not parse as RFC3339: %v", row.name, got.CreatedAt, err)
		}
		if got.CreatedAt != parsed.UTC().Format(time.RFC3339) {
			t.Fatalf("%s: CreatedAt = %q, want UTC RFC3339 %q", row.name, got.CreatedAt, parsed.UTC().Format(time.RFC3339))
		}
	}
}

func TestIndexRulesReadAndLoadRefuseAnInvalidEntry(t *testing.T) {
	base := Entry{
		ArtifactDigest:   testArtifactDigest,
		DiscoveryDigest:  testDiscoveryDigest,
		DescriptorDigest: descriptorDigestIndexRules,
		CreatedAt:        "2026-12-23T00:00:00Z",
	}
	invalidKey := base
	invalidKey.ArtifactDigest = "not-a-digest"
	mismatched := base
	mismatched.ArtifactDigest = testOtherDigest
	invalidDescriptor := base
	invalidDescriptor.DescriptorDigest = "bad"
	invalidDiscovery := base
	invalidDiscovery.DiscoveryDigest = "bad"
	whitespaceDiscovery := base
	whitespaceDiscovery.DiscoveryDigest = "   "
	emptyArtifactDigest := base
	emptyArtifactDigest.ArtifactDigest = ""
	missingDiscovery := base
	missingDiscovery.DiscoveryDigest = ""
	blankCreatedAt := base
	blankCreatedAt.CreatedAt = "   "
	emptyCreatedAt := base
	emptyCreatedAt.CreatedAt = ""
	rows := []struct {
		name         string
		key          string
		entry        Entry
		want         string
		invalidError bool
		badDigest    string
	}{
		{"missing artifact digest", testArtifactDigest, emptyArtifactDigest, "missing artifact_digest", false, ""},
		{"invalid key", "not-a-digest", invalidKey, "validate artifact index key", true, "not-a-digest"},
		{"mismatched artifact digest", testArtifactDigest, mismatched, "mismatched artifact_digest", false, ""},
		{"invalid descriptor digest", testArtifactDigest, invalidDescriptor, "descriptor_digest", true, "bad"},
		{"invalid discovery digest", testArtifactDigest, invalidDiscovery, "discovery_digest", true, "bad"},
		{"missing discovery digest", testArtifactDigest, missingDiscovery, "missing discovery_digest", false, ""},
		{"whitespace discovery digest", testArtifactDigest, whitespaceDiscovery, "missing discovery_digest", false, ""},
		{"blank created_at", testArtifactDigest, blankCreatedAt, "created_at", false, ""},
		{"empty created_at", testArtifactDigest, emptyCreatedAt, "created_at", false, ""},
	}
	calls := replaceIndexWrite(t, true)
	for _, row := range rows {
		path := filepath.Join(t.TempDir(), "index.json")
		content := entryJSONIndexRules(t, map[string]Entry{row.key: row.entry})
		writeIndexRulesFile(t, path, content)
		entries, err := Read(path)
		requireIndexRulesError(t, "Read of an entry with "+row.name, err)
		if entries != nil {
			t.Fatalf("%s: Read returned entries along with an error", row.name)
		}
		if !strings.Contains(err.Error(), row.want) {
			t.Fatalf("%s: Read error = %v, want %q", row.name, err, row.want)
		}
		if row.invalidError {
			var invalid store.InvalidDigestError
			if !errors.As(err, &invalid) {
				t.Fatalf("%s: Read error type = %T, want InvalidDigestError", row.name, err)
			}
			if invalid.Digest != row.badDigest {
				t.Fatalf("%s: InvalidDigestError.Digest = %q, want %q", row.name, invalid.Digest, row.badDigest)
			}
		}
		loaded, err := Load(path)
		requireIndexRulesError(t, "Load of an entry with "+row.name, err)
		if loaded != nil {
			t.Fatalf("%s: Load returned an index along with an error", row.name)
		}
		if !strings.Contains(err.Error(), row.want) {
			t.Fatalf("%s: Load error = %v, want %q", row.name, err, row.want)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("refused Loads called writeIndexFile %d times, want none", len(*calls))
	}
}

func TestIndexRulesLoadWithholdsEveryNamedRegistration(t *testing.T) {
	path := writeEmptyIndex(t)
	first, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, digest := range []string{testArtifactDigest, testOtherDigest} {
		created, err := first.Register(Entry{ArtifactDigest: digest, DiscoveryDigest: testDiscoveryDigest})
		if err != nil {
			t.Fatal(err)
		}
		if !created {
			t.Fatalf("Register of %s did not report it created", digest)
		}
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var logged strings.Builder
	previousWriter, previousFlags := log.Writer(), log.Flags()
	log.SetOutput(&logged)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})
	stopWrites(t)
	withholdRegistrations(t, testArtifactDigest, testOtherDigest)
	calls := replaceIndexWrite(t, false)
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Count() != 0 {
		t.Fatalf("Count = %d, want 0", loaded.Count())
	}
	for _, digest := range []string{testArtifactDigest, testOtherDigest} {
		entry, found, err := loaded.Lookup(digest)
		if err != nil {
			t.Fatal(err)
		}
		if found || entry != (Entry{}) {
			t.Fatalf("Lookup of withheld registration %s = %+v, %v, want none", digest, entry, found)
		}
		if !strings.Contains(logged.String(), digest) {
			t.Fatalf("log = %q, want it to name the withheld registration %s", logged.String(), digest)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("Load with writes stopped called writeIndexFile %d times, want none", len(*calls))
	}
	now, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(now) != string(stored) {
		t.Fatalf("index after Load = %q, want it untouched", now)
	}
}

func TestIndexRulesParseKindAcceptsOnlyTheFourKinds(t *testing.T) {
	for _, kind := range []Kind{KindDiscovery, KindDescriptor, KindEvidence, KindManifest} {
		got, ok := ParseKind(string(kind))
		if !ok || got != kind {
			t.Fatalf("ParseKind(%q) = %q, %v, want %q, true", kind, got, ok, kind)
		}
	}
	for _, value := range []string{"", "other", "Discovery", " discovery", "manifest ", "artifact"} {
		got, ok := ParseKind(value)
		if ok || got != "" {
			t.Fatalf("ParseKind(%q) = %q, %v, want an unknown kind", value, got, ok)
		}
	}
}

func TestIndexRulesReadReturnsAnEmptyMapForNullIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.json")
	writeIndexRulesFile(t, path, "null\n")
	entries, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if entries == nil {
		t.Fatal("Read of a null index returned a nil map, want an empty map")
	}
	if len(entries) != 0 {
		t.Fatalf("Read of a null index returned %d entries, want none", len(entries))
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Count() != 0 {
		t.Fatalf("Load of a null index Count = %d, want 0", loaded.Count())
	}
	entry, found, err := loaded.Lookup(testArtifactDigest)
	if err != nil {
		t.Fatal(err)
	}
	if found || entry != (Entry{}) {
		t.Fatalf("Lookup in a null index = %+v, %v, want no entry", entry, found)
	}
}

func TestIndexRulesWhitespaceDescriptorDigestIsAccepted(t *testing.T) {
	entry := Entry{
		ArtifactDigest:   testArtifactDigest,
		DiscoveryDigest:  testDiscoveryDigest,
		DescriptorDigest: "   ",
		CreatedAt:        "2026-12-23T00:00:00Z",
	}
	path := filepath.Join(t.TempDir(), "index.json")
	writeIndexRulesFile(t, path, entryJSONIndexRules(t, map[string]Entry{testArtifactDigest: entry}))
	entries, err := Read(path)
	if err != nil {
		t.Fatalf("Read of a whitespace descriptor digest = %v, want nil", err)
	}
	if _, found := entries[testArtifactDigest]; !found {
		t.Fatal("Read of a whitespace descriptor digest lost the entry")
	}
	regPath := writeEmptyIndex(t)
	fileIndex, err := Load(regPath)
	if err != nil {
		t.Fatal(err)
	}
	created, err := fileIndex.Register(entry)
	if err != nil {
		t.Fatalf("Register of a whitespace descriptor digest = %v, want nil", err)
	}
	if !created {
		t.Fatal("Register of a whitespace descriptor digest did not report it created")
	}
}

func TestIndexRulesPersistedIndexIsIndentedAndEndsWithNewline(t *testing.T) {
	path := writeEmptyIndex(t)
	fileIndex, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{
		ArtifactDigest:   testArtifactDigest,
		DiscoveryDigest:  testDiscoveryDigest,
		DescriptorDigest: descriptorDigestIndexRules,
		CreatedAt:        "2026-12-23T00:00:00Z",
	}
	created, err := fileIndex.Register(entry)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("Register did not report the entry created")
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := json.MarshalIndent(map[string]Entry{testArtifactDigest: entry}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	expected = append(expected, '\n')
	if string(stored) != string(expected) {
		t.Fatalf("stored index = %q, want %q", stored, expected)
	}
}
