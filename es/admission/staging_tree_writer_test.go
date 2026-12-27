package admission

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The order is by name at each level, so a folder is followed by all that lies
// below it. Plain string order would put "a-b" between "a" and "a/b".
func TestCompareTreePathsKeepsAFolderTogether(t *testing.T) {
	want := []string{"a", "a/b", "a/b/c", "a/b/d", "a/c", "a-b", "a-b/a", "ab", "b/z", "c", "é/a"}
	for i, a := range want {
		for j, b := range want {
			if got := compareTreePaths(a, b); (got < 0) != (i < j) || (got > 0) != (i > j) {
				t.Errorf("compareTreePaths(%q, %q) = %d, want the order of %d and %d", a, b, got, i, j)
			}
		}
	}
}

// ES stages the same tree whatever the order of an archive's entries, and
// holds open only the folders on the way to the entry it stages: here the
// mount's contents and at most 63 more.
func TestMountStagingHoldsOnlyTheFoldersOnTheWay(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	var entries []validatedMountEntry
	var want []string
	add := func(entry validatedMountEntry) {
		entries = append(entries, entry)
		want = append(want, entry.name)
	}
	deep := strings.Repeat("d/", 62)
	for index := range 5 {
		for _, folder := range []string{"", "a/", "a-b/", "a/b/", "y/" + deep, "z/" + deep} {
			add(validatedMountEntry{name: fmt.Sprintf("%sfile-%d", folder, index), mode: governedMountFileMode, contents: []byte(fmt.Sprint(folder, index))})
		}
	}
	add(validatedMountEntry{name: "a", directory: true})
	add(validatedMountEntry{name: "empty/folder", directory: true})
	rand.Shuffle(len(entries), func(i, j int) { entries[i], entries[j] = entries[j], entries[i] })
	given := slices.Clone(entries)

	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	const contents = "mounts/00/contents"
	if err := custody.ensureDirectory(contents, governedMountDirMode); err != nil {
		t.Fatal(err)
	}
	before, most := openCustodyTestDescriptorCount(t, custody), 0
	beforeStagingChildRegistrationStatForTest = func(string, int, bool) { most = max(most, openCustodyTestDescriptorCount(t, custody)-before) }
	defer func() { beforeStagingChildRegistrationStatForTest = nil }()
	if err := materializeValidatedMountEntries(t.Context(), custody, contents, entries); err != nil {
		t.Fatal(err)
	}
	// contents, 63 folders and the file.
	if most != 65 {
		t.Errorf("staging held %d descriptors at once, want 65", most)
	}
	if after := openCustodyTestDescriptorCount(t, custody); after != before {
		t.Errorf("%d descriptors before, %d after", before, after)
	}
	for index := range entries {
		if entries[index].name != given[index].name {
			t.Fatal("staging changed the order of the entries it was given")
		}
	}
	if err := custody.revalidateBeforeHandoff(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		path := filepath.Join(layout.stageRootDir, contents, entry.name)
		if entry.directory {
			assertStagedExactMode(t, path, governedMountDirMode, true)
			continue
		}
		assertStagedExactMode(t, path, governedMountFileMode, false)
		assertFileContent(t, path, string(entry.contents))
	}
}

// Staging closes what it holds also when it stops at an entry, and refuses a
// name that would lead out of the mount.
func TestMountStagingThatStopsClosesItsFolders(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	for name, last := range map[string]validatedMountEntry{
		"a file that is there already": {name: "a/b/c", mode: governedMountFileMode},
		"a file where a folder is":     {name: "a/b", mode: governedMountFileMode},
		"a folder where a file is":     {name: "a/b/c/d", directory: true},
		"a file below another file":    {name: "a/b/c/d", mode: governedMountFileMode},
		"a folder above the mount":     {name: "a/../../x", directory: true},
		"a file above the mount":       {name: "../x", mode: governedMountFileMode},
		"a file with an unproved mode": {name: "a/x", mode: 0o600 | os.ModeSetuid},
		"a file with an empty name":    {name: "a/", mode: governedMountFileMode},
		"a folder with a name missing": {name: "a//b", directory: true},
		"a file named like its folder": {name: "a/.", mode: governedMountFileMode},
	} {
		t.Run(name, func(t *testing.T) {
			custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
			if err := custody.ensureDirectory("mounts/00/contents", governedMountDirMode); err != nil {
				t.Fatal(err)
			}
			before := openCustodyTestDescriptorCount(t, custody)
			entries := []validatedMountEntry{{name: "a/b/c", mode: governedMountFileMode, contents: []byte("kept")}, last}
			if err := materializeValidatedMountEntries(t.Context(), custody, "mounts/00/contents", entries); err == nil {
				t.Fatal("staging accepted the entry")
			}
			if after := openCustodyTestDescriptorCount(t, custody); after != before {
				t.Fatalf("%d descriptors before, %d after", before, after)
			}
			if _, err := os.Lstat(filepath.Join(layout.mountsStageRootDir, "00", "x")); !os.IsNotExist(err) {
				t.Fatalf("staging wrote outside the mount: %v", err)
			}
		})
	}
}

// Staging refuses an entry by the names it is given and by its own record of
// what it created, before it asks the file system. A folder that someone put in
// the place of one of ES's keeps its mode, and ES closes it again.
func TestMountStagingRefusesByItsOwnRecord(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	const contents = "mounts/00/contents"
	for name, tc := range map[string]struct {
		entry validatedMountEntry
		want  string
	}{
		"a file that is there already": {validatedMountEntry{name: "a/file"}, "already owned"},
		"a file where a folder is":     {validatedMountEntry{name: "a"}, "already owned"},
		"a folder where a file is":     {validatedMountEntry{name: "a/file", directory: true}, "conflicts with an owned child"},
		"a folder above the mount":     {validatedMountEntry{name: "a/../b", directory: true}, "invalid component"},
		"a file above the mount":       {validatedMountEntry{name: "a/.."}, "invalid component"},
		"a folder that was replaced":   {validatedMountEntry{name: "a", directory: true}, "was replaced"},
	} {
		t.Run(name, func(t *testing.T) {
			custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
			if err := custody.ensureDirectory(contents, governedMountDirMode); err != nil {
				t.Fatal(err)
			}
			if err := materializeValidatedMountEntries(t.Context(), custody, contents, []validatedMountEntry{{name: "a/file", mode: governedMountExecFileMode}}); err != nil {
				t.Fatal(err)
			}
			folder := filepath.Join(layout.stageRootDir, contents, "a")
			if tc.want == "was replaced" {
				if err := errors.Join(os.Rename(folder, folder+"-moved"), os.Mkdir(folder, 0o700)); err != nil {
					t.Fatal(err)
				}
			}
			before := openCustodyTestDescriptorCount(t, custody)
			writer, err := custody.newTreeWriter(contents, governedMountDirMode)
			if err != nil {
				t.Fatal(err)
			}
			if tc.entry.directory {
				err = writer.enterDirectory(tc.entry.name)
			} else {
				err = writer.writeFile(tc.entry.name, nil, governedMountFileMode)
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want a refusal with %q", err, tc.want)
			}
			if err := writer.close(); err != nil {
				t.Error(err)
			}
			if after := openCustodyTestDescriptorCount(t, custody); after != before {
				t.Errorf("%d descriptors before, %d after", before, after)
			}
			if tc.want == "was replaced" {
				assertStagedExactMode(t, folder, 0o700, true)
			}
		})
	}
}

// A folder that is moved away while ES stages into it is refused before the
// handoff, although ES still writes into the folder it opened.
func TestHandoffValidationRefusesAMountFolderReplacedWhileItIsStaged(t *testing.T) {
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	if err := custody.ensureDirectory("mounts/00/contents", governedMountDirMode); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(layout.mountsStageRootDir, "00", "contents", "a")
	beforeStagingChildRegistrationStatForTest = func(path string, _ int, _ bool) {
		if strings.HasSuffix(path, "/a/one") {
			if err := os.Rename(folder, folder+"-moved"); err != nil {
				t.Error(err)
			}
			if err := os.Mkdir(folder, governedMountDirMode); err != nil {
				t.Error(err)
			}
		}
	}
	defer func() { beforeStagingChildRegistrationStatForTest = nil }()
	entries := []validatedMountEntry{{name: "a/one", mode: governedMountFileMode}, {name: "a/two", mode: governedMountFileMode}}
	if err := materializeValidatedMountEntries(t.Context(), custody, "mounts/00/contents", entries); err != nil {
		t.Fatal(err)
	}
	if created, err := os.ReadDir(folder); err != nil || len(created) != 0 {
		t.Fatalf("staging followed the folder's name: %v, %v", created, err)
	}
	if err := custody.revalidateBeforeHandoff(t.Context()); err == nil {
		t.Fatal("the handoff validation accepted a replaced mount folder")
	}
}
