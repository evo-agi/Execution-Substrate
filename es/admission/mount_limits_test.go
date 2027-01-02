package admission

import (
	"archive/tar"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"strings"
	"testing"
)

// The limits as callers meet them. The tests in this file spell them out
// instead of reading the constants, so a changed constant fails here.
const (
	mountPathTooDeepText    = "mount payload archive has a path of more than 64 names: nest its folders less deeply and publish it again"
	mountNameTooLongText    = "mount payload archive has a file or folder name longer than 255 bytes: shorten the name and publish it again"
	mountsTooManyText       = "mounts have more than 4096 files and folders in total: mount fewer, or pack them into one archive file inside the mount"
	mountTargetTooLongText  = "mount target_path is longer than 512 bytes: publish the artifact with a shorter mount target"
	mountTargetLongNameText = "mount target_path has a name longer than 255 bytes: publish the artifact with a shorter mount target"
)

func mountDirectory(name string) runtimeMountArchiveEntry {
	return runtimeMountArchiveEntry{name: name, typeflag: tar.TypeDir, mode: 0o755}
}

func mountFile(name string) runtimeMountArchiveEntry {
	return runtimeMountArchiveEntry{name: name, typeflag: tar.TypeReg, mode: 0o644}
}

// numberedMountFiles returns count files next to each other.
func numberedMountFiles(count int) []runtimeMountArchiveEntry {
	entries := make([]runtimeMountArchiveEntry, 0, count)
	for index := range count {
		entries = append(entries, mountFile(fmt.Sprintf("file-%04d", index)))
	}
	return entries
}

func mountEntryPathTooLongMessage(cleaned string) string {
	shown := cleaned
	if len(shown) > 64 {
		shown = strings.ToValidUTF8(shown[:64], "") + "..."
	}
	return fmt.Sprintf(
		"mount payload archive entry %q together with its mount target is longer than 4095 bytes: "+
			"shorten the path or publish the artifact with a shorter mount target",
		shown,
	)
}

func TestShortenRuntimeMountMessagePathShortensAndMarks(t *testing.T) {
	if got := shortenRuntimeMountMessagePath("a/b"); got != "a/b..." {
		t.Fatalf("short path shown as %q, want %q", got, "a/b...")
	}
	long := strings.Repeat("é", 100)
	want := strings.Repeat("é", 32) + "..."
	if got := shortenRuntimeMountMessagePath(long); got != want {
		t.Fatalf("long path shown as %q, want %q", got, want)
	}
}

// mountPathOfBytes returns a cleaned relative path of exactly length bytes in
// names of unit. Each name holds only whole copies of unit.
func mountPathOfBytes(t *testing.T, length int, unit string) string {
	t.Helper()
	if length <= 0 || len(unit) == 0 || len(unit) > 2 {
		t.Fatal("invalid mount path fixture parameters")
	}
	maxName := 255 - 255%len(unit)
	names := 0
	for count := 1; count <= 64; count++ {
		nameBytes := length - (count - 1)
		if nameBytes < count*len(unit) || nameBytes > count*maxName {
			continue
		}
		if nameBytes%len(unit) != 0 {
			continue
		}
		names = count
		break
	}
	if names == 0 {
		t.Fatalf("cannot make a mount path of %d bytes from %q", length, unit)
	}
	units := (length - (names - 1)) / len(unit)
	parts := make([]string, names)
	for index := range names {
		count := units / names
		if index < units%names {
			count++
		}
		parts[index] = strings.Repeat(unit, count)
	}
	return strings.Join(parts, "/")
}

func mountTargetOfBytes(length int) string {
	result := "/execution/mounts"
	for len(result) < length {
		result += "/" + strings.Repeat("t", min(200, length-len(result)-1))
	}
	return result
}

func mountPathWithDoubleSlash(cleaned string) string {
	slash := strings.IndexByte(cleaned, '/')
	if slash < 0 {
		return cleaned
	}
	return cleaned[:slash+1] + "/" + cleaned[slash+1:]
}

func TestRuntimeMountArchiveLimitsNamesInOnePathAndBytesInOneName(t *testing.T) {
	folders := func(count int) string { return strings.Repeat("d/", count) }
	long := func(count int) string { return strings.Repeat("n", count) }
	for _, test := range []struct {
		name  string
		entry runtimeMountArchiveEntry
		// want is empty where ES takes the entry, under the name staged.
		want   string
		staged string
	}{
		{name: "file with 64 names", entry: mountFile(folders(63) + "f"), staged: folders(63) + "f"},
		{name: "file with 65 names", entry: mountFile(folders(64) + "f"), want: mountPathTooDeepText},
		{name: "folder with 64 names", entry: mountDirectory(folders(64)), staged: folders(63) + "d"},
		{name: "folder with 65 names", entry: mountDirectory(folders(65)), want: mountPathTooDeepText},
		{name: "64 names written with a leading dot", entry: mountFile("./" + folders(63) + "f"), staged: folders(63) + "f"},
		{name: "file name of 255 bytes", entry: mountFile("a/" + long(255)), staged: "a/" + long(255)},
		{name: "file name of 256 bytes", entry: mountFile("a/" + long(256)), want: mountNameTooLongText},
		{name: "folder name of 255 bytes", entry: mountDirectory("a/" + long(255) + "/"), staged: "a/" + long(255)},
		{name: "folder name of 256 bytes", entry: mountDirectory("a/" + long(256) + "/"), want: mountNameTooLongText},
		{name: "first folder of a path, 255 bytes", entry: mountFile(long(255) + "/b/f"), staged: long(255) + "/b/f"},
		{name: "first folder of a path, 256 bytes", entry: mountFile(long(256) + "/b/f"), want: mountNameTooLongText},
		{name: "middle folder of a path, 256 bytes", entry: mountFile("a/" + long(256) + "/f"), want: mountNameTooLongText},
		{name: "255 bytes in 128 letters", entry: mountFile(strings.Repeat("é", 127) + "e"), staged: strings.Repeat("é", 127) + "e"},
		{name: "256 bytes in 128 letters", entry: mountFile(strings.Repeat("é", 128)), want: mountNameTooLongText},
		{name: "65 names longer than the whole path", entry: mountFile(strings.Repeat(long(100)+"/", 64) + long(100)), want: mountPathTooDeepText},
		{name: "256-byte name longer than the whole path", entry: mountFile(strings.Repeat(long(255)+"/", 15) + long(256)), want: mountNameTooLongText},
	} {
		t.Run(test.name, func(t *testing.T) {
			archive, _, err := validateRuntimeMountArchive(
				mustRuntimeMountArchiveBytes(t, mountFile("first"), test.entry),
				"/execution/mounts/config",
				maxRuntimeMountBytes,
				maxRuntimeMountTotalBytes,
			)
			if test.want != "" {
				if err == nil || err.Error() != test.want {
					t.Fatalf("got %v, want %q", err, test.want)
				}
				if len(archive.entries) != 0 {
					t.Fatalf("a refused archive returned %d entries", len(archive.entries))
				}
				return
			}
			if err != nil {
				t.Fatalf("an archive at the limit was refused: %v", err)
			}
			if len(archive.entries) != 2 || archive.entries[1].name != test.staged {
				t.Fatalf("entries %+v, want the second to be %q", archive.entries, test.staged)
			}
		})
	}
}

func TestRuntimeMountArchiveLimitsTheWholePathWithItsMountTarget(t *testing.T) {
	shortTarget := "/execution/mounts/config"
	longestTarget := mountTargetOfBytes(512)
	if len(shortTarget) != 24 || len(longestTarget) != 512 {
		t.Fatalf("mount target fixture lengths are %d and %d", len(shortTarget), len(longestTarget))
	}
	for _, target := range []struct {
		name   string
		target string
	}{
		{name: "short target", target: shortTarget},
		{name: "longest target", target: longestTarget},
	} {
		t.Run(target.name, func(t *testing.T) {
			atLimit := 4095 - len(target.target) - 1
			within := mountPathOfBytes(t, atLimit, "a")
			over := mountPathOfBytes(t, atLimit+1, "a")
			twoByteWithin := mountPathOfBytes(t, atLimit, "é")
			twoByteOver := mountPathOfBytes(t, atLimit+1, "é")
			cleanedWithin := "./" + mountPathWithDoubleSlash(within)
			cleanedOver := "./" + mountPathWithDoubleSlash(over)
			oldRegularWithin := runtimeMountArchiveEntry{name: within, typeflag: tar.TypeRegA, mode: 0o644}
			oldRegularOver := runtimeMountArchiveEntry{name: over, typeflag: tar.TypeRegA, mode: 0o644}
			if len(cleanedWithin) <= 4095-len(target.target)-1 || len(cleanedOver) <= len(cleanedWithin) {
				t.Fatal("cleaned path fixture does not grow before cleaning")
			}
			for _, test := range []struct {
				name   string
				entry  runtimeMountArchiveEntry
				staged string
				want   string
			}{
				{name: "file at the limit", entry: mountFile(within), staged: within},
				{name: "file one byte over", entry: mountFile(over), want: mountEntryPathTooLongMessage(over)},
				{name: "old regular file at the limit", entry: oldRegularWithin, staged: within},
				{name: "old regular file one byte over", entry: oldRegularOver, want: mountEntryPathTooLongMessage(over)},
				{name: "two-byte names at the limit", entry: mountFile(twoByteWithin), staged: twoByteWithin},
				{name: "two-byte names one byte over", entry: mountFile(twoByteOver), want: mountEntryPathTooLongMessage(twoByteOver)},
				{name: "folder without slash at the limit", entry: mountDirectory(within), staged: within},
				{name: "folder with slash at the limit", entry: mountDirectory(within + "/"), staged: within},
				{name: "folder without slash one byte over", entry: mountDirectory(over), want: mountEntryPathTooLongMessage(over)},
				{name: "folder with slash one byte over", entry: mountDirectory(over + "/"), want: mountEntryPathTooLongMessage(over)},
				{name: "cleaned path at the limit", entry: mountFile(cleanedWithin), staged: within},
				{name: "cleaned path one byte over", entry: mountFile(cleanedOver), want: mountEntryPathTooLongMessage(over)},
			} {
				t.Run(test.name, func(t *testing.T) {
					archive, _, err := validateRuntimeMountArchive(
						mustRuntimeMountArchiveBytes(t, test.entry),
						target.target,
						maxRuntimeMountBytes,
						maxRuntimeMountTotalBytes,
					)
					if test.want != "" {
						if err == nil || err.Error() != test.want {
							t.Fatalf("got %v, want %q", err, test.want)
						}
						if len(archive.entries) != 0 {
							t.Fatalf("a refused archive returned %d entries", len(archive.entries))
						}
						return
					}
					if err != nil {
						t.Fatalf("an archive at the limit was refused: %v", err)
					}
					if len(archive.entries) != 1 || archive.entries[0].name != test.staged {
						t.Fatalf("entries %+v, want %q", archive.entries, test.staged)
					}
				})
			}
		})
	}
}

func TestRuntimeMountsUseTheMountTargetInTheWholePathLimit(t *testing.T) {
	shortTarget := "/execution/mounts/a"
	longTarget := mountTargetOfBytes(512)
	path := mountPathOfBytes(t, 3583, "a")
	if len(shortTarget)+1+len(path) > 4095 {
		t.Fatalf("short target combined length is %d", len(shortTarget)+1+len(path))
	}
	if len(longTarget)+1+len(path) != 4096 {
		t.Fatalf("long target combined length is %d", len(longTarget)+1+len(path))
	}
	archive := mustRuntimeMountArchiveBytes(t, mountFile(path))
	short := newTrustRecheckFixtureWithMountArchives(t, [][]byte{archive}, shortTarget)
	_, resolved, _, err := short.service.resolveRuntimeMounts(t.Context(), short.artifact.trustModel, short.request.Invocation.Mounts)
	if err != nil || len(resolved) != 1 {
		t.Fatalf("short target mount = %d archives, %+v; want one", len(resolved), err)
	}
	long := newTrustRecheckFixtureWithMountArchives(t, [][]byte{archive}, longTarget)
	_, _, _, err = long.service.resolveRuntimeMounts(t.Context(), long.artifact.trustModel, long.request.Invocation.Mounts)
	assertAdmissionError(t, err, http.StatusConflict, codeMountArtifactInvalid)
	if err.Message != mountEntryPathTooLongMessage(path) {
		t.Fatalf("message %q, want %q", err.Message, mountEntryPathTooLongMessage(path))
	}
}

// ES takes everything the path limits allow at once: an entry of 64 names and
// a 255-byte name whose combined path with its target is 4,095 bytes is not
// only accepted but staged and checked, and the file is there.
func TestRuntimeMountEntryAtBothPathLimitsIsStagedAndChecked(t *testing.T) {
	plan := resolvedMountPlan{targetPath: "/execution/mounts/config", readOnly: true}
	name := strings.Repeat(strings.Repeat("d", 59)+"/", 62) + strings.Repeat("d", 94) + "/" + strings.Repeat("f", 255)
	if len(plan.targetPath)+1+len(name) != 4095 {
		t.Fatalf("combined path length is %d", len(plan.targetPath)+1+len(name))
	}
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	body := []byte("deep")
	archive, _, err := validateRuntimeMountArchive(
		mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: name, typeflag: tar.TypeReg, mode: 0o644, body: body}),
		plan.targetPath,
		maxRuntimeMountBytes,
		maxRuntimeMountTotalBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := materializeValidatedRuntimeMounts(t.Context(), custody, layout, []resolvedMountPlan{plan}, []validatedMountArchive{archive}); err != nil {
		t.Fatalf("stage the deepest admitted entry: %+v", err)
	}
	if err := custody.revalidateBeforeHandoff(t.Context()); err != nil {
		t.Fatalf("check the deepest admitted entry: %v", err)
	}
	// The path is longer than Linux takes in one call, so walk it.
	root, openErr := os.OpenRoot(layout.mountsStageRootDir)
	if openErr != nil {
		t.Fatal(openErr)
	}
	defer func() { _ = root.Close() }()
	for _, folder := range append([]string{"00", "contents"}, strings.Split(name, "/")[:63]...) {
		next, err := root.OpenRoot(folder)
		if err != nil {
			t.Fatal(err)
		}
		_ = root.Close()
		root = next
	}
	if got, err := root.ReadFile(strings.Repeat("f", 255)); err != nil || string(got) != "deep" {
		t.Fatalf("the staged file holds %q, %v", got, err)
	}
}

func TestRuntimeMountArchiveCountsEveryFileAndFolderItCreates(t *testing.T) {
	for _, test := range []struct {
		name    string
		entries []runtimeMountArchiveEntry
		want    int
	}{
		{name: "empty archive", want: 0},
		{name: "one file", entries: []runtimeMountArchiveEntry{mountFile("a")}, want: 1},
		{name: "one folder", entries: []runtimeMountArchiveEntry{mountDirectory("a")}, want: 1},
		{name: "folders named only by a path", entries: []runtimeMountArchiveEntry{mountFile("a/b/c")}, want: 3},
		{name: "folders named only by a folder's path", entries: []runtimeMountArchiveEntry{mountDirectory("a/b/c")}, want: 3},
		{name: "folders named before their file", entries: []runtimeMountArchiveEntry{mountDirectory("a"), mountDirectory("a/b"), mountFile("a/b/c")}, want: 3},
		{name: "first folder named, second not", entries: []runtimeMountArchiveEntry{mountDirectory("a"), mountFile("a/b/c")}, want: 3},
		{name: "second file in a folder named only by a path", entries: []runtimeMountArchiveEntry{mountFile("a/b/c"), mountFile("a/b/d")}, want: 4},
		{name: "paths that part inside a name", entries: []runtimeMountArchiveEntry{mountFile("a/bc/d"), mountFile("a/bd/e/f")}, want: 6},
		{name: "a name that begins like a folder", entries: []runtimeMountArchiveEntry{mountDirectory("ab"), mountFile("abc/d")}, want: 3},
		{name: "a folder below a longer name", entries: []runtimeMountArchiveEntry{mountFile("abc/d"), mountDirectory("ab")}, want: 3},
		// These create nothing, and ES still walks to each of them.
		{name: "folder named again", entries: []runtimeMountArchiveEntry{mountDirectory("a"), mountDirectory("./a/"), mountDirectory("a")}, want: 3},
		{name: "folder named after its file", entries: []runtimeMountArchiveEntry{mountFile("a/b"), mountDirectory("a")}, want: 3},
		{name: "folder named after two files that part in it", entries: []runtimeMountArchiveEntry{mountFile("a/b"), mountFile("a/c"), mountDirectory("a")}, want: 4},
		{name: "folder at a branch of the names below it", entries: []runtimeMountArchiveEntry{mountFile("a/b"), mountFile("ac"), mountDirectory("a")}, want: 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			archive, _, err := validateRuntimeMountArchive(
				mustRuntimeMountArchiveBytes(t, test.entries...),
				"/execution/mounts/a",
				maxRuntimeMountBytes,
				maxRuntimeMountTotalBytes,
			)
			if err != nil {
				t.Fatal(err)
			}
			if archive.countedEntries != test.want {
				t.Fatalf("counted %d, want %d", archive.countedEntries, test.want)
			}
		})
	}
}

// The ledger that finds conflicting names also says what a name creates. It is
// compared here with the plain rule: a name creates itself and each folder on
// its path that is not there yet.
func TestMountArchiveLedgerCountsWhatEachNameCreates(t *testing.T) {
	source := rand.New(rand.NewPCG(20, 26))
	const letters = "ab"
	randomName := func() string {
		names := make([]string, 1+source.IntN(4))
		for index := range names {
			name := make([]byte, 1+source.IntN(3))
			for position := range name {
				name[position] = letters[source.IntN(len(letters))]
			}
			names[index] = string(name)
		}
		return strings.Join(names, "/")
	}
	probes := 0
	for range 3000 {
		ledger := newMountArchiveRadixLedger(&mountArchiveRadixWork{})
		present := map[string]bool{} // name to whether it is a folder
		var order []string
		for range 12 {
			name, directory := randomName(), source.IntN(2) == 0
			want, belowFile := 0, false
			for end := range len(name) + 1 {
				if end < len(name) && name[end] != '/' {
					continue
				}
				folder, exists := present[name[:end]]
				if !exists {
					want++
				}
				belowFile = belowFile || end < len(name) && exists && !folder
			}
			folder, exists := present[name]
			probe := ledger.probe(name)
			if probe.regularAncestor != belowFile {
				t.Fatalf("after %q: %q below a file = %t, want %t", order, name, probe.regularAncestor, belowFile)
			}
			if belowFile {
				continue
			}
			probes++
			if probe.created != want {
				t.Fatalf("after %q: %q creates %d, want %d", order, name, probe.created, want)
			}
			if exists && (!folder || !directory) {
				continue // ES refuses the archive here
			}
			kind := mountArchiveRadixRegular
			if directory {
				kind = mountArchiveRadixDirectory
			}
			ledger.commit(probe.commit, kind)
			for end := range len(name) {
				if name[end] == '/' {
					present[name[:end]] = true
				}
			}
			present[name] = directory
			order = append(order, name)
		}
	}
	if probes < 20000 {
		t.Fatalf("only %d names were compared", probes)
	}
}

func TestRuntimeMountArchiveLimitsFilesAndFolders(t *testing.T) {
	deepest := strings.Repeat("d/", 63)
	inDeepest := func(count int) []runtimeMountArchiveEntry {
		entries := make([]runtimeMountArchiveEntry, 0, count)
		for index := range count {
			entries = append(entries, mountFile(fmt.Sprintf("%sf%04d", deepest, index)))
		}
		return entries
	}
	repeated := func(count int) []runtimeMountArchiveEntry {
		entries := make([]runtimeMountArchiveEntry, count)
		for index := range entries {
			entries[index] = mountDirectory("same")
		}
		return entries
	}
	for _, test := range []struct {
		name    string
		entries func(int) []runtimeMountArchiveEntry
		most    int
	}{
		{name: "files", entries: numberedMountFiles, most: 4096},
		{name: "files and the 63 folders on their path", entries: inDeepest, most: 4096 - 63},
		{name: "one folder named again and again", entries: repeated, most: 4096},
	} {
		t.Run(test.name, func(t *testing.T) {
			archive, _, err := validateRuntimeMountArchive(
				mustRuntimeMountArchiveBytes(t, test.entries(test.most)...),
				"/execution/mounts/a",
				maxRuntimeMountBytes,
				maxRuntimeMountTotalBytes,
			)
			if err != nil {
				t.Fatalf("%d entries: %v", test.most, err)
			}
			if len(archive.entries) != test.most || archive.countedEntries != 4096 {
				t.Fatalf("got %d entries counted as %d, want %d counted as 4096", len(archive.entries), archive.countedEntries, test.most)
			}
			_, _, err = validateRuntimeMountArchive(
				mustRuntimeMountArchiveBytes(t, test.entries(test.most+1)...),
				"/execution/mounts/a",
				maxRuntimeMountBytes,
				maxRuntimeMountTotalBytes,
			)
			if err == nil || err.Error() != mountsTooManyText {
				t.Fatalf("%d entries: got %v, want %q", test.most+1, err, mountsTooManyText)
			}
		})
	}
}

// ES stops reading an archive at the first file or folder too many. The entry
// after it could not be read, which would be another refusal.
func TestRuntimeMountArchiveOverTheLimitIsRefusedAtTheFirstEntryTooMany(t *testing.T) {
	stream := decompressedRuntimeMountArchiveBytes(t, mustRuntimeMountArchiveBytes(t, numberedMountFiles(4097)...))
	damaged := append(stream[:4097*512:4097*512], []byte(strings.Repeat("x", 512))...)
	_, _, err := validateRuntimeMountArchive(
		gzipRuntimeMountBytes(t, damaged),
		"/execution/mounts/a",
		maxRuntimeMountBytes,
		maxRuntimeMountTotalBytes,
	)
	if err == nil || err.Error() != mountsTooManyText {
		t.Fatalf("got %v, want %q", err, mountsTooManyText)
	}
	damaged = append(stream[:4096*512:4096*512], []byte(strings.Repeat("x", 512))...)
	_, _, err = validateRuntimeMountArchive(
		gzipRuntimeMountBytes(t, damaged),
		"/execution/mounts/a",
		maxRuntimeMountBytes,
		maxRuntimeMountTotalBytes,
	)
	if err == nil || err.Error() != "mount payload archive could not be read" {
		t.Fatalf("control: got %v, want an archive ES can't read after 4096 entries", err)
	}
}

func TestRuntimeMountsShareOneFileAndFolderLimit(t *testing.T) {
	for _, test := range []struct {
		name   string
		counts []int
		want   string
	}{
		{name: "two mounts at the limit", counts: []int{4000, 96}},
		{name: "two mounts over the limit", counts: []int{4000, 97}, want: mountsTooManyText},
		{name: "third mount over the limit", counts: []int{2000, 2096, 1}, want: mountsTooManyText},
		{name: "last mount without entries at the limit", counts: []int{2000, 2096, 0}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var archives [][]byte
			var targets []string
			for index, count := range test.counts {
				archives = append(archives, mustRuntimeMountArchiveBytes(t, numberedMountFiles(count)...))
				targets = append(targets, fmt.Sprintf("/execution/mounts/m%d", index))
			}
			f := newTrustRecheckFixtureWithMountArchives(t, archives, targets...)
			_, resolved, _, err := f.service.resolveRuntimeMounts(t.Context(), f.artifact.trustModel, f.request.Invocation.Mounts)
			if test.want != "" {
				assertAdmissionError(t, err, http.StatusConflict, codeMountArtifactInvalid)
				if err.Message != test.want || resolved != nil {
					t.Fatalf("got %q and %d archives, want %q and none", err.Message, len(resolved), test.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("mounts at the shared limit: %+v", err)
			}
			for index, archive := range resolved {
				if len(archive.entries) != test.counts[index] {
					t.Fatalf("mount %d has %d entries, want %d", index, len(archive.entries), test.counts[index])
				}
			}
		})
	}
}

// The folders that only an entry's path names in one mount count against the
// next mounts too.
func TestRuntimeMountsShareTheLimitWithFoldersNamedOnlyByAPath(t *testing.T) {
	deep := mustRuntimeMountArchiveBytes(t, mountFile(strings.Repeat("d/", 63)+"f"))
	mount := func(files int) *Error {
		f := newTrustRecheckFixtureWithMountArchives(t, [][]byte{deep, mustRuntimeMountArchiveBytes(t, numberedMountFiles(files)...)},
			"/execution/mounts/a", "/execution/mounts/b")
		_, _, _, err := f.service.resolveRuntimeMounts(t.Context(), f.artifact.trustModel, f.request.Invocation.Mounts)
		return err
	}
	if err := mount(4096 - 64); err != nil {
		t.Fatalf("63 folders, their file and 4032 files: %+v", err)
	}
	if err := mount(4096 - 63); err == nil || err.Message != mountsTooManyText {
		t.Fatalf("63 folders, their file and 4033 files: %+v, want %q", err, mountsTooManyText)
	}
}

// The one-artifact, many-targets case: the same archive counts once for each
// place it is mounted, because ES stages it once for each.
func TestRuntimeMountsCountAnArchiveOnceForEachTarget(t *testing.T) {
	archive := mustRuntimeMountArchiveBytes(t, numberedMountFiles(2048)...)
	mount := func(targets ...string) *Error {
		f := newTrustRecheckFixtureWithMountArchives(t, [][]byte{archive}, targets...)
		_, _, _, err := f.service.resolveRuntimeMounts(t.Context(), f.artifact.trustModel, f.request.Invocation.Mounts)
		return err
	}
	if err := mount("/execution/mounts/a", "/execution/mounts/b"); err != nil {
		t.Fatalf("2 x 2048 files: %+v", err)
	}
	if err := mount("/execution/mounts/a", "/execution/mounts/b", "/execution/mounts/c"); err == nil || err.Message != mountsTooManyText {
		t.Fatalf("3 x 2048 files: %+v, want %q", err, mountsTooManyText)
	}
}

// A Submit whose mount breaks a limit is refused before ES claims a run root,
// stages anything or speaks to Nomad.
func TestSubmitRefusesAMountOverALimitBeforeItStagesAnything(t *testing.T) {
	longPath := mountPathOfBytes(t, 4095-24-1+1, "a")
	for _, test := range []struct {
		name  string
		entry runtimeMountArchiveEntry
		want  string
	}{
		{name: "path", entry: mountFile(strings.Repeat("d/", 64) + "f"), want: mountPathTooDeepText},
		{name: "name", entry: mountFile(strings.Repeat("n", 256)), want: mountNameTooLongText},
		{name: "whole path", entry: mountFile(longPath), want: mountEntryPathTooLongMessage(longPath)},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newTrustRecheckFixtureWithMountArchives(t, [][]byte{mustRuntimeMountArchiveBytes(t, test.entry)}, "/execution/mounts/config")
			result, err := f.service.Submit(testCallerContext(), f.request)
			assertAdmissionError(t, err, http.StatusConflict, codeMountArtifactInvalid)
			if err.Message != test.want {
				t.Fatalf("message %q, want %q", err.Message, test.want)
			}
			if result != (SubmitResult{}) || f.nomad.count() != 0 || f.egs.count() != 1 {
				t.Fatalf("result=%+v nomad=%d trust reads=%d", result, f.nomad.count(), f.egs.count())
			}
			if roots, readErr := os.ReadDir(f.stagingRoot); readErr != nil || len(roots) != 0 {
				t.Fatalf("the refused Submit left %d run roots, %v", len(roots), readErr)
			}
		})
	}
}

func TestRuntimeMountTargetLengthLimits(t *testing.T) {
	// target returns a target of length bytes in names of at most 200.
	target := func(length int) string {
		result := "/execution/mounts"
		for len(result) < length {
			result += "/" + strings.Repeat("t", min(200, length-len(result)-1))
		}
		return result
	}
	named := func(length int) string { return "/execution/mounts/" + strings.Repeat("n", length) }
	for _, test := range []struct{ name, target, want string }{
		{name: "512 bytes", target: target(512)},
		{name: "513 bytes", target: target(513), want: mountTargetTooLongText},
		{name: "512 bytes in fewer letters", target: target(510) + "é"},
		{name: "513 bytes in 512 letters", target: target(511) + "é", want: mountTargetTooLongText},
		{name: "last name of 255 bytes", target: named(255)},
		{name: "last name of 256 bytes", target: named(256), want: mountTargetLongNameText},
		{name: "middle name of 255 bytes", target: named(255) + "/x"},
		{name: "middle name of 256 bytes", target: named(256) + "/x", want: mountTargetLongNameText},
	} {
		t.Run(test.name, func(t *testing.T) {
			mounts := []RuntimeMount{{Source: MountSource{ArtifactDigest: labeledDigest("a1")}, TargetPath: test.target, ReadOnly: true}}
			err := validateRuntimeMounts(mounts)
			if test.want == "" {
				if err != nil {
					t.Fatalf("a target at the limit was refused: %+v", err)
				}
				return
			}
			assertAdmissionError(t, err, http.StatusBadRequest, codeInvalidRequest)
			if err.Message != test.want {
				t.Fatalf("message %q, want %q", err.Message, test.want)
			}
		})
	}
}

// The keyed path's binding judges the captured mounts again, by the same
// shared limit.
func TestReliableSubmitBindingSharesTheMountFileAndFolderLimit(t *testing.T) {
	// The first mount is one file below 63 folders that only its path names.
	build := func(files int) resolvedExecution {
		resolved, _, _, _, _ := reliableBindingResolvedFixture(t)
		for index, entries := range [][]runtimeMountArchiveEntry{{mountFile(strings.Repeat("d/", 63) + "f")}, numberedMountFiles(files)} {
			reliableBindingAttachMount(t, &resolved, mustRuntimeMountArchiveBytes(t, entries...),
				fmt.Sprintf("/execution/mounts/m%d", index), labeledDigest("c1"))
		}
		return resolved
	}
	if !bindingMountsValid(build(4096 - 64)) {
		t.Fatal("two mounts at the shared limit were refused")
	}
	if bindingMountsValid(build(4096 - 63)) {
		t.Fatal("two mounts over the shared limit were accepted")
	}
}

// The keyed path judges an archive path with the mount's target path.
func TestReliableSubmitBindingUsesTheMountTargetInTheWholePathLimit(t *testing.T) {
	resolved, _, _, _, _ := reliableBindingResolvedFixture(t)
	path := mountPathOfBytes(t, 3583, "a")
	archive := mustRuntimeMountArchiveBytes(t, mountFile(path))
	reliableBindingAttachMount(t, &resolved, archive, "/execution/mounts/a", labeledDigest("c1"))
	if !bindingMountsValid(resolved) {
		t.Fatal("the binding refused a path that fits with its short target")
	}
	resolved.plan.mounts[0].targetPath = mountTargetOfBytes(512)
	if len(resolved.plan.mounts[0].targetPath)+1+len(path) != 4096 {
		t.Fatalf("long target combined length is %d", len(resolved.plan.mounts[0].targetPath)+1+len(path))
	}
	if bindingMountsValid(resolved) {
		t.Fatal("the binding accepted a path over the combined limit with its target")
	}
}
