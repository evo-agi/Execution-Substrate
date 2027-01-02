package admission

import (
	"archive/tar"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"strings"
	"testing"

	"execution-substrate/es/ownerpolicy"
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
	} {
		t.Run(test.name, func(t *testing.T) {
			archive, _, err := validateRuntimeMountArchive(mustRuntimeMountArchiveBytes(t, mountFile("first"), test.entry), maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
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

// ES takes everything the limits allow at once: an entry of 64 names of 255
// bytes is not only accepted but staged and checked, and the file is there.
func TestRuntimeMountEntryAtBothPathLimitsIsStagedAndChecked(t *testing.T) {
	name := strings.Repeat(strings.Repeat("d", 255)+"/", 63) + strings.Repeat("f", 255)
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	body := []byte("deep")
	archive, _, err := validateRuntimeMountArchive(mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: name, typeflag: tar.TypeReg, mode: 0o644, body: body}), maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
	if err != nil {
		t.Fatal(err)
	}
	plan := resolvedMountPlan{targetPath: "/execution/mounts/config", readOnly: true}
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
			archive, _, err := validateRuntimeMountArchive(mustRuntimeMountArchiveBytes(t, test.entries...), maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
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
			archive, _, err := validateRuntimeMountArchive(mustRuntimeMountArchiveBytes(t, test.entries(test.most)...), maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
			if err != nil {
				t.Fatalf("%d entries: %v", test.most, err)
			}
			if len(archive.entries) != test.most || archive.countedEntries != 4096 {
				t.Fatalf("got %d entries counted as %d, want %d counted as 4096", len(archive.entries), archive.countedEntries, test.most)
			}
			if _, _, err := validateRuntimeMountArchive(mustRuntimeMountArchiveBytes(t, test.entries(test.most+1)...), maxRuntimeMountBytes, maxRuntimeMountTotalBytes); err == nil || err.Error() != mountsTooManyText {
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
	if _, _, err := validateRuntimeMountArchive(gzipRuntimeMountBytes(t, damaged), maxRuntimeMountBytes, maxRuntimeMountTotalBytes); err == nil || err.Error() != mountsTooManyText {
		t.Fatalf("got %v, want %q", err, mountsTooManyText)
	}
	damaged = append(stream[:4096*512:4096*512], []byte(strings.Repeat("x", 512))...)
	if _, _, err := validateRuntimeMountArchive(gzipRuntimeMountBytes(t, damaged), maxRuntimeMountBytes, maxRuntimeMountTotalBytes); err == nil || err.Error() != "mount payload archive could not be read" {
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
			_, resolved, _, err := f.service.resolveRuntimeMounts(t.Context(), f.artifact.trustModel, ownerpolicy.Run{Caller: testGrantCaller}, f.request.Invocation.Mounts)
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
		_, _, _, err := f.service.resolveRuntimeMounts(t.Context(), f.artifact.trustModel, ownerpolicy.Run{Caller: testGrantCaller}, f.request.Invocation.Mounts)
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
		_, _, _, err := f.service.resolveRuntimeMounts(t.Context(), f.artifact.trustModel, ownerpolicy.Run{Caller: testGrantCaller}, f.request.Invocation.Mounts)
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
	for _, test := range []struct {
		name  string
		entry runtimeMountArchiveEntry
		want  string
	}{
		{name: "path", entry: mountFile(strings.Repeat("d/", 64) + "f"), want: mountPathTooDeepText},
		{name: "name", entry: mountFile(strings.Repeat("n", 256)), want: mountNameTooLongText},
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
