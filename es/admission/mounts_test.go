package admission

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestValidateRuntimeMountsRejectsOverlappingTargets(t *testing.T) {
	digest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	err := validateRuntimeMounts([]RuntimeMount{
		{
			Source:     MountSource{ArtifactDigest: digest},
			TargetPath: "/execution/mounts/config",
			ReadOnly:   true,
		},
		{
			Source:     MountSource{ArtifactDigest: digest},
			TargetPath: "/execution/mounts/config/env",
			ReadOnly:   true,
		},
	})
	if err == nil {
		t.Fatalf("expected overlapping runtime mounts to be rejected")
	}
	if err.Status != http.StatusConflict || err.Code != codeMountConflict {
		t.Fatal("expected mount conflict error")
	}
}

func TestValidateRuntimeMountsEnforcesCurrentMountContract(t *testing.T) {
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	mount := func(target string) RuntimeMount {
		return RuntimeMount{Source: MountSource{ArtifactDigest: digest}, TargetPath: target, ReadOnly: true}
	}
	mounts := func(targets ...string) []RuntimeMount {
		out := make([]RuntimeMount, 0, len(targets))
		for _, target := range targets {
			out = append(out, mount(target))
		}
		return out
	}
	atLimit := mounts("/execution/mounts/0", "/execution/mounts/1", "/execution/mounts/2", "/execution/mounts/3", "/execution/mounts/4", "/execution/mounts/5", "/execution/mounts/6", "/execution/mounts/7")
	if err := validateRuntimeMounts(atLimit); err != nil {
		t.Fatalf("%d mounts refused: %+v", len(atLimit), err)
	}
	assertAdmissionError(t, validateRuntimeMounts(append(atLimit, mount("/execution/mounts/8"))), http.StatusBadRequest, codeInvalidRequest)
	badDigest := mount("/execution/mounts/config")
	badDigest.Source.ArtifactDigest = "sha256:not-a-digest"
	assertAdmissionError(t, validateRuntimeMounts([]RuntimeMount{badDigest}), http.StatusBadRequest, codeInvalidRequest)
	writable := mount("/execution/mounts/config")
	writable.ReadOnly = false
	assertAdmissionError(t, validateRuntimeMounts([]RuntimeMount{writable}), http.StatusBadRequest, codeInvalidRequest)
	for _, test := range []struct{ name, target, message string }{
		{"empty", "", "mount target_path is required"},
		{"relative", "execution/mounts/config", "mount target_path must be absolute"},
		{"unclean repeat", "/execution/mounts//config", "mount target_path must already be cleaned"},
		{"unclean parent", "/execution/mounts/../mounts/config", "mount target_path must already be cleaned"},
		{"root itself", "/execution/mounts", "mount target_path must remain under /execution/mounts"},
		{"prefix sibling", "/execution/mounts2/config", "mount target_path must remain under /execution/mounts"},
		{"rewritten by Nomad", "/execution/mounts/cafe\u0301", "mount target_path " + nomadRewrittenText},
	} {
		assertFixedPublicError(t, validateRuntimeMounts([]RuntimeMount{mount(test.target)}), http.StatusBadRequest, codeInvalidRequest, test.message)
	}
	for _, targets := range [][]string{{"/execution/mounts/config", "/execution/mounts/config"}, {"/execution/mounts/config/env", "/execution/mounts/config"}, {"/execution/mounts/config", "/execution/mounts/config/env"}} {
		assertAdmissionError(t, validateRuntimeMounts(mounts(targets...)), http.StatusConflict, codeMountConflict)
	}
	if err := validateRuntimeMounts(mounts("/execution/mounts/config", "/execution/mounts/configuration")); err != nil {
		t.Fatalf("non-overlapping shared-prefix targets were refused: %+v", err)
	}
}

func TestNormalizeArchiveEntryNameEnforcesRelativeCleanPaths(t *testing.T) {
	for _, test := range []struct{ name, input, wantError string }{
		{"empty", "", "empty path"}, {"whitespace", " \t\n", "empty path"}, {"absolute", "/etc/passwd", "absolute paths"},
		{"dot", ".", "path traversal"}, {"dot dot", "..", "path traversal"}, {"parent", "../escape", "path traversal"}, {"nested parent", "a/../../b", "path traversal"},
	} {
		got, err := normalizeArchiveEntryName(test.input, "/execution/mounts/a")
		if err == nil || !strings.Contains(err.Error(), test.wantError) {
			t.Fatalf("%s: normalize %q = %q, %v; want error containing %q", test.name, test.input, got, err, test.wantError)
		}
	}
	if got, err := normalizeArchiveEntryName("./a//b", "/execution/mounts/a"); err != nil || got != "a/b" {
		t.Fatalf("normalize a cleaned path = %q, %v; want %q", got, err, "a/b")
	}
	if got, err := normalizeArchiveEntryName("a//b", "/execution/mounts/a"); err != nil || got != "a/b" {
		t.Fatalf("normalize a cleaned path with target = %q, %v; want %q", got, err, "a/b")
	}
}

func TestRemapMountArtifactPreparationErrorPreservesMountClassAndDefault(t *testing.T) {
	for _, code := range []string{codeArtifactEvidenceNotFound, codeArtifactEvidenceInvalid, codeSignerNotAllowed, codeSignerRevoked, codeArtifactRevoked} {
		got := remapMountArtifactPreparationError(&Error{Status: http.StatusForbidden, Code: code, Message: "refused: " + code})
		if got == nil || got.Status != http.StatusConflict || got.Code != codeMountArtifactInvalid || got.Message != "refused: "+code {
			t.Fatalf("%s remapped to %+v, want conflict %s with same message", code, got, codeMountArtifactInvalid)
		}
	}
	unmapped := &Error{Status: http.StatusServiceUnavailable, Code: codeArtifactEvidenceUnavailable, Message: "unavailable"}
	if got := remapMountArtifactPreparationError(unmapped); got != unmapped {
		t.Fatalf("unmapped error changed: %+v", got)
	}
}

func TestRuntimeMountArchiveValidatesThenMaterializesWithinLimits(t *testing.T) {
	root := physicalTestTempDir(t)
	archiveBytes := mustRuntimeMountArchiveBytes(t,
		runtimeMountArchiveEntry{name: "config", typeflag: tar.TypeDir, mode: 0o755},
		runtimeMountArchiveEntry{name: "config/settings.env", body: []byte("KEY=value\n"), typeflag: tar.TypeReg, mode: 0o644},
	)

	validated, extractedBytes, err := validateRuntimeMountArchive(archiveBytes, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
	if err != nil {
		t.Fatal("validate runtime mount archive failed")
	}
	if extractedBytes != int64(len("KEY=value\n")) {
		t.Fatalf("expected extracted byte count %d, got %d", len("KEY=value\n"), extractedBytes)
	}
	if len(validated.entries) != 2 || validated.entries[0].name != "config" || validated.entries[1].name != "config/settings.env" {
		t.Fatal("validated mount representation did not preserve archive entry order")
	}
	layout := executionPackageLayout{mountsStageRootDir: filepath.Join(root, "mounts")}
	if _, err := os.Stat(layout.mountsStageRootDir); !os.IsNotExist(err) {
		t.Fatal("archive validation created a staging root")
	}
	custody, claimedLayout := claimTestStagingCustody(t, root, "run-0123456789abcdef")
	layout = claimedLayout
	staged, materializeErr := materializeValidatedRuntimeMounts(
		context.Background(),
		custody,
		layout,
		[]resolvedMountPlan{{targetPath: "/execution/mounts/config", readOnly: true}},
		[]validatedMountArchive{validated},
	)
	if materializeErr != nil {
		t.Fatal("materialize validated runtime mount failed")
	}
	if len(staged) != 1 {
		t.Fatalf("expected one staged mount, got %d", len(staged))
	}

	content, err := os.ReadFile(filepath.Join(staged[0].sourceDir, "config", "settings.env"))
	if err != nil {
		t.Fatal("read extracted file failed")
	}
	if string(content) != "KEY=value\n" {
		t.Fatal("expected extracted file contents to round-trip")
	}
	assertStagedExactMode(t, filepath.Join(staged[0].sourceDir, "config", "settings.env"), governedMountFileMode, false)
}

func TestRuntimeMountMaterializationUsesWorkloadReadableModesOnlyWithinClaimedRoot(t *testing.T) {
	root := physicalTestTempDir(t)
	custody, layout := claimTestStagingCustody(t, root, "run-0123456789abcdef")
	if err := custody.writeFile("payload/private.txt", []byte("private"), stableStageFileMode); err != nil {
		t.Fatalf("stage private payload: %v", err)
	}
	if err := custody.writeFile("run/platform/es-runtime-support", []byte("executable"), stableStageExecFileMode); err != nil {
		t.Fatalf("stage private runtime support: %v", err)
	}
	archiveBytes := mustRuntimeMountArchiveBytes(t,
		runtimeMountArchiveEntry{name: "config", typeflag: tar.TypeDir, mode: 0o1750},
		runtimeMountArchiveEntry{name: "config/app.conf", typeflag: tar.TypeReg, mode: 0o2600, body: []byte("MOUNT-CONTENT\n")},
		runtimeMountArchiveEntry{name: "config/nested/tool", typeflag: tar.TypeReg, mode: 0o6751, body: []byte("#!/bin/sh\nexit 0\n")},
		runtimeMountArchiveEntry{name: "config/group-only", typeflag: tar.TypeReg, mode: 0o010, body: []byte("GROUP")},
	)
	archive, _, err := validateRuntimeMountArchive(archiveBytes, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
	if err != nil {
		t.Fatalf("validate mount archive: %v", err)
	}
	staged, materializeErr := materializeValidatedRuntimeMounts(context.Background(), custody, layout,
		[]resolvedMountPlan{{targetPath: "/execution/mounts/config", readOnly: true}},
		[]validatedMountArchive{archive})
	if materializeErr != nil {
		t.Fatalf("materialize mount: %v", materializeErr)
	}
	if len(staged) != 1 || !staged[0].readOnly || staged[0].targetPath != "/execution/mounts/config" {
		t.Fatalf("staged mount lost read-only target policy: %#v", staged)
	}
	paths := []struct {
		path      string
		mode      os.FileMode
		directory bool
	}{
		{layout.stageRootDir, stableStageDirMode, true},
		{filepath.Join(layout.stageRootDir, "payload"), stableStageDirMode, true},
		{filepath.Join(layout.stageRootDir, "payload/private.txt"), stableStageFileMode, false},
		{filepath.Join(layout.stageRootDir, "run"), stableStageDirMode, true},
		{filepath.Join(layout.stageRootDir, "run/platform"), stableStageDirMode, true},
		{filepath.Join(layout.stageRootDir, "run/platform/es-runtime-support"), stableStageExecFileMode, false},
		{layout.mountsStageRootDir, governedMountDirMode, true},
		{filepath.Join(layout.mountsStageRootDir, "00"), governedMountDirMode, true},
		{staged[0].sourceDir, governedMountDirMode, true},
		{filepath.Join(staged[0].sourceDir, "config"), governedMountDirMode, true},
		{filepath.Join(staged[0].sourceDir, "config/nested"), governedMountDirMode, true},
		{filepath.Join(staged[0].sourceDir, "config/app.conf"), governedMountFileMode, false},
		{filepath.Join(staged[0].sourceDir, "config/nested/tool"), governedMountExecFileMode, false},
		{filepath.Join(staged[0].sourceDir, "config/group-only"), 0o755, false},
	}
	for _, check := range paths {
		info := assertStagedExactMode(t, check.path, check.mode, check.directory)
		uid, gid, err := ownershipIDsFromInfo(info)
		if err != nil || uid != os.Getuid() || gid != os.Getgid() {
			t.Errorf("%s owner = %d:%d, error %v; want %d:%d", check.path, uid, gid, err, os.Getuid(), os.Getgid())
		}
	}
	for path, want := range map[string]string{
		filepath.Join(staged[0].sourceDir, "config/app.conf"):    "MOUNT-CONTENT\n",
		filepath.Join(staged[0].sourceDir, "config/nested/tool"): "#!/bin/sh\nexit 0\n",
	} {
		content, err := os.ReadFile(path)
		if err != nil || string(content) != want {
			t.Errorf("%s content = %q, error %v; want %q", path, content, err, want)
		}
	}
	if err := custody.revalidateBeforeHandoff(context.Background()); err != nil {
		t.Fatalf("complete-tree custody revalidation: %v", err)
	}
}

func TestResolvedPlanCustodyRepairMountNamesPreserveValidatedComponents(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		name := "implicit directory"
		if explicit {
			name = "explicit directory"
		}
		t.Run(name, func(t *testing.T) {
			entries := []runtimeMountArchiveEntry{}
			if explicit {
				entries = append(entries, runtimeMountArchiveEntry{name: "dir /", typeflag: tar.TypeDir, mode: 0o755})
			}
			entries = append(entries,
				runtimeMountArchiveEntry{name: "dir /a", body: []byte("space"), typeflag: tar.TypeReg, mode: 0o644},
				runtimeMountArchiveEntry{name: "dir/a", body: []byte("plain"), typeflag: tar.TypeReg, mode: 0o644},
			)
			validated, _, err := validateRuntimeMountArchive(
				mustRuntimeMountArchiveBytes(t, entries...),
				"/execution/mounts/a",
				maxRuntimeMountBytes,
				maxRuntimeMountTotalBytes,
			)
			if err != nil {
				t.Fatalf("validate distinct archive names: %v", err)
			}
			if got := validated.entries[len(validated.entries)-2].name; got != "dir /a" {
				t.Fatalf("validated name = %q", got)
			}
			root := physicalTestTempDir(t)
			custody, layout := claimTestStagingCustody(t, root, "run-0123456789abcdef")
			staged, materializeErr := materializeValidatedRuntimeMounts(context.Background(), custody, layout,
				[]resolvedMountPlan{{targetPath: "/execution/mounts/config", readOnly: true}},
				[]validatedMountArchive{validated})
			if materializeErr != nil {
				t.Fatalf("materialize validated names: %v", materializeErr)
			}
			if len(staged) != 1 {
				t.Fatalf("staged mounts = %d", len(staged))
			}
			assertFileContent(t, filepath.Join(staged[0].sourceDir, "dir ", "a"), "space")
			assertFileContent(t, filepath.Join(staged[0].sourceDir, "dir", "a"), "plain")
			if err := custody.revalidateBeforeHandoff(context.Background()); err != nil {
				t.Fatalf("revalidate exact materialized tree: %v", err)
			}
		})
	}
}

func TestRuntimeMountArchiveRejectsPathTraversalAndSymlinksBeforeMaterialization(t *testing.T) {
	testCases := []struct {
		name        string
		archive     []byte
		errorSubstr string
	}{
		{
			name: "path traversal",
			archive: mustRuntimeMountArchiveBytes(t,
				runtimeMountArchiveEntry{name: "../escape", body: []byte("oops"), typeflag: tar.TypeReg, mode: 0o644},
			),
			errorSubstr: "path traversal",
		},
		{
			name: "symlink entry",
			archive: mustRuntimeMountArchiveBytes(t,
				runtimeMountArchiveEntry{name: "config-link", typeflag: tar.TypeSymlink, linkname: "config/settings.env", mode: 0o777},
			),
			errorSubstr: "symbolic or hard links",
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := validateRuntimeMountArchive(tc.archive, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
			if err == nil {
				t.Fatalf("expected archive extraction to fail for %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.errorSubstr) {
				t.Fatal("archive refusal did not preserve the expected fixed failure class")
			}
		})
	}
}

func TestRuntimeMountArchiveRejectsUnsupportedEntriesAndMalformedStreams(t *testing.T) {
	truncated := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "file", typeflag: tar.TypeReg, mode: 0o644, body: bytes.Repeat([]byte("x"), 100)})
	truncated = gzipRuntimeMountBytes(t, decompressedRuntimeMountArchiveBytes(t, truncated)[:512+10])
	raw := func(name string, typeflag byte) []byte {
		return gzipRuntimeMountBytes(t, runtimeMountRawSpecialHeader(name, typeflag, 0))
	}
	for _, test := range []struct {
		name      string
		archive   []byte
		wantError string
	}{
		{"absolute path", mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "/etc/passwd", typeflag: tar.TypeReg, mode: 0o644, body: []byte("x")}), "absolute paths"},
		{"hardlink", mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "link", typeflag: tar.TypeLink, linkname: "config", mode: 0o644}), "symbolic or hard links"},
		{"character device", raw("char", tar.TypeChar), "special files"},
		{"block device", raw("block", tar.TypeBlock), "special files"},
		{"fifo", raw("fifo", tar.TypeFifo), "special files"},
		{"unknown type", raw("unknown", 'Z'), "unsupported entry type"},
		{"invalid gzip", []byte("not a gzip stream"), "valid tar.gz archive"},
		{"truncated file body", truncated, "file extraction failed"},
	} {
		_, _, err := validateRuntimeMountArchive(
			test.archive,
			"/execution/mounts/a",
			maxRuntimeMountBytes,
			maxRuntimeMountTotalBytes,
		)
		if err == nil || !strings.Contains(err.Error(), test.wantError) {
			t.Fatalf("%s: archive err=%v, want containing %q", test.name, err, test.wantError)
		}
	}
}

func TestRuntimeMountArchiveEntrySizeBoundsAndStreamCutInBody(t *testing.T) {
	if _, err := checkMountEntrySize(-1, 0, 10, 10); err == nil || !strings.Contains(err.Error(), "invalid file size") {
		t.Fatalf("negative entry size = %v, want invalid file size", err)
	}
	if _, err := checkMountEntrySize(10, 0, 10, 100); err != nil {
		t.Fatalf("per-mount exact size = %v, want accepted", err)
	}
	if _, err := checkMountEntrySize(11, 0, 10, 100); err == nil || !strings.Contains(err.Error(), "per-mount size limit") {
		t.Fatalf("per-mount plus one = %v, want per-mount limit", err)
	}
	archive := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "file", typeflag: tar.TypeReg, mode: 0o644, body: bytes.Repeat([]byte("x"), 100)})
	for _, totalLimit := range []int64{maxRuntimeMountTotalStreamBytes, 515} {
		_, _, _, err := validateRuntimeMountArchiveWithinBudgets(
			archive, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
			515, totalLimit, maxRuntimeMountEntries, nil,
		)
		if err == nil || err.Error() != "mount payload exceeds the per-mount decompressed-stream size limit" {
			t.Fatalf("stream cut (total %d) result = %v, want per-mount stream limit", totalLimit, err)
		}
	}
	_, _, _, err := validateRuntimeMountArchiveWithinBudgets(
		gzipRuntimeMountBytes(t, nil), "/execution/mounts/a", maxRuntimeMountBytes,
		maxRuntimeMountTotalBytes, maxRuntimeMountStreamBytes, 0, maxRuntimeMountEntries, nil,
	)
	if err == nil || err.Error() != "mount payload streams exceed the total decompressed-stream size limit" {
		t.Fatalf("zero remaining stream budget result = %v, want total stream limit", err)
	}
}

func TestMaterializeValidatedRuntimeMountsPreservesEmptyAndFailureResults(t *testing.T) {
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	staged, materializeErr := materializeValidatedRuntimeMounts(t.Context(), custody, layout, nil, nil)
	if materializeErr != nil || staged != nil {
		t.Fatalf("empty mount material = %+v, %+v; want nil, nil", staged, materializeErr)
	}
	if _, err := os.Stat(layout.mountsStageRootDir); !os.IsNotExist(err) {
		t.Fatalf("empty mount material created staging root: %v", err)
	}
	staged, materializeErr = materializeValidatedRuntimeMounts(t.Context(), custody, layout, []resolvedMountPlan{{targetPath: "/execution/mounts/config", readOnly: true}}, nil)
	assertFixedPublicError(t, materializeErr, http.StatusInternalServerError, codeSubmissionFailed, "runtime mount material did not match the resolved plan")
	if staged != nil {
		t.Fatalf("mismatched mount material staged %+v", staged)
	}
	if err := custody.ensureDirectory("contents", governedMountDirMode); err != nil {
		t.Fatal(err)
	}
	if err := materializeValidatedMountEntries(t.Context(), custody, "contents", []validatedMountEntry{{name: "blocked", contents: []byte("x"), mode: governedMountFileMode}}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		entry validatedMountEntry
		want  string
	}{
		{validatedMountEntry{name: "blocked/child", contents: []byte("x"), mode: governedMountFileMode}, "mount payload file creation failed"},
		{validatedMountEntry{name: "blocked/child", directory: true}, "mount payload directory creation failed"},
	} {
		if err := materializeValidatedMountEntries(t.Context(), custody, "contents", []validatedMountEntry{test.entry}); err == nil || err.Error() != test.want {
			t.Fatalf("blocked mount entry (directory %t) result = %v, want %q", test.entry.directory, err, test.want)
		}
	}
}

func TestResolveRuntimeMountsEnforcesMountBudgetsAndErrorMapping(t *testing.T) {
	serve := func(t *testing.T, archive []byte) (*Service, preparedArtifactFixture) {
		fixture := newPreparedArtifactFixture(t).withPayload(t, archive)
		service := fixture.service()
		service.arsClient = newResolvedPlanDependencyClient(t, resolvedPlanArtifactHandler(t, fixture, archive, nil))
		return &service, fixture
	}
	mounts := func(count int, digest string) []RuntimeMount {
		result := make([]RuntimeMount, count)
		for index := range result {
			result[index] = RuntimeMount{Source: MountSource{ArtifactDigest: digest}, TargetPath: fmt.Sprintf("/execution/mounts/m%d", index), ReadOnly: true}
		}
		return result
	}
	resolve := func(t *testing.T, archive []byte, count int) ([]resolvedMountPlan, *Error) {
		service, fixture := serve(t, archive)
		plans, _, _, err := service.resolveRuntimeMounts(context.Background(), fixture.trustModel, mounts(count, fixture.discovery.Artifact.ArtifactDigest))
		return plans, err
	}
	_, err := resolve(t, []byte("not a gzip stream"), 1)
	assertFixedPublicError(t, err, http.StatusConflict, codeMountArtifactInvalid, "mount payload must be a valid tar.gz archive")
	archive := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "large", body: bytes.Repeat([]byte{'x'}, 9<<20), typeflag: tar.TypeReg, mode: 0o644})
	_, err = resolve(t, archive, 1)
	assertFixedPublicError(t, err, http.StatusConflict, codeMountArtifactInvalid, "mount payload exceeds the per-mount size limit")
	archive = mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "body", body: bytes.Repeat([]byte{'b'}, 5<<20), typeflag: tar.TypeReg, mode: 0o644})
	plans, err := resolve(t, archive, 2)
	if err != nil || len(plans) != 2 {
		t.Fatalf("two 5 MiB mounts = %d plans, %+v; want accepted", len(plans), err)
	}
	_, err = resolve(t, archive, 7)
	assertFixedPublicError(t, err, http.StatusConflict, codeMountArtifactInvalid, "mount payloads exceed the total size limit")
	archive = mustRuntimeMountArchiveWithFormatAndTrailingBytes(t, tar.FormatUSTAR, "config", []byte("x"), bytes.Repeat([]byte{0}, 13<<20))
	plans, err = resolve(t, archive, 4)
	if err != nil || len(plans) != 4 {
		t.Fatalf("four 13 MiB stream mounts = %d plans, %+v; want accepted", len(plans), err)
	}
	_, err = resolve(t, archive, 5)
	assertFixedPublicError(t, err, http.StatusConflict, codeMountArtifactInvalid, "mount payload streams exceed the total decompressed-stream size limit")
	body := make([]byte, 5<<20)
	state := uint64(0x9e3779b97f4a7c15)
	for index := range body {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		body[index] = byte(state)
	}
	archive = mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "entropy", body: body, typeflag: tar.TypeReg, mode: 0o644})
	plans, err = resolve(t, archive, 2)
	if err != nil || len(plans) != 2 {
		t.Fatalf("two 5 MiB compressed mounts = %d plans, %+v; want accepted", len(plans), err)
	}
	t.Run("mount plan carries the artifact and payload digests", func(t *testing.T) {
		service, fixture := serve(t, mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "config", body: []byte("x"), typeflag: tar.TypeReg, mode: 0o644}))
		digest := fixture.discovery.Artifact.ArtifactDigest
		plans, _, _, err := service.resolveRuntimeMounts(context.Background(), fixture.trustModel, mounts(1, digest))
		if err != nil || len(plans) != 1 || plans[0].artifactDigest != fixture.discovery.Artifact.ArtifactDigest || plans[0].verifiedArtifactDigest != fixture.discovery.Artifact.ArtifactDigest || plans[0].payloadDigest != fixture.discovery.Payload.Digest {
			t.Fatalf("mount plan = %+v, %+v; want the digests of the artifact and its payload", plans, err)
		}
	})
}

func TestResolveRuntimeMountCompressedBudgetBoundaries(t *testing.T) {
	base := newPreparedArtifactFixture(t)
	responses := map[string]http.HandlerFunc{}
	register := func(archive []byte) string {
		fixture := base.withPayload(t, archive)
		digest := fixture.discovery.Artifact.ArtifactDigest
		responses["/v1/artifacts/"+digest+"/discovery"] = func(w http.ResponseWriter, _ *http.Request) {
			writeJSONResponse(t, w, http.StatusOK, fixture.discovery)
		}
		responses["/v1/blobs/"+fixture.discovery.Evidence.Digest+":json"] = func(w http.ResponseWriter, _ *http.Request) { writeJSONResponse(t, w, http.StatusOK, fixture.evidence) }
		responses["/v1/blobs/"+fixture.discovery.Payload.Digest+":bytes"] = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(archive) }
		return digest
	}
	digest8 := register(mustRuntimeMountArchiveOfSize(t, 8<<20))
	digest8Plus1 := register(make([]byte, 8<<20+1))
	digest4 := register(mustRuntimeMountArchiveOfSize(t, 4<<20))
	digest4Plus1 := register(mustRuntimeMountArchiveOfSize(t, 4<<20+1))
	log := newARSRequestLog()
	service := base.service()
	service.arsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.record(r.URL.Path)
		respond, ok := responses[r.URL.Path]
		if !ok {
			t.Fatalf("unexpected ARS path %q", r.URL.Path)
		}
		respond(w, r)
	}))
	resolve := func(digests ...string) ([]resolvedMountPlan, *Error) {
		mounts := make([]RuntimeMount, len(digests))
		for index, digest := range digests {
			mounts[index] = RuntimeMount{Source: MountSource{ArtifactDigest: digest}, TargetPath: fmt.Sprintf("/execution/mounts/m%d", index), ReadOnly: true}
		}
		plans, _, _, err := service.resolveRuntimeMounts(context.Background(), base.trustModel, mounts)
		return plans, err
	}
	if plans, err := resolve(digest8, digest8, digest8, digest8); err != nil || len(plans) != 4 {
		t.Fatalf("exactly 32 MiB compressed mounts = %d plans, %+v; want accepted", len(plans), err)
	}
	_, err := resolve(digest8, digest8, digest8, digest4, digest4Plus1)
	assertFixedPublicError(t, err, http.StatusConflict, codeMountArtifactInvalid, "mount payloads exceed the total size limit")
	before := log.requests()
	_, err = resolve(digest8, digest8, digest8, digest8, digest8)
	assertFixedPublicError(t, err, http.StatusConflict, codeMountArtifactInvalid, "mount payloads exceed the total size limit")
	if got := log.requests() - before; got != 4*3 {
		t.Fatalf("after four 8 MiB mounts, the over-budget mount made %d ARS reads, want 12", got)
	}
	_, err = resolve(digest8, digest8, digest8, digest8Plus1)
	assertFixedPublicError(t, err, http.StatusConflict, codeMountArtifactInvalid, "mount payload exceeds the per-mount size limit")
	_, err = resolve(digest8, digest8, digest4, digest4Plus1, digest8)
	assertFixedPublicError(t, err, http.StatusConflict, codeMountArtifactInvalid, "mount payloads exceed the total size limit")
}

func TestRuntimeMountArchiveMaterializerDoesNotReparseCompressedBytes(t *testing.T) {
	validated, _, err := validateRuntimeMountArchive(mustRuntimeMountArchiveBytes(t,
		runtimeMountArchiveEntry{name: "settings.env", body: []byte("KEY=value\n"), typeflag: tar.TypeReg, mode: 0o644},
	), "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
	if err != nil {
		t.Fatal("validate runtime mount archive failed")
	}
	validated.compressedBytes = []byte("captured-compressed-bytes-are-not-reparsed")
	stagingRoot := physicalTestTempDir(t)
	custody, layout := claimTestStagingCustody(t, stagingRoot, "run-0123456789abcdef")
	staged, materializeErr := materializeValidatedRuntimeMounts(
		context.Background(),
		custody,
		layout,
		[]resolvedMountPlan{{targetPath: "/execution/mounts/config", readOnly: true}},
		[]validatedMountArchive{validated},
	)
	if materializeErr != nil {
		t.Fatal("materialize prevalidated mount entries failed")
	}
	content, readErr := os.ReadFile(filepath.Join(staged[0].sourceDir, "settings.env"))
	if readErr != nil || string(content) != "KEY=value\n" {
		t.Fatal("materializer did not use captured parsed entries")
	}
}

func TestRuntimeMountArchiveRejectsDeclaredSizeBeforeContentAllocation(t *testing.T) {
	archive := mustRuntimeMountArchiveWithDeclaredSize(t, maxRuntimeMountBytes+1)
	_, _, err := validateRuntimeMountArchive(archive, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
	if err == nil || err.Error() != "mount payload exceeds the per-mount size limit" {
		t.Fatal("declared mount size was not refused by the remaining budget before content copy")
	}
}

func TestRuntimeMountArchiveAggregateBodyEqualityAllowsOnlyZeroBodyEntries(t *testing.T) {
	zeroBodyArchive := mustRuntimeMountArchiveBytes(t,
		runtimeMountArchiveEntry{name: "directory", typeflag: tar.TypeDir, mode: 0o700},
		runtimeMountArchiveEntry{name: "directory/empty", typeflag: tar.TypeReg, mode: 0o600},
	)
	archive, extracted, _, err := validateRuntimeMountArchiveWithinBudgets(
		zeroBodyArchive, "/execution/mounts/a",
		maxRuntimeMountBytes,
		0,
		maxRuntimeMountStreamBytes,
		maxRuntimeMountTotalStreamBytes,
		maxRuntimeMountEntries,
		nil,
	)
	if err != nil || extracted != 0 || len(archive.entries) != 2 {
		t.Fatal("zero-body archive did not remain valid at aggregate equality")
	}

	positiveBodyArchive := mustRuntimeMountArchiveBytes(t,
		runtimeMountArchiveEntry{name: "positive", body: []byte("x"), typeflag: tar.TypeReg, mode: 0o600},
	)
	if _, _, _, err := validateRuntimeMountArchiveWithinBudgets(
		positiveBodyArchive, "/execution/mounts/a",
		maxRuntimeMountBytes,
		0,
		maxRuntimeMountStreamBytes,
		maxRuntimeMountTotalStreamBytes,
		maxRuntimeMountEntries,
		nil,
	); err == nil || err.Error() != "mount payloads exceed the total size limit" {
		t.Fatal("positive body was not rejected before allocation at aggregate equality")
	}
}

func TestRuntimeMountArchiveRejectsFileAfterImplicitParentDirectoryBeforeFreeze(t *testing.T) {
	archive := mustRuntimeMountArchiveBytes(t,
		runtimeMountArchiveEntry{name: "config/settings.env", body: []byte("KEY=value\n"), typeflag: tar.TypeReg, mode: 0o644},
		runtimeMountArchiveEntry{name: "config", body: []byte("not-a-directory"), typeflag: tar.TypeReg, mode: 0o644},
	)
	_, _, err := validateRuntimeMountArchive(
		archive, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
	)
	if err == nil || err.Error() != "mount payload file creation failed" {
		t.Fatal("archive namespace collision was not rejected during pre-freeze validation")
	}
}

func TestRuntimeMountArchiveWholeStreamBudgetCountsPAXGNUAndTrailingBytesAtEqualityAndPlusOne(t *testing.T) {
	formats := []struct {
		name   string
		format tar.Format
	}{
		{name: "pax", format: tar.FormatPAX},
		{name: "gnu", format: tar.FormatGNU},
	}
	for _, format := range formats {
		t.Run(format.name, func(t *testing.T) {
			longName := strings.Repeat(strings.Repeat("s", 60)+"/", 63) + "material.txt"
			archiveBytes := mustRuntimeMountArchiveWithFormatAndTrailingBytes(t, format.format, longName, []byte("body"), []byte("governed-trailing-bytes"))
			streamBytes := decompressedRuntimeMountArchiveBytes(t, archiveBytes)

			archive, extracted, consumed, err := validateRuntimeMountArchiveWithinBudgets(
				archiveBytes,
				"/execution/mounts/a",
				maxRuntimeMountBytes,
				maxRuntimeMountTotalBytes,
				int64(len(streamBytes)),
				maxRuntimeMountTotalStreamBytes,
				maxRuntimeMountEntries,
				nil,
			)
			if err != nil {
				t.Fatalf("exact whole-stream budget failed: %v", err)
			}
			if extracted != int64(len("body")) || consumed != int64(len(streamBytes)) || len(archive.entries) != 1 || archive.entries[0].name != longName {
				t.Fatal("whole-stream accounting did not preserve the governed archive")
			}
			if _, _, _, err := validateRuntimeMountArchiveWithinBudgets(
				archiveBytes,
				"/execution/mounts/a",
				maxRuntimeMountBytes,
				maxRuntimeMountTotalBytes,
				int64(len(streamBytes))-1,
				maxRuntimeMountTotalStreamBytes,
				maxRuntimeMountEntries,
				nil,
			); err == nil || err.Error() != "mount payload exceeds the per-mount decompressed-stream size limit" {
				t.Fatalf("expected exact plus-one stream refusal, got %v", err)
			}
			if _, _, _, err := validateRuntimeMountArchiveWithinBudgets(
				archiveBytes,
				"/execution/mounts/a",
				maxRuntimeMountBytes,
				maxRuntimeMountTotalBytes,
				int64(len(streamBytes))+1,
				int64(len(streamBytes))-1,
				maxRuntimeMountEntries,
				nil,
			); err == nil || err.Error() != "mount payload streams exceed the total decompressed-stream size limit" {
				t.Fatalf("expected aggregate stream plus-one refusal, got %v", err)
			}
		})
	}
}

func TestRuntimeMountArchiveCompressedRadixPreservesNamespaceSemantics(t *testing.T) {
	testCases := []struct {
		name      string
		entries   []runtimeMountArchiveEntry
		wantError string
	}{
		{
			name: "repeated explicit directory and normalized alias",
			entries: []runtimeMountArchiveEntry{
				{name: "a", typeflag: tar.TypeDir, mode: 0o700},
				{name: "./a/", typeflag: tar.TypeDir, mode: 0o700},
			},
		},
		{
			name: "descendant then explicit implicit parent directory",
			entries: []runtimeMountArchiveEntry{
				{name: "a/b", typeflag: tar.TypeReg, mode: 0o600},
				{name: "a", typeflag: tar.TypeDir, mode: 0o700},
			},
		},
		{
			name: "explicit directory then descendant",
			entries: []runtimeMountArchiveEntry{
				{name: "a", typeflag: tar.TypeDir, mode: 0o700},
				{name: "a/b", typeflag: tar.TypeReg, mode: 0o600},
			},
		},
		{
			name: "duplicate regular file",
			entries: []runtimeMountArchiveEntry{
				{name: "a", typeflag: tar.TypeReg, mode: 0o600},
				{name: "./a", typeflag: tar.TypeReg, mode: 0o600},
			},
			wantError: "mount payload file creation failed",
		},
		{
			name: "directory then same path file",
			entries: []runtimeMountArchiveEntry{
				{name: "a", typeflag: tar.TypeDir, mode: 0o700},
				{name: "a", typeflag: tar.TypeReg, mode: 0o600},
			},
			wantError: "mount payload file creation failed",
		},
		{
			name: "file then same path directory",
			entries: []runtimeMountArchiveEntry{
				{name: "a", typeflag: tar.TypeReg, mode: 0o600},
				{name: "a", typeflag: tar.TypeDir, mode: 0o700},
			},
			wantError: "mount payload directory creation failed",
		},
		{
			name: "descendant then file at ancestor",
			entries: []runtimeMountArchiveEntry{
				{name: "a/b", typeflag: tar.TypeReg, mode: 0o600},
				{name: "a", typeflag: tar.TypeReg, mode: 0o600},
			},
			wantError: "mount payload file creation failed",
		},
		{
			name: "file ancestor wins before descendant type refusal",
			entries: []runtimeMountArchiveEntry{
				{name: "a", typeflag: tar.TypeReg, mode: 0o600},
				{name: "a/b", typeflag: tar.TypeSymlink, linkname: "target", mode: 0o777},
			},
			wantError: "mount payload directory creation failed",
		},
		{
			name: "slash boundary a and ab",
			entries: []runtimeMountArchiveEntry{
				{name: "a", typeflag: tar.TypeReg, mode: 0o600},
				{name: "ab", typeflag: tar.TypeReg, mode: 0o600},
			},
		},
		{
			name: "reverse slash boundary ab then a",
			entries: []runtimeMountArchiveEntry{
				{name: "ab", typeflag: tar.TypeReg, mode: 0o600},
				{name: "a", typeflag: tar.TypeReg, mode: 0o600},
			},
		},
		{
			name: "branch split does not invent descendant",
			entries: []runtimeMountArchiveEntry{
				{name: "ab", typeflag: tar.TypeReg, mode: 0o600},
				{name: "ac", typeflag: tar.TypeReg, mode: 0o600},
				{name: "a", typeflag: tar.TypeReg, mode: 0o600},
			},
		},
		{
			name: "slash branch is descendant",
			entries: []runtimeMountArchiveEntry{
				{name: "a/b", typeflag: tar.TypeReg, mode: 0o600},
				{name: "a", typeflag: tar.TypeReg, mode: 0o600},
			},
			wantError: "mount payload file creation failed",
		},
		{name: "split terminal marks regular ancestor", entries: []runtimeMountArchiveEntry{{name: "ab", typeflag: tar.TypeReg, mode: 0o600}, {name: "a", typeflag: tar.TypeReg, mode: 0o600}, {name: "a/b", typeflag: tar.TypeReg, mode: 0o600}}, wantError: "mount payload directory creation failed"},
		{name: "split branch keeps regular child", entries: []runtimeMountArchiveEntry{{name: "ab", typeflag: tar.TypeReg, mode: 0o600}, {name: "ac", typeflag: tar.TypeReg, mode: 0o600}, {name: "ab/c", typeflag: tar.TypeReg, mode: 0o600}}, wantError: "mount payload directory creation failed"},
		{name: "split branch duplicate after split", entries: []runtimeMountArchiveEntry{{name: "ab", typeflag: tar.TypeReg, mode: 0o600}, {name: "ac", typeflag: tar.TypeReg, mode: 0o600}, {name: "ac", typeflag: tar.TypeReg, mode: 0o600}}, wantError: "mount payload file creation failed"},
		{name: "split terminal branch marks regular", entries: []runtimeMountArchiveEntry{{name: "ab", typeflag: tar.TypeReg, mode: 0o600}, {name: "ac", typeflag: tar.TypeReg, mode: 0o600}, {name: "a", typeflag: tar.TypeReg, mode: 0o600}, {name: "a/b", typeflag: tar.TypeReg, mode: 0o600}}, wantError: "mount payload directory creation failed"},
		{name: "branch node has descendant before file", entries: []runtimeMountArchiveEntry{{name: "ab", typeflag: tar.TypeReg, mode: 0o600}, {name: "ac", typeflag: tar.TypeReg, mode: 0o600}, {name: "a/x", typeflag: tar.TypeReg, mode: 0o600}, {name: "a", typeflag: tar.TypeReg, mode: 0o600}}, wantError: "mount payload file creation failed"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			archiveBytes := mustRuntimeMountArchiveBytes(t, testCase.entries...)
			work := &mountArchiveRadixWork{}
			archive, _, _, err := validateRuntimeMountArchiveWithinBudgets(
				archiveBytes, "/execution/mounts/a",
				maxRuntimeMountBytes,
				maxRuntimeMountTotalBytes,
				maxRuntimeMountStreamBytes,
				maxRuntimeMountTotalStreamBytes,
				maxRuntimeMountEntries,
				work,
			)
			if testCase.wantError != "" {
				if err == nil || err.Error() != testCase.wantError {
					t.Fatalf("expected %q, got %v", testCase.wantError, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("archive rejected: %v", err)
			}
			if len(archive.entries) != len(testCase.entries) || work.ProbeCount != uint64(len(testCase.entries)) || work.CommitCount != uint64(len(testCase.entries)) {
				t.Fatalf("returned headers did not reach production probe and commit sites: entries=%d probes=%d commits=%d", len(archive.entries), work.ProbeCount, work.CommitCount)
			}
		})
	}
}

func TestRuntimeMountArchiveCompressedRadixMaximumFlatWorkIsLinear(t *testing.T) {
	// The most headers one decompressed mount stream can hold. The entry budget
	// is raised to that here, so that the ledger's work is measured at the size
	// the stream limit alone allows.
	const entryCount = 32768
	exactStream := mustRuntimeMountFlatTarStream(t, entryCount, false)
	if len(exactStream) != int(maxRuntimeMountStreamBytes) {
		t.Fatalf("EOF fixture is %d bytes, want %d", len(exactStream), maxRuntimeMountStreamBytes)
	}
	work := &mountArchiveRadixWork{}
	archive, extracted, consumed, err := validateRuntimeMountArchiveWithinBudgets(
		gzipRuntimeMountBytes(t, exactStream), "/execution/mounts/a",
		maxRuntimeMountBytes,
		maxRuntimeMountTotalBytes,
		maxRuntimeMountStreamBytes,
		maxRuntimeMountTotalStreamBytes,
		entryCount,
		work,
	)
	if err != nil {
		t.Fatalf("exact EOF boundary rejected: %v", err)
	}
	if len(archive.entries) != entryCount || extracted != 0 || consumed != maxRuntimeMountStreamBytes || work.ProbeCount != entryCount || work.CommitCount != entryCount {
		t.Fatalf("exact boundary did not reach every production ledger site: entries=%d extracted=%d consumed=%d probes=%d commits=%d", len(archive.entries), extracted, consumed, work.ProbeCount, work.CommitCount)
	}
	normalizedNameBytes := uint64(entryCount * len("f00000"))
	if work.ByteComparisons > normalizedNameBytes || work.ChildLookups > normalizedNameBytes || work.RetainedLabelBytes > normalizedNameBytes || work.NodeAllocations > 2*entryCount {
		t.Fatalf("flat radix work exceeded structural bounds: %+v name_bytes=%d", *work, normalizedNameBytes)
	}

	footerStream := mustRuntimeMountFlatTarStream(t, entryCount-2, true)
	if len(footerStream) != int(maxRuntimeMountStreamBytes) {
		t.Fatalf("canonical-footer fixture is %d bytes, want %d", len(footerStream), maxRuntimeMountStreamBytes)
	}
	footerWork := &mountArchiveRadixWork{}
	footerArchive, _, _, err := validateRuntimeMountArchiveWithinBudgets(
		gzipRuntimeMountBytes(t, footerStream), "/execution/mounts/a",
		maxRuntimeMountBytes,
		maxRuntimeMountTotalBytes,
		maxRuntimeMountStreamBytes,
		maxRuntimeMountTotalStreamBytes,
		entryCount,
		footerWork,
	)
	if err != nil || len(footerArchive.entries) != entryCount-2 || footerWork.ProbeCount != entryCount-2 || footerWork.CommitCount != entryCount-2 {
		t.Fatalf("canonical-footer boundary did not reach every entry: err=%v entries=%d work=%+v", err, len(footerArchive.entries), *footerWork)
	}

	plusOneWork := &mountArchiveRadixWork{}
	plusOne := append(append([]byte(nil), exactStream...), 1)
	if _, _, _, err := validateRuntimeMountArchiveWithinBudgets(
		gzipRuntimeMountBytes(t, plusOne), "/execution/mounts/a",
		maxRuntimeMountBytes,
		maxRuntimeMountTotalBytes,
		maxRuntimeMountStreamBytes,
		maxRuntimeMountTotalStreamBytes,
		entryCount,
		plusOneWork,
	); err == nil || err.Error() != "mount payload exceeds the per-mount decompressed-stream size limit" {
		t.Fatalf("expected plus-one stream refusal, got %v", err)
	}
	if plusOneWork.ProbeCount != entryCount || plusOneWork.CommitCount != entryCount {
		t.Fatalf("plus-one refusal occurred before every header reached the ledger: %+v", *plusOneWork)
	}
}

func TestRuntimeMountArchiveCompressedRadixDeepPAXGNUUsesEntryBoundedState(t *testing.T) {
	// The longest path ES admits below the shortest mount target: 64 names
	// whose bytes fit the combined path limit.
	const targetPath = "/execution/mounts/a"
	deepName := strings.Repeat(strings.Repeat("d", 60)+"/", 63) + strings.Repeat("z", 232)
	if len(targetPath)+1+len(deepName) != 4095 {
		t.Fatalf("deep fixture length is %d", len(deepName))
	}
	// Five hundred thousand folders: what a tar header can name, and ES refuses
	// before the path reaches the ledger.
	tooDeepName := strings.Repeat("d/", 500000) + "z"
	for _, format := range []struct {
		name   string
		format tar.Format
	}{
		{name: "pax", format: tar.FormatPAX},
		{name: "gnu", format: tar.FormatGNU},
	} {
		t.Run(format.name, func(t *testing.T) {
			archiveBytes := mustRuntimeMountArchiveWithFormatAndTrailingBytes(t, format.format, deepName, nil, nil)
			work := &mountArchiveRadixWork{}
			archive, _, _, err := validateRuntimeMountArchiveWithinBudgets(
				archiveBytes, targetPath, maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
				maxRuntimeMountStreamBytes, maxRuntimeMountTotalStreamBytes, maxRuntimeMountEntries, work,
			)
			if err != nil {
				t.Fatalf("reachable deep archive rejected: %v", err)
			}
			if len(archive.entries) != 1 || archive.entries[0].name != deepName || work.ProbeCount != 1 || work.CommitCount != 1 || work.NodeAllocations != 1 || work.MapAllocations != 1 || work.BranchSplits != 0 || work.RetainedLabelBytes != uint64(len(deepName)) {
				t.Fatalf("deep archive did not use entry-bounded radix state: %+v", *work)
			}
			if archive.countedEntries != 64 {
				t.Fatalf("deep archive counts %d entries, want its 63 folders and one file", archive.countedEntries)
			}

			refusedWork := &mountArchiveRadixWork{}
			refused := mustRuntimeMountArchiveWithFormatAndTrailingBytes(t, format.format, tooDeepName, nil, nil)
			_, _, _, err = validateRuntimeMountArchiveWithinBudgets(
				refused, targetPath, maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
				maxRuntimeMountStreamBytes, maxRuntimeMountTotalStreamBytes, maxRuntimeMountEntries, refusedWork,
			)
			if err == nil || err.Error() != mountPathTooDeepText {
				t.Fatalf("path of 500001 names: got %v, want %q", err, mountPathTooDeepText)
			}
			if *refusedWork != (mountArchiveRadixWork{}) {
				t.Fatalf("a refused path reached the ledger: %+v", *refusedWork)
			}
		})
	}

	t.Run("pax exact dependency limit and plus one refusal", func(t *testing.T) {
		exactName := strings.Repeat("p", 1048562)
		archiveBytes := mustRuntimeMountArchiveWithFormatAndTrailingBytes(t, tar.FormatPAX, exactName, nil, nil)
		if got := runtimeMountFirstTarEntrySize(t, decompressedRuntimeMountArchiveBytes(t, archiveBytes)); got != 1048576 {
			t.Fatalf("PAX special record size is %d", got)
		}
		work := &mountArchiveRadixWork{}
		_, _, _, err := validateRuntimeMountArchiveWithinBudgets(
			archiveBytes, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
			maxRuntimeMountStreamBytes, maxRuntimeMountTotalStreamBytes, maxRuntimeMountEntries, work,
		)
		if err == nil || err.Error() != mountNameTooLongText {
			t.Fatalf("the longest name a PAX header carries: got %v, want %q", err, mountNameTooLongText)
		}
		if *work != (mountArchiveRadixWork{}) {
			t.Fatalf("a refused PAX name reached the ledger: %+v", *work)
		}
		if _, err := runtimeMountArchiveWithFormat(tar.FormatPAX, strings.Repeat("p", 1048563)); !errors.Is(err, tar.ErrFieldTooLong) {
			t.Fatalf("PAX writer did not refuse the first oversized record: %v", err)
		}
		readerWork := &mountArchiveRadixWork{}
		manual := append(runtimeMountRawSpecialHeader("PaxHeaders.0/plus-one", tar.TypeXHeader, 1048577), bytes.Repeat([]byte{'x'}, 1048577)...)
		_, _, _, err = validateRuntimeMountArchiveWithinBudgets(
			gzipRuntimeMountBytes(t, manual), "/execution/mounts/a", maxRuntimeMountBytes,
			maxRuntimeMountTotalBytes, maxRuntimeMountStreamBytes, maxRuntimeMountTotalStreamBytes,
			maxRuntimeMountEntries, readerWork,
		)
		if err == nil || err.Error() != "mount payload archive could not be read" {
			t.Fatalf("oversized PAX reader record was not refused: %v", err)
		}
		if readerWork.ProbeCount != 0 || readerWork.CommitCount != 0 {
			t.Fatalf("PAX dependency refusal reached the ES ledger: %+v", *readerWork)
		}
	})

	t.Run("gnu exact dependency limit and plus one refusal", func(t *testing.T) {
		exactName := strings.Repeat("g", 1048575)
		archiveBytes := mustRuntimeMountArchiveWithFormatAndTrailingBytes(t, tar.FormatGNU, exactName, nil, nil)
		if got := runtimeMountFirstTarEntrySize(t, decompressedRuntimeMountArchiveBytes(t, archiveBytes)); got != 1048576 {
			t.Fatalf("GNU long-name body size is %d", got)
		}
		work := &mountArchiveRadixWork{}
		_, _, _, err := validateRuntimeMountArchiveWithinBudgets(
			archiveBytes, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
			maxRuntimeMountStreamBytes, maxRuntimeMountTotalStreamBytes, maxRuntimeMountEntries, work,
		)
		if err == nil || err.Error() != mountNameTooLongText {
			t.Fatalf("the longest name a GNU header carries: got %v, want %q", err, mountNameTooLongText)
		}
		if *work != (mountArchiveRadixWork{}) {
			t.Fatalf("a refused GNU name reached the ledger: %+v", *work)
		}
		plusOne := mustRuntimeMountArchiveWithFormatAndTrailingBytes(t, tar.FormatGNU, exactName+"g", nil, nil)
		readerWork := &mountArchiveRadixWork{}
		_, _, _, err = validateRuntimeMountArchiveWithinBudgets(
			plusOne, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
			maxRuntimeMountStreamBytes, maxRuntimeMountTotalStreamBytes, maxRuntimeMountEntries, readerWork,
		)
		if err == nil || err.Error() != "mount payload archive could not be read" {
			t.Fatalf("oversized GNU reader record was not refused: %v", err)
		}
		if readerWork.ProbeCount != 0 || readerWork.CommitCount != 0 {
			t.Fatalf("GNU dependency refusal reached the ES ledger: %+v", *readerWork)
		}
	})
}

func TestRuntimeMountArchiveCompressedRadixSharedPrefixWorkIsLinear(t *testing.T) {
	// The longest folder path below which ES admits a file.
	const targetPath = "/execution/mounts/a"
	prefix := strings.Repeat(strings.Repeat("q", 60)+"/", 62) + strings.Repeat("r", 255)
	names := []string{prefix + "/left", prefix + "/right"}
	if len(prefix) != 4037 || len(names[0]) != 4042 || len(names[1]) != 4043 {
		t.Fatal("shared-prefix fixture has the wrong shape")
	}
	for _, format := range []struct {
		name   string
		format tar.Format
	}{
		{name: "pax", format: tar.FormatPAX},
		{name: "gnu", format: tar.FormatGNU},
	} {
		t.Run(format.name, func(t *testing.T) {
			archiveBytes := mustRuntimeMountArchiveNamesWithFormat(t, format.format, names)
			work := &mountArchiveRadixWork{}
			archive, _, _, err := validateRuntimeMountArchiveWithinBudgets(
				archiveBytes, targetPath, maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
				maxRuntimeMountStreamBytes, maxRuntimeMountTotalStreamBytes, maxRuntimeMountEntries, work,
			)
			if err != nil {
				t.Fatalf("reachable shared-prefix archive rejected: %v", err)
			}
			nameBytes := uint64(len(names[0]) + len(names[1]))
			if len(archive.entries) != 2 || work.ProbeCount != 2 || work.CommitCount != 2 || work.BranchSplits != 1 || work.NodeAllocations != 3 || work.ByteComparisons > nameBytes || work.ChildLookups > nameBytes || work.RetainedLabelBytes > nameBytes {
				t.Fatalf("shared-prefix archive exceeded compressed-radix bounds: %+v", *work)
			}
			if archive.countedEntries != 65 {
				t.Fatalf("shared-prefix archive counts %d entries, want its 63 folders once and two files", archive.countedEntries)
			}
		})
	}
}

func TestRuntimeMountArchiveRejectsDirectoryBody(t *testing.T) {
	body := []byte("directory-body")
	archive := mustRuntimeMountDirectoryBodyArchive(t, body)
	_, _, err := validateRuntimeMountArchive(
		archive, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
	)
	if err == nil || err.Error() != "mount payload archive could not be read" {
		t.Fatalf("expected directory body refusal, got %v", err)
	}
}

func TestRuntimeMountArchiveRejectsDamagedGzipTrailer(t *testing.T) {
	valid := mustRuntimeMountArchiveBytes(t,
		runtimeMountArchiveEntry{name: "config", typeflag: tar.TypeReg, mode: 0o644, body: []byte("payload")},
	)
	checksumChanged := bytes.Clone(valid)
	checksumChanged[len(checksumChanged)-8] ^= 0x01
	truncated := bytes.Clone(valid[:len(valid)-4])
	for _, test := range []struct {
		name    string
		archive []byte
	}{
		{"changed gzip checksum", checksumChanged},
		{"last four bytes cut off", truncated},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, err := validateRuntimeMountArchive(test.archive, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
			if err == nil || err.Error() != "mount payload archive could not be read" {
				t.Fatalf("%s: validateRuntimeMountArchive = %v, want %q", test.name, err, "mount payload archive could not be read")
			}
		})
	}
}

func mustRuntimeMountDirectoryBodyArchive(t *testing.T, body []byte) []byte {
	t.Helper()
	var stream bytes.Buffer
	writer := tar.NewWriter(&stream)
	if err := writer.WriteHeader(&tar.Header{Name: "directory", Typeflag: tar.TypeReg, Mode: 0o700, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	raw := stream.Bytes()
	raw[156] = tar.TypeDir
	for index := 148; index < 156; index++ {
		raw[index] = ' '
	}
	checksum := 0
	for _, value := range raw[:512] {
		checksum += int(value)
	}
	copy(raw[148:156], []byte(fmt.Sprintf("%06o\x00 ", checksum)))
	return gzipRuntimeMountBytes(t, raw)
}

func TestRuntimeMountArchiveRejectsTruncatedPAXExtensionRecord(t *testing.T) {
	valid := mustRuntimeMountArchiveWithFormatAndTrailingBytes(t, tar.FormatPAX, strings.Repeat("long/", 80)+"file", []byte("body"), nil)
	stream := decompressedRuntimeMountArchiveBytes(t, valid)
	if len(stream) < 1024 {
		t.Fatal("PAX fixture did not contain an extension record")
	}
	truncatedStream := stream[:700]
	truncated := gzipRuntimeMountBytes(t, truncatedStream)
	_, _, err := validateRuntimeMountArchive(
		truncated, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
	)
	if err == nil || err.Error() != "mount payload archive could not be read" {
		t.Fatalf("expected truncated PAX extension refusal, got %v", err)
	}
}

func mustRuntimeMountArchiveWithFormatAndTrailingBytes(t *testing.T, format tar.Format, name string, body []byte, trailing []byte) []byte {
	t.Helper()
	var archive bytes.Buffer
	gzipWriter := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gzipWriter)
	if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg, Format: format}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := gzipWriter.Write(trailing); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

func decompressedRuntimeMountArchiveBytes(t *testing.T, archive []byte) []byte {
	t.Helper()
	reader, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	return payload
}

func gzipRuntimeMountBytes(t *testing.T, payload []byte) []byte {
	t.Helper()
	var archive bytes.Buffer
	writer := gzip.NewWriter(&archive)
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

func mustRuntimeMountFlatTarStream(t *testing.T, count int, closeArchive bool) []byte {
	t.Helper()
	var stream bytes.Buffer
	writer := tar.NewWriter(&stream)
	for index := 0; index < count; index++ {
		if err := writer.WriteHeader(&tar.Header{Name: fmt.Sprintf("f%05d", index), Mode: 0o600, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
	}
	if closeArchive {
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return append([]byte(nil), stream.Bytes()...)
}

func mustRuntimeMountArchiveNamesWithFormat(t *testing.T, format tar.Format, names []string) []byte {
	t.Helper()
	var archive bytes.Buffer
	gzipWriter := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, name := range names {
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Typeflag: tar.TypeReg, Format: format}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

func runtimeMountArchiveWithFormat(format tar.Format, name string) ([]byte, error) {
	var archive bytes.Buffer
	gzipWriter := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gzipWriter)
	if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Typeflag: tar.TypeReg, Format: format}); err != nil {
		return archive.Bytes(), err
	}
	if err := tarWriter.Close(); err != nil {
		return archive.Bytes(), err
	}
	if err := gzipWriter.Close(); err != nil {
		return archive.Bytes(), err
	}
	return archive.Bytes(), nil
}

func runtimeMountFirstTarEntrySize(t *testing.T, stream []byte) int64 {
	t.Helper()
	if len(stream) < 512 {
		t.Fatal("tar stream has no complete header")
	}
	field := strings.Trim(string(bytes.Trim(stream[124:136], "\x00 ")), " ")
	value, err := strconv.ParseInt(field, 8, 64)
	if err != nil {
		t.Fatalf("parse tar size %q: %v", field, err)
	}
	return value
}

func runtimeMountRawSpecialHeader(name string, typeflag byte, size int64) []byte {
	header := make([]byte, 512)
	copy(header[0:100], name)
	runtimeMountPutOctal(header[100:108], 0o600)
	runtimeMountPutOctal(header[108:116], 0)
	runtimeMountPutOctal(header[116:124], 0)
	runtimeMountPutOctal(header[124:136], size)
	runtimeMountPutOctal(header[136:148], 0)
	for index := 148; index < 156; index++ {
		header[index] = ' '
	}
	header[156] = typeflag
	copy(header[257:263], "ustar\x00")
	copy(header[263:265], "00")
	checksum := int64(0)
	for _, value := range header {
		checksum += int64(value)
	}
	copy(header[148:156], []byte(fmt.Sprintf("%06o\x00 ", checksum)))
	return header
}

func runtimeMountPutOctal(field []byte, value int64) {
	for index := range field {
		field[index] = 0
	}
	formatted := fmt.Sprintf("%0*o", len(field)-1, value)
	copy(field[len(field)-1-len(formatted):len(field)-1], formatted)
}

type runtimeMountArchiveEntry struct {
	name     string
	body     []byte
	typeflag byte
	mode     int64
	linkname string
}

func mustRuntimeMountArchiveBytes(t *testing.T, entries ...runtimeMountArchiveEntry) []byte {
	t.Helper()

	var archive bytes.Buffer
	gzipWriter := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gzipWriter)

	for _, entry := range entries {
		header := &tar.Header{
			Name:     entry.name,
			Typeflag: entry.typeflag,
			Mode:     entry.mode,
			Linkname: entry.linkname,
		}
		if entry.typeflag == tar.TypeReg || entry.typeflag == tar.TypeRegA {
			header.Size = int64(len(entry.body))
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatal("write runtime mount tar header failed")
		}
		if len(entry.body) > 0 {
			if _, err := tarWriter.Write(entry.body); err != nil {
				t.Fatal("write runtime mount tar body failed")
			}
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal("close runtime mount tar writer failed")
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal("close runtime mount gzip writer failed")
	}
	return archive.Bytes()
}

func mustRuntimeMountArchiveWithDeclaredSize(t *testing.T, declaredSize int64) []byte {
	t.Helper()
	var archive bytes.Buffer
	gzipWriter := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gzipWriter)
	if err := tarWriter.WriteHeader(&tar.Header{Name: "oversized", Typeflag: tar.TypeReg, Mode: 0o644, Size: declaredSize}); err != nil {
		t.Fatal("write oversized tar header failed")
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal("close oversized gzip writer failed")
	}
	return archive.Bytes()
}

func mustRuntimeMountArchiveOfSize(t *testing.T, size int64) []byte {
	t.Helper()
	const margin = 60000
	body := make([]byte, int(size-margin))
	if _, err := rand.Read(body); err != nil {
		t.Fatal(err)
	}
	var tarStream bytes.Buffer
	writer := tar.NewWriter(&tarStream)
	if err := writer.WriteHeader(&tar.Header{Name: "blob", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	compress := func(extra []byte) []byte {
		var out bytes.Buffer
		gzipWriter := gzip.NewWriter(&out)
		gzipWriter.Header.Extra = extra
		if _, err := gzipWriter.Write(tarStream.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := gzipWriter.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	base := compress(nil)
	extra := int(size) - len(base) - 2
	if extra < 0 || extra > 0xffff {
		t.Fatalf("archive size %d cannot be reached from %d (%d extra bytes)", size, len(base), extra)
	}
	archive := compress(make([]byte, extra))
	if int64(len(archive)) != size {
		t.Fatalf("archive size = %d, want %d", len(archive), size)
	}
	return archive
}
