package admission

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	esconfig "execution-substrate/es/config"
)

func TestStageExecutionInputsSucceedsWithOwnerOnlyStagingRoot(t *testing.T) {
	rootDir := physicalTestTempDir(t)
	stagingRootDir := filepath.Join(rootDir, "stage")
	mkdirWithMode(t, stagingRootDir, 0o700)
	resultsRootDir := filepath.Join(rootDir, "results")
	mkdirWithMode(t, resultsRootDir, 0o700)

	runtimeSupportBinary := filepath.Join(rootDir, "es-runtime-support")
	writeFileWithMode(t, runtimeSupportBinary, []byte("#!/bin/sh\n"), 0o700)

	service := &Service{
		cfg: esconfig.Config{
			Execution: esconfig.ExecutionConfig{
				StagingRootDir:       stagingRootDir,
				ResultsRootDir:       resultsRootDir,
				RuntimeSupportBinary: runtimeSupportBinary,
			},
		},
	}
	locator := newExecutionLocatorFromRunID("run-0123456789abcdef")

	stage, err := service.stageExecutionInputs(locator, []byte("payload"), executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()})
	if err != nil {
		t.Fatalf("stage execution inputs: %v", err)
	}

	requirePathExists(t, stage.layout.stageRootDir)
	requirePathExists(t, stage.layout.payloadArchivePath)
	if info, err := os.Stat(stage.layout.payloadArchivePath); err != nil {
		t.Fatalf("stat payload archive: %v", err)
	} else if info.Mode().Perm() != retainedResultBundleFileMode {
		t.Fatalf("expected payload archive mode %o, got %o", retainedResultBundleFileMode, info.Mode().Perm())
	}
	requirePathExists(t, stage.layout.runStageDir)
	requirePathExists(t, stage.layout.platformStageDir)
	requirePathExists(t, stage.layout.resultStageDir)
	requirePathExists(t, stage.layout.runtimeSupportPath)
	if info, err := os.Stat(stage.layout.stageRootDir); err != nil {
		t.Fatalf("stat %s: %v", stage.layout.stageRootDir, err)
	} else {
		if info.Mode().Perm() != stableStageDirMode {
			t.Fatalf("expected %s mode %o, got %o", stage.layout.stageRootDir, stableStageDirMode, info.Mode().Perm())
		}
		uid, gid, err := ownershipIDsFromInfo(info)
		if err != nil {
			t.Fatalf("ownership for %s: %v", stage.layout.stageRootDir, err)
		}
		if uid != os.Getuid() || gid != os.Getgid() {
			t.Fatalf("expected %s owner %d:%d, got %d:%d", stage.layout.stageRootDir, os.Getuid(), os.Getgid(), uid, gid)
		}
	}
	for _, dir := range []string{
		stage.layout.payloadStageDir,
		stage.layout.runStageDir,
		stage.layout.platformStageDir,
		stage.layout.resultStageDir,
	} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if info.Mode().Perm() != stableStageDirMode {
			t.Fatalf("expected %s mode %o, got %o", dir, stableStageDirMode, info.Mode().Perm())
		}
		uid, gid, err := ownershipIDsFromInfo(info)
		if err != nil {
			t.Fatalf("ownership for %s: %v", dir, err)
		}
		if uid != os.Getuid() || gid != os.Getgid() {
			t.Fatalf("expected %s owner %d:%d, got %d:%d", dir, os.Getuid(), os.Getgid(), uid, gid)
		}
	}
	if info, err := os.Stat(stage.layout.runtimeSupportPath); err != nil {
		t.Fatalf("stat runtime support: %v", err)
	} else if info.Mode().Perm() != stableStageExecFileMode {
		t.Fatalf("expected runtime support mode %o, got %o", stableStageExecFileMode, info.Mode().Perm())
	}
}

func TestRuntimeMountExtractionSucceedsWithOwnerOnlyMountStageRoot(t *testing.T) {
	stagingRootDir := filepath.Join(physicalTestTempDir(t), "mount-stage")
	mkdirWithMode(t, stagingRootDir, 0o700)

	archiveBytes := mustRuntimeMountArchiveBytes(t,
		runtimeMountArchiveEntry{name: "config", typeflag: tar.TypeDir, mode: 0o755},
		runtimeMountArchiveEntry{name: "config/app.conf", body: []byte("mode=owner-only\n"), typeflag: tar.TypeReg, mode: 0o640},
	)
	archive, extractedBytes, err := validateRuntimeMountArchive(archiveBytes, maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
	if err != nil {
		t.Fatalf("validate runtime mount archive: %v", err)
	}
	if extractedBytes != int64(len("mode=owner-only\n")) {
		t.Fatalf("unexpected extracted byte count %d", extractedBytes)
	}
	custody, layout := claimTestStagingCustody(t, stagingRootDir, "run-0123456789abcdef")
	if err := custody.ensureDirectory("contents", governedMountDirMode); err != nil {
		t.Fatalf("create mount contents directory: %v", err)
	}
	if err := materializeValidatedMountEntries(context.Background(), custody, "contents", archive.entries); err != nil {
		t.Fatalf("materialize runtime mount archive: %v", err)
	}
	contentsDir := filepath.Join(layout.stageRootDir, "contents")

	content, err := os.ReadFile(filepath.Join(contentsDir, "config", "app.conf"))
	if err != nil {
		t.Fatalf("read extracted runtime mount file: %v", err)
	}
	if string(content) != "mode=owner-only\n" {
		t.Fatalf("unexpected extracted runtime mount file %q", string(content))
	}
}

func TestRetainTerminalResultPackagesOwnerOnlyReadableResultTreeWithoutNormalizationMarker(t *testing.T) {
	service, locator, layout := newResultTestService(t)

	mkdirWithMode(t, filepath.Join(layout.resultStageDir, "nested"), 0o700)
	writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("ok\n"), 0o600)
	writeFileWithMode(t, filepath.Join(layout.resultStageDir, "nested", "result.json"), []byte("{\"status\":\"ok\"}\n"), 0o600)

	retained, err := service.retainTerminalResult(locator, testRunSubmitter)
	if err != nil {
		t.Fatalf("retain terminal result: %v", err)
	}
	if !retained {
		t.Fatalf("expected retained result bundle")
	}

	bundle, ok, resultErr := service.readRetainedResultBundle(locator, testRunSubmitter)
	if resultErr != nil {
		t.Fatalf("read retained result bundle: %+v", resultErr)
	}
	if !ok {
		t.Fatalf("expected retained result bundle to be readable")
	}
	entries := readAdmissionResultBundleEntries(t, bundle.Payload)
	if entries["summary.txt"] != "ok\n" {
		t.Fatalf("unexpected summary entry %q", entries["summary.txt"])
	}
}

func TestRetainTerminalResultAcceptsValidOwnershipNormalizationMarker(t *testing.T) {
	service, locator, layout := newResultTestService(t)

	writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("ok\n"), 0o600)
	writeOwnershipNormalizationMarker(t, layout.platformStageDir, validOwnershipNormalizationMarker(locator.RunID), 0o600)

	retained, err := service.retainTerminalResult(locator, testRunSubmitter)
	if err != nil {
		t.Fatalf("retain terminal result: %v", err)
	}
	if !retained {
		t.Fatalf("expected retained result bundle")
	}
}

func TestRetainTerminalResultFailsClosedWhenOwnershipNormalizationMarkerIsInvalid(t *testing.T) {
	service, locator, layout := newResultTestService(t)

	writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("ok\n"), 0o600)
	marker := validOwnershipNormalizationMarker("run-deadbeefdeadbeef")
	writeOwnershipNormalizationMarker(t, layout.platformStageDir, marker, 0o600)

	retained, err := service.retainTerminalResult(locator, testRunSubmitter)
	if err == nil {
		t.Fatalf("expected invalid normalization marker to fail closed")
	}
	if retained {
		t.Fatalf("did not expect retained result bundle with invalid normalization marker")
	}
	if _, statErr := os.Stat(service.retainedResultBundlePath(locator)); !os.IsNotExist(statErr) {
		t.Fatalf("expected no retained result bundle, got %v", statErr)
	}
}

func TestResultServesRetainedBundleWhileStageRemains(t *testing.T) {
	service, locator, layout := newResultTestService(t)

	writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("retained\n"), 0o600)
	retained, err := service.retainTerminalResult(locator, testRunSubmitter)
	if err != nil {
		t.Fatalf("retain terminal result: %v", err)
	}
	if !retained {
		t.Fatalf("expected retained result bundle")
	}
	bundle, resultErr := service.Result(testCallerContext(), locator.RunID)
	if resultErr != nil {
		t.Fatalf("result with retained stage: %+v", resultErr)
	}
	if string(bundle.Payload) == "" {
		t.Fatalf("expected retained result payload")
	}
	entries := readAdmissionResultBundleEntries(t, bundle.Payload)
	if entries["summary.txt"] != "retained\n" {
		t.Fatalf("unexpected summary entry %q", entries["summary.txt"])
	}
	requirePathExists(t, layout.stageRootDir)
}

func TestReadRetainedResultBundleFailsClosedWithoutReconcilingExistingFinal(t *testing.T) {
	service, locator, _ := newResultTestService(t)

	resultDir := service.retainedResultRunDir(locator)
	mkdirWithMode(t, resultDir, 0o777)
	writeFileWithMode(t, service.retainedResultBundlePath(locator), []byte("already retained"), 0o644)

	_, ok, resultErr := service.readRetainedResultBundle(locator, testRunSubmitter)
	if resultErr == nil || ok {
		t.Fatal("expected wrong-mode existing final to fail closed")
	}

	if info, err := os.Stat(resultDir); err != nil {
		t.Fatalf("stat retained result dir: %v", err)
	} else if info.Mode().Perm() != 0o700 {
		t.Fatalf("existing result directory mode was repaired in place: got %o", info.Mode().Perm())
	}
	if info, err := os.Stat(service.retainedResultBundlePath(locator)); err != nil {
		t.Fatalf("stat retained result bundle: %v", err)
	} else if info.Mode().Perm() != 0o644 {
		t.Fatalf("existing final bundle mode was reconciled in place: got %o", info.Mode().Perm())
	}
}

func TestStatusTerminalSuccessWithValidNormalizationMarkerRetainsResultAndStage(t *testing.T) {
	fixture := newSyntheticNormalizedRunFixture(t, "run-1111111111111111")
	fixture.service.nomadClient = terminalSuccessNomadClient(t, fixture.locator.JobID())
	marker := validOwnershipNormalizationMarker(fixture.locator.RunID)
	fixture.writeNormalizedRunState(t, &marker)

	status, err := fixture.service.Status(testCallerContext(), fixture.locator.RunID)
	if err != nil {
		t.Fatalf("status: %+v", err)
	}
	if !status.Terminal || status.Status != executionLifecycleStatusTerminal {
		t.Fatalf("expected terminal success status, got %+v", status)
	}
	if status.ExitCode == nil || *status.ExitCode != 0 {
		t.Fatalf("expected exit code 0, got %+v", status)
	}
	requirePathExists(t, fixture.layout.stageRootDir)
	requirePathExists(t, filepath.Join(fixture.layout.resultStageDir, "summary.txt"))

	first, resultErr := fixture.service.Result(testCallerContext(), fixture.locator.RunID)
	if resultErr != nil {
		t.Fatalf("result first fetch: %+v", resultErr)
	}
	second, resultErr := fixture.service.Result(testCallerContext(), fixture.locator.RunID)
	if resultErr != nil {
		t.Fatalf("result second fetch: %+v", resultErr)
	}
	if !bytes.Equal(first.Payload, second.Payload) {
		t.Fatalf("expected repeat retained-result fetch to stay stable")
	}
	evidencePath := fixture.service.retainedNormalizationEvidencePath(fixture.locator)
	if _, err := os.Stat(evidencePath); err != nil {
		t.Fatalf("expected preserved normalization evidence after publication: %v", err)
	}
	if _, _, _, err := loadValidatedOwnershipNormalizationMarker(
		evidencePath,
		fixture.service.retainedResultRunDir(fixture.locator),
		ownershipExpectationsForRun(fixture.locator.RunID, executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}, false),
	); err != nil {
		t.Fatalf("expected preserved normalization evidence to validate, got %v", err)
	}

	entries := readAdmissionResultBundleEntries(t, first.Payload)
	if entries["summary.txt"] != "synthetic-ok\n" {
		t.Fatalf("unexpected summary entry %q", entries["summary.txt"])
	}
}

func TestStatusTerminalSuccessWithoutNormalizationMarkerRemainsAlphaCompatible(t *testing.T) {
	fixture := newSyntheticNormalizedRunFixture(t, "run-2222222222222222")
	fixture.service.nomadClient = terminalSuccessNomadClient(t, fixture.locator.JobID())
	fixture.writeNormalizedRunState(t, nil)

	status, err := fixture.service.Status(testCallerContext(), fixture.locator.RunID)
	if err != nil {
		t.Fatalf("status: %+v", err)
	}
	if !status.Terminal || status.Status != executionLifecycleStatusTerminal {
		t.Fatalf("expected terminal success status, got %+v", status)
	}
	requirePathExists(t, fixture.layout.stageRootDir)

	bundle, ok, resultErr := fixture.service.readRetainedResultBundle(fixture.locator, testRunSubmitter)
	if resultErr != nil {
		t.Fatalf("read retained result bundle: %+v", resultErr)
	}
	if !ok {
		t.Fatalf("expected retained result bundle in alpha-compatible mode without marker")
	}
	entries := readAdmissionResultBundleEntries(t, bundle.Payload)
	if entries["summary.txt"] != "synthetic-ok\n" {
		t.Fatalf("unexpected summary entry %q", entries["summary.txt"])
	}
	if _, err := os.Stat(fixture.service.retainedNormalizationEvidencePath(fixture.locator)); !os.IsNotExist(err) {
		t.Fatalf("did not expect preserved normalization evidence without a marker, got %v", err)
	}
}

func TestResultFailsClosedWhenPreservedNormalizationEvidenceIsInvalid(t *testing.T) {
	service, locator, _ := newResultTestService(t)

	resultDir := service.retainedResultRunDir(locator)
	mkdirWithMode(t, resultDir, retainedResultRunDirMode)
	writeFileWithMode(t, service.retainedResultBundlePath(locator), []byte("already retained"), retainedResultBundleFileMode)
	writeOwnershipNormalizationMarker(t, resultDir, ownershipNormalizationMarker{
		SchemaVersion:   ownershipNormalizationMarkerSchemaVersion,
		Status:          ownershipNormalizationMarkerStatus,
		RunID:           "run-deadbeefdeadbeef",
		TargetUID:       intPtr(os.Getuid()),
		TargetGID:       intPtr(os.Getgid()),
		PathsNormalized: append([]string(nil), ownershipNormalizationRequiredPaths...),
		CompletedAt:     "2026-04-25T12:00:00Z",
	}, retainedNormalizationEvidenceFileMode)

	withSubmitterJob(t, service)
	_, err := service.Result(testCallerContext(), locator.RunID)
	if err == nil || err.Status != http.StatusConflict || err.Code != codeResultUnavailable {
		t.Fatalf("expected invalid preserved normalization evidence to fail closed, got %+v", err)
	}
}

func TestStatusTerminalSuccessWithInvalidNormalizationMarkerSkipsCleanupAndLeavesResultUnavailable(t *testing.T) {
	fixture := newSyntheticNormalizedRunFixture(t, "run-3333333333333333")
	fixture.service.nomadClient = terminalSuccessNomadClient(t, fixture.locator.JobID())
	marker := validOwnershipNormalizationMarker(fixture.locator.RunID)
	marker.CompletedAt = "not-a-timestamp"
	fixture.writeNormalizedRunState(t, &marker)

	status, err := fixture.service.Status(testCallerContext(), fixture.locator.RunID)
	if err != nil {
		t.Fatalf("status: %+v", err)
	}
	if !status.Terminal || status.Status != executionLifecycleStatusTerminal {
		t.Fatalf("expected terminal success status, got %+v", status)
	}
	requirePathExists(t, fixture.layout.stageRootDir)

	if _, ok, resultErr := fixture.service.readRetainedResultBundle(fixture.locator, testRunSubmitter); resultErr != nil {
		t.Fatalf("read retained result bundle: %+v", resultErr)
	} else if ok {
		t.Fatalf("did not expect retained result bundle with invalid present marker")
	}

	_, resultErr := fixture.service.Result(testCallerContext(), fixture.locator.RunID)
	if resultErr == nil || resultErr.Status != http.StatusConflict || resultErr.Code != codeResultUnavailable {
		t.Fatalf("expected result_unavailable after invalid marker blocks retention, got %+v", resultErr)
	}
}

func TestStatusTerminalFailureWithValidNormalizationMarkerRetainsStageRootForDebugging(t *testing.T) {
	fixture := newSyntheticNormalizedRunFixture(t, "run-4444444444444444")
	fixture.service.nomadClient = terminalFailedNomadClient(t, fixture.locator.JobID(), 7)
	marker := validOwnershipNormalizationMarker(fixture.locator.RunID)
	fixture.writeNormalizedRunState(t, &marker)

	status, err := fixture.service.Status(testCallerContext(), fixture.locator.RunID)
	if err != nil {
		t.Fatalf("status: %+v", err)
	}
	if !status.Terminal || status.Status != executionLifecycleStatusTerminal {
		t.Fatalf("expected terminal failure status, got %+v", status)
	}
	if status.ExitCode == nil || *status.ExitCode != 7 {
		t.Fatalf("expected exit code 7, got %+v", status)
	}
	requirePathExists(t, fixture.layout.stageRootDir)

	bundle, ok, resultErr := fixture.service.readRetainedResultBundle(fixture.locator, testRunSubmitter)
	if resultErr != nil {
		t.Fatalf("read retained result bundle: %+v", resultErr)
	}
	if !ok {
		t.Fatalf("expected retained result bundle for failed terminal run with readable normalized result tree")
	}
	entries := readAdmissionResultBundleEntries(t, bundle.Payload)
	if entries["summary.txt"] != "synthetic-ok\n" {
		t.Fatalf("unexpected summary entry %q", entries["summary.txt"])
	}
}

func TestStatusTerminalLostWithValidNormalizationMarkerRetainsStageRootForDebugging(t *testing.T) {
	fixture := newSyntheticNormalizedRunFixture(t, "run-5555555555555555")
	fixture.service.nomadClient = terminalLostNomadClient(t, fixture.locator.JobID(), 137)
	marker := validOwnershipNormalizationMarker(fixture.locator.RunID)
	fixture.writeNormalizedRunState(t, &marker)

	status, err := fixture.service.Status(testCallerContext(), fixture.locator.RunID)
	if err != nil {
		t.Fatalf("status: %+v", err)
	}
	if !status.Terminal || status.Status != executionLifecycleStatusTerminal {
		t.Fatalf("expected terminal lost status, got %+v", status)
	}
	if status.ExitCode == nil || *status.ExitCode != 137 {
		t.Fatalf("expected exit code 137, got %+v", status)
	}
	requirePathExists(t, fixture.layout.stageRootDir)

	bundle, ok, resultErr := fixture.service.readRetainedResultBundle(fixture.locator, testRunSubmitter)
	if resultErr != nil {
		t.Fatalf("read retained result bundle: %+v", resultErr)
	}
	if !ok {
		t.Fatalf("expected retained result bundle for lost terminal run with readable normalized result tree")
	}
	entries := readAdmissionResultBundleEntries(t, bundle.Payload)
	if entries["summary.txt"] != "synthetic-ok\n" {
		t.Fatalf("unexpected summary entry %q", entries["summary.txt"])
	}
}

func TestStatusTerminalCanceledWithValidNormalizationMarkerRetainsStageRootAndServesRetainedResult(t *testing.T) {
	fixture := newSyntheticNormalizedRunFixture(t, "run-6666666666666666")
	fixture.service.nomadClient = terminalCanceledNomadClient(t, fixture.locator.JobID(), 143)
	marker := validOwnershipNormalizationMarker(fixture.locator.RunID)
	fixture.writeNormalizedRunState(t, &marker)

	status, err := fixture.service.Status(testCallerContext(), fixture.locator.RunID)
	if err != nil {
		t.Fatalf("status: %+v", err)
	}
	if !status.Terminal || status.Status != executionLifecycleStatusTerminal {
		t.Fatalf("expected terminal canceled status, got %+v", status)
	}
	if status.ExitCode == nil || *status.ExitCode != 143 {
		t.Fatalf("expected exit code 143 for canceled terminal run, got %+v", status)
	}
	requirePathExists(t, fixture.layout.stageRootDir)
	requirePathExists(t, filepath.Join(fixture.layout.resultStageDir, "summary.txt"))

	bundle, ok, resultErr := fixture.service.readRetainedResultBundle(fixture.locator, testRunSubmitter)
	if resultErr != nil {
		t.Fatalf("read retained result bundle: %+v", resultErr)
	}
	if !ok {
		t.Fatalf("expected retained result bundle for canceled terminal run with readable normalized result tree")
	}
	entries := readAdmissionResultBundleEntries(t, bundle.Payload)
	if entries["summary.txt"] != "synthetic-ok\n" {
		t.Fatalf("unexpected summary entry %q", entries["summary.txt"])
	}

	result, resultErr := fixture.service.Result(testCallerContext(), fixture.locator.RunID)
	if resultErr != nil {
		t.Fatalf("result: %+v", resultErr)
	}
	resultEntries := readAdmissionResultBundleEntries(t, result.Payload)
	if resultEntries["summary.txt"] != "synthetic-ok\n" {
		t.Fatalf("unexpected result entry %q", resultEntries["summary.txt"])
	}
	requirePathExists(t, fixture.layout.stageRootDir)
	requirePathExists(t, filepath.Join(fixture.layout.resultStageDir, "summary.txt"))
}

func TestStatusTerminalCanceledWithInvalidNormalizationMarkerRetainsStageRootAndLeavesResultUnavailable(t *testing.T) {
	fixture := newSyntheticNormalizedRunFixture(t, "run-7777777777777777")
	fixture.service.nomadClient = terminalCanceledNomadClient(t, fixture.locator.JobID(), 143)
	marker := validOwnershipNormalizationMarker(fixture.locator.RunID)
	marker.CompletedAt = "not-a-timestamp"
	fixture.writeNormalizedRunState(t, &marker)

	status, err := fixture.service.Status(testCallerContext(), fixture.locator.RunID)
	if err != nil {
		t.Fatalf("status: %+v", err)
	}
	if !status.Terminal || status.Status != executionLifecycleStatusTerminal {
		t.Fatalf("expected terminal canceled status, got %+v", status)
	}
	if status.ExitCode == nil || *status.ExitCode != 143 {
		t.Fatalf("expected exit code 143 for canceled terminal run, got %+v", status)
	}
	requirePathExists(t, fixture.layout.stageRootDir)
	requirePathExists(t, filepath.Join(fixture.layout.resultStageDir, "summary.txt"))

	if _, ok, resultErr := fixture.service.readRetainedResultBundle(fixture.locator, testRunSubmitter); resultErr != nil {
		t.Fatalf("read retained result bundle: %+v", resultErr)
	} else if ok {
		t.Fatalf("did not expect retained result bundle with invalid present marker on canceled run")
	}

	_, resultErr := fixture.service.Result(testCallerContext(), fixture.locator.RunID)
	if resultErr == nil || resultErr.Status != http.StatusConflict || resultErr.Code != codeResultUnavailable {
		t.Fatalf("expected result_unavailable after invalid marker blocks canceled-run retention, got %+v", resultErr)
	}
	requirePathExists(t, fixture.layout.stageRootDir)
	requirePathExists(t, filepath.Join(fixture.layout.resultStageDir, "summary.txt"))
}

func TestRetainTerminalResultFailsClosedWhenResultTreeIsUnreadable(t *testing.T) {
	service, locator, layout := newResultTestService(t)

	mkdirWithMode(t, layout.resultStageDir, 0o700)
	writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("ok\n"), 0o600)
	requireChmod000ReadDenied(t, layout.resultStageDir)

	retained, err := service.retainTerminalResult(locator, testRunSubmitter)
	if err == nil {
		t.Fatalf("expected unreadable result tree to fail closed")
	}
	if retained {
		t.Fatalf("did not expect retained result bundle on unreadable tree")
	}
	if _, statErr := os.Stat(service.retainedResultBundlePath(locator)); !os.IsNotExist(statErr) {
		t.Fatalf("expected no retained result bundle, got %v", statErr)
	}
}

func TestResultReturnsUnavailableWhenTerminalResultTreeIsUnreadable(t *testing.T) {
	service, locator, layout := newResultTestService(t)

	mkdirWithMode(t, layout.resultStageDir, 0o700)
	writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("ok\n"), 0o600)
	requireChmod000ReadDenied(t, layout.resultStageDir)

	service.nomadClient = terminalSuccessNomadClient(t, locator.JobID())

	_, err := service.Result(testCallerContext(), locator.RunID)
	if err == nil || err.Status != http.StatusConflict || err.Code != codeResultUnavailable {
		t.Fatalf("expected result_unavailable for unreadable result tree, got %+v", err)
	}
	requirePathExists(t, layout.stageRootDir)
}

func TestValidateOwnershipNormalizationMarkerOptionalTargetUIDGID(t *testing.T) {
	marker := validOwnershipNormalizationMarker("run-0123456789abcdef")

	expectedUID := os.Getuid()
	expectedGID := os.Getgid()
	if err := validateOwnershipNormalizationMarker(marker, ownershipNormalizationMarkerExpectations{
		RunID:       "run-0123456789abcdef",
		ExpectedUID: &expectedUID,
		ExpectedGID: &expectedGID,
	}); err != nil {
		t.Fatalf("expected marker validation to accept matching target uid/gid: %v", err)
	}

	otherUID := expectedUID + 1
	if err := validateOwnershipNormalizationMarker(marker, ownershipNormalizationMarkerExpectations{
		RunID:       "run-0123456789abcdef",
		ExpectedUID: &otherUID,
		ExpectedGID: &expectedGID,
	}); err == nil {
		t.Fatalf("expected marker validation to reject mismatched target uid")
	}
}

func TestPreflightOptionalOwnershipNormalizationMarkerBlocksMissingMarkerInNonRootRequiredMode(t *testing.T) {
	platformDir := filepath.Join(t.TempDir(), "run", "platform")
	mkdirWithMode(t, platformDir, 0o700)

	expectedUID := os.Getuid()
	expectedGID := os.Getgid()
	_, err := preflightOptionalOwnershipNormalizationMarker(platformDir, ownershipNormalizationMarkerExpectations{
		RunID:         "run-0123456789abcdef",
		ExpectedUID:   &expectedUID,
		ExpectedGID:   &expectedGID,
		RequireMarker: true,
	})
	if err == nil {
		t.Fatal("expected missing marker to block in non-root-required mode")
	}
}

func TestPreflightOptionalOwnershipNormalizationMarkerBlocksTargetOwnerMismatchInNonRootRequiredMode(t *testing.T) {
	platformDir := filepath.Join(t.TempDir(), "run", "platform")
	mkdirWithMode(t, platformDir, 0o700)

	marker := validOwnershipNormalizationMarker("run-0123456789abcdef")
	mismatchedUID := os.Getuid() + 1
	marker.TargetUID = &mismatchedUID
	writeOwnershipNormalizationMarker(t, platformDir, marker, 0o600)

	expectedUID := os.Getuid()
	expectedGID := os.Getgid()
	_, err := preflightOptionalOwnershipNormalizationMarker(platformDir, ownershipNormalizationMarkerExpectations{
		RunID:         "run-0123456789abcdef",
		ExpectedUID:   &expectedUID,
		ExpectedGID:   &expectedGID,
		RequireMarker: true,
	})
	if err == nil {
		t.Fatal("expected target-owner mismatch to block in non-root-required mode")
	}
}

func TestPreflightOptionalOwnershipNormalizationMarkerRejectsWorldWritableMarkerAuthorityPath(t *testing.T) {
	platformDir := filepath.Join(t.TempDir(), "run", "platform")
	mkdirWithMode(t, platformDir, 0o755)
	writeOwnershipNormalizationMarker(t, platformDir, validOwnershipNormalizationMarker("run-0123456789abcdef"), 0o600)
	if err := os.Chmod(platformDir, 0o733); err != nil {
		t.Fatalf("chmod platform dir writable: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(platformDir, 0o755)
	})

	if _, err := preflightOptionalOwnershipNormalizationMarker(platformDir, ownershipNormalizationMarkerExpectations{
		RunID: "run-0123456789abcdef",
	}); err == nil {
		t.Fatal("expected workload-writable marker authority path to fail closed")
	}
}

func TestOwnershipNormalizationPreflightEnforcesAuthorityAndMarkerRules(t *testing.T) {
	const runID = "run-0123456789abcdef"
	expectations := ownershipNormalizationMarkerExpectations{RunID: runID}
	prepare := func(t *testing.T, markerMode os.FileMode) string {
		platformDir := filepath.Join(t.TempDir(), "run", "platform")
		mkdirWithMode(t, platformDir, 0o700)
		if markerMode != 0 {
			writeOwnershipNormalizationMarker(t, platformDir, validOwnershipNormalizationMarker(runID), markerMode)
		}
		return platformDir
	}
	refused := func(name, platformDir string, opts ownershipNormalizationMarkerExpectations) {
		if present, err := preflightOptionalOwnershipNormalizationMarker(platformDir, opts); err == nil || present {
			t.Fatalf("%s: preflight = %v, %v; want refusal", name, present, err)
		}
	}
	platformDir := prepare(t, 0)
	if present, err := preflightOptionalOwnershipNormalizationMarker(platformDir, expectations); err != nil || present {
		t.Fatalf("missing optional marker = %v, %v; want false, nil", present, err)
	}
	writeOwnershipNormalizationMarker(t, platformDir, validOwnershipNormalizationMarker(runID), 0o600)
	if present, err := preflightOptionalOwnershipNormalizationMarker(platformDir, expectations); err != nil || !present {
		t.Fatalf("present valid marker = %v, %v; want true, nil", present, err)
	}
	for _, test := range []struct {
		name string
		mode os.FileMode
	}{{"group-writable authority directory", 0o720}, {"world-writable authority directory", 0o702}} {
		dir := prepare(t, 0o600)
		if err := os.Chmod(dir, test.mode); err != nil {
			t.Fatal(err)
		}
		refused(test.name, dir, expectations)
	}
	for _, test := range []struct {
		name string
		mode os.FileMode
	}{{"group-writable marker", 0o620}, {"world-writable marker", 0o602}} {
		refused(test.name, prepare(t, test.mode), expectations)
	}
	for _, test := range []struct {
		name     string
		uid, gid int
	}{{"directory expected uid mismatch", os.Getuid() + 1, os.Getgid()}, {"directory expected gid mismatch", os.Getuid(), os.Getgid() + 1}} {
		uid, gid := test.uid, test.gid
		refused(test.name, prepare(t, 0), ownershipNormalizationMarkerExpectations{RunID: runID, ExpectedUID: &uid, ExpectedGID: &gid})
	}
	dirMarker := prepare(t, 0)
	mkdirWithMode(t, filepath.Join(dirMarker, ownershipNormalizationMarkerName), 0o700)
	refused("marker that is not a regular file", dirMarker, expectations)
	missingDir := filepath.Join(t.TempDir(), "absent", "platform")
	refused("missing required authority", missingDir, ownershipNormalizationMarkerExpectations{RunID: runID, RequireMarker: true})
	if marker, payload, err := loadValidatedOwnershipNormalizationMarkerAt(-1, ownershipNormalizationMarkerExpectations{}); err == nil || marker != nil || payload != nil {
		t.Fatalf("invalid authority directory fd = %v, %q, %v; want refusal", marker, payload, err)
	}
	platformDir = prepare(t, 0o600)
	uncleanMarkerPath := platformDir + "/./" + ownershipNormalizationMarkerName
	if _, _, _, err := loadValidatedOwnershipNormalizationMarker(uncleanMarkerPath, t.TempDir(), expectations); err == nil {
		t.Fatal("marker authority directory mismatch was accepted")
	}
	marker, payloadBytes, markerPath, err := loadValidatedOwnershipNormalizationMarker(uncleanMarkerPath, platformDir, expectations)
	if err != nil || marker == nil || len(payloadBytes) == 0 || markerPath != uncleanMarkerPath {
		t.Fatalf("valid marker load = %#v, %d bytes, %q, %v; want marker, bytes, given path", marker, len(payloadBytes), markerPath, err)
	}
}

func TestOwnershipNormalizationMarkerIsBoundedBySize(t *testing.T) {
	const runID, markerSize = "run-0123456789abcdef", 256 << 10
	platformDir := filepath.Join(t.TempDir(), "run", "platform")
	mkdirWithMode(t, platformDir, 0o700)
	markerBytes, err := json.Marshal(validOwnershipNormalizationMarker(runID))
	if err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(platformDir, ownershipNormalizationMarkerName)
	exact := append(append([]byte(nil), markerBytes...), bytes.Repeat([]byte{' '}, markerSize-len(markerBytes))...)
	writeFileWithMode(t, markerPath, exact, 0o600)
	if present, err := preflightOptionalOwnershipNormalizationMarker(platformDir, ownershipNormalizationMarkerExpectations{RunID: runID}); err != nil || !present {
		t.Fatalf("marker at exact size limit = %v, %v; want present, nil", present, err)
	}
	if err := os.WriteFile(markerPath, append(append([]byte(nil), exact...), ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if present, err := preflightOptionalOwnershipNormalizationMarker(platformDir, ownershipNormalizationMarkerExpectations{RunID: runID}); err == nil || present {
		t.Fatalf("marker over size limit = %v, %v; want refusal", present, err)
	}
}

func TestOwnershipNormalizationMarkerOwnedByAnotherUserOrGroupFailsClosed(t *testing.T) {
	const runID = "run-0123456789abcdef"
	prepare := func(t *testing.T) (string, string) {
		t.Helper()
		platformDir := filepath.Join(t.TempDir(), "run", "platform")
		mkdirWithMode(t, platformDir, 0o700)
		writeOwnershipNormalizationMarker(t, platformDir, validOwnershipNormalizationMarker(runID), 0o600)
		return platformDir, filepath.Join(platformDir, ownershipNormalizationMarkerName)
	}
	refused := func(t *testing.T, platformDir, label string) {
		t.Helper()
		info, err := os.Lstat(platformDir)
		if err != nil {
			t.Fatal(err)
		}
		expectedUID, expectedGID, err := ownershipIDsFromInfo(info)
		if err != nil {
			t.Fatal(err)
		}
		present, err := preflightOptionalOwnershipNormalizationMarker(platformDir, ownershipNormalizationMarkerExpectations{
			RunID: runID, ExpectedUID: &expectedUID, ExpectedGID: &expectedGID,
		})
		if err == nil || present {
			t.Fatalf("marker with %s = %v, %v; want refusal", label, present, err)
		}
		t.Logf("marker with %s refusal: %v", label, err)
		if err.Error() != "ownership-normalization marker has unexpected ownership" {
			t.Fatalf("marker with %s refused for another reason: %v", label, err)
		}
	}
	t.Run("owning user", func(t *testing.T) {
		if os.Geteuid() != 0 {
			rerunTestAsRootThroughSudo(t)
			return
		}
		platformDir, markerPath := prepare(t)
		info, err := os.Lstat(platformDir)
		if err != nil {
			t.Fatal(err)
		}
		expectedUID, _, err := ownershipIDsFromInfo(info)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(markerPath, expectedUID+1, -1); err != nil {
			t.Fatalf("give marker another user as root: %v", err)
		}
		refused(t, platformDir, "another owning user")
	})
	t.Run("group", func(t *testing.T) {
		platformDir, markerPath := prepare(t)
		info, err := os.Lstat(platformDir)
		if err != nil {
			t.Fatal(err)
		}
		_, expectedGID, err := ownershipIDsFromInfo(info)
		if err != nil {
			t.Fatal(err)
		}
		foreignGID := -1
		if os.Geteuid() == 0 {
			foreignGID = expectedGID + 1
		} else {
			groups, err := os.Getgroups()
			if err != nil {
				t.Skipf("cannot read supplementary groups: %v", err)
			}
			for _, candidate := range groups {
				if candidate != expectedGID {
					foreignGID = candidate
					break
				}
			}
		}
		if foreignGID < 0 {
			t.Skip("needs root or a supplementary group to give the marker another group")
		}
		if err := os.Chown(markerPath, -1, foreignGID); err != nil {
			t.Fatalf("give marker another group: %v", err)
		}
		refused(t, platformDir, "another group")
	})
}

func terminalSuccessNomadClient(t *testing.T, jobID string) *nomadClient {
	t.Helper()
	return terminalNomadClient(t, jobID, "complete", 0)
}

func terminalFailedNomadClient(t *testing.T, jobID string, exitCode int) *nomadClient {
	t.Helper()
	return terminalNomadClient(t, jobID, "failed", exitCode)
}

func terminalLostNomadClient(t *testing.T, jobID string, exitCode int) *nomadClient {
	t.Helper()
	return terminalNomadClient(t, jobID, "lost", exitCode)
}

func terminalCanceledNomadClient(t *testing.T, jobID string, exitCode int) *nomadClient {
	t.Helper()
	// ES currently observes canceled runs as terminal non-success rather than as a
	// distinct public canceled terminal phase.
	return terminalNomadClient(t, jobID, "complete", exitCode)
}

func terminalNomadClient(t *testing.T, jobID string, clientStatus string, exitCode int) *nomadClient {
	t.Helper()

	return newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/job/" + jobID:
			_, _ = w.Write([]byte(`{"ID":"` + jobID + `","Status":"dead",` + testSubmitterJobMeta + `}`))
		case "/v1/job/" + jobID + "/allocations":
			_, _ = w.Write([]byte(`[{"ID":"alloc-1","ModifyIndex":1}]`))
		case "/v1/allocation/alloc-1":
			_, _ = w.Write([]byte(`{"ID":"alloc-1","ClientStatus":"` + clientStatus + `","TaskStates":{"task":{"State":"dead","Events":[{"Type":"Terminated","ExitCode":` + exitCodeString(exitCode) + `}]}}}`))
		default:
			t.Fatalf("unexpected path %q", r.URL.Path)
		}
	}))
}

func terminalSuccessAllocation() *nomadAllocationDetail {
	return &nomadAllocationDetail{
		ClientStatus: "complete",
		TaskStates: map[string]nomadTaskState{
			nomadTaskName: {
				State: "dead",
				Events: []nomadTaskEvent{
					{Type: "Terminated", ExitCode: 0},
				},
			},
		},
	}
}

func mkdirWithMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()

	if err := os.MkdirAll(path, mode); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func writeFileWithMode(t *testing.T, path string, payload []byte, mode os.FileMode) {
	t.Helper()

	mkdirWithMode(t, filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, payload, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func requirePathExists(t *testing.T, path string) {
	t.Helper()

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected path %s to exist: %v", path, err)
	}
}

func validOwnershipNormalizationMarker(runID string) ownershipNormalizationMarker {
	targetUID := os.Getuid()
	targetGID := os.Getgid()
	return ownershipNormalizationMarker{
		SchemaVersion:   ownershipNormalizationMarkerSchemaVersion,
		Status:          ownershipNormalizationMarkerStatus,
		RunID:           runID,
		TargetUID:       &targetUID,
		TargetGID:       &targetGID,
		PathsNormalized: append([]string(nil), ownershipNormalizationRequiredPaths...),
		CompletedAt:     "2026-04-25T12:00:00Z",
	}
}

func writeOwnershipNormalizationMarker(t *testing.T, platformDir string, marker ownershipNormalizationMarker, mode os.FileMode) {
	t.Helper()

	payload, err := json.Marshal(marker)
	if err != nil {
		t.Fatalf("marshal ownership-normalization marker: %v", err)
	}
	writeFileWithMode(t, filepath.Join(platformDir, ownershipNormalizationMarkerName), append(payload, '\n'), mode)
}

type syntheticNormalizedRunFixture struct {
	service *Service
	locator executionLocator
	layout  executionPackageLayout
}

func newSyntheticNormalizedRunFixture(t *testing.T, runID string) syntheticNormalizedRunFixture {
	t.Helper()

	service := &Service{
		cfg: esconfig.Config{
			Execution: esconfig.ExecutionConfig{
				StagingRootDir:     filepath.Join(physicalTestTempDir(t), "stage"),
				ResultsRootDir:     filepath.Join(physicalTestTempDir(t), "results"),
				RetainedResultAuth: esconfig.RetainedResultAuthConfig{StoreID: "test_store", KeyID: "test_key", KeyFile: "/synthetic/retained-result-key"},
			},
		},
		resultAuth: syntheticResultAuthenticator(),
	}
	if err := os.MkdirAll(service.cfg.Execution.StagingRootDir, 0o700); err != nil {
		t.Fatalf("mkdir staging root: %v", err)
	}
	if err := os.MkdirAll(service.cfg.Execution.ResultsRootDir, 0o700); err != nil {
		t.Fatalf("mkdir results root: %v", err)
	}
	for _, root := range []string{service.cfg.Execution.StagingRootDir, service.cfg.Execution.ResultsRootDir} {
		if err := os.Chown(root, os.Getuid(), os.Getgid()); err != nil {
			t.Fatalf("normalize test root owner: %v", err)
		}
	}
	locator := newExecutionLocatorFromRunID(runID)
	owner := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
	custody, err := claimStagingCustody(service.cfg.Execution.StagingRootDir, runID, owner)
	if err != nil {
		t.Fatalf("claim synthetic run root: %v", err)
	}
	if err := custody.close(); err != nil {
		t.Fatalf("close synthetic run-root custody: %v", err)
	}
	return syntheticNormalizedRunFixture{
		service: service,
		locator: locator,
		layout:  newExecutionPackageLayout(service.cfg, locator),
	}
}

func (f syntheticNormalizedRunFixture) writeNormalizedRunState(t *testing.T, marker *ownershipNormalizationMarker) {
	t.Helper()

	mkdirWithMode(t, f.layout.payloadStageDir, 0o700)
	mkdirWithMode(t, f.layout.platformStageDir, 0o700)
	mkdirWithMode(t, filepath.Join(f.layout.runStageDir, "work"), 0o700)
	mkdirWithMode(t, f.layout.resultStageDir, 0o700)
	writeFileWithMode(t, filepath.Join(f.layout.payloadStageDir, executionPayloadArchiveName), []byte("payload"), 0o600)
	writeFileWithMode(t, filepath.Join(f.layout.platformStageDir, "runtime.txt"), []byte("platform"), 0o600)
	writeFileWithMode(t, filepath.Join(f.layout.runStageDir, "work", "entrypoint"), []byte("#!/bin/sh\n"), 0o700)
	writeFileWithMode(t, filepath.Join(f.layout.resultStageDir, "summary.txt"), []byte("synthetic-ok\n"), 0o600)
	if marker != nil {
		writeOwnershipNormalizationMarker(t, f.layout.platformStageDir, *marker, 0o600)
	}
}

func exitCodeString(exitCode int) string {
	return strconv.Itoa(exitCode)
}
