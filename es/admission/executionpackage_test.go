package admission

import (
	"context"
	"net/http"
	"path/filepath"
	"reflect"
	"testing"

	esconfig "execution-substrate/es/config"
)

// newExecutionPackageLayout is retained only as a test compatibility adapter
// for historical fixtures. Production layout construction accepts the frozen
// host context directly.
func newExecutionPackageLayout(cfg esconfig.Config, locator executionLocator) executionPackageLayout {
	return newExecutionPackageLayoutFromHost(hostMaterializationContext{stagingRootDir: cfg.Execution.StagingRootDir}, locator)
}

// stageExecutionInputs is a test-only compatibility adapter for the historical
// custody fixture. Production has one materialization path: Submit constructs
// the typed run/material projections and calls materializeExecutionInputs.
func (s *Service) stageExecutionInputs(locator executionLocator, payloadBytes []byte, owner executionPlatformStateOwner) (stagedExecutionInputs, error) {
	host := newHostMaterializationContext(
		s.cfg.Execution.StagingRootDir,
		s.cfg.Execution.ResultsRootDir,
		owner,
		s.cfg.Nomad.Datacenter,
	)
	run := newResolvedRunProjection(newResolvedExecutionPlan(resolvedPlanFacts{}), host, grantCaller(testGrantCaller), locator)
	runtimeSupportBytes, _, err := captureRuntimeSupport(s.cfg.Execution.RuntimeSupportBinary)
	if err != nil {
		return stagedExecutionInputs{}, err
	}
	custody, err := claimStagingCustody(host.stagingRootDir, locator.RunID, owner)
	if err != nil {
		return stagedExecutionInputs{}, err
	}
	defer func() { _ = custody.close() }()
	stage, publicErr := materializeExecutionInputs(context.Background(), custody, run, resolvedExecutionMaterial{
		payloadBytes:        append([]byte(nil), payloadBytes...),
		runtimeSupportBytes: runtimeSupportBytes,
	})
	if publicErr != nil {
		return stagedExecutionInputs{}, publicErr
	}
	if err := custody.revalidateBeforeHandoff(context.Background()); err != nil {
		return stagedExecutionInputs{}, err
	}
	return stage, nil
}

func TestExecutionPackageLayoutLocalizesStageAndRuntimePaths(t *testing.T) {
	host := newHostMaterializationContext("/tmp/es-stage", "/tmp/es-results", executionPlatformStateOwner{}, "dc1")
	locator := newExecutionLocatorFromRunID("run-0123456789abcdef")

	layout := newExecutionPackageLayoutFromHost(host, locator)

	if layout.stageRootDir != filepath.Join("/tmp/es-stage", locator.RunID) {
		t.Fatalf("expected run-scoped stage root, got %q", layout.stageRootDir)
	}
	if layout.payloadStageDir != filepath.Join(layout.stageRootDir, executionPayloadStageDirName) {
		t.Fatalf("expected payload stage dir under stage root, got %q", layout.payloadStageDir)
	}
	if layout.payloadArchivePath != filepath.Join(layout.payloadStageDir, executionPayloadArchiveName) {
		t.Fatalf("expected payload archive path under payload stage dir, got %q", layout.payloadArchivePath)
	}
	if layout.runStageDir != filepath.Join(layout.stageRootDir, executionRunStageDirName) {
		t.Fatalf("expected run stage dir under stage root, got %q", layout.runStageDir)
	}
	if layout.platformStageDir != filepath.Join(layout.runStageDir, "platform") {
		t.Fatalf("expected platform stage dir under run stage dir, got %q", layout.platformStageDir)
	}
	if layout.resultStageDir != filepath.Join(layout.runStageDir, executionResultStageDirName) {
		t.Fatalf("expected result stage dir under run stage dir, got %q", layout.resultStageDir)
	}
	if layout.runtimeSupportPath != filepath.Join(layout.platformStageDir, executionRuntimeSupportName) {
		t.Fatalf("expected runtime support binary staged under platform dir, got %q", layout.runtimeSupportPath)
	}
	if layout.mountsStageRootDir != filepath.Join(layout.stageRootDir, executionMountsStageDirName) {
		t.Fatalf("expected mounts stage root under stage root, got %q", layout.mountsStageRootDir)
	}
	if layout.runtimePayloadRoot != executionRuntimePayloadRoot {
		t.Fatalf("expected runtime payload root %q, got %q", executionRuntimePayloadRoot, layout.runtimePayloadRoot)
	}
	if layout.runtimeRunRoot != executionRuntimeRunRoot {
		t.Fatalf("expected runtime run root %q, got %q", executionRuntimeRunRoot, layout.runtimeRunRoot)
	}
	if layout.runtimePlatformDir != executionRuntimePlatformDir {
		t.Fatalf("expected runtime platform dir %q, got %q", executionRuntimePlatformDir, layout.runtimePlatformDir)
	}
	if layout.runtimeWorkDir != executionRuntimeWorkDir {
		t.Fatalf("expected runtime work dir %q, got %q", executionRuntimeWorkDir, layout.runtimeWorkDir)
	}
	if layout.runtimeResultDir != executionRuntimeResultDir {
		t.Fatalf("expected runtime result dir %q, got %q", executionRuntimeResultDir, layout.runtimeResultDir)
	}
	if layout.runtimeEntrypoint != executionRuntimeEntrypointPath {
		t.Fatalf("expected runtime entrypoint %q, got %q", executionRuntimeEntrypointPath, layout.runtimeEntrypoint)
	}
	mounts := layout.runtimeMountSpecs([]stagedRuntimeMount{
		{
			sourceDir:  "/tmp/es-stage/run-0123456789abcdef/mounts/00/contents",
			targetPath: "/execution/mounts/config",
			readOnly:   true,
		},
	})
	want := []any{
		map[string]any{"type": "bind", "source": layout.payloadStageDir, "target": "/execution/staged", "readonly": true},
		map[string]any{"type": "bind", "source": layout.runStageDir, "target": "/execution/run", "readonly": false},
		map[string]any{"type": "bind", "source": "/tmp/es-stage/run-0123456789abcdef/mounts/00/contents", "target": "/execution/mounts/config", "readonly": true},
	}
	if !reflect.DeepEqual(mounts, want) {
		t.Fatalf("unexpected mounts: got %#v want %#v", mounts, want)
	}
}

func TestResolvedRuntimeCommandExactVectors(t *testing.T) {
	tests := []struct {
		name    string
		argv    []string
		timeout int
		want    []string
	}{
		{
			name:    "empty argv",
			timeout: 0,
			want: []string{
				"supervisor",
				"--payload-archive", "/execution/staged/artifact.tar.gz",
				"--work-dir", "/execution/run/work",
				"--result-dir", "/execution/run/result",
				"--entrypoint", "/execution/run/work/entrypoint",
				"--timeout-seconds", "0",
				"--no-identity",
				"--",
			},
		},
		{
			name:    "ordered argv and explicit timeout",
			argv:    []string{"first", "--second", "third"},
			timeout: 17,
			want: []string{
				"supervisor",
				"--payload-archive", "/execution/staged/artifact.tar.gz",
				"--work-dir", "/execution/run/work",
				"--result-dir", "/execution/run/result",
				"--entrypoint", "/execution/run/work/entrypoint",
				"--timeout-seconds", "17",
				"--no-identity",
				"--",
				"first", "--second", "third",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			argv := append([]string(nil), test.argv...)
			command := newResolvedRuntimeCommand(argv, test.timeout)
			if command.executable != "/execution/run/platform/es-runtime-support" {
				t.Fatalf("unexpected executable %q", command.executable)
			}
			if !reflect.DeepEqual(command.arguments, test.want) {
				t.Fatalf("unexpected command arguments: got %#v want %#v", command.arguments, test.want)
			}
			if len(argv) > 0 {
				argv[0] = "mutated"
				if command.arguments[len(command.arguments)-len(argv)] == "mutated" {
					t.Fatal("typed command retained the caller argv")
				}
			}
			copied := copyResolvedRuntimeCommand(command)
			copied.arguments[0] = "mutated"
			if command.arguments[0] != "supervisor" {
				t.Fatal("typed command copy retained the source argument slice")
			}
		})
	}
}

func TestMaterializeExecutionInputsReportsFixedStageFailures(t *testing.T) {
	newCustody := func(t *testing.T) (*stagingCustody, executionPackageLayout) {
		return claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	}
	material := resolvedExecutionMaterial{payloadBytes: []byte("payload"), runtimeSupportBytes: []byte("support")}
	t.Run("closed custody", func(t *testing.T) {
		custody, layout := newCustody(t)
		if err := custody.close(); err != nil {
			t.Fatal(err)
		}
		_, publicErr := materializeExecutionInputs(t.Context(), custody, resolvedRunProjection{layout: layout}, material)
		assertFixedPublicError(t, publicErr, http.StatusInternalServerError, codeSubmissionFailed, "stage artifact payload failed")
	})
	for _, test := range []struct {
		name    string
		prepare func(t *testing.T, custody *stagingCustody)
	}{
		{
			name: "payload archive occupied",
			prepare: func(t *testing.T, custody *stagingCustody) {
				if err := custody.writeFile(executionPayloadStageDirName+"/"+executionPayloadArchiveName, []byte("occupied"), stableStageFileMode); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "result folder occupied by a file",
			prepare: func(t *testing.T, custody *stagingCustody) {
				if err := custody.writeFile(executionRunStageDirName+"/"+executionResultStageDirName, []byte("occupied"), stableStageFileMode); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "support binary occupied",
			prepare: func(t *testing.T, custody *stagingCustody) {
				if err := custody.writeFile(executionRunStageDirName+"/platform/"+executionRuntimeSupportName, []byte("existing"), stableStageExecFileMode); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			custody, layout := newCustody(t)
			test.prepare(t, custody)
			_, publicErr := materializeExecutionInputs(t.Context(), custody, resolvedRunProjection{layout: layout}, material)
			assertFixedPublicError(t, publicErr, http.StatusInternalServerError, codeSubmissionFailed, "stage artifact payload failed")
		})
	}
	custody, layout := newCustody(t)
	run := resolvedRunProjection{layout: layout, mounts: []resolvedMountPlan{{targetPath: "/execution/mounts/config", readOnly: true}}}
	_, publicErr := materializeExecutionInputs(t.Context(), custody, run, material)
	assertFixedPublicError(t, publicErr, http.StatusInternalServerError, codeSubmissionFailed, "runtime mount material did not match the resolved plan")
}
