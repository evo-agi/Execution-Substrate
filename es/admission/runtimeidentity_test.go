package admission

import (
	"path"
	"strings"
	"testing"
)

func TestRuntimeIdentityHandoffUsesCanonicalEndpointDiscovery(t *testing.T) {
	handoff := runtimeIdentityHandoffForRun("run-0123456789abcdef")

	if handoff.endpointEnvKey != runtimeIdentityEndpointEnvKey {
		t.Fatalf("expected endpoint env key %q, got %q", runtimeIdentityEndpointEnvKey, handoff.endpointEnvKey)
	}
	if !strings.HasPrefix(handoff.endpointURI, "unix://") {
		t.Fatalf("expected unix endpoint URI, got %q", handoff.endpointURI)
	}
	if strings.Contains(handoff.endpointURI, "/execution/") {
		t.Fatalf("did not expect endpoint URI to expose container runtime path conventions, got %q", handoff.endpointURI)
	}
	if workspaceDir := handoff.workspaceDir(); workspaceDir != path.Dir(strings.TrimPrefix(handoff.endpointURI, "unix://")) {
		t.Fatalf("expected workspace dir to be derived from endpoint URI, got %q", workspaceDir)
	}
	if !strings.HasPrefix(handoff.workspaceDir(), runtimeIdentityWorkspaceRoot+"/") {
		t.Fatalf("expected workspace dir to stay under %q, got %q", runtimeIdentityWorkspaceRoot, handoff.workspaceDir())
	}
	if handoff.internalDir() != path.Join(handoff.workspaceDir(), runtimeIdentityInternalDirName) {
		t.Fatalf("expected internal dir under workspace dir, got %q", handoff.internalDir())
	}
	if handoff.spireSocketPath() != path.Join(handoff.internalDir(), runtimeIdentitySPIRESocketName) {
		t.Fatalf("expected helper-private SPIRE socket path under internal dir, got %q", handoff.spireSocketPath())
	}
}

func TestRuntimeIdentityHandoffUsesDocumentedPathsAndDefaultsMissingRunID(t *testing.T) {
	const runID = "run-0123456789abcdef"
	handoff := runtimeIdentityHandoffForRun(runID)
	if handoff.endpointEnvKey != "EXEC_WORKLOAD_IDENTITY_ENDPOINT" ||
		handoff.endpointURI != "unix:///run/es-runtime-identity/"+runID+"/endpoint" ||
		handoff.endpointPath() != "/run/es-runtime-identity/"+runID+"/endpoint" ||
		handoff.workspaceDir() != "/run/es-runtime-identity/"+runID ||
		handoff.internalDir() != "/run/es-runtime-identity/"+runID+"/internal" ||
		handoff.spireSocketPath() != "/run/es-runtime-identity/"+runID+"/internal/spire-agent.sock" ||
		handoff.spireSourceDirPath() != "/run/es-runtime-identity/"+runID+"/internal/source" {
		t.Fatalf("unexpected runtime identity handoff %+v", handoff)
	}
	if runtimeIdentityHandoffForRun("  "+runID+"\t") != handoff {
		t.Fatal("runtime identity handoff did not trim the run ID")
	}
	current := currentRuntimeIdentityHandoff()
	for _, missing := range []string{"", "   "} {
		if got := runtimeIdentityHandoffForRun(missing); got != current ||
			got.endpointURI != "unix:///run/es-runtime-identity/current/endpoint" {
			t.Fatalf("missing run ID %q gave %+v, want current handoff %+v", missing, got, current)
		}
	}
	if got := (runtimeIdentityHandoff{endpointURI: " unix:///run/es-runtime-identity/run-x/endpoint "}).endpointPath(); got != "/run/es-runtime-identity/run-x/endpoint" {
		t.Fatalf("padded endpoint URI path = %q", got)
	}
}

func TestValidateReservedRuntimePathsRejectsRuntimeIdentityWorkspaceOverlap(t *testing.T) {
	handoff := runtimeIdentityHandoffForRun("run-0123456789abcdef")
	testCases := []string{
		runtimeIdentityWorkspaceRoot,
		"/run",
		handoff.workspaceDir(),
		handoff.endpointPath(),
		handoff.internalDir(),
		handoff.spireSocketPath(),
		" " + runtimeIdentityWorkspaceRoot + " ",
		executionRuntimePayloadRoot,
		executionRuntimeRunRoot,
	}

	for _, targetPath := range testCases {
		targetPath := targetPath
		t.Run(targetPath, func(t *testing.T) {
			err := ValidateReservedRuntimePaths([]string{targetPath})
			if err == nil || !strings.Contains(err.Error(), "must not overlap reserved runtime paths") {
				t.Fatalf("expected reserved path overlap error for %q, got %v", targetPath, err)
			}
		})
	}
}

func TestValidateReservedRuntimePathsAllowsCallerRuntimeMountSubtree(t *testing.T) {
	err := ValidateReservedRuntimePaths([]string{"", "   ", "/execution/mounts/config"})
	if err != nil {
		t.Fatalf("expected caller mount subtree to remain allowed, got %v", err)
	}
}
