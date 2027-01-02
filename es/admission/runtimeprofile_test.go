package admission

import (
	"net/http"
	"strings"
	"testing"

	esconfig "execution-substrate/es/config"
)

// retiredControlPlaneNormalShellProfile is the name of a runtime profile ES no
// longer has. Tests use it to prove that ES treats the name like any other it
// does not know.
const retiredControlPlaneNormalShellProfile = "control-plane-normal-shell/v1"

// TestResolveExecutionRuntimeProfileTrimsTheConfiguredImage: the image comes
// from execution.base_image, without white space around it.
func TestResolveExecutionRuntimeProfileTrimsTheConfiguredImage(t *testing.T) {
	profile, err := resolveExecutionRuntimeProfile(esconfig.ExecutionConfig{BaseImage: "  alpine:3.20\n"}, PrepareRequest{}, preparedArtifact{})
	if err != nil || profile != (executionRuntimeProfile{name: runtimeProfileDefaultStaticScript, image: "alpine:3.20"}) {
		t.Fatalf("got %+v, %+v", profile, err)
	}
}

func TestResolveExecutionRuntimeProfileKeepsDefaultWhenAnnotationAbsentOrBlank(t *testing.T) {
	cfg := esconfig.ExecutionConfig{BaseImage: "alpine:3.20"}
	for name, annotations := range map[string]map[string]string{
		"no annotations": nil,
		"other keys":     {"execution_substrate.other": "x"},
		"empty":          {runtimeProfileAnnotationKey: ""},
		"blank":          {runtimeProfileAnnotationKey: "   "},
	} {
		t.Run(name, func(t *testing.T) {
			profile, err := resolveExecutionRuntimeProfile(cfg, PrepareRequest{Invocation: ArtifactInvocation{Annotations: annotations}}, preparedArtifact{})
			if err != nil {
				t.Fatalf("expected the default profile to resolve, got %+v", err)
			}
			if want := (executionRuntimeProfile{name: runtimeProfileDefaultStaticScript, image: "alpine:3.20"}); profile != want {
				t.Fatalf("got %+v, want %+v", profile, want)
			}
		})
	}
}

// The one profile a request selects by its name is the agent profile
// (agent_profile_test.go). ES refuses every other name, also with that profile
// switched on.
func TestResolveExecutionRuntimeProfileRefusesEveryOtherName(t *testing.T) {
	cfg := esconfig.ExecutionConfig{BaseImage: "alpine:3.20"}
	cfg.RuntimeProfiles.Agent = agentTestProfileConfig()
	for _, requested := range []string{
		// The default is implicit: naming it is not a way to select it.
		runtimeProfileDefaultStaticScript,
		retiredControlPlaneNormalShellProfile,
		"future-runtime/v1",
		"unknown/v1",
		"Agent/v1",
		"agent",
		// An image is not a profile.
		"alpine:3.20",
	} {
		for _, spelling := range []string{requested, "  " + requested + "\t"} {
			t.Run(spelling, func(t *testing.T) {
				profile, err := resolveExecutionRuntimeProfile(cfg, PrepareRequest{Invocation: ArtifactInvocation{
					Annotations: map[string]string{runtimeProfileAnnotationKey: spelling},
				}}, preparedArtifact{manifest: Manifest{ArtifactType: "static-script"}})
				if profile != (executionRuntimeProfile{}) {
					t.Fatalf("a refused request still resolved %+v", profile)
				}
				if err == nil || err.Status != http.StatusBadRequest || err.Code != codeUnsupportedRuntimeProfile ||
					err.Message != `unsupported runtime profile "`+strings.TrimSpace(requested)+`"` {
					t.Fatalf("got %+v, want 400 %s that names %q", err, codeUnsupportedRuntimeProfile, requested)
				}
			})
		}
	}
}

// A retained claim is compared with the profile its request asks for.
func TestARequestAsksForTheDefaultRuntimeProfileWhenItNamesNone(t *testing.T) {
	for named, want := range map[string]string{
		"":            runtimeProfileDefaultStaticScript,
		" \t ":        runtimeProfileDefaultStaticScript,
		" agent/v1\n": runtimeProfileAgent,
		" other/v1 ":  "other/v1",
	} {
		request := PrepareRequest{Invocation: ArtifactInvocation{Annotations: map[string]string{runtimeProfileAnnotationKey: named}}}
		if got := requestedRuntimeProfileName(request); got != want {
			t.Errorf("a request that names %q asks for %q, want %q", named, got, want)
		}
	}
	if got := requestedRuntimeProfileName(PrepareRequest{}); got != runtimeProfileDefaultStaticScript {
		t.Errorf("a request without annotations asks for %q", got)
	}
}
