package admission

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// TestPagesSayARunGetsTheSharedIdentityExactlyWhileItDoes submits a run that
// no grant gives an identity and compares its Nomad job with what the pages
// say about such a run today. The first step of
// .docs/system_overview/named_workload_identities.md takes the shared
// identity away, and then these sentences have to go in the same change.
func TestPagesSayARunGetsTheSharedIdentityExactlyWhileItDoes(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	payload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
	})
	fixture = fixture.withPayload(t, payload)
	service, _, _ := newAdmissionTestService(t, fixture)
	service.arsClient = newResolvedPlanDependencyClient(t, resolvedPlanArtifactHandler(t, fixture, payload, nil))
	var submitted []byte
	service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		submitted, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"EvalID":"eval-1"}`))
	}))
	if _, err := service.Submit(testCallerContext(), fixture.prepareRequest()); err != nil {
		t.Fatalf("submit: %+v", err)
	}
	var request struct {
		Job struct {
			TaskGroups []struct {
				Tasks []struct {
					Env    map[string]string
					Config struct {
						Mounts []struct{ Source string }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(submitted, &request); err != nil || len(request.Job.TaskGroups) != 1 || len(request.Job.TaskGroups[0].Tasks) != 1 {
		t.Fatalf("submitted job: %v %s", err, submitted)
	}
	task := request.Job.TaskGroups[0].Tasks[0]
	// Vault gives the shared identity its rights through this role; the helper
	// gets the identity through the folder of the SPIRE agent's socket.
	hasRole := task.Env["EXEC_WORKLOAD_VAULT_AUTH_ROLE"] != ""
	hasSPIRE := false
	for _, mount := range task.Config.Mounts {
		hasSPIRE = hasSPIRE || mount.Source == filepath.Dir(service.cfg.Execution.SPIREWorkloadAPISocketPath)
	}
	if hasRole != hasSPIRE {
		t.Fatalf("the run gets half of the shared identity: Vault role %t, SPIRE socket %t", hasRole, hasSPIRE)
	}

	root := repositoryRootForAdmissionGuard(t)
	for _, status := range []struct{ page, sentence string }{
		{".docs/system_overview/named_workload_identities.md", "Nothing on this page is implemented."},
		{".docs/system_overview/named_workload_identities.md", "Today every run but those on `agent/v1`, which get none, gets the same identity and may log in to Vault with the same role."},
		{".docs/execution_lifecycle/contracts.md", "Until it lands, sections 5 and 6 describe current behavior for it: every run receives the shared workload identity, except a run on the agent runtime profile, `agent/v1`, which receives none"},
		{".docs/execution_lifecycle/contracts.md", "such a configuration admits every run that requests no network, and every run receives the shared workload identity, except a run on `agent/v1`, which receives none."},
	} {
		text := strings.Join(strings.Fields(mustReadAdmissionRepoSource(t, root, status.page)), " ")
		if says := strings.Contains(text, status.sentence); says != hasRole {
			t.Errorf("%s says %q: %t, but a run gets the shared identity: %t; change the page together with ES", status.page, status.sentence, says, hasRole)
		}
	}
}
