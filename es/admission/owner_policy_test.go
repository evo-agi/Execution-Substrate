package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"execution-substrate/es/controlstate"
	"execution-substrate/es/ownerpolicy"
	"execution-substrate/es/ownerpolicy/ownerpolicytest"
)

// These tests hold ES's admission to section 5D of
// .docs/execution_lifecycle/contracts.md: what it tells the owner's rules, when
// it asks them, and which policy it starts under. How the rules are read,
// signed and evaluated is tested in es/ownerpolicy.

// exactRules permits run and nothing else: each effect it lists has one rule
// that states every fact ES gives for it. change can put another value, or
// another condition, in place of one of the facts.
type exactRules struct {
	caller, artifact, publisher, signer, artifactType string
	profile                                           string
	cpu, memoryMB                                     int
	timeout                                           string
	lane                                              string
	mounted, mountedPublisher, mountedSigner          string
	target                                            string
}

func (r exactRules) text() string {
	limits := fmt.Sprintf(`context.runtime_profile == %q && context.cpu == %d && context.memory_mb == %d && %s`, r.profile, r.cpu, r.memoryMB, r.timeout)
	artifact := fmt.Sprintf(`resource.artifact_type == %q && resource.publisher == %q && resource.signer_key_id == %q`, r.artifactType, r.publisher, r.signer)
	return fmt.Sprintf(`@id("run")
permit (principal == ES::Caller::%[1]q, action == ES::Action::"run", resource == ES::Package::%[2]q)
when { %[3]s && %[4]s };
@id("network")
permit (principal == ES::Caller::%[1]q, action == ES::Action::"use_network", resource == ES::Package::%[2]q)
when { %[3]s && %[4]s && context.egress_lane == %[5]q };
@id("mount")
permit (principal == ES::Caller::%[1]q, action == ES::Action::"mount", resource == ES::Package::%[6]q)
when {
  resource.artifact_type == "static-script" && resource.publisher == %[7]q && resource.signer_key_id == %[8]q && %[4]s &&
  context.package == ES::Package::%[2]q && context.package.artifact_type == %[9]q && context.package.publisher == %[10]q && context.package.signer_key_id == %[11]q &&
  context.target_path == %[12]q
};
`, r.caller, r.artifact, artifact, limits, r.lane, r.mounted, r.mountedPublisher, r.mountedSigner, r.artifactType, r.publisher, r.signer, r.target)
}

// ownerRulesFor states f's run with its default limits.
func ownerRulesFor(f *trustRecheckFixture) exactRules {
	const publisher, signer = "spiffe://execution.internal/operator/local", "ags-artifact-signer"
	return exactRules{
		caller: testGrantCaller, artifact: f.artifact.discovery.Artifact.ArtifactDigest, publisher: publisher, signer: signer, artifactType: "static-script",
		profile: runtimeProfileDefaultStaticScript, cpu: defaultSubmitCPU, memoryMB: defaultSubmitMemoryMB, timeout: "!(context has timeout_seconds)",
		lane:    "unrestricted",
		mounted: f.mount.discovery.Artifact.ArtifactDigest, mountedPublisher: publisher, mountedSigner: signer, target: "/execution/mounts/config",
	}
}

// ES tells the rules each fact of the run that it starts: rules that state all
// of them permit it, and the same rules with one other value refuse it.
func TestTheOwnersRulesSeeTheRunThatStarts(t *testing.T) {
	explicit := func(f *trustRecheckFixture) exactRules {
		f.request.Resources = &ExecutionResources{CPU: 321, MemoryMB: 654}
		f.request.TimeoutSeconds = 77
		// ES mounts at the path without the spaces, and states that path.
		f.request.Invocation.Mounts[0].TargetPath = " /execution/mounts/config "
		rules := ownerRulesFor(f)
		rules.cpu, rules.memoryMB, rules.timeout = 321, 654, "context has timeout_seconds && context.timeout_seconds == 77"
		return rules
	}
	const other = "spiffe://execution.internal/user/alice"
	otherDigest := labeledDigest("0e")
	refusedRun, refusedNetwork, refusedMount := ownerPolicyRunRefusedMessage, ownerPolicyNetworkRefusedMessage, ownerPolicyMountRefusedMessage
	for _, test := range []struct {
		name    string
		change  func(*exactRules)
		refusal string
	}{
		{"the run itself", func(*exactRules) {}, ""},
		{"another caller", func(r *exactRules) { r.caller = other }, refusedRun},
		{"another package", func(r *exactRules) { r.artifact = otherDigest }, refusedRun},
		{"another publisher", func(r *exactRules) { r.publisher = other }, refusedRun},
		{"another signer key", func(r *exactRules) { r.signer = "other" }, refusedRun},
		{"another artifact type", func(r *exactRules) { r.artifactType = "other" }, refusedRun},
		{"another runtime profile", func(r *exactRules) { r.profile = runtimeProfileControlPlaneNormalShell }, refusedRun},
		{"another cpu", func(r *exactRules) { r.cpu++ }, refusedRun},
		{"another memory", func(r *exactRules) { r.memoryMB++ }, refusedRun},
		{"another time limit", func(r *exactRules) { r.timeout = "context has timeout_seconds && context.timeout_seconds == 78" }, refusedRun},
		{"another lane", func(r *exactRules) { r.lane = "other" }, refusedNetwork},
		{"another mounted package", func(r *exactRules) { r.mounted = otherDigest }, refusedMount},
		{"another publisher of the mount", func(r *exactRules) { r.mountedPublisher = other }, refusedMount},
		{"another signer key of the mount", func(r *exactRules) { r.mountedSigner = "other" }, refusedMount},
		{"another mount path", func(r *exactRules) { r.target = "/execution/mounts/other" }, refusedMount},
	} {
		for limits, rulesOf := range map[string]func(*trustRecheckFixture) exactRules{"default limits": ownerRulesFor, "limits in the request": explicit} {
			for _, operation := range []string{OperationPrepare, OperationSubmit} {
				t.Run(test.name+"/"+limits+"/"+operation, func(t *testing.T) {
					f := newDecisionFixture(t)
					rules := rulesOf(f.trustRecheckFixture)
					test.change(&rules)
					f.policy(rules.text())
					job := f.recordJob()
					_, refusal := f.run(operation)
					want := test.refusal
					if operation == OperationPrepare && want == refusedMount {
						want = "" // :prepare looks at no mount.
					}
					if want != "" {
						assertAdmissionError(t, refusal, http.StatusForbidden, codeOwnerPolicyRefused)
						if refusal.Message != want || len(job.bodies) != 0 {
							t.Fatalf("refused with %q and %d jobs, want %q and none", refusal.Message, len(job.bodies), want)
						}
						return
					}
					if refusal != nil {
						t.Fatalf("refused: %+v", refusal)
					}
					if operation == OperationPrepare {
						return
					}
					job.requireStarted(t, rules)
				})
			}
		}
	}
}

// recordedJobs keeps each job that ES sends to Nomad.
type recordedJobs struct{ bodies [][]byte }

func (f *decisionFixture) recordJob() *recordedJobs {
	jobs := &recordedJobs{}
	next := f.service.nomadClient.client.Transport
	f.service.nomadClient.client.Transport = resolvedPlanRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.Method == http.MethodPost && request.URL.Path == "/v1/jobs" {
			body, err := io.ReadAll(request.Body)
			if err != nil {
				return nil, err
			}
			jobs.bodies = append(jobs.bodies, body)
			request.Body = io.NopCloser(bytes.NewReader(body))
		}
		return next.RoundTrip(request)
	})
	return jobs
}

// requireStarted fails unless the one job that ES sent has the limits and the
// mount that rules state.
func (j *recordedJobs) requireStarted(t *testing.T, rules exactRules) {
	t.Helper()
	if len(j.bodies) != 1 {
		t.Fatalf("ES sent %d jobs", len(j.bodies))
	}
	var sent struct {
		Job struct {
			TaskGroups []struct {
				Tasks []struct {
					Resources struct{ CPU, MemoryMB int }
					Config    struct {
						Args  []string `json:"args"`
						Mount []struct {
							Target string `json:"target"`
						} `json:"mounts"`
					}
				}
			}
		}
	}
	if err := json.Unmarshal(j.bodies[0], &sent); err != nil {
		t.Fatal(err)
	}
	task := sent.Job.TaskGroups[0].Tasks[0]
	if task.Resources.CPU != rules.cpu || task.Resources.MemoryMB != rules.memoryMB {
		t.Fatalf("the job gets %+v, and the rules were told %d MHz and %d MB", task.Resources, rules.cpu, rules.memoryMB)
	}
	var targets []string
	for _, mount := range task.Config.Mount {
		targets = append(targets, mount.Target)
	}
	if !slices.Contains(targets, rules.target) {
		t.Fatalf("the job mounts %q, and the rules were told %q", targets, rules.target)
	}
	limit := "0"
	if strings.HasSuffix(rules.timeout, "== 77") {
		limit = "77"
	}
	if at := slices.Index(task.Config.Args, "--timeout-seconds"); at < 0 || at+1 == len(task.Config.Args) || task.Config.Args[at+1] != limit {
		t.Fatalf("the job runs %q, and the rules were told the time limit %s", task.Config.Args, limit)
	}
}

// The workload grants come before the owner's rules, and the rules before the
// payload: a refused run costs no read of it.
func TestTheOwnersRulesAreAskedBetweenTheGrantsAndThePayload(t *testing.T) {
	broken := buildStaticScriptArchive(t, map[string][]byte{"other": []byte("no entrypoint")})
	for _, operation := range []string{OperationPrepare, OperationSubmit} {
		for _, test := range []struct {
			name     string
			rules    string
			grant    bool
			payloads int
			code     string
		}{
			{"no grant, and a rule that fails", failingRule, false, 0, codeNetworkAccessNotGranted},
			{"no rule for the run, and a broken payload", ownerpolicytest.Rule("other", "", "mount", "use_network"), true, 0, codeOwnerPolicyRefused},
			{"no rule for the network, and a broken payload", ownerpolicytest.Rule("other", "", "mount", "run"), true, 0, codeOwnerPolicyRefused},
			{"a rule that fails, and a broken payload", ownerpolicytest.PermitEverything + failingRule, true, 0, codeOwnerPolicyRuleFailed},
			{"a permitted run with a broken payload", ownerpolicytest.PermitEverything, true, 1, codePayloadInvalid},
		} {
			t.Run(test.name+"/"+operation, func(t *testing.T) {
				artifact := newPreparedArtifactFixture(t)
				bindSignedPayload(t, &artifact, broken)
				f := newAdmissionReads(t, artifact, broken)
				f.service.ownerPolicy = testOwnerPolicy(t, test.rules)
				if !test.grant {
					f.service.cfg.AdmissionPolicy = nil
				}
				assertAdmissionError(t, f.run(t, operation, artifact.prepareRequest()), http.StatusForbidden, test.code)
				f.assertReads(t, test.payloads)
			})
		}
	}
}

// A run that gets no network is asked about as a run and nothing more, and one
// without an authenticated caller is refused whatever the rules say.
func TestTheOwnersRulesAreAskedOnlyAboutWhatTheRunGets(t *testing.T) {
	artifact, payload := nomadStringsFixture(t, "", "")
	f := newAdmissionReads(t, artifact, payload)
	f.service.ownerPolicy = testOwnerPolicy(t, ownerpolicytest.PermitEverything)
	_, err := f.service.Prepare(context.Background(), artifact.prepareRequest())
	assertAdmissionError(t, err, http.StatusForbidden, codeOwnerPolicyRefused)
	f.assertReads(t, 0)
	// A :submit without a caller stops before that: the run could not name its
	// submitter.

	for _, operation := range []string{OperationPrepare, OperationSubmit} {
		f := newAdmissionReads(t, artifact, payload)
		f.service.ownerPolicy = testOwnerPolicy(t, ownerpolicytest.Rule("runs", "", "run"))
		f.service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"EvalID":"eval"}`))
		}))
		if err := f.run(t, operation, artifact.prepareRequest()); err != nil {
			t.Fatalf("%s of a run without a network: %+v", operation, err)
		}
	}
}

// Each mount is a question of its own, a refused one has none of its payload
// read, and the run then starts nothing.
func TestTheOwnersRulesAreAskedAboutEachMount(t *testing.T) {
	for _, refused := range []int{-1, 0, 1} {
		f := newTrustRecheckFixtureWithMountArtifacts(t, 2, "/execution/mounts/first", "/execution/mounts/second")
		rules := ownerpolicytest.Rule("runs", "", "run", "use_network")
		for i, mount := range f.mounts {
			if i != refused {
				rules += ownerpolicytest.Rule(fmt.Sprint("mount-", i), fmt.Sprintf("resource == ES::Package::%q && context.target_path == %q",
					mount.discovery.Artifact.ArtifactDigest, f.request.Invocation.Mounts[i].TargetPath), "mount")
			}
		}
		f.service.ownerPolicy = testOwnerPolicy(t, rules)
		reads := map[string]int{}
		next := f.service.arsClient.client.Transport
		f.service.arsClient.client.Transport = resolvedPlanRoundTripper(func(request *http.Request) (*http.Response, error) {
			reads[request.URL.Path]++
			return next.RoundTrip(request)
		})
		_, err := f.service.Submit(testCallerContext(), f.request)
		if refused < 0 {
			if err != nil || f.nomad.count() != 1 {
				t.Fatalf("two permitted mounts: %+v, %d jobs", err, f.nomad.count())
			}
			continue
		}
		assertAdmissionError(t, err, http.StatusForbidden, codeOwnerPolicyRefused)
		if err.Message != ownerPolicyMountRefusedMessage || f.nomad.count() != 0 {
			t.Fatalf("mount %d refused with %q and %d jobs", refused, err.Message, f.nomad.count())
		}
		if path := "/v1/blobs/" + f.mounts[refused].discovery.Payload.Digest + ":bytes"; reads[path] != 0 {
			t.Fatalf("ES read the payload of the refused mount %d", refused)
		}
		assertDirectoryEmpty(t, f.stagingRoot)
	}
}

// ES checks the shape of a static-script payload only. An artifact of another
// type is asked about like any run, ES reads nothing of its payload, and only
// :submit, which would have to run it, refuses its type.
func TestAnArtifactOfAnotherTypeHasNoPayloadCheck(t *testing.T) {
	for _, operation := range []string{OperationPrepare, OperationSubmit} {
		f := newDecisionFixture(t)
		f.artifact.evidence.Claims.Admission.Execution.Access.NetworkAccess = false
		f.artifact = f.artifact.withType(t, "source-tree")
		_, signed := signedStaticScriptFixture(t)
		f.service.arsClient = newResolvedPlanDependencyClient(t, newSignedPayloadHandler(t, f.artifact, signed))
		f.arsFailing("/v1/blobs/"+f.artifact.discovery.Payload.Digest+":bytes", http.StatusInternalServerError)
		f.request = f.artifact.prepareRequest()
		f.request.Mode = ExecutionModeAsync
		f.policy(ownerpolicytest.Rule("trees", `resource.artifact_type == "source-tree"`, "run"))
		_, refusal := f.run(operation)
		entry := f.entry(operation, knowsRunPermitted)
		entry.Artifact.Type, entry.Artifact.NetworkAccess = "source-tree", false
		entry.Policy.Permits[0].Rules = []string{"trees"}
		if operation == OperationSubmit {
			assertAdmissionError(t, refusal, http.StatusBadRequest, codeUnsupportedArtifactType)
			entry = refusedAt(entry, "execution", refusal.Status, refusal.Code, refusal.Message)
		} else if refusal != nil {
			t.Fatal(refusal)
		}
		requireEntries(t, f.record, entry)
	}
}

// A Service that has no policy permits nothing. NewService makes none.
func TestAServiceWithoutAnOwnerPolicyPermitsNothing(t *testing.T) {
	run := ownerpolicy.Run{Caller: testGrantCaller, Package: ownerpolicy.Package{Digest: labeledDigest("ab")}}
	service := &Service{}
	assertAdmissionError(t, service.permitRun(context.Background(), run, true, "unrestricted"), http.StatusForbidden, codeOwnerPolicyRefused)
	assertAdmissionError(t, service.permitMount(context.Background(), run, run.Package, "/execution/mounts/data"), http.StatusForbidden, codeOwnerPolicyRefused)
}

// An entry names the first rules that permitted an effect and counts the rest.
func TestTheRecordNamesTheFirstRulesAndCountsTheRest(t *testing.T) {
	for _, count := range []int{controlstate.MaxDecisionRules, controlstate.MaxDecisionRules + 1, controlstate.MaxDecisionRules + 5} {
		f := newDecisionFixture(t)
		rules := ownerpolicytest.Rule("network", "", "use_network")
		want := controlstate.DecisionPermit{Effect: ownerpolicy.EffectRun, MoreRules: count - controlstate.MaxDecisionRules}
		for i := range count {
			id := fmt.Sprintf("run-%02d", i)
			rules += ownerpolicytest.Rule(id, "", "run")
			if i < controlstate.MaxDecisionRules {
				want.Rules = append(want.Rules, id)
			}
		}
		f.policy(rules)
		if _, refusal := f.run(OperationPrepare); refusal != nil {
			t.Fatal(refusal)
		}
		entry := f.entry(OperationPrepare, knowsPermitted)
		entry.Policy.Permits = []controlstate.DecisionPermit{want, {Effect: ownerpolicy.EffectUseNetwork, Rules: []string{"network"}}}
		requireEntries(t, f.record, entry)
	}
}

// The caller learns that a rule failed, and the owner which one, on one line
// of the log and without the rule's text.
func TestARuleThatFailsIsNamedInTheLogOnly(t *testing.T) {
	artifact := newPreparedArtifactFixture(t)
	payload := buildStaticScriptArchive(t, map[string][]byte{staticScriptEntrypointName: []byte(testScript)})
	bindSignedPayload(t, &artifact, payload)
	f := newAdmissionReads(t, artifact, payload)
	f.service.ownerPolicy = testOwnerPolicy(t, ownerpolicytest.PermitEverything+failingRule)
	logs := captureLog(t)
	err := f.run(t, OperationPrepare, artifact.prepareRequest())
	assertAdmissionError(t, err, http.StatusForbidden, codeOwnerPolicyRuleFailed)
	if err.Message != ownerPolicyRuleFailedMessage || strings.Contains(err.Message, "overflow") {
		t.Fatalf("the caller is told %q", err.Message)
	}
	var lines []string
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "es policy: ") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "es policy: refused a run: ") || !strings.Contains(lines[0], "overflow") || strings.Contains(lines[0], "context.cpu") {
		t.Fatalf("the log says %q", lines)
	}
}

// The contract prints each answer as the caller gets it, and the numbers in
// one of them are the limits ES checks.
func TestTheContractPrintsTheAnswersOfTheOwnerPolicyAndThePayloadCheck(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join(repositoryRootForAdmissionGuard(t), ".docs/execution_lifecycle/contracts.md"))
	if err != nil {
		t.Fatal(err)
	}
	contracts := strings.Join(strings.Fields(string(contents)), " ")
	refusal := func(what, code, message string) string {
		return "| " + what + " | `403` | `" + code + "` | `" + message + "` |"
	}
	for _, want := range []string{
		refusal("No rule permits the run", codeOwnerPolicyRefused, ownerPolicyRunRefusedMessage),
		refusal("No rule permits its network", codeOwnerPolicyRefused, ownerPolicyNetworkRefusedMessage),
		refusal("No rule permits one of its mounts", codeOwnerPolicyRefused, ownerPolicyMountRefusedMessage),
		refusal("A rule failed", codeOwnerPolicyRuleFailed, ownerPolicyRuleFailedMessage),
		"is refused with `403 " + codePayloadInvalid + "` and the fixed message `" + payloadInvalidMessage + "`.",
		fmt.Sprintf("the ids of the rules that permitted it, at most %d, with the number of the others in `more_rules`", controlstate.MaxDecisionRules),
		fmt.Sprintf("Of the owner's rules it holds at most %d ids for each effect.", controlstate.MaxDecisionRules),
	} {
		if !strings.Contains(contracts, want) {
			t.Errorf("contracts.md does not say %q, as the code does", want)
		}
	}
	limits := fmt.Sprintf("a tar.gz of at most %d KiB and %d entries, with one text file named %s of at most %d KiB",
		maxStaticScriptPayloadBytes>>10, maxStaticScriptEntries, staticScriptEntrypointName, maxStaticScriptEntrypointBytes>>10)
	if !strings.Contains(payloadInvalidMessage, limits) {
		t.Errorf("the caller is told %q, and ES takes %s", payloadInvalidMessage, limits)
	}
}

// policyDatabase is an installation database whose methods a test replaces.
type policyDatabase struct {
	controlstate.Database
	revisions         func(visit func(controlstate.OwnerPolicyRevision) error) error
	floor             func(controlstate.Floor) controlstate.Floor
	floorErr, confirm error
}

func (d policyDatabase) OwnerPolicyRevisions(ctx context.Context, visit func(controlstate.OwnerPolicyRevision) error) error {
	if d.revisions != nil {
		return d.revisions(visit)
	}
	return d.Database.OwnerPolicyRevisions(ctx, visit)
}

func (d policyDatabase) Floor(ctx context.Context, name controlstate.FloorName) (controlstate.Floor, error) {
	if d.floorErr != nil {
		return controlstate.Floor{}, d.floorErr
	}
	floor, err := d.Database.Floor(ctx, name)
	if err == nil && d.floor != nil && name == controlstate.FloorOwnerPolicy {
		floor = d.floor(floor)
	}
	return floor, err
}

func (d policyDatabase) ConfirmFloor(ctx context.Context, name controlstate.FloorName, revision int64) (controlstate.Floor, error) {
	if d.confirm != nil {
		return controlstate.Floor{}, d.confirm
	}
	return d.Database.ConfirmFloor(ctx, name, revision)
}

// ES starts only under the newest policy the installation has had, and only
// when the disk holds the floor that says so.
func TestESStartsOnlyUnderTheNewestOwnerPolicy(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := controlstate.Init(ctx, dir, 0); err != nil {
		t.Fatal(err)
	}
	document := ownerpolicytest.Install(t, dir, ownerpolicytest.PermitEverything)
	database, err := controlstate.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	before, err := database.Floor(ctx, controlstate.FloorOwnerPolicy)
	if err != nil {
		t.Fatal(err)
	}
	logs := captureLog(t)
	policy, err := openOwnerPolicy(ctx, database, dir)
	if err != nil {
		t.Fatal(err)
	}
	digest := controlstate.DigestText(ownerpolicy.Digest(document))
	if policy.Revision != 1 || controlstate.DigestText(policy.Digest) != digest || string(policy.Document) != string(document) {
		t.Fatalf("ES decides by %+v, want revision 1 with the digest %s", policy, digest)
	}
	if _, err := policy.Rules.PermitRun(ownerpolicy.Run{Caller: testGrantCaller, Package: ownerpolicy.Package{Digest: labeledDigest("ab")}}); err != nil {
		t.Fatalf("the opened rules: %v", err)
	}
	if after, err := database.Floor(ctx, controlstate.FloorOwnerPolicy); err != nil || after.Revision != before.Revision+1 || after.Value != before.Value || after.Digest != before.Digest {
		t.Fatalf("the floor after the start is %+v, %v, want %+v written again", after, err, before)
	}
	if line := "es policy: ES decides by revision 1 of the owner policy, digest " + digest + ", 1 rules, owner keys: test-everyday (everyday) sha256:"; !strings.Contains(logs.String(), line) {
		t.Fatalf("the log says %q, want %q", logs.String(), line)
	}

	diskError := errors.New("the disk failed")
	// Rules that this ES does not take, in a revision signed as it should be.
	installation, err := database.Installation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	desk, safe := ownerpolicytest.NewKey(t, "desk", ownerpolicy.RoleEveryday), ownerpolicytest.NewKey(t, "safe", ownerpolicy.RoleSpare)
	unreadable := ownerpolicytest.Encode(t, ownerpolicytest.First(installation.ID, "permit (principal, action, resource);", desk, safe))
	signatures, err := ownerpolicy.EncodeSignatures([]ownerpolicy.Signature{desk.Sign(t, unreadable, ownerpolicy.RoleNew), safe.Sign(t, unreadable, ownerpolicy.RoleNew)})
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		database policyDatabase
		want     string
		corrupt  bool
	}{
		"no policy was ever installed": {policyDatabase{revisions: func(func(controlstate.OwnerPolicyRevision) error) error { return nil }},
			"state.dir " + dir + " has no owner policy, and ES runs nothing that the owner's rules do not permit: install revision 1 with es policy install", false},
		"the revisions cannot be read": {policyDatabase{revisions: func(func(controlstate.OwnerPolicyRevision) error) error { return diskError }},
			"read the owner policy in state.dir " + dir + ": the disk failed", false},
		"a stored revision no one signed": {policyDatabase{revisions: func(visit func(controlstate.OwnerPolicyRevision) error) error {
			return visit(controlstate.OwnerPolicyRevision{Revision: 1, Document: document, Signatures: []byte("[]")})
		}}, "read the owner policy in state.dir " + dir + ": ", true},
		"the floor cannot be read": {policyDatabase{floorErr: diskError}, "read the owner policy's floor in state.dir " + dir + ": the disk failed", false},
		"this ES does not take the rules": {policyDatabase{revisions: func(visit func(controlstate.OwnerPolicyRevision) error) error {
			return visit(controlstate.OwnerPolicyRevision{Revision: 1, Document: unreadable, Signatures: signatures})
		}}, "the owner policy in state.dir " + dir + ": revision 1 of the owner policy: rule 1, on line 1, needs its own @id", false},
		"the next revision was in force": {policyDatabase{floor: func(f controlstate.Floor) controlstate.Floor { f.Value, f.DigestKnown = 2, false; return f }},
			"the newest owner policy in state.dir " + dir + " is revision 1, and this installation has had revision 2: install the revisions after 1 again with es policy install", false},
		"a newer revision was in force": {policyDatabase{floor: func(f controlstate.Floor) controlstate.Floor { f.Value, f.DigestKnown = 3, false; return f }},
			"the newest owner policy in state.dir " + dir + " is revision 1, and this installation has had revision 3: install the revisions after 1 again with es policy install", false},
		"the floor names another policy": {policyDatabase{floor: func(f controlstate.Floor) controlstate.Floor { f.Digest[0] ^= 1; return f }},
			"and its floor names revision 1 with the digest", true},
		"the floor is behind": {policyDatabase{floor: func(f controlstate.Floor) controlstate.Floor { f.Value, f.DigestKnown = 0, false; return f }},
			"and its floor names revision 0 with the digest", true},
		"the disk does not take the floor": {policyDatabase{confirm: diskError},
			"write the owner policy's floor in state.dir " + dir + " again: the disk failed: check that disk, then start ES again", false},
	} {
		test.database.Database = database
		policy, err := openOwnerPolicy(ctx, test.database, dir)
		if err == nil || policy != nil || !strings.Contains(err.Error(), test.want) || errors.Is(err, controlstate.ErrCorrupt) != test.corrupt {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}
	// A floor that names only the number, as after es state restore, is no
	// other policy.
	restored := policyDatabase{Database: database, floor: func(f controlstate.Floor) controlstate.Floor {
		f.DigestKnown, f.Digest = false, [32]byte{}
		return f
	}}
	if _, err := openOwnerPolicy(ctx, restored, dir); err != nil {
		t.Errorf("a restored floor at the newest revision: %v", err)
	}
}
