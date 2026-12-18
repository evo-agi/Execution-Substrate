package app_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Step 5 of the Revoke runbook finds the runs that must not finish and
// stops them. ES answers a run's lifecycle routes only to its run submitter
// (.docs/execution_lifecycle/contracts.md, section 4, run submitter), so the
// operator stops another caller's run on the box, as root, with ES's own
// Nomad token. The test below cuts step 5's two box blocks out of the
// runbook byte for byte and runs them, without sudo, against a real Nomad
// that the operator tool provisioned with ACLs, as on the box; only the
// box's fixed Nomad address, CA path and token paths are replaced, each
// exactly once.

const (
	step5Start         = "### 5. Cancel runs that must not finish\n"
	step5ListFirstLine = "sudo bash -s <<'SH'"
	step5StopFirstLine = "sudo bash -s -- '<run id>' <<'SH'"
	boxNomadEnvLine    = "export NOMAD_ADDR=https://127.0.0.1:4646 NOMAD_CACERT=/etc/nomad.d/tls/ca.pem"
	runSubmitterKey    = "execution_substrate.run_submitter"
	// step5NoNodeDatacenter is a datacenter no node of the test Nomad is in.
	step5NoNodeDatacenter = "revoke-step5-no-node"
)

// revokeRunbookStep5 returns step 5 of the Revoke runbook, from its heading
// to the next heading.
func revokeRunbookStep5(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(repoRootFromTestFile(t), ".runbooks", "system", "Governed Execution ES Revoke An Artifact Or Signer.md"))
	if err != nil {
		t.Fatal(err)
	}
	runbook := string(body)
	start := strings.Index(runbook, step5Start)
	if start == -1 {
		t.Fatalf("the Revoke runbook has no %q", step5Start)
	}
	section := runbook[start:]
	end := strings.Index(section, "\n### ")
	if end == -1 {
		t.Fatal("the Revoke runbook has no heading after step 5")
	}
	return section[:end]
}

// step5Blocks returns step 5's bash blocks: the listing, the Mac cancel and
// the box stop.
func step5Blocks(t *testing.T) []string {
	t.Helper()
	section := revokeRunbookStep5(t)
	var blocks []string
	for _, m := range regexp.MustCompile("(?ms)^```bash\n(.*?)\n```$").FindAllStringSubmatch(section, -1) {
		blocks = append(blocks, m[1])
	}
	if len(blocks) != 3 {
		t.Fatalf("step 5 has %d bash blocks, want 3 (the listing, the Mac cancel, the box stop)", len(blocks))
	}
	return blocks
}

// step5Program returns the program of a root block, between its first line
// and the closing SH, with the box's fixed paths replaced.
func step5Program(t *testing.T, block string, firstLine string, replacements map[string]string) string {
	t.Helper()
	lines := strings.Split(block, "\n")
	if lines[0] != firstLine || lines[len(lines)-1] != "SH" {
		t.Fatalf("root block is\n%s\nwant it to start with %q and end with SH", block, firstLine)
	}
	program := strings.Join(lines[1:len(lines)-1], "\n") + "\n"
	for old, replacement := range replacements {
		if count := strings.Count(program, old); count != 1 {
			t.Fatalf("root block names %q %d times, want once", old, count)
		}
		program = strings.Replace(program, old, replacement, 1)
	}
	return program
}

// runStep5Program runs program with bash -s and args, in a clean
// environment that has only PATH and HOME, as a root shell from sudo has
// none of the test's Nomad settings.
func runStep5Program(t *testing.T, program string, args ...string) (string, int) {
	t.Helper()
	command := exec.Command("bash", append([]string{"-s", "--"}, args...)...)
	command.Dir = t.TempDir()
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
	command.Stdin = strings.NewReader(program)
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = &output
	err := command.Run()
	if err == nil {
		return output.String(), 0
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run step 5 block: %v", err)
	}
	return output.String(), exitErr.ExitCode()
}

// step5Job is a job as ES registers it, for the fields step 5 reads: the job
// meta run_id and run submitter, and the task meta run_id, artifact_digest
// and, for a run with mounts, mount_artifact_digests. It names a datacenter
// that no Nomad node is in, so Nomad never places it, whichever drivers the
// test host has: it stays pending until it is stopped, runs nothing and
// pulls no image.
func step5Job(t *testing.T, runID string, submitter string, digest string, mountDigests string) []byte {
	t.Helper()
	jobMeta := map[string]string{"run_id": runID}
	if submitter != "" {
		jobMeta[runSubmitterKey] = submitter
	}
	taskMeta := map[string]string{"run_id": runID, "artifact_digest": digest}
	if mountDigests != "" {
		taskMeta["mount_artifact_digests"] = mountDigests
	}
	return mustMarshalJSON(t, map[string]any{
		"Job": map[string]any{
			"ID":          "exec-" + runID,
			"Name":        "exec-" + runID,
			"Type":        "batch",
			"Namespace":   nomadACLNamespace,
			"Datacenters": []string{step5NoNodeDatacenter},
			"Meta":        jobMeta,
			"TaskGroups": []map[string]any{{
				"Name":  "group",
				"Count": 1,
				"Tasks": []map[string]any{{
					"Name":   "task",
					"Driver": "docker",
					"Config": map[string]any{"image": "alpine:3.20", "command": "/bin/true"},
					"Meta":   taskMeta,
				}},
			}},
		},
	})
}

func TestRevokeRunbookStep5BlocksListAndStopRunsOnARealNomad(t *testing.T) {
	blocks := step5Blocks(t)
	harness := startACLTestNomad(t, nomadHarnessOptions{})
	esToken := readNomadTokenFile(t, harness.esTokenFile)

	const (
		submitted = "run-1111111111111111"
		older     = "run-2222222222222222"
		mounting  = "run-4444444444444444"
		alice     = "spiffe://execution.internal/user/alice"
	)
	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)
	mountDigests := "sha256:" + strings.Repeat("1", 64) + ",sha256:" + strings.Repeat("f", 64)
	for _, job := range [][]byte{step5Job(t, submitted, alice, digestA, ""), step5Job(t, older, "", digestB, ""), step5Job(t, mounting, alice, digestB, mountDigests)} {
		if status, body := nomadRawRequest(t, http.MethodPost, harness.addr+"/v1/jobs?namespace="+nomadACLNamespace, esToken, job); status != http.StatusOK {
			t.Fatalf("register a job with ES's token: HTTP %d %s", status, body)
		}
	}

	boxEnv := "export NOMAD_ADDR=" + harness.addr + " NOMAD_CACERT=" + harness.tls.caFile
	listing := step5Program(t, blocks[0], step5ListFirstLine, map[string]string{
		boxNomadEnvLine: boxEnv,
		"/etc/execution-substrate/nomad-acl/observer-token": harness.observerTokenFile,
	})
	list := func() string {
		t.Helper()
		output, code := runStep5Program(t, listing)
		if code != 0 {
			t.Fatalf("listing block exited %d:\n%s", code, output)
		}
		return output
	}
	requireNoAllocation := func(runID string) {
		t.Helper()
		status, body := nomadRawRequest(t, http.MethodGet, harness.addr+"/v1/job/exec-"+runID+"/allocations?namespace="+nomadACLNamespace, harness.managementToken, nil)
		if status != http.StatusOK || strings.TrimSpace(body) != "[]" {
			t.Fatalf("Nomad placed exec-%s: HTTP %d %s; want no allocation", runID, status, body)
		}
	}
	output := list()
	for _, runID := range []string{submitted, older, mounting} {
		requireNoAllocation(runID)
	}
	for _, want := range []string{
		"pending " + submitted + " " + digestA + " " + alice + "\n",
		"pending " + older + " " + digestB + " no-submitter\n",
		"pending " + mounting + " " + digestB + " " + mountDigests + " " + alice + "\n",
		"ES jobs in Nomad: 3\n",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("listing block printed\n%s\nwant a line %q", output, strings.TrimSpace(want))
		}
	}

	stop := step5Program(t, blocks[2], step5StopFirstLine, map[string]string{
		boxNomadEnvLine: boxEnv,
		"/etc/execution-substrate/nomad-acl/es-token": harness.esTokenFile,
	})
	for _, refused := range []struct{ arg, want string }{
		{"not-a-run", "not a run ID: not-a-run"},
		{"run-1111111111111111; true", "not a run ID: run-1111111111111111; true"},
		{"run-3333333333333333", "Nomad did not stop exec-run-3333333333333333"},
	} {
		if output, code := runStep5Program(t, stop, refused.arg); code != 1 || !strings.Contains(output, refused.want) {
			t.Fatalf("stop block with %q exited %d:\n%s\nwant exit 1 and %q", refused.arg, code, output, refused.want)
		}
	}
	// With -detach, Nomad prints only the ID of the evaluation it made.
	evaluationID := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n$`)
	if output, code := runStep5Program(t, stop, submitted); code != 0 || !evaluationID.MatchString(output) {
		t.Fatalf("stop block exited %d:\n%s\nwant exit 0 and one line with Nomad's evaluation ID", code, output)
	}
	prose := strings.Join(strings.Fields(revokeRunbookStep5(t)), " ")
	for _, sentence := range []string{
		"Expect one line, the ID of the evaluation Nomad made for the stop",
		"Then run the listing block again until the run's line shows `dead`.",
		"Expect one line for each ES job Nomad still holds: its status (`pending`, `running` or `dead`), its run ID, its artifact digest, for a run with mounts its mount artifact digests separated by commas, and its run submitter (`no-submitter` for a job an ES build from before run submitters submitted, during a rollback to one included), and then `ES jobs in Nomad:` with their number.",
	} {
		if !strings.Contains(prose, sentence) {
			t.Fatalf("step 5 does not say %q", sentence)
		}
	}

	// Nomad keeps the stopped job (nothing is purged), and the listing
	// shows it dead; the other job is untouched.
	status, body := nomadRawRequest(t, http.MethodGet, harness.addr+"/v1/job/exec-"+submitted+"?namespace="+nomadACLNamespace, harness.managementToken, nil)
	var job struct{ Stop bool }
	if status != http.StatusOK || json.Unmarshal([]byte(body), &job) != nil || !job.Stop {
		t.Fatalf("stopped job: HTTP %d %s, want it kept with Stop true", status, body)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		output = list()
		if strings.Contains(output, "dead "+submitted+" ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("listing never showed the stopped run dead:\n%s", output)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !strings.Contains(output, "pending "+older+" ") || !strings.Contains(output, "pending "+mounting+" ") {
		t.Fatalf("stopping one run changed another:\n%s", output)
	}
	for _, runID := range []string{submitted, older, mounting} {
		requireNoAllocation(runID)
	}
}
