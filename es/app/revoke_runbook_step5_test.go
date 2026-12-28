package app_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Step 5 of the Revoke runbook finds the runs that must not finish and
// stops them. ES answers a run's lifecycle routes only to its run submitter
// (.docs/execution_lifecycle/contracts.md, section 4, run submitter), so the
// operator stops another caller's run on the box, as root, with ES's own
// Nomad token. The tests below cut step 5's three box blocks out of the
// runbook byte for byte and run them, without sudo, against a real Nomad
// that the operator tool provisioned with ACLs, as on the box; only the
// box's fixed Nomad address, CA path and token paths are replaced, each
// exactly once.

const (
	step5Start         = "### 5. Cancel runs that must not finish\n"
	step5ListFirstLine = "sudo bash -s <<'SH'"
	step5RunFirstLine  = "sudo bash -s -- '<run id>' <<'SH'"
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

// step5Blocks returns step 5's bash blocks: the listing, the Mac cancel, the
// box stop and the search for the containers of a lost run.
func step5Blocks(t *testing.T) []string {
	t.Helper()
	section := revokeRunbookStep5(t)
	var blocks []string
	for _, m := range regexp.MustCompile("(?ms)^```bash\n(.*?)\n```$").FindAllStringSubmatch(section, -1) {
		blocks = append(blocks, m[1])
	}
	if len(blocks) != 4 {
		t.Fatalf("step 5 has %d bash blocks, want 4 (the listing, the Mac cancel, the box stop, the containers that run)", len(blocks))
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
	return runStep5ProgramOnPath(t, program, os.Getenv("PATH"), args...)
}

// runStep5ProgramOnPath is runStep5Program with the given PATH.
func runStep5ProgramOnPath(t *testing.T, program string, path string, args ...string) (string, int) {
	t.Helper()
	command := exec.Command("bash", append([]string{"-s", "--"}, args...)...)
	command.Dir = t.TempDir()
	command.Env = []string{"PATH=" + path, "HOME=" + t.TempDir()}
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
	return mustMarshalJSON(t, map[string]any{"Job": step5JobSpec(runID, submitter, digest, mountDigests)})
}

// step5JobSpec is the job step5Job registers, for a test that changes it.
func step5JobSpec(runID string, submitter string, digest string, mountDigests string) map[string]any {
	jobMeta := map[string]string{"run_id": runID}
	if submitter != "" {
		jobMeta[runSubmitterKey] = submitter
	}
	taskMeta := map[string]string{"run_id": runID, "artifact_digest": digest}
	if mountDigests != "" {
		taskMeta["mount_artifact_digests"] = mountDigests
	}
	return map[string]any{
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
	}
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
		"pending " + submitted + " " + digestA + " " + alice + " allocations: none\n",
		"pending " + older + " " + digestB + " no-submitter allocations: none\n",
		"pending " + mounting + " " + digestB + " " + mountDigests + " " + alice + " allocations: none\n",
		"ES jobs in Nomad: 3\n",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("listing block printed\n%s\nwant a line %q", output, strings.TrimSpace(want))
		}
	}
	// A job whose status or allocations Nomad does not answer gets no line:
	// the block says it could not read the job and exits 1. A stand-in for
	// nomad, first on PATH, refuses one of the two reads and passes every
	// other call to the real one.
	realNomad, err := exec.LookPath("nomad")
	if err != nil {
		t.Fatal(err)
	}
	for _, read := range []string{"inspect", "allocs"} {
		bin := t.TempDir()
		standIn := "#!/bin/sh\nif [ \"$1 $2\" = \"job " + read + "\" ]; then echo \"stand-in: Nomad refused job " + read + "\" >&2; exit 1; fi\nexec '" + realNomad + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(bin, "nomad"), []byte(standIn), 0o755); err != nil {
			t.Fatal(err)
		}
		output, code := runStep5ProgramOnPath(t, listing, bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		if code != 1 || strings.Contains(output, "allocations:") || !strings.Contains(output, "ES jobs in Nomad: 3\n") {
			t.Fatalf("listing block with job %s refused exited %d:\n%s\nwant exit 1, no job line and the count", read, code, output)
		}
		for _, runID := range []string{submitted, older, mounting} {
			if !strings.Contains(output, "stand-in: Nomad refused job "+read+"\n") || !strings.Contains(output, "could not read exec-"+runID+"\n") {
				t.Fatalf("listing block with job %s refused printed\n%s\nwant Nomad's error and could not read exec-%s", read, output, runID)
			}
		}
	}

	stop := step5Program(t, blocks[2], step5RunFirstLine, map[string]string{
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
		"Then run the listing block again until the run's line shows `dead` and each status after `allocations:` is `complete` or `failed`; `dead` alone shows only that Nomad accepted the stop.",
		"Expect one line for each ES job Nomad still holds: its status (`pending`, `running` or `dead`), its run ID, its artifact digest, for a run with mounts its mount artifact digests separated by commas, its run submitter (`no-submitter` for a job an ES build from before run submitters submitted, during a rollback to one included), and `allocations:` with the client status of each of the job's allocations (`none` while Nomad has placed none), and then `ES jobs in Nomad:` with their number.",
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
		if strings.Contains(output, "dead "+submitted+" "+digestA+" "+alice+" allocations: none\n") {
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

// step5RunLine returns the listing's line for runID: its job status and the
// client statuses after `allocations:`.
func step5RunLine(t *testing.T, output string, runID string) (string, []string) {
	t.Helper()
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[1] != runID {
			continue
		}
		for i, field := range fields {
			if field == "allocations:" && i+1 < len(fields) {
				return fields[0], fields[i+1:]
			}
		}
		t.Fatalf("the listing's line for %s has no allocation status:\n%s", runID, output)
	}
	t.Fatalf("the listing has no line for %s:\n%s", runID, output)
	return "", nil
}

// Red-team pass B of PR #107 (RT107-1): Nomad shows a job `dead` as soon as
// it accepts the stop, while the workload still runs until it ends or its kill
// timeout passes. Step 5 therefore waits until each allocation's client
// status is `complete` or `failed`. This test runs one job shaped like ES's
// on a real Nomad with ACLs and a Docker client, as a workload that ignores
// the stop signal, with a kill timeout of 10 s instead of Nomad's 5 s so that
// the gap does not depend on the speed of the host, and with two allocations,
// as a job has after Nomad replaced a failed one. It stops the job with
// step 5's box block and runs the listing block until the line says the
// workload has ended, asking Docker after each listing whether the container
// still runs: the line must never say so while it runs, and it must show
// `dead` with a running allocation first, which the old wait took as done.
func TestRevokeRunbookStep5WaitsForTheWorkloadNotTheJobStatus(t *testing.T) {
	blocks := step5Blocks(t)
	requireNomadBinary(t)
	harness := startNomadHarnessWithOptions(t, newExecutionWorkspaceTempDir(t, "revoke-step5-"), nomadHarnessOptions{})
	t.Cleanup(harness.stop)
	esToken := readNomadTokenFile(t, harness.esTokenFile)

	const runID = "run-5555555555555555"
	digest := "sha256:" + strings.Repeat("c", 64)
	spec := step5JobSpec(runID, "spiffe://execution.internal/user/alice", digest, "")
	spec["Datacenters"] = []string{"dc1"}
	task := spec["TaskGroups"].([]map[string]any)[0]["Tasks"].([]map[string]any)[0]
	stagingRoot := t.TempDir()
	runFolder := filepath.Join(stagingRoot, runID, "run")
	if err := os.MkdirAll(runFolder, 0o755); err != nil {
		t.Fatal(err)
	}
	task["Config"] = map[string]any{
		"image": "alpine:3.20", "command": "/bin/sh", "args": []string{"-c", "trap '' TERM; while :; do sleep 1; done"},
		"mounts": []map[string]any{{"type": "bind", "source": runFolder, "target": "/execution/run"}},
	}
	task["KillTimeout"] = int64(10 * time.Second)
	spec["TaskGroups"].([]map[string]any)[0]["Count"] = 2
	if status, body := nomadRawRequest(t, http.MethodPost, harness.addr+"/v1/jobs?namespace="+nomadACLNamespace, esToken, mustMarshalJSON(t, map[string]any{"Job": spec})); status != http.StatusOK {
		t.Fatalf("register a job with ES's token: HTTP %d %s", status, body)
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
	for deadline := time.Now().Add(60 * time.Second); ; {
		output := list()
		if status, allocations := step5RunLine(t, output, runID); status == "running" && strings.Join(allocations, " ") == "running running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the workload never ran:\n%s", output)
		}
		time.Sleep(200 * time.Millisecond)
	}
	status, body := nomadRawRequest(t, http.MethodGet, harness.addr+"/v1/job/exec-"+runID+"/allocations?namespace="+nomadACLNamespace, harness.managementToken, nil)
	var allocationIDs []struct{ ID string }
	if status != http.StatusOK || json.Unmarshal([]byte(body), &allocationIDs) != nil || len(allocationIDs) != 2 {
		t.Fatalf("allocations of exec-%s: HTTP %d %s, want two", runID, status, body)
	}
	containersRunning := func() int {
		t.Helper()
		running := 0
		for _, allocation := range allocationIDs {
			out, err := exec.Command("docker", "ps", "-q", "--filter", "label=com.hashicorp.nomad.alloc_id="+allocation.ID).Output()
			if err != nil {
				t.Fatalf("docker ps: %v", err)
			}
			if strings.TrimSpace(string(out)) != "" {
				running++
			}
		}
		return running
	}
	if running := containersRunning(); running != 2 {
		t.Fatalf("Docker runs %d of the job's two containers before the stop, want both", running)
	}

	// The last block asks Docker, not Nomad, so it answers the same whatever
	// Nomad knows. A container of a run that Nomad never knew stands for one it
	// has forgotten.
	const forgottenID = "run-6666666666666666"
	startContainer := func(runFolder string) string {
		t.Helper()
		if err := os.MkdirAll(runFolder, 0o755); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("docker", "run", "-d", "--rm", "-v", runFolder+":/execution/run", "alpine:3.20", "sleep", "300").Output()
		if err != nil {
			t.Fatalf("docker run: %v", err)
		}
		container := strings.TrimSpace(string(out))
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", container).Run() })
		return container
	}
	forgotten := startContainer(filepath.Join(stagingRoot, forgottenID, "run"))
	notOfARun := startContainer(filepath.Join(stagingRoot, "run-notarun", "run"))
	containers := step5Program(t, blocks[3], step5ListFirstLine, nil)
	containerLine := regexp.MustCompile(`^container ([0-9a-f]{12}) of (run-[0-9a-f]{16})$`)
	requireContainers := func(want map[string]int) {
		t.Helper()
		output, code := runStep5Program(t, containers)
		lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
		last := len(lines) - 1
		if code != 0 || lines[last] != "containers of ES runs: "+strconv.Itoa(last) {
			t.Fatalf("container block exited %d:\n%s\nwant exit 0 and at the end the number of its lines", code, output)
		}
		// Other tests can run containers of ES runs on this host too.
		got := map[string]int{runID: 0, forgottenID: 0}
		for _, line := range lines[:last] {
			match := containerLine.FindStringSubmatch(line)
			if match == nil {
				t.Fatalf("container block printed %q, want container <ID> of <run ID>", line)
			}
			if strings.HasPrefix(notOfARun, match[1]) || (match[2] == forgottenID) != strings.HasPrefix(forgotten, match[1]) {
				t.Fatalf("container block printed %q for container %s of %s and %s of no run", line, forgotten, forgottenID, notOfARun)
			}
			if _, ours := got[match[2]]; ours {
				got[match[2]]++
			}
		}
		if !maps.Equal(got, want) {
			t.Fatalf("container block printed\n%s\nwant %v containers", output, want)
		}
	}
	requireContainers(map[string]int{runID: 2, forgottenID: 1})
	noDocker := t.TempDir()
	if err := os.WriteFile(filepath.Join(noDocker, "docker"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if output, code := runStep5ProgramOnPath(t, containers, noDocker+string(os.PathListSeparator)+os.Getenv("PATH")); code != 1 || output != "Docker did not answer\n" {
		t.Fatalf("container block without Docker exited %d:\n%s\nwant exit 1 and only that Docker did not answer", code, output)
	}

	stop := step5Program(t, blocks[2], step5RunFirstLine, map[string]string{
		boxNomadEnvLine: boxEnv,
		"/etc/execution-substrate/nomad-acl/es-token": harness.esTokenFile,
	})
	stopped := time.Now()
	if output, code := runStep5Program(t, stop, runID); code != 0 {
		t.Fatalf("stop block exited %d:\n%s", code, output)
	}
	var deadWhileRunning time.Duration
	for deadline := time.Now().Add(60 * time.Second); ; {
		output := list()
		status, allocations := step5RunLine(t, output, runID)
		if len(allocations) != 2 {
			t.Fatalf("the listing's line for %s names %d allocations, want both:\n%s", runID, len(allocations), output)
		}
		ended := status == "dead"
		for _, allocationStatus := range allocations {
			ended = ended && (allocationStatus == "complete" || allocationStatus == "failed")
		}
		// Docker is asked after the listing, so a container that still runs
		// now also ran when Nomad answered the listing.
		running := containersRunning() > 0
		if ended && running {
			t.Fatalf("the listing says the workload ended while its container still runs:\n%s", output)
		}
		if status == "dead" && running && deadWhileRunning == 0 {
			// The client still runs the workload, so it still reports both
			// allocations running: the line must say so.
			if got := strings.Join(allocations, " "); got != "running running" {
				t.Fatalf("the listing first showed the job dead while Docker still ran its containers with allocations %q, want running running:\n%s", got, output)
			}
			deadWhileRunning = time.Since(stopped)
		}
		if ended {
			t.Logf("the listing showed the job dead while its container ran %v after the stop, and the workload ended %v after the stop",
				deadWhileRunning.Round(time.Millisecond), time.Since(stopped).Round(time.Millisecond))
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the listing never said the stopped workload ended:\n%s", output)
		}
		time.Sleep(200 * time.Millisecond)
	}
	requireContainers(map[string]int{runID: 0, forgottenID: 1})
	if deadWhileRunning == 0 {
		t.Fatal("the listing never showed the job dead while its container still ran: the test no longer shows why step 5 waits for the allocations")
	}
	prose := strings.Join(strings.Fields(revokeRunbookStep5(t)), " ")
	for _, sentence := range []string{
		"A job shows `dead` as soon as Nomad accepts a stop, while its workload can still run:",
		"A run's workload has ended only once each status after `allocations:` on its line is `complete` or `failed` and the last block of this step shows no container of it.",
		"A `dead` job whose line shows `allocations: none` was stopped before Nomad placed it, or Nomad has already removed what it knew about it: list once more a few seconds later to see that it stays so.",
		"`lost` or `unknown` means Nomad has lost touch with the client that runs it: do not count that run as stopped until a later listing shows `complete` or `failed` for it, or the end of this step has shown that nothing of it runs.",
		"`dead` alone shows only that Nomad accepted the stop. Then go on with the last block of this step.",
		"A run with a `lost` or `unknown` allocation, or whose container Nomad lost sight of and which has recorded no end, stays `running` in ES once Nomad has shown its task started, or `submitted` if Nomad has not shown a start yet, so the script gives up on it; once Nomad has removed the run, the script stops with `execution_not_found`. In both cases go on below. An ES from before this rule called such runs terminal: if the box runs one, check the run's line in the listing block as after a stop on the box, and go on below.",
		"A `pending` run can still start until an hour after ES admitted it ([.docs/execution_lifecycle/contracts.md](../../.docs/execution_lifecycle/contracts.md), section 12A).",
		"If the script stops with `execution_not_found` for a run the block above listed, the operator did not submit it, or Nomad no longer knows how it ended: stop it on the box instead.",
		"If the line of a stopped run still shows `lost` or `unknown`, look at the Nomad client first. On the box, `systemctl is-active nomad.service` must print `active`; if it does not, start Nomad with `sudo systemctl start nomad.service`. A client that is back reports how the workload ended: run the listing block again after a minute. If the line does not change, that client no longer knows the allocation, and will not start it. Then only a container that is still there can run the workload, and the next block shows it.",
		"Once no line of a stopped run changes any more, ask Docker which containers still run, also when every line shows `complete` or `failed`, and when there was no run to cancel. Nomad reports `complete` or `failed` too when it lost its connection to Docker, for example because the Docker daemon died, and the container can run on. Nomad also removes a stopped run whose client was away, and then the listing no longer shows it. On the box:",
		"Expect one line for each container of an ES run that runs on the box, with its container ID and its run ID, and then `containers of ES runs:` with their number. The block finds a run by the folder ES made for it, so it needs no answer from Nomad. A run without a line does not run on the box. If a run that must not finish has a line, its workload still runs: stop it with `sudo docker stop <container ID>`, and run the block again. Do the same for a container whose run ID the listing block does not show: Nomad no longer knows that run, so nothing else will stop it, and ES answers `execution_not_found` for it. If the block prints Docker's error and `Docker did not answer`, it exits 1. A container can run on while the Docker daemon is down: if `systemctl is-active docker.service` does not print `active`, start Docker with `sudo systemctl start docker.service`, and run the block again.",
	} {
		if !strings.Contains(prose, sentence) {
			t.Fatalf("step 5 does not say %q", sentence)
		}
	}
}
