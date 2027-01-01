package admission

import (
	"bytes"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// runJobKeys names every key that the Nomad job of a run may have, level by
// level. Nomad can hand a task more than mounts and variables: an identity of
// its own, a Vault or Consul token, rendered templates, volumes, devices. Each
// of them needs a key that is not here.
var runJobKeys = map[string]string{
	"":                                 "Job",
	"/Job":                             "Constraints Datacenters ID Meta Name Namespace TaskGroups Type",
	"/Job/Constraints":                 "LTarget Operand RTarget",
	"/Job/Meta":                        "execution_substrate.authority_handoff.runtime_profile execution_substrate.authority_handoff.schema execution_substrate.run_submitter run_id",
	"/Job/TaskGroups":                  "Count MaxRunDuration Name ReschedulePolicy RestartPolicy Tasks",
	"/Job/TaskGroups/ReschedulePolicy": "Attempts Delay DelayFunction MaxDelay Unlimited",
	"/Job/TaskGroups/RestartPolicy":    "Attempts Delay Interval Mode",
	"/Job/TaskGroups/Tasks":            "Config Driver Env LogConfig Meta Name Resources User",
	"/Job/TaskGroups/Tasks/Config":     "args cap_add cap_drop command cpu_hard_limit entrypoint healthchecks image init logging mounts network_mode pids_limit privileged readonly_rootfs security_opt",
	"/Job/TaskGroups/Tasks/Config/healthchecks":         "disable",
	"/Job/TaskGroups/Tasks/Config/logging":              "config type",
	"/Job/TaskGroups/Tasks/Config/logging/config":       "max-file max-size",
	"/Job/TaskGroups/Tasks/Config/mounts":               "readonly source target tmpfs_options type",
	"/Job/TaskGroups/Tasks/Config/mounts/tmpfs_options": "mode size",
	"/Job/TaskGroups/Tasks/Env":                         "APP_MODE EXEC_ARTIFACT_DIGEST EXEC_PLATFORM_STATE_OWNER_GID EXEC_PLATFORM_STATE_OWNER_SCHEMA EXEC_PLATFORM_STATE_OWNER_UID EXEC_RUN_ID EXEC_WORK_DIR HOME SERVICE_ID TMPDIR",
	"/Job/TaskGroups/Tasks/LogConfig":                   "MaxFileSizeMB MaxFiles",
	"/Job/TaskGroups/Tasks/Meta":                        "artifact_digest derivation_spec_digest mount_artifact_digests output_id run_id",
	"/Job/TaskGroups/Tasks/Resources":                   "CPU MemoryMB",
}

// unknownJobKeys lists the keys of value, which is at path in the job, that
// runJobKeys does not name. A list and its items have the same path.
func unknownJobKeys(path string, value any) []string {
	var unknown []string
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			unknown = append(unknown, unknownJobKeys(path, item)...)
		}
	case map[string]any:
		for key, item := range value {
			if !slices.Contains(strings.Fields(runJobKeys[path]), key) {
				unknown = append(unknown, path+"/"+key)
				continue
			}
			unknown = append(unknown, unknownJobKeys(path+"/"+key, item)...)
		}
	}
	return unknown
}

// Everything ES hands a run is in its Nomad job and its staging tree. Neither
// may hold a part of a workload identity or of a Vault, and no job may mount
// a host folder outside the run's own staging tree: ES used to mount the
// folder of the SPIRE agent's socket into every run. An agent's run has no case
// with a network, because ES refuses it.
func TestNoRunIsHandedAnIdentityOrAVault(t *testing.T) {
	const mountTarget = "/execution/mounts/config"
	type runKind struct {
		name          string
		annotations   map[string]string
		networkAccess bool
		mounts        []string
	}
	var kinds []runKind
	for _, mounts := range [][]string{nil, {mountTarget}} {
		for _, networkAccess := range []bool{false, true} {
			kinds = append(kinds,
				runKind{"default profile", nil, networkAccess, mounts},
				runKind{"default profile, another annotation", map[string]string{"example.test/purpose": "report"}, networkAccess, mounts})
		}
		kinds = append(kinds, runKind{"agent profile", agentProfileAnnotation(), false, mounts})
	}
	for _, test := range kinds {
		t.Run(fmt.Sprintf("%s, network %t, %d mounts", test.name, test.networkAccess, len(test.mounts)), func(t *testing.T) {
			// A run that is handed a CA bundle gets the one of the ES host,
			// and this one cannot be read.
			t.Setenv("SSL_CERT_FILE", filepath.Join(physicalTestTempDir(t), "missing.pem"))
			run := newAgentRun(t, test.networkAccess, test.mounts...)
			run.request.Invocation.Annotations = test.annotations
			result, decoded := run.submit(t)
			job := run.submitted[0]

			if unknown := unknownJobKeys("", decoded); len(unknown) != 0 {
				slices.Sort(unknown)
				t.Errorf("the job has the keys %q, which are not in runJobKeys: if one of them hands the run something, this test has to check what", unknown)
			}
			networkMode := map[bool]string{false: "none", true: "bridge"}[test.networkAccess]
			groups := decoded.(map[string]any)["Job"].(map[string]any)["TaskGroups"].([]any)
			tasks := groups[0].(map[string]any)["Tasks"].([]any)
			if len(groups) != 1 || len(tasks) != 1 {
				t.Fatalf("the job has %d groups and %d tasks in the first, want one of each: this test looks at no other", len(groups), len(tasks))
			}
			config := tasks[0].(map[string]any)["Config"].(map[string]any)
			if config["network_mode"] != networkMode {
				t.Fatalf("the run has network mode %v, want %s", config["network_mode"], networkMode)
			}
			// The job names the caller by its SPIFFE ID, and this test's folder
			// holds this test's name: neither is something the run is handed.
			searched := bytes.ReplaceAll(job, []byte(run.stagingRoot), nil)
			searched = bytes.Replace(searched, []byte(`"execution_substrate.run_submitter":"`+testGrantCaller+`"`), nil, 1)
			for _, value := range []string{
				"BEGIN CERTIFICATE", "SSL_CERT_FILE", "vault", "exec_workload", "exec_codex",
				"spire", "spiffe", "unix://", "/execution/identity", runtimeIdentityWorkspaceRoot,
			} {
				if bytes.Contains(bytes.ToLower(searched), []byte(strings.ToLower(value))) {
					t.Errorf("the job holds %q", value)
				}
			}
			// What follows "--" is the workload's own command line, and the last
			// of two equal flags counts.
			arguments := config["args"].([]any)
			var identityFlags []any
			for _, argument := range arguments {
				if argument == "--" {
					break
				}
				if text, _ := argument.(string); strings.Contains(text, "no-identity") {
					identityFlags = append(identityFlags, argument)
				}
			}
			if !slices.Equal(identityFlags, []any{"--no-identity"}) {
				t.Errorf("the supervisor is started with %q, want --no-identity once before the workload's command line", arguments)
			}

			root := filepath.Join(run.stagingRoot, result.RunID)
			binds := 0
			for _, mount := range config["mounts"].([]any) {
				mount := mount.(map[string]any)
				if mount["type"] == "tmpfs" {
					continue
				}
				binds++
				source, _ := mount["source"].(string)
				if mount["type"] != "bind" || !strings.HasPrefix(source, root+"/") || filepath.Clean(source) != source {
					t.Errorf("the job mounts %v, which is not in the run's staging tree", mount)
				}
			}
			if want := 2 + len(test.mounts); binds != want {
				t.Errorf("the job has %d bind mounts, want %d: the payload, the run folder and the caller's mounts", binds, want)
			}

			var files []string
			err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !entry.IsDir() {
					relative, err := filepath.Rel(root, path)
					if err != nil {
						return err
					}
					files = append(files, relative)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"payload/artifact.tar.gz", "run/platform/es-runtime-support"}
			if len(test.mounts) != 0 {
				want = slices.Insert(want, 0, "mounts/00/contents/entrypoint")
			}
			if !slices.Equal(files, want) {
				t.Errorf("the run's staging tree holds %q, want %q", files, want)
			}
		})
	}
}

func TestValidateReservedRuntimePathsRejectsEachReservedFolder(t *testing.T) {
	for _, targetPath := range []string{
		"/run/es-runtime-identity",
		"/run/es-runtime-identity/run-0123456789abcdef",
		"/run/es-runtime-identity/run-0123456789abcdef/endpoint",
		"/run",
		" /run/es-runtime-identity ",
		executionRuntimePayloadRoot,
		executionRuntimeRunRoot,
	} {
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
