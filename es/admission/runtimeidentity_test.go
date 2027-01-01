package admission

import (
	"bytes"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Everything ES hands a run is in its Nomad job and its staging tree. Neither
// may hold a part of a workload identity or of a Vault, and no job may mount
// a host folder outside the run's own staging tree: ES used to mount the
// folder of the SPIRE agent's socket into every run.
func TestNoRunIsHandedAnIdentityOrAVault(t *testing.T) {
	for _, test := range []struct {
		name          string
		agent         bool
		networkAccess bool
		networkMode   string
	}{
		{name: "default profile, no network", networkMode: "none"},
		{name: "default profile, a granted network", networkAccess: true, networkMode: "bridge"},
		{name: "agent profile", agent: true, networkMode: "none"},
	} {
		t.Run(test.name, func(t *testing.T) {
			// A run that is handed a CA bundle gets the one of the ES host,
			// and this one cannot be read.
			t.Setenv("SSL_CERT_FILE", filepath.Join(physicalTestTempDir(t), "missing.pem"))
			run := newAgentRun(t, test.networkAccess)
			if !test.agent {
				run.request.Invocation.Annotations = nil
			}
			result, decoded := run.submit(t)
			job := run.submitted[0]

			config := decoded.(map[string]any)["Job"].(map[string]any)["TaskGroups"].([]any)[0].(map[string]any)["Tasks"].([]any)[0].(map[string]any)["Config"].(map[string]any)
			if config["network_mode"] != test.networkMode {
				t.Fatalf("the run has network mode %v, want %s", config["network_mode"], test.networkMode)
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
			if arguments := config["args"].([]any); !slices.Contains(arguments, any("--no-identity")) {
				t.Errorf("the supervisor is started with %q, without --no-identity", arguments)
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
			if binds != 2 {
				t.Errorf("the job has %d bind mounts, want the payload and the run folder", binds)
			}
			for _, key := range []string{"volumes", "devices", "ipc_mode", "pid_mode", "userns_mode", "cgroupns"} {
				if value, present := config[key]; present {
					t.Errorf("the job sets %s to %v", key, value)
				}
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
			if want := []string{"payload/artifact.tar.gz", "run/platform/es-runtime-support"}; !slices.Equal(files, want) {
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
