package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

func runSupportedLocalProofRulesPython(t *testing.T, helper string, input []byte, env []string, args ...string) ([]byte, []byte, error) {
	t.Helper()
	return runSupportedLocalProofRulesPythonIn(t, executionPlatformRepoRoot(t), helper, input, env, args...)
}

func runSupportedLocalProofRulesPythonIn(t *testing.T, dir, helper string, input []byte, env []string, args ...string) ([]byte, []byte, error) {
	t.Helper()
	command := exec.Command("python3", append([]string{"-I", proofBoundaryHelper(t, helper)}, args...)...)
	command.Dir = dir
	command.Stdin = bytes.NewReader(input)
	command.Env = append(append(os.Environ(), env...), "PYTHONDONTWRITEBYTECODE=1")
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func requireSupportedLocalProofRulesRefusal(t *testing.T, helper string, stdout, stderr []byte, err error) {
	t.Helper()
	messages := map[string]string{
		"supported_local_proof_projection.py":      "supported-local safe proof projection failed\n",
		"supported_local_proof_host_manifest.py":   "supported-local host evidence manifest failed\n",
		"supported_local_proof_source_snapshot.py": "supported-local private bootstrap boundary failed\n",
	}
	if err == nil {
		t.Fatalf("%s was accepted: stdout=%q stderr=%q", helper, stdout, stderr)
	}
	if len(stdout) != 0 {
		t.Fatalf("%s refusal wrote stdout: %q stderr=%q", helper, stdout, stderr)
	}
	if string(stderr) != messages[helper] {
		t.Fatalf("%s refusal diagnostic: got stderr=%q want=%q err=%v", helper, stderr, messages[helper], err)
	}
}

func requireSupportedLocalProofRulesSuccess(t *testing.T, helper string, stdout, stderr []byte, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s failed: %v stdout=%q stderr=%q", helper, err, stdout, stderr)
	}
	if len(stderr) != 0 {
		t.Fatalf("%s success wrote stderr: %q", helper, stderr)
	}
}

func requireSupportedLocalProofRulesJSON(t *testing.T, data []byte, want any) {
	t.Helper()
	expected, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	expected = append(expected, '\n')
	if !bytes.Equal(data, expected) {
		t.Fatalf("canonical fixed JSON mismatch: got=%s want=%s", data, expected)
	}
}

func helperSupportedLocalProofRulesCloneJSON(t *testing.T, value any) any {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var out any
	if err := decoder.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func helperSupportedLocalProofRulesCloneMap(t *testing.T, value map[string]any) map[string]any {
	t.Helper()
	return helperSupportedLocalProofRulesCloneJSON(t, value).(map[string]any)
}

func helperSupportedLocalProofRulesRunProjection(t *testing.T, action string, raw []byte, fileName string) ([]byte, []byte, []byte, error) {
	t.Helper()
	root := t.TempDir()
	output := filepath.Join(root, fileName)
	stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", raw, nil, action, "-", output)
	if err != nil {
		return nil, stdout, stderr, err
	}
	data, readErr := os.ReadFile(output)
	if readErr != nil {
		t.Fatal(readErr)
	}
	info, statErr := os.Lstat(output)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("projection output mode: got=%04o want=0600", info.Mode().Perm())
	}
	return data, stdout, stderr, nil
}

func TestSupportedLocalProofRulesHostObservationValues(t *testing.T) {
	t.Run("agent", func(t *testing.T) {
		base := func() map[string]any {
			return map[string]any{"config": map[string]any{
				"Version": "1.9.0", "Region": "r1", "Datacenter": "dc1", "NodeName": "n1",
				"DevMode": false, "Client": map[string]any{"Enabled": true},
				"Server": map[string]any{"Enabled": false},
			}}
		}
		want := map[string]any{
			"schema": "supported-local-nomad-agent-safe-v1", "version": "1.9.0",
			"region_present": true, "datacenter_present": true, "node_name_present": true,
			"dev_mode": false, "client_enabled": true, "server_enabled": false,
		}
		cases := []struct {
			name    string
			mutate  func(map[string]any)
			refused bool
			want    map[string]any
		}{
			{"accepts baseline", nil, false, want},
			{"accepts uppercase Config and Client", func(v map[string]any) {
				config := v["config"].(map[string]any)
				delete(v, "config")
				v["Config"] = config
				config["Client"] = map[string]any{"Enabled": true}
				config["Server"] = map[string]any{"Enabled": false}
				delete(config, "client")
			}, false, want},
			{"accepts lowercase config and enabled", func(v map[string]any) {
				config := v["config"].(map[string]any)
				delete(config, "Client")
				delete(config, "Server")
				config["client"] = map[string]any{"enabled": true}
				config["server"] = map[string]any{"enabled": false}
			}, false, want},
			{"accepts version v prefix", func(v map[string]any) {
				v["config"].(map[string]any)["Version"] = "v1.2.3"
			}, false, map[string]any{
				"schema": "supported-local-nomad-agent-safe-v1", "version": "v1.2.3",
				"region_present": true, "datacenter_present": true, "node_name_present": true,
				"dev_mode": false, "client_enabled": true, "server_enabled": false,
			}},
			{"accepts top level lowercase version", func(v map[string]any) {
				delete(v["config"].(map[string]any), "Version")
				v["version"] = "2.0.0"
			}, false, map[string]any{
				"schema": "supported-local-nomad-agent-safe-v1", "version": "2.0.0",
				"region_present": true, "datacenter_present": true, "node_name_present": true,
				"dev_mode": false, "client_enabled": true, "server_enabled": false,
			}},
			{"normalizes overlong version segment", func(v map[string]any) {
				v["config"].(map[string]any)["Version"] = "12345.1.2"
			}, false, map[string]any{
				"schema": "supported-local-nomad-agent-safe-v1", "version": nil,
				"region_present": true, "datacenter_present": true, "node_name_present": true,
				"dev_mode": false, "client_enabled": true, "server_enabled": false,
			}},
			{"treats empty region as absent", func(v map[string]any) {
				v["config"].(map[string]any)["Region"] = ""
			}, false, map[string]any{
				"schema": "supported-local-nomad-agent-safe-v1", "version": "1.9.0",
				"region_present": false, "datacenter_present": true, "node_name_present": true,
				"dev_mode": false, "client_enabled": true, "server_enabled": false,
			}},
			{"treats empty datacenter as absent", func(v map[string]any) {
				v["config"].(map[string]any)["Datacenter"] = ""
			}, false, map[string]any{
				"schema": "supported-local-nomad-agent-safe-v1", "version": "1.9.0",
				"region_present": true, "datacenter_present": false, "node_name_present": true,
				"dev_mode": false, "client_enabled": true, "server_enabled": false,
			}},
			{"treats empty node name as absent", func(v map[string]any) {
				v["config"].(map[string]any)["NodeName"] = ""
			}, false, map[string]any{
				"schema": "supported-local-nomad-agent-safe-v1", "version": "1.9.0",
				"region_present": true, "datacenter_present": true, "node_name_present": false,
				"dev_mode": false, "client_enabled": true, "server_enabled": false,
			}},
			{"normalizes integer dev mode to null", func(v map[string]any) {
				v["config"].(map[string]any)["DevMode"] = 1
			}, false, map[string]any{
				"schema": "supported-local-nomad-agent-safe-v1", "version": "1.9.0",
				"region_present": true, "datacenter_present": true, "node_name_present": true,
				"dev_mode": nil, "client_enabled": true, "server_enabled": false,
			}},
			{"normalizes string client enabled to null", func(v map[string]any) {
				v["config"].(map[string]any)["Client"] = map[string]any{"Enabled": "true"}
			}, false, map[string]any{
				"schema": "supported-local-nomad-agent-safe-v1", "version": "1.9.0",
				"region_present": true, "datacenter_present": true, "node_name_present": true,
				"dev_mode": false, "client_enabled": nil, "server_enabled": false,
			}},
			{"normalizes integer server enabled to null", func(v map[string]any) {
				v["config"].(map[string]any)["Server"] = map[string]any{"Enabled": 0}
			}, false, map[string]any{
				"schema": "supported-local-nomad-agent-safe-v1", "version": "1.9.0",
				"region_present": true, "datacenter_present": true, "node_name_present": true,
				"dev_mode": false, "client_enabled": true, "server_enabled": nil,
			}},
			{"refuses non-object config", func(v map[string]any) {
				v["config"] = "not-an-object"
			}, true, nil},
			{"refuses non-object client", func(v map[string]any) {
				v["config"].(map[string]any)["Client"] = []any{}
			}, true, nil},
		}
		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) {
				value := base()
				if test.mutate != nil {
					test.mutate(value)
				}
				data, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "host-agent", proofJSON(t, value), "nomad-agent-safe.json")
				if test.refused {
					requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
					return
				}
				requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
				if len(stdout) != 0 {
					t.Fatalf("projection success wrote stdout: %q", stdout)
				}
				requireSupportedLocalProofRulesJSON(t, data, test.want)
			})
		}
	})

	t.Run("nodes", func(t *testing.T) {
		base := func() any {
			return []any{
				map[string]any{"Status": "ready", "SchedulingEligibility": "eligible"},
				map[string]any{"Status": "down", "SchedulingEligibility": "ineligible"},
			}
		}
		want := map[string]any{
			"schema": "supported-local-nomad-nodes-safe-v1", "node_count": 2,
			"ready_count": 1, "eligible_count": 1,
		}
		cases := []struct {
			name    string
			mutate  func(*testing.T, any) any
			refused bool
			want    map[string]any
		}{
			{"accepts baseline", nil, false, want},
			{"ignores case of ready status", func(t *testing.T, v any) any {
				list := v.([]any)
				list[0].(map[string]any)["Status"] = "Ready"
				return list
			}, false, map[string]any{
				"schema": "supported-local-nomad-nodes-safe-v1", "node_count": 2,
				"ready_count": 0, "eligible_count": 1,
			}},
			{"ignores nonmatching scheduling label", func(t *testing.T, v any) any {
				list := v.([]any)
				list[0].(map[string]any)["SchedulingEligibility"] = "Eligible"
				return list
			}, false, map[string]any{
				"schema": "supported-local-nomad-nodes-safe-v1", "node_count": 2,
				"ready_count": 1, "eligible_count": 0,
			}},
			{"accepts 128 nodes", func(t *testing.T, v any) any {
				list := make([]any, 128)
				for i := range list {
					list[i] = map[string]any{"Status": "ready", "SchedulingEligibility": "eligible"}
				}
				return list
			}, false, map[string]any{
				"schema": "supported-local-nomad-nodes-safe-v1", "node_count": 128,
				"ready_count": 128, "eligible_count": 128,
			}},
			{"refuses 129 nodes", func(t *testing.T, v any) any {
				list := make([]any, 129)
				for i := range list {
					list[i] = map[string]any{}
				}
				return list
			}, true, nil},
			{"refuses non-list nodes", func(t *testing.T, v any) any {
				return map[string]any{}
			}, true, nil},
			{"refuses non-object node entry", func(t *testing.T, v any) any {
				return []any{7}
			}, true, nil},
		}
		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) {
				value := base()
				if test.mutate != nil {
					value = test.mutate(t, helperSupportedLocalProofRulesCloneJSON(t, value))
				}
				data, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "host-nodes", proofJSON(t, value), "nomad-nodes-safe.json")
				if test.refused {
					requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
					return
				}
				requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
				requireSupportedLocalProofRulesJSON(t, data, test.want)
			})
		}
	})

	t.Run("details", func(t *testing.T) {
		base := func() any {
			return []any{map[string]any{
				"Attributes": map[string]any{"cpu.totalcompute": "2000"},
				"Drivers":    map[string]any{"docker": map[string]any{"Healthy": true}},
			}}
		}
		want := map[string]any{
			"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
			"positive_compute_count": 1, "docker_healthy_count": 1,
		}
		cases := []struct {
			name    string
			mutate  func(*testing.T, any) any
			refused bool
			want    map[string]any
		}{
			{"accepts baseline", nil, false, want},
			{"accepts integer compute", func(t *testing.T, v any) any {
				item := v.([]any)[0].(map[string]any)
				item["Attributes"].(map[string]any)["cpu.totalcompute"] = json.Number("2000")
				return v
			}, false, want},
			{"counts max compute boundary", func(t *testing.T, v any) any {
				item := v.([]any)[0].(map[string]any)
				item["Attributes"].(map[string]any)["cpu.totalcompute"] = "1000000000"
				return v
			}, false, want},
			{"ignores zero compute", func(t *testing.T, v any) any {
				item := v.([]any)[0].(map[string]any)
				item["Attributes"].(map[string]any)["cpu.totalcompute"] = "0"
				return v
			}, false, map[string]any{
				"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
				"positive_compute_count": 0, "docker_healthy_count": 1,
			}},
			{"ignores over max compute", func(t *testing.T, v any) any {
				item := v.([]any)[0].(map[string]any)
				item["Attributes"].(map[string]any)["cpu.totalcompute"] = "1000000001"
				return v
			}, false, map[string]any{
				"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
				"positive_compute_count": 0, "docker_healthy_count": 1,
			}},
			{"ignores boolean compute", func(t *testing.T, v any) any {
				item := v.([]any)[0].(map[string]any)
				item["Attributes"].(map[string]any)["cpu.totalcompute"] = true
				return v
			}, false, map[string]any{
				"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
				"positive_compute_count": 0, "docker_healthy_count": 1,
			}},
			{"ignores nonnumeric compute string", func(t *testing.T, v any) any {
				item := v.([]any)[0].(map[string]any)
				item["Attributes"].(map[string]any)["cpu.totalcompute"] = "not-a-number"
				return v
			}, false, map[string]any{
				"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
				"positive_compute_count": 0, "docker_healthy_count": 1,
			}},
			{"accepts null attributes as empty", func(t *testing.T, v any) any {
				item := v.([]any)[0].(map[string]any)
				item["Attributes"] = nil
				return v
			}, false, map[string]any{
				"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
				"positive_compute_count": 0, "docker_healthy_count": 1,
			}},
			{"accepts null drivers as empty", func(t *testing.T, v any) any {
				item := v.([]any)[0].(map[string]any)
				item["Drivers"] = nil
				return v
			}, false, map[string]any{
				"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
				"positive_compute_count": 1, "docker_healthy_count": 0,
			}},
			{"ignores healthy integer one", func(t *testing.T, v any) any {
				item := v.([]any)[0].(map[string]any)
				item["Drivers"].(map[string]any)["docker"] = map[string]any{"Healthy": 1}
				return v
			}, false, map[string]any{
				"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
				"positive_compute_count": 1, "docker_healthy_count": 0,
			}},
			{"accepts 128 detail entries", func(t *testing.T, v any) any {
				list := make([]any, 128)
				for i := range list {
					list[i] = map[string]any{}
				}
				return list
			}, false, map[string]any{
				"schema": "supported-local-node-details-safe-v1", "detail_count": 128,
				"positive_compute_count": 0, "docker_healthy_count": 0,
			}},
			{"refuses 129 detail entries", func(t *testing.T, v any) any {
				list := make([]any, 129)
				for i := range list {
					list[i] = map[string]any{}
				}
				return list
			}, true, nil},
			{"refuses non-list details", func(t *testing.T, v any) any {
				return map[string]any{}
			}, true, nil},
			{"refuses non-object attributes", func(t *testing.T, v any) any {
				item := v.([]any)[0].(map[string]any)
				item["Attributes"] = []any{"x"}
				return v
			}, true, nil},
			{"refuses non-object detail entry", func(t *testing.T, v any) any {
				return []any{7}
			}, true, nil},
		}
		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) {
				value := base()
				if test.mutate != nil {
					value = test.mutate(t, helperSupportedLocalProofRulesCloneJSON(t, value))
				}
				data, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "host-node-details", proofJSON(t, value), "node-details-safe.json")
				if test.refused {
					requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
					return
				}
				requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
				requireSupportedLocalProofRulesJSON(t, data, test.want)
			})
		}
	})

	t.Run("systemd", func(t *testing.T) {
		base := func() string {
			return "Id=nomad.service\nLoadState=loaded\nActiveState=active\nSubState=running\n" +
				"UnitFileState=enabled\nMainPID=123\nExecMainStatus=0\nJournal=secret\n"
		}
		want := map[string]any{
			"schema": "supported-local-nomad-service-safe-v1", "loaded": true, "active": true,
			"running": true, "enabled": true, "main_pid_positive": true, "exec_main_status_zero": true,
		}
		cases := []struct {
			name    string
			raw     string
			refused bool
			want    map[string]any
		}{
			{"accepts baseline", base(), false, want},
			{"ignores line without equals", base() + "malformed-line\n", false, want},
			{"ignores unknown value with equals", base() + "Journal=a=b=c\n", false, want},
			{"reflects nonzero main pid", strings.Replace(base(), "MainPID=123", "MainPID=0", 1), false, map[string]any{
				"schema": "supported-local-nomad-service-safe-v1", "loaded": true, "active": true,
				"running": true, "enabled": true, "main_pid_positive": false, "exec_main_status_zero": true,
			}},
			{"accepts max main pid", strings.Replace(base(), "MainPID=123", "MainPID=1000000000", 1), false, want},
			{"marks over max main pid false", strings.Replace(base(), "MainPID=123", "MainPID=1000000001", 1), false, map[string]any{
				"schema": "supported-local-nomad-service-safe-v1", "loaded": true, "active": true,
				"running": true, "enabled": true, "main_pid_positive": false, "exec_main_status_zero": true,
			}},
			{"marks nonzero exit status false", strings.Replace(base(), "ExecMainStatus=0", "ExecMainStatus=1", 1), false, map[string]any{
				"schema": "supported-local-nomad-service-safe-v1", "loaded": true, "active": true,
				"running": true, "enabled": true, "main_pid_positive": true, "exec_main_status_zero": false,
			}},
			{"refuses duplicates of a selected property", base() + "MainPID=124\n", true, nil},
			{"refuses wrong unit id", strings.Replace(base(), "Id=nomad.service", "Id=other.service", 1), true, nil},
			{"refuses missing unit id", strings.Replace(base(), "Id=nomad.service\n", "", 1), true, nil},
			{"refuses nondecimal main pid", strings.Replace(base(), "MainPID=123", "MainPID=-1", 1), true, nil},
			{"refuses missing main pid", strings.Replace(base(), "MainPID=123\n", "", 1), true, nil},
			{"refuses nondecimal exit status", strings.Replace(base(), "ExecMainStatus=0", "ExecMainStatus=-1", 1), true, nil},
			{"refuses missing exit status", strings.Replace(base(), "ExecMainStatus=0\n", "", 1), true, nil},
		}
		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) {
				data, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "host-systemd", []byte(test.raw), "nomad-service-safe.json")
				if test.refused {
					requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
					return
				}
				requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
				requireSupportedLocalProofRulesJSON(t, data, test.want)
			})
		}
	})

	t.Run("docker", func(t *testing.T) {
		base := func() map[string]any {
			return map[string]any{
				"ServerVersion": "27.5.1", "Architecture": "aarch64", "Driver": "overlay2",
				"CgroupVersion": "2", "NCPU": 4, "MemTotal": 8589934592,
				"Plugins": map[string]any{"Volume": []any{"local"}},
			}
		}
		want := map[string]any{
			"schema": "supported-local-docker-info-safe-v1", "server_version": "27.5.1",
			"architecture": "aarch64", "storage_driver": "overlay2", "cgroup_version": "2",
			"cpu_count": 4, "memory_bytes": 8589934592, "local_volume_capable": true,
		}
		cases := []struct {
			name    string
			mutate  func(map[string]any)
			refused bool
			want    map[string]any
		}{
			{"accepts baseline", nil, false, want},
			{"accepts aarch64 architecture", func(v map[string]any) { v["Architecture"] = "aarch64" }, false, want},
			{"accepts amd64 architecture", func(v map[string]any) { v["Architecture"] = "amd64" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["architecture"] = "amd64"
					return out
				}()},
			{"accepts arm64 architecture", func(v map[string]any) { v["Architecture"] = "arm64" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["architecture"] = "arm64"
					return out
				}()},
			{"accepts x86_64 architecture", func(v map[string]any) { v["Architecture"] = "x86_64" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["architecture"] = "x86_64"
					return out
				}()},
			{"normalizes unknown architecture", func(v map[string]any) { v["Architecture"] = "riscv64" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["architecture"] = nil
					return out
				}()},
			{"accepts overlay2 driver", func(v map[string]any) { v["Driver"] = "overlay2" }, false, want},
			{"accepts overlay driver", func(v map[string]any) { v["Driver"] = "overlay" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["storage_driver"] = "overlay"
					return out
				}()},
			{"accepts btrfs driver", func(v map[string]any) { v["Driver"] = "btrfs" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["storage_driver"] = "btrfs"
					return out
				}()},
			{"accepts zfs driver", func(v map[string]any) { v["Driver"] = "zfs" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["storage_driver"] = "zfs"
					return out
				}()},
			{"accepts vfs driver", func(v map[string]any) { v["Driver"] = "vfs" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["storage_driver"] = "vfs"
					return out
				}()},
			{"accepts devicemapper driver", func(v map[string]any) { v["Driver"] = "devicemapper" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["storage_driver"] = "devicemapper"
					return out
				}()},
			{"normalizes unknown driver", func(v map[string]any) { v["Driver"] = "aufs" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["storage_driver"] = nil
					return out
				}()},
			{"accepts cgroup version 2", func(v map[string]any) { v["CgroupVersion"] = "2" }, false, want},
			{"accepts cgroup version 1", func(v map[string]any) { v["CgroupVersion"] = "1" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["cgroup_version"] = "1"
					return out
				}()},
			{"normalizes unknown cgroup version", func(v map[string]any) { v["CgroupVersion"] = "3" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["cgroup_version"] = nil
					return out
				}()},
			{"accepts max cpu count", func(v map[string]any) { v["NCPU"] = 1000000 }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["cpu_count"] = 1000000
					return out
				}()},
			{"normalizes over max cpu count", func(v map[string]any) { v["NCPU"] = 1000001 }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["cpu_count"] = nil
					return out
				}()},
			{"normalizes boolean cpu count", func(v map[string]any) { v["NCPU"] = true }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["cpu_count"] = nil
					return out
				}()},
			{"accepts max memory bytes", func(v map[string]any) { v["MemTotal"] = int64(1 << 60) }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["memory_bytes"] = int64(1 << 60)
					return out
				}()},
			{"normalizes memory bytes over max", func(v map[string]any) { v["MemTotal"] = int64(1<<60) + 1 }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["memory_bytes"] = nil
					return out
				}()},
			{"normalizes nonmatching volume list", func(v map[string]any) {
				v["Plugins"] = map[string]any{"Volume": []any{"local", 1}}
			}, false, func() map[string]any {
				out := helperSupportedLocalProofRulesCloneMap(t, want)
				out["local_volume_capable"] = nil
				return out
			}()},
			{"marks nonlocal volume list false", func(v map[string]any) {
				v["Plugins"] = map[string]any{"Volume": []any{"other"}}
			}, false, func() map[string]any {
				out := helperSupportedLocalProofRulesCloneMap(t, want)
				out["local_volume_capable"] = false
				return out
			}()},
			{"normalizes missing plugins to null", func(v map[string]any) {
				delete(v, "Plugins")
			}, false, func() map[string]any {
				out := helperSupportedLocalProofRulesCloneMap(t, want)
				out["local_volume_capable"] = nil
				return out
			}()},
			{"normalizes version with v prefix", func(v map[string]any) { v["ServerVersion"] = "v27.5.1" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["server_version"] = "v27.5.1"
					return out
				}()},
			{"normalizes invalid server version", func(v map[string]any) { v["ServerVersion"] = "27.5" }, false,
				func() map[string]any {
					out := helperSupportedLocalProofRulesCloneMap(t, want)
					out["server_version"] = nil
					return out
				}()},
		}
		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) {
				value := base()
				if test.mutate != nil {
					test.mutate(value)
				}
				data, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "host-docker", proofJSON(t, value), "docker-info-safe.json")
				if test.refused {
					requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
					return
				}
				requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
				requireSupportedLocalProofRulesJSON(t, data, test.want)
			})
		}
		t.Run("refuses non-object docker info", func(t *testing.T) {
			_, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "host-docker", []byte(`[]`), "docker-info-safe.json")
			requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		})
	})

	t.Run("leader", func(t *testing.T) {
		cases := []struct {
			name    string
			raw     string
			refused bool
			want    map[string]any
		}{
			{"accepts baseline", `"127.0.0.1:4647"`, false, map[string]any{
				"schema": "supported-local-nomad-leader-safe-v1", "leader_present": true,
			}},
			{"accepts empty leader as absent", `""`, false, map[string]any{
				"schema": "supported-local-nomad-leader-safe-v1", "leader_present": false,
			}},
			{"accepts leader at length bound", `"` + strings.Repeat("a", 256) + `"`, false, map[string]any{
				"schema": "supported-local-nomad-leader-safe-v1", "leader_present": true,
			}},
			{"refuses leader over length bound", `"` + strings.Repeat("a", 257) + `"`, true, nil},
			{"refuses non-string leader", `7`, true, nil},
			{"refuses null leader", `null`, true, nil},
		}
		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) {
				data, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "host-leader", []byte(test.raw), "nomad-leader-safe.json")
				if test.refused {
					requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
					return
				}
				requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
				requireSupportedLocalProofRulesJSON(t, data, test.want)
			})
		}
	})

	t.Run("override", func(t *testing.T) {
		cases := []struct {
			name    string
			raw     string
			refused bool
			want    map[string]any
		}{
			{"accepts false with newline", "false\n", false, map[string]any{
				"schema": "supported-local-compute-override-safe-v1", "override_present": false,
			}},
			{"accepts true with whitespace", " true \n", false, map[string]any{
				"schema": "supported-local-compute-override-safe-v1", "override_present": true,
			}},
			{"accepts true without newline", "true", false, map[string]any{
				"schema": "supported-local-compute-override-safe-v1", "override_present": true,
			}},
			{"refuses capital true", "True\n", true, nil},
			{"refuses numeric true", "1\n", true, nil},
			{"refuses two words", "true\nfalse\n", true, nil},
			{"refuses empty input", "", true, nil},
		}
		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) {
				data, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "host-compute-override", []byte(test.raw), "nomad-compute-override-safe.json")
				if test.refused {
					requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
					return
				}
				requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
				requireSupportedLocalProofRulesJSON(t, data, test.want)
			})
		}
	})

	t.Run("execution status", func(t *testing.T) {
		base := func() map[string]any {
			return map[string]any{"state": "complete", "terminal": true, "exit_code": 0}
		}
		want := map[string]any{
			"schema": "supported-local-execution-status-safe-v1",
			"state":  "complete", "terminal": true, "exit_code": 0,
		}
		cases := []struct {
			name    string
			mutate  func(map[string]any)
			refused bool
			want    map[string]any
		}{
			{"accepts baseline", nil, false, want},
			{"accepts complete state", func(v map[string]any) { v["state"] = "complete" }, false, want},
			{"accepts uppercase fields", func(v map[string]any) {
				delete(v, "state")
				delete(v, "terminal")
				delete(v, "exit_code")
				v["State"] = "terminal"
				v["Terminal"] = false
				v["ExitCode"] = 255
			}, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "terminal", "terminal": false, "exit_code": 255,
			}},
			{"accepts missing state", func(v map[string]any) { delete(v, "state") }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  nil, "terminal": true, "exit_code": 0,
			}},
			{"accepts pending state", func(v map[string]any) { v["state"] = "pending" }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "pending", "terminal": true, "exit_code": 0,
			}},
			{"accepts running state", func(v map[string]any) { v["state"] = "running" }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "running", "terminal": true, "exit_code": 0,
			}},
			{"accepts terminal state", func(v map[string]any) { v["state"] = "terminal" }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "terminal", "terminal": true, "exit_code": 0,
			}},
			{"accepts failed state", func(v map[string]any) { v["state"] = "failed" }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "failed", "terminal": true, "exit_code": 0,
			}},
			{"accepts lost state", func(v map[string]any) { v["state"] = "lost" }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "lost", "terminal": true, "exit_code": 0,
			}},
			{"accepts max exit code", func(v map[string]any) { v["exit_code"] = 255 }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "complete", "terminal": true, "exit_code": 255,
			}},
			{"normalizes over max exit code", func(v map[string]any) { v["exit_code"] = 256 }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "complete", "terminal": true, "exit_code": nil,
			}},
			{"normalizes negative exit code", func(v map[string]any) { v["exit_code"] = -1 }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "complete", "terminal": true, "exit_code": nil,
			}},
			{"normalizes boolean exit code", func(v map[string]any) { v["exit_code"] = false }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "complete", "terminal": true, "exit_code": nil,
			}},
			{"normalizes fractional exit code", func(v map[string]any) { v["exit_code"] = 1.5 }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "complete", "terminal": true, "exit_code": nil,
			}},
			{"normalizes string terminal", func(v map[string]any) { v["terminal"] = "true" }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "complete", "terminal": nil, "exit_code": 0,
			}},
			{"normalizes integer terminal", func(v map[string]any) { v["terminal"] = 1 }, false, map[string]any{
				"schema": "supported-local-execution-status-safe-v1",
				"state":  "complete", "terminal": nil, "exit_code": 0,
			}},
			{"normalizes unknown state to refusal", func(v map[string]any) { v["state"] = "done" }, true, nil},
		}
		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) {
				value := base()
				if test.mutate != nil {
					test.mutate(value)
				}
				data, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "execution-status", proofJSON(t, value), "run-1-status-safe.json")
				if test.refused {
					requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
					return
				}
				requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
				requireSupportedLocalProofRulesJSON(t, data, test.want)
			})
		}
		t.Run("refuses non-object status JSON", func(t *testing.T) {
			_, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "execution-status", []byte(`[]`), "run-1-status-safe.json")
			requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		})
	})
}

func helperSupportedLocalProofRulesManifestRoot(t *testing.T, files map[string][]byte) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		writeProofEvidenceFile(t, root, name, body)
	}
	for _, dir := range []string{"guest-evidence", "guest-evidence/setup", "guest-evidence/final", "guest-evidence/failure"} {
		path := filepath.Join(root, dir)
		if info, err := os.Lstat(path); err == nil && info.IsDir() {
			if err := os.Chmod(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func helperSupportedLocalProofRulesSimpleManifestRoot(t *testing.T) string {
	t.Helper()
	return helperSupportedLocalProofRulesManifestRoot(t, map[string][]byte{
		"proof-metadata.json":                              []byte(`{"schema":"supported-local-proof-metadata-v2","proof_id":"fixture"}`),
		"guest-evidence/setup/guest-repo-snapshot.sha256":  []byte(strings.Repeat("a", 64) + "\n"),
		"guest-evidence/setup/safe-evidence-manifest.json": []byte(`{"schema":"supported-local-proof-safe-evidence-v1","files":[]}`),
	})
}

func TestSupportedLocalProofRulesHostManifestCompleteClassification(t *testing.T) {
	topLevel := map[string]string{
		"proof-metadata.json": "host_metadata", "source-manifest.json": "source_lineage",
		"source-snapshot.json": "source_lineage", "proof-closeout.json": "proof_closeout",
	}
	phases := []string{
		"source-snapshot", "input-preparation", "package-identity", "package-normal-shell",
		"runtime-support-build", "spire-stage", "guest-bootstrap", "snapshot-transfer",
		"snapshot-extract", "snapshot-drop", "tooling-transfer", "input-transfer",
		"guest-setup", "cleanup-guest-scratch", "prepare-only-up", "full-check",
		"supported-host-capture", "runtime-identity-execute", "normal-shell-execute",
		"runtime-identity-capture", "normal-shell-capture", "result-validation", "guest-cleanup",
	}
	for _, phase := range phases {
		topLevel["phase-"+phase+".json"] = "host_phase"
	}
	guest := map[string]string{
		"guest-repo-snapshot.sha256":      "repository_lineage",
		"repo-snapshot-match.txt":         "repository_lineage",
		"execution-roots-setup-safe.json": "proof_assertions",
		"nomad-agent-safe.json":           "supported_host", "nomad-nodes-safe.json": "supported_host",
		"node-details-safe.json": "supported_host", "nomad-service-safe.json": "supported_host",
		"docker-info-safe.json": "supported_host", "nomad-leader-safe.json": "supported_host",
		"nomad-compute-override-safe.json":                "supported_host",
		"runtime-identity-vault-log-assertions.json":      "proof_assertions",
		"control-plane-normal-shell-log-assertions.json":  "proof_assertions",
		"control-plane-normal-shell-result-evidence.json": "proof_assertions",
		"safe-evidence-manifest.json":                     "generation_manifest",
	}
	for _, name := range []string{"summary.json", "status-safe.json", "staging-check.txt", "nomad-execution-safe.json"} {
		guest[name] = "execution_evidence"
		guest["runtime-identity-vault-"+name] = "runtime_identity_execution"
		guest["control-plane-normal-shell-"+name] = "normal_shell_execution"
	}
	files := map[string][]byte{}
	expected := map[string]string{}
	for name, classification := range topLevel {
		files[name] = []byte("top:" + name)
		expected[name] = classification
	}
	for _, label := range []string{"setup", "final", "failure"} {
		for name, classification := range guest {
			path := "guest-evidence/" + label + "/" + name
			files[path] = []byte("guest:" + label + ":" + name)
			expected[path] = classification
		}
	}
	root := helperSupportedLocalProofRulesManifestRoot(t, files)
	stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
	requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	manifestPath := filepath.Join(root, "host-evidence-manifest.json")
	manifest, readErr := os.ReadFile(manifestPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	info, statErr := os.Lstat(manifestPath)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("host manifest mode: got=%04o want=0600", info.Mode().Perm())
	}
	digest := sha256.Sum256(manifest)
	if string(stdout) != hex.EncodeToString(digest[:])+"\n" {
		t.Fatalf("host manifest digest output: got=%q want=%s", stdout, hex.EncodeToString(digest[:]))
	}
	var parsed struct {
		Schema       string `json:"schema"`
		RootRecord   bool   `json:"root_record"`
		SelfExcluded bool   `json:"self_excluded"`
		Files        []struct {
			Path           string `json:"path"`
			Classification string `json:"classification"`
			FileType       string `json:"file_type"`
			Mode           string `json:"mode"`
			Size           int    `json:"size"`
			SHA256         string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(manifest, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Schema != "supported-local-host-evidence-manifest-v2" || parsed.RootRecord == false || parsed.SelfExcluded == false {
		t.Fatalf("host manifest root fields: %+v", parsed)
	}
	if len(parsed.Files) != len(expected) {
		t.Fatalf("host manifest rows: got=%d want=%d", len(parsed.Files), len(expected))
	}
	names := make([]string, 0, len(expected))
	for name := range expected {
		names = append(names, name)
	}
	sort.Strings(names)
	for index, row := range parsed.Files {
		if row.Path != names[index] {
			t.Fatalf("host manifest order: got=%q want=%q", row.Path, names[index])
		}
		if row.Classification != expected[row.Path] {
			t.Fatalf("classification for %s: got=%q want=%q", row.Path, row.Classification, expected[row.Path])
		}
		body := files[row.Path]
		sum := sha256.Sum256(body)
		if row.FileType != "regular" || row.Mode != "0600" || row.Size != len(body) || row.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatalf("row metadata for %s: %+v", row.Path, row)
		}
	}
	var rawValue any
	decoder := json.NewDecoder(bytes.NewReader(manifest))
	decoder.UseNumber()
	if err := decoder.Decode(&rawValue); err != nil {
		t.Fatal(err)
	}
	canonical, marshalErr := json.Marshal(rawValue)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(manifest, canonical) {
		t.Fatalf("host manifest is not canonical JSON: got=%s want=%s", manifest, canonical)
	}
}

func TestSupportedLocalProofRulesHostManifestRefusalsAndBounds(t *testing.T) {
	t.Run("refuses nonprivate root", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		if err := os.Chmod(root, 0o755); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses relative root", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		relative, err := filepath.Rel(executionPlatformRepoRoot(t), root)
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, runErr := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", relative)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, runErr)
	})
	t.Run("refuses unclean root", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		unclean := root + "/../" + filepath.Base(root)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", unclean)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses unclassified top level file", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		writeProofEvidenceFile(t, root, "unclassified.txt", []byte(proofSecretCanary))
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses preexisting manifest without replacing it", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		old := []byte("existing manifest bytes\n")
		writeProofEvidenceFile(t, root, "host-evidence-manifest.json", old)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
		after, readErr := os.ReadFile(filepath.Join(root, "host-evidence-manifest.json"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Equal(after, old) {
			t.Fatalf("preexisting manifest changed: got=%q want=%q", after, old)
		}
	})
	t.Run("refuses mode 0644 evidence file", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		if err := os.Chmod(filepath.Join(root, "proof-metadata.json"), 0o644); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses hard linked evidence file", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		if err := os.Link(filepath.Join(root, "proof-metadata.json"), filepath.Join(t.TempDir(), "linked")); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses FIFO evidence file", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		path := filepath.Join(root, "proof-metadata.json")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatalf("create FIFO: %v", err)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses oversized evidence file", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		path := filepath.Join(root, "proof-metadata.json")
		if err := os.Truncate(path, (32<<20)+1); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("accepts exact per file and total size bounds", func(t *testing.T) {
		root := helperSupportedLocalProofRulesManifestRoot(t, map[string][]byte{})
		for _, name := range []string{"phase-guest-cleanup.json", "phase-source-snapshot.json"} {
			path := filepath.Join(root, name)
			file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if err := file.Truncate(32 << 20); err != nil {
				file.Close()
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
		manifest, readErr := os.ReadFile(filepath.Join(root, "host-evidence-manifest.json"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		var parsed struct {
			Files []struct {
				Path string `json:"path"`
				Size int    `json:"size"`
			} `json:"files"`
		}
		if err := json.Unmarshal(manifest, &parsed); err != nil {
			t.Fatal(err)
		}
		if len(parsed.Files) != 2 || parsed.Files[0].Path != "phase-guest-cleanup.json" ||
			parsed.Files[0].Size != 32<<20 || parsed.Files[1].Size != 32<<20 {
			t.Fatalf("max bound manifest rows: %+v", parsed.Files)
		}
	})
	t.Run("refuses total bytes over bound", func(t *testing.T) {
		root := helperSupportedLocalProofRulesManifestRoot(t, map[string][]byte{"proof-metadata.json": []byte("x")})
		for _, name := range []string{"phase-guest-cleanup.json", "phase-source-snapshot.json"} {
			path := filepath.Join(root, name)
			file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if err := file.Truncate(32 << 20); err != nil {
				file.Close()
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses guest bytes over bound", func(t *testing.T) {
		root := helperSupportedLocalProofRulesManifestRoot(t, map[string][]byte{
			"proof-metadata.json":                              []byte("x"),
			"guest-evidence/setup/safe-evidence-manifest.json": []byte(`{"schema":"supported-local-proof-safe-evidence-v1","files":[]}`),
		})
		guestFile := filepath.Join(root, "guest-evidence", "setup", "guest-repo-snapshot.sha256")
		file, err := os.OpenFile(guestFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(32 << 20); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		manifestPath := filepath.Join(root, "guest-evidence", "setup", "safe-evidence-manifest.json")
		if err := os.Remove(manifestPath); err != nil {
			t.Fatal(err)
		}
		bigManifest, err := os.OpenFile(manifestPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := bigManifest.Truncate(32 << 20); err != nil {
			bigManifest.Close()
			t.Fatal(err)
		}
		if err := bigManifest.Close(); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, runErr := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, runErr)
	})
	t.Run("refuses nonprivate guest directory", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		if err := os.Chmod(filepath.Join(root, "guest-evidence"), 0o755); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses nonprivate guest generation directory", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		if err := os.Chmod(filepath.Join(root, "guest-evidence", "setup"), 0o755); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses unknown guest generation label", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		writeProofEvidenceFile(t, root, "guest-evidence/other/safe-evidence-manifest.json", []byte(`{}`))
		if err := os.Chmod(filepath.Join(root, "guest-evidence", "other"), 0o700); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses generation without safe manifest", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		if err := os.Remove(filepath.Join(root, "guest-evidence", "setup", "safe-evidence-manifest.json")); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses unclassified guest file", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		writeProofEvidenceFile(t, root, "guest-evidence/setup/unclassified.txt", []byte(proofSecretCanary))
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("refuses malformed command arguments", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		for _, args := range [][]string{
			{"finalize"},
			{"finalize", root, "extra"},
			{"wrong", root},
		} {
			stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, args...)
			requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
		}
	})
	t.Run("refuses missing root path", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing")
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_host_manifest.py", nil, nil, "finalize", missing)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
}

type helperSupportedLocalProofRulesSnapshotRow struct {
	Path           string `json:"path"`
	Classification string `json:"classification"`
	FileType       string `json:"file_type"`
	Mode           string `json:"mode"`
	Size           int    `json:"size"`
	SHA256         string `json:"sha256"`
}

type helperSupportedLocalProofRulesSnapshotManifest struct {
	Schema string                                      `json:"schema"`
	Files  []helperSupportedLocalProofRulesSnapshotRow `json:"files"`
}

type helperSupportedLocalProofRulesSnapshotDigest struct {
	Schema         string `json:"schema"`
	SHA256         string `json:"sha256"`
	Size           int    `json:"size"`
	FileCount      int    `json:"file_count"`
	TrackedCount   int    `json:"tracked_count"`
	UntrackedCount int    `json:"untracked_count"`
}

type helperSupportedLocalProofRulesTarMember struct {
	Body  []byte
	Mode  int64
	UID   int
	GID   int
	Mtime int64
	Uname string
	Gname string
	Type  byte
}

func helperSupportedLocalProofRulesGitRepo(t *testing.T, files map[string]string, tracked []string) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.Mkdir(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	gitFixture(t, repo, "init", "-q")
	for name, body := range files {
		writeProofEvidenceFile(t, repo, name, []byte(body))
	}
	for _, name := range tracked {
		gitFixture(t, repo, "-c", "core.excludesFile=/dev/null", "add", "--", name)
	}
	return repo
}

func helperSupportedLocalProofRulesMakeDirs(t *testing.T) (string, string) {
	t.Helper()
	parent := t.TempDir()
	scratch := filepath.Join(parent, "bootstrap")
	evidence := filepath.Join(parent, "evidence")
	if err := os.Mkdir(scratch, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(evidence, 0o700); err != nil {
		t.Fatal(err)
	}
	return scratch, evidence
}

func helperSupportedLocalProofRulesReadSnapshot(t *testing.T, scratch, evidence string) (
	map[string][]byte, map[string]helperSupportedLocalProofRulesTarMember,
	helperSupportedLocalProofRulesSnapshotManifest, helperSupportedLocalProofRulesSnapshotDigest,
) {
	t.Helper()
	archive, err := os.ReadFile(filepath.Join(scratch, "host-repo-snapshot.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	if len(archive) < 10 || archive[0] != 0x1f || archive[1] != 0x8b || archive[3] != 0 {
		t.Fatalf("snapshot gzip header flags or magic changed: %x", archive[:10])
	}
	for _, b := range archive[4:8] {
		if b != 0 {
			t.Fatalf("snapshot gzip mtime is not zero: %x", archive[4:8])
		}
	}
	manifestData, err := os.ReadFile(filepath.Join(evidence, "source-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	digestData, err := os.ReadFile(filepath.Join(evidence, "source-snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest helperSupportedLocalProofRulesSnapshotManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatal(err)
	}
	var digest helperSupportedLocalProofRulesSnapshotDigest
	if err := json.Unmarshal(digestData, &digest); err != nil {
		t.Fatal(err)
	}
	gzipReader, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	defer gzipReader.Close()
	reader := tar.NewReader(gzipReader)
	members := map[string]helperSupportedLocalProofRulesTarMember{}
	memberData := map[string][]byte{}
	for {
		header, nextErr := reader.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			t.Fatal(nextErr)
		}
		body, readErr := io.ReadAll(reader)
		if readErr != nil {
			t.Fatal(readErr)
		}
		members[header.Name] = helperSupportedLocalProofRulesTarMember{
			Body: body, Mode: header.Mode, UID: header.Uid, GID: header.Gid,
			Mtime: header.ModTime.Unix(), Uname: header.Uname, Gname: header.Gname, Type: header.Typeflag,
		}
		memberData[header.Name] = body
	}
	return memberData, members, manifest, digest
}

func helperSupportedLocalProofRulesRequireCanonicalJSON(t *testing.T, data []byte) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(data, canonical) {
		t.Fatalf("JSON is not canonical: got=%s want=%s", data, canonical)
	}
}

func TestSupportedLocalProofRulesSourceSnapshotSelection(t *testing.T) {
	files := map[string]string{
		"main.go":                "package main\n",
		"es/executable.go":       "package es\n",
		"scripts/untracked.py":   "print('x')\n",
		"es/untracked.sh":        "#!/bin/sh\n",
		"es/untracked.md":        "# notes\n",
		"ags/untracked.py":       "print('ags')\n",
		"ars/untracked.sh":       "#!/bin/sh\n",
		"cmd/untracked.go":       "package cmd\n",
		".docs/untracked.md":     "# docs\n",
		".examples/untracked.py": "print('examples')\n",
		"other/untracked.py":     "print('outside')\n",
		"NOTES.md":               "# root notes\n",
		".out/Dockerfile":        "FROM scratch\n",
	}
	repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go", "es/executable.go", ".out/Dockerfile"})
	if err := os.Chmod(filepath.Join(repo, "es", "executable.go"), 0o755); err != nil {
		t.Fatal(err)
	}
	scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
	stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
	requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	if len(stdout) != 0 {
		t.Fatalf("snapshot success wrote stdout: %q", stdout)
	}
	memberData, members, manifest, digest := helperSupportedLocalProofRulesReadSnapshot(t, scratch, evidence)
	wantPaths := []string{
		".docs/untracked.md", ".examples/untracked.py", ".out/Dockerfile", "NOTES.md",
		"ags/untracked.py", "ars/untracked.sh", "cmd/untracked.go", "es/executable.go",
		"es/untracked.md", "es/untracked.sh", "main.go", "scripts/untracked.py",
	}
	sort.Strings(wantPaths)
	if len(manifest.Files) != len(wantPaths) {
		t.Fatalf("selected source count: got=%d want=%d files=%+v", len(manifest.Files), len(wantPaths), manifest.Files)
	}
	for index, row := range manifest.Files {
		if row.Path != wantPaths[index] || row.FileType != "regular" {
			t.Fatalf("source manifest row mismatch: %+v want path %s", row, wantPaths[index])
		}
		if row.Path == "es/executable.go" {
			if row.Mode != "0755" {
				t.Fatalf("executable source mode lost: %+v", row)
			}
		} else if row.Mode != "0600" {
			t.Fatalf("regular source mode changed: %+v", row)
		}
		body := []byte(files[row.Path])
		sum := sha256.Sum256(body)
		if row.Size != len(body) || row.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatalf("source manifest metadata mismatch: %+v", row)
		}
		member, present := members[row.Path]
		if present == false || bytes.Equal(memberData[row.Path], body) == false {
			t.Fatalf("snapshot archive content mismatch for %s", row.Path)
		}
		wantMode := int64(0o600)
		if row.Path == "es/executable.go" {
			wantMode = 0o755
		}
		if member.Mode != wantMode || member.UID != 0 || member.GID != 0 || member.Mtime != 0 || member.Uname != "" || member.Gname != "" {
			t.Fatalf("snapshot archive member metadata for %s: %+v", row.Path, member)
		}
	}
	if len(members) != len(wantPaths) {
		t.Fatalf("snapshot archive members: got=%d want=%d", len(members), len(wantPaths))
	}
	if manifest.Schema != "supported-local-source-manifest-v1" {
		t.Fatalf("source manifest schema: %q", manifest.Schema)
	}
	archive, readErr := os.ReadFile(filepath.Join(scratch, "host-repo-snapshot.tar.gz"))
	if readErr != nil {
		t.Fatal(readErr)
	}
	archiveSum := sha256.Sum256(archive)
	if digest.Schema != "supported-local-source-snapshot-v1" || digest.SHA256 != hex.EncodeToString(archiveSum[:]) ||
		digest.Size != len(archive) || digest.FileCount != len(wantPaths) || digest.TrackedCount != 3 || digest.UntrackedCount != 9 {
		t.Fatalf("source snapshot digest mismatch: %+v archive=%d", digest, len(archive))
	}
	manifestBytes, readErr := os.ReadFile(filepath.Join(evidence, "source-manifest.json"))
	if readErr != nil {
		t.Fatal(readErr)
	}
	digestBytes, readErr := os.ReadFile(filepath.Join(evidence, "source-snapshot.json"))
	if readErr != nil {
		t.Fatal(readErr)
	}
	helperSupportedLocalProofRulesRequireCanonicalJSON(t, manifestBytes)
	helperSupportedLocalProofRulesRequireCanonicalJSON(t, digestBytes)
	scratchInfo, statErr := os.Lstat(filepath.Join(scratch, "host-repo-snapshot.tar.gz"))
	if statErr != nil {
		t.Fatal(statErr)
	}
	if scratchInfo.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot scratch archive mode: got=%04o want=0600", scratchInfo.Mode().Perm())
	}
}

func TestSupportedLocalProofRulesSourceSnapshotExclusions(t *testing.T) {
	forbidden := map[string]string{
		".env":                    "SECRET",
		".env.local":              "SECRET",
		"es/.ENV":                 "SECRET",
		"es/server.pem":           "SECRET",
		"other/server.PEM":        "SECRET",
		"es/cert.key":             "SECRET",
		"es/client.p12":           "SECRET",
		"es/client.pfx":           "SECRET",
		"es/local.db":             "SECRET",
		"es/local.sqlite":         "SECRET",
		"es/local.sqlite3":        "SECRET",
		"es/local.wal":            "SECRET",
		"es/local.shm":            "SECRET",
		"es/archive.zip":          "SECRET",
		"es/archive.tar":          "SECRET",
		"es/archive.tar.gz":       "SECRET",
		"es/archive.tgz":          "SECRET",
		"es/archive.gz":           "SECRET",
		"es/secret.go":            "SECRET",
		"es/token.go":             "SECRET",
		"es/password.go":          "SECRET",
		"es/private.go":           "SECRET",
		"es/credential.go":        "SECRET",
		"es/SECRET.txt":           "SECRET",
		"es/untracked.json":       "SECRET",
		"es/untracked.txt":        "SECRET",
		"other/untracked.py":      "SECRET",
		".out/Dockerfile":         "FROM scratch\n",
		".out/other.txt":          "SECRET",
		"vendor/library.go":       "package vendor\n",
		"node_modules/library.go": "package node\n",
		"cache/item.go":           "package cache\n",
		"caches/item.go":          "package caches\n",
		"dist/item.go":            "package dist\n",
		"payload/item.go":         "package payload\n",
		"workdirs/item.go":        "package workdirs\n",
		"tls/item.go":             "package tls\n",
		".tmp/item.go":            "package tmp\n",
		"__pycache__/item.go":     "package pycache\n",
		"es-staging/item.go":      "package staging\n",
		"es-results/item.go":      "package results\n",
		"spire-data/item.go":      "package spire\n",
		"ars-storage/item.go":     "package ars\n",
		"bringup-state/item.go":   "package bringup\n",
		"VENDOR/other.go":         "package vendor\n",
	}
	untrackedOnly := map[string]bool{
		"es/untracked.json": true, "es/untracked.txt": true,
		"other/untracked.py": true, ".out/Dockerfile": true,
	}
	files := map[string]string{"main.go": "package main\n"}
	for name, body := range forbidden {
		files[name] = body
	}
	tracked := []string{"main.go"}
	for name := range forbidden {
		if untrackedOnly[name] == false {
			tracked = append(tracked, name)
		}
	}
	sort.Strings(tracked)
	repo := helperSupportedLocalProofRulesGitRepo(t, files, tracked)
	scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
	stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
	requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	memberData, _, manifest, _ := helperSupportedLocalProofRulesReadSnapshot(t, scratch, evidence)
	if len(manifest.Files) != 1 || manifest.Files[0].Path != "main.go" || manifest.Files[0].Classification != "tracked" {
		t.Fatalf("forbidden source paths entered manifest: %+v", manifest.Files)
	}
	if len(memberData) != 1 || bytes.Equal(memberData["main.go"], []byte("package main\n")) == false {
		t.Fatalf("forbidden source paths entered archive: %v", len(memberData))
	}
}

func TestSupportedLocalProofRulesSourceSnapshotFileRefusals(t *testing.T) {
	baseFiles := func() map[string]string {
		return map[string]string{"main.go": "package main\n"}
	}
	runBaseline := func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, baseFiles(), []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	}
	t.Run("accepts baseline", runBaseline)
	t.Run("refuses non-git directory", func(t *testing.T) {
		repo := t.TempDir()
		writeProofEvidenceFile(t, repo, "main.go", []byte("package main\n"))
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	t.Run("refuses backslash filename", func(t *testing.T) {
		files := map[string]string{
			"main.go": "package main\n", `es/back\slash.go`: "package back\n",
		}
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go", `es/back\slash.go`})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	t.Run("refuses undecodable filename", func(t *testing.T) {
		if runtime.GOOS == "darwin" {
			t.Skip("macOS refuses non-UTF-8 test filenames")
		}
		repo := helperSupportedLocalProofRulesGitRepo(t, baseFiles(), []string{"main.go"})
		if err := os.MkdirAll(filepath.Join(repo, "es"), 0o700); err != nil {
			t.Fatal(err)
		}
		badName := "es/" + string([]byte{0xff}) + ".go"
		if err := os.WriteFile(filepath.Join(repo, badName), []byte("package bad\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		replacement := "es/\ufffd.go"
		if err := os.WriteFile(filepath.Join(repo, replacement), []byte("package replaced\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	t.Run("refuses symlinked source directory", func(t *testing.T) {
		files := map[string]string{"es/nested/item.go": "package nested\n"}
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"es/nested/item.go"})
		held := filepath.Join(repo, "held-nested")
		if err := os.Rename(filepath.Join(repo, "es", "nested"), held); err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "item.go"), []byte("package outside\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, "es", "nested")); err != nil {
			t.Fatal(err)
		}
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	t.Run("refuses hard linked source file", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, baseFiles(), []string{"main.go"})
		path := filepath.Join(repo, "main.go")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "outside.go")
		if err := os.WriteFile(outside, []byte("package outside\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(outside, path); err != nil {
			t.Fatal(err)
		}
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	t.Run("refuses FIFO source file", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, baseFiles(), []string{"main.go"})
		path := filepath.Join(repo, "main.go")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatalf("create FIFO: %v", err)
		}
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	for _, test := range []struct {
		name string
		bit  os.FileMode
	}{
		{"setuid source mode", os.ModeSetuid},
		{"setgid source mode", os.ModeSetgid},
		{"sticky source mode", os.ModeSticky},
	} {
		test := test
		t.Run("refuses "+test.name, func(t *testing.T) {
			repo := helperSupportedLocalProofRulesGitRepo(t, baseFiles(), []string{"main.go"})
			path := filepath.Join(repo, "main.go")
			if err := os.Chmod(path, 0o600|test.bit); err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode()&test.bit == 0 {
				t.Fatalf("source mode %s was not retained after chmod", test.name)
			}
			scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
			stdout, stderr, runErr := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
			requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, runErr)
		})
	}
	t.Run("refuses oversized source file", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, baseFiles(), []string{"main.go"})
		if err := os.Truncate(filepath.Join(repo, "main.go"), (16<<20)+1); err != nil {
			t.Fatal(err)
		}
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	t.Run("accepts source file at exact size bound", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, baseFiles(), []string{"main.go"})
		if err := os.Truncate(filepath.Join(repo, "main.go"), 16<<20); err != nil {
			t.Fatal(err)
		}
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		_, _, manifest, _ := helperSupportedLocalProofRulesReadSnapshot(t, scratch, evidence)
		if len(manifest.Files) != 1 || manifest.Files[0].Size != 16<<20 {
			t.Fatalf("exact max source file manifest mismatch: %+v", manifest.Files)
		}
	})
}

func TestSupportedLocalProofRulesSourceSnapshotPathGuards(t *testing.T) {
	files := map[string]string{"main.go": "package main\n"}
	runAccepted := func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	}
	t.Run("accepts clean arguments", runAccepted)
	t.Run("refuses relative repository path", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		relative, err := filepath.Rel(executionPlatformRepoRoot(t), repo)
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, runErr := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", relative, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, runErr)
	})
	t.Run("refuses dot relative repository path", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPythonIn(t, repo, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", ".", scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	t.Run("refuses double slash repository path", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", "/"+repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	t.Run("refuses unclean repository path", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo+"/.", scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	t.Run("refuses nonprivate scratch directory", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		if err := os.Chmod(scratch, 0o755); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	t.Run("refuses nonprivate evidence directory", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		if err := os.Chmod(evidence, 0o755); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	t.Run("refuses preexisting scratch archive without replacing it", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		old := []byte("old snapshot archive\n")
		if err := os.WriteFile(filepath.Join(scratch, "host-repo-snapshot.tar.gz"), old, 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		after, readErr := os.ReadFile(filepath.Join(scratch, "host-repo-snapshot.tar.gz"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Equal(after, old) {
			t.Fatalf("preexisting snapshot archive changed: got=%q want=%q", after, old)
		}
	})
	t.Run("refuses preexisting source manifest without replacing it", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		old := []byte("old source manifest\n")
		if err := os.WriteFile(filepath.Join(evidence, "source-manifest.json"), old, 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		after, readErr := os.ReadFile(filepath.Join(evidence, "source-manifest.json"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Equal(after, old) {
			t.Fatalf("preexisting source manifest changed: got=%q want=%q", after, old)
		}
	})
	t.Run("refuses preexisting source snapshot without replacing it", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		old := []byte("old source snapshot\n")
		if err := os.WriteFile(filepath.Join(evidence, "source-snapshot.json"), old, 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		after, readErr := os.ReadFile(filepath.Join(evidence, "source-snapshot.json"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Equal(after, old) {
			t.Fatalf("preexisting source snapshot changed: got=%q want=%q", after, old)
		}
	})
	t.Run("refuses malformed command arguments", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		for _, args := range [][]string{
			{},
			{"snapshot"},
			{"snapshot", repo, scratch, evidence, "extra"},
			{"create-scratch", filepath.Join(t.TempDir(), "scratch"), "id", "extra"},
			{"cleanup-scratch", filepath.Join(t.TempDir(), "scratch"), "1:2:" + strings.Repeat("a", 32), "extra"},
			{"wrong", repo, scratch, evidence},
		} {
			stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, args...)
			requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		}
	})
	t.Run("refuses missing repository path", func(t *testing.T) {
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		missing := filepath.Join(t.TempDir(), "missing")
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", missing, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
}

func helperSupportedLocalProofRulesCreateScratch(t *testing.T, proofID string) (string, string) {
	t.Helper()
	parent := t.TempDir()
	scratch := filepath.Join(parent, "bootstrap")
	stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "create-scratch", scratch, proofID)
	requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	identity := strings.TrimSuffix(string(stdout), "\n")
	if strings.Contains(identity, "\n") || identity == "" {
		t.Fatalf("create-scratch identity output: %q", stdout)
	}
	return scratch, identity
}

func TestSupportedLocalProofRulesSourceScratchLifecycle(t *testing.T) {
	t.Run("accepts create and exact cleanup", func(t *testing.T) {
		scratch, identity := helperSupportedLocalProofRulesCreateScratch(t, "proof-fixture_1")
		info, err := os.Lstat(scratch)
		if err != nil {
			t.Fatal(err)
		}
		if info.IsDir() == false || info.Mode().Perm() != 0o700 {
			t.Fatalf("scratch directory metadata: mode=%v isdir=%v", info.Mode(), info.IsDir())
		}
		ownerPath := filepath.Join(scratch, ".proof-bootstrap-owner.json")
		ownerInfo, statErr := os.Lstat(ownerPath)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if ownerInfo.Mode().Perm() != 0o600 {
			t.Fatalf("scratch owner mode: got=%04o want=0600", ownerInfo.Mode().Perm())
		}
		ownerData, readErr := os.ReadFile(ownerPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		helperSupportedLocalProofRulesRequireCanonicalJSON(t, ownerData)
		var owner map[string]any
		if err := json.Unmarshal(ownerData, &owner); err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(identity, ":")
		if len(parts) != 3 || owner["schema"] != "supported-local-bootstrap-owner-v1" ||
			owner["proof_id"] != "proof-fixture_1" || owner["nonce"] != parts[2] {
			t.Fatalf("scratch owner record or identity mismatch: owner=%v identity=%q", owner, identity)
		}
		scratchTwo, identityTwo := helperSupportedLocalProofRulesCreateScratch(t, "proof-fixture_2")
		if strings.Split(identityTwo, ":")[2] == parts[2] {
			t.Fatal("two scratch directories used the same nonce")
		}
		for _, item := range []string{scratch, scratchTwo} {
			id := identity
			if item == scratchTwo {
				id = identityTwo
			}
			stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "cleanup-scratch", item, id)
			requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
			if _, statErr := os.Lstat(item); statErr == nil {
				t.Fatalf("scratch directory survived exact cleanup: %s", item)
			}
		}
	})
	t.Run("accepts proof id at length bound", func(t *testing.T) {
		scratch, identity := helperSupportedLocalProofRulesCreateScratch(t, strings.Repeat("a", 80))
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "cleanup-scratch", scratch, identity)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
	})
	for _, test := range []struct{ name, proofID string }{
		{"refuses empty proof id", ""},
		{"refuses overlong proof id", strings.Repeat("a", 81)},
		{"refuses slash in proof id", "bad/id"},
		{"refuses space in proof id", "bad id"},
		{"refuses newline in proof id", "bad\nid"},
		{"refuses dot in proof id", "bad.id"},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			scratch := filepath.Join(t.TempDir(), "bootstrap")
			stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "create-scratch", scratch, test.proofID)
			requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
			if _, statErr := os.Lstat(scratch); statErr == nil {
				t.Fatalf("refused create-scratch left a directory: %s", scratch)
			}
		})
	}
	t.Run("creates private scratch under restrictive umask", func(t *testing.T) {
		scratch := filepath.Join(t.TempDir(), "bootstrap")
		old := syscall.Umask(0o777)
		defer syscall.Umask(old)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "create-scratch", scratch, "proof-umask")
		syscall.Umask(old)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		info, statErr := os.Lstat(scratch)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("scratch under restrictive umask mode: got=%04o want=0700", info.Mode().Perm())
		}
		identity := strings.TrimSuffix(string(stdout), "\n")
		cleanupOut, cleanupErr, cleanupRunErr := runSupportedLocalProofRulesPython(
			t, "supported_local_proof_source_snapshot.py", nil, nil, "cleanup-scratch", scratch, identity)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", cleanupOut, cleanupErr, cleanupRunErr)
	})
	t.Run("refuses create over existing scratch path", func(t *testing.T) {
		parent := t.TempDir()
		scratch := filepath.Join(parent, "bootstrap")
		if err := os.Mkdir(scratch, 0o700); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "create-scratch", scratch, "proof-existing")
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		if _, statErr := os.Lstat(scratch); statErr != nil {
			t.Fatal(statErr)
		}
	})
	t.Run("refuses malformed cleanup identity", func(t *testing.T) {
		for _, mutate := range []struct {
			name   string
			change func(string, string) string
		}{
			{"extra field", func(identity, dev string) string { return identity + ":extra" }},
			{"missing field", func(identity, dev string) string {
				return strings.Split(identity, ":")[0] + ":" + strings.Split(identity, ":")[1]
			}},
			{"uppercase nonce", func(identity, dev string) string {
				parts := strings.Split(identity, ":")
				return parts[0] + ":" + parts[1] + ":" + strings.ToUpper(parts[2])
			}},
			{"short nonce", func(identity, dev string) string {
				parts := strings.Split(identity, ":")
				return parts[0] + ":" + parts[1] + ":" + strings.Repeat("a", 31)
			}},
			{"nondecimal device", func(identity, dev string) string {
				parts := strings.Split(identity, ":")
				return "x:" + parts[1] + ":" + parts[2]
			}},
			{"wrong device", func(identity, dev string) string {
				parts := strings.Split(identity, ":")
				return fmt.Sprintf("%d:%s:%s", mustAtoiSupportedLocalProofRules(t, parts[0])+1, parts[1], parts[2])
			}},
			{"wrong inode", func(identity, dev string) string {
				parts := strings.Split(identity, ":")
				return fmt.Sprintf("%s:%d:%s", parts[0], mustAtoiSupportedLocalProofRules(t, parts[1])+1, parts[2])
			}},
		} {
			mutate := mutate
			t.Run(mutate.name, func(t *testing.T) {
				scratch, identity := helperSupportedLocalProofRulesCreateScratch(t, "proof-identity")
				bad := mutate.change(identity, scratch)
				stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "cleanup-scratch", scratch, bad)
				requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
				if _, statErr := os.Lstat(scratch); statErr != nil {
					t.Fatalf("refused cleanup removed scratch: %v", statErr)
				}
			})
		}
	})
	t.Run("refuses cleanup with tampered short nonce marker", func(t *testing.T) {
		scratch, identity := helperSupportedLocalProofRulesCreateScratch(t, "proof-short-nonce")
		parts := strings.Split(identity, ":")
		short := strings.Repeat("b", 31)
		marker := map[string]any{"schema": "supported-local-bootstrap-owner-v1", "proof_id": "proof-short-nonce", "nonce": short}
		markerData, err := json.Marshal(marker)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(scratch, ".proof-bootstrap-owner.json"), append(markerData, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		bad := parts[0] + ":" + parts[1] + ":" + short
		stdout, stderr, runErr := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "cleanup-scratch", scratch, bad)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, runErr)
		if _, statErr := os.Lstat(scratch); statErr != nil {
			t.Fatalf("tampered nonce cleanup removed scratch: %v", statErr)
		}
	})
	for _, test := range []struct {
		name    string
		breakIn func(t *testing.T, scratch string) func()
	}{
		{"refuses unknown scratch root entry", func(t *testing.T, scratch string) func() {
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.WriteFile(filepath.Join(scratch, "extra.txt"), []byte(outside), 0o600); err != nil {
				t.Fatal(err)
			}
			return func() {
				if _, err := os.Lstat(filepath.Join(scratch, "extra.txt")); err != nil {
					t.Fatalf("unknown scratch entry disappeared: %v", err)
				}
			}
		}},
		{"refuses symlinked allowed scratch entry", func(t *testing.T, scratch string) func() {
			target := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(target, []byte("target"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(scratch, "host-repo-snapshot.tar.gz")); err != nil {
				t.Fatal(err)
			}
			return func() {
				if _, err := os.Lstat(filepath.Join(scratch, "host-repo-snapshot.tar.gz")); err != nil {
					t.Fatalf("symlink scratch entry disappeared: %v", err)
				}
				data, readErr := os.ReadFile(target)
				if readErr != nil || string(data) != "target" {
					t.Fatalf("symlink target changed: data=%q err=%v", data, readErr)
				}
			}
		}},
		{"refuses hard linked allowed scratch entry", func(t *testing.T, scratch string) func() {
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(outside, filepath.Join(scratch, "host-repo-snapshot.tar.gz")); err != nil {
				t.Fatal(err)
			}
			return func() {
				if _, err := os.Lstat(filepath.Join(scratch, "host-repo-snapshot.tar.gz")); err != nil {
					t.Fatalf("hard linked scratch entry disappeared: %v", err)
				}
			}
		}},
		{"refuses unknown payload entry", func(t *testing.T, scratch string) func() {
			payload := filepath.Join(scratch, "payload")
			if err := os.Mkdir(payload, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(payload, "extra.txt"), []byte("extra"), 0o600); err != nil {
				t.Fatal(err)
			}
			return func() {
				if _, err := os.Lstat(filepath.Join(payload, "extra.txt")); err != nil {
					t.Fatalf("unknown payload entry disappeared: %v", err)
				}
			}
		}},
		{"refuses nonprivate payload directory", func(t *testing.T, scratch string) func() {
			payload := filepath.Join(scratch, "payload")
			if err := os.Mkdir(payload, 0o755); err != nil {
				t.Fatal(err)
			}
			return func() {
				info, err := os.Lstat(payload)
				if err != nil || info.Mode().Perm() != 0o755 {
					t.Fatalf("payload directory changed: info=%v err=%v", info, err)
				}
			}
		}},
		{"refuses owner marker wrong schema", func(t *testing.T, scratch string) func() {
			path := filepath.Join(scratch, ".proof-bootstrap-owner.json")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var marker map[string]any
			if err := json.Unmarshal(data, &marker); err != nil {
				t.Fatal(err)
			}
			marker["schema"] = "other-owner"
			modified, err := json.Marshal(marker)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(modified, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			return func() {
				if _, err := os.Lstat(path); err != nil {
					t.Fatalf("tampered owner marker disappeared: %v", err)
				}
			}
		}},
		{"refuses owner marker wrong nonce", func(t *testing.T, scratch string) func() {
			path := filepath.Join(scratch, ".proof-bootstrap-owner.json")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var marker map[string]any
			if err := json.Unmarshal(data, &marker); err != nil {
				t.Fatal(err)
			}
			marker["nonce"] = strings.Repeat("c", 32)
			modified, err := json.Marshal(marker)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(modified, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			return func() {
				if _, err := os.Lstat(path); err != nil {
					t.Fatalf("tampered owner marker disappeared: %v", err)
				}
			}
		}},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			scratch, identity := helperSupportedLocalProofRulesCreateScratch(t, "proof-entry")
			verify := test.breakIn(t, scratch)
			stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "cleanup-scratch", scratch, identity)
			requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
			verify()
		})
	}
}

func mustAtoiSupportedLocalProofRules(t *testing.T, value string) int {
	t.Helper()
	var number int
	if _, err := fmt.Sscanf(value, "%d", &number); err != nil {
		t.Fatal(err)
	}
	return number
}

func TestSupportedLocalProofRulesSourceSnapshotGuardedGit(t *testing.T) {
	runWithEnv := func(t *testing.T, env []string, wantPath string) {
		t.Helper()
		files := map[string]string{"main.go": "package main\n", "es/keep.py": "print('keep')\n"}
		repo := helperSupportedLocalProofRulesGitRepo(t, files, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, env, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		_, _, manifest, _ := helperSupportedLocalProofRulesReadSnapshot(t, scratch, evidence)
		found := false
		for _, row := range manifest.Files {
			if row.Path == wantPath {
				found = true
			}
		}
		if found == false {
			t.Fatalf("guarded git dropped untracked path %s: %+v", wantPath, manifest.Files)
		}
	}
	t.Run("ignores user global excludes", func(t *testing.T) {
		home := t.TempDir()
		ignore := filepath.Join(home, "ignore")
		if err := os.WriteFile(ignore, []byte("es/keep.py\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		config := "[core]\n\texcludesFile = " + ignore + "\n"
		if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		runWithEnv(t, []string{"HOME=" + home}, "es/keep.py")
	})
	t.Run("ignores system git config", func(t *testing.T) {
		home := t.TempDir()
		system := filepath.Join(t.TempDir(), "gitconfig")
		ignore := filepath.Join(t.TempDir(), "ignore")
		if err := os.WriteFile(ignore, []byte("es/keep.py\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		config := "[core]\n\texcludesFile = " + ignore + "\n"
		if err := os.WriteFile(system, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		runWithEnv(t, []string{"HOME=" + home, "GIT_CONFIG_SYSTEM=" + system}, "es/keep.py")
	})
}

func TestSupportedLocalProofRulesSourceSizeBounds(t *testing.T) {
	newRepo := func(t *testing.T) string {
		t.Helper()
		repo := helperSupportedLocalProofRulesGitRepo(t, map[string]string{}, nil)
		return repo
	}
	writeSparse := func(t *testing.T, repo, name string, size int64) {
		t.Helper()
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(size); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("accepts exact source total bound", func(t *testing.T) {
		repo := newRepo(t)
		for _, name := range []string{"es/aa.py", "es/ab.py", "es/ac.py", "es/ad.py"} {
			writeSparse(t, repo, name, 16<<20)
		}
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		_, _, manifest, digest := helperSupportedLocalProofRulesReadSnapshot(t, scratch, evidence)
		if len(manifest.Files) != 4 || manifest.Files[0].Size != 16<<20 || digest.FileCount != 4 {
			t.Fatalf("exact max source total manifest: %+v digest=%+v", manifest.Files, digest)
		}
	})
	t.Run("refuses source total over bound", func(t *testing.T) {
		repo := newRepo(t)
		for _, name := range []string{"es/aa.py", "es/ab.py", "es/ac.py", "es/ad.py"} {
			writeSparse(t, repo, name, 16<<20)
		}
		if err := os.WriteFile(filepath.Join(repo, "es", "zz.py"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(evidence, "source-manifest.json")); statErr == nil {
			t.Fatal("refused source total wrote source manifest")
		}
	})
}

func helperSupportedLocalProofRulesPadGzip(t *testing.T, base []byte, total int) []byte {
	t.Helper()
	if len(base) < 10 || total <= len(base) {
		t.Fatalf("invalid padded gzip request: base=%d total=%d", len(base), total)
	}
	padded := make([]byte, total)
	copy(padded[:10], base[:10])
	padded[3] |= 0x10
	for i := 10; i < total-len(base)+10-1; i++ {
		padded[i] = 'A'
	}
	padded[total-len(base)+10-1] = 0
	copy(padded[total-len(base)+10:], base[10:])
	return padded
}

func helperSupportedLocalProofRulesProjectionRefused(t *testing.T, action string, input []byte, sourceArg, fileName string) {
	t.Helper()
	root := t.TempDir()
	output := filepath.Join(root, fileName)
	if sourceArg == "" {
		sourceArg = "-"
	}
	stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", input, nil, action, sourceArg, output)
	requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	if _, statErr := os.Lstat(output); statErr == nil {
		t.Fatalf("%s refusal left output file %s", action, fileName)
	}
}

func TestSupportedLocalProofRulesProjectionInputPaths(t *testing.T) {
	valid := []byte(`{"config":{}}`)
	expected := map[string]any{
		"schema": "supported-local-nomad-agent-safe-v1", "version": nil,
		"region_present": false, "datacenter_present": false, "node_name_present": false,
		"dev_mode": nil, "client_enabled": nil, "server_enabled": nil,
	}
	runFromFile := func(t *testing.T, path string) ([]byte, []byte, []byte, error) {
		t.Helper()
		root := t.TempDir()
		output := filepath.Join(root, "nomad-agent-safe.json")
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil, nil, "host-agent", path, output)
		if err != nil {
			return nil, stdout, stderr, err
		}
		data, readErr := os.ReadFile(output)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return data, stdout, stderr, nil
	}
	t.Run("accepts regular input file", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "input.json")
		if err := os.WriteFile(path, valid, 0o600); err != nil {
			t.Fatal(err)
		}
		data, stdout, stderr, err := runFromFile(t, path)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		requireSupportedLocalProofRulesJSON(t, data, expected)
	})
	t.Run("accepts input file at exact size bound", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "input.json")
		body := append(append([]byte{}, valid...), bytes.Repeat([]byte(" "), (4<<20)-len(valid))...)
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		data, stdout, stderr, err := runFromFile(t, path)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		requireSupportedLocalProofRulesJSON(t, data, expected)
	})
	t.Run("refuses symbolic link input file", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "input.json")
		if err := os.WriteFile(target, valid, 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(root, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, stdout, stderr, err := runFromFile(t, link)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
	t.Run("refuses hard linked input file", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "input.json")
		if err := os.WriteFile(target, valid, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(target, filepath.Join(root, "link.json")); err != nil {
			t.Fatal(err)
		}
		_, stdout, stderr, err := runFromFile(t, target)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
	t.Run("refuses FIFO input file", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "input.json")
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatalf("create FIFO: %v", err)
		}
		fifoFD, err := syscall.Open(path, syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if closeErr := syscall.Close(fifoFD); closeErr != nil {
				t.Errorf("close FIFO: %v", closeErr)
			}
		})
		if written, writeErr := syscall.Write(fifoFD, valid); writeErr != nil || written != len(valid) {
			t.Fatalf("write FIFO input: written=%d err=%v", written, writeErr)
		}
		_, stdout, stderr, err := runFromFile(t, path)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
	t.Run("refuses directory input path", func(t *testing.T) {
		root := t.TempDir()
		_, stdout, stderr, err := runFromFile(t, root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
	t.Run("refuses oversized input file", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "input.json")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(path, (4<<20)+1); err != nil {
			t.Fatal(err)
		}
		_, stdout, stderr, err := runFromFile(t, path)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
	t.Run("refuses missing input path", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing.json")
		_, stdout, stderr, err := runFromFile(t, missing)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
	t.Run("accepts stdin at exact size bound", func(t *testing.T) {
		body := append(append([]byte{}, valid...), bytes.Repeat([]byte(" "), (4<<20)-len(valid))...)
		data, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "host-agent", body, "nomad-agent-safe.json")
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		requireSupportedLocalProofRulesJSON(t, data, expected)
	})
	t.Run("refuses stdin over size bound", func(t *testing.T) {
		body := append(append([]byte{}, valid...), bytes.Repeat([]byte(" "), (4<<20)-len(valid)+1)...)
		helperSupportedLocalProofRulesProjectionRefused(t, "host-agent", body, "-", "nomad-agent-safe.json")
	})
}

func TestSupportedLocalProofRulesProjectionOutputPaths(t *testing.T) {
	raw := []byte(`{"config":{}}`)
	expected := map[string]any{
		"schema": "supported-local-nomad-agent-safe-v1", "version": nil,
		"region_present": false, "datacenter_present": false, "node_name_present": false,
		"dev_mode": nil, "client_enabled": nil, "server_enabled": nil,
	}
	t.Run("accepts clean output path and mode 0600", func(t *testing.T) {
		data, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(t, "host-agent", raw, "nomad-agent-safe.json")
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		requireSupportedLocalProofRulesJSON(t, data, expected)
	})
	t.Run("refuses relative output path", func(t *testing.T) {
		root := t.TempDir()
		output := filepath.Join(root, "nomad-agent-safe.json")
		relative, err := filepath.Rel(executionPlatformRepoRoot(t), output)
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, runErr := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", raw, nil, "host-agent", "-", relative)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, runErr)
		if _, statErr := os.Lstat(output); statErr == nil {
			t.Fatal("refusal wrote relative output path")
		}
	})
	t.Run("refuses unclean output path", func(t *testing.T) {
		root := t.TempDir()
		output := root + "/./nomad-agent-safe.json"
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", raw, nil, "host-agent", "-", output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(root, "nomad-agent-safe.json")); statErr == nil {
			t.Fatal("refusal wrote unclean output path")
		}
	})
	t.Run("refuses symlinked output parent", func(t *testing.T) {
		root := t.TempDir()
		aliasParent := filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(root, aliasParent); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(aliasParent, "nomad-agent-safe.json")
		stdout, stderr, err := runSupportedLocalProofRulesPython(
			t, "supported_local_proof_projection.py", raw, nil, "host-agent", "-", output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if entries, readErr := os.ReadDir(root); readErr != nil || len(entries) != 0 {
			t.Fatalf("symlinked parent changed: entries=%v err=%v", entries, readErr)
		}
	})
	t.Run("refuses non-directory output parent", func(t *testing.T) {
		root := t.TempDir()
		parent := filepath.Join(root, "parent-file")
		if err := os.WriteFile(parent, []byte("file"), 0o600); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(parent, "nomad-agent-safe.json")
		stdout, stderr, err := runSupportedLocalProofRulesPython(
			t, "supported_local_proof_projection.py", raw, nil, "host-agent", "-", output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
	t.Run("refuses existing output without replacing it", func(t *testing.T) {
		root := t.TempDir()
		output := filepath.Join(root, "nomad-agent-safe.json")
		old := []byte("old output bytes\n")
		if err := os.WriteFile(output, old, 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", raw, nil, "host-agent", "-", output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		after, readErr := os.ReadFile(output)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Equal(after, old) {
			t.Fatalf("existing output changed: got=%q want=%q", after, old)
		}
	})
	t.Run("refuses symbolic link output", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target")
		if err := os.WriteFile(target, []byte("target"), 0o600); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(root, "nomad-agent-safe.json")
		if err := os.Symlink(target, output); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", raw, nil, "host-agent", "-", output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		after, readErr := os.ReadFile(target)
		if readErr != nil || string(after) != "target" {
			t.Fatalf("symlink output target changed: data=%q err=%v", after, readErr)
		}
	})
	t.Run("accepts execution status labeled suffix", func(t *testing.T) {
		raw := []byte(`{"state":"complete","terminal":true,"exit_code":0}`)
		data, stdout, stderr, err := helperSupportedLocalProofRulesRunProjection(
			t, "execution-status", raw, "runtime-identity-vault-status-safe.json")
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		requireSupportedLocalProofRulesJSON(t, data, map[string]any{
			"schema": "supported-local-execution-status-safe-v1", "state": "complete",
			"terminal": true, "exit_code": 0,
		})
	})
	t.Run("refuses wrong execution status suffix", func(t *testing.T) {
		helperSupportedLocalProofRulesProjectionRefused(t, "execution-status", []byte(`{"state":"complete","terminal":true,"exit_code":0}`), "-", "custom-safe.json")
	})
	t.Run("refuses wrong host output filename", func(t *testing.T) {
		helperSupportedLocalProofRulesProjectionRefused(t, "host-agent", raw, "-", "other-agent-safe.json")
	})
	t.Run("refuses extra and unknown command arguments", func(t *testing.T) {
		root := t.TempDir()
		output := filepath.Join(root, "nomad-agent-safe.json")
		for _, args := range [][]string{
			{"host-agent", "-", output, "extra"},
			{"wrong-action", "-", output},
			{"host-agent", "-"},
		} {
			stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", raw, nil, args...)
			requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
			if _, statErr := os.Lstat(output); statErr == nil {
				t.Fatalf("refused args %v left output", args)
			}
		}
	})
	t.Run("accepts result input at exact bundle bound", func(t *testing.T) {
		base := proofResultFixture(t, "")
		padded := helperSupportedLocalProofRulesPadGzip(t, base, 16<<20)
		root := t.TempDir()
		input := filepath.Join(root, "result.tar.gz")
		if err := os.WriteFile(input, padded, 0o600); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(root, "control-plane-normal-shell-result-evidence.json")
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil, nil, "result", input, output)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		data, readErr := os.ReadFile(output)
		if readErr != nil {
			t.Fatal(readErr)
		}
		var parsed map[string]any
		if err := json.Unmarshal(data, &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed["bundle_size"] != float64(16<<20) {
			t.Fatalf("padded result input bound: %v", parsed["bundle_size"])
		}
	})
	t.Run("refuses result input one byte over bundle bound", func(t *testing.T) {
		base := proofResultFixture(t, "")
		padded := helperSupportedLocalProofRulesPadGzip(t, base, (16<<20)+1)
		root := t.TempDir()
		input := filepath.Join(root, "result.tar.gz")
		if err := os.WriteFile(input, padded, 0o600); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(root, "control-plane-normal-shell-result-evidence.json")
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil, nil, "result", input, output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if _, statErr := os.Lstat(output); statErr == nil {
			t.Fatal("over-bound result input left output")
		}
	})
}

type helperSupportedLocalProofRulesFetchResponses struct {
	nodes          []byte
	details        map[string][]byte
	redirectNodes  string
	redirectDetail string
}

func TestSupportedLocalProofRulesNodeDetailsAdmissionAndBounds(t *testing.T) {
	const nodeA = "01234567-89ab-cdef-0123-456789abcdef"
	const nodeB = "fedcba98-7654-3210-fedc-ba9876543210"
	makeNodes := func(ids ...string) []byte {
		items := make([]map[string]string, len(ids))
		for index, id := range ids {
			items[index] = map[string]string{"ID": id}
		}
		data, err := json.Marshal(items)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	validDetail := []byte(`{"Attributes":{"cpu.totalcompute":"2000"},"Drivers":{"docker":{"Healthy":true}}}`)
	padBody := func(t *testing.T, base []byte, size int) []byte {
		t.Helper()
		if size < len(base) {
			t.Fatalf("invalid padded body size %d < %d", size, len(base))
		}
		out := make([]byte, size)
		copy(out, base)
		for index := len(base); index < size; index++ {
			out[index] = ' '
		}
		return out
	}
	var fetchResponse atomic.Value
	var detailRequests atomic.Int64
	var redirectRequests atomic.Int64
	server, material := startNomadTLSStandIn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		responses := fetchResponse.Load().(*helperSupportedLocalProofRulesFetchResponses)
		if responses.redirectNodes != "" && r.URL.Path == "/v1/nodes" {
			http.Redirect(w, r, responses.redirectNodes, http.StatusFound)
			return
		}
		if responses.redirectNodes == "/redirected-nodes" && r.URL.Path == "/redirected-nodes" {
			redirectRequests.Add(1)
			w.Write(responses.nodes)
			return
		}
		if responses.redirectDetail != "" && strings.HasPrefix(r.URL.Path, "/v1/node/") {
			http.Redirect(w, r, responses.redirectDetail, http.StatusFound)
			return
		}
		if responses.redirectDetail == "/redirected-detail" && r.URL.Path == "/redirected-detail" {
			redirectRequests.Add(1)
			w.Write(validDetail)
			return
		}
		if r.URL.Path == "/v1/nodes" {
			w.Write(responses.nodes)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/node/")
		body, present := responses.details[id]
		if present == false {
			http.NotFound(w, r)
			return
		}
		detailRequests.Add(1)
		w.Write(body)
	}))
	runFetch := func(t *testing.T, nodesBody []byte, details map[string][]byte) ([]byte, []byte, []byte, int64, error) {
		t.Helper()
		fetchResponse.Store(&helperSupportedLocalProofRulesFetchResponses{nodes: nodesBody, details: details})
		detailRequests.Store(0)
		redirectRequests.Store(0)
		root := t.TempDir()
		output := filepath.Join(root, "node-details-safe.json")
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil,
			[]string{"NOMAD_CACERT=" + material.caFile, "NOMAD_TOKEN_FILE="}, "fetch-node-details", server.URL, output)
		if err != nil {
			return nil, stdout, stderr, detailRequests.Load(), err
		}
		data, readErr := os.ReadFile(output)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return data, stdout, stderr, detailRequests.Load(), nil
	}
	t.Run("accepts baseline and trailing slash URL", func(t *testing.T) {
		nodes := makeNodes(nodeA)
		data, stdout, stderr, details, err := runFetch(t, nodes, map[string][]byte{nodeA: validDetail})
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		requireSupportedLocalProofRulesJSON(t, data, map[string]any{
			"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
			"positive_compute_count": 1, "docker_healthy_count": 1,
		})
		if details != 1 {
			t.Fatalf("detail request count: got=%d want=1", details)
		}
		fetchResponse.Store(&helperSupportedLocalProofRulesFetchResponses{nodes: nodes, details: map[string][]byte{nodeA: validDetail}})
		root := t.TempDir()
		output := filepath.Join(root, "node-details-safe.json")
		out, errOut, runErr := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil,
			[]string{"NOMAD_CACERT=" + material.caFile, "NOMAD_TOKEN_FILE="}, "fetch-node-details", server.URL+"/", output)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", out, errOut, runErr)
		slashData, readErr := os.ReadFile(output)
		if readErr != nil {
			t.Fatal(readErr)
		}
		requireSupportedLocalProofRulesJSON(t, slashData, map[string]any{
			"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
			"positive_compute_count": 1, "docker_healthy_count": 1,
		})
	})
	t.Run("refuses redirect of node list", func(t *testing.T) {
		fetchResponse.Store(&helperSupportedLocalProofRulesFetchResponses{
			nodes: makeNodes(nodeA), details: map[string][]byte{nodeA: validDetail},
			redirectNodes: "/redirected-nodes",
		})
		redirectRequests.Store(0)
		root := t.TempDir()
		output := filepath.Join(root, "node-details-safe.json")
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil,
			[]string{"NOMAD_CACERT=" + material.caFile, "NOMAD_TOKEN_FILE="}, "fetch-node-details", server.URL, output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if redirectRequests.Load() != 0 {
			t.Fatalf("node list redirect target was requested %d times", redirectRequests.Load())
		}
		if _, statErr := os.Lstat(output); statErr == nil {
			t.Fatal("node list redirect left output")
		}
	})
	t.Run("refuses redirect of node detail", func(t *testing.T) {
		fetchResponse.Store(&helperSupportedLocalProofRulesFetchResponses{
			nodes: makeNodes(nodeA), details: map[string][]byte{nodeA: validDetail},
			redirectDetail: "/redirected-detail",
		})
		redirectRequests.Store(0)
		root := t.TempDir()
		output := filepath.Join(root, "node-details-safe.json")
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil,
			[]string{"NOMAD_CACERT=" + material.caFile, "NOMAD_TOKEN_FILE="}, "fetch-node-details", server.URL, output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if redirectRequests.Load() != 0 {
			t.Fatalf("node detail redirect target was requested %d times", redirectRequests.Load())
		}
		if _, statErr := os.Lstat(output); statErr == nil {
			t.Fatal("node detail redirect left output")
		}
	})
	t.Run("refuses TLS 1.2 server before any request", func(t *testing.T) {
		var requests atomic.Int64
		nodes := makeNodes(nodeA)
		tls12 := httptestTLS12Server(t, material, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.URL.Path == "/v1/nodes" {
				w.Write(nodes)
				return
			}
			w.Write(validDetail)
		}))
		root := t.TempDir()
		output := filepath.Join(root, "node-details-safe.json")
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil,
			[]string{"NOMAD_CACERT=" + material.caFile, "NOMAD_TOKEN_FILE="}, "fetch-node-details", tls12.URL, output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if requests.Load() != 0 {
			t.Fatalf("TLS 1.2 server received %d requests", requests.Load())
		}
		if _, statErr := os.Lstat(output); statErr == nil {
			t.Fatal("TLS 1.2 fetch left output")
		}
	})
	t.Run("refuses unsafe URLs before any request", func(t *testing.T) {
		nodes := makeNodes(nodeA)
		var requests atomic.Int64
		server, material := startNomadTLSStandIn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.URL.Path == "/v1/nodes" {
				w.Write(nodes)
				return
			}
			w.Write(validDetail)
		}))
		port := strings.TrimPrefix(server.URL, "https://127.0.0.1:")
		for _, rawURL := range []string{
			"http://127.0.0.1:" + port,
			"https://user@127.0.0.1:" + port,
			"https://:password@127.0.0.1:" + port,
			"https://127.0.0.2:" + port,
			"https://127.0.0.1",
			"https://127.0.0.1:0",
			"https://localhost:" + port,
			"https://127.0.0.1:" + port + "?",
			"https://127.0.0.1:" + port + "#",
			"https://127.0.0.1:" + port + "/v1",
			"https://127.0.0.1:0" + port,
		} {
			root := t.TempDir()
			output := filepath.Join(root, "node-details-safe.json")
			stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil,
				[]string{"NOMAD_CACERT=" + material.caFile, "NOMAD_TOKEN_FILE="}, "fetch-node-details", rawURL, output)
			requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
			if _, statErr := os.Lstat(output); statErr == nil {
				t.Fatalf("unsafe URL %q left output", rawURL)
			}
		}
		if requests.Load() != 0 {
			t.Fatalf("unsafe URL contacted the stand-in: %d requests", requests.Load())
		}
	})
	t.Run("ignores environment proxy", func(t *testing.T) {
		var proxyConnections atomic.Int64
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				connection, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				proxyConnections.Add(1)
				connection.Close()
			}
		}()
		t.Cleanup(func() {
			listener.Close()
			<-done
		})
		nodes := makeNodes(nodeA)
		server, material := startNomadTLSStandIn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/nodes" {
				w.Write(nodes)
				return
			}
			w.Write(validDetail)
		}))
		proxy := "http://" + listener.Addr().String()
		root := t.TempDir()
		output := filepath.Join(root, "node-details-safe.json")
		env := []string{
			"NOMAD_CACERT=" + material.caFile, "NOMAD_TOKEN_FILE=",
			"HTTPS_PROXY=" + proxy, "https_proxy=" + proxy,
			"HTTP_PROXY=" + proxy, "http_proxy=" + proxy,
			"ALL_PROXY=" + proxy, "all_proxy=" + proxy,
			"NO_PROXY=", "no_proxy=",
		}
		stdout, stderr, runErr := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil, env, "fetch-node-details", server.URL, output)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, runErr)
		if proxyConnections.Load() != 0 {
			t.Fatalf("proxy was contacted: %d connections", proxyConnections.Load())
		}
	})
	t.Run("accepts exact per response byte bound", func(t *testing.T) {
		nodes := makeNodes(nodeA)
		body := padBody(t, validDetail, 4<<20)
		data, stdout, stderr, _, err := runFetch(t, nodes, map[string][]byte{nodeA: body})
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		requireSupportedLocalProofRulesJSON(t, data, map[string]any{
			"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
			"positive_compute_count": 1, "docker_healthy_count": 1,
		})
	})
	t.Run("refuses per response over byte bound", func(t *testing.T) {
		nodes := makeNodes(nodeA)
		body := padBody(t, validDetail, (4<<20)+1)
		_, stdout, stderr, _, err := runFetch(t, nodes, map[string][]byte{nodeA: body})
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
	t.Run("accepts exact aggregate byte bound", func(t *testing.T) {
		nodes := makeNodes(nodeA, nodeB)
		if len(nodes)%2 != 0 {
			nodes = append(nodes, ' ')
		}
		perDetail := ((8 << 20) - len(nodes)) / 2
		body := padBody(t, validDetail, perDetail)
		data, stdout, stderr, details, err := runFetch(t, nodes, map[string][]byte{nodeA: body, nodeB: body})
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		requireSupportedLocalProofRulesJSON(t, data, map[string]any{
			"schema": "supported-local-node-details-safe-v1", "detail_count": 2,
			"positive_compute_count": 2, "docker_healthy_count": 2,
		})
		if details != 2 {
			t.Fatalf("aggregate bound detail requests: got=%d want=2", details)
		}
	})
	t.Run("refuses aggregate byte bound plus one", func(t *testing.T) {
		nodes := makeNodes(nodeA, nodeB)
		if len(nodes)%2 != 0 {
			nodes = append(nodes, ' ')
		}
		firstSize := 4 << 20
		secondSize := (8 << 20) + 1 - len(nodes) - firstSize
		first := padBody(t, validDetail, firstSize)
		second := padBody(t, validDetail, secondSize)
		_, stdout, stderr, details, err := runFetch(t, nodes, map[string][]byte{nodeA: first, nodeB: second})
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if details != 2 {
			t.Fatalf("aggregate over bound detail requests: got=%d want=2", details)
		}
	})
	t.Run("accepts 128 nodes", func(t *testing.T) {
		ids := make([]string, 128)
		details := map[string][]byte{}
		for index := range ids {
			ids[index] = fmt.Sprintf("%08x-89ab-cdef-0123-456789abcdef", index)
			details[ids[index]] = []byte(`{}`)
		}
		data, stdout, stderr, count, err := runFetch(t, makeNodes(ids...), details)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		requireSupportedLocalProofRulesJSON(t, data, map[string]any{
			"schema": "supported-local-node-details-safe-v1", "detail_count": 128,
			"positive_compute_count": 0, "docker_healthy_count": 0,
		})
		if count != 128 {
			t.Fatalf("128 node detail requests: got=%d", count)
		}
	})
	t.Run("refuses 129 nodes before detail requests", func(t *testing.T) {
		ids := make([]string, 129)
		for index := range ids {
			ids[index] = fmt.Sprintf("%08x-89ab-cdef-0123-456789abcdef", index)
		}
		_, stdout, stderr, count, err := runFetch(t, makeNodes(ids...), map[string][]byte{})
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if count != 0 {
			t.Fatalf("over-count node list requested details: %d", count)
		}
	})
	for _, test := range []struct {
		name   string
		nodes  []byte
		detail map[string][]byte
	}{
		{"refuses non-list nodes", []byte(`{}`), map[string][]byte{}},
		{"refuses non-object node entry", []byte(`[7]`), map[string][]byte{}},
		{"refuses missing node id", []byte(`[{}]`), map[string][]byte{}},
		{"refuses uppercase node id", []byte(`[{"ID":"0123456A-89ab-cdef-0123-456789abcdef"}]`),
			map[string][]byte{"0123456A-89ab-cdef-0123-456789abcdef": validDetail}},
		{"refuses short node id", []byte(`[{"ID":"1234"}]`), map[string][]byte{}},
		{"refuses non-string node id", []byte(`[{"ID":7}]`), map[string][]byte{}},
		{"refuses non-object detail", makeNodes(nodeA), map[string][]byte{nodeA: []byte(`[]`)}},
		{"refuses malformed detail", makeNodes(nodeA), map[string][]byte{nodeA: []byte(`{`)}},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			_, stdout, stderr, _, err := runFetch(t, test.nodes, test.detail)
			requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		})
	}
	t.Run("refuses wrong output filename for fetch", func(t *testing.T) {
		nodes := makeNodes(nodeA)
		server, material := startNomadTLSStandIn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/nodes" {
				w.Write(nodes)
				return
			}
			w.Write(validDetail)
		}))
		root := t.TempDir()
		output := filepath.Join(root, "wrong-details.json")
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil,
			[]string{"NOMAD_CACERT=" + material.caFile, "NOMAD_TOKEN_FILE="}, "fetch-node-details", server.URL, output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if _, statErr := os.Lstat(output); statErr == nil {
			t.Fatal("wrong output filename was written")
		}
	})
}

func TestSupportedLocalProofRulesNodeDetailsObserverToken(t *testing.T) {
	const nodeA = "01234567-89ab-cdef-0123-456789abcdef"
	nodesBody := []byte(`[{"ID":"` + nodeA + `"}]`)
	detailBody := []byte(`{"Attributes":{"cpu.totalcompute":"2000"},"Drivers":{"docker":{"Healthy":true}}}`)
	var requests atomic.Int64
	headers := make(chan string, 32)
	server, material := startNomadTLSStandIn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		headers <- r.Header.Get("X-Nomad-Token")
		if r.URL.Path == "/v1/nodes" {
			w.Write(nodesBody)
			return
		}
		w.Write(detailBody)
	}))
	fetch := func(t *testing.T, tokenEnv string) ([]byte, []byte, []byte, error) {
		t.Helper()
		root := t.TempDir()
		output := filepath.Join(root, "node-details-safe.json")
		env := []string{"NOMAD_CACERT=" + material.caFile}
		if tokenEnv != "" {
			env = append(env, "NOMAD_TOKEN_FILE="+tokenEnv)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil, env, "fetch-node-details", server.URL, output)
		if err != nil {
			return nil, stdout, stderr, err
		}
		data, readErr := os.ReadFile(output)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return data, stdout, stderr, nil
	}
	drainHeaders := func(count int64) []string {
		got := make([]string, 0, count)
		for i := int64(0); i < count; i++ {
			got = append(got, <-headers)
		}
		return got
	}
	t.Run("accepts token file with newline", func(t *testing.T) {
		root := t.TempDir()
		tokenFile := filepath.Join(root, "token")
		if err := os.WriteFile(tokenFile, []byte(testObserverNomadToken+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rootBefore := requests.Load()
		data, stdout, stderr, err := fetch(t, tokenFile)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if bytes.Contains(data, []byte(testObserverNomadToken)) || bytes.Contains(stdout, []byte(testObserverNomadToken)) ||
			bytes.Contains(stderr, []byte(testObserverNomadToken)) {
			t.Fatal("observer token entered evidence or output")
		}
		requireSupportedLocalProofRulesJSON(t, data, map[string]any{
			"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
			"positive_compute_count": 1, "docker_healthy_count": 1,
		})
		got := drainHeaders(requests.Load() - rootBefore)
		if len(got) != 2 || got[0] != testObserverNomadToken || got[1] != testObserverNomadToken {
			t.Fatalf("observer token header mismatch: %q", got)
		}
	})
	t.Run("accepts token file without newline", func(t *testing.T) {
		tokenFile := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(tokenFile, []byte(testObserverNomadToken), 0o600); err != nil {
			t.Fatal(err)
		}
		rootBefore := requests.Load()
		_, stdout, stderr, err := fetch(t, tokenFile)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		got := drainHeaders(requests.Load() - rootBefore)
		if len(got) != 2 || got[0] != testObserverNomadToken || got[1] != testObserverNomadToken {
			t.Fatalf("newline-free token header mismatch: %q", got)
		}
	})
	t.Run("accepts empty token path as no header", func(t *testing.T) {
		rootBefore := requests.Load()
		root := t.TempDir()
		output := filepath.Join(root, "node-details-safe.json")
		stdout, stderr, runErr := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil,
			[]string{"NOMAD_CACERT=" + material.caFile, "NOMAD_TOKEN_FILE="}, "fetch-node-details", server.URL, output)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, runErr)
		data, readErr := os.ReadFile(output)
		if readErr != nil {
			t.Fatal(readErr)
		}
		requireSupportedLocalProofRulesJSON(t, data, map[string]any{
			"schema": "supported-local-node-details-safe-v1", "detail_count": 1,
			"positive_compute_count": 1, "docker_healthy_count": 1,
		})
		got := drainHeaders(requests.Load() - rootBefore)
		if len(got) != 2 || got[0] != "" || got[1] != "" {
			t.Fatalf("empty token path sent header: %q", got)
		}
	})
	t.Run("refuses unsafe token files and contents", func(t *testing.T) {
		root := t.TempDir()
		validToken := filepath.Join(root, "valid-token")
		if err := os.WriteFile(validToken, []byte(testObserverNomadToken+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		symlinkToken := filepath.Join(root, "link-token")
		if err := os.Symlink(validToken, symlinkToken); err != nil {
			t.Fatal(err)
		}
		dirToken := filepath.Join(root, "dir-token")
		if err := os.Mkdir(dirToken, 0o700); err != nil {
			t.Fatal(err)
		}
		fifoToken := filepath.Join(root, "fifo-token")
		if err := syscall.Mkfifo(fifoToken, 0o600); err != nil {
			t.Fatal(err)
		}
		fifoFD, err := syscall.Open(fifoToken, syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if closeErr := syscall.Close(fifoFD); closeErr != nil {
				t.Errorf("close FIFO: %v", closeErr)
			}
		})
		tokenBytes := []byte(testObserverNomadToken + "\n")
		if written, writeErr := syscall.Write(fifoFD, tokenBytes); writeErr != nil || written != len(tokenBytes) {
			t.Fatalf("write FIFO token: written=%d err=%v", written, writeErr)
		}
		relativeToken, err := filepath.Rel(executionPlatformRepoRoot(t), validToken)
		if err != nil {
			t.Fatal(err)
		}
		badContents := map[string]string{
			"uppercase token":          strings.ToUpper(testObserverNomadToken) + "\n",
			"short token":              "6f601d2e-3c4b-4d5e-9fa0-b1c2d3e4f5a\n",
			"token with trailing junk": testObserverNomadToken + "\n" + proofSecretCanary,
			"token with extra newline": testObserverNomadToken + "\n\n",
			"token with spaces":        " " + testObserverNomadToken + "\n",
			"empty token file":         "",
		}
		for name, content := range badContents {
			path := filepath.Join(t.TempDir(), strings.ReplaceAll(name, " ", "-"))
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			badContents[name] = path
		}
		before := requests.Load()
		for _, test := range []struct {
			name string
			path string
		}{
			{"uppercase token", badContents["uppercase token"]},
			{"short token", badContents["short token"]},
			{"token with trailing junk", badContents["token with trailing junk"]},
			{"token with extra newline", badContents["token with extra newline"]},
			{"token with spaces", badContents["token with spaces"]},
			{"empty token file", badContents["empty token file"]},
			{"symbolic link token", symlinkToken},
			{"directory token", dirToken},
			{"fifo token", fifoToken},
			{"relative token path", relativeToken},
		} {
			t.Run(test.name, func(t *testing.T) {
				rootDir := t.TempDir()
				output := filepath.Join(rootDir, "node-details-safe.json")
				stdout, stderr, runErr := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil,
					[]string{"NOMAD_CACERT=" + material.caFile, "NOMAD_TOKEN_FILE=" + test.path}, "fetch-node-details", server.URL, output)
				requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, runErr)
				if bytes.Contains(stdout, []byte(testObserverNomadToken)) || bytes.Contains(stderr, []byte(testObserverNomadToken)) ||
					bytes.Contains(stderr, []byte(proofSecretCanary)) {
					t.Fatal("token refusal leaked secret")
				}
				if _, statErr := os.Lstat(output); statErr == nil {
					t.Fatal("token refusal left output file")
				}
			})
		}
		if requests.Load() != before {
			t.Fatalf("unsafe token files reached the stand-in: %d", requests.Load()-before)
		}
	})
}

const helperSupportedLocalProofRulesCapturedResultName = "control-plane-normal-shell-result-evidence.json"

func helperSupportedLocalProofRulesRunCaptured(t *testing.T, guest, output string) ([]byte, []byte, error) {
	t.Helper()
	if output == "" {
		output = filepath.Join(guest, helperSupportedLocalProofRulesCapturedResultName)
	}
	return runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil, nil, "captured-result", guest, output)
}

func helperSupportedLocalProofRulesWriteBothSummaries(t *testing.T, guest, workdir string, data []byte) {
	t.Helper()
	for _, path := range []string{
		filepath.Join(guest, "control-plane-normal-shell-summary.json"),
		filepath.Join(workdir, "summary.json"),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func helperSupportedLocalProofRulesCapturedFixture(t *testing.T) (string, string, []byte) {
	t.Helper()
	guest := proofPhysicalTempDir(t)
	bundle := proofResultFixture(t, "")
	workdir := writeCapturedProofResultFixture(t, guest, bundle)
	return guest, workdir, bundle
}

func TestSupportedLocalProofRulesCapturedResultBounds(t *testing.T) {
	t.Run("accepts baseline result", func(t *testing.T) {
		guest, _, bundle := helperSupportedLocalProofRulesCapturedFixture(t)
		stdout, stderr, err := helperSupportedLocalProofRulesRunCaptured(t, guest, "")
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if len(stdout) != 0 {
			t.Fatalf("captured result success wrote stdout: %q", stdout)
		}
		outputPath := filepath.Join(guest, helperSupportedLocalProofRulesCapturedResultName)
		data, readErr := os.ReadFile(outputPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		helperSupportedLocalProofRulesRequireCanonicalJSON(t, data)
		info, statErr := os.Lstat(outputPath)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("captured result mode: got=%04o want=0600", info.Mode().Perm())
		}
		var parsed map[string]any
		if err := json.Unmarshal(data, &parsed); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(bundle)
		if parsed["schema"] != "supported-local-normal-shell-result-evidence-v1" ||
			parsed["bundle_size"] != float64(len(bundle)) || parsed["bundle_sha256"] != hex.EncodeToString(sum[:]) {
			t.Fatalf("captured result output mismatch: %v", parsed)
		}
	})
	t.Run("accepts result at exact bundle bound", func(t *testing.T) {
		guest := proofPhysicalTempDir(t)
		bundle := helperSupportedLocalProofRulesPadGzip(t, proofResultFixture(t, ""), 16<<20)
		writeCapturedProofResultFixture(t, guest, bundle)
		stdout, stderr, err := helperSupportedLocalProofRulesRunCaptured(t, guest, "")
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		data, readErr := os.ReadFile(filepath.Join(guest, helperSupportedLocalProofRulesCapturedResultName))
		if readErr != nil {
			t.Fatal(readErr)
		}
		var parsed map[string]any
		if err := json.Unmarshal(data, &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed["bundle_size"] != float64(16<<20) {
			t.Fatalf("exact max bundle size mismatch: %v", parsed["bundle_size"])
		}
	})
	t.Run("refuses result over bundle bound", func(t *testing.T) {
		guest, workdir, _ := helperSupportedLocalProofRulesCapturedFixture(t)
		oversized := int64((16 << 20) + 1)
		if err := os.Truncate(filepath.Join(workdir, "result.tar.gz"), oversized); err != nil {
			t.Fatal(err)
		}
		rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["result_bytes"] = oversized })
		stdout, stderr, err := helperSupportedLocalProofRulesRunCaptured(t, guest, "")
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
	t.Run("refuses padded result one byte over bundle bound", func(t *testing.T) {
		guest := proofPhysicalTempDir(t)
		bundle := helperSupportedLocalProofRulesPadGzip(t, proofResultFixture(t, ""), (16<<20)+1)
		writeCapturedProofResultFixture(t, guest, bundle)
		stdout, stderr, err := helperSupportedLocalProofRulesRunCaptured(t, guest, "")
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(guest, helperSupportedLocalProofRulesCapturedResultName)); statErr == nil {
			t.Fatal("over-bound padded result left output")
		}
	})
	t.Run("accepts summary at exact raw bound", func(t *testing.T) {
		guest, workdir, _ := helperSupportedLocalProofRulesCapturedFixture(t)
		summary := proofExecutionLoopSummary(t, workdir, "run-fedcba9876543210", proofResultFixture(t, ""))
		padded := append(append([]byte{}, bytes.TrimRight(summary, "\n")...),
			bytes.Repeat([]byte(" "), (4<<20)-len(bytes.TrimRight(summary, "\n")))...)
		helperSupportedLocalProofRulesWriteBothSummaries(t, guest, workdir, padded)
		stdout, stderr, err := helperSupportedLocalProofRulesRunCaptured(t, guest, "")
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
	t.Run("refuses summary over raw bound", func(t *testing.T) {
		guest, workdir, _ := helperSupportedLocalProofRulesCapturedFixture(t)
		summary := proofExecutionLoopSummary(t, workdir, "run-fedcba9876543210", proofResultFixture(t, ""))
		body := bytes.TrimRight(summary, "\n")
		padded := append(append([]byte{}, body...), bytes.Repeat([]byte(" "), (4<<20)+1-len(body))...)
		helperSupportedLocalProofRulesWriteBothSummaries(t, guest, workdir, padded)
		stdout, stderr, err := helperSupportedLocalProofRulesRunCaptured(t, guest, "")
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
	t.Run("refuses wrong output path", func(t *testing.T) {
		guest, _, _ := helperSupportedLocalProofRulesCapturedFixture(t)
		wrong := filepath.Join(guest, "wrong-result-evidence.json")
		stdout, stderr, err := helperSupportedLocalProofRulesRunCaptured(t, guest, wrong)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		for _, path := range []string{wrong, filepath.Join(guest, helperSupportedLocalProofRulesCapturedResultName)} {
			if _, statErr := os.Lstat(path); statErr == nil {
				t.Fatalf("wrong output path left file: %s", path)
			}
		}
	})
	t.Run("refuses symlinked proof root with alias workdir paths", func(t *testing.T) {
		guest, workdir, _ := helperSupportedLocalProofRulesCapturedFixture(t)
		aliasParent := t.TempDir()
		alias := filepath.Join(aliasParent, "proof-alias")
		if err := os.Symlink(guest, alias); err != nil {
			t.Fatal(err)
		}
		aliasWorkdir := filepath.Join(alias, "workdirs", "normal")
		rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) {
			v["workdir"] = aliasWorkdir
			v["result_path"] = filepath.Join(aliasWorkdir, "result.tar.gz")
		})
		stdout, stderr, err := helperSupportedLocalProofRulesRunCaptured(t, alias, filepath.Join(alias, helperSupportedLocalProofRulesCapturedResultName))
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(guest, helperSupportedLocalProofRulesCapturedResultName)); statErr == nil {
			t.Fatal("symlinked proof root left result evidence")
		}
	})
	t.Run("refuses unclean proof root path", func(t *testing.T) {
		guest, _, _ := helperSupportedLocalProofRulesCapturedFixture(t)
		unclean := guest + "/."
		output := unclean + "/" + helperSupportedLocalProofRulesCapturedResultName
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil, nil, "captured-result", unclean, output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(guest, helperSupportedLocalProofRulesCapturedResultName)); statErr == nil {
			t.Fatal("unclean proof root left result evidence")
		}
	})
	t.Run("refuses existing result evidence without replacing it", func(t *testing.T) {
		guest, _, _ := helperSupportedLocalProofRulesCapturedFixture(t)
		outputPath := filepath.Join(guest, helperSupportedLocalProofRulesCapturedResultName)
		old := []byte("old result evidence\n")
		if err := os.WriteFile(outputPath, old, 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := helperSupportedLocalProofRulesRunCaptured(t, guest, "")
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		after, readErr := os.ReadFile(outputPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Equal(after, old) {
			t.Fatalf("existing result evidence changed: got=%q want=%q", after, old)
		}
	})
}

func TestSupportedLocalProofRulesCapturedResultSummaryAndLineage(t *testing.T) {
	runWithMutation := func(t *testing.T, mutate func(*testing.T, string, string)) {
		t.Helper()
		guest, workdir, _ := helperSupportedLocalProofRulesCapturedFixture(t)
		mutate(t, guest, workdir)
		stdout, stderr, err := helperSupportedLocalProofRulesRunCaptured(t, guest, "")
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(guest, helperSupportedLocalProofRulesCapturedResultName)); statErr == nil {
			t.Fatal("refused captured result left output")
		}
	}
	for _, test := range []struct {
		name   string
		mutate func(*testing.T, string, string)
	}{
		{"refuses ok false", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["ok"] = false })
		}},
		{"refuses ok integer one", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["ok"] = 1 })
		}},
		{"refuses terminal false", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["terminal"] = false })
		}},
		{"refuses terminal integer one", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["terminal"] = 1 })
		}},
		{"refuses exit code nonzero", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["exit_code"] = 1 })
		}},
		{"refuses boolean false exit code", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["exit_code"] = false })
		}},
		{"refuses float exit code", func(t *testing.T, guest, workdir string) {
			path := filepath.Join(guest, "control-plane-normal-shell-summary.json")
			base, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			floatCode := bytes.Replace(base, []byte(`"exit_code":0`), []byte(`"exit_code":0.0`), 1)
			helperSupportedLocalProofRulesWriteBothSummaries(t, guest, workdir, floatCode)
		}},
		{"refuses string exit code", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["exit_code"] = "0" })
		}},
		{"refuses missing exit code", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { delete(v, "exit_code") })
		}},
		{"refuses result unavailable", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["result_available"] = false })
		}},
		{"refuses result available integer one", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["result_available"] = 1 })
		}},
		{"refuses zero result bytes", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["result_bytes"] = 0 })
		}},
		{"refuses zero result bytes with empty archive", func(t *testing.T, guest, workdir string) {
			if err := os.Truncate(filepath.Join(workdir, "result.tar.gz"), 0); err != nil {
				t.Fatal(err)
			}
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["result_bytes"] = 0 })
		}},
		{"refuses summary size one more than result", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) {
				v["result_bytes"] = int(v["result_bytes"].(float64)) + 1
			})
		}},
		{"refuses summary size one less than result", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) {
				v["result_bytes"] = int(v["result_bytes"].(float64)) - 1
			})
		}},
		{"refuses negative result bytes", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["result_bytes"] = -1 })
		}},
		{"refuses float result bytes", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["result_bytes"] = 1.5 })
		}},
		{"refuses boolean result bytes", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["result_bytes"] = true })
		}},
		{"refuses missing run id", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { delete(v, "run_id") })
		}},
		{"refuses non-string run id", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["run_id"] = 7 })
		}},
		{"refuses duplicate JSON key", func(t *testing.T, guest, workdir string) {
			path := filepath.Join(guest, "control-plane-normal-shell-summary.json")
			base, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			duplicate := bytes.Replace(base, []byte(`"ok":true`), []byte(`"ok":true,"ok":true`), 1)
			helperSupportedLocalProofRulesWriteBothSummaries(t, guest, workdir, duplicate)
		}},
		{"refuses nonstandard NaN constant", func(t *testing.T, guest, workdir string) {
			path := filepath.Join(guest, "control-plane-normal-shell-summary.json")
			base, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			nonstandard := bytes.Replace(base, []byte(`"ok":true`), []byte(`"extra":NaN,"ok":true`), 1)
			helperSupportedLocalProofRulesWriteBothSummaries(t, guest, workdir, nonstandard)
		}},
		{"refuses nonstandard Infinity constant", func(t *testing.T, guest, workdir string) {
			path := filepath.Join(guest, "control-plane-normal-shell-summary.json")
			base, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			nonstandard := bytes.Replace(base, []byte(`"ok":true`), []byte(`"extra":Infinity,"ok":true`), 1)
			helperSupportedLocalProofRulesWriteBothSummaries(t, guest, workdir, nonstandard)
		}},
		{"refuses non-object summary JSON", func(t *testing.T, guest, workdir string) {
			helperSupportedLocalProofRulesWriteBothSummaries(t, guest, workdir, []byte(`[]`))
		}},
		{"refuses summary bytes differing from workdir", func(t *testing.T, guest, workdir string) {
			path := filepath.Join(workdir, "summary.json")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(data, ' '), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"refuses extra lineage field", func(t *testing.T, guest, workdir string) {
			rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
				v["Attributes"] = proofSecretCanary
			})
		}},
		{"refuses wrong lineage schema", func(t *testing.T, guest, workdir string) {
			rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
				v["schema"] = "supported-local-nomad-execution-safe-v2"
			})
		}},
		{"refuses lineage run id mismatch alone", func(t *testing.T, guest, workdir string) {
			rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
				v["run_id"] = "run-0123456789abcdef"
			})
		}},
		{"refuses lineage job id mismatch", func(t *testing.T, guest, workdir string) {
			rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
				v["job_id"] = "exec-run-0123456789abcdef"
			})
		}},
		{"refuses short allocation id", func(t *testing.T, guest, workdir string) {
			rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
				v["allocation_id"] = "0123456-7654-3210-fedc-ba9876543210"
			})
		}},
		{"refuses uppercase allocation id", func(t *testing.T, guest, workdir string) {
			rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
				v["allocation_id"] = "FEDCBA98-7654-3210-FEDC-BA9876543210"
			})
		}},
		{"refuses non-string allocation id", func(t *testing.T, guest, workdir string) {
			rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
				v["allocation_id"] = 7
			})
		}},
		{"refuses job not observed", func(t *testing.T, guest, workdir string) {
			rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
				v["job_observed"] = false
			})
		}},
		{"refuses job observed integer one", func(t *testing.T, guest, workdir string) {
			rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
				v["job_observed"] = 1
			})
		}},
		{"refuses allocation not observed", func(t *testing.T, guest, workdir string) {
			rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
				v["allocation_observed"] = false
			})
		}},
		{"refuses allocation observed integer one", func(t *testing.T, guest, workdir string) {
			rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
				v["allocation_observed"] = 1
			})
		}},
		{"refuses duplicate lineage key", func(t *testing.T, guest, workdir string) {
			path := filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json")
			base, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			duplicate := bytes.Replace(base, []byte(`"schema"`), []byte(`"schema":"supported-local-nomad-execution-safe-v1","schema"`), 1)
			if err := os.WriteFile(path, duplicate, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"refuses non-object lineage JSON", func(t *testing.T, guest, workdir string) {
			path := filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json")
			if err := os.WriteFile(path, []byte(`[]`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"refuses relative workdir", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) {
				v["workdir"] = "workdirs/normal"
				v["result_path"] = "workdirs/normal/result.tar.gz"
			})
		}},
		{"refuses wrong result path name", func(t *testing.T, guest, workdir string) {
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) {
				v["result_path"] = filepath.Join(workdir, "other.tar.gz")
			})
		}},
		{"refuses workdir outside direct child with matching basename", func(t *testing.T, guest, workdir string) {
			outside := filepath.Join(filepath.Dir(guest), "outside", "normal")
			rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) {
				v["workdir"] = outside
				v["result_path"] = filepath.Join(outside, "result.tar.gz")
			})
		}},
		{"refuses missing selected workdir", func(t *testing.T, guest, workdir string) {
			if err := os.RemoveAll(workdir); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			runWithMutation(t, test.mutate)
		})
	}
	t.Run("refuses uppercase run id even with matching lineage", func(t *testing.T) {
		guest, workdir, _ := helperSupportedLocalProofRulesCapturedFixture(t)
		invalidRun := "run-0123456789ABCDEF"
		rewriteBothProofSummaries(t, guest, workdir, func(v map[string]any) { v["run_id"] = invalidRun })
		rewriteProofJSON(t, filepath.Join(guest, "control-plane-normal-shell-nomad-execution-safe.json"), func(v map[string]any) {
			v["run_id"] = invalidRun
			v["job_id"] = "exec-" + invalidRun
		})
		stdout, stderr, err := helperSupportedLocalProofRulesRunCaptured(t, guest, "")
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
	})
}

func TestSupportedLocalProofRulesSourceSnapshotArchiveBound(t *testing.T) {
	t.Run("accepts compressible source within total bound", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, map[string]string{}, nil)
		path := filepath.Join(repo, "es", "zeros.py")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(16 << 20); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, runErr := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, runErr)
	})
	t.Run("refuses incompressible snapshot over archive bound", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, map[string]string{}, nil)
		block := make([]byte, 1<<20)
		var state uint64 = 0x9e3779b97f4a7c15
		for index := range block {
			state ^= state << 13
			state ^= state >> 7
			state ^= state << 17
			block[index] = byte(state >> 17)
		}
		for _, name := range []string{"es/aa.py", "es/ab.py", "es/ac.py", "es/ad.py"} {
			path := filepath.Join(repo, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			for count := 0; count < 16; count++ {
				written, writeErr := file.Write(block)
				if writeErr != nil || written != len(block) {
					file.Close()
					t.Fatalf("write random block: written=%d err=%v", written, writeErr)
				}
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
		}
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_source_snapshot.py", nil, nil, "snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(evidence, "source-manifest.json")); statErr == nil {
			t.Fatal("refused archive size bound wrote source manifest")
		}
	})
}

func helperSupportedLocalProofRulesRawTar(t *testing.T, entries []proofTarEntry, trailing []byte) []byte {
	t.Helper()
	var output bytes.Buffer
	for _, entry := range entries {
		kind := entry.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		body := entry.body
		if kind != tar.TypeReg && kind != '7' {
			body = nil
		}
		header := make([]byte, 512)
		if len(entry.name) > 99 {
			t.Fatalf("raw tar test name too long: %s", entry.name)
		}
		copy(header[0:], entry.name)
		copy(header[100:], fmt.Sprintf("%07o\x00", 0o600))
		copy(header[108:], fmt.Sprintf("%07o\x00", 0))
		copy(header[116:], fmt.Sprintf("%07o\x00", 0))
		copy(header[124:], fmt.Sprintf("%011o\x00", len(body)))
		copy(header[136:], fmt.Sprintf("%011o\x00", 0))
		for index := 148; index < 156; index++ {
			header[index] = ' '
		}
		header[156] = byte(kind)
		copy(header[157:], entry.link)
		copy(header[257:], "ustar\x00")
		copy(header[263:], "00")
		sum := 0
		for _, value := range header {
			sum += int(value)
		}
		copy(header[148:], fmt.Sprintf("%06o\x00 ", sum))
		output.Write(header)
		if len(body) > 0 {
			output.Write(body)
			padding := (512 - (len(body) % 512)) % 512
			if padding > 0 {
				output.Write(make([]byte, padding))
			}
		}
	}
	output.Write(make([]byte, 1024))
	output.Write(trailing)
	return output.Bytes()
}

func helperSupportedLocalProofRulesGzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := gzip.NewWriter(&output)
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func helperSupportedLocalProofRulesResultMembers(t *testing.T, result []byte) map[string][]byte {
	t.Helper()
	reader, err := gzip.NewReader(bytes.NewReader(result))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	archive := tar.NewReader(reader)
	members := map[string][]byte{}
	for {
		header, nextErr := archive.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			t.Fatal(nextErr)
		}
		body, readErr := io.ReadAll(archive)
		if readErr != nil {
			t.Fatal(readErr)
		}
		members[header.Name] = body
	}
	return members
}

func helperSupportedLocalProofRulesBuildResult(t *testing.T, members map[string][]byte, kinds map[string]byte) []byte {
	t.Helper()
	names := make([]string, 0, len(members))
	for name := range members {
		names = append(names, name)
	}
	sort.Strings(names)
	entries := make([]proofTarEntry, 0, len(names))
	for _, name := range names {
		kind := kinds[name]
		if kind == 0 {
			kind = tar.TypeReg
		}
		entries = append(entries, proofTarEntry{name: name, body: members[name], kind: kind})
	}
	return helperSupportedLocalProofRulesGzipBytes(t, helperSupportedLocalProofRulesRawTar(t, entries, nil))
}

func helperSupportedLocalProofRulesWorkspaceMembers(t *testing.T, result []byte) []proofTarEntry {
	t.Helper()
	workspace := helperSupportedLocalProofRulesResultMembers(t, result)["workspace.tar.gz"]
	reader, err := gzip.NewReader(bytes.NewReader(workspace))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	archive := tar.NewReader(reader)
	var entries []proofTarEntry
	for {
		header, nextErr := archive.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			t.Fatal(nextErr)
		}
		body, readErr := io.ReadAll(archive)
		if readErr != nil {
			t.Fatal(readErr)
		}
		kind := byte(0)
		if header.Typeflag == tar.TypeDir {
			kind = tar.TypeDir
		}
		entries = append(entries, proofTarEntry{name: header.Name, body: body, kind: kind})
	}
	return entries
}

func helperSupportedLocalProofRulesResultWithWorkspace(t *testing.T, result, workspace []byte) []byte {
	t.Helper()
	members := helperSupportedLocalProofRulesResultMembers(t, result)
	members["workspace.tar.gz"] = workspace
	return helperSupportedLocalProofRulesBuildResult(t, members, nil)
}

func TestSupportedLocalProofRulesResultArchiveShape(t *testing.T) {
	base := proofResultFixture(t, "")
	run := func(t *testing.T, bundle []byte, refused bool) {
		t.Helper()
		root := t.TempDir()
		input := filepath.Join(root, "result.tar.gz")
		output := filepath.Join(root, "control-plane-normal-shell-result-evidence.json")
		if err := os.WriteFile(input, bundle, 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runSupportedLocalProofRulesPython(t, "supported_local_proof_projection.py", nil, nil, "result", input, output)
		if refused {
			requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
			if _, statErr := os.Lstat(output); statErr == nil {
				t.Fatal("refused result archive left output")
			}
			return
		}
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_projection.py", stdout, stderr, err)
		data, readErr := os.ReadFile(output)
		if readErr != nil {
			t.Fatal(readErr)
		}
		helperSupportedLocalProofRulesRequireCanonicalJSON(t, data)
		var parsed map[string]any
		if err := json.Unmarshal(data, &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed["bundle_size"] != float64(len(bundle)) {
			t.Fatalf("result bundle size mismatch: %v want %d", parsed["bundle_size"], len(bundle))
		}
	}
	t.Run("accepts baseline result", func(t *testing.T) { run(t, base, false) })
	t.Run("accepts workspace directory entry with trailing slash", func(t *testing.T) {
		entries := helperSupportedLocalProofRulesWorkspaceMembers(t, base)
		filtered := []proofTarEntry{{name: ".codex-proof/", kind: tar.TypeDir}}
		for _, entry := range entries {
			if entry.kind == tar.TypeDir {
				continue
			}
			filtered = append(filtered, entry)
		}
		workspace := helperSupportedLocalProofRulesGzipBytes(t, helperSupportedLocalProofRulesRawTar(t, filtered, nil))
		run(t, helperSupportedLocalProofRulesResultWithWorkspace(t, base, workspace), false)
	})
	t.Run("accepts workspace member at exact size bound", func(t *testing.T) {
		workspace := helperSupportedLocalProofRulesResultMembers(t, base)["workspace.tar.gz"]
		padded := helperSupportedLocalProofRulesPadGzip(t, workspace, 8<<20)
		run(t, helperSupportedLocalProofRulesResultWithWorkspace(t, base, padded), false)
	})
	t.Run("refuses workspace member over size bound", func(t *testing.T) {
		workspace := helperSupportedLocalProofRulesResultMembers(t, base)["workspace.tar.gz"]
		padded := helperSupportedLocalProofRulesPadGzip(t, workspace, (8<<20)+1)
		run(t, helperSupportedLocalProofRulesResultWithWorkspace(t, base, padded), true)
	})
	t.Run("refuses allowed directory entry represented as regular file", func(t *testing.T) {
		entries := helperSupportedLocalProofRulesWorkspaceMembers(t, base)
		filtered := make([]proofTarEntry, 0, len(entries))
		for _, entry := range entries {
			if entry.kind == tar.TypeDir {
				filtered = append(filtered, proofTarEntry{name: ".codex-proof", body: nil})
				continue
			}
			filtered = append(filtered, entry)
		}
		workspace := helperSupportedLocalProofRulesGzipBytes(t, helperSupportedLocalProofRulesRawTar(t, filtered, nil))
		run(t, helperSupportedLocalProofRulesResultWithWorkspace(t, base, workspace), true)
	})
	t.Run("refuses nonzero bytes after workspace tar end", func(t *testing.T) {
		workspace := helperSupportedLocalProofRulesResultMembers(t, base)["workspace.tar.gz"]
		reader, err := gzip.NewReader(bytes.NewReader(workspace))
		if err != nil {
			t.Fatal(err)
		}
		raw, readErr := io.ReadAll(reader)
		reader.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		workspace = helperSupportedLocalProofRulesGzipBytes(t, append(raw, 'X'))
		run(t, helperSupportedLocalProofRulesResultWithWorkspace(t, base, workspace), true)
	})
	t.Run("refuses workspace missing explicit directory entry", func(t *testing.T) {
		entries := helperSupportedLocalProofRulesWorkspaceMembers(t, base)
		filtered := make([]proofTarEntry, 0, len(entries))
		for _, entry := range entries {
			if entry.kind == tar.TypeDir {
				continue
			}
			filtered = append(filtered, entry)
		}
		workspace := helperSupportedLocalProofRulesGzipBytes(t, helperSupportedLocalProofRulesRawTar(t, filtered, nil))
		run(t, helperSupportedLocalProofRulesResultWithWorkspace(t, base, workspace), true)
	})
	t.Run("refuses contiguous regular member type", func(t *testing.T) {
		members := helperSupportedLocalProofRulesResultMembers(t, base)
		kinds := map[string]byte{"codex-stderr.txt": '7'}
		run(t, helperSupportedLocalProofRulesBuildResult(t, members, kinds), true)
	})
	t.Run("refuses truncated outer gzip trailer", func(t *testing.T) {
		run(t, base[:len(base)-8], true)
	})
	t.Run("refuses second gzip member after result", func(t *testing.T) {
		second := helperSupportedLocalProofRulesGzipBytes(t, []byte("second member"))
		run(t, append(append([]byte{}, base...), second...), true)
	})
	t.Run("refuses single byte after result gzip", func(t *testing.T) {
		run(t, append(append([]byte{}, base...), 'X'), true)
	})
}

func helperSupportedLocalProofRulesPythonLiteral(t *testing.T, value string) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func helperSupportedLocalProofRulesRunStandIn(t *testing.T, helper, prefix string, input []byte, args ...string) ([]byte, []byte, error) {
	t.Helper()
	script := helperSupportedLocalProofRulesPythonLiteral(t, proofBoundaryHelper(t, helper))
	wrapper := prefix + "\nscript = " + script +
		"\nsys.argv = [script] + sys.argv[1:]\nimport runpy\nrunpy.run_path(script, run_name=\"__main__\")\n"
	root := t.TempDir()
	wrapperPath := filepath.Join(root, "stand_in.py")
	if err := os.WriteFile(wrapperPath, []byte(wrapper), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("python3", append([]string{"-I", wrapperPath}, args...)...)
	command.Dir = executionPlatformRepoRoot(t)
	command.Stdin = bytes.NewReader(input)
	command.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func helperSupportedLocalProofRulesRunFstatStandIn(
	t *testing.T, helper, targetOpen string, callNumber int, requireCreate bool,
	input []byte, args ...string,
) ([]byte, []byte, error) {
	t.Helper()
	pythonBool := "False"
	if requireCreate {
		pythonBool = "True"
	}
	prefix := fmt.Sprintf(`import os, sys
target_open = %s
call_number = %d
require_create = %s
real_open = os.open
real_fstat = os.fstat
real_close = os.close
tagged = set()
calls = {}
def stand_in_open(*args, **kwargs):
    fd = real_open(*args, **kwargs)
    if args:
        try:
            name = os.fspath(args[0])
        except TypeError:
            name = None
        if name == target_open:
            is_create = len(args) > 1 and (args[1] & os.O_CREAT) != 0
            if is_create == require_create:
                tagged.add(fd)
    return fd
def stand_in_close(fd):
    try:
        return real_close(fd)
    finally:
        tagged.discard(fd)
        calls.pop(fd, None)
def stand_in_fstat(fd):
    result = real_fstat(fd)
    if fd in tagged:
        calls[fd] = calls.get(fd, 0) + 1
        if calls[fd] == call_number:
            values = list(tuple(result))
            values[1] = values[1] + 1
            return os.stat_result(tuple(values))
    return result
os.open = stand_in_open
os.fstat = stand_in_fstat
os.close = stand_in_close`,
		helperSupportedLocalProofRulesPythonLiteral(t, targetOpen), callNumber, pythonBool)
	return helperSupportedLocalProofRulesRunStandIn(t, helper, prefix, input, args...)
}

func helperSupportedLocalProofRulesRunLstatStandIn(
	t *testing.T, helper, targetPath string, callNumber int, input []byte, args ...string,
) ([]byte, []byte, error) {
	t.Helper()
	prefix := fmt.Sprintf(`import os, sys
target_path = %s
call_number = %d
real_lstat = os.lstat
lstat_calls = [0]
def stand_in_lstat(path, *args, **kwargs):
    result = real_lstat(path, *args, **kwargs)
    try:
        name = os.fspath(path)
    except TypeError:
        name = None
    if name == target_path:
        lstat_calls[0] = lstat_calls[0] + 1
        if lstat_calls[0] == call_number:
            values = list(tuple(result))
            values[1] = values[1] + 1
            return os.stat_result(tuple(values))
    return result
os.lstat = stand_in_lstat`,
		helperSupportedLocalProofRulesPythonLiteral(t, targetPath), callNumber)
	return helperSupportedLocalProofRulesRunStandIn(t, helper, prefix, input, args...)
}

func helperSupportedLocalProofRulesRunListdirStandIn(t *testing.T, helper, targetDir string, input []byte, args ...string) ([]byte, []byte, error) {
	t.Helper()
	prefix := fmt.Sprintf(`import os, sys
target_dir = %s
real_open = os.open
real_listdir = os.listdir
tagged = set()
calls = {}
def stand_in_open(*args, **kwargs):
    fd = real_open(*args, **kwargs)
    if args:
        try:
            name = os.fspath(args[0])
        except TypeError:
            name = None
        if name == target_dir:
            tagged.add(fd)
    return fd
def stand_in_listdir(*args, **kwargs):
    result = real_listdir(*args, **kwargs)
    if args and isinstance(args[0], int) and args[0] in tagged:
        calls[args[0]] = calls.get(args[0], 0) + 1
        if calls[args[0]] == 2:
            return list(result) + ["stand-in-extra"]
    return result
os.open = stand_in_open
os.listdir = stand_in_listdir`,
		helperSupportedLocalProofRulesPythonLiteral(t, targetDir))
	return helperSupportedLocalProofRulesRunStandIn(t, helper, prefix, input, args...)
}

func helperSupportedLocalProofRulesRunPadArchiveStandIn(t *testing.T, helper string, target int, input []byte, args ...string) ([]byte, []byte, error) {
	t.Helper()
	prefix := fmt.Sprintf(`import io, sys
pad_target = %d
class PaddedBytesIO(io.BytesIO):
    def getvalue(self):
        data = super().getvalue()
        if len(data) > 0 and len(data) < pad_target:
            return data + b"\x00" * (pad_target - len(data))
        return data
io.BytesIO = PaddedBytesIO`, target)
	return helperSupportedLocalProofRulesRunStandIn(t, helper, prefix, input, args...)
}

func TestSupportedLocalProofRulesChangedInputStandIns(t *testing.T) {
	t.Run("projection input opened identity changed", func(t *testing.T) {
		root := t.TempDir()
		inputPath := filepath.Join(root, "input.json")
		if err := os.WriteFile(inputPath, []byte(`{"config":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(root, "nomad-agent-safe.json")
		stdout, stderr, err := helperSupportedLocalProofRulesRunFstatStandIn(
			t, "supported_local_proof_projection.py", inputPath, 1, false, nil,
			"host-agent", inputPath, output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if _, statErr := os.Lstat(output); statErr == nil {
			t.Fatal("changed input opening left output")
		}
	})
	t.Run("projection input final identity changed", func(t *testing.T) {
		root := t.TempDir()
		inputPath := filepath.Join(root, "input.json")
		if err := os.WriteFile(inputPath, []byte(`{"config":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(root, "nomad-agent-safe.json")
		stdout, stderr, err := helperSupportedLocalProofRulesRunFstatStandIn(
			t, "supported_local_proof_projection.py", inputPath, 2, false, nil,
			"host-agent", inputPath, output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if _, statErr := os.Lstat(output); statErr == nil {
			t.Fatal("changed input after read left output")
		}
	})
	t.Run("projection bound file opened identity changed", func(t *testing.T) {
		guest, _, _ := helperSupportedLocalProofRulesCapturedFixture(t)
		output := filepath.Join(guest, helperSupportedLocalProofRulesCapturedResultName)
		stdout, stderr, err := helperSupportedLocalProofRulesRunFstatStandIn(
			t, "supported_local_proof_projection.py", "control-plane-normal-shell-summary.json",
			1, false, nil, "captured-result", guest, output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if _, statErr := os.Lstat(output); statErr == nil {
			t.Fatal("changed bound file opening left output")
		}
	})
	t.Run("projection bound file final identity changed", func(t *testing.T) {
		guest, _, _ := helperSupportedLocalProofRulesCapturedFixture(t)
		output := filepath.Join(guest, helperSupportedLocalProofRulesCapturedResultName)
		stdout, stderr, err := helperSupportedLocalProofRulesRunFstatStandIn(
			t, "supported_local_proof_projection.py", "control-plane-normal-shell-summary.json",
			2, false, nil, "captured-result", guest, output)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_projection.py", stdout, stderr, err)
		if _, statErr := os.Lstat(output); statErr == nil {
			t.Fatal("changed bound file after read left output")
		}
	})
	t.Run("host manifest evidence opened identity changed", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		stdout, stderr, err := helperSupportedLocalProofRulesRunFstatStandIn(
			t, "supported_local_proof_host_manifest.py", "proof-metadata.json", 1, false, nil,
			"finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(root, "host-evidence-manifest.json")); statErr == nil {
			t.Fatal("changed host evidence opening left manifest")
		}
	})
	t.Run("host manifest evidence final identity changed", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		stdout, stderr, err := helperSupportedLocalProofRulesRunFstatStandIn(
			t, "supported_local_proof_host_manifest.py", "proof-metadata.json", 2, false, nil,
			"finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(root, "host-evidence-manifest.json")); statErr == nil {
			t.Fatal("changed host evidence after read left manifest")
		}
	})
	t.Run("source private directory identity changed", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, map[string]string{"main.go": "package main\n"}, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := helperSupportedLocalProofRulesRunFstatStandIn(
			t, "supported_local_proof_source_snapshot.py", scratch, 1, false, nil,
			"snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(evidence, "source-manifest.json")); statErr == nil {
			t.Fatal("changed private directory identity wrote manifest")
		}
	})
	t.Run("source scratch final identity changed", func(t *testing.T) {
		scratch, identity := helperSupportedLocalProofRulesCreateScratch(t, "proof-standin")
		stdout, stderr, err := helperSupportedLocalProofRulesRunFstatStandIn(
			t, "supported_local_proof_source_snapshot.py", scratch, 2, false, nil,
			"cleanup-scratch", scratch, identity)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		if _, statErr := os.Lstat(scratch); statErr != nil {
			t.Fatalf("changed scratch final identity removed scratch: %v", statErr)
		}
	})
	t.Run("source scratch path identity changed", func(t *testing.T) {
		scratch, identity := helperSupportedLocalProofRulesCreateScratch(t, "proof-standin")
		stdout, stderr, err := helperSupportedLocalProofRulesRunLstatStandIn(
			t, "supported_local_proof_source_snapshot.py", scratch, 2, nil,
			"cleanup-scratch", scratch, identity)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		if _, statErr := os.Lstat(scratch); statErr != nil {
			t.Fatalf("changed scratch path identity removed scratch: %v", statErr)
		}
	})
	t.Run("source file opened identity changed", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, map[string]string{"main.go": "package main\n"}, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := helperSupportedLocalProofRulesRunFstatStandIn(
			t, "supported_local_proof_source_snapshot.py", "main.go", 1, false, nil,
			"snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(evidence, "source-manifest.json")); statErr == nil {
			t.Fatal("changed source opening wrote manifest")
		}
	})
	t.Run("source file final identity changed", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, map[string]string{"main.go": "package main\n"}, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := helperSupportedLocalProofRulesRunFstatStandIn(
			t, "supported_local_proof_source_snapshot.py", "main.go", 2, false, nil,
			"snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(evidence, "source-manifest.json")); statErr == nil {
			t.Fatal("changed source after read wrote manifest")
		}
	})
	t.Run("host manifest reopened identity changed", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		stdout, stderr, err := helperSupportedLocalProofRulesRunFstatStandIn(
			t, "supported_local_proof_host_manifest.py", "host-evidence-manifest.json",
			1, true, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("host manifest directory changed during finalize", func(t *testing.T) {
		root := helperSupportedLocalProofRulesSimpleManifestRoot(t)
		stdout, stderr, err := helperSupportedLocalProofRulesRunListdirStandIn(t, "supported_local_proof_host_manifest.py", root, nil, "finalize", root)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_host_manifest.py", stdout, stderr, err)
	})
	t.Run("source snapshot archive exact bound", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, map[string]string{"main.go": "package main\n"}, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := helperSupportedLocalProofRulesRunPadArchiveStandIn(
			t, "supported_local_proof_source_snapshot.py", 64<<20, nil,
			"snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesSuccess(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		info, statErr := os.Lstat(filepath.Join(scratch, "host-repo-snapshot.tar.gz"))
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Size() != 64<<20 {
			t.Fatalf("padded snapshot archive size: got=%d want=%d", info.Size(), 64<<20)
		}
	})
	t.Run("source snapshot archive one over bound", func(t *testing.T) {
		repo := helperSupportedLocalProofRulesGitRepo(t, map[string]string{"main.go": "package main\n"}, []string{"main.go"})
		scratch, evidence := helperSupportedLocalProofRulesMakeDirs(t)
		stdout, stderr, err := helperSupportedLocalProofRulesRunPadArchiveStandIn(
			t, "supported_local_proof_source_snapshot.py", (64<<20)+1, nil,
			"snapshot", repo, scratch, evidence)
		requireSupportedLocalProofRulesRefusal(t, "supported_local_proof_source_snapshot.py", stdout, stderr, err)
		if _, statErr := os.Lstat(filepath.Join(scratch, "host-repo-snapshot.tar.gz")); statErr == nil {
			t.Fatal("over-bound snapshot archive was written")
		}
	})
}
