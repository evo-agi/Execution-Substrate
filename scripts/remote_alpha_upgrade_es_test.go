package scripts_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"execution-substrate/internal/testutil"
)

const upgradeESPython = "scripts/internal/remote_alpha_upgrade_es.py"

func runUpgradeESPython(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	// A host root of its own: restore takes the user identity helper's lock
	// under it, never the host's.
	hostRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(hostRoot, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", append([]string{"-I", repoPath(upgradeESPython), "--host-root", hostRoot}, args...)...)
	cmd.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

// preHTTPSExample is the submit example as the box's es.json has it before
// this upgrade: Nomad at its plain-HTTP loopback address, the retired runtime
// profile's config, the settings of the retired shared workload identity, and
// none of the Nomad TLS keys or workload grants current ES requires.
func preHTTPSExample(t *testing.T) map[string]any {
	t.Helper()
	doc := exampleESConfig(t)
	addRetiredRuntimeProfile(doc)
	addWorkloadIdentitySettings(doc)
	delete(doc, "admission_policy")
	nomad := doc["nomad"].(map[string]any)
	if nomad["base_url"] != "https://127.0.0.1:4646" {
		t.Fatalf("the submit example's nomad.base_url is %v; this test expects Nomad's loopback HTTPS address", nomad["base_url"])
	}
	nomad["base_url"] = "http://127.0.0.1:4646"
	for _, key := range []string{"server_name", "root_ca_file", "server_spki_sha256"} {
		delete(nomad, key)
	}
	return doc
}

// addRetiredRuntimeProfile gives an es.json the config of the runtime profile
// control-plane-normal-shell/v1, as the box's has it. Current ES has no such
// profile and refuses the file.
func addRetiredRuntimeProfile(doc map[string]any) {
	doc["execution"].(map[string]any)["runtime_profiles"] = map[string]any{"control_plane_normal_shell": map[string]any{
		"enabled": true, "image": "execution-substrate/control-plane-normal-shell:supported-local",
		"codex_cli_path": "/usr/local/bin/codex", "credential_vault_secret_path": "proof-secrets/data/codex-runtime-profile",
		"credential_vault_secret_field": "codex_token",
	}}
}

// addWorkloadIdentitySettings gives an es.json the settings of an ES that gave
// every run one shared workload identity, as the box's has them. Current ES
// gives no run an identity and refuses each of them.
func addWorkloadIdentitySettings(doc map[string]any) {
	doc["runtime_config"] = map[string]any{"workload_zone_vault_config_ref": map[string]any{"digest": "sha256:" + strings.Repeat("a", 64)}}
	doc["workload_vault_auth"] = map[string]any{"default_mode": "vault_identity_jwt"}
	doc["execution"].(map[string]any)["spire_workload_api_socket_path"] = "/run/spire/sockets/agent.sock"
}

// workloadIdentityChanges is how migrate-config reports that it took them out.
const workloadIdentityChanges = `"runtime_config (removed)", "workload_vault_auth (removed)", "execution.spire_workload_api_socket_path (removed)"`

// retiredProfileGrant is the workload grant earlier upgrades wrote beside
// rule, for the same principals on the retired runtime profile.
func retiredProfileGrant(rule map[string]any) map[string]any {
	retired := maps.Clone(rule)
	retired["id"] = strings.TrimSuffix(rule["id"].(string), "-default") + "-normal-shell"
	retired["runtime_profile"] = "control-plane-normal-shell/v1"
	return retired
}

func exampleESConfig(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(repoPath(".examples/config/es.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	// The box verifies with its own keys; the example's are known keys,
	// which ES refuses (contracts.md section 3B).
	testutil.WithFreshSigningKeys(t, doc)
	return doc
}

const upgradeTestPin = "4f3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e"

func TestRemoteAlphaUpgradeESMigratedConfigIsAcceptedByES(t *testing.T) {
	helper := buildESConfigCheck(t)
	dir := t.TempDir()
	oldPath, newPath := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json")
	writeJSONFile(t, oldPath, preHTTPSExample(t))

	refuses := exec.Command(helper, oldPath)
	refuses.Dir = dir
	if out, err := refuses.CombinedOutput(); err == nil {
		t.Fatalf("current ES accepts the plain-HTTP shape, so this test proves nothing: %s", out)
	}
	stdout, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", oldPath, "--output", newPath, "--spki-sha256", upgradeTestPin)
	if code != 0 {
		t.Fatalf("migrate-config exited %d: %s", code, stderr)
	}
	if strings.TrimSpace(stdout) != `{"changes": ["nomad.base_url", "nomad.server_name", "nomad.root_ca_file", "nomad.server_spki_sha256", "execution.runtime_profiles.control_plane_normal_shell (removed)", "admission_policy.workload_grants", `+workloadIdentityChanges+`]}` {
		t.Fatalf("migrate-config reported %q", stdout)
	}
	accepts := exec.Command(helper, newPath)
	accepts.Dir = dir
	if out, err := accepts.CombinedOutput(); err != nil {
		t.Fatalf("ES refuses the migrated config: %v %s", err, out)
	}

	data, err := os.ReadFile(newPath)
	if err != nil {
		t.Fatal(err)
	}
	// The TLS keys follow base_url, in the order the examples use.
	nomadAt := bytes.Index(data, []byte(`"nomad": {`))
	order := []string{`"base_url": "https://127.0.0.1:4646"`, `"server_name": "server.global.nomad"`,
		`"root_ca_file": "/etc/nomad.d/tls/ca.pem"`, `"server_spki_sha256": "` + upgradeTestPin + `"`, `"datacenter"`}
	last := nomadAt
	for _, want := range order {
		at := bytes.Index(data[last+1:], []byte(want))
		if nomadAt < 0 || at < 0 {
			t.Fatalf("migrated nomad block lacks %s after the previous key:\n%s", want, data)
		}
		last += 1 + at
	}
	var migrated map[string]any
	if err := json.Unmarshal(data, &migrated); err != nil {
		t.Fatal(err)
	}
	// The workload grants follow verification, as in the examples.
	_, afterVerification, _ := bytes.Cut(data, []byte("\n  \"verification\": {"))
	if _, next, _ := bytes.Cut(afterVerification, []byte("\n  \"")); !bytes.HasPrefix(next, []byte("admission_policy\": {")) {
		t.Fatalf("migrated es.json does not carry admission_policy right after verification:\n%s", data)
	}
	// Nothing else changed.
	nomad := migrated["nomad"].(map[string]any)
	nomad["base_url"] = "http://127.0.0.1:4646"
	for _, key := range []string{"server_name", "root_ca_file", "server_spki_sha256"} {
		delete(nomad, key)
	}
	delete(migrated, "admission_policy")
	if _, kept := migrated["execution"].(map[string]any)["runtime_profiles"]; kept {
		t.Fatal("the migrated es.json still has execution.runtime_profiles")
	}
	addRetiredRuntimeProfile(migrated)
	addWorkloadIdentitySettings(migrated)
	want, _ := json.Marshal(preHTTPSExample(t))
	got, _ := json.Marshal(migrated)
	if !bytes.Equal(want, got) {
		t.Fatalf("migrate-config changed more than Nomad's address and TLS keys, the retired runtime profile, the workload identity settings and the workload grants:\nwant %s\ngot  %s", want, got)
	}
	if st, err := os.Stat(newPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("migrated file mode: %v %v", st.Mode(), err)
	}

	// A rerun on the migrated file changes nothing; another pin refuses.
	stdout, stderr, code = runUpgradeESPython(t, "migrate-config", "--input", newPath, "--spki-sha256", upgradeTestPin)
	if code != 0 || strings.TrimSpace(stdout) != `{"changes": []}` {
		t.Fatalf("rerun: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	_, stderr, code = runUpgradeESPython(t, "migrate-config", "--input", newPath, "--spki-sha256", strings.Repeat("a", 64))
	if code != 1 || !strings.Contains(stderr, "already has Nomad TLS settings with other values") {
		t.Fatalf("rerun with another pin: exit %d, stderr %q", code, stderr)
	}
}

// Current ES admits a run that requests the network only with a workload
// grant, and no setting turns grants off, so migrate-config writes today's
// grants: one exact grant per allowlist entry, sealed with the provenance
// key. They are the grants the example carries for its own allowlist, and the
// rules scripts/72_supported_local_setup.sh writes.
func TestRemoteAlphaUpgradeESWritesTodaysWorkloadGrants(t *testing.T) {
	for _, prefixes := range [][]any{{"operator/local"}, {"operator/local", "service/release-bot"}} {
		dir := t.TempDir()
		oldPath, newPath := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json")
		old := preHTTPSExample(t)
		old["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": prefixes}
		writeJSONFile(t, oldPath, old)
		if _, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", oldPath, "--output", newPath, "--spki-sha256", upgradeTestPin); code != 0 {
			t.Fatalf("%v: migrate-config exited %d: %s", prefixes, code, stderr)
		}
		data, err := os.ReadFile(newPath)
		if err != nil {
			t.Fatal(err)
		}
		var migrated map[string]any
		if err := json.Unmarshal(data, &migrated); err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(exampleWorkloadGrantsFor(t, prefixes...))
		got, _ := json.Marshal(migrated["admission_policy"])
		if !bytes.Equal(want, got) {
			t.Errorf("%v: migrate-config wrote grants\n%s\nwant the example's\n%s", prefixes, got, want)
		}
	}

	// The setup builds its rules the same way from the same allowlist.
	setup, err := os.ReadFile(repoPath("scripts/72_supported_local_setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	upgrade, err := os.ReadFile(repoPath(upgradeESPython))
	if err != nil {
		t.Fatal(err)
	}
	for _, shared := range []string{
		`"id": f"{prefix.replace('/', '-')}-default",`,
		`"publisher_principal": f"spiffe://execution.internal/{prefix}",`,
		`"caller_principal": f"spiffe://execution.internal/{prefix}",`,
		`"artifact_type": "static-script",`,
		`"runtime_profile": "static-script/default",`,
		`"egress_lanes": [{"name": `,
		`"reaches_workload_vault": True}],`,
	} {
		if !bytes.Contains(setup, []byte(shared)) || !bytes.Contains(upgrade, []byte(shared)) {
			t.Errorf("the setup and the upgrade do not both build grants with %s", shared)
		}
	}
	for _, want := range []string{
		"for prefix in allowed_callers\n",
		`"admission_policy": {"workload_grants": workload_grants},`,
	} {
		if strings.Count(string(setup), want) < 1 {
			t.Errorf("the setup lacks %q", want)
		}
	}
	if strings.Count(string(setup), `"authorization": {"allowed_spiffe_path_prefixes": allowed_callers},`) != 2 {
		t.Error("the setup's AGS and ES allowlists are no longer the list its grants are built from")
	}

	// An admission_policy the upgrade did not write is refused, and so is a
	// present null one, which ES reads as no grants (red-team 11, OBS-1).
	for name, policy := range map[string]any{"other grants": map[string]any{"workload_grants": map[string]any{}}, "null": nil} {
		doc := preHTTPSExample(t)
		doc["admission_policy"] = policy
		in := filepath.Join(t.TempDir(), "other-grants.json")
		writeJSONFile(t, in, doc)
		if _, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", in, "--spki-sha256", upgradeTestPin); code != 1 ||
			!strings.Contains(stderr, "already has an admission_policy other than the workload grants this upgrade writes") {
			t.Fatalf("%s: exit %d, stderr %q", name, code, stderr)
		}
	}

	// A user caller gets no grant from the upgrade: the owner writes a rule
	// naming a user when a user should have the network (RT73-4).
	doc := preHTTPSExample(t)
	doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator/local", "user/claude", "User/other"}}
	dir := t.TempDir()
	in, out := filepath.Join(dir, "users.json"), filepath.Join(dir, "users-migrated.json")
	writeJSONFile(t, in, doc)
	if _, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", in, "--output", out, "--spki-sha256", upgradeTestPin); code != 0 {
		t.Fatalf("allowlist with users: exit %d, stderr %q", code, stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var migrated struct {
		AdmissionPolicy struct {
			WorkloadGrants struct {
				Rules []struct {
					Publisher string `json:"publisher_principal"`
					Caller    string `json:"caller_principal"`
				} `json:"rules"`
			} `json:"workload_grants"`
		} `json:"admission_policy"`
	}
	if err := json.Unmarshal(data, &migrated); err != nil {
		t.Fatal(err)
	}
	var principals []string
	for _, rule := range migrated.AdmissionPolicy.WorkloadGrants.Rules {
		principals = append(principals, rule.Publisher+" "+rule.Caller)
	}
	want := []string{"spiffe://execution.internal/operator/local spiffe://execution.internal/operator/local"}
	if strings.Join(principals, "\n") != strings.Join(want, "\n") {
		t.Fatalf("grants for an allowlist with users:\n%s\nwant\n%s", strings.Join(principals, "\n"), strings.Join(want, "\n"))
	}
}

// exampleWorkloadGrantsFor is the example es.json's admission_policy with its
// one rule written for each of prefixes.
func exampleWorkloadGrantsFor(t *testing.T, prefixes ...any) map[string]any {
	t.Helper()
	policy := exampleESConfig(t)["admission_policy"].(map[string]any)
	grants := policy["workload_grants"].(map[string]any)
	example := grants["rules"].([]any)
	if len(example) != 1 {
		t.Fatalf("the example es.json has %d workload grant rules, want the operator's one", len(example))
	}
	var rules []any
	for _, prefix := range prefixes {
		rule := maps.Clone(example[0].(map[string]any))
		rule["id"] = strings.ReplaceAll(prefix.(string), "/", "-") + "-default"
		rule["publisher_principal"] = "spiffe://execution.internal/" + prefix.(string)
		rule["caller_principal"] = rule["publisher_principal"]
		rules = append(rules, rule)
	}
	grants["rules"] = rules
	return policy
}

// An es.json that an earlier upgrade already moved to HTTPS still has the
// retired runtime profile's config and a grant for it beside each default
// one. Current ES refuses it; migrate-config takes exactly those out, and ES
// accepts the result.
func TestRemoteAlphaUpgradeESMigrateConfigDropsTheRetiredRuntimeProfile(t *testing.T) {
	helper := buildESConfigCheck(t)
	after := exampleESConfig(t)
	after["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator/local", "service/release-bot"}}
	after["admission_policy"] = exampleWorkloadGrantsFor(t, "operator/local", "service/release-bot")
	after["nomad"].(map[string]any)["server_spki_sha256"] = upgradeTestPin
	clone := func() map[string]any {
		data, err := json.Marshal(after)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	grantsOf := func(doc map[string]any) map[string]any {
		return doc["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)
	}
	addRetiredGrants := func(doc map[string]any) {
		var rules []any
		for _, rule := range grantsOf(doc)["rules"].([]any) {
			rules = append(rules, rule, retiredProfileGrant(rule.(map[string]any)))
		}
		grantsOf(doc)["rules"] = rules
	}
	const config, grants = `"execution.runtime_profiles.control_plane_normal_shell (removed)"`, `"admission_policy.workload_grants.rules (grants for the retired profile removed)"`
	for _, c := range []struct {
		name    string
		edit    func(map[string]any)
		changes string
		refusal string
	}{
		{"config and grants", func(doc map[string]any) { addRetiredRuntimeProfile(doc); addRetiredGrants(doc) }, config + ", " + grants, ""},
		{"config only", addRetiredRuntimeProfile, config, ""},
		{"grants only", addRetiredGrants, grants, ""},
		{"another grant", func(doc map[string]any) {
			addRetiredGrants(doc)
			other := maps.Clone(grantsOf(doc)["rules"].([]any)[0].(map[string]any))
			other["id"], other["artifact_type"] = "another", "static-service"
			grantsOf(doc)["rules"] = append(grantsOf(doc)["rules"].([]any), other)
		}, "", "already has an admission_policy other than the workload grants this upgrade writes"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			oldPath, newPath := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json")
			old := clone()
			c.edit(old)
			writeJSONFile(t, oldPath, old)
			refuses := exec.Command(helper, oldPath)
			refuses.Dir = dir
			if out, err := refuses.CombinedOutput(); err == nil && c.name != "another grant" && c.name != "empty config" {
				t.Fatalf("current ES accepts the config before the migration, so this row proves nothing: %s", out)
			}
			stdout, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", oldPath, "--output", newPath, "--spki-sha256", upgradeTestPin)
			if c.refusal != "" {
				if code != 1 || !strings.Contains(stderr, c.refusal) {
					t.Fatalf("exit %d, stderr %q, want a refusal with %q", code, stderr, c.refusal)
				}
				if _, err := os.Lstat(newPath); !os.IsNotExist(err) {
					t.Fatalf("a refused migration wrote its output: %v", err)
				}
				return
			}
			if code != 0 || strings.TrimSpace(stdout) != `{"changes": [`+c.changes+`]}` {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			data, err := os.ReadFile(newPath)
			if err != nil {
				t.Fatal(err)
			}
			var migrated map[string]any
			if err := json.Unmarshal(data, &migrated); err != nil {
				t.Fatal(err)
			}
			want, _ := json.Marshal(after)
			got, _ := json.Marshal(migrated)
			if !bytes.Equal(want, got) {
				t.Fatalf("migrated es.json\n%s\nwant\n%s", got, want)
			}
			accepts := exec.Command(helper, newPath)
			accepts.Dir = dir
			if out, err := accepts.CombinedOutput(); err != nil {
				t.Fatalf("ES refuses the migrated config: %v %s", err, out)
			}
		})
	}
}

// An es.json that an earlier upgrade already moved to HTTPS still has the
// settings only a run with a workload identity needs. Current ES refuses each
// of them; migrate-config takes out those the file has, and ES accepts the
// result.
func TestRemoteAlphaUpgradeESMigrateConfigDropsTheWorkloadIdentitySettings(t *testing.T) {
	helper := buildESConfigCheck(t)
	after := exampleESConfig(t)
	after["nomad"].(map[string]any)["server_spki_sha256"] = upgradeTestPin
	want, _ := json.Marshal(after)
	for name, c := range map[string]struct {
		edit    func(doc map[string]any)
		changes string
	}{
		"all the box has":          {addWorkloadIdentitySettings, workloadIdentityChanges},
		"runtime_config only":      {func(doc map[string]any) { doc["runtime_config"] = map[string]any{} }, `"runtime_config (removed)"`},
		"workload_vault_auth only": {func(doc map[string]any) { doc["workload_vault_auth"] = map[string]any{} }, `"workload_vault_auth (removed)"`},
		"runtime_identity_tmpfs_size only": {func(doc map[string]any) {
			doc["execution"].(map[string]any)["runtime_identity_tmpfs_size"] = 1 << 20
		}, `"execution.runtime_identity_tmpfs_size (removed)"`},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			oldPath, newPath := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json")
			var old map[string]any
			if err := json.Unmarshal(want, &old); err != nil {
				t.Fatal(err)
			}
			c.edit(old)
			writeJSONFile(t, oldPath, old)
			refuses := exec.Command(helper, oldPath)
			refuses.Dir = dir
			if out, err := refuses.CombinedOutput(); err == nil {
				t.Fatalf("current ES accepts the config before the migration, so this row proves nothing: %s", out)
			}
			stdout, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", oldPath, "--output", newPath, "--spki-sha256", upgradeTestPin)
			if code != 0 || strings.TrimSpace(stdout) != `{"changes": [`+c.changes+`]}` {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			var migrated map[string]any
			data, err := os.ReadFile(newPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &migrated); err != nil {
				t.Fatal(err)
			}
			if got, _ := json.Marshal(migrated); !bytes.Equal(want, got) {
				t.Fatalf("migrated es.json\n%s\nwant\n%s", got, want)
			}
			accepts := exec.Command(helper, newPath)
			accepts.Dir = dir
			if out, err := accepts.CombinedOutput(); err != nil {
				t.Fatalf("ES refuses the migrated config: %v %s", err, out)
			}
		})
	}
}

// ES's own config check judges an execution part that is no object; the
// migration leaves it and does not stop on it.
func TestRemoteAlphaUpgradeESMigrateConfigLeavesAnExecutionPartItCannotRead(t *testing.T) {
	dir := t.TempDir()
	oldPath, newPath := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json")
	for _, execution := range []any{nil, []any{}, "execution.spire_workload_api_socket_path"} {
		doc := exampleESConfig(t)
		doc["nomad"].(map[string]any)["server_spki_sha256"] = upgradeTestPin
		doc["execution"] = execution
		want, _ := json.Marshal(doc)
		writeJSONFile(t, oldPath, doc)
		if err := os.RemoveAll(newPath); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", oldPath, "--output", newPath, "--spki-sha256", upgradeTestPin)
		if code != 0 || strings.TrimSpace(stdout) != `{"changes": []}` {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q", execution, code, stdout, stderr)
		}
		var migrated map[string]any
		data, err := os.ReadFile(newPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &migrated); err != nil {
			t.Fatal(err)
		}
		if got, _ := json.Marshal(migrated); !bytes.Equal(want, got) {
			t.Fatalf("migrated es.json\n%s\nwant\n%s", got, want)
		}
	}
}

// The migration takes out the retired profile's config and leaves the config
// of any other profile as it is, for ES's own config check to judge.
func TestRemoteAlphaUpgradeESMigrateConfigKeepsAnotherProfilesConfig(t *testing.T) {
	old := preHTTPSExample(t)
	profiles := old["execution"].(map[string]any)["runtime_profiles"].(map[string]any)
	profiles["another"] = map[string]any{"enabled": true}
	dir := t.TempDir()
	oldPath, newPath := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json")
	writeJSONFile(t, oldPath, old)
	if _, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", oldPath, "--output", newPath, "--spki-sha256", upgradeTestPin); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	data, err := os.ReadFile(newPath)
	if err != nil {
		t.Fatal(err)
	}
	var migrated struct {
		Execution struct {
			RuntimeProfiles json.RawMessage `json:"runtime_profiles"`
		} `json:"execution"`
	}
	if err := json.Unmarshal(data, &migrated); err != nil {
		t.Fatal(err)
	}
	if got := string(bytes.Join(bytes.Fields(migrated.Execution.RuntimeProfiles), nil)); got != `{"another":{"enabled":true}}` {
		t.Fatalf("runtime_profiles after the migration: %s", got)
	}
}

func TestRemoteAlphaUpgradeESMigrateConfigRefusesWhatItWasNotWrittenFor(t *testing.T) {
	dir := t.TempDir()
	expectedPaths := filepath.Join(dir, "expected-paths")
	doc := preHTTPSExample(t)
	var paths []string
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch val := v.(type) {
		case map[string]any:
			for k, c := range val {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, c)
			}
		case []any:
			for _, c := range val {
				walk(prefix+"[]", c)
			}
		default:
			paths = append(paths, prefix)
		}
	}
	walk("", doc)
	if err := os.WriteFile(expectedPaths, []byte(strings.Join(paths, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(name string, edit func(map[string]any), pin string, wantCode int, wantText string) {
		t.Run(name, func(t *testing.T) {
			d := preHTTPSExample(t)
			edit(d)
			in := filepath.Join(t.TempDir(), "es.json")
			writeJSONFile(t, in, d)
			_, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", in, "--expected-paths", expectedPaths, "--spki-sha256", pin)
			if code != wantCode || !strings.Contains(stderr, wantText) {
				t.Fatalf("exit %d (want %d), stderr %q (want %q)", code, wantCode, stderr, wantText)
			}
		})
	}
	nomad := func(d map[string]any) map[string]any { return d["nomad"].(map[string]any) }
	run("expected shape", func(map[string]any) {}, upgradeTestPin, 0, "")
	run("unexpected key", func(d map[string]any) { d["http"].(map[string]any)["extra"] = 1 }, upgradeTestPin, 1, "unexpected ['http.extra']")
	run("missing key", func(d map[string]any) { delete(nomad(d), "datacenter") }, upgradeTestPin, 1, "missing ['nomad.datacenter']")
	run("no nomad", func(d map[string]any) { delete(d, "nomad") }, upgradeTestPin, 1, "no nomad.base_url")
	run("Nomad at another address", func(d map[string]any) { nomad(d)["base_url"] = "http://localhost:4646" }, upgradeTestPin, 1,
		"nomad.base_url is 'http://localhost:4646', not 'http://127.0.0.1:4646'")
	run("one TLS key already set", func(d map[string]any) { nomad(d)["server_name"] = "server.global.nomad" }, upgradeTestPin, 1,
		"already has Nomad TLS settings with other values")
	run("upper-case pin", func(map[string]any) {}, strings.ToUpper(upgradeTestPin), 1, "lowercase hex SHA-256")
	run("short pin", func(map[string]any) {}, upgradeTestPin[:63], 1, "lowercase hex SHA-256")
}

func TestRemoteAlphaUpgradeESProvisionKey(t *testing.T) {
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(base, "retained-result-auth", "es.key")
	provision := func(extra ...string) (string, string, int) {
		return runUpgradeESPython(t, append([]string{"provision-key", "--key-file", key, "--owner-uid", uid, "--owner-gid", gid}, extra...)...)
	}

	stdout, stderr, code := provision("--dry-run")
	if code != 0 || !strings.Contains(stdout, `"would create"`) {
		t.Fatalf("dry run: exit %d, %q %q", code, stdout, stderr)
	}
	if _, err := os.Lstat(filepath.Dir(key)); !os.IsNotExist(err) {
		t.Fatalf("dry run created the key directory: %v", err)
	}

	stdout, stderr, code = provision()
	if code != 0 || !strings.Contains(stdout, `"created"`) {
		t.Fatalf("create: exit %d, %q %q", code, stdout, stderr)
	}
	first, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(key)
	if err != nil {
		t.Fatal(err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	if len(first) != 32 || st.Mode().Perm() != 0o400 || !st.Mode().IsRegular() || sys.Nlink != 1 || int(sys.Uid) != os.Getuid() {
		t.Fatalf("key: %d bytes, mode %v, links %d, uid %d", len(first), st.Mode(), sys.Nlink, sys.Uid)
	}
	if bytes.Equal(first, make([]byte, 32)) {
		t.Fatal("key is all zero")
	}
	if dst, err := os.Stat(filepath.Dir(key)); err != nil || dst.Mode().Perm() != 0o755 {
		t.Fatalf("key directory mode: %v %v", dst.Mode(), err)
	}
	if strings.Contains(stdout+stderr, string(first)) {
		t.Fatal("provision-key printed the key")
	}

	// A rerun keeps the key as it is.
	stdout, _, code = provision()
	second, _ := os.ReadFile(key)
	if code != 0 || !strings.Contains(stdout, `"exists"`) || !bytes.Equal(first, second) {
		t.Fatalf("rerun: exit %d, %q, key kept %v", code, stdout, bytes.Equal(first, second))
	}

	refuse := func(name, want string, setup func(), undo func()) {
		t.Run(name, func(t *testing.T) {
			setup()
			defer undo()
			before, _ := os.ReadFile(key)
			_, stderr, code := provision()
			if code != 1 || !strings.Contains(stderr, want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, want)
			}
			if after, _ := os.ReadFile(key); !bytes.Equal(after, before) {
				t.Fatal("a refused run changed the key")
			}
		})
	}
	refuse("world-readable key", "mode must be 0400 or 0600",
		func() { _ = os.Chmod(key, 0o644) }, func() { _ = os.Chmod(key, 0o400) })
	refuse("group-writable directory", "must not be group- or world-writable",
		func() { _ = os.Chmod(filepath.Dir(key), 0o775) }, func() { _ = os.Chmod(filepath.Dir(key), 0o755) })
	refuse("second link", "exactly one link",
		func() { _ = os.Link(key, key+".link") }, func() { _ = os.Remove(key + ".link") })
	refuse("short key", "exactly 32 bytes",
		func() { _ = os.Chmod(key, 0o600); _ = os.WriteFile(key, first[:31], 0o600) },
		func() { _ = os.WriteFile(key, first, 0o600); _ = os.Chmod(key, 0o400) })
	moved := key + ".moved"
	refuse("symlink", "not a regular file",
		func() { _ = os.Rename(key, moved); _ = os.Symlink(moved, key) },
		func() { _ = os.Remove(key); _ = os.Rename(moved, key) })
	dir := filepath.Dir(key)
	refuse("symlinked directory", "symbolic link or not a directory",
		func() { _ = os.Rename(dir, dir+".real"); _ = os.Symlink(dir+".real", dir) },
		func() { _ = os.Remove(dir); _ = os.Rename(dir+".real", dir) })
	t.Run("other owner", func(t *testing.T) {
		// As root, the root-owned directory passes and the key's owner is
		// wrong; as another user, the directory's owner is already wrong.
		want := "the key file must be owned by ES's user"
		if os.Getuid() != 0 {
			want = "the key's parent directory must be owned by ES's user or root"
		}
		_, stderr, code := runUpgradeESPython(t, "provision-key", "--key-file", key,
			"--owner-uid", strconv.Itoa(os.Getuid()+4242), "--owner-gid", gid)
		if code != 1 || !strings.Contains(stderr, want) {
			t.Fatalf("exit %d, stderr %q, want %q", code, stderr, want)
		}
	})
}

func TestRemoteAlphaUpgradeESBackupAndRestore(t *testing.T) {
	root := t.TempDir()
	config := filepath.Join(root, "es.json")
	unit := filepath.Join(root, "es.service")
	binary := filepath.Join(root, "es")
	absent := filepath.Join(root, "es-token")
	files := map[string]struct {
		data []byte
		mode os.FileMode
	}{
		config: {[]byte(`{"old":true}` + "\n"), 0o640},
		unit:   {[]byte("[Service]\nUser=es\n"), 0o644},
		binary: {[]byte("\x7fELF old binary"), 0o755},
	}
	for path, f := range files {
		if err := os.WriteFile(path, f.data, f.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, f.mode); err != nil {
			t.Fatal(err)
		}
	}
	backup := filepath.Join(root, "backup")
	args := []string{"backup", "--backup-dir", backup}
	for _, p := range []string{config, unit, binary, absent} {
		args = append(args, "--path", p)
	}
	stdout, stderr, code := runUpgradeESPython(t, args...)
	if code != 0 || !strings.Contains(stdout, `"files": 4`) {
		t.Fatalf("backup: exit %d, %q %q", code, stdout, stderr)
	}
	if st, err := os.Stat(backup); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("backup directory mode: %v %v", st.Mode(), err)
	}
	// A second backup into the same directory refuses rather than mixing.
	if _, _, code := runUpgradeESPython(t, args...); code == 0 {
		t.Fatal("a second backup into an existing directory succeeded")
	}

	// The upgrade changes the files: new content, new mode, a link in place
	// of the unit, and a new token file.
	if err := os.WriteFile(config, []byte(`{"new":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(config, 0o600)
	_ = os.Remove(unit)
	if err := os.Symlink(binary, unit); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("\x7fELF new binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(absent, []byte("token"), 0o400); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code = runUpgradeESPython(t, "restore", "--backup-dir", backup)
	if code != 0 {
		t.Fatalf("restore: exit %d, %q", code, stderr)
	}
	var report struct {
		Restored []struct {
			Path    string `json:"path"`
			Changed bool   `json:"changed"`
		} `json:"restored"`
		AbsentAtBackup []string `json:"absent_at_backup"`
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Restored) != 3 || len(report.AbsentAtBackup) != 1 || report.AbsentAtBackup[0] != absent {
		t.Fatalf("restore report: %s", stdout)
	}
	for path, f := range files {
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != f.mode {
			t.Fatalf("%s after restore: %v %v", path, st.Mode(), err)
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(got, f.data) {
			t.Fatalf("%s after restore holds %q", path, got)
		}
	}
	if _, err := os.Stat(absent); err != nil {
		t.Fatalf("restore removed a file that was absent at backup time: %v", err)
	}

	// A second restore changes nothing.
	stdout, _, code = runUpgradeESPython(t, "restore", "--backup-dir", backup)
	if code != 0 || strings.Contains(stdout, `"changed": true`) {
		t.Fatalf("second restore: exit %d, %q", code, stdout)
	}

	// A tampered copy stops the restore before anything is written.
	if err := os.WriteFile(config, []byte(`{"new":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	copies, _ := filepath.Glob(filepath.Join(backup, "files", "*-es"))
	if len(copies) != 1 {
		t.Fatalf("binary copy: %v", copies)
	}
	if err := os.WriteFile(copies[0], []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = runUpgradeESPython(t, "restore", "--backup-dir", backup)
	if code != 1 || !strings.Contains(stderr, "does not match its manifest") {
		t.Fatalf("tampered restore: exit %d, %q", code, stderr)
	}
	if got, _ := os.ReadFile(config); string(got) != `{"new":true}` {
		t.Fatal("a refused restore wrote a file")
	}

	// A backup directory others can read is refused.
	_ = os.Chmod(backup, 0o755)
	if _, stderr, code := runUpgradeESPython(t, "restore", "--backup-dir", backup); code != 1 || !strings.Contains(stderr, "0700") {
		t.Fatalf("open backup directory: exit %d, %q", code, stderr)
	}
}
