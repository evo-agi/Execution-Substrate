package scripts_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	esconfig "execution-substrate/es/config"
)

// narrowESConfig is the es.json of a host with all that narrow-config may take
// out of it, and with the limits that it may not: the operator with the
// network, user/alice on the agent runtime profile, user/bob with the network,
// the binding of the users' CA and an entry of the deny list.
func narrowESConfig(t *testing.T) map[string]any {
	t.Helper()
	doc := httpsBoxESConfig(t)
	doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator/local", "user/alice", "user/bob"}}
	policy := exampleWorkloadGrantsFor(t, "operator/local", "user/alice", "user/bob")
	alice := policy["workload_grants"].(map[string]any)["rules"].([]any)[1].(map[string]any)
	alice["runtime_profile"] = "agent/v1"
	delete(alice, "egress_lane")
	policy["configured_static_script_literal_deny"] = map[string]any{"mode": "enforce", "entries": []any{
		map[string]any{"id": "no-curl", "input_class": "static_script_payload_text", "literal": "curl"},
	}}
	doc["admission_policy"] = policy
	addAgentRuntimeProfile(doc)
	return doc
}

// at is the object of doc at a path of keys.
func at(doc map[string]any, path ...string) map[string]any {
	for _, key := range path {
		doc = doc[key].(map[string]any)
	}
	return doc
}

func withoutEntry(list any, index int) []any {
	return slices.Delete(slices.Clone(list.([]any)), index, index+1)
}

// narrowConfigCopy writes a changed copy of es.json outside the host's own
// folders and returns its path.
func narrowConfigCopy(t *testing.T, config string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "es.json")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func narrowConfig(t *testing.T, h *upgradeHost, args ...string) dropProfileReport {
	t.Helper()
	stdout, stderr, code := h.run(append([]string{"narrow-config"}, args...)...)
	if code != 0 || stderr != "" {
		t.Fatalf("narrow-config exited %d: %s", code, stderr)
	}
	var report dropProfileReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("narrow-config printed %q: %v", stdout, err)
	}
	return report
}

// narrowConfigRefused runs narrow-config, wants a refusal that holds want, and
// wants the host as it was.
func narrowConfigRefused(t *testing.T, h *upgradeHost, source string, want ...string) {
	t.Helper()
	before := h.snapshot()
	stdout, stderr, code := h.run("narrow-config", "--from", source)
	if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "remote alpha ES upgrade refused: ") || !strings.Contains(stderr, "nothing was changed") {
		t.Errorf("exit %d, stdout %q, stderr %q, want a refusal that changed nothing", code, stdout, stderr)
	}
	for _, text := range want {
		if !strings.Contains(stderr, text) {
			t.Errorf("the refusal %q does not say %q", stderr, text)
		}
	}
	assertRestored(t, before, h.snapshot())
	if dirs := backupDirs(t, h); len(dirs) != 0 {
		t.Errorf("a refused run left folders: %v", dirs)
	}
}

// An older ES can refuse a caller's grant, or the agent runtime profile. Each
// goes out whole, and ES accepts the result.
func TestRemoteAlphaUpgradeESNarrowConfigTakesOut(t *testing.T) {
	helper := buildESConfigCheck(t)
	const rules, lanes = "admission_policy.workload_grants.rules", "admission_policy.workload_grants.egress_lanes"
	const callers, agent = "authorization.allowed_spiffe_path_prefixes", "execution.runtime_profiles.agent"
	grants := func(doc map[string]any) map[string]any { return at(doc, "admission_policy", "workload_grants") }
	takeBobsGrant := func(doc map[string]any) { grants(doc)["rules"] = withoutEntry(grants(doc)["rules"], 2) }
	for _, c := range []struct {
		name    string
		edit    func(map[string]any)
		changes []string
		from    []string
	}{
		{"a grant", takeBobsGrant, []string{"the workload grant 'user-bob-default' (taken out)"}, []string{rules}},
		{"a caller with its grant", func(doc map[string]any) {
			takeBobsGrant(doc)
			authorization := at(doc, "authorization")
			authorization["allowed_spiffe_path_prefixes"] = withoutEntry(authorization["allowed_spiffe_path_prefixes"], 2)
		}, []string{"the workload grant 'user-bob-default' (taken out)", "the caller 'user/bob' (taken out)"}, []string{rules, callers}},
		{"the agent profile with its grant", func(doc map[string]any) {
			grants(doc)["rules"] = withoutEntry(grants(doc)["rules"], 1)
			delete(at(doc, "execution", "runtime_profiles"), "agent")
		}, []string{"the workload grant 'user-alice-default' (taken out)", agent + " (taken out)"}, []string{rules, agent}},
		{"the agent profile as null", func(doc map[string]any) {
			at(doc, "execution", "runtime_profiles")["agent"] = nil
		}, []string{agent + " (taken out)"}, []string{agent}},
		{"the block of the agent profile", func(doc map[string]any) { delete(at(doc, "execution"), "runtime_profiles") }, []string{agent + " (taken out)"}, []string{agent}},
		{"every grant and the lane", func(doc map[string]any) { delete(at(doc, "admission_policy"), "workload_grants") }, []string{
			"the egress lane 'unrestricted' (taken out)",
			"the workload grant 'operator-local-default' (taken out)", "the workload grant 'user-alice-default' (taken out)", "the workload grant 'user-bob-default' (taken out)",
		}, []string{lanes, rules, rules, rules}},
		{"a grant, and the others in another order", func(doc map[string]any) {
			takeBobsGrant(doc)
			slices.Reverse(grants(doc)["rules"].([]any))
		}, []string{"the workload grant 'user-bob-default' (taken out)"}, []string{rules}},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := narrowESConfig(t)
			h := dropProfileHost(t, jsonText(t, doc))
			c.edit(doc)
			want := jsonText(t, doc)
			source := narrowConfigCopy(t, want)

			before := h.snapshot()
			if got := narrowConfig(t, h, "--from", source, "--dry-run"); !slices.Equal(got.Changes, c.changes) || got.BackupDir != "" {
				t.Errorf("--dry-run reported %+v, want the changes %q and no folder", got, c.changes)
			}
			if after := h.snapshot(); !reflect.DeepEqual(after, before) {
				t.Errorf("--dry-run changed the host: before %v, after %v", before, after)
			}

			report := narrowConfig(t, h, "--from", source)
			if !slices.Equal(report.Changes, c.changes) {
				t.Errorf("reported %q, want %q", report.Changes, c.changes)
			}
			if got := mustRead(t, h.path(dropProfileESConfig)); got != want {
				t.Errorf("es.json after the command:\n%s\nwant\n%s", got, want)
			}
			if mode := modeOf(t, h.path(dropProfileESConfig)); mode != 0o640 {
				t.Errorf("es.json is %04o after the command, want the 0640 it had", mode)
			}
			check := exec.Command(helper, h.path(dropProfileESConfig))
			check.Dir = h.state
			if out, err := check.CombinedOutput(); err != nil {
				t.Errorf("ES refuses the result: %v: %s", err, out)
			}

			// The folder holds what was taken out, and no es.json.
			if dirs := backupDirs(t, h); len(dirs) != 1 || dirs[0] != report.BackupDir || !strings.HasSuffix(dirs[0], "-narrow-config") {
				t.Fatalf("folders %v, reported %q", dirs, report.BackupDir)
			}
			entries, err := os.ReadDir(report.BackupDir)
			if err != nil || len(entries) != 1 {
				t.Fatalf("the folder holds %v (%v), want taken-out.json alone", entries, err)
			}
			kept := filepath.Join(report.BackupDir, "taken-out.json")
			if folder, file := modeOf(t, report.BackupDir), modeOf(t, kept); folder != 0o700 || file != 0o600 {
				t.Errorf("the folder is %04o and taken-out.json %04o, want 0700 and 0600", folder, file)
			}
			var taken []struct {
				From  string `json:"from"`
				Value any    `json:"value"`
			}
			if err := json.Unmarshal([]byte(mustRead(t, kept)), &taken); err != nil {
				t.Fatal(err)
			}
			var from []string
			for _, entry := range taken {
				from = append(from, entry.From)
				if entry.Value == nil {
					t.Errorf("taken-out.json has no value for %s", entry.From)
				}
			}
			if !slices.Equal(from, c.from) {
				t.Errorf("taken-out.json names %q, want %q", from, c.from)
			}

			// A second run finds nothing, and writes nothing.
			done := h.snapshot()
			if again := narrowConfig(t, h, "--from", source); len(again.Changes) != 0 || again.BackupDir != "" || !reflect.DeepEqual(h.snapshot(), done) {
				t.Errorf("a second run reported %+v, or changed the host", again)
			}
		})
	}
}

// An older ES names one setting at a time, so runs follow each other, also
// within one second.
func TestRemoteAlphaUpgradeESNarrowConfigAgainAndAgain(t *testing.T) {
	doc := narrowESConfig(t)
	h := dropProfileHost(t, jsonText(t, doc))
	grants := at(doc, "admission_policy", "workload_grants")
	var reported []string
	for range 3 {
		grants["rules"] = withoutEntry(grants["rules"], 0)
		reported = append(reported, narrowConfig(t, h, "--from", narrowConfigCopy(t, jsonText(t, doc))).BackupDir)
	}
	if dirs := backupDirs(t, h); len(dirs) != 3 || !slices.Equal(dirs, reported) {
		t.Errorf("folders %v, reported %v, want three", dirs, reported)
	}
	if got := mustRead(t, h.path(dropProfileESConfig)); got != jsonText(t, doc) {
		t.Errorf("es.json after the last run:\n%s", got)
	}
}

// ES does not start on a file that has a grant twice. The second one goes out
// like any other.
func TestRemoteAlphaUpgradeESNarrowConfigTakesOutAGrantThatStandsTwice(t *testing.T) {
	doc := narrowESConfig(t)
	want := jsonText(t, doc)
	grants := at(doc, "admission_policy", "workload_grants")
	grants["rules"] = append(grants["rules"].([]any), grants["rules"].([]any)[0])
	h := dropProfileHost(t, jsonText(t, doc))
	report := narrowConfig(t, h, "--from", narrowConfigCopy(t, want))
	if changes := []string{"the workload grant 'operator-local-default' (taken out)"}; !slices.Equal(report.Changes, changes) {
		t.Errorf("reported %q, want %q", report.Changes, changes)
	}
	if got := mustRead(t, h.path(dropProfileESConfig)); got != want {
		t.Errorf("es.json after the command:\n%s", got)
	}
}

// A copy that says the same in other words is no change, and then the command
// writes nothing.
func TestRemoteAlphaUpgradeESNarrowConfigWritesNothingForTheSame(t *testing.T) {
	const reversed = `
import json, sys
def rev(v):
    return {k: rev(v[k]) for k in reversed(v)} if isinstance(v, dict) else [rev(x) for x in v] if isinstance(v, list) else v
print(json.dumps(rev(json.load(open(sys.argv[1])))))
`
	for name, other := range map[string]func(doc map[string]any, source string) string{
		"the keys in another order": func(_ map[string]any, source string) string { return python(t, reversed, source) },
		"null for the agent profile that is not there": func(doc map[string]any, _ string) string {
			at(doc, "execution", "runtime_profiles")["agent"] = nil
			return jsonText(t, doc)
		},
		"an empty list for the lanes that are not there": func(doc map[string]any, _ string) string {
			at(doc, "admission_policy", "workload_grants")["egress_lanes"] = []any{}
			return jsonText(t, doc)
		},
	} {
		t.Run(name, func(t *testing.T) {
			doc := narrowESConfig(t)
			delete(at(doc, "execution", "runtime_profiles"), "agent")
			delete(at(doc, "admission_policy", "workload_grants"), "egress_lanes")
			h := dropProfileHost(t, jsonText(t, doc))
			source := narrowConfigCopy(t, other(doc, h.path(dropProfileESConfig)))
			before := h.snapshot()
			if got := narrowConfig(t, h, "--from", source); len(got.Changes) != 0 || got.BackupDir != "" {
				t.Errorf("reported %+v", got)
			}
			assertRestored(t, before, h.snapshot())
		})
	}
}

// The way back must not give anyone back what the owner took away since. Each
// row is a change that the owner makes in es.json, and the file put back is the
// one from before it.
func TestRemoteAlphaUpgradeESNarrowConfigRefusesAnOlderESConfig(t *testing.T) {
	for _, c := range []struct {
		name  string
		owner func(map[string]any)
		want  string
	}{
		{"a caller lost the network", func(doc map[string]any) {
			grants := at(doc, "admission_policy", "workload_grants")
			grants["rules"] = withoutEntry(grants["rules"], 2)
		}, "the workload grant 'user-bob-default' (es.json does not have it exactly so, or not as often)"},
		{"a caller's grant lost its lane", func(doc map[string]any) {
			delete(at(doc, "admission_policy", "workload_grants")["rules"].([]any)[2].(map[string]any), "egress_lane")
		}, "the workload grant 'user-bob-default' (es.json does not have it exactly so, or not as often)"},
		{"a caller was revoked", func(doc map[string]any) {
			authorization := at(doc, "authorization")
			authorization["allowed_spiffe_path_prefixes"] = withoutEntry(authorization["allowed_spiffe_path_prefixes"], 2)
		}, "the caller 'user/bob' (es.json does not have it exactly so, or not as often)"},
		{"a client CA got its limit", func(doc map[string]any) {
			at(doc, "security")["namespace_issuers"] = append(at(doc, "security")["namespace_issuers"].([]any),
				map[string]any{"path_prefix": "service", "issuer_certificate_sha256": strings.Repeat("d", 64)})
		}, "security.namespace_issuers (changed)"},
		{"the deny list got an entry", func(doc map[string]any) {
			deny := at(doc, "admission_policy", "configured_static_script_literal_deny")
			deny["entries"] = append(deny["entries"].([]any), map[string]any{"id": "no-wget", "input_class": "static_script_payload_text", "literal": "wget"})
		}, "admission_policy.configured_static_script_literal_deny.entries (changed)"},
		{"the agent profile got a lower limit", func(doc map[string]any) {
			at(doc, "execution", "runtime_profiles", "agent")["max_processes"] = 10
		}, "execution.runtime_profiles.agent.max_processes (changed)"},
		{"the agent profile was taken out", func(doc map[string]any) {
			delete(at(doc, "execution", "runtime_profiles"), "agent")
		}, "execution.runtime_profiles.agent (es.json does not have it)"},
		{"runs lost their identity", func(doc map[string]any) {
			delete(doc, "runtime_config")
			delete(doc, "workload_vault_auth")
			delete(at(doc, "execution"), "spire_workload_api_socket_path")
		}, "execution.spire_workload_api_socket_path (es.json does not have it), runtime_config (es.json does not have it), workload_vault_auth (es.json does not have it)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := narrowESConfig(t)
			older := jsonText(t, doc)
			c.owner(doc)
			h := dropProfileHost(t, jsonText(t, doc))
			narrowConfigRefused(t, h, narrowConfigCopy(t, older), c.want)
		})
	}
}

// narrowConfigDriver prints, for each pair of es.json files, what
// narrow-config finds besides what may be taken out.
const narrowConfigDriver = `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("up", sys.argv[1])
up = importlib.util.module_from_spec(spec)
spec.loader.exec_module(up)
print(json.dumps([up.config_differences(now, then)[1] for now, then in json.load(sys.stdin)]))
`

// Every setting that ES reads is left out, changed and added, one at a time.
// Only what gives a caller or a run less may be left out. A setting that ES
// gets later is refused without a word about it here.
func TestRemoteAlphaUpgradeESNarrowConfigRefusesEveryOtherSetting(t *testing.T) {
	mayGo := map[string]bool{
		"authorization": true,
		"authorization.allowed_spiffe_path_prefixes":    true,
		"admission_policy.workload_grants":              true,
		"admission_policy.workload_grants.rules":        true,
		"admission_policy.workload_grants.egress_lanes": true,
		"execution.runtime_profiles":                    true,
		"execution.runtime_profiles.agent":              true,
	}
	type setting struct {
		path string
		// object holds the setting under key, in a document of its own.
		in  func(doc any) map[string]any
		key string
	}
	var settings []setting
	// full is a value for typ with every setting in it, and names them all.
	var full func(typ reflect.Type, path string, in func(any) any) any
	full = func(typ reflect.Type, path string, in func(any) any) any {
		switch typ.Kind() {
		case reflect.Pointer:
			return full(typ.Elem(), path, in)
		case reflect.Slice:
			return []any{full(typ.Elem(), path+"[0]", func(doc any) any { return in(doc).([]any)[0] })}
		case reflect.Struct:
			object := map[string]any{}
			for i := range typ.NumField() {
				key, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
				if key == "-" || !typ.Field(i).IsExported() {
					continue
				}
				if key == "" {
					t.Fatalf("%s.%s has no name in es.json", typ, typ.Field(i).Name)
				}
				name := strings.TrimPrefix(path+"."+key, ".")
				settings = append(settings, setting{name, func(doc any) map[string]any { return in(doc).(map[string]any) }, key})
				object[key] = full(typ.Field(i).Type, name, func(doc any) any { return in(doc).(map[string]any)[key] })
			}
			return object
		case reflect.String:
			return "/a"
		case reflect.Bool:
			return true
		case reflect.Int, reflect.Int64:
			return 1
		}
		t.Fatalf("%s is a %s, which this test can't fill", path, typ)
		return nil
	}
	whole := full(reflect.TypeFor[esconfig.Config](), "", func(doc any) any { return doc })
	if len(settings) < 60 {
		t.Fatalf("found %d settings of ES: %v", len(settings), settings)
	}
	clone := func() any {
		data, err := json.Marshal(whole)
		if err != nil {
			t.Fatal(err)
		}
		var doc any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}

	type row struct {
		name    string
		allowed bool
	}
	var rows []row
	var pairs [][2]any
	for _, s := range settings {
		without, changed := clone(), clone()
		delete(s.in(without), s.key)
		switch value := s.in(changed)[s.key].(type) {
		case string:
			s.in(changed)[s.key] = value + "b"
		case bool:
			s.in(changed)[s.key] = !value
		case float64:
			s.in(changed)[s.key] = value + 1
		case []any:
			s.in(changed)[s.key] = append(value, "another")
		case map[string]any:
			value["another"] = "setting"
		}
		rows = append(rows, row{s.path + " left out", mayGo[s.path]}, row{s.path + " changed", false}, row{s.path + " added", false})
		pairs = append(pairs, [2]any{clone(), without}, [2]any{clone(), changed}, [2]any{without, clone()})
	}
	rows, pairs = append(rows, row{"nothing changed", true}), append(pairs, [2]any{clone(), clone()})

	input, err := json.Marshal(pairs)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", "-B", "-c", narrowConfigDriver, repoPath(upgradeESPython))
	cmd.Dir, cmd.Stdin = t.TempDir(), strings.NewReader(string(input))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the driver failed: %v", err)
	}
	var found [][]string
	if err := json.Unmarshal(out, &found); err != nil || len(found) != len(rows) {
		t.Fatalf("the driver printed %d results for %d rows (%v)", len(found), len(rows), err)
	}
	for i, r := range rows {
		if allowed := len(found[i]) == 0; allowed != r.allowed {
			t.Errorf("%s: allowed %v (%q), want %v", r.name, allowed, found[i], r.allowed)
		}
	}
}

func TestRemoteAlphaUpgradeESNarrowConfigRefusals(t *testing.T) {
	const installed = "cannot read /etc/execution-substrate/es.json ("
	narrower := func(t *testing.T) string {
		doc := narrowESConfig(t)
		at(doc, "admission_policy", "workload_grants")["rules"] = []any{}
		return jsonText(t, doc)
	}
	link := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Rename(path, path+".real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path+".real", path); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name string
		edit func(t *testing.T, h *upgradeHost, source string) string
		want string
	}{
		{"es.json itself", func(_ *testing.T, h *upgradeHost, _ string) string { return h.path(dropProfileESConfig) }, "is /etc/execution-substrate/es.json itself, so there is nothing to compare it with; change a copy of it"},
		{"another name of es.json", func(t *testing.T, h *upgradeHost, source string) string {
			if err := os.Link(h.path(dropProfileESConfig), h.path("etc/other.json")); err != nil {
				t.Fatal(err)
			}
			return h.path("etc/other.json")
		}, "is /etc/execution-substrate/es.json itself"},
		{"no copy", func(_ *testing.T, _ *upgradeHost, source string) string { return source + ".gone" }, "es.json.gone ([Errno 2] No such file or directory"},
		{"the copy is a link", func(t *testing.T, _ *upgradeHost, source string) string { link(t, source); return source }, "es.json is a symbolic link"},
		{"the copy is a link with a slash behind it", func(t *testing.T, _ *upgradeHost, source string) string { link(t, source); return source + "/" }, "es.json is a symbolic link"},
		{"es.json is a link", func(t *testing.T, h *upgradeHost, source string) string {
			link(t, h.path(dropProfileESConfig))
			return source
		}, "es.json is a symbolic link"},
		{"es.json is not JSON", func(_ *testing.T, h *upgradeHost, source string) string {
			h.write(dropProfileESConfig, "{", 0o640)
			return source
		}, installed + "Expecting property name"},
		{"the copy is not JSON", func(t *testing.T, _ *upgradeHost, _ string) string { return narrowConfigCopy(t, "{") }, "es.json (Expecting property name"},
		{"the copy is no object", func(t *testing.T, _ *upgradeHost, _ string) string { return narrowConfigCopy(t, "[]") }, "(it is not a JSON object)"},
		// Go takes the last of two equal keys, and a key in any case.
		{"the copy repeats a key", func(t *testing.T, _ *upgradeHost, _ string) string {
			return narrowConfigCopy(t, strings.Replace(narrower(t), "{\n", "{\n  \"http\": {},\n", 1))
		}, "the key 'http' is repeated"},
		{"the copy has a key in another case", func(t *testing.T, _ *upgradeHost, _ string) string {
			return narrowConfigCopy(t, strings.Replace(narrower(t), "\"runtime_profiles\": {\n", "\"runtime_profiles\": {\n      \"Agent\": {},\n", 1))
		}, "(it has the key 'Agent'; only lower-case ASCII keys are read)"},
		{"the copy has such a key behind others", func(t *testing.T, _ *upgradeHost, _ string) string {
			return narrowConfigCopy(t, strings.Replace(narrower(t), "\"port\": 8445", "\"port\": 8445, \"Port\": 1, \"z\": 1", 1))
		}, "(it has the key 'Port'; only lower-case ASCII keys are read)"},
		{"es.json has such a key", func(t *testing.T, h *upgradeHost, source string) string {
			h.write(dropProfileESConfig, strings.Replace(mustRead(t, h.path(dropProfileESConfig)), "\"port\": 8445", "\"port\": 8445, \"Port\": 1", 1), 0o640)
			return source
		}, installed + "it has the key 'Port'; only lower-case ASCII keys are read)"},
		// ES refuses a grant or a lane that stands twice, and would not start.
		{"a grant twice", func(t *testing.T, _ *upgradeHost, _ string) string {
			doc := narrowESConfig(t)
			grants := at(doc, "admission_policy", "workload_grants")
			grants["rules"] = append(withoutEntry(grants["rules"], 2), grants["rules"].([]any)[0])
			return narrowConfigCopy(t, jsonText(t, doc))
		}, "taken out: the workload grant 'operator-local-default' (es.json does not have it exactly so, or not as often); nothing"},
		{"a lane twice", func(t *testing.T, _ *upgradeHost, _ string) string {
			doc := narrowESConfig(t)
			grants := at(doc, "admission_policy", "workload_grants")
			grants["egress_lanes"] = append(grants["egress_lanes"].([]any), grants["egress_lanes"].([]any)[0])
			return narrowConfigCopy(t, jsonText(t, doc))
		}, "the egress lane 'unrestricted' (es.json does not have it exactly so, or not as often)"},
		{"the copy says 1.0 for 1", func(t *testing.T, _ *upgradeHost, _ string) string {
			return narrowConfigCopy(t, strings.Replace(narrower(t), "\"port\": 8445", "\"port\": 8445.0", 1))
		}, "http.port (changed)"},
		{"the lanes as an object", func(t *testing.T, _ *upgradeHost, _ string) string {
			doc := narrowESConfig(t)
			at(doc, "admission_policy", "workload_grants")["egress_lanes"] = map[string]any{"unrestricted": true}
			return narrowConfigCopy(t, jsonText(t, doc))
		}, "admission_policy.workload_grants.egress_lanes (changed)"},
		{"an empty copy", func(t *testing.T, _ *upgradeHost, _ string) string {
			return narrowConfigCopy(t, "{}")
		}, "taken out: admission_policy.configured_static_script_literal_deny (left out), dependencies (left out), execution.base_image (left out), " +
			"execution.results_root_dir (left out), execution.retained_result_auth (left out), execution.runtime_support_binary (left out), " +
			"execution.spire_workload_api_socket_path (left out), execution.staging_root_dir (left out), http (left out), nomad (left out), " +
			"runtime_config (left out), security (left out), state (left out), tls (left out), verification (left out), workload_vault_auth (left out); nothing"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := dropProfileHost(t, jsonText(t, narrowESConfig(t)))
			source := c.edit(t, h, narrowConfigCopy(t, narrower(t)))
			narrowConfigRefused(t, h, source, c.want)
		})
	}
}

// The user identity helper writes es.json too: a name that it revokes between
// the comparison and the write would be admitted again.
func TestRemoteAlphaUpgradeESNarrowConfigHoldsTheUserIdentityLock(t *testing.T) {
	doc := narrowESConfig(t)
	config := jsonText(t, doc)
	at(doc, "admission_policy", "workload_grants")["rules"] = []any{}
	narrower := jsonText(t, doc)

	t.Run("held by another run", func(t *testing.T) {
		h := dropProfileHost(t, config)
		fd, err := syscall.Open(h.path(dropProfileLock), syscall.O_RDWR|syscall.O_CREAT, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		if err := syscall.Flock(fd, syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		source := narrowConfigCopy(t, narrower)
		narrowConfigRefused(t, h, source, "holds /"+dropProfileLock+"; nothing was changed")
		if got := narrowConfig(t, h, "--from", source, "--dry-run"); len(got.Changes) != 3 {
			t.Errorf("--dry-run, which only reads, reported %+v", got)
		}
	})

	t.Run("held from the first read to the last write", func(t *testing.T) {
		h := dropProfileHost(t, config)
		out := filepath.Join(t.TempDir(), "span.json")
		cmd := exec.Command("python3", "-I", "-c", lockSpanDriver, repoPath(upgradeESPython), h.path(dropProfileLock), out,
			"--host-root", h.root, "narrow-config", "--from", narrowConfigCopy(t, narrower))
		cmd.Dir, cmd.Env = h.state, h.environ()
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the driver failed: %v\n%s", err, output)
		}
		want := `{"code": 0, "seen": [["narrow-config's read", "held"], ["narrow-config's read", "held"], ["narrow-config's first write", "held"], ` +
			`["narrow-config's last write", "held"], ["the end of the run", "held"]]}`
		if got := mustRead(t, out); got != want {
			t.Fatalf("the driver saw\n%s\nwant\n%s", got, want)
		}
	})
}

// The file keeps its owner and group: ES reads es.json through its group
// (root:es 0640), and the copy is whoever's made it.
func TestRemoteAlphaUpgradeESNarrowConfigKeepsTheOwnerAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can give a file to another account")
	}
	doc := narrowESConfig(t)
	h := dropProfileHost(t, jsonText(t, doc))
	if err := os.Chown(h.path(dropProfileESConfig), 1, 2); err != nil {
		t.Fatal(err)
	}
	delete(at(doc, "execution"), "runtime_profiles")
	narrowConfig(t, h, "--from", narrowConfigCopy(t, jsonText(t, doc)))
	info, err := os.Lstat(h.path(dropProfileESConfig))
	if err != nil {
		t.Fatal(err)
	}
	if st := info.Sys().(*syscall.Stat_t); st.Uid != 1 || st.Gid != 2 || info.Mode() != 0o640 {
		t.Fatalf("es.json is %d:%d %v after the command, want 1:2 0640", st.Uid, st.Gid, info.Mode())
	}
}

// The ES binary deployment's rollback notes send the operator to this command,
// by the name and the option that it has.
func TestRemoteAlphaESBinaryDeploymentRollbackNotesNameNarrowConfig(t *testing.T) {
	named := regexp.MustCompile(`sudo (scripts/remote_alpha_upgrade_es\.sh) (\S+) (--\S+) <the copy>`).
		FindStringSubmatch(mustRead(t, "scripts/internal/remote_alpha_deploy_es_binaries.sh"))
	if named == nil {
		t.Fatal("no rollback note names a command that checks the changed copy of es.json")
	}
	doc := narrowESConfig(t)
	h := dropProfileHost(t, jsonText(t, doc))
	at(doc, "admission_policy", "workload_grants")["rules"] = []any{}
	cmd := exec.Command("bash", repoPath(named[1]), "--host-root", h.root, named[2], named[3], narrowConfigCopy(t, jsonText(t, doc)))
	cmd.Dir, cmd.Env = h.state, h.environ()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := mustRead(t, h.path(dropProfileESConfig)); got != jsonText(t, doc) {
		t.Fatalf("es.json after the note's command:\n%s", got)
	}
}
