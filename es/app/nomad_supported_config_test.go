package app_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// supportedNomadClientOptions is the client options map of the supported
// Nomad configuration: only the Docker driver is enabled.
const supportedNomadClientOptions = `  options = {
    "driver.allowlist" = "docker"
  }`

// supportedNomadClientNetworkInterface pins the node's host network to
// loopback in the supported Nomad configuration. ES jobs ask for no ports, so
// they need only a host-mode network to exist; loopback exists on Wi-Fi and on
// a cable alike, while a wired-port pin leaves none when the cable is out and
// no pin leaves Nomad unable to start without a default route.
const supportedNomadClientNetworkInterface = `  network_interface = "lo"`

// supportedNomadServerJobGCThreshold is the server block's job
// garbage-collection line in the supported Nomad configuration: Nomad keeps
// a finished job, with the caller's env and argv, for 24 hours. The docs
// test TestNomadJobGCThresholdIsTheRetentionFloorEverywhere at the
// repository root ties the docs to the setup's value.
const supportedNomadServerJobGCThreshold = `  job_gc_threshold = "` + supportedNomadJobGCThreshold + `"`

// supportedNomadJobGCThreshold is the value of that line, as a Nomad agent
// reports it.
const supportedNomadJobGCThreshold = "24h"

// nomadNetworkInterfaceSetting matches every network_interface setting in a
// Nomad config, wherever it stands.
var nomadNetworkInterfaceSetting = regexp.MustCompile(`(?m)^\s*network_interface\s*=`)

// supportedNomadDockerPluginBlock is the Docker plugin block of the supported
// Nomad configuration, byte for byte as scripts/70_linux_setup.sh and
// .examples/config/nomad.hcl write it. Every real Nomad these tests start
// uses it, so the integration tests run ES jobs under the supported limits:
// no privileged containers and only the capabilities ES's runtime helper uses
// (audit INF-02). Removing any one of the seven capabilities fails the real
// Nomad and Docker submit tests on Nomad 2.1.1.
const supportedNomadDockerPluginBlock = `plugin "docker" {
  config {
    allow_privileged = false
    allow_caps       = ["chown", "dac_override", "fowner", "kill", "setgid", "setuid", "setpcap"]

    volumes {
      enabled = true
    }

    gc {
      image = false
    }
  }
}
`

// supportedNomadDockerPluginBlockWithTaskNameLabel adds the task-name label
// the installed-source witness profile needs, and nothing else.
func supportedNomadDockerPluginBlockWithTaskNameLabel() string {
	return strings.Replace(supportedNomadDockerPluginBlock, "  config {\n", "  config {\n    extra_labels = [\"task_name\"]\n", 1)
}

// supportedNomadDockerPluginAgentConfig is the Docker plugin entry an agent
// running the supported block reports in /v1/agent/self (Nomad 2.1.1 shape,
// reduced to the fields the checks read).
func supportedNomadDockerPluginAgentConfig() []map[string]any {
	return []map[string]any{{
		"Name": "docker",
		"Config": map[string]any{
			"allow_privileged": false,
			"allow_caps":       []string{"chown", "dac_override", "fowner", "kill", "setgid", "setuid", "setpcap"},
			"volumes":          map[string]any{"enabled": true},
			"gc":               map[string]any{"image": false},
		},
	}}
}

// supportedNomadTLSAgentConfig is the TLSConfig an agent running the
// supported tls block reports in /v1/agent/self (Nomad 2.1.1 and 2.0.0 agree),
// reduced to the fields the posture check reads.
func supportedNomadTLSAgentConfig() map[string]any {
	return map[string]any{
		"EnableHTTP":           true,
		"EnableRPC":            true,
		"TLSMinVersion":        "tls13",
		"VerifyServerHostname": true,
		"RPCUpgradeMode":       false,
	}
}

// supportedNomadAgentStats is the stats block an agent that encrypts its
// gossip reports in /v1/agent/self, reduced to the field the posture check
// reads. Nomad reports stats.serf.encrypted as a string.
func supportedNomadAgentStats() map[string]any {
	return map[string]any{"serf": map[string]any{"encrypted": "true"}}
}

// extractNomadBlock returns the top-level block that starts with header, up
// to and including its closing brace at the start of a line.
func extractNomadBlock(t *testing.T, text string, header string) string {
	t.Helper()
	start := strings.Index(text, "\n"+header+" {\n")
	if start < 0 || strings.Count(text, "\n"+header+" {\n") != 1 {
		t.Fatalf("expected exactly one %s block", header)
	}
	start++
	end := strings.Index(text[start:], "\n}\n")
	if end < 0 {
		t.Fatalf("%s block is not closed", header)
	}
	return text[start : start+end+3]
}

// The supported setup script, the example configuration and the test Nomad
// agents carry the same Docker limits and the same tls block, so CI proves
// what hosts run.
func TestSupportedNomadDockerLimitsMatchSetupExampleAndTests(t *testing.T) {
	repoRoot := executionPlatformRepoRoot(t)
	for rel, tlsDir := range map[string]string{
		filepath.Join("scripts", "70_linux_setup.sh"):     "${NOMAD_TLS_DIR}",
		filepath.Join(".examples", "config", "nomad.hcl"): "/etc/nomad.d/tls",
	} {
		body, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatal(err)
		}
		text := string(body)
		if got := extractNomadBlock(t, text, `plugin "docker"`); got != supportedNomadDockerPluginBlock {
			t.Fatalf("%s Docker plugin block differs from the tested one:\n%s", rel, got)
		}
		if got := extractNomadBlock(t, text, "tls"); got != supportedNomadTLSBlock(tlsDir) {
			t.Fatalf("%s tls block differs from the tested one:\n%s", rel, got)
		}
		if server := extractNomadBlock(t, text, "server"); !strings.Contains(server, "\n"+supportedNomadServerJobGCThreshold+"\n") {
			t.Fatalf("%s server block does not keep finished jobs for the tested threshold:\n%s", rel, server)
		}
		client := extractNomadBlock(t, text, "client")
		if !strings.Contains(client, supportedNomadClientOptions+"\n") {
			t.Fatalf("%s client block does not enable only the Docker driver:\n%s", rel, client)
		}
		// Wi-Fi or cable: the host network comes from loopback, never from a
		// named wired or wireless port.
		if len(nomadNetworkInterfaceSetting.FindAllString(text, -1)) != 1 || !strings.Contains(client, "\n"+supportedNomadClientNetworkInterface+"\n") {
			t.Fatalf("%s client block does not pin the host network to loopback, and only there:\n%s", rel, client)
		}
		for _, stale := range []string{`"docker.cleanup.image"`, `"docker.volumes.enabled"`, "allow_privileged = true", `"raw_exec"`} {
			if strings.Contains(text, stale) {
				t.Fatalf("%s still names %s", rel, stale)
			}
		}
	}

	witness := supportedNomadDockerPluginBlockWithTaskNameLabel()
	if strings.Count(witness, `extra_labels = ["task_name"]`) != 1 || strings.Replace(witness, "    extra_labels = [\"task_name\"]\n", "", 1) != supportedNomadDockerPluginBlock {
		t.Fatal("the witness profile changes more than the task-name label")
	}
}

// nomadSetupConfigText returns the Nomad configuration the setup script
// writes: its one heredoc config="$(cat <<EOF ... EOF.
func nomadSetupConfigText(t *testing.T, script string) string {
	t.Helper()
	const opener, closer = "config=\"$(cat <<EOF\n", "\nEOF\n"
	if strings.Count(script, opener) != 1 {
		t.Fatalf("70_linux_setup.sh holds %d Nomad configurations, want 1", strings.Count(script, opener))
	}
	text := script[strings.Index(script, opener)+len(opener):]
	end := strings.Index(text, closer)
	if end < 0 {
		t.Fatal("the setup's Nomad configuration does not end")
	}
	return text[:end+1]
}

// nomadServerGCThresholds returns every garbage-collection threshold of
// the server configuration a Nomad agent reports in /v1/agent/self: each
// field of config.Server whose name ends in GCThreshold.
func nomadServerGCThresholds(t *testing.T, body string) map[string]string {
	t.Helper()
	var self struct {
		Config struct {
			Server map[string]any `json:"Server"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(body), &self); err != nil {
		t.Fatal(err)
	}
	thresholds := map[string]string{}
	for name, value := range self.Config.Server {
		if !strings.HasSuffix(name, "GCThreshold") {
			continue
		}
		text, ok := value.(string)
		if !ok {
			t.Fatalf("the agent reports %s as %T, want a string", name, value)
		}
		thresholds[name] = text
	}
	return thresholds
}

// nomadThresholdsOfConfig starts a real Nomad from the whole configuration
// that config builds and returns the garbage-collection thresholds its
// agent reports.
func nomadThresholdsOfConfig(t *testing.T, config func(nomadHarnessConfigValues) (string, error)) map[string]string {
	t.Helper()
	harness := startACLTestNomad(t, nomadHarnessOptions{config: config})
	status, body := nomadRawRequest(t, http.MethodGet, harness.addr+"/v1/agent/self", harness.managementToken, nil)
	if status != http.StatusOK {
		t.Fatalf("agent self: HTTP %d %s", status, body)
	}
	return nomadServerGCThresholds(t, body)
}

// nomadHarnessPorts returns the ports block a harness agent listens on.
func nomadHarnessPorts(v nomadHarnessConfigValues) string {
	return fmt.Sprintf("ports {\n  http = %d\n  rpc  = %d\n  serf = %d\n}\n", v.httpPort, v.rpcPort, v.serfPort)
}

// nomadHarnessAdvertise returns the advertise block of a harness agent.
func nomadHarnessAdvertise(v nomadHarnessConfigValues) string {
	return fmt.Sprintf("advertise {\n  http = \"127.0.0.1:%d\"\n  rpc  = \"127.0.0.1:%d\"\n  serf = \"127.0.0.1:%d\"\n}\n", v.httpPort, v.rpcPort, v.serfPort)
}

// The ports and advertise blocks of the supported setup's configuration
// and the advertise block of the example (which leaves the ports at
// Nomad's defaults, the same ones).
const (
	supportedNomadPorts     = "ports {\n  http = 4646\n  rpc  = 4647\n  serf = 4648\n}\n"
	supportedNomadAdvertise = "advertise {\n  http = \"127.0.0.1:4646\"\n  rpc  = \"127.0.0.1:4647\"\n  serf = \"127.0.0.1:4648\"\n}\n"
)

// nomadReplacement is one exact edit that turns a supported configuration
// into one a harness agent can start from.
type nomadReplacement struct{ old, new string }

// nomadSetupConfigForHarness returns the configuration the setup script
// writes, as a harness agent starts it. Every byte stays as the setup
// writes it except an explicit list, each replaced by exact match: the
// four shell variables of the heredoc (the marker by the value the script
// gives it, the data directory, the keyring path in a comment, the TLS
// directory in the tls block that TestSupportedNomadDockerLimitsMatchSetupExampleAndTests
// pins), the ports and advertise blocks, the client's server address (the
// harness's RPC port) and the optional client CPU line. The heredoc is
// unquoted, so the shell expands $, ` and \ wherever they stand, comments
// included: once the four variables are replaced, none may be left, or this
// text would not be what the setup writes. And each variable must hold the
// one value the script defines for it (nomadSetupVariablesProblem), or a
// later assignment, such as NOMAD_MANAGED_MARKER+=, could carry a block
// into what the setup writes but not into what this builds.
func nomadSetupConfigForHarness(script string) func(nomadHarnessConfigValues) (string, error) {
	return func(v nomadHarnessConfigValues) (string, error) {
		const opener, closer = "config=\"$(cat <<EOF\n", "\nEOF\n"
		if n := strings.Count(script, opener); n != 1 {
			return "", fmt.Errorf("70_linux_setup.sh holds %d Nomad configurations, want 1", n)
		}
		text := script[strings.Index(script, opener)+len(opener):]
		end := strings.Index(text, closer)
		if end < 0 {
			return "", fmt.Errorf("the setup's Nomad configuration does not end")
		}
		text = text[:end+1]
		markers := nomadManagedMarkerDefinition.FindAllStringSubmatch(script, -1)
		if len(markers) != 1 {
			return "", fmt.Errorf("70_linux_setup.sh defines NOMAD_MANAGED_MARKER %d times, want once, as a # comment in double quotes with no $, ` or \\", len(markers))
		}
		built, err := nomadApplyReplacements("the setup's Nomad configuration", text, []nomadReplacement{
			{"${NOMAD_MANAGED_MARKER}\n", markers[0][1] + "\n"},
			{"data_dir = \"${NOMAD_DATA_DIR}\"\n", fmt.Sprintf("data_dir = %q\n", v.dataDir)},
			{"${NOMAD_GOSSIP_KEYRING}", "the gossip keyring"},
			{"client {\n  enabled = true\n", "client {\n  enabled = true" + v.clientCPUOverride + "\n"},
			{"  servers = [\"127.0.0.1\"]\n", fmt.Sprintf("  servers = [\"127.0.0.1:%d\"]\n", v.rpcPort)},
			{supportedNomadPorts, nomadHarnessPorts(v)},
			{supportedNomadAdvertise, nomadHarnessAdvertise(v)},
			{supportedNomadTLSBlock("${NOMAD_TLS_DIR}"), supportedNomadTLSBlock(v.tlsDir)},
		}, true)
		if err != nil {
			return "", err
		}
		if err := nomadSetupVariablesProblem(script, text); err != nil {
			return "", err
		}
		return built, nil
	}
}

// nomadSetupVariablesProblem checks that each variable the configuration
// expands, and each variable their definitions read, in turn, is defined
// once in the script, on a line of its own, NAME="value", whose value
// expands nothing but ${NAME} reads, and that the script names it nowhere
// else but in ${NAME} reads. So no later write (NAME+=, local NAME=,
// printf -v NAME, read NAME, unset NAME) can change what the configuration
// holds. Best-effort: it reads lines, not what bash runs, so it does not
// see a write that does not name the variable as written, such as eval of
// a name built from parts, nor a definition line that bash does not run as
// an assignment, such as one continued from the line before, which leaves
// the value to the environment of whoever runs the setup.
func nomadSetupVariablesProblem(script, config string) error {
	todo := nomadSetupVariableRead.FindAllStringSubmatch(config, -1)
	seen := map[string]bool{}
	for len(todo) > 0 {
		name := todo[0][1]
		todo = todo[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		definitions := regexp.MustCompile(`(?m)^`+name+`="([^"\n]*)"$`).FindAllStringSubmatch(script, -1)
		if len(definitions) != 1 {
			return fmt.Errorf("70_linux_setup.sh defines %s %d times, want once, on a line of its own: %s=\"value\"", name, len(definitions), name)
		}
		reads := strings.Count(script, "${"+name+"}")
		if mentions := len(regexp.MustCompile(`\b`+name+`\b`).FindAllStringIndex(script, -1)); mentions != 1+reads {
			return fmt.Errorf("70_linux_setup.sh names %s outside its one definition and its ${%s} reads (%d more times); the Nomad configuration expands it, so nothing else may write it", name, name, mentions-1-reads)
		}
		value := definitions[0][1]
		if strings.ContainsAny(nomadSetupVariableRead.ReplaceAllString(value, ""), "$`\\") {
			return fmt.Errorf("70_linux_setup.sh's definition of %s expands more than ${NAME} reads; the Nomad configuration expands it, so its value must be fixed text", name)
		}
		todo = append(todo, nomadSetupVariableRead.FindAllStringSubmatch(value, -1)...)
	}
	return nil
}

// nomadSetupVariableRead matches a shell variable read as ${NAME}.
var nomadSetupVariableRead = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// nomadManagedMarkerDefinition matches the setup script's definition of
// the marker its Nomad configuration starts with: a # comment.
var nomadManagedMarkerDefinition = regexp.MustCompile("(?m)^NOMAD_MANAGED_MARKER=\"(#[^\"$`\\\\\n]*)\"$")

// nomadExampleConfigForHarness returns the example configuration as a
// harness agent starts it: every byte as written except, each by exact
// match, the data directory, the client CPU line, the advertise block
// (with the harness's ports block before it, since the example leaves the
// ports at Nomad's defaults) and the TLS directory.
func nomadExampleConfigForHarness(text string) func(nomadHarnessConfigValues) (string, error) {
	return func(v nomadHarnessConfigValues) (string, error) {
		return nomadApplyReplacements("the example configuration", text, []nomadReplacement{
			{"data_dir = \"/abs/path/nomad-data\"\n", fmt.Sprintf("data_dir = %q\n", v.dataDir)},
			{"client {\n  enabled = true\n", "client {\n  enabled = true" + v.clientCPUOverride + "\n"},
			{supportedNomadAdvertise, nomadHarnessPorts(v) + "\n" + nomadHarnessAdvertise(v)},
			{supportedNomadTLSBlock("/etc/nomad.d/tls"), supportedNomadTLSBlock(v.tlsDir)},
		}, false)
	}
}

// nomadApplyReplacements applies each replacement, whose old text must
// stand exactly once, and, for text a shell expands, refuses any $, ` or \
// left.
func nomadApplyReplacements(name, text string, replacements []nomadReplacement, shellExpanded bool) (string, error) {
	for _, r := range replacements {
		if n := strings.Count(text, r.old); n != 1 {
			return "", fmt.Errorf("%s holds %q %d times, want once: the test replaces it with the harness's own", name, r.old, n)
		}
		text = strings.Replace(text, r.old, r.new, 1)
	}
	if shellExpanded && strings.ContainsAny(text, "$`\\") {
		return "", fmt.Errorf("%s holds $, ` or \\ beyond the variables the test replaces; the shell would change it, so Nomad would not read what this test starts it with", name)
	}
	return text, nil
}

// The builders hand Nomad every byte of each configuration but the listed
// parts, and refuse a configuration they cannot build that way.
func TestNomadConfigsForTheHarnessReplaceOnlyTheListedParts(t *testing.T) {
	repoRoot := executionPlatformRepoRoot(t)
	read := func(rel string) string {
		body, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	script := read(filepath.Join("scripts", "70_linux_setup.sh"))
	example := read(filepath.Join(".examples", "config", "nomad.hcl"))
	values := nomadHarnessConfigValues{dataDir: "/h/data", httpPort: 101, rpcPort: 102, serfPort: 103, tlsDir: "/h/tls", clientCPUOverride: "\n  cpu_total_compute = 7"}
	setup, err := nomadSetupConfigForHarness(script)(values)
	if err != nil {
		t.Fatal(err)
	}
	built, err := nomadExampleConfigForHarness(example)(values)
	if err != nil {
		t.Fatal(err)
	}
	// Undo each listed replacement; what is left must be the file's own
	// text, byte for byte.
	undo := func(text string, pairs ...string) string {
		for i := 0; i < len(pairs); i += 2 {
			if strings.Count(text, pairs[i]) != 1 {
				t.Fatalf("the built configuration holds %q %d times, want once", pairs[i], strings.Count(text, pairs[i]))
			}
			text = strings.Replace(text, pairs[i], pairs[i+1], 1)
		}
		return text
	}
	// The marker as the script defines it, read here by plain text.
	const definition = "\nNOMAD_MANAGED_MARKER=\""
	if strings.Count(script, definition) != 1 {
		t.Fatalf("70_linux_setup.sh defines NOMAD_MANAGED_MARKER %d times, want once", strings.Count(script, definition))
	}
	marker, _, _ := strings.Cut(script[strings.Index(script, definition)+len(definition):], "\"\n")
	marker += "\n"
	if got, want := undo(setup,
		marker, "${NOMAD_MANAGED_MARKER}\n",
		"data_dir = \"/h/data\"\n", "data_dir = \"${NOMAD_DATA_DIR}\"\n",
		"the gossip keyring", "${NOMAD_GOSSIP_KEYRING}",
		"client {\n  enabled = true\n  cpu_total_compute = 7\n", "client {\n  enabled = true\n",
		"  servers = [\"127.0.0.1:102\"]\n", "  servers = [\"127.0.0.1\"]\n",
		nomadHarnessPorts(values), supportedNomadPorts,
		nomadHarnessAdvertise(values), supportedNomadAdvertise,
		supportedNomadTLSBlock("/h/tls"), supportedNomadTLSBlock("${NOMAD_TLS_DIR}"),
	), nomadSetupConfigText(t, script); got != want {
		t.Fatalf("the setup configuration as built differs from the setup's beyond the listed parts:\n%s", got)
	}
	if got := undo(built,
		"data_dir = \"/h/data\"\n", "data_dir = \"/abs/path/nomad-data\"\n",
		"client {\n  enabled = true\n  cpu_total_compute = 7\n", "client {\n  enabled = true\n",
		nomadHarnessPorts(values)+"\n"+nomadHarnessAdvertise(values), supportedNomadAdvertise,
		supportedNomadTLSBlock("/h/tls"), supportedNomadTLSBlock("/etc/nomad.d/tls"),
	); got != example {
		t.Fatalf("the example configuration as built differs from the example beyond the listed parts:\n%s", got)
	}

	heredocLine := "  job_gc_threshold = \"24h\"\n}\n\nclient {\n"
	for _, test := range []struct{ name, old, new, want string }{
		{"a command substitution in a comment", heredocLine, "  job_gc_threshold = \"24h\"\n  # $(date)\n}\n\nclient {\n", "holds $, ` or \\"},
		{"a backquote in a comment", heredocLine, "  job_gc_threshold = \"24h\"\n  # `date`\n}\n\nclient {\n", "holds $, ` or \\"},
		{"a backslash", heredocLine, "  job_gc_threshold = \"24h\"\n  # a \\ b\n}\n\nclient {\n", "holds $, ` or \\"},
		{"another variable", heredocLine, "  job_gc_threshold = \"${NOMAD_JOB_GC}\"\n}\n\nclient {\n", "holds $, ` or \\"},
		{"a second ports block", heredocLine, "  job_gc_threshold = \"24h\"\n}\n\n" + supportedNomadPorts + "\nclient {\n", "holds \"ports {"},
		{"no advertise block", supportedNomadAdvertise, "", "holds \"advertise {"},
		{"the marker defined twice", "\nNOMAD_MANAGED_MARKER=", "\nNOMAD_MANAGED_MARKER=\"# x\"\nNOMAD_MANAGED_MARKER=", "defines NOMAD_MANAGED_MARKER 2 times"},
		{"the marker not a comment", "\nNOMAD_MANAGED_MARKER=\"#", "\nNOMAD_MANAGED_MARKER=\"x", "defines NOMAD_MANAGED_MARKER 0 times"},
		{"a second configuration", "config=\"$(cat <<EOF\n", "config=\"$(cat <<EOF\nEOF\n)\"\n  config=\"$(cat <<EOF\n", "holds 2 Nomad configurations"},
		// Check 03 of PR #154: a later write to a variable the configuration
		// expands would reach what the setup writes but not what this builds.
		{"the marker appended to", "\nNOMAD_MANAGED_MARKER=\"", "\nNOMAD_MANAGED_MARKER+=$'\\nserver { batch_eval_gc_threshold = \"1h\" }'\nNOMAD_MANAGED_MARKER=\"", "names NOMAD_MANAGED_MARKER outside its one definition"},
		{"the data directory defined again in a function", "install_nomad_service_config() {\n", "install_nomad_service_config() {\n  local NOMAD_DATA_DIR=\"/tmp/nomad\"\n", "names NOMAD_DATA_DIR outside its one definition"},
		{"the config folder written by printf", "install_nomad_service_config() {\n", "install_nomad_service_config() {\n  printf -v NOMAD_CONFIG_DIR '%s' /tmp\n", "names NOMAD_CONFIG_DIR outside its one definition"},
		{"the TLS folder defined twice", "\nNOMAD_TLS_DIR=\"", "\nNOMAD_TLS_DIR=\"/tmp/tls\"\nNOMAD_TLS_DIR=\"", "defines NOMAD_TLS_DIR 2 times"},
		{"the keyring defined by a command", "/server/serf.keyring\"\n", "/server/$(hostname).keyring\"\n", "definition of NOMAD_GOSSIP_KEYRING expands more"},
		{"the data directory defined without quotes", "\nNOMAD_DATA_DIR=\"/opt/nomad/data\"\n", "\nNOMAD_DATA_DIR=/opt/nomad/data\n", "defines NOMAD_DATA_DIR 0 times"},
		// Check 04 of PR #154: a \ or a ` in a value is where bash and a
		// line-by-line read part ways (a value continued onto the next
		// lines, a command's output).
		{"the data directory defined past its line", "\nNOMAD_DATA_DIR=\"/opt/nomad/data\"\n", "\nNOMAD_DATA_DIR=\"/opt/nomad/data\\\"\n", "definition of NOMAD_DATA_DIR expands more"},
		{"the data directory defined by a backquoted command", "\nNOMAD_DATA_DIR=\"/opt/nomad/data\"\n", "\nNOMAD_DATA_DIR=\"/opt/nomad/`hostname`\"\n", "definition of NOMAD_DATA_DIR expands more"},
	} {
		t.Run("setup with "+test.name, func(t *testing.T) {
			if strings.Count(script, test.old) != 1 {
				t.Fatalf("70_linux_setup.sh holds %q %d times, want once", test.old, strings.Count(script, test.old))
			}
			_, err := nomadSetupConfigForHarness(strings.Replace(script, test.old, test.new, 1))(values)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %v, want one that says %q", err, test.want)
			}
		})
	}
	// A name that only starts with one the configuration expands is
	// another variable.
	if _, err := nomadSetupConfigForHarness(strings.Replace(script, "\nNOMAD_DATA_DIR=\"", "\nNOMAD_DATA_DIR_BEFORE=\"/var/nomad\"\nNOMAD_DATA_DIR=\"", 1))(values); err != nil {
		t.Fatalf("setup with NOMAD_DATA_DIR_BEFORE defined: %v, want no error", err)
	}
	for _, test := range []struct{ name, old, new, want string }{
		{"its TLS directory moved", "/etc/nomad.d/tls/ca.pem", "/etc/nomad/tls/ca.pem", "holds \"tls {"},
		{"a second advertise block", supportedNomadAdvertise, supportedNomadAdvertise + "\n" + supportedNomadAdvertise, "holds \"advertise {"},
		{"another data_dir", "data_dir = \"/abs/path/nomad-data\"\n", "data_dir = \"/var/nomad\"\n", "holds \"data_dir"},
	} {
		t.Run("example with "+test.name, func(t *testing.T) {
			if strings.Count(example, test.old) != 1 {
				t.Fatalf("the example holds %q %d times, want once", test.old, strings.Count(example, test.old))
			}
			_, err := nomadExampleConfigForHarness(strings.Replace(example, test.old, test.new, 1))(values)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %v, want one that says %q", err, test.want)
			}
		})
	}
}

// A real Nomad started from the whole configuration of the supported setup,
// and from the whole example configuration, keeps finished jobs for the
// supported threshold and sets no other garbage-collection threshold, as
// Nomad itself reads the configuration: every server block counts (Nomad
// merges them, and a later one wins), a setting in another letter case
// counts, a setting inside a comment does not.
func TestRealNomadKeepsFinishedJobsForTheSupportedThreshold(t *testing.T) {
	repoRoot := executionPlatformRepoRoot(t)
	read := func(rel string) string {
		body, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	script := read(filepath.Join("scripts", "70_linux_setup.sh"))
	for _, source := range []struct {
		name   string
		config func(nomadHarnessConfigValues) (string, error)
	}{
		{"setup", nomadSetupConfigForHarness(script)},
		{"example", nomadExampleConfigForHarness(read(filepath.Join(".examples", "config", "nomad.hcl")))},
	} {
		t.Run(source.name, func(t *testing.T) {
			if _, err := source.config(nomadHarnessConfigValues{dataDir: "/x", httpPort: 1, rpcPort: 2, serfPort: 3, tlsDir: "/t"}); err != nil {
				t.Fatal(err)
			}
			thresholds := nomadThresholdsOfConfig(t, source.config)
			if thresholds["JobGCThreshold"] != supportedNomadJobGCThreshold {
				t.Fatalf("Nomad started from the %s configuration reports JobGCThreshold %q, want %q", source.name, thresholds["JobGCThreshold"], supportedNomadJobGCThreshold)
			}
			others := 0
			for name, value := range thresholds {
				if name == "JobGCThreshold" {
					continue
				}
				others++
				if value != "" {
					t.Errorf("Nomad started from the %s configuration reports %s %q; the supported configuration sets no garbage-collection threshold but job_gc_threshold", source.name, name, value)
				}
			}
			if others < 3 {
				t.Fatalf("the agent reports %d other garbage-collection thresholds (%v), want the evaluation, batch evaluation and deployment ones at least", others, thresholds)
			}
		})
	}

	// Shapes Nomad reads otherwise than a text match (checks 01 and 02 of
	// PR #154): the check above sees each through Nomad's own report.
	line := "  " + `job_gc_threshold = "` + supportedNomadJobGCThreshold + `"` + "\n"
	if strings.Count(script, line) != 1 {
		t.Fatalf("70_linux_setup.sh holds %q %d times, want once", line, strings.Count(script, line))
	}
	edited := func(old, new string) func(nomadHarnessConfigValues) (string, error) {
		if strings.Count(script, old) != 1 {
			t.Fatalf("70_linux_setup.sh holds %q %d times, want once", old, strings.Count(script, old))
		}
		return nomadSetupConfigForHarness(strings.Replace(script, old, new, 1))
	}
	t.Run("Nomad skips a line in a block comment", func(t *testing.T) {
		if got := nomadThresholdsOfConfig(t, edited(line, "  /*\n"+line+"  */\n"))["JobGCThreshold"]; got != "" {
			t.Fatalf("JobGCThreshold %q, want none", got)
		}
	})
	t.Run("Nomad reads a key in mixed case", func(t *testing.T) {
		if got := nomadThresholdsOfConfig(t, edited(line, line+"  Batch_Eval_GC_Threshold = \"72h\"\n"))["BatchEvalGCThreshold"]; got != "72h" {
			t.Fatalf("BatchEvalGCThreshold %q, want \"72h\"", got)
		}
	})
	t.Run("Nomad merges a later server block, which wins", func(t *testing.T) {
		if got := nomadThresholdsOfConfig(t, edited(line+"}\n", line+"}\nserver { job_gc_threshold = \"1h\" }\n"))["JobGCThreshold"]; got != "1h" {
			t.Fatalf("JobGCThreshold %q, want \"1h\"", got)
		}
	})
}

// linuxSetupQualifyProgram returns the qualify step's Python program from
// scripts/70_linux_setup.sh.
func linuxSetupQualifyProgram(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(executionPlatformRepoRoot(t), "scripts", "70_linux_setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const opener = `python3 -I - <<'PY' "${NOMAD_HTTP_ADDR}" "${leader_path}" "${agent_path}" "${nodes_path}"` + "\n"
	text := string(body)
	if strings.Count(text, opener) != 1 {
		t.Fatalf("70_linux_setup.sh holds %d qualify programs, want 1", strings.Count(text, opener))
	}
	program := text[strings.Index(text, opener)+len(opener):]
	end := strings.Index(program, "\nPY\n")
	if end < 0 {
		t.Fatal("the qualify program does not end")
	}
	return program[:end+1]
}

// linuxSetupQualifyAgent returns an /v1/agent/self answer for the setup's
// qualify program, with its config.Server thresholds as serverJSON.
func linuxSetupQualifyAgent(serverJSON string) string {
	return `{"config":{"DevMode":false,"Server":` + serverJSON + `},"stats":{"serf":{"encrypted":"true"}}}`
}

// runLinuxSetupQualifyProgram runs the setup script's qualify program
// against a TLS Nomad stand-in. detailRequests counts the node detail
// requests it receives.
func runLinuxSetupQualifyProgram(t *testing.T, program string, agentText string, networks any, nodesText string, detailRequests *atomic.Int64) (string, error) {
	t.Helper()
	const qualifyToken = "9d934051-6f7e-4a81-b2c3-d4e5f6a7b8c9"
	server, material := startNomadTLSStandIn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/node/") && detailRequests != nil {
			detailRequests.Add(1)
		}
		if r.URL.Path != "/v1/node/node-1" || r.Header.Get("X-Nomad-Token") != qualifyToken {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Attributes":    map[string]any{"cpu.totalcompute": "4000"},
			"Drivers":       map[string]any{"docker": map[string]any{"Healthy": true}},
			"NodeResources": map[string]any{"Networks": networks},
		})
	}))
	dir := t.TempDir()
	files := map[string]string{
		"leader.json": `"127.0.0.1:4647"`,
		"agent.json":  agentText,
		"nodes.json":  nodesText,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command("python3", "-I", "-", server.URL,
		filepath.Join(dir, "leader.json"), filepath.Join(dir, "agent.json"), filepath.Join(dir, "nodes.json"))
	command.Dir = dir
	command.Stdin = strings.NewReader(program)
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "NOMAD_TOKEN=" + qualifyToken, "NOMAD_CACERT=" + material.caFile}
	output, err := command.CombinedOutput()
	return string(output), err
}

// The setup script's qualify step reads each ready node's detail with the
// qualify token and, like bring-up readiness, refuses a node without a
// host-mode network: a client pinned to a wired port whose cable is out has
// only a bridge network, and Nomad cannot place any ES job there.
func TestLinuxSetupQualifyRequiresAHostNetwork(t *testing.T) {
	program := linuxSetupQualifyProgram(t)

	const encryptedAgent = `{"config":{"DevMode":false,"Server":{"JobGCThreshold":"24h","EvalGCThreshold":""}},"stats":{"serf":{"encrypted":"true"}}}`
	const acceptedSummary = "mode=non-dev gossip=encrypted ready_nodes=1 schedulable_nodes=1 fixture:cpu.totalcompute=4000"
	const configHint = "check /etc/nomad.d (nomad.hcl and any later *.hcl or *.json file there, " +
		"or a later value in the same file) and restart nomad.service"
	jobNot24 := func(quoted string) string {
		return `nomad: the running agent's job retention (config.Server.JobGCThreshold) is ` + quoted +
			`, not the documented 24h (24 hours); ` + configHint
	}
	evalBelowFloor := func(quoted string) string {
		return `nomad: the running agent's evaluation retention (config.Server.EvalGCThreshold) is ` + quoted +
			`, below the documented floor of 1h (1 hour, Nomad's default when unset); ` + configHint
	}
	for _, test := range []struct {
		name     string
		agent    string
		networks any
		want     string
		refused  bool
	}{
		{"loopback host network", encryptedAgent, fakeNomadLoopbackHostNetworks, acceptedSummary, false},
		{"bridge network only", encryptedAgent, []map[string]any{{"Mode": "bridge", "Device": "nomad"}},
			"nomad: no ready client nodes with positive cpu.totalcompute, healthy docker driver and a host-mode network; fixture=no-host-network", true},
		{"no networks reported", encryptedAgent, nil,
			"nomad: no ready client nodes with positive cpu.totalcompute, healthy docker driver and a host-mode network; fixture=no-host-network", true},
		// Red-team RT60-1: the keyring the setup writes takes effect only
		// when Nomad starts, so qualification asks the running agent.
		{"gossip not encrypted", `{"config":{"DevMode":false},"stats":{"serf":{"encrypted":"false"}}}`, fakeNomadLoopbackHostNetworks,
			"nomad: the agent does not encrypt its gossip", true},
		{"no serf stats", `{"config":{"DevMode":false}}`, fakeNomadLoopbackHostNetworks,
			"nomad: the agent does not encrypt its gossip", true},
		{"stats not an object", `{"config":{"DevMode":false},"stats":["serf"]}`, fakeNomadLoopbackHostNetworks,
			"nomad: the agent does not encrypt its gossip", true},
		{"serf stats not an object", `{"config":{"DevMode":false},"stats":{"serf":"true"}}`, fakeNomadLoopbackHostNetworks,
			"nomad: the agent does not encrypt its gossip", true},
		{"retention in other units", linuxSetupQualifyAgent(`{"JobGCThreshold":"1440m","EvalGCThreshold":"60m"}`), fakeNomadLoopbackHostNetworks,
			acceptedSummary, false},
		{"retention with a leading plus", linuxSetupQualifyAgent(`{"JobGCThreshold":"+24h","EvalGCThreshold":"+1h"}`), fakeNomadLoopbackHostNetworks,
			acceptedSummary, false},
		{"evaluation retention at the floor", linuxSetupQualifyAgent(`{"JobGCThreshold":"24h","EvalGCThreshold":"1h"}`), fakeNomadLoopbackHostNetworks,
			acceptedSummary, false},
		{"job retention not 24 hours", linuxSetupQualifyAgent(`{"JobGCThreshold":"48h","EvalGCThreshold":""}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent's job retention (config.Server.JobGCThreshold) is "48h", not the documented 24h (24 hours); ` +
				`check /etc/nomad.d`, true},
		{"job retention below 24 hours", linuxSetupQualifyAgent(`{"JobGCThreshold":"23h","EvalGCThreshold":""}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent's job retention (config.Server.JobGCThreshold) is "23h", not the documented 24h (24 hours); ` +
				`check /etc/nomad.d`, true},
		{"job retention unset", linuxSetupQualifyAgent(`{"JobGCThreshold":"","EvalGCThreshold":""}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent's job retention (config.Server.JobGCThreshold) is "" (unset; Nomad's default is 4h), ` +
				`not the documented 24h (24 hours); check /etc/nomad.d`, true},
		{"job retention not a duration", linuxSetupQualifyAgent(`{"JobGCThreshold":"soon","EvalGCThreshold":""}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent reports config.Server.JobGCThreshold="soon", which is not a duration; check /etc/nomad.d`, true},
		{"job retention misses the unit", linuxSetupQualifyAgent(`{"JobGCThreshold":"24","EvalGCThreshold":""}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent reports config.Server.JobGCThreshold="24", which is not a duration; check /etc/nomad.d`, true},
		{"job retention unknown unit", linuxSetupQualifyAgent(`{"JobGCThreshold":"24d","EvalGCThreshold":""}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent reports config.Server.JobGCThreshold="24d", which is not a duration; check /etc/nomad.d`, true},
		{"job retention sign only", linuxSetupQualifyAgent(`{"JobGCThreshold":"-","EvalGCThreshold":""}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent reports config.Server.JobGCThreshold="-", which is not a duration; check /etc/nomad.d`, true},
		{"job retention zero", linuxSetupQualifyAgent(`{"JobGCThreshold":"0","EvalGCThreshold":""}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent's job retention (config.Server.JobGCThreshold) is "0", not the documented 24h (24 hours); ` +
				`check /etc/nomad.d`, true},
		{"job retention negative", linuxSetupQualifyAgent(`{"JobGCThreshold":"-24h","EvalGCThreshold":""}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent's job retention (config.Server.JobGCThreshold) is "-24h", not the documented 24h (24 hours); ` +
				`check /etc/nomad.d`, true},
		{"evaluation retention below the floor", linuxSetupQualifyAgent(`{"JobGCThreshold":"24h","EvalGCThreshold":"30m"}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent's evaluation retention (config.Server.EvalGCThreshold) is "30m", below the documented floor ` +
				`of 1h (1 hour, Nomad's default when unset); check /etc/nomad.d`, true},
		{"evaluation retention zero", linuxSetupQualifyAgent(`{"JobGCThreshold":"24h","EvalGCThreshold":"0"}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent's evaluation retention (config.Server.EvalGCThreshold) is "0", below the documented floor ` +
				`of 1h (1 hour, Nomad's default when unset); check /etc/nomad.d`, true},
		{"evaluation retention negative", linuxSetupQualifyAgent(`{"JobGCThreshold":"24h","EvalGCThreshold":"-1h"}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent's evaluation retention (config.Server.EvalGCThreshold) is "-1h", below the documented floor ` +
				`of 1h (1 hour, Nomad's default when unset); check /etc/nomad.d`, true},
		{"evaluation retention not a duration", linuxSetupQualifyAgent(`{"JobGCThreshold":"24h","EvalGCThreshold":"forever"}`), fakeNomadLoopbackHostNetworks,
			`nomad: the running agent reports config.Server.EvalGCThreshold="forever", which is not a duration; check /etc/nomad.d`, true},
		{"job retention missing", linuxSetupQualifyAgent(`{"EvalGCThreshold":""}`), fakeNomadLoopbackHostNetworks,
			`nomad: the /v1/agent/self answer is missing config.Server.JobGCThreshold; check /etc/nomad.d`, true},
		{"evaluation retention missing", linuxSetupQualifyAgent(`{"JobGCThreshold":"24h"}`), fakeNomadLoopbackHostNetworks,
			`nomad: the /v1/agent/self answer is missing config.Server.EvalGCThreshold; check /etc/nomad.d`, true},
		{"job retention wrong type", linuxSetupQualifyAgent(`{"JobGCThreshold":24,"EvalGCThreshold":""}`), fakeNomadLoopbackHostNetworks,
			`nomad: the /v1/agent/self answer reports config.Server.JobGCThreshold as number 24, not a string duration; check /etc/nomad.d`, true},
		{"evaluation retention wrong type", linuxSetupQualifyAgent(`{"JobGCThreshold":"24h","EvalGCThreshold":1}`), fakeNomadLoopbackHostNetworks,
			`nomad: the /v1/agent/self answer reports config.Server.EvalGCThreshold as number 1, not a string duration; check /etc/nomad.d`, true},
		{"agent answer not an object", `[]`, fakeNomadLoopbackHostNetworks,
			`nomad: the /v1/agent/self answer is not a JSON object`, true},
		{"config missing", `{"stats":{"serf":{"encrypted":"true"}}}`, fakeNomadLoopbackHostNetworks,
			`nomad: the /v1/agent/self answer is missing config; check /etc/nomad.d`, true},
		{"config not an object", `{"config":[],"stats":{"serf":{"encrypted":"true"}}}`, fakeNomadLoopbackHostNetworks,
			`nomad: the /v1/agent/self answer reports config as array [], not an object; check /etc/nomad.d`, true},
		{"server config missing", `{"config":{"DevMode":false},"stats":{"serf":{"encrypted":"true"}}}`, fakeNomadLoopbackHostNetworks,
			`nomad: the /v1/agent/self answer is missing config.Server; check /etc/nomad.d`, true},
		{"server config not an object", `{"config":{"DevMode":false,"Server":[]},"stats":{"serf":{"encrypted":"true"}}}`, fakeNomadLoopbackHostNetworks,
			`nomad: the /v1/agent/self answer reports config.Server as array [], not an object; check /etc/nomad.d`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			output, err := runLinuxSetupQualifyProgram(t, program, test.agent, test.networks,
				`[{"ID":"node-1","Name":"fixture","Status":"ready"}]`, nil)
			if (err != nil) != test.refused || !strings.Contains(output, test.want) {
				t.Fatalf("qualify on a node with %s: %v output=%s", test.name, err, output)
			}
		})
	}
	for _, test := range []struct {
		name    string
		agent   string
		want    string
		refused bool
	}{
		{"job retention in nanoseconds",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86400000000000ns","EvalGCThreshold":""}`), acceptedSummary, false},
		{"job retention in microseconds",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86400000000us","EvalGCThreshold":""}`), acceptedSummary, false},
		{"job retention in micro sign microseconds",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86400000000\u00b5s","EvalGCThreshold":""}`), acceptedSummary, false},
		{"job retention in greek mu microseconds",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86400000000\u03bcs","EvalGCThreshold":""}`), acceptedSummary, false},
		{"job retention in milliseconds",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86400000ms","EvalGCThreshold":""}`), acceptedSummary, false},
		{"job retention in seconds",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86400s","EvalGCThreshold":""}`), acceptedSummary, false},
		{"job retention one nanosecond short",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86399999999999ns","EvalGCThreshold":""}`),
			jobNot24(`"86399999999999ns"`), true},
		{"job retention one microsecond short",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86399999999us","EvalGCThreshold":""}`),
			jobNot24(`"86399999999us"`), true},
		{"job retention one micro sign microsecond short",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86399999999\u00b5s","EvalGCThreshold":""}`),
			jobNot24(`"86399999999\u00b5s"`), true},
		{"job retention one greek mu microsecond short",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86399999999\u03bcs","EvalGCThreshold":""}`),
			jobNot24(`"86399999999\u03bcs"`), true},
		{"job retention one millisecond short",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86399999ms","EvalGCThreshold":""}`),
			jobNot24(`"86399999ms"`), true},
		{"job retention one second short",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86399s","EvalGCThreshold":""}`),
			jobNot24(`"86399s"`), true},
		{"evaluation retention with a fractional hour",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"24h","EvalGCThreshold":"1.5h"}`), acceptedSummary, false},
		{"evaluation retention starting with a point",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"24h","EvalGCThreshold":".5h"}`),
			evalBelowFloor(`".5h"`), true},
		{"job retention split across two parts",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"23h60m","EvalGCThreshold":""}`), acceptedSummary, false},
		{"job retention split across seconds and milliseconds",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"86399s1000ms","EvalGCThreshold":""}`), acceptedSummary, false},
		{"config is a non-empty array",
			`{"config":[1],"stats":{"serf":{"encrypted":"true"}}}`,
			`nomad: the /v1/agent/self answer reports config as array [1], not an object; ` + configHint, true},
		{"config is text",
			`{"config":"nomad","stats":{"serf":{"encrypted":"true"}}}`,
			`nomad: the /v1/agent/self answer reports config as string "nomad", not an object; ` + configHint, true},
		{"job retention is null",
			linuxSetupQualifyAgent(`{"JobGCThreshold":null,"EvalGCThreshold":""}`),
			`nomad: the /v1/agent/self answer reports config.Server.JobGCThreshold as null null, not a string duration; ` +
				configHint, true},
		{"job retention is boolean",
			linuxSetupQualifyAgent(`{"JobGCThreshold":true,"EvalGCThreshold":""}`),
			`nomad: the /v1/agent/self answer reports config.Server.JobGCThreshold as boolean true, ` +
				`not a string duration; ` + configHint, true},
		{"job retention is a fractional number",
			linuxSetupQualifyAgent(`{"JobGCThreshold":1.5,"EvalGCThreshold":""}`),
			`nomad: the /v1/agent/self answer reports config.Server.JobGCThreshold as number 1.5, ` +
				`not a string duration; ` + configHint, true},
		{"job retention hint includes its ending",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"48h","EvalGCThreshold":""}`),
			jobNot24(`"48h"`), true},
		{"evaluation retention hint includes its ending",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"24h","EvalGCThreshold":"30m"}`),
			evalBelowFloor(`"30m"`), true},
		{"development mode refused",
			`{"config":{"DevMode":true,"Server":{"JobGCThreshold":"24h","EvalGCThreshold":""}},` +
				`"stats":{"serf":{"encrypted":"true"}}}`,
			`nomad: agent reports DevMode=true; this VM is not a supported profile`, true},
		{"development mode false allowed",
			linuxSetupQualifyAgent(`{"JobGCThreshold":"24h","EvalGCThreshold":""}`), acceptedSummary, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			output, err := runLinuxSetupQualifyProgram(t, program, test.agent, fakeNomadLoopbackHostNetworks,
				`[{"ID":"node-1","Name":"fixture","Status":"ready"}]`, nil)
			if test.refused {
				if err == nil || strings.TrimSuffix(output, "\n") != test.want {
					t.Fatalf("qualify with %s: err=%v output=%q, want refusal %q", test.name, err, output, test.want)
				}
				return
			}
			if err != nil || !strings.Contains(output, test.want) {
				t.Fatalf("qualify with %s: err=%v output=%q, want %q", test.name, err, output, test.want)
			}
		})
	}
}

// ES supports one Nomad client node: its jobs mount folders of the host ES
// prepared and name no node, so a second ready node could receive a run where
// those folders do not exist. Qualification refuses more than one ready node
// before it inspects any node detail, and ignores nodes that are not ready.
func TestLinuxSetupQualifyRefusesMoreThanOneReadyNode(t *testing.T) {
	program := linuxSetupQualifyProgram(t)
	const encryptedAgent = `{"config":{"DevMode":false,"Server":{"JobGCThreshold":"24h","EvalGCThreshold":""}},"stats":{"serf":{"encrypted":"true"}}}`
	const oneReadySummary = "mode=non-dev gossip=encrypted ready_nodes=1 schedulable_nodes=1 fixture:cpu.totalcompute=4000"
	for _, test := range []struct {
		name           string
		nodes          string
		want           string
		refused        bool
		detailRequests int64
	}{
		{"two ready nodes",
			`[{"ID":"node-1","Name":"fixture","Status":"ready"},{"ID":"node-2","Name":"second","Status":"ready"}]`,
			"nomad: 2 ready client nodes (fixture, second); ES supports exactly one: stop the others", true, 0},
		{"one ready node beside one down",
			`[{"ID":"node-1","Name":"fixture","Status":"ready"},{"ID":"node-2","Name":"second","Status":"down"}]`,
			oneReadySummary, false, 1},
		{"one ready node beside one with another status",
			`[{"ID":"node-1","Name":"fixture","Status":"ready"},{"ID":"node-2","Name":"second","Status":1}]`,
			oneReadySummary, false, 1},
		{"no ready nodes", `[]`, "nomad: no ready client nodes", true, 0},
		{"empty node list answer", ``, "nomad: the node list could not be read", true, 0},
		{"unparseable node list answer", `{not json`, "nomad: the node list could not be read", true, 0},
		{"node list is not a JSON list", `{}`, "nomad: the node list is not a JSON list of objects", true, 0},
		{"node list is null", `null`, "nomad: the node list is not a JSON list of objects", true, 0},
		{"node entry is not an object", `["ready"]`, "nomad: the node list is not a JSON list of objects", true, 0},
		{"ready node with an empty or missing name uses its ID",
			`[{"ID":"node-1","Name":"","Status":"ready"},{"ID":"node-2","Status":"ready"}]`,
			"nomad: 2 ready client nodes (node-1, node-2); ES supports exactly one: stop the others", true, 0},
		{"ready node with a non-string name uses its ID",
			`[{"ID":"node-1","Name":7,"Status":"ready"},{"ID":"node-2","Status":"ready"}]`,
			"nomad: 2 ready client nodes (node-1, node-2); ES supports exactly one: stop the others", true, 0},
		{"ready node with no usable name or ID is unknown",
			`[{"Status":"ready"},{"ID":"node-2","Name":"second","Status":"ready"}]`,
			"nomad: 2 ready client nodes (unknown, second); ES supports exactly one: stop the others", true, 0},
		{"ready node with a non-string ID is refused as missing an ID",
			`[{"ID":7,"Name":"fixture","Status":"ready"}]`,
			"fixture=missing-id", true, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			var detailRequests atomic.Int64
			output, err := runLinuxSetupQualifyProgram(t, program, encryptedAgent, fakeNomadLoopbackHostNetworks, test.nodes, &detailRequests)
			if (err != nil) != test.refused || !strings.Contains(output, test.want) {
				t.Fatalf("qualify with %s: %v output=%s", test.name, err, output)
			}
			if got := detailRequests.Load(); got != test.detailRequests {
				t.Fatalf("qualify with %s made %d node detail requests, want %d", test.name, got, test.detailRequests)
			}
		})
	}
}

// Nomad runs as root, so its config and data directories belong to root
// (audit INF-16), and the config is not world-readable.
func TestLinuxSetupKeepsNomadConfigAndDataRootOwned(t *testing.T) {
	body, err := os.ReadFile(filepath.Join(executionPlatformRepoRoot(t), "scripts", "70_linux_setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{
		// Each folder is taken back with install -d and loses any ACL
		// (re-check 48, R48-1); nomad_setup_acl_linux_test.go runs it.
		`sudo install -d -o root -g root -m "$1" "$2"`,
		`nomad_folder_take_back 0755 "${NOMAD_CONFIG_DIR}"`,
		`nomad_folder_take_back 0700 "${NOMAD_DATA_DIR}"`,
		// nomad.hcl is created root:root 0640 (root's umask 027, then
		// chmod) under a temporary name and renamed into place (audit 46,
		// P46-1).
		`sudo sh -c 'umask 027 && rm -f -- "$1" && set -C && cat >"$1" && chmod 0640 -- "$1" && mv -fT -- "$1" "$2"' sh "${tmp}" "$1"`,
		`printf '%s\n' "${config}" | nomad_config_write "${NOMAD_CONFIG_PATH}"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("70_linux_setup.sh is missing %q", want)
		}
	}
	if strings.Contains(text, "nomad:nomad") || strings.Contains(text, "-o nomad") {
		t.Fatal("70_linux_setup.sh still gives the nomad account a Nomad config or data path")
	}
}

func runNomadRuntimePostureCheck(t *testing.T, agentSelf any) (string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent-self.json")
	var body []byte
	if raw, ok := agentSelf.(string); ok {
		body = []byte(raw)
	} else {
		body = mustMarshalJSON(t, agentSelf)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", `source scripts/internal/nomad_acl.sh; nomad_runtime_posture_check "$1"`, "posture", path)
	cmd.Dir = executionPlatformRepoRoot(t)
	output, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

const supportedNomadPostureLine = "nomad: drivers=docker docker_privileged=refused docker_caps=chown,dac_override,fowner,kill,setgid,setpcap,setuid tls=1.3 gossip=encrypted"

// The posture check accepts the supported agent and refuses each loosening of
// the driver allowlist or the Docker plugin limits.
func TestNomadRuntimePostureCheckRefusesLoosenedDockerLimits(t *testing.T) {
	agent := func(edit func(config map[string]any, plugin map[string]any)) map[string]any {
		plugins := supportedNomadDockerPluginAgentConfig()
		config := map[string]any{
			"Client":    map[string]any{"Enabled": true, "Options": map[string]any{"driver.allowlist": "docker"}},
			"Plugins":   plugins,
			"TLSConfig": supportedNomadTLSAgentConfig(),
		}
		if edit != nil {
			edit(config, plugins[0]["Config"].(map[string]any))
		}
		return map[string]any{"config": config, "stats": supportedNomadAgentStats()}
	}
	gossip := func(serf any) map[string]any {
		document := agent(nil)
		if serf == nil {
			delete(document, "stats")
		} else {
			document["stats"] = map[string]any{"serf": serf}
		}
		return document
	}
	if output, err := runNomadRuntimePostureCheck(t, agent(nil)); err != nil || output != supportedNomadPostureLine {
		t.Fatalf("supported agent refused: %v %s", err, output)
	}
	for _, test := range []struct {
		name  string
		agent any
		want  string
	}{
		{"exec also enabled", agent(func(c, _ map[string]any) {
			c["Client"].(map[string]any)["Options"] = map[string]any{"driver.allowlist": "docker,exec"}
		}), "enable only the Docker driver"},
		{"no allowlist", agent(func(c, _ map[string]any) { c["Client"] = map[string]any{"Enabled": true} }), "enable only the Docker driver"},
		{"no plugin block", agent(func(c, _ map[string]any) { delete(c, "Plugins") }), `explicit plugin "docker" block`},
		{"privileged allowed", agent(func(_, p map[string]any) { p["allow_privileged"] = true }), "refuse privileged containers"},
		{"privileged unset", agent(func(_, p map[string]any) { delete(p, "allow_privileged") }), "refuse privileged containers"},
		{"extra capability", agent(func(_, p map[string]any) {
			p["allow_caps"] = []string{"chown", "dac_override", "fowner", "kill", "setgid", "setuid", "setpcap", "sys_admin"}
		}), "allow only capabilities ES's runtime helper uses"},
		{"Docker default capabilities", agent(func(_, p map[string]any) { delete(p, "allow_caps") }), "allow only capabilities ES's runtime helper uses"},
		{"empty capability list", agent(func(_, p map[string]any) { p["allow_caps"] = []string{} }), "allow only capabilities ES's runtime helper uses"},
		{"plain HTTP", agent(func(c, _ map[string]any) { c["TLSConfig"].(map[string]any)["EnableHTTP"] = false }), "TLS 1.3 only"},
		{"plain RPC", agent(func(c, _ map[string]any) { c["TLSConfig"].(map[string]any)["EnableRPC"] = false }), "TLS 1.3 only"},
		{"TLS 1.2 allowed", agent(func(c, _ map[string]any) { c["TLSConfig"].(map[string]any)["TLSMinVersion"] = "tls12" }), "TLS 1.3 only"},
		{"TLS version unset", agent(func(c, _ map[string]any) { c["TLSConfig"].(map[string]any)["TLSMinVersion"] = "" }), "TLS 1.3 only"},
		{"server names not verified", agent(func(c, _ map[string]any) { c["TLSConfig"].(map[string]any)["VerifyServerHostname"] = false }), "TLS 1.3 only"},
		{"RPC upgrade mode", agent(func(c, _ map[string]any) { c["TLSConfig"].(map[string]any)["RPCUpgradeMode"] = true }), "TLS 1.3 only"},
		{"no TLS settings", agent(func(c, _ map[string]any) { delete(c, "TLSConfig") }), "TLS 1.3 only"},
		{"gossip not encrypted", gossip(map[string]any{"encrypted": "false"}), "must encrypt its gossip"},
		{"gossip encryption as a boolean", gossip(map[string]any{"encrypted": true}), "must encrypt its gossip"},
		{"no serf stats", gossip(map[string]any{}), "must encrypt its gossip"},
		{"no stats", gossip(nil), "must encrypt its gossip"},
		{"stats not an object", func() map[string]any { document := agent(nil); document["stats"] = []any{"serf"}; return document }(), "must encrypt its gossip"},
		{"serf stats not an object", gossip("true"), "must encrypt its gossip"},
		{"unreadable answer", "{not json", "the agent configuration could not be read"},
	} {
		t.Run(test.name, func(t *testing.T) {
			output, err := runNomadRuntimePostureCheck(t, test.agent)
			if err == nil || !strings.Contains(output, test.want) {
				t.Fatalf("posture check did not refuse with %q: err=%v output=%s", test.want, err, output)
			}
		})
	}
}

// On a real Nomad started with the supported limits, the posture check
// passes, the node offers only the Docker driver, and ES's own token cannot
// get a privileged container, an extra capability or another driver. Those
// three are all the limits refuse. Host bind mounts as container root, host
// networking, host devices, security_opt (seccomp=unconfined) and, on Nomad
// 2.0.0, the host PID, IPC and user namespaces still run (audit INF-02);
// the configuration docs record them. Nomad 2.1.1 (the CI pin) refuses the
// three host-namespace modes. The host-namespace rows below pin whichever
// side the running Nomad is on.
func TestRealNomadOffersOnlyTheLimitedDockerDriver(t *testing.T) {
	harness := startACLTestNomad(t, nomadHarnessOptions{})
	// startACLTestNomad waits only for a leader; the drivers are read from
	// the registered client node.
	harness.waitReady(t)
	esToken := readNomadTokenFile(t, harness.esTokenFile)
	observerToken := readNomadTokenFile(t, harness.observerTokenFile)

	status, body := nomadRawRequest(t, http.MethodGet, harness.addr+"/v1/agent/self", observerToken, nil)
	if status != http.StatusOK {
		t.Fatalf("observer could not read the agent: HTTP %d %s", status, body)
	}
	if output, err := runNomadRuntimePostureCheck(t, body); err != nil || output != supportedNomadPostureLine {
		t.Fatalf("real agent posture: %v %s", err, output)
	}
	// The fixtures the other checks use must have the real agent's shape for
	// every field those checks read.
	var agentSelf struct {
		Config struct {
			Plugins   []map[string]any `json:"Plugins"`
			TLSConfig map[string]any   `json:"TLSConfig"`
			Version   struct {
				Version string `json:"Version"`
			} `json:"Version"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(body), &agentSelf); err != nil {
		t.Fatalf("decode agent self: %v", err)
	}
	if agentSelf.Config.Version.Version == "" {
		t.Fatalf("real agent reports no version: %s", body)
	}
	// Nomad 2.0 runs the host PID, IPC and user namespace modes that
	// Nomad 2.1 refuses.
	hostNamespacesOpen := strings.HasPrefix(agentSelf.Config.Version.Version, "2.0.")
	for field, want := range supportedNomadTLSAgentConfig() {
		if got := agentSelf.Config.TLSConfig[field]; string(mustMarshalJSON(t, got)) != string(mustMarshalJSON(t, want)) {
			t.Fatalf("real agent TLSConfig.%s = %s, fixture has %s", field, mustMarshalJSON(t, got), mustMarshalJSON(t, want))
		}
	}
	var realDocker map[string]any
	for _, plugin := range agentSelf.Config.Plugins {
		if plugin["Name"] == "docker" {
			realDocker, _ = plugin["Config"].(map[string]any)
		}
	}
	fixture := supportedNomadDockerPluginAgentConfig()[0]["Config"].(map[string]any)
	for field, want := range fixture {
		got := realDocker[field]
		if nested, ok := want.(map[string]any); ok {
			// Nomad 2.1 reports a nested block as an object, Nomad 2.0
			// (the version on the box) as a list holding one object.
			if list, isList := got.([]any); isList && len(list) == 1 {
				got = list[0]
			}
			gotNested, isMap := got.(map[string]any)
			if !isMap {
				t.Fatalf("real agent Docker plugin %s = %s, want an object", field, mustMarshalJSON(t, got))
			}
			for key, value := range nested {
				if string(mustMarshalJSON(t, gotNested[key])) != string(mustMarshalJSON(t, value)) {
					t.Fatalf("real agent Docker plugin %s.%s = %s, fixture has %s", field, key, mustMarshalJSON(t, gotNested[key]), mustMarshalJSON(t, value))
				}
			}
			continue
		}
		if string(mustMarshalJSON(t, got)) != string(mustMarshalJSON(t, want)) {
			t.Fatalf("real agent Docker plugin %s = %s, fixture has %s", field, mustMarshalJSON(t, got), mustMarshalJSON(t, want))
		}
	}

	status, body = nomadRawRequest(t, http.MethodGet, harness.addr+"/v1/nodes", observerToken, nil)
	var nodes []struct {
		ID string `json:"ID"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(body), &nodes) != nil || len(nodes) != 1 {
		t.Fatalf("list nodes: HTTP %d %s", status, body)
	}
	status, body = nomadRawRequest(t, http.MethodGet, harness.addr+"/v1/node/"+nodes[0].ID, observerToken, nil)
	var node struct {
		Drivers map[string]struct {
			Detected bool `json:"Detected"`
			Healthy  bool `json:"Healthy"`
		} `json:"Drivers"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(body), &node) != nil {
		t.Fatalf("read node: HTTP %d %s", status, body)
	}
	for name, driver := range node.Drivers {
		if name != "docker" && (driver.Detected || driver.Healthy) {
			t.Fatalf("node offers driver %s", name)
		}
	}
	if docker := node.Drivers["docker"]; !docker.Detected || !docker.Healthy {
		t.Fatal("node does not offer a healthy Docker driver")
	}

	// The supported client config pins the node's host network to loopback,
	// and the operators' placement check passes on it: ES's job shapes
	// (network mode none and bridge, no Nomad network block) plan with ES's
	// token in ES's namespace.
	esConfig := filepath.Join(t.TempDir(), "es.json")
	if err := os.WriteFile(esConfig, mustMarshalJSON(t, map[string]any{"nomad": map[string]any{"datacenter": "dc1"}}), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := runNomadACLTool(t, "placement", "--addr", harness.addr, "--ca-file", harness.tls.caFile, "--es-token-file", harness.esTokenFile,
		"--observer-token-file", harness.observerTokenFile, "--es-config", esConfig, "--wait-seconds", "30"); err != nil ||
		!strings.Contains(output, "nomad placement: ok (host-mode network on ") {
		t.Fatalf("placement check on the supported client config: %v output=%s", err, output)
	}

	job := func(id string, driver string, config map[string]any) []byte {
		return mustMarshalJSON(t, map[string]any{"Job": map[string]any{
			"ID": id, "Name": id, "Type": "batch", "Namespace": nomadACLNamespace, "Datacenters": []string{"dc1"},
			"TaskGroups": []map[string]any{{
				"Name": "probe", "Count": 1,
				"RestartPolicy":    map[string]any{"Attempts": 0, "Mode": "fail"},
				"ReschedulePolicy": map[string]any{"Attempts": 0, "Unlimited": false},
				"Tasks": []map[string]any{{
					"Name": "probe", "Driver": driver, "Config": config,
					"Resources": map[string]any{"CPU": 100, "MemoryMB": 64},
				}},
			}},
		}})
	}
	type dockerLimitCase struct {
		id, driver string
		config     map[string]any
		taskEvent  string
	}
	refusals := []dockerLimitCase{
		{"limit-privileged", "docker", map[string]any{"image": "alpine:3.20", "command": "/bin/true", "privileged": true}, "Docker privileged mode is disabled on this Nomad agent"},
		{"limit-capability", "docker", map[string]any{"image": "alpine:3.20", "command": "/bin/true", "cap_add": []string{"sys_admin"}}, "driver does not allow the following capabilities: sys_admin"},
		{"limit-exec", "exec", map[string]any{"command": "/bin/true"}, ""},
		{"limit-raw-exec", "raw_exec", map[string]any{"command": "/bin/true"}, ""},
	}
	// The host-namespace modes: refused on Nomad 2.1, run on Nomad 2.0, as
	// the configuration docs say.
	var hostNamespaceRuns []dockerLimitCase
	for _, mode := range []string{"pid_mode", "ipc_mode", "userns_mode"} {
		hostMode := dockerLimitCase{
			id: "host-" + strings.TrimSuffix(mode, "_mode"), driver: "docker",
			config:    map[string]any{"image": "alpine:3.20", "command": "/bin/true", mode: "host"},
			taskEvent: `cannot apply "` + mode + `" configuration`,
		}
		if hostNamespacesOpen {
			hostNamespaceRuns = append(hostNamespaceRuns, hostMode)
		} else {
			refusals = append(refusals, hostMode)
		}
	}
	for _, refusal := range append(append([]dockerLimitCase{}, refusals...), hostNamespaceRuns...) {
		status, body := nomadRawRequest(t, http.MethodPost, harness.addr+"/v1/jobs?namespace="+nomadACLNamespace, esToken, job(refusal.id, refusal.driver, refusal.config))
		if status != http.StatusOK {
			t.Fatalf("register %s: HTTP %d %s", refusal.id, status, body)
		}
		id := refusal.id
		t.Cleanup(func() {
			_, _ = nomadRawRequest(t, http.MethodDelete, harness.addr+"/v1/job/"+id+"?namespace="+nomadACLNamespace+"&purge=true", harness.managementToken, nil)
		})
	}
	for _, refusal := range refusals {
		deadline := time.Now().Add(30 * time.Second)
		for {
			if refusal.taskEvent != "" {
				_, body := nomadRawRequest(t, http.MethodGet, harness.addr+"/v1/job/"+refusal.id+"/allocations?namespace="+nomadACLNamespace, esToken, nil)
				var allocations []struct {
					ClientStatus string `json:"ClientStatus"`
					TaskStates   map[string]struct {
						Events []struct {
							DisplayMessage string `json:"DisplayMessage"`
						} `json:"Events"`
					} `json:"TaskStates"`
				}
				_ = json.Unmarshal([]byte(body), &allocations)
				refused := false
				for _, allocation := range allocations {
					if allocation.ClientStatus == "complete" {
						t.Fatalf("%s ran", refusal.id)
					}
					for _, state := range allocation.TaskStates {
						for _, event := range state.Events {
							refused = refused || strings.Contains(event.DisplayMessage, refusal.taskEvent)
						}
					}
				}
				if refused {
					break
				}
			} else {
				_, body := nomadRawRequest(t, http.MethodGet, harness.addr+"/v1/job/"+refusal.id+"/evaluations?namespace="+nomadACLNamespace, esToken, nil)
				var evaluations []struct {
					FailedTGAllocs map[string]struct {
						ConstraintFiltered map[string]int `json:"ConstraintFiltered"`
					} `json:"FailedTGAllocs"`
				}
				_ = json.Unmarshal([]byte(body), &evaluations)
				missing := false
				for _, evaluation := range evaluations {
					for _, failed := range evaluation.FailedTGAllocs {
						missing = missing || failed.ConstraintFiltered["missing drivers"] > 0
					}
				}
				if missing {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s was not refused by the Docker limits within 30s", refusal.id)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	for _, run := range hostNamespaceRuns {
		deadline := time.Now().Add(60 * time.Second)
		for {
			_, body := nomadRawRequest(t, http.MethodGet, harness.addr+"/v1/job/"+run.id+"/allocations?namespace="+nomadACLNamespace, esToken, nil)
			var allocations []struct {
				ClientStatus string `json:"ClientStatus"`
			}
			_ = json.Unmarshal([]byte(body), &allocations)
			ran := false
			for _, allocation := range allocations {
				if allocation.ClientStatus == "failed" {
					t.Fatalf("%s failed on Nomad %s, which the configuration docs say runs it: %s", run.id, agentSelf.Config.Version.Version, body)
				}
				ran = ran || allocation.ClientStatus == "complete"
			}
			if ran {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s did not run on Nomad %s within 60s: %s", run.id, agentSelf.Config.Version.Version, body)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
}
