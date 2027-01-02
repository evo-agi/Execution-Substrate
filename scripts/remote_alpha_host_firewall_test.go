package scripts_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// Tests for scripts/remote_alpha_host_firewall.sh and its internal files.
// The contract is .docs/system_overview/remote_supported_host_alpha.md,
// section "Remote Alpha Host Firewall".

func remoteAlphaHostFirewallScript() string {
	return filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_host_firewall.sh")
}

// hostFirewallBaseEnv returns the process environment without any
// REMOTE_ALPHA_HOST_FIREWALL_* value, with fakeBin (when set) first on PATH,
// plus the fixed test settings and then extra.
func hostFirewallBaseEnv(t *testing.T, fakeBin string, extra ...string) []string {
	t.Helper()
	dir := t.TempDir()
	settings := map[string]string{
		"REMOTE_ALPHA_HOST_FIREWALL_SSH_SOURCES":           "10.0.0.0/24 fe80::/10",
		"REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS":       "10.0.0.30/32",
		"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_DNS_SERVERS": "10.0.0.1",
		"REMOTE_ALPHA_HOST_FIREWALL_DOCKER_DAEMON_JSON":    filepath.Join(dir, "absent-daemon.json"),
		"REMOTE_ALPHA_HOST_FIREWALL_RESOLV_CONF":           filepath.Join(dir, "absent-resolv.conf"),
		"REMOTE_ALPHA_HOST_FIREWALL_SYSTEMD_RESOLV_CONF":   filepath.Join(dir, "absent-systemd-resolv.conf"),
		"REMOTE_ALPHA_HOST_FIREWALL_SETTINGS_FILE":         filepath.Join(dir, "absent-settings.env"),
	}
	for key, value := range hostFirewallSSHDFixture(t, dir) {
		settings[key] = value
	}
	for _, entry := range extra {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("bad env entry %q", entry)
		}
		settings[key] = value
	}
	var env []string
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "REMOTE_ALPHA_HOST_FIREWALL_") {
			continue
		}
		if key == "PATH" && fakeBin != "" {
			value = fakeBin + string(os.PathListSeparator) + value
		}
		env = append(env, key+"="+value)
	}
	for key, value := range settings {
		env = append(env, key+"="+value)
	}
	return env
}

// hostFirewallSSHDFixture writes a small sshd configuration tree shaped like
// Ubuntu's (sshd_config includes sshd_config.d/*.conf first, and a later
// drop-in turns passwords on) and returns the settings that point at it.
// sshd_config itself turns keyboard-interactive login and X11 forwarding on,
// so every check sees the drop-in's own values win.
func hostFirewallSSHDFixture(t *testing.T, dir string) map[string]string {
	t.Helper()
	sshdDir := filepath.Join(dir, "ssh")
	dropInDir := filepath.Join(sshdDir, "sshd_config.d")
	if err := os.MkdirAll(dropInDir, 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(sshdDir, "sshd_config")
	writeFile(t, config, []byte("Include "+dropInDir+"/*.conf\nKbdInteractiveAuthentication yes\nX11Forwarding yes\nUsePAM yes\n"), 0o644)
	writeFile(t, filepath.Join(dropInDir, "50-cloud-init.conf"), []byte("PasswordAuthentication yes\n"), 0o644)
	return map[string]string{
		"REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG":  config,
		"REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN": filepath.Join(dropInDir, "00-execution-substrate-host-access.conf"),
		"REMOTE_ALPHA_HOST_FIREWALL_SSHD_SERVICE": "ssh.service",
	}
}

// hostFirewallFakeSSHD emulates sshd -t and -T for the tests that do not
// need the real sshd: first value wins, Include globs are expanded in place,
// a Match Address block (exact addresses only) ends at the end of its file.
// FAKE_SSHD_T_FAIL makes -t fail; FAKE_SSHD_WRONG_FOR=<config> makes -T on
// that config report passwords on for every address. It runs under Bash 3.2,
// the /bin/bash of macOS, so it keeps the three settings it reports in an
// indexed array and lowers case with tr.
const hostFirewallFakeSSHD = `#!/bin/bash
mode="" config="" spec=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -t|-T) mode=$1; shift ;;
    -f) config=$2; shift 2 ;;
    -C) spec=$2; shift 2 ;;
    *) shift ;;
  esac
done
if [[ "$mode" == "-t" ]]; then
  [[ -n "${FAKE_SSHD_T_FAIL:-}" ]] && { echo "fake sshd: bad configuration" >&2; exit 1; }
  exit 0
fi
addr=${spec##*addr=}
expand() {
  local line g
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ ^Include[[:space:]]+(.*)$ ]]; then
      for g in ${BASH_REMATCH[1]}; do [[ -f "$g" ]] && expand "$g"; done
    else
      printf '%s\n' "$line"
    fi
  done <"$1"
  echo "#END-OF-FILE"
}
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
keys=(passwordauthentication kbdinteractiveauthentication x11forwarding)
slot() {
  local i
  for i in 0 1 2; do [[ "$1" == "${keys[i]}" ]] && { echo "$i"; return; }; done
}
global=() inmatch=()
in_match=0 matched=0
while IFS= read -r line; do
  [[ "$line" == "#END-OF-FILE" ]] && { in_match=0; continue; }
  line="${line#"${line%%[![:space:]]*}"}"
  [[ -z "$line" || "$line" == \#* ]] && continue
  key=$(lower "${line%%[[:space:]]*}"); value=$(lower "${line#*[[:space:]]}")
  if [[ "$key" == match ]]; then
    in_match=1; matched=0
    IFS=, read -ra nets <<<"${value#address }"
    for n in "${nets[@]}"; do [[ "$n" == "$addr" || "$n" == "$addr/32" || "$n" == "$addr/128" ]] && matched=1; done
    continue
  fi
  i=$(slot "$key")
  [[ -z "$i" ]] && continue
  if (( in_match )); then
    (( matched )) && [[ -z "${inmatch[i]+x}" ]] && inmatch[i]=$value
    continue
  fi
  [[ -z "${global[i]+x}" ]] && global[i]=$value
done < <(expand "$config")
for i in 0 1 2; do
  k=${keys[i]}
  v=${inmatch[i]:-${global[i]:-yes}}
  [[ -n "${FAKE_SSHD_WRONG_FOR:-}" && "$config" == "$FAKE_SSHD_WRONG_FOR" && "$k" == passwordauthentication ]] && v=yes
  [[ -n "${FAKE_SSHD_KBD_ANY:-}" && "$k" == kbdinteractiveauthentication ]] && v=yes
  [[ -n "${FAKE_SSHD_X11_ANY:-}" && "$k" == x11forwarding ]] && v=yes
  echo "$k $v"
done
`

func runHostFirewall(t *testing.T, env []string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command("/bin/bash", append([]string{remoteAlphaHostFirewallScript()}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run host firewall %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func runHostFirewallPython(t *testing.T, env []string, stdin string, args ...string) (string, int) {
	t.Helper()
	// Through the shell file, so the Python sees the same settings defaults
	// as the script does.
	internal := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_host_firewall.sh")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\nremote_alpha_host_firewall_defaults\nremote_alpha_host_firewall_py \"$@\"\n", internal)
	cmd := exec.Command("/bin/bash", append([]string{"-c", script, "host-firewall-py"}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	output, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run host firewall python %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return string(output), code
}

func TestRemoteAlphaHostFirewallRenderMatchesGolden(t *testing.T) {
	t.Parallel()
	stdout, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, ""), "--render")
	if code != 0 {
		t.Fatalf("render exit %d\nstderr=%s", code, stderr)
	}
	golden := mustRead(t, filepath.Join(executionSubstrateRepoRoot, "testdata", "remote_alpha_host_firewall", "ruleset.golden.nft"))
	if stdout != golden {
		t.Fatalf("rendered ruleset differs from testdata/remote_alpha_host_firewall/ruleset.golden.nft\n--- got ---\n%s", stdout)
	}

	unit, code := runHostFirewallPython(t, hostFirewallBaseEnv(t, ""), "", "render-unit", "/etc/execution-substrate/host-firewall/es-host-firewall.nft", "/usr/sbin/nft")
	if code != 0 {
		t.Fatalf("render-unit exit %d: %s", code, unit)
	}
	goldenUnit := mustRead(t, filepath.Join(executionSubstrateRepoRoot, "testdata", "remote_alpha_host_firewall", "es-host-firewall.service.golden"))
	if unit != goldenUnit {
		t.Fatalf("rendered unit differs from testdata/remote_alpha_host_firewall/es-host-firewall.service.golden\n--- got ---\n%s", unit)
	}
}

func TestRemoteAlphaHostFirewallRulesetInvariants(t *testing.T) {
	t.Parallel()
	stdout, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, "",
		"REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS=10.0.0.30 2001:db8::30",
		"REMOTE_ALPHA_HOST_FIREWALL_SSH_SOURCES=10.0.0.0/24",
	), "--render")
	if code != 0 {
		t.Fatalf("render exit %d\nstderr=%s", code, stderr)
	}
	assertContainsAll(t, "ruleset", stdout,
		// Only our two tables get new rules, in one transaction, and they
		// keep their chains.
		"table inet es_host_firewall\nflush table inet es_host_firewall\ntable bridge es_host_firewall\nflush table bridge es_host_firewall\n\ntable inet es_host_firewall {\n",
		// Inbound default deny, loopback first.
		"type filter hook input priority filter - 10; policy drop;\n\t\tiifname \"lo\" accept",
		// Containers reach only Vault on the box.
		"ip daddr 172.17.0.1 tcp dport 8200 accept\n\t\tcounter name \"container_to_host\" drop",
		// LAN callers: IPv4 and IPv6 forms of the setting, exact host addresses.
		"ip saddr { 10.0.0.30/32 } tcp dport { 8444, 8445 } accept",
		"ip6 saddr { 2001:db8::30/128 } tcp dport { 8444, 8445 } accept",
		"ip saddr { 10.0.0.0/24 } tcp dport 22 accept",
		// Private destinations are dropped for container egress.
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
		"fc00::/7", "fe80::/10",
		// Invalid packets are dropped before anything is accepted, and echo
		// requests are rate-limited.
		"ct state invalid counter name \"invalid_in\" drop",
		"icmp type echo-request limit rate 10/second accept",
		// Layer-2 isolation: the bridge table's forward chain, the last
		// chain of the file, holds one rule that drops every frame from one
		// bridge port to another (IPv4 whatever its addresses, IPv6,
		// VLAN-tagged frames, ARP).
		"type filter hook forward priority filter - 10; policy accept;\n\t\tcounter name \"container_to_container\" drop\n\t}\n}\n",
		// Nothing new is forwarded into a container, published ports included.
		"oifname \"docker0\" ct state new counter name \"into_container\" drop",
		"oifname \"nomad\" ct state new counter name \"into_container\" drop",
		// The box's own connections to Vault keep the bridge address as their
		// source: an identity snat, before Docker's masquerade (srcnat), as
		// the last chain of the inet table.
		"\tchain host_to_vault_source {\n\t\ttype nat hook postrouting priority srcnat - 10; policy accept;\n"+
			"\t\toifname \"lo\" ip saddr 172.17.0.1 ip daddr 172.17.0.1 tcp dport 8200 counter name \"host_to_vault_source_kept\" snat ip to 172.17.0.1\n\t}\n}\n",
	)
	assertContainsNone(t, "ruleset", stdout,
		"flush ruleset", "delete ",
		"ip6 saddr { fe80::/10 } tcp dport 22",
		"policy drop;\n\t\tiifname \"docker0\"",
		"ip saddr 172.17.0.0/16 ip daddr 172.17.0.0/16",
		"ct status",
	)
	// The invalid-state drop comes before replies are accepted.
	input := stdout[strings.Index(stdout, "type filter hook input"):]
	if invalid, accept := strings.Index(input, "ct state invalid"), strings.Index(input, "ct state { established, related } accept"); invalid < 0 || accept < 0 || invalid > accept {
		t.Fatalf("the invalid-state drop must precede the reply accept: invalid=%d accept=%d", invalid, accept)
	}
	// The only address rewrite is the identity snat for the box's own
	// connections to Vault.
	var rules []string
	for _, line := range strings.Split(stdout, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			rules = append(rules, trimmed)
		}
	}
	// Loading gives the chains that are there new rules and keeps them, so
	// --apply refuses over a chain that the ruleset lacks or has elsewhere.
	var places []string
	for _, rule := range rules {
		switch {
		case strings.HasPrefix(rule, "chain "), strings.HasPrefix(rule, "counter ") && strings.HasSuffix(rule, " {"):
			places = append(places, strings.TrimSuffix(rule, " {"))
		case strings.HasPrefix(rule, "type "):
			places[len(places)-1] += ": " + rule
		}
	}
	if want := []string{
		"counter container_to_private", "counter container_to_host", "counter into_container", "counter lan_to_host", "counter invalid_in", "counter host_to_vault_source_kept",
		"chain input: type filter hook input priority filter - 10; policy drop;", "chain container_to_host", "chain lan_to_host",
		"chain forward: type filter hook forward priority filter - 10; policy accept;", "chain container_egress",
		"chain host_to_vault_source: type nat hook postrouting priority srcnat - 10; policy accept;",
		"counter container_to_container", "chain forward: type filter hook forward priority filter - 10; policy accept;",
	}; !slices.Equal(places, want) {
		t.Fatalf("the chains or counters changed: a host with the version before needs a way to these that leaves no moment without rules; build it, then change this list\n got %q\nwant %q", places, want)
	}
	nat := 0
	for _, rule := range rules {
		// A packet can miss an entry of a list while the rules change. In a
		// rule that accepts what is on the list, this drops the packet.
		if strings.Contains(rule, "}") && rule != "}" && (!strings.HasSuffix(rule, " accept") || strings.Contains(rule, "!=")) || strings.Contains(rule, "@") {
			t.Errorf("a rule with a list may only accept what is on it: %q", rule)
		}
		for _, statement := range []string{"masquerade", "dnat to", "redirect", "snat to", "dnat ip", "dnat ip6"} {
			if strings.Contains(rule, statement) {
				t.Errorf("unexpected address rewrite %q in rule %q", statement, rule)
			}
		}
		if strings.Contains(rule, " snat ") {
			nat++
		}
	}
	if nat != 1 {
		t.Fatalf("exactly one snat rule (the identity snat for the box's Vault connections), got %d", nat)
	}

	// An IPv6 Vault address renders the same rules for ip6.
	v6, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, "", "REMOTE_ALPHA_HOST_FIREWALL_VAULT_ADDRESS=fd00:17::1"), "--render")
	if code != 0 {
		t.Fatalf("render with an IPv6 Vault address: exit %d\nstderr=%s", code, stderr)
	}
	assertContainsAll(t, "ruleset with an IPv6 Vault address", v6,
		"ip6 daddr fd00:17::1 tcp dport 8200 accept",
		"oifname \"lo\" ip6 saddr fd00:17::1 ip6 daddr fd00:17::1 tcp dport 8200 counter name \"host_to_vault_source_kept\" snat ip6 to [fd00:17::1]",
	)
	// The DNS exception comes before the private-range drop.
	dnsIndex := strings.Index(stdout, "ip daddr { 10.0.0.1 } udp dport 53 accept")
	dropIndex := strings.Index(stdout, "counter name \"container_to_private\" drop")
	if dnsIndex < 0 || dropIndex < 0 || dnsIndex > dropIndex {
		t.Fatalf("DNS exception must precede the private-range drop: dns=%d drop=%d", dnsIndex, dropIndex)
	}
}

// TestRemoteAlphaHostFirewallHostVaultSource checks the source check against
// a local listener standing in for Vault: kept when Vault sees its own
// address, unknown when nothing listens or the address is not local. The
// rewritten case needs a NAT rule and runs in the real-kernel lab.
func TestRemoteAlphaHostFirewallHostVaultSource(t *testing.T) {
	// Not parallel: it picks a loopback port with a listener, closes it, and expects the port to refuse.
	for _, c := range []struct{ name, network, address string }{
		{"ipv4", "tcp4", "127.0.0.1"},
		{"ipv6", "tcp6", "::1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if runtime.GOOS != "linux" {
				t.Skip("reads /proc/net/tcp; the box is Linux")
			}
			listener, err := net.Listen(c.network, net.JoinHostPort(c.address, "0"))
			if err != nil {
				if c.name == "ipv6" {
					t.Skipf("no IPv6 loopback here (%v): the /proc/net/tcp6 path is not exercised", err)
				}
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					_ = conn.Close()
				}
			}()
			env := hostFirewallBaseEnv(t, "",
				"REMOTE_ALPHA_HOST_FIREWALL_VAULT_ADDRESS="+c.address,
				fmt.Sprintf("REMOTE_ALPHA_HOST_FIREWALL_VAULT_PORT=%d", port),
			)
			output, code := runHostFirewallPython(t, env, "", "host-vault-source")
			if code != 0 || strings.TrimSpace(output) != "host to Vault source: kept (Vault sees "+c.address+")" {
				t.Fatalf("with a listener: exit %d\n%s", code, output)
			}
			_ = listener.Close()
			output, code = runHostFirewallPython(t, env, "", "host-vault-source")
			if code != 9 || !strings.Contains(output, fmt.Sprintf("host to Vault source: unknown (no connection to %s:%d: ConnectionRefusedError)", c.address, port)) {
				t.Fatalf("without a listener: exit %d\n%s", code, output)
			}
		})
	}
	// 192.0.2.1 (TEST-NET-1) is not an address of this host: nothing is tried.
	output, code := runHostFirewallPython(t, hostFirewallBaseEnv(t, "", "REMOTE_ALPHA_HOST_FIREWALL_VAULT_ADDRESS=192.0.2.1"), "", "host-vault-source")
	if code != 9 || strings.TrimSpace(output) != "host to Vault source: unknown (192.0.2.1 is not an address of this host)" {
		t.Fatalf("with a non-local Vault address: exit %d\n%s", code, output)
	}
}

func TestRemoteAlphaHostFirewallRejectsInvalidSettings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		env   []string
		error string
	}{
		{"callers unset", []string{"REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS="}, "SERVICE_CALLERS must name at least one"},
		{"callers whole internet", []string{"REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS=0.0.0.0/0"}, "would match every address"},
		{"callers injection", []string{"REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS=10.0.0.30;flush"}, "is not an address or network"},
		{"callers host bits", []string{"REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS=10.0.0.30/24"}, "host bits zero"},
		{"ssh sources empty", []string{"REMOTE_ALPHA_HOST_FIREWALL_SSH_SOURCES= "}, "SSH_SOURCES must name at least one"},
		{"password source outside", []string{"REMOTE_ALPHA_HOST_FIREWALL_SSH_PASSWORD_SOURCES=10.0.1.1/32"}, "is not inside SSH_SOURCES"},
		{"password source wrong version", []string{"REMOTE_ALPHA_HOST_FIREWALL_SSH_PASSWORD_SOURCES=2001:db8::1/128"}, "is not inside SSH_SOURCES"},
		// No built-in range: every LAN has its own.
		{"ssh sources unset", []string{"REMOTE_ALPHA_HOST_FIREWALL_SSH_SOURCES="}, "SSH_SOURCES must name at least one"},
		{"service port is ssh", []string{"REMOTE_ALPHA_HOST_FIREWALL_SERVICE_PORTS=22 8445"}, "must not contain SSH_PORT"},
		{"service ports empty", []string{"REMOTE_ALPHA_HOST_FIREWALL_SERVICE_PORTS= "}, "SERVICE_PORTS must name at least one port"},
		{"port out of range", []string{"REMOTE_ALPHA_HOST_FIREWALL_VAULT_PORT=70000"}, "outside 1-65535"},
		{"port 65536", []string{"REMOTE_ALPHA_HOST_FIREWALL_VAULT_PORT=65536"}, "outside 1-65535"},
		{"port zero", []string{"REMOTE_ALPHA_HOST_FIREWALL_VAULT_PORT=0"}, "outside 1-65535"},
		{"interface list empty", []string{"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_INTERFACES= "}, "must name at least one interface"},
		{"interface with quote", []string{"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_INTERFACES=docker0 eth\"0"}, "is not an interface name"},
		{"interface too long", []string{"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_INTERFACES=abcdefghijklmnop"}, "is not an interface name"},
		{"interface star inside", []string{"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_INTERFACES=br*x"}, "is not an interface name"},
		{"interface 15 with star", []string{"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_INTERFACES=abcdefghijklmno*"}, "is not an interface name"},
		{"dns loopback", []string{"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_DNS_SERVERS=127.0.0.53"}, "loopback resolver"},
		{"dns mapped loopback", []string{"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_DNS_SERVERS=::ffff:127.0.0.1"}, "loopback resolver"},
		{"vault network", []string{"REMOTE_ALPHA_HOST_FIREWALL_VAULT_ADDRESS=172.17.0.1/16"}, "is not an IP address"},
		{"accept token", []string{"REMOTE_ALPHA_HOST_FIREWALL_ACCEPT_BLOCKED_LISTENERS=tcp:5353"}, "tcp/PORT or udp/PORT"},
		{"rollback too short", []string{"REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS=5"}, "ROLLBACK_SECONDS must be 60 to 1800"},
		{"rollback below floor", []string{"REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS=59"}, "ROLLBACK_SECONDS must be 60 to 1800"},
		{"state dir relative", []string{"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR=etc/x"}, "is not a plain absolute path"},
		{"state dir dotdot", []string{"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR=/etc/../tmp"}, "is not a plain absolute path"},
		{"settings path relative", []string{"REMOTE_ALPHA_HOST_FIREWALL_SETTINGS_FILE=etc/settings.env"}, "is not a plain absolute path"},
		{"sshd dropin suffix", []string{"REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN=/etc/ssh/sshd_config.d/00-x.conf.bak"}, "must end in .conf"},
	}
	for _, tc := range cases {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			stdout, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, "", tc.env...), "--render")
			if code != 2 {
				t.Fatalf("expected exit 2, got %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
			}
			if !strings.Contains(stderr, tc.error) {
				t.Fatalf("expected error containing %q, got %q", tc.error, stderr)
			}
			if strings.TrimSpace(stdout) != "" {
				t.Fatalf("a refused render must print no ruleset, got %q", stdout)
			}
		})
	}
}

func TestRemoteAlphaHostFirewallSettingsFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	settingsFile := filepath.Join(dir, "settings.env")
	// Base env without SERVICE_CALLERS, so the file has to supply it.
	env := func(extra ...string) []string {
		all := hostFirewallBaseEnv(t, "", "REMOTE_ALPHA_HOST_FIREWALL_SETTINGS_FILE="+settingsFile)
		kept := all[:0]
		for _, entry := range all {
			if !strings.HasPrefix(entry, "REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS=") {
				kept = append(kept, entry)
			}
		}
		return append(kept, extra...)
	}

	// Without the file and without the variable, SERVICE_CALLERS is missing.
	if _, stderr, code := runHostFirewall(t, env(), "--render"); code != 2 || !strings.Contains(stderr, "SERVICE_CALLERS") {
		t.Fatalf("expected refusal without SERVICE_CALLERS, got exit %d: %s", code, stderr)
	}

	// The file supplies the host's values; comments, blank lines, quoted and
	// unquoted values are accepted.
	writeFile(t, settingsFile, []byte("# Devices that may reach ES and AGS.\nSERVICE_CALLERS=\"10.0.0.20/32 10.0.0.21\"\n\n  # indented comment\nSERVICE_PORTS=8444 8445\n"), 0o644)
	stdout, stderr, code := runHostFirewall(t, env(), "--render")
	if code != 0 {
		t.Fatalf("render with settings file: exit %d: %s", code, stderr)
	}
	assertContainsAll(t, "settings file values", stdout,
		"ip saddr { 10.0.0.20/32, 10.0.0.21/32 } tcp dport { 8444, 8445 } accept",
	)

	// A non-empty environment variable wins over the file.
	stdout, _, code = runHostFirewall(t, env("REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS=10.0.0.99/32"), "--render")
	if code != 0 || !strings.Contains(stdout, "ip saddr { 10.0.0.99/32 } tcp dport") || strings.Contains(stdout, "10.0.0.20") {
		t.Fatalf("expected the environment to win over the file, got exit %d\n%s", code, stdout)
	}

	// Refusals: the file is parsed, never sourced.
	marker := filepath.Join(dir, "sourced-marker")
	for _, tc := range []struct {
		name, content, want string
	}{
		{"unknown name", "SERVICE_CALLERS=10.0.0.20/32\nSTATE_DIR=/tmp\n", "unknown setting STATE_DIR"},
		// Retired: the bridge table drops every frame between bridge ports,
		// so no subnet list decides layer-2 isolation any more.
		{"retired bridge subnets", "SERVICE_CALLERS=10.0.0.20/32\nCONTAINER_BRIDGE_SUBNETS=172.17.0.0/16\n", "unknown setting CONTAINER_BRIDGE_SUBNETS"},
		{"set twice", "SERVICE_CALLERS=10.0.0.20/32\nSERVICE_CALLERS=10.0.0.0/24\n", "SERVICE_CALLERS is set twice"},
		{"not an assignment", "SERVICE_CALLERS 10.0.0.20/32\n", "expected NAME="},
		{"command substitution", "SERVICE_CALLERS=\"$(touch " + marker + ")\"\n", "not allowed"},
		{"backquote", "SERVICE_CALLERS=`touch " + marker + "`\n", "not allowed"},
		{"inner quote", "SERVICE_CALLERS=\"10.0.0.20/32\" \"x\"\n", "not allowed"},
		{"single quotes", "SERVICE_CALLERS='10.0.0.20/32'\n", "not allowed"},
		{"backslash", "SERVICE_CALLERS=10.0.0.20/32\\\n", "not allowed"},
		{"lower case name", "service_callers=10.0.0.20/32\n", "expected NAME="},
	} {
		writeFile(t, settingsFile, []byte(tc.content), 0o644)
		_, stderr, code := runHostFirewall(t, env(), "--render")
		if code != 2 || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: expected exit 2 with %q, got exit %d: %s", tc.name, tc.want, code, stderr)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("a settings file value was executed")
	}

	// A symlink is refused.
	target := filepath.Join(dir, "target.env")
	writeFile(t, target, []byte("SERVICE_CALLERS=10.0.0.20/32\n"), 0o644)
	if err := os.Remove(settingsFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, settingsFile); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runHostFirewall(t, env(), "--render"); code != 2 || !strings.Contains(stderr, "not a regular file") {
		t.Fatalf("expected symlink refusal, got exit %d: %s", code, stderr)
	}
	if err := os.Remove(settingsFile); err != nil {
		t.Fatal(err)
	}

	// Run as root, the file must belong to root and not be group or world
	// writable.
	if os.Geteuid() == 0 {
		writeFile(t, settingsFile, []byte("SERVICE_CALLERS=10.0.0.20/32\n"), 0o664)
		if err := os.Chmod(settingsFile, 0o664); err != nil {
			t.Fatal(err)
		}
		if _, stderr, code := runHostFirewall(t, env(), "--render"); code != 2 || !strings.Contains(stderr, "must belong to root and not be writable") {
			t.Fatalf("expected refusal of a group-writable settings file, got exit %d: %s", code, stderr)
		}
		if err := os.Chmod(settingsFile, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(settingsFile, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if _, stderr, code := runHostFirewall(t, env(), "--render"); code != 2 || !strings.Contains(stderr, "must belong to root") {
			t.Fatalf("expected refusal of a settings file owned by another user, got exit %d: %s", code, stderr)
		}
	}
}

func TestRemoteAlphaHostFirewallSettingsFilePrecedenceAndEdges(t *testing.T) {
	t.Parallel()
	settingsFile := filepath.Join(t.TempDir(), "settings.env")
	var env []string
	for _, entry := range hostFirewallBaseEnv(t, "", "REMOTE_ALPHA_HOST_FIREWALL_SETTINGS_FILE="+settingsFile) {
		if key, _, _ := strings.Cut(entry, "="); key == "REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS" ||
			key == "REMOTE_ALPHA_HOST_FIREWALL_SERVICE_PORTS" || key == "REMOTE_ALPHA_HOST_FIREWALL_SSH_PORT" {
			continue
		}
		env = append(env, entry)
	}
	writeFile(t, settingsFile, []byte("SERVICE_CALLERS=\"10.0.0.20/32 10.0.0.20/32\"\nSERVICE_PORTS=9445 9445\nSSH_PORT=2222\nROLLBACK_SECONDS=60\n"), 0o644)
	stdout := hostFirewallRun(t, env, "--render")
	if !strings.Contains(stdout, "#   ssh_port = 2222") || !strings.Contains(stdout, "#   service_ports = 9445") ||
		!strings.Contains(stdout, "ip saddr { 10.0.0.20/32 } tcp dport { 9445 } accept") || strings.Contains(stdout, "8444") {
		t.Fatalf("settings file must win over defaults and dedupe: %s", stdout)
	}
	writeFile(t, settingsFile, []byte("SERVICE_CALLERS=10.0.0.20/32\r\n"), 0o644)
	hostFirewallMustFail(t, env, "--render", 2, "not allowed")
	writeFile(t, settingsFile, []byte("SERVICE_CALLERS=10.0.0.20/32"), 0o644)
	if stdout := hostFirewallRun(t, env, "--render"); !strings.Contains(stdout, "10.0.0.20/32") {
		t.Fatalf("a last line without a newline must be read: %s", stdout)
	}
	hostFirewallRun(t, append(append([]string{}, env...), "REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS=1800"), "--render")
}

// Accepted limit values and interface names: port 65535, a 14-character
// prefix plus "*", a 15-character name, repeated interfaces standing once,
// wildcard-only interfaces and IPv6-only source rules.
func TestRemoteAlphaHostFirewallRenderLimitsAndNames(t *testing.T) {
	t.Parallel()
	stdout := hostFirewallRun(t, hostFirewallBaseEnv(t, "",
		"REMOTE_ALPHA_HOST_FIREWALL_SERVICE_PORTS=65535",
		"REMOTE_ALPHA_HOST_FIREWALL_VAULT_PORT=9200",
		"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_INTERFACES=docker0 docker0 abcdefghijklmn* abcdefghijklmno",
	), "--render")
	assertContainsAll(t, "limits", stdout,
		"#   service_ports = 65535", "#   vault = 172.17.0.1 tcp/9200",
		"ip saddr { 10.0.0.30/32 } tcp dport { 65535 } accept",
		"ip daddr 172.17.0.1 tcp dport 9200 accept",
		"tcp dport 9200 counter name \"host_to_vault_source_kept\" snat ip to 172.17.0.1",
		"#   container_interfaces = docker0 abcdefghijklmn* abcdefghijklmno",
		`iifname "docker0" goto container_to_host`,
		`iifname "abcdefghijklmno" goto container_to_host`,
		`iifname "abcdefghijklmn*" goto container_to_host`,
		`oifname "docker0" ct state new counter name "into_container" drop`,
		`oifname "abcdefghijklmno" ct state new counter name "into_container" drop`,
		`oifname "abcdefghijklmn*" ct state new counter name "into_container" drop`,
	)
	if strings.Count(stdout, `"docker0"`) != 3 || strings.Count(stdout, `"abcdefghijklmno"`) != 3 || strings.Count(stdout, `"abcdefghijklmn*"`) != 3 {
		t.Fatalf("repeated or wildcard interfaces rendered wrong: %s", stdout)
	}
	wild := hostFirewallRun(t, hostFirewallBaseEnv(t, "", "REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_INTERFACES=br-*"), "--render")
	assertContainsNone(t, "wildcard-only interfaces", wild, "iifname {  }", "oifname {  }")
	if strings.Count(wild, `iifname "br-*"`) != 2 || strings.Count(wild, `oifname "br-*"`) != 1 {
		t.Fatalf("wildcard-only interfaces rendered wrong: %s", wild)
	}
	v4 := hostFirewallRun(t, hostFirewallBaseEnv(t, "",
		"REMOTE_ALPHA_HOST_FIREWALL_SSH_SOURCES=10.0.0.0/24",
		"REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS=10.0.0.30/32",
	), "--render")
	assertContainsNone(t, "IPv4-only sources", v4, "ip6 saddr {", "saddr {  }")
	v6 := hostFirewallRun(t, hostFirewallBaseEnv(t, "",
		"REMOTE_ALPHA_HOST_FIREWALL_SSH_SOURCES=2001:db8::1/128",
		"REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS=2001:db8::2/128",
		"REMOTE_ALPHA_HOST_FIREWALL_VAULT_ADDRESS=fd00:17::1",
	), "--render")
	assertContainsAll(t, "IPv6-only sources", v6,
		"ip6 saddr { 2001:db8::1/128 } tcp dport 22 accept",
		"ip6 saddr { 2001:db8::2/128 } tcp dport { 8444, 8445 } accept",
		"ip6 daddr fd00:17::1 tcp dport 8200 accept",
		"snat ip6 to [fd00:17::1]",
	)
	assertContainsNone(t, "IPv6-only sources", v6, "ip saddr", "saddr {  }", "ip daddr 172.17.0.1")
}

// TestRemoteAlphaHostFirewallSSHDDropInWithRealSSHD checks the rendered
// sshd drop-in against the real sshd's own evaluation (sshd -T), in a
// configuration tree shaped like Ubuntu's where a later drop-in and
// sshd_config itself turn passwords and X11 forwarding on. It needs sshd and
// ssh-keygen and skips itself without them;
// .github/ci/environment-only-tests.txt lists it.
func TestRemoteAlphaHostFirewallSSHDDropInWithRealSSHD(t *testing.T) {
	// Not parallel: it writes the fixed path /run/sshd for sshd -t.
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		if _, statErr := os.Stat("/usr/sbin/sshd"); statErr != nil {
			t.Skip("needs sshd (openssh-server) to check the drop-in against the real sshd")
		}
		sshd = "/usr/sbin/sshd"
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("needs ssh-keygen to make a host key for sshd -t")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root: sshd -t checks its privilege separation setup")
	}
	if err := os.MkdirAll("/run/sshd", 0o755); err != nil {
		t.Fatalf("sshd -t needs /run/sshd: %v", err)
	}
	dir := t.TempDir()
	fixture := hostFirewallSSHDFixture(t, dir)
	config := fixture["REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG"]
	dropIn := fixture["REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN"]
	hostKey := filepath.Join(dir, "host_ed25519")
	keygenCmd := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", hostKey)
	keygenCmd.Dir = executionSubstrateRepoRoot
	if output, err := keygenCmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, output)
	}
	writeFile(t, config, []byte(mustRead(t, config)+"HostKey "+hostKey+"\n"), 0o644)
	sshdBin := filepath.Dir(sshd)

	env := hostFirewallBaseEnv(t, "",
		"REMOTE_ALPHA_HOST_FIREWALL_SSH_PASSWORD_SOURCES=10.0.0.20/32",
		"REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG="+config,
		"REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN="+dropIn,
	)
	for i, entry := range env {
		if strings.HasPrefix(entry, "PATH=") {
			env[i] = entry + string(os.PathListSeparator) + sshdBin
		}
	}
	internal := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_host_firewall.sh")
	run := func(call string) (string, int) {
		t.Helper()
		script := fmt.Sprintf("source %q\nremote_alpha_host_firewall_defaults\n%s\n", internal, call)
		cmd := exec.Command("/bin/bash", "-c", script)
		cmd.Dir = executionSubstrateRepoRoot
		cmd.Env = env
		output, err := cmd.CombinedOutput()
		code := 0
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(output), code
	}

	// Before: the fixture lets passwords and X11 in from everywhere.
	if output, code := run("remote_alpha_host_firewall_sshd_check " + config); code == 0 || !strings.Contains(output, "FAIL  from 192.0.2.1") {
		t.Fatalf("without the drop-in sshd must allow passwords elsewhere: %d\n%s", code, output)
	}

	// The plan-time simulation, with the drop-in not installed yet.
	candidate := filepath.Join(dir, "candidate-sshd.conf")
	output, code := run("remote_alpha_host_firewall_sshd_checks " + candidate)
	if code != 0 {
		t.Fatalf("simulated sshd checks: %d\n%s", code, output)
	}
	assertContainsAll(t, "simulated sshd checks", output,
		"sshd -t (configuration valid): pass",
		"pass  from 10.0.0.20",
		"pass  from 192.0.2.1",
		"pass  from 2001:db8::1",
		"pass  from 10.0.0.1",
		"pass  from fe80::1",
	)

	// Installed where it belongs, sshd agrees.
	writeFile(t, dropIn, []byte(mustRead(t, candidate)), 0o644)
	output, code = run("remote_alpha_host_firewall_sshd_check " + config)
	if code != 0 {
		t.Fatalf("installed drop-in: %d\n%s", code, output)
	}
	assertContainsAll(t, "installed drop-in", output,
		"pass  from 10.0.0.20                    password yes, keyboard-interactive no, X11 no",
		"pass  from 192.0.2.1                    password no, keyboard-interactive no, X11 no",
	)

	// A drop-in that sorts before ours wins in sshd; the check notices.
	earlier := filepath.Join(filepath.Dir(dropIn), "00-aaa.conf")
	writeFile(t, earlier, []byte("PasswordAuthentication yes\n"), 0o644)
	if output, code := run("remote_alpha_host_firewall_sshd_check " + config); code == 0 || !strings.Contains(output, "FAIL  from 192.0.2.1") {
		t.Fatalf("an earlier drop-in turning passwords on must fail the check: %d\n%s", code, output)
	}
	if err := os.Remove(earlier); err != nil {
		t.Fatal(err)
	}

	// Without any password source, passwords are off everywhere.
	env = append(env, "REMOTE_ALPHA_HOST_FIREWALL_SSH_PASSWORD_SOURCES= ")
	output, code = run("remote_alpha_host_firewall_py render-sshd >" + dropIn + " && remote_alpha_host_firewall_sshd_check " + config)
	if code != 0 || strings.Contains(output, "password yes") || strings.Contains(mustRead(t, dropIn), "Match") {
		t.Fatalf("keys-only drop-in: %d\n%s\n%s", code, output, mustRead(t, dropIn))
	}
}

func TestRemoteAlphaHostFirewallAutoDNSFollowsDockerResolverChoice(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	daemonJSON := filepath.Join(dir, "daemon.json")
	resolvConf := filepath.Join(dir, "resolv.conf")
	systemdConf := filepath.Join(dir, "systemd-resolv.conf")
	writeFile(t, resolvConf, []byte("nameserver 127.0.0.53\noptions edns0 trust-ad\n"), 0o644)
	writeFile(t, systemdConf, []byte("nameserver 10.0.0.1\nnameserver fe80::1%wlp2s0\n"), 0o644)
	base := []string{
		"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_DNS_SERVERS=auto",
		"REMOTE_ALPHA_HOST_FIREWALL_RESOLV_CONF=" + resolvConf,
		"REMOTE_ALPHA_HOST_FIREWALL_SYSTEMD_RESOLV_CONF=" + systemdConf,
		"REMOTE_ALPHA_HOST_FIREWALL_DOCKER_DAEMON_JSON=" + daemonJSON,
	}

	// systemd-resolved stub only in resolv.conf: the upstream list is used,
	// without its IPv6 resolvers because the default bridge has no IPv6.
	stdout, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, "", base...), "--render")
	if code != 0 {
		t.Fatalf("render exit %d: %s", code, stderr)
	}
	assertContainsAll(t, "systemd upstream", stdout,
		"ip daddr { 10.0.0.1 } udp dport 53 accept",
		"(from "+systemdConf+", IPv6 resolvers dropped as Docker does without IPv6)",
	)
	if strings.Contains(stdout, "fe80::1 }") {
		t.Fatalf("IPv6 resolver must be dropped without Docker IPv6:\n%s", stdout)
	}

	// With IPv6 enabled in daemon.json, Docker keeps IPv6 resolvers.
	writeFile(t, daemonJSON, []byte(`{"ipv6": true}`), 0o644)
	stdout, _, code = runHostFirewall(t, hostFirewallBaseEnv(t, "", base...), "--render")
	if code != 0 || !strings.Contains(stdout, "ip6 daddr { fe80::1 } udp dport 53 accept") {
		t.Fatalf("expected IPv6 resolver with Docker IPv6, got exit %d\n%s", code, stdout)
	}
	if err := os.Remove(daemonJSON); err != nil {
		t.Fatal(err)
	}

	// Docker switches to systemd-resolved's list only when 127.0.0.53 is the
	// sole resolver. Another loopback resolver leaves nothing usable.
	writeFile(t, resolvConf, []byte("nameserver 127.0.0.1\n"), 0o644)
	stdout, _, code = runHostFirewall(t, hostFirewallBaseEnv(t, "", base...), "--render")
	if code != 0 || strings.Contains(stdout, "dport 53") || !strings.Contains(stdout, "container_dns_servers = (none)") {
		t.Fatalf("expected no DNS exception for a loopback-only resolv.conf, got exit %d\n%s", code, stdout)
	}

	// A non-loopback resolver in resolv.conf wins over systemd-resolved.
	writeFile(t, resolvConf, []byte("nameserver 127.0.0.53\nnameserver 10.0.0.2\n"), 0o644)
	stdout, _, code = runHostFirewall(t, hostFirewallBaseEnv(t, "", base...), "--render")
	if code != 0 || !strings.Contains(stdout, "ip daddr { 10.0.0.2 } udp dport 53 accept") || strings.Contains(stdout, "10.0.0.1 }") {
		t.Fatalf("expected resolv.conf resolver only, got exit %d\n%s", code, stdout)
	}

	// daemon.json "dns" wins over both.
	writeFile(t, daemonJSON, []byte(`{"dns": ["10.0.0.53"]}`), 0o644)
	stdout, _, code = runHostFirewall(t, hostFirewallBaseEnv(t, "", base...), "--render")
	if code != 0 || !strings.Contains(stdout, "ip daddr { 10.0.0.53 } udp dport 53 accept") {
		t.Fatalf("expected daemon.json resolver, got exit %d\n%s", code, stdout)
	}

	// Nothing usable: no DNS exception at all (Docker uses public resolvers).
	if err := os.Remove(daemonJSON); err != nil {
		t.Fatal(err)
	}
	writeFile(t, resolvConf, []byte("nameserver 127.0.0.53\n"), 0o644)
	if err := os.Remove(systemdConf); err != nil {
		t.Fatal(err)
	}
	stdout, _, code = runHostFirewall(t, hostFirewallBaseEnv(t, "", base...), "--render")
	if code != 0 || strings.Contains(stdout, "dport 53") || !strings.Contains(stdout, "container_dns_servers = (none)") {
		t.Fatalf("expected no DNS exception, got exit %d\n%s", code, stdout)
	}

	// A broken daemon.json is refused, not ignored.
	writeFile(t, daemonJSON, []byte(`{"dns": `), 0o644)
	_, stderr, code = runHostFirewall(t, hostFirewallBaseEnv(t, "", base...), "--render")
	if code != 2 || !strings.Contains(stderr, "cannot read") {
		t.Fatalf("expected refusal of unreadable daemon.json, got exit %d: %s", code, stderr)
	}
}

const hostFirewallSampleListeners = `tcp LISTEN 0 4096 127.0.0.1:4646 0.0.0.0:* users:(("nomad",pid=1,fd=22))
tcp LISTEN 0 4096 172.17.0.1:8200 0.0.0.0:* users:(("vault",pid=2,fd=10))
tcp LISTEN 0 4096 10.0.0.10:8444 0.0.0.0:* users:(("ags",pid=3,fd=3))
tcp LISTEN 0 4096 10.0.0.10:8445 0.0.0.0:* users:(("es",pid=4,fd=6))
tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=5,fd=3))
tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=5,fd=4))
tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=6,fd=15))
tcp LISTEN 0 5 0.0.0.0:5900 0.0.0.0:* users:(("vnc",pid=7,fd=3))
udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi-daemon",pid=8,fd=12))
udp UNCONN 0 0 10.0.0.10%wlp2s0:68 0.0.0.0:* users:(("NetworkManager",pid=9,fd=24))
udp UNCONN 0 0 0.0.0.0:41641 0.0.0.0:* users:(("chronyd",pid=10,fd=5))
tcp ESTAB 0 0 10.0.0.10:22 10.0.0.30:50000 users:(("sshd",pid=11,fd=4))
`

// DNS server duplicates, comments/trailing words on nameserver lines,
// empty daemon.json dns, non-boolean ipv6 values, and every source label the
// plan can print.
func TestRemoteAlphaHostFirewallDNSSettingsAndSources(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	daemon := filepath.Join(dir, "daemon.json")
	resolv := filepath.Join(dir, "resolv.conf")
	systemdConf := filepath.Join(dir, "systemd-resolv.conf")
	auto := hostFirewallBaseEnv(t, "",
		"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_DNS_SERVERS=auto",
		"REMOTE_ALPHA_HOST_FIREWALL_DOCKER_DAEMON_JSON="+daemon,
		"REMOTE_ALPHA_HOST_FIREWALL_RESOLV_CONF="+resolv,
		"REMOTE_ALPHA_HOST_FIREWALL_SYSTEMD_RESOLV_CONF="+systemdConf,
	)
	describe := func(env []string) string {
		out, code := runHostFirewallPython(t, env, "", "describe")
		if code != 0 {
			t.Fatalf("describe: exit %d: %s", code, out)
		}
		return out
	}
	explicit := hostFirewallEnvWith(hostFirewallBaseEnv(t, ""), "REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_DNS_SERVERS=10.0.0.1 10.0.0.1")
	out := hostFirewallRun(t, explicit, "--render")
	if strings.Count(out, "ip daddr { 10.0.0.1 } udp dport 53 accept") != 1 || strings.Count(out, "ip daddr { 10.0.0.1 } tcp dport 53 accept") != 1 ||
		!strings.Contains(describe(explicit), "container dns servers: 10.0.0.1 (from REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_DNS_SERVERS)") {
		t.Fatalf("explicit duplicate DNS servers or source: %s", out)
	}
	writeFile(t, daemon, []byte(`{"dns": ["10.0.0.53", "10.0.0.53"]}`), 0o644)
	out = hostFirewallRun(t, auto, "--render")
	if strings.Count(out, "ip daddr { 10.0.0.53 } udp dport 53 accept") != 1 || strings.Count(out, "ip daddr { 10.0.0.53 } tcp dport 53 accept") != 1 ||
		!strings.Contains(describe(auto), "container dns servers: 10.0.0.53 (from "+daemon+")") {
		t.Fatalf("daemon.json duplicate DNS servers or source: %s", out)
	}
	writeFile(t, daemon, []byte(`{}`), 0o644)
	writeFile(t, resolv, []byte("nameserver 10.0.0.2 # comment\nnameserver 10.0.0.2 extra\nnameserver\n"), 0o644)
	out = hostFirewallRun(t, auto, "--render")
	if strings.Count(out, "ip daddr { 10.0.0.2 } udp dport 53 accept") != 1 || strings.Count(out, "ip daddr { 10.0.0.2 } tcp dport 53 accept") != 1 ||
		!strings.Contains(out, "(from "+resolv+")") {
		t.Fatalf("resolv.conf duplicate/comment DNS or source: %s", out)
	}
	writeFile(t, resolv, []byte("nameserver\n"), 0o644)
	out = hostFirewallRun(t, auto, "--render")
	if strings.Contains(out, "dport 53 accept") || !strings.Contains(out, "container_dns_servers = (none)") {
		t.Fatalf("a bare nameserver line must not name a resolver: %s", out)
	}
	writeFile(t, daemon, []byte(`{"dns": []}`), 0o644)
	writeFile(t, resolv, []byte("nameserver 10.0.0.4\n"), 0o644)
	if out := hostFirewallRun(t, auto, "--render"); !strings.Contains(out, "ip daddr { 10.0.0.4 } udp dport 53 accept") || !strings.Contains(out, "(from "+resolv+")") {
		t.Fatalf("empty daemon.json dns list must read resolv.conf: %s", out)
	}
	for _, content := range []string{`{"ipv6": "true"}`, `{"ipv6": 1}`} {
		writeFile(t, daemon, []byte(content), 0o644)
		writeFile(t, resolv, []byte("nameserver 10.0.0.5\nnameserver fe80::1\n"), 0o644)
		out := hostFirewallRun(t, auto, "--render")
		if strings.Contains(out, "fe80::1") || strings.Contains(out, "ip6 daddr { 10.0.0.5") || !strings.Contains(out, "ip daddr { 10.0.0.5 } udp dport 53 accept") {
			t.Fatalf("daemon.json ipv6=%s must not keep IPv6 resolvers: %s", content, out)
		}
	}
	writeFile(t, daemon, []byte(`{}`), 0o644)
	writeFile(t, resolv, []byte("nameserver 127.0.0.53\n"), 0o644)
	writeFile(t, systemdConf, []byte("nameserver 10.0.0.6\n"), 0o644)
	if desc := describe(auto); !strings.Contains(desc, "container dns servers: 10.0.0.6 (from "+systemdConf+")") {
		t.Fatalf("systemd-resolved source: %s", desc)
	}
	writeFile(t, resolv, []byte("nameserver 10.0.0.7\nnameserver fe80::1\n"), 0o644)
	if desc := describe(auto); !strings.Contains(desc, "container dns servers: 10.0.0.7 (from "+resolv+", IPv6 resolvers dropped as Docker does without IPv6)") {
		t.Fatalf("resolv.conf dropped IPv6 source: %s", desc)
	}
	if err := os.Remove(resolv); err != nil {
		t.Fatal(err)
	}
	if desc := describe(auto); !strings.Contains(desc, "container dns servers: (none) (from none (Docker falls back to public resolvers))") {
		t.Fatalf("no source: %s", desc)
	}
	writeFile(t, resolv, []byte("nameserver 127.0.0.1\n"), 0o644)
	if desc := describe(auto); !strings.Contains(desc, "container dns servers: (none) (from none usable in "+resolv+" (Docker falls back to public resolvers))") {
		t.Fatalf("unusable resolv.conf source: %s", desc)
	}
	writeFile(t, resolv, []byte("nameserver 10.0.0.8\n"), 0o644)
	if desc := describe(auto); !strings.Contains(desc, "container dns servers: 10.0.0.8 (from "+resolv+")") {
		t.Fatalf("resolv.conf source: %s", desc)
	}
}

func TestRemoteAlphaHostFirewallListenerClassification(t *testing.T) {
	t.Parallel()
	output, code := runHostFirewallPython(t, hostFirewallBaseEnv(t, ""), hostFirewallSampleListeners, "listeners", "32768")
	if code != 3 {
		t.Fatalf("expected exit 3 for unaccepted listeners, got %d\n%s", code, output)
	}
	assertContainsAll(t, "listener classes", output,
		"127.0.0.1:4646", "loopback only (unchanged)",
		"containers only (Vault); LAN: blocked",
		"10.0.0.10:8445", "LAN: from 10.0.0.30/32; containers: blocked",
		"LAN: from 10.0.0.0/24 fe80::/10; containers: blocked",
		"DHCP client replies only",
		"ephemeral range: taken as a client socket (replies only); a service here would be BLOCKED",
		"BLOCKED from LAN and containers (NOT accepted)",
		"not accepted: tcp/5900 udp/5353",
	)
	if strings.Contains(output, "50000") {
		t.Fatalf("an established connection is not a listener:\n%s", output)
	}

	output, code = runHostFirewallPython(t, hostFirewallBaseEnv(t, "", "REMOTE_ALPHA_HOST_FIREWALL_ACCEPT_BLOCKED_LISTENERS=tcp/5900 udp/5353"), hostFirewallSampleListeners, "listeners", "32768")
	if code != 0 {
		t.Fatalf("expected exit 0 once accepted, got %d\n%s", code, output)
	}
	assertContainsAll(t, "accepted listeners", output, "BLOCKED from LAN and containers (accepted in settings)")
}

func TestRemoteAlphaHostFirewallListenerEdges(t *testing.T) {
	t.Parallel()
	env := hostFirewallBaseEnv(t, "")
	input := "udp UNCONN 0 0 172.17.0.1:8200 0.0.0.0:* users:((\"vault\",pid=2,fd=2))\n" +
		"udp UNCONN 0 0 0.0.0.0:41641 0.0.0.0:* users:((\"chronyd\",pid=10,fd=5))\n" +
		"udp UNCONN 0 0 0.0.0.0:41641 0.0.0.0:* users:((\"chronyd\",pid=10,fd=5))\n" +
		"udp UNCONN 0 0 0.0.0.0:32768 0.0.0.0:* users:((\"floor\",pid=11,fd=5))\n" +
		"udp UNCONN 0 0 0.0.0.0:32767 0.0.0.0:* users:((\"below\",pid=12,fd=5))\n" +
		"udp UNCONN 0 0 0.0.0.0:546 0.0.0.0:* users:((\"dhcp\",pid=1,fd=1))\n"
	output, code := runHostFirewallPython(t, env, input, "listeners", "32768")
	if code != 3 || !strings.Contains(output, "not accepted: udp/32767 udp/8200") || !strings.Contains(output, "DHCP client replies only") ||
		strings.Contains(output, "containers only (Vault)") || strings.Count(output, "chronyd") != 1 || strings.Count(output, "ephemeral range") != 2 {
		t.Fatalf("listener edges: exit %d: %s", code, output)
	}
	if output, code := runHostFirewallPython(t, env, "", "listeners", "32768x"); code != 2 || !strings.Contains(output, "ephemeral port floor is not a number") {
		t.Fatalf("invalid floor: exit %d: %s", code, output)
	}
	accepted := hostFirewallEnvWith(env, "REMOTE_ALPHA_HOST_FIREWALL_ACCEPT_BLOCKED_LISTENERS=udp/0546 udp/05353")
	output, code = runHostFirewallPython(t, accepted, "udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:((\"avahi\",pid=8,fd=1))\n", "listeners", "32768")
	if code != 0 || !strings.Contains(output, "BLOCKED from LAN and containers (accepted in settings)") {
		t.Fatalf("leading-zero accepted listener: exit %d: %s", code, output)
	}
	output, code = runHostFirewallPython(t, accepted, "", "describe")
	if code != 0 || !strings.Contains(output, "accepted blocked listeners: udp/546 udp/5353") {
		t.Fatalf("accepted listeners printed unnormalized: exit %d: %s", code, output)
	}
}

func TestRemoteAlphaHostFirewallListenerFloorComesFromArgument(t *testing.T) {
	t.Parallel()
	env := hostFirewallBaseEnv(t, "")
	cases := []struct {
		floor   string
		port    string
		code    int
		want    string
		notWant string
	}{
		{floor: "40000", port: "39999", code: 3,
			want: "not accepted: udp/39999", notWant: "ephemeral range"},
		{floor: "40000", port: "40000", code: 0,
			want: "ephemeral range", notWant: "NOT accepted"},
		{floor: "10000", port: "10000", code: 0,
			want: "ephemeral range", notWant: "NOT accepted"},
	}
	for _, tc := range cases {
		input := fmt.Sprintf("udp UNCONN 0 0 0.0.0.0:%s 0.0.0.0:* users:((\"svc\",pid=7,fd=3))\n", tc.port)
		output, code := runHostFirewallPython(t, env, input, "listeners", tc.floor)
		if code != tc.code || !strings.Contains(output, tc.want) || strings.Contains(output, tc.notWant) {
			t.Fatalf("floor %s port %s: exit %d (want %d): %s", tc.floor, tc.port, code, tc.code, output)
		}
	}
}

func TestRemoteAlphaHostFirewallSSHPeerChecks(t *testing.T) {
	t.Parallel()
	env := hostFirewallBaseEnv(t, "")
	inside := "0 0 10.0.0.10:22 10.0.0.30:50000\n0 0 10.0.0.10:8445 10.9.9.9:40000\n0 0 [::ffff:10.0.0.10]:22 [::ffff:10.0.0.40]:50001\n0 0 127.0.0.1:22 127.0.0.1:50002\n"
	output, code := runHostFirewallPython(t, env, inside, "ssh-peers")
	if code != 0 {
		t.Fatalf("expected peers inside SSH_SOURCES to pass, got %d\n%s", code, output)
	}
	assertContainsAll(t, "ssh peers", output, "ssh peer 10.0.0.30:50000", "ssh peer 10.0.0.40:50001")
	if strings.Contains(output, "10.9.9.9") {
		t.Fatalf("a connection to another port is not an SSH peer:\n%s", output)
	}

	outside := inside + "0 0 10.0.0.10:22 10.20.30.40:50003\n"
	output, code = runHostFirewallPython(t, env, outside, "ssh-peers")
	if code != 4 || !strings.Contains(output, "outside REMOTE_ALPHA_HOST_FIREWALL_SSH_SOURCES") || !strings.Contains(output, "10.20.30.40") {
		t.Fatalf("expected refusal for a peer outside SSH_SOURCES, got %d\n%s", code, output)
	}

	output, code = runHostFirewallPython(t, env, "", "ssh-peers")
	if code != 0 || !strings.Contains(output, "not run over SSH") {
		t.Fatalf("expected pass without SSH connections, got %d\n%s", code, output)
	}

	recorded := filepath.Join(t.TempDir(), "peers")
	writeFile(t, recorded, []byte("10.0.0.30:50000\n"), 0o600)
	output, code = runHostFirewallPython(t, env, "0 0 10.0.0.10:22 10.0.0.30:50000\n", "new-ssh-peer", recorded)
	if code != 5 {
		t.Fatalf("the connection that ran --apply must not count as new, got %d\n%s", code, output)
	}
	output, code = runHostFirewallPython(t, env, "0 0 10.0.0.10:22 10.0.0.30:50000\n0 0 10.0.0.10:22 10.0.0.30:50010\n", "new-ssh-peer", recorded)
	if code != 0 || !strings.Contains(output, "10.0.0.30:50010") {
		t.Fatalf("a connection opened after --apply must count as new, got %d\n%s", code, output)
	}
	// A new loopback connection, or one from outside SSH_SOURCES, proves
	// nothing about the operator's path through the firewall.
	for _, line := range []string{"0 0 127.0.0.1:22 127.0.0.1:41000\n", "0 0 [::1]:22 [::1]:41001\n", "0 0 10.0.0.10:22 10.20.30.40:41002\n"} {
		output, code = runHostFirewallPython(t, env, "0 0 10.0.0.10:22 10.0.0.30:50000\n"+line, "new-ssh-peer", recorded)
		if code != 5 {
			t.Fatalf("%q must not count as a new SSH connection, got %d\n%s", line, code, output)
		}
	}
	// Loopback stays out even when SSH_SOURCES names it: the settings
	// accept a loopback network, and the loopback check is its own rule.
	withLoopback := hostFirewallBaseEnv(t, "", "REMOTE_ALPHA_HOST_FIREWALL_SSH_SOURCES=10.0.0.0/24 127.0.0.0/8 ::1/128")
	output, code = runHostFirewallPython(t, withLoopback, "0 0 10.0.0.10:22 10.0.0.30:50000\n0 0 10.0.0.10:22 10.0.0.30:50011\n", "new-ssh-peer", recorded)
	if code != 0 || !strings.Contains(output, "10.0.0.30:50011") {
		t.Fatalf("with loopback in SSH_SOURCES, a LAN connection opened after --apply must still count, got %d\n%s", code, output)
	}
	for _, line := range []string{"0 0 127.0.0.1:22 127.0.0.1:41000\n", "0 0 [::1]:22 [::1]:41001\n", "0 0 [::ffff:127.0.0.1]:22 [::ffff:127.0.0.1]:41003\n"} {
		output, code = runHostFirewallPython(t, withLoopback, "0 0 10.0.0.10:22 10.0.0.30:50000\n"+line, "new-ssh-peer", recorded)
		if code != 5 {
			t.Fatalf("%q must not count as a new SSH connection even with loopback in SSH_SOURCES, got %d\n%s", line, code, output)
		}
	}
}

func TestRemoteAlphaHostFirewallSSHPeerEdges(t *testing.T) {
	t.Parallel()
	env := hostFirewallBaseEnv(t, "")
	recorded := filepath.Join(t.TempDir(), "peers")
	writeFile(t, recorded, []byte("10.0.0.30:50000\n"), 0o600)
	for _, tc := range []struct {
		input, want, not string
		args             []string
		code             int
	}{
		{"0 0 10.0.0.10:8445 10.0.0.30:50020\n", "no SSH connection opened after apply", "", []string{"new-ssh-peer", recorded}, 5},
		{"0 0 10.0.0.10:22 [::ffff:10.0.0.30]:50011\n", "new ssh connection from [::ffff:10.0.0.30]:50011", "", []string{"new-ssh-peer", recorded}, 0},
		{"0 0 10.0.0.10:22 10.0.0.30:50000\n0 0 10.0.0.10:8445 10.0.0.30:50001\n", "10.0.0.30:50000", "10.0.0.30:50001", []string{"ssh-peer-list"}, 0},
	} {
		output, code := runHostFirewallPython(t, env, tc.input, tc.args...)
		if code != tc.code || !strings.Contains(output, tc.want) || (tc.not != "" && strings.Contains(output, tc.not)) {
			t.Fatalf("exit %d (want %d): %s", code, tc.code, output)
		}
	}
}

func TestRemoteAlphaHostFirewallBridgeCheck(t *testing.T) {
	t.Parallel()
	env := hostFirewallBaseEnv(t, "")
	addrs := "1: lo    inet 127.0.0.1/8 scope host lo\n2: wlp2s0    inet 10.0.0.10/24 brd 10.0.0.255 scope global wlp2s0\n3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n9: br-abc123    inet 172.18.0.1/16 brd 172.18.255.255 scope global br-abc123\n"
	output, code := runHostFirewallPython(t, env, addrs, "bridge-check")
	if code != 0 {
		t.Fatalf("expected pass, got %d\n%s", code, output)
	}
	assertContainsAll(t, "bridge check", output,
		"wlp2s0", "LAN side (inbound default deny)",
		"docker0", "containers isolated from each other at layer 2; holds the Vault address",
		"  br-abc123        172.18.0.1/16        container side; containers isolated from each other at layer 2\n",
	)
	if strings.Contains(output, "NOT isolated") {
		t.Fatalf("the bridge table drops every frame between bridge ports, so no container bridge is reported as not isolated:\n%s", output)
	}
	if strings.HasPrefix(output, "  lo ") || strings.Contains(output, "\n  lo ") {
		t.Fatalf("bridge-check must skip loopback:\n%s", output)
	}
	output, code = runHostFirewallPython(t, hostFirewallBaseEnv(t, "", "REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_INTERFACES=br-* nomad"), addrs, "bridge-check")
	if code != 7 || !strings.Contains(output, "must be a container interface listed in CONTAINER_INTERFACES") {
		t.Fatalf("expected refusal when the Vault address is not on a container interface, got %d\n%s", code, output)
	}
	output, code = runHostFirewallPython(t, env, "2: wlp2s0    inet 10.0.0.10/24 scope global wlp2s0\n", "bridge-check")
	if code != 7 || !strings.Contains(output, "no interface holds the Vault address") {
		t.Fatalf("expected refusal without the Vault address, got %d\n%s", code, output)
	}
}

func TestRemoteAlphaHostFirewallBridgesAndContainerIPv6(t *testing.T) {
	t.Parallel()
	env := hostFirewallBaseEnv(t, "")
	links := "3: docker0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN mode DEFAULT group default \\    link/ether 02:42:ac:11:00:01 brd ff:ff:ff:ff:ff:ff\n" +
		"9: br-abc123: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default \\    link/ether 02:42:ac:12:00:01 brd ff:ff:ff:ff:ff:ff\n"
	output, code := runHostFirewallPython(t, env, links, "bridges")
	if code != 0 || !strings.Contains(output, "bridge docker0") || !strings.Contains(output, "bridge br-abc123") {
		t.Fatalf("container bridges must pass, got %d\n%s", code, output)
	}
	output, code = runHostFirewallPython(t, env, links+"12: virbr0: <BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN mode DEFAULT \\    link/ether 52:54:00:00:00:01 brd ff:ff:ff:ff:ff:ff\n", "bridges")
	if code != 10 || !strings.Contains(output, "bridge virbr0") || !strings.Contains(output, "NOT a container interface") {
		t.Fatalf("a bridge that is not a container interface must be refused, got %d\n%s", code, output)
	}

	global := "2: wlp2s0    inet6 2001:db8:1::10/64 scope global dynamic mngtmpaddr \\       valid_lft 86000sec preferred_lft 14000sec\n"
	output, code = runHostFirewallPython(t, env, global, "container-ipv6")
	if code != 0 {
		t.Fatalf("IPv6 on the LAN interface is fine, got %d\n%s", code, output)
	}
	for _, line := range []string{
		"3: docker0    inet6 fd00:dead:beef::1/64 scope global \\       valid_lft forever preferred_lft forever\n",
		"9: br-abc123    inet6 2001:db8:2::1/64 scope global \\       valid_lft forever preferred_lft forever\n",
	} {
		output, code = runHostFirewallPython(t, env, global+line, "container-ipv6")
		if code != 11 || !strings.Contains(output, "container interface with IPv6") {
			t.Fatalf("a container interface with IPv6 must be refused (%q), got %d\n%s", line, code, output)
		}
	}
}

func TestRemoteAlphaHostFirewallPythonCommandEdges(t *testing.T) {
	t.Parallel()
	env := hostFirewallBaseEnv(t, "")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"render-unit", "/a"}, "render-unit needs RULESET_PATH NFT_PATH"},
		{[]string{"render-unit", "etc/a.nft", "/usr/sbin/nft"}, "not a plain absolute path"},
		{[]string{"render-unit", "/etc/../a.nft", "/usr/sbin/nft"}, "not a plain absolute path"},
		{[]string{"render-unit", "/etc/a.nft", "nft"}, "not a plain absolute path"},
		{[]string{"objects"}, "objects needs RULESET_PATH"},
	} {
		if output, code := runHostFirewallPython(t, env, "", tc.args...); code != 2 || !strings.Contains(output, tc.want) {
			t.Fatalf("%v: exit %d: %s", tc.args, code, output)
		}
	}
	dir := t.TempDir()
	daemon := filepath.Join(dir, "daemon.json")
	auto := hostFirewallEnvWith(env,
		"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_DNS_SERVERS=auto",
		"REMOTE_ALPHA_HOST_FIREWALL_DOCKER_DAEMON_JSON="+daemon,
		"REMOTE_ALPHA_HOST_FIREWALL_RESOLV_CONF="+filepath.Join(dir, "resolv.conf"),
		"REMOTE_ALPHA_HOST_FIREWALL_SYSTEMD_RESOLV_CONF="+filepath.Join(dir, "systemd-resolv.conf"),
	)
	for _, tc := range []struct{ content, want string }{
		{`[]`, "not a JSON object"},
		{`{"dns": "10.0.0.1"}`, `"dns" is not a list of strings`},
		{`{"dns": ["127.0.0.1"]}`, "loopback resolver"},
	} {
		writeFile(t, daemon, []byte(tc.content), 0o644)
		hostFirewallMustFail(t, auto, "--render", 2, tc.want)
	}
}

func TestRemoteAlphaHostFirewallRenderUnitRefusesSpecialCharacterPaths(t *testing.T) {
	t.Parallel()
	env := hostFirewallBaseEnv(t, "")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"render-unit", "/etc/a b.nft", "/usr/sbin/nft"},
			"error: render-unit: '/etc/a b.nft' is not a plain absolute path\n"},
		{[]string{"render-unit", "/etc/a;b.nft", "/usr/sbin/nft"},
			"error: render-unit: '/etc/a;b.nft' is not a plain absolute path\n"},
		{[]string{"render-unit", "/etc/a$b.nft", "/usr/sbin/nft"},
			"error: render-unit: '/etc/a$b.nft' is not a plain absolute path\n"},
		{[]string{"render-unit", "/etc/a.nft", "/usr/sbin/nft*"},
			"error: render-unit: '/usr/sbin/nft*' is not a plain absolute path\n"},
		{[]string{"render-unit", "/etc/a b.nft", "/usr/sbin/nft$"},
			"error: render-unit: '/etc/a b.nft' is not a plain absolute path\n"},
	} {
		output, code := runHostFirewallPython(t, env, "", tc.args...)
		if code != 2 || output != tc.want {
			t.Fatalf("%v: exit %d, output %q, want %q", tc.args, code, output, tc.want)
		}
	}
}

func TestRemoteAlphaHostFirewallDaemonJSONDNSListRejectsNonStringEntries(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	daemon := filepath.Join(dir, "daemon.json")
	env := hostFirewallBaseEnv(t, "",
		"REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_DNS_SERVERS=auto",
		"REMOTE_ALPHA_HOST_FIREWALL_DOCKER_DAEMON_JSON="+daemon,
		"REMOTE_ALPHA_HOST_FIREWALL_RESOLV_CONF="+filepath.Join(dir, "absent-resolv.conf"),
		"REMOTE_ALPHA_HOST_FIREWALL_SYSTEMD_RESOLV_CONF="+filepath.Join(dir, "absent-systemd-resolv.conf"),
	)
	wantErr := "error: " + daemon + ": \"dns\" is not a list of strings\n"
	for _, entry := range []string{"10", "null", "true", `["10.0.0.1"]`} {
		writeFile(t, daemon, []byte(`{"dns": ["10.0.0.1", `+entry+`]}`), 0o644)
		stdout, stderr, code := runHostFirewall(t, env, "--render")
		if code != 2 || stdout != "" || stderr != wantErr {
			t.Fatalf("dns entry %s: exit %d stdout=%q stderr=%q", entry, code, stdout, stderr)
		}
	}
}

func TestRemoteAlphaHostFirewallSSHRenderEdges(t *testing.T) {
	t.Parallel()
	base := hostFirewallBaseEnv(t, "")
	keysOnly, code := runHostFirewallPython(t, base, "", "render-sshd")
	if code != 0 || strings.Contains(keysOnly, "Match Address") || !strings.Contains(keysOnly, "PasswordAuthentication no\nKbdInteractiveAuthentication no\nX11Forwarding no\n") {
		t.Fatalf("keys-only sshd drop-in: exit %d: %s", code, keysOnly)
	}
	withSources := hostFirewallEnvWith(base, "REMOTE_ALPHA_HOST_FIREWALL_SSH_PASSWORD_SOURCES=10.0.0.20/32 fe80::/10")
	dropIn, code := runHostFirewallPython(t, withSources, "", "render-sshd")
	if code != 0 || !strings.Contains(dropIn, "PasswordAuthentication no\nKbdInteractiveAuthentication no\nX11Forwarding no\nMatch Address 10.0.0.20/32,fe80::/10\n\tPasswordAuthentication yes\n") {
		t.Fatalf("two password sources drop-in: exit %d: %s", code, dropIn)
	}
}

func TestRemoteAlphaHostFirewallRollbackScript(t *testing.T) {
	t.Parallel()
	fakeBin := t.TempDir()
	for _, name := range []string{"nft", "systemctl"} {
		writeFile(t, filepath.Join(fakeBin, name), []byte("#!/bin/sh\n"), 0o755)
	}
	runDir := t.TempDir()
	env := hostFirewallBaseEnv(t, fakeBin, "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+runDir)
	dropIn := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN")
	internal := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_host_firewall.sh")
	write := func() {
		script := fmt.Sprintf("set -euo pipefail\nsource %q\nremote_alpha_host_firewall_defaults\nremote_alpha_host_firewall_write_rollback_script %q\n", internal, runDir)
		cmd := exec.Command("/bin/bash", "-c", script)
		cmd.Dir = executionSubstrateRepoRoot
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("write_rollback_script: %v: %s", err, out)
		}
	}
	nftPath, systemctlPath := filepath.Join(fakeBin, "nft"), filepath.Join(fakeBin, "systemctl")
	cpPath, err := exec.LookPath("cp")
	if err != nil {
		t.Fatal(err)
	}
	rmPath, err := exec.LookPath("rm")
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(runDir, "unconfirmed")
	write()
	scriptPath := filepath.Join(runDir, "rollback.sh")
	want := strings.Join([]string{
		"#!/bin/sh",
		"# Restores the state from before es-host-firewall --apply, unless that was",
		"# confirmed or undone already. Run it only with the lock turn.lock.",
		"[ -e '" + marker + "' ] || exit 0",
		"# A copy of the old rules refuses what they refuse while the tables are made anew.",
		"'" + nftPath + "' -f '" + filepath.Join(runDir, "rollback-copy.nft") + "'",
		"'" + nftPath + "' -f '" + filepath.Join(runDir, "rollback.nft") + "'",
		"'" + nftPath + "' -f '" + filepath.Join(runDir, "rollback-copy-off.nft") + "'",
		"'" + rmPath + "' -f '" + dropIn + "'",
		"if '" + systemctlPath + "' is-active --quiet 'ssh.service'; then '" + systemctlPath + "' reload 'ssh.service'; fi",
		"'" + rmPath + "' -f '" + marker + "'",
		"",
	}, "\n")
	if got := mustRead(t, scriptPath); got != want {
		t.Fatalf("rollback script without previous drop-in:\ngot:\n%s\nwant:\n%s", got, want)
	}
	if info, err := os.Stat(scriptPath); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("rollback script mode %v, want 0700 (err %v)", info, err)
	}
	writeFile(t, filepath.Join(runDir, "sshd-previous.conf"), []byte("previous\n"), 0o600)
	write()
	want = strings.Replace(want, "'"+rmPath+"' -f '"+dropIn+"'", "'"+cpPath+"' -p '"+filepath.Join(runDir, "sshd-previous.conf")+"' '"+dropIn+"'", 1)
	if got := mustRead(t, scriptPath); got != want {
		t.Fatalf("rollback script with previous drop-in:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

// runHostFirewallProbeLANAddress runs the probe's LAN address step as
// --probe does, under the entry point's shell options.
func runHostFirewallProbeLANAddress(t *testing.T, env []string) (string, string, int) {
	t.Helper()
	internal := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_host_firewall.sh")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\nremote_alpha_host_firewall_defaults\nlan_address=$(remote_alpha_host_firewall_probe_lan_address) || exit 1\nprintf 'LAN=%%s\\n' \"${lan_address}\"\n", internal)
	cmd := exec.Command("/bin/bash", "-c", script, "host-firewall-probe-lan-address")
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run probe LAN address step: %v", err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

// The probe's LAN address has no built-in value: "auto" (the default) takes
// the source address of the default IPv4 route, so the probe follows the box
// on Wi-Fi or cable, and a set PROBE_LAN_ADDRESS is used as it is.
func TestRemoteAlphaHostFirewallProbeLANAddress(t *testing.T) {
	t.Parallel()
	const noRoute = "error: PROBE_LAN_ADDRESS auto: the box has no default IPv4 route; set PROBE_LAN_ADDRESS to the box's LAN address in the settings file\n"
	const routeGet = "ip -4 route get 192.0.2.1\n"
	cases := []struct {
		name, setting, route, wantStdout, wantStderr, wantCalls string
	}{
		{"auto on wifi", "", `192.0.2.1 via 10.0.0.1 dev wlp2s0 src 10.0.0.10 uid 0\n    cache \n`, "LAN=10.0.0.10\n", "", routeGet},
		{"auto on cable", "", `192.0.2.1 via 10.0.0.1 dev enp1s0 src 10.0.0.11 uid 0\n    cache \n`, "LAN=10.0.0.11\n", "", routeGet},
		{"auto said explicitly", "auto", `192.0.2.1 via 10.0.0.1 dev wlp2s0 src 10.0.0.10 uid 0\n`, "LAN=10.0.0.10\n", "", routeGet},
		{"auto without a default route", "", "", "", noRoute, routeGet},
		{"auto with no source in the answer", "", `192.0.2.1 dev tun0 uid 0\n`, "", noRoute, routeGet},
		{"auto with src as the last word", "", `192.0.2.1 dev tun0 src\n`, "", noRoute, routeGet},
		{"set", "10.0.0.77", `192.0.2.1 via 10.0.0.1 dev wlp2s0 src 10.0.0.10 uid 0\n`, "LAN=10.0.0.77\n", "", ""},
	}
	for _, tc := range cases {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			fakeBin := t.TempDir()
			calls := filepath.Join(t.TempDir(), "ip-calls")
			// The fake ip prints FAKE_IP_ROUTE for any command, and with none
			// fails the way Linux does when no route covers the address.
			writeExecutable(t, fakeBin, "ip", fmt.Sprintf(`#!/bin/sh
echo "ip $*" >>%q
if [ -z "${FAKE_IP_ROUTE:-}" ]; then echo "RTNETLINK answers: Network is unreachable" >&2; exit 2; fi
printf '%%b' "$FAKE_IP_ROUTE"
`, calls))
			extra := []string{"FAKE_IP_ROUTE=" + tc.route}
			if tc.setting != "" {
				extra = append(extra, "REMOTE_ALPHA_HOST_FIREWALL_PROBE_LAN_ADDRESS="+tc.setting)
			}
			stdout, stderr, code := runHostFirewallProbeLANAddress(t, hostFirewallBaseEnv(t, fakeBin, extra...))
			wantCode := 0
			if tc.wantStderr != "" {
				wantCode = 1
			}
			if code != wantCode || stdout != tc.wantStdout || stderr != tc.wantStderr {
				t.Fatalf("exit %d (want %d)\nstdout=%q (want %q)\nstderr=%q (want %q)", code, wantCode, stdout, tc.wantStdout, stderr, tc.wantStderr)
			}
			gotCalls, err := os.ReadFile(calls)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if string(gotCalls) != tc.wantCalls {
				t.Fatalf("ip calls %q, want %q", gotCalls, tc.wantCalls)
			}
		})
	}
}

// --probe aims its box LAN checks at the address the LAN address step
// found, and with no address stops before it starts a container. Fake root
// tools stand in for the host; the fake nsenter keeps the probe plan instead
// of running it inside a container, and the fake docker names a PID that no
// process has (above pid_max), so the plan reads no container resolv.conf.
func TestRemoteAlphaHostFirewallProbeAimsAtTheBoxLANAddress(t *testing.T) {
	t.Parallel()
	bash4 := exec.Command("/bin/bash", "-c", "declare -A counts=()")
	bash4.Dir = t.TempDir()
	if err := bash4.Run(); err != nil {
		t.Skip("this /bin/bash has no associative arrays, which --probe uses; the box's bash has them")
	}
	fakeBin := t.TempDir()
	state := t.TempDir()
	calls := filepath.Join(state, "calls")
	writeExecutable(t, fakeBin, "id", "#!/bin/sh\nif [ \"$1\" = \"-u\" ]; then echo 0; exit 0; fi\nexec /usr/bin/id \"$@\"\n")
	writeExecutable(t, fakeBin, "nft", fmt.Sprintf("#!/bin/sh\necho \"nft $*\" >>%q\nexit 0\n", calls))
	writeExecutable(t, fakeBin, "ip", fmt.Sprintf(`#!/bin/sh
echo "ip $*" >>%q
case "$*" in
  "-4 route get 192.0.2.1")
    if [ -z "${FAKE_IP_ROUTE:-}" ]; then echo "RTNETLINK answers: Network is unreachable" >&2; exit 2; fi
    printf '%%b' "$FAKE_IP_ROUTE" ;;
  "-4 route show default") echo "default via 10.0.0.1 dev wlp2s0 proto dhcp metric 600" ;;
esac
`, calls))
	writeExecutable(t, fakeBin, "docker", fmt.Sprintf(`#!/bin/sh
echo "docker $*" >>%q
case "$1" in
  inspect) case "$3" in *Pid*) echo 999999999 ;; *) echo 172.17.0.3 ;; esac ;;
esac
exit 0
`, calls))
	writeExecutable(t, fakeBin, "nsenter", fmt.Sprintf("#!/bin/sh\necho \"nsenter $*\" >>%q\nfor last; do :; done\ncp \"$last\" %q\n", calls, filepath.Join(state, "plan.json")))

	run := func(route string) (string, string, int) {
		os.Remove(calls)
		os.Remove(filepath.Join(state, "plan.json"))
		return runHostFirewall(t, hostFirewallBaseEnv(t, fakeBin,
			"REMOTE_ALPHA_HOST_FIREWALL_PROBE_IMAGE=alpine:3.20",
			"REMOTE_ALPHA_HOST_FIREWALL_VAULT_ADDRESS=192.0.2.1",
			"FAKE_IP_ROUTE="+route,
		), "--probe")
	}

	stdout, stderr, _ := run(`192.0.2.1 via 10.0.0.1 dev wlp2s0 src 10.0.0.10 uid 0\n    cache \n`)
	if !strings.Contains(stdout, "probe from container es-host-firewall-probe-") || !strings.Contains(stdout, "(image alpine:3.20), box LAN address 10.0.0.10\n") {
		t.Fatalf("the probe must name the box LAN address it checks\nstdout=%s\nstderr=%s", stdout, stderr)
	}
	planBytes, err := os.ReadFile(filepath.Join(state, "plan.json"))
	if err != nil {
		t.Fatalf("no probe plan: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	var plan struct {
		Probes []struct {
			Label string
			Host  string
		}
	}
	if err := json.Unmarshal(planBytes, &plan); err != nil {
		t.Fatal(err)
	}
	hosts := map[string]string{}
	for _, probe := range plan.Probes {
		hosts[probe.Label] = probe.Host
	}
	for label, want := range map[string]string{
		"box lan tcp/8444":   "10.0.0.10",
		"box lan tcp/8445":   "10.0.0.10",
		"box lan ssh":        "10.0.0.10",
		"lan gateway tcp/80": "10.0.0.1",
	} {
		if hosts[label] != want {
			t.Fatalf("probe %q aims at %q, want %q\n%s", label, hosts[label], want, planBytes)
		}
	}

	stdout, stderr, code := run("")
	if code != 1 || !strings.Contains(stderr, "error: PROBE_LAN_ADDRESS auto: the box has no default IPv4 route; set PROBE_LAN_ADDRESS to the box's LAN address in the settings file\n") {
		t.Fatalf("without a default route the probe must stop with the setting to fix: exit %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	log, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(log), "docker run") || strings.Contains(string(log), "nsenter") {
		t.Fatalf("the probe started a container without a LAN address to check:\n%s", log)
	}
}

func TestRemoteAlphaHostFirewallProbeVerdict(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	env := hostFirewallBaseEnv(t, "")
	for _, tc := range []struct {
		expect string
		code   int
		want   string
	}{
		{"timeout", 6, "FAIL reachable"},
		{"connected", 0, "PASS reachable"},
	} {
		plan := filepath.Join(t.TempDir(), "plan.json")
		writeFile(t, plan, []byte(fmt.Sprintf(`{"timeout":10,"probes":[{"label":"reachable","kind":"tcp","host":"127.0.0.1","port":%d,"expect":%q}]}`, port, tc.expect)), 0o600)
		if output, code := runHostFirewallPython(t, env, "", "probe", plan); code != tc.code || !strings.Contains(output, tc.want) {
			t.Fatalf("probe %s: exit %d (want %d): %s", tc.expect, code, tc.code, output)
		}
	}
}

func TestRemoteAlphaHostFirewallArgumentsAndRoot(t *testing.T) {
	t.Parallel()
	stdout, _, code := runHostFirewall(t, hostFirewallBaseEnv(t, ""), "--help")
	if code != 0 {
		t.Fatalf("--help exit %d", code)
	}
	assertContainsAll(t, "usage", stdout,
		"--plan", "--apply", "--confirm", "--status", "--probe", "--rollback", "--render",
		"SSH_SOURCES and SERVICE_CALLERS have no default\n  and must be set.",
		"the box's LAN services (at PROBE_LAN_ADDRESS, by\n              default the source address of the default IPv4 route)",
		"Changes only the nftables tables inet and bridge es_host_firewall",
		"an open SSH connection from outside SSH_SOURCES",
		"bridge that is not a container interface",
		"container\n              interface with a global or unique-local IPv6 address",
		"never confirmed or rolled back",
		"From a new SSH connection from SSH_SOURCES (loopback does not",
		"whether both tables are loaded at all",
		"as the last --confirm left them (an empty\n              installed file counts as not installed), whether nft accepts\n              the installed rules",
		"every bridge is\n              still a container interface and no container interface has\n              IPv6",
		"Exit\n              0 only when both tables are loaded and as the last --confirm\n              left them, nothing else is in them, nft accepts the installed\n              rules, the drop-in and sshd -T are as the settings say, the\n              unit is enabled for every boot and active and follows\n              nftables.service, no apply is pending, and both host checks\n              pass. The page names what it does not look at.",
		"es_host_firewall_copy while an --apply is undone",
		"records of an earlier --apply in\n              RUN_DIR",
		"(/var/lib/es-host-firewall\n  by default",
		"Not egress lanes",
	)
	if _, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, ""), "--apply", "--confirm"); code != 2 || !strings.Contains(stderr, "at most one mode") {
		t.Fatalf("two modes must be refused, got %d: %s", code, stderr)
	}
	if _, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, ""), "--service-callers=1.2.3.4"); code != 2 || !strings.Contains(stderr, "unknown argument") {
		t.Fatalf("unknown argument must be refused, got %d: %s", code, stderr)
	}

	fakeBin := t.TempDir()
	writeExecutable(t, fakeBin, "id", "#!/bin/sh\nif [ \"$1\" = \"-u\" ]; then echo 1000; exit 0; fi\nexec /usr/bin/id \"$@\"\n")
	for _, mode := range []string{"--plan", "--apply", "--confirm", "--status", "--probe", "--rollback"} {
		_, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, fakeBin), mode)
		if code != 1 || !strings.Contains(stderr, "must run as root") {
			t.Fatalf("%s without root: expected exit 1 and a root error, got %d: %s", mode, code, stderr)
		}
	}
	if _, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, fakeBin), "--render"); code != 0 {
		t.Fatalf("--render must work without root, got %d: %s", code, stderr)
	}
}

// hostFirewallFakeFlock waits as long as it takes.
const hostFirewallFakeFlock = `#!/usr/bin/env python3
# flock -w SECONDS DESCRIPTOR, and flock FILE COMMAND, which macOS does not have.
import fcntl, os, subprocess, sys
if os.environ.get("FAKE_FLOCK_FAIL"):
    sys.exit(1)
if sys.argv[1] == "-w":
    fcntl.flock(int(sys.argv[3]), fcntl.LOCK_EX)
    sys.exit(0)
lock = os.open(sys.argv[1], os.O_RDONLY)
fcntl.flock(lock, fcntl.LOCK_EX)
sys.exit(subprocess.call(sys.argv[2:]))
`

// hostFirewallFakes installs fake root-only commands that record every call.
// The fake nft keeps a "loaded" copy of the last ruleset it loaded and lists
// it in place of the kernel; the fake systemd-run records the rollback
// command; the fake systemctl keeps the timer and unit state in files.
// FAKE_NFT_LOAD_FAIL makes nft refuse to load a ruleset of this script,
// FAKE_SYSTEMD_RUN_FAIL makes systemd-run fail, and FAKE_SYSTEMD_RUN_NO_TIMER
// makes it succeed without a waiting timer. FAKE_SYSTEMCTL_RESTART_DRIFT
// changes the loaded rules after a successful unit restart.
// What --status says when it finds nothing wrong, and of tables that nobody
// touched.
const (
	hostFirewallHealthy    = "RESULT: installed, and the loaded tables are unchanged"
	hostFirewallTablesKept = "loaded tables: as the last --confirm left them"
)

func hostFirewallFakes(t *testing.T, ssEstablished string) (string, string) {
	t.Helper()
	fakeBin := t.TempDir()
	state := t.TempDir()
	log := filepath.Join(state, "calls.log")
	writeExecutable(t, fakeBin, "id", "#!/bin/sh\nif [ \"$1\" = \"-u\" ]; then echo 0; exit 0; fi\nexec /usr/bin/id \"$@\"\n")
	writeExecutable(t, fakeBin, "install", fmt.Sprintf("#!/bin/sh\necho \"install $*\" >>%q\nexit 0\n", log))
	// FAKE_CHOWN_FAIL makes chown fail, as for a file system that refuses it.
	writeExecutable(t, fakeBin, "chown", "#!/bin/sh\n[ -n \"${FAKE_CHOWN_FAIL:-}\" ] && { echo \"chown: Operation not permitted\" >&2; exit 1; }\nexit 0\n")
	writeExecutable(t, fakeBin, "sshd", hostFirewallFakeSSHD)
	// The timer runs out at the first call that is FAKE_TIMER_RUNS_OUT_AT once an
	// --apply has armed it: its undo step goes on beside the caller, which waits
	// only until that has begun. Its nft needs a second for the old rules.
	writeExecutable(t, fakeBin, "timer-runs-out", fmt.Sprintf(`#!/bin/bash
state=%q
[[ -f "$state/rollback-command" && "$*" == "${FAKE_TIMER_RUNS_OUT_AT:-}" ]] && mkdir "$state/undo" 2>/dev/null || exit 0
echo elapsed >"$state/timer"
(FAKE_TIMER_RUNS_OUT_AT="" FAKE_SLOW_UNDO=1 /bin/bash "$state/rollback-command" >"$state/undo/output" 2>&1; echo "$?" >"$state/undo/ended") </dev/null >/dev/null 2>&1 9<&- &
for _ in {1..20}; do [[ -e "$state/undo/begun" || -e "$state/undo/ended" ]] && break; sleep 0.05; done
if [[ -n "${FAKE_CALLER_WAITS:-}" ]]; then while [[ ! -e "$state/undo/ended" ]]; do sleep 0.05; done; fi
`, state))
	writeExecutable(t, fakeBin, "flock", hostFirewallFakeFlock)
	writeExecutable(t, fakeBin, "nft", fmt.Sprintf(`#!/bin/bash
state=%q
echo "nft $*" >>%q
timer-runs-out nft "$@"
if [[ -n "${FAKE_SLOW_UNDO:-}" && "$2" == */rollback.nft ]]; then
  cp "$2" "$state/undo/rules"
  touch "$state/undo/begun"
  sleep 1
  set -- -f "$state/undo/rules"
fi
if [[ "$1" == "-c" ]]; then
  [[ -n "${FAKE_NFT_CHECK_FAIL:-}" && "$3" == *"/$FAKE_NFT_CHECK_FAIL" ]] && { echo "check failed" >&2; exit 1; }
  [[ -n "${FAKE_NFT_REFUSE_ALONE:-}" && -n "${FAKE_NAMESPACE:-}" && "$3" == *"/$FAKE_NFT_REFUSE_ALONE" ]] && exit 1
  exit 0
fi
if [[ "$1" == "-f" ]]; then
  if [[ -n "${FAKE_NFT_REMOVE_FAIL:-}" && "$2" == *remove.nft ]]; then echo "Error: Could not process rule" >&2; exit 1; fi
  if [[ -n "${FAKE_NFT_LOAD_FAIL:-}" ]] && grep -q "^table inet es_host_firewall {" "$2"; then echo "Error: Could not process rule" >&2; exit 1; fi
  for pair in es_host_firewall:loaded es_host_firewall_copy:loaded-copy; do
    grep -Eq "^(flush|delete) table inet ${pair%%%%:*}$" "$2" || continue
    if grep -q "^table inet ${pair%%%%:*} {" "$2"; then cp "$2" "$state/${pair#*:}"; else rm -f "$state/${pair#*:}"; fi
  done
  exit 0
fi
if [[ "$1" == "list" && "$2" == "table" ]]; then
  [[ "$3" == "${FAKE_NFT_WITHOUT:-}" ]] && exit 1 # the table of this family is gone
  if [[ "$4" == *_copy ]]; then [[ -f "$state/loaded-copy" ]]; else [[ -f "$state/loaded" ]]; fi
  exit
fi
if [[ "$1" == "-s" && "$2" == "list" ]]; then
  file="$state/loaded"
  [[ "$5" == *_copy ]] && file="$state/loaded-copy"
  [[ -f "$file" ]] || exit 1
  sed -n "/^table $4 $5 {/,/^}/p" "$file"
  exit 0
fi
exit 0
`, state, log))
	// A network namespace of its own has no tables.
	writeExecutable(t, fakeBin, "unshare", "#!/bin/sh\n[ \"$1\" = --net ] || exit 2\nshift\nFAKE_NAMESPACE=1 exec \"$@\"\n")
	writeExecutable(t, fakeBin, "systemd-run", fmt.Sprintf(`#!/bin/bash
echo "systemd-run $*" >>%q
[[ -n "${FAKE_SYSTEMD_RUN_FAIL:-}" ]] && { echo "Failed to start transient timer unit" >&2; exit 1; }
cmd=()
for arg in "$@"; do case "$arg" in --*) ;; *) cmd+=("$arg") ;; esac; done
printf '%%q ' "${cmd[@]}" >%q/rollback-command
[[ -n "${FAKE_SYSTEMD_RUN_NO_TIMER:-}" ]] && exit 0
echo waiting >%q/timer
`, log, state, state))
	writeExecutable(t, fakeBin, "systemctl", fmt.Sprintf(`#!/bin/bash
state=%q
echo "systemctl $*" >>%q
timer-runs-out systemctl "$@"
[[ "$1" == "reload" && -n "${FAKE_SSHD_RELOAD_FAIL:-}" ]] && exit 1
case "$1" in
  show)
    case "$3" in
      SubState) cat "$state/timer" 2>/dev/null || echo dead ;;
      LoadState) if [[ -f "${FAKE_UNIT_PATH:-}" ]]; then echo "${FAKE_UNIT_LOAD_STATE:-loaded}"; else echo not-found; fi ;;
      ActiveState) cat "$state/active" 2>/dev/null || echo inactive ;;
      *) sed -n "s/^$3=//p" "${FAKE_UNIT_PATH:-/dev/null}" ;;
    esac ;;
  stop) [[ -n "${FAKE_SYSTEMCTL_STOP_FAIL:-}" ]] && exit 1; echo dead >"$state/timer" ;;
  is-enabled)
    [[ "$*" == *es-host-firewall.service* && -f "$state/enabled" ]] || { echo disabled; exit 1; }
    echo "${FAKE_UNIT_ENABLED:-enabled}" ;;
  enable) touch "$state/enabled" ;;
  disable) rm -f "$state/enabled" ;;
  restart)
    echo failed >"$state/active"
    [[ -n "${FAKE_SYSTEMCTL_RESTART_FAIL:-}" ]] && exit 1
    nft -f "$(sed -n 's/^ExecStart=[^ ]* -f //p' "$FAKE_UNIT_PATH")" || exit 1
    while IFS= read -r post; do $post || exit 1; done < <(sed -n 's/^ExecStartPost=//p' "$FAKE_UNIT_PATH")
    echo active >"$state/active"
    if [[ -n "${FAKE_SYSTEMCTL_RESTART_DRIFT:-}" ]]; then
      sed 's/tcp dport 8200 accept/tcp dport 8201 accept/' "$state/loaded" >"$state/loaded.drift" || exit 1
      mv "$state/loaded.drift" "$state/loaded" || exit 1
    fi ;;
  *) exit 0 ;;
esac
`, state, log))
	// The fake sync logs what it flushes and fails for a path that does not
	// exist, when FAKE_SYNC_FAIL is set, and for a directory when
	// FAKE_SYNC_FAIL_DIRS is set. A directory flushed while a file
	// flushed earlier still exists under its temporary name means the rename
	// had not happened yet.
	writeExecutable(t, fakeBin, "sync", fmt.Sprintf(`#!/bin/bash
state=%q
[[ -n "${FAKE_SYNC_FAIL:-}" ]] && { echo "sync: I/O error" >&2; exit 1; }
for arg in "$@"; do
  if [[ -d "$arg" ]]; then
    [[ -n "${FAKE_SYNC_FAIL_DIRS:-}" ]] && { echo "sync: I/O error" >&2; exit 1; }
    while IFS= read -r pending; do [[ -e "$pending" ]] && echo "sync dir before rename of $pending" >>%q; done <"$state/sync-pending" 2>/dev/null
    : >"$state/sync-pending"
    echo "sync dir $arg" >>%q
  elif [[ -f "$arg" ]]; then
    echo "$arg" >>"$state/sync-pending"
    echo "sync file $arg" >>%q
  else
    exit 1
  fi
done
`, state, log, log, log))
	writeExecutable(t, fakeBin, "ss", fmt.Sprintf(`#!/bin/bash
echo "ss $*" >>%q
if [[ "$*" == *"state established"* ]]; then cat %q 2>/dev/null; exit 0; fi
printf 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=5,fd=3))\n'
[[ -n "${FAKE_SS_LISTENERS:-}" ]] && printf '%%s\n' "$FAKE_SS_LISTENERS"
exit 0
`, log, filepath.Join(state, "established")))
	// The fake ip: one docker0 bridge with the Vault address; FAKE_IP_BRIDGES
	// and FAKE_IP_V6 add lines to the bridge list and the IPv6 address list.
	writeExecutable(t, fakeBin, "ip", `#!/bin/bash
case "$*" in
  *"link show type bridge"*) printf '3: docker0: <BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state UP mode DEFAULT\n'; [[ -n "${FAKE_IP_BRIDGES:-}" ]] && printf '%s\n' "$FAKE_IP_BRIDGES" ;;
  *"-6 addr show"*) [[ -n "${FAKE_IP_V6:-}" ]] && printf '%s\n' "$FAKE_IP_V6" ;;
  *"addr show"*) printf '3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n' ;;
esac
exit 0
`)
	writeFile(t, filepath.Join(state, "established"), []byte(ssEstablished), 0o644)
	return fakeBin, state
}

func readCalls(t *testing.T, state string) string {
	t.Helper()
	return readIfExists(filepath.Join(state, "calls.log"))
}

func hostFirewallEnvValue(t *testing.T, env []string, key string) string {
	t.Helper()
	for _, e := range env {
		if k, v, _ := strings.Cut(e, "="); k == key {
			return v
		}
	}
	t.Fatalf("no %s in env", key)
	return ""
}
func hostFirewallEnvWith(env []string, extra ...string) []string {
	keys := map[string]bool{}
	for _, e := range extra {
		keys[strings.SplitN(e, "=", 2)[0]] = true
	}
	var out []string
	for _, e := range env {
		if !keys[strings.SplitN(e, "=", 2)[0]] {
			out = append(out, e)
		}
	}
	return append(out, extra...)
}
func hostFirewallMustFail(t *testing.T, env []string, mode string, code int, want string) {
	t.Helper()
	_, stderr, got := runHostFirewall(t, env, mode)
	if got != code || !strings.Contains(stderr, want) {
		t.Fatalf("%s: exit %d (want %d): %s", mode, got, code, stderr)
	}
}
func hostFirewallRun(t *testing.T, env []string, args ...string) string {
	t.Helper()
	stdout, stderr, code := runHostFirewall(t, env, args...)
	if code != 0 {
		t.Fatalf("%v: exit %d: %s", args, code, stderr)
	}
	return stdout
}
func TestRemoteAlphaHostFirewallApplyConfirmRollbackOrderWithFakes(t *testing.T) {
	t.Parallel()
	fakeBin, state := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.0.0.30:50000\n")
	root := t.TempDir()
	unitPath := filepath.Join(root, "systemd", "es-host-firewall.service")
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		t.Fatal(err)
	}
	env := hostFirewallBaseEnv(t, fakeBin,
		"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
		"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+filepath.Join(root, "run"),
		"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+unitPath,
		"REMOTE_ALPHA_HOST_FIREWALL_SSH_PASSWORD_SOURCES=10.0.0.30/32",
		"FAKE_UNIT_PATH="+unitPath,
	)
	envValue := func(key string) string {
		for _, entry := range env {
			if k, v, _ := strings.Cut(entry, "="); k == key {
				return v
			}
		}
		t.Fatalf("no %s in env", key)
		return ""
	}
	dropIn := envValue("REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN")
	sshdConfig := envValue("REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG")
	for _, dir := range []string{filepath.Join(root, "state"), filepath.Join(root, "run")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	runDir, stateDir := filepath.Join(root, "run"), filepath.Join(root, "state")
	rulesetPath, listingPath := filepath.Join(stateDir, "es-host-firewall.nft"), filepath.Join(stateDir, "es-host-firewall.listing")

	// Plan is the default mode and changes nothing.
	stdout, stderr, code := runHostFirewall(t, env)
	if code != 0 || !strings.Contains(stdout, "RESULT: ready to apply") {
		t.Fatalf("plan: exit %d\n%s\n%s", code, stdout, stderr)
	}
	calls := readCalls(t, state)
	assertContainsNone(t, "plan calls", calls, "nft -f", "systemd-run", "systemctl stop", "systemctl enable", "systemctl restart", "systemctl reload", "install ")
	assertContainsAll(t, "plan sshd checks", stdout,
		"includes "+filepath.Dir(dropIn)+"/*.conf: pass",
		"no other Match blocks in the sshd configuration: pass",
		"pass  from 10.0.0.30",
		"password yes",
		"pass  from 192.0.2.1",
		"== sshd drop-in "+dropIn+" ==",
		"Match Address 10.0.0.30/32",
		"host to Vault source: ",
	)
	if _, err := os.Stat(dropIn); !os.IsNotExist(err) {
		t.Fatalf("plan must not write the sshd drop-in, stat err=%v", err)
	}

	// An sshd configuration the script cannot reason about stops plan.
	otherMatch := filepath.Join(filepath.Dir(dropIn), "60-other.conf")
	writeFile(t, otherMatch, []byte("Match User backup\n\tPasswordAuthentication yes\n"), 0o644)
	if stdout, _, code := runHostFirewall(t, env, "--plan"); code != 1 || !strings.Contains(stdout, "no other Match blocks in the sshd configuration: FAIL") {
		t.Fatalf("plan with another Match block: exit %d\n%s", code, stdout)
	}
	if err := os.Remove(otherMatch); err != nil {
		t.Fatal(err)
	}
	// An invalid sshd configuration stops plan.
	if stdout, _, code := runHostFirewall(t, append(append([]string{}, env...), "FAKE_SSHD_T_FAIL=1"), "--plan"); code != 1 || !strings.Contains(stdout, "sshd -t (configuration valid): FAIL") {
		t.Fatalf("plan with invalid sshd configuration: exit %d\n%s", code, stdout)
	}
	writeFile(t, dropIn, []byte("PasswordAuthentication no\n"), 0o644)
	if stdout, _, code := runHostFirewall(t, env, "--plan"); code != 1 || !strings.Contains(stdout, "is not managed by this script: FAIL (move it away first)") {
		t.Fatalf("plan with an unmanaged drop-in: exit %d\n%s", code, stdout)
	}
	if err := os.Remove(dropIn); err != nil {
		t.Fatal(err)
	}
	savedConfig := mustRead(t, sshdConfig)
	writeFile(t, sshdConfig, []byte("KbdInteractiveAuthentication yes\nX11Forwarding yes\nUsePAM yes\n"), 0o644)
	if stdout, _, code := runHostFirewall(t, env, "--plan"); code != 1 || !strings.Contains(stdout, "the drop-in would not be read") {
		t.Fatalf("plan without Include: exit %d\n%s", code, stdout)
	}
	writeFile(t, sshdConfig, []byte(savedConfig+"match User backup\n\tPasswordAuthentication yes\n"), 0o644)
	if stdout, _, code := runHostFirewall(t, env, "--plan"); code != 1 || !strings.Contains(stdout, "no other Match blocks in the sshd configuration: FAIL") {
		t.Fatalf("plan with Match in sshd_config: exit %d\n%s", code, stdout)
	}
	writeFile(t, sshdConfig, []byte(savedConfig), 0o644)
	for _, tc := range []struct{ env, want string }{
		{"FAKE_SSHD_KBD_ANY=1", "keyboard-interactive yes, X11 no"},
		{"FAKE_SSHD_X11_ANY=1", "keyboard-interactive no, X11 yes"},
	} {
		if stdout, _, code := runHostFirewall(t, append(append([]string{}, env...), tc.env), "--plan"); code != 1 || !strings.Contains(stdout, tc.want) {
			t.Fatalf("plan with %s: exit %d\n%s", tc.env, code, stdout)
		}
	}

	// A failing kernel check stops apply before any effect.
	failEnv := append(append([]string{}, env...), "FAKE_NFT_CHECK_FAIL=candidate.nft")
	stdout, _, code = runHostFirewall(t, failEnv, "--apply")
	if code != 1 || !strings.Contains(stdout, "RESULT: not applied; nothing was changed") {
		t.Fatalf("apply with failing check: exit %d\n%s", code, stdout)
	}
	assertContainsNone(t, "failed apply calls", readCalls(t, state), "nft -f", "systemd-run")

	// Confirm without an apply is refused.
	if _, stderr, code := runHostFirewall(t, env, "--confirm"); code != 1 || !strings.Contains(stderr, "no apply is awaiting confirm") {
		t.Fatalf("confirm without apply: exit %d: %s", code, stderr)
	}

	// Apply arms the rollback before it loads the ruleset.
	if err := os.WriteFile(filepath.Join(state, "calls.log"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runHostFirewall(t, env, "--apply")
	if code != 0 || !strings.Contains(stdout, "RESULT: applied, awaiting confirm") {
		t.Fatalf("apply: exit %d\n%s\n%s", code, stdout, stderr)
	}
	calls = readCalls(t, state)
	runIndex := strings.Index(calls, "systemd-run")
	loadIndex := strings.Index(calls, "nft -f "+filepath.Join(root, "run", "candidate.nft"))
	if runIndex < 0 || loadIndex < 0 || runIndex > loadIndex {
		t.Fatalf("the rollback timer must be armed before the ruleset loads:\n%s", calls)
	}
	assertContainsAll(t, "apply timer", calls, "--on-active=180s", "--collect", "--unit=es-host-firewall-rollback")
	rollbackCommand := readIfExists(filepath.Join(state, "rollback-command"))
	if !strings.Contains(rollbackCommand, filepath.Join(root, "run", "rollback.sh")) {
		t.Fatalf("rollback command must run the rollback script, got %q", rollbackCommand)
	}
	rollbackScript := mustRead(t, filepath.Join(root, "run", "rollback.sh"))
	assertContainsAll(t, "rollback script", rollbackScript,
		"-f '"+filepath.Join(root, "run", "rollback.nft")+"'",
		"-f '"+dropIn+"'",
		"is-active --quiet 'ssh.service'",
		"reload 'ssh.service'",
	)
	sshdIndex := strings.Index(calls, "systemctl reload ssh.service")
	if sshdIndex < 0 || sshdIndex < runIndex {
		t.Fatalf("sshd must reload after the rollback timer is armed:\n%s", calls)
	}
	renderedDropIn, _ := runHostFirewallPython(t, env, "", "render-sshd")
	if got := mustRead(t, dropIn); got != renderedDropIn {
		t.Fatalf("apply must install the rendered sshd drop-in, got:\n%s", got)
	}
	rollbackFile := mustRead(t, filepath.Join(root, "run", "rollback.nft"))
	if rollbackFile != "table inet es_host_firewall\ndelete table inet es_host_firewall\ntable bridge es_host_firewall\ndelete table bridge es_host_firewall\n" {
		t.Fatalf("with no earlier tables the rollback file must only remove ours, got:\n%s", rollbackFile)
	}
	for name, want := range map[string]string{
		"rollback-copy.nft":     strings.ReplaceAll(rollbackFile, "es_host_firewall", "es_host_firewall_copy"),
		"rollback-copy-off.nft": strings.ReplaceAll(rollbackFile, "es_host_firewall", "es_host_firewall_copy"),
	} {
		if got := mustRead(t, filepath.Join(runDir, name)); got != want {
			t.Fatalf("%s with no earlier tables:\n%s", name, got)
		}
	}
	assertContainsAll(t, "apply records and timer", calls,
		"install -d -m 0700 -o root -g root "+runDir,
		"systemctl reset-failed es-host-firewall-rollback.service es-host-firewall-rollback.timer",
		"--timer-property=AccuracySec=1s")
	for path, wantMode := range map[string]os.FileMode{
		filepath.Join(runDir, "rollback.sh"): 0o700, filepath.Join(runDir, "rollback.nft"): 0o600,
		filepath.Join(runDir, "rollback-copy.nft"): 0o600, filepath.Join(runDir, "rollback-copy-off.nft"): 0o600,
		filepath.Join(runDir, "candidate.nft"): 0o600, filepath.Join(runDir, "candidate-sshd.conf"): 0o600, dropIn: 0o644,
	} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != wantMode {
			t.Fatalf("%s: mode %v, want %o (err %v)", path, info, wantMode, err)
		}
	}
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 3 || !strings.Contains(stdout, "rollback timer: PENDING (an apply awaits --confirm)") ||
		!strings.Contains(stdout, "RESULT: apply awaiting confirm") {
		t.Fatalf("status while pending: exit %d\n%s", code, stdout)
	}

	// A second apply while one awaits confirm is refused.
	if stdout, _, code := runHostFirewall(t, env, "--apply"); code != 1 || !strings.Contains(stdout, "no earlier apply awaiting confirm: FAIL") {
		t.Fatalf("second apply: exit %d\n%s", code, stdout)
	}

	// Confirm from the connection that applied is refused.
	if _, stderr, code := runHostFirewall(t, env, "--confirm"); code != 1 || !strings.Contains(stderr, "SSH connection opened after --apply") {
		t.Fatalf("confirm without a new SSH connection: exit %d: %s", code, stderr)
	}
	// Confirm with different settings is refused, including only the drop-in.
	otherEnv := append(append([]string{}, env...), "REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS=10.0.0.31/32")
	if _, stderr, code := runHostFirewall(t, otherEnv, "--confirm"); code != 1 || !strings.Contains(stderr, "do not render the applied ruleset") {
		t.Fatalf("confirm with other settings: exit %d: %s", code, stderr)
	}
	if _, stderr, code := runHostFirewall(t, append(append([]string{}, env...), "REMOTE_ALPHA_HOST_FIREWALL_SSH_PASSWORD_SOURCES=10.0.0.29/32"), "--confirm"); code != 1 || !strings.Contains(stderr, "do not render the applied ruleset") {
		t.Fatalf("confirm with other password sources: exit %d: %s", code, stderr)
	}
	if _, stderr, code := runHostFirewall(t, append(append([]string{}, env...), "REMOTE_ALPHA_HOST_FIREWALL_CONFIRM_WITHOUT_NEW_SSH=0"), "--confirm"); code != 1 || !strings.Contains(stderr, "SSH connection opened after --apply") {
		t.Fatalf("confirm with CONFIRM_WITHOUT_NEW_SSH=0: exit %d: %s", code, stderr)
	}
	recordModes := map[string]os.FileMode{"candidate.nft": 0o600, "candidate-sshd.conf": 0o600, "rollback.nft": 0o600, "applied.listing": 0o644, "ssh-peers-at-apply": 0o644, "rollback.sh": 0o700, "turn.lock": 0o644}
	savedRecords := map[string]string{}
	for name := range recordModes {
		savedRecords[name] = mustRead(t, filepath.Join(runDir, name))
	}
	for name, mode := range recordModes {
		path := filepath.Join(runDir, name)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if _, stderr, code := runHostFirewall(t, env, "--confirm"); code != 1 || !strings.Contains(stderr, "the apply records under "+runDir+" are missing; nothing was changed") {
			t.Fatalf("confirm missing %s: exit %d: %s", name, code, stderr)
		}
		writeFile(t, path, []byte(savedRecords[name]), mode)
	}

	// A new SSH connection allows confirm, which stops the timer before it
	// installs the files.
	writeFile(t, filepath.Join(state, "established"), []byte("0 0 10.0.0.10:22 10.0.0.30:50000\n0 0 10.0.0.10:22 10.0.0.30:50010\n"), 0o644)
	pendingDropIn := mustRead(t, dropIn)
	pendingMarker := mustRead(t, filepath.Join(runDir, "unconfirmed"))
	pendingLoaded := mustRead(t, filepath.Join(state, "loaded"))
	restorePending := func() {
		for name, mode := range recordModes {
			writeFile(t, filepath.Join(runDir, name), []byte(savedRecords[name]), mode)
		}
		writeFile(t, dropIn, []byte(pendingDropIn), 0o644)
		writeFile(t, filepath.Join(runDir, "unconfirmed"), []byte(pendingMarker), 0o644)
		writeFile(t, filepath.Join(state, "loaded"), []byte(pendingLoaded), 0o644)
		writeFile(t, filepath.Join(state, "timer"), []byte("waiting\n"), 0o644)
	}
	for _, tc := range []struct{ name, envExtra, want string }{
		{"tables", "", "the loaded tables changed since --apply; restored the state from before --apply. Nothing was installed"},
		{"dropin", "", "the sshd drop-in changed since --apply or sshd no longer does what it says; restored the state from before --apply. Nothing was installed"},
		{"sshd", "FAKE_SSHD_WRONG_FOR=" + sshdConfig, "the sshd drop-in changed since --apply or sshd no longer does what it says; restored the state from before --apply. Nothing was installed"},
	} {
		switch tc.name {
		case "tables":
			writeFile(t, filepath.Join(state, "loaded"), []byte(strings.Replace(mustRead(t, filepath.Join(state, "loaded")), "tcp dport 8200 accept", "tcp dport 8201 accept", 1)), 0o644)
		case "dropin":
			writeFile(t, dropIn, []byte(mustRead(t, dropIn)+"PasswordAuthentication yes\n"), 0o644)
		}
		envExtra := env
		if tc.envExtra != "" {
			envExtra = append(append([]string{}, env...), tc.envExtra)
		}
		if _, stderr, code := runHostFirewall(t, envExtra, "--confirm"); code != 1 || !strings.Contains(stderr, tc.want) {
			t.Fatalf("confirm with changed %s: exit %d: %s", tc.name, code, stderr)
		}
		if _, err := os.Stat(dropIn); !os.IsNotExist(err) {
			t.Fatalf("a failed confirm must remove the drop-in, stat err=%v", err)
		}
		restorePending()
	}
	if _, stderr, code := runHostFirewall(t, append(append([]string{}, env...), "FAKE_SYSTEMCTL_STOP_FAIL=1"), "--confirm"); code != 1 || !strings.Contains(stderr, "could not stop the rollback timer; it will restore the previous rules. Nothing was installed") {
		t.Fatalf("confirm with failing timer stop: exit %d: %s", code, stderr)
	}
	writeFile(t, filepath.Join(runDir, "sshd-previous.conf"), []byte("previous\n"), 0o600)
	if err := os.WriteFile(filepath.Join(state, "calls.log"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runHostFirewall(t, env, "--confirm")
	if code != 0 || !strings.Contains(stdout, "RESULT: confirmed") {
		t.Fatalf("confirm: exit %d\n%s\n%s", code, stdout, stderr)
	}
	calls = readCalls(t, state)
	stopIndex := strings.Index(calls, "systemctl stop es-host-firewall-rollback.timer")
	enableIndex := strings.Index(calls, "systemctl enable --quiet es-host-firewall.service")
	if stopIndex < 0 || enableIndex < 0 || stopIndex > enableIndex {
		t.Fatalf("confirm must stop the timer before installing:\n%s", calls)
	}
	installed := mustRead(t, filepath.Join(root, "state", "es-host-firewall.nft"))
	rendered, _, _ := runHostFirewall(t, env, "--render")
	if installed != rendered {
		t.Fatal("the installed ruleset must be the rendered one")
	}
	unit := mustRead(t, unitPath)
	assertContainsAll(t, "unit", unit, "ExecStart=", "-f "+filepath.Join(root, "state", "es-host-firewall.nft"), "WantedBy=sysinit.target", "Before=network-pre.target docker.service nomad.service",
		"ExecStartPost="+filepath.Join(fakeBin, "nft")+" list table inet es_host_firewall\n",
		"ExecStartPost="+filepath.Join(fakeBin, "nft")+" list table bridge es_host_firewall\n")
	assertContainsAll(t, "confirm install calls", calls,
		"install -d -m 0755 -o root -g root "+stateDir,
		"systemctl daemon-reload", "systemctl restart es-host-firewall.service")
	if !(strings.Index(calls, "systemctl daemon-reload") < strings.Index(calls, "systemctl enable") &&
		strings.Index(calls, "systemctl enable") < strings.Index(calls, "systemctl restart")) {
		t.Fatalf("confirm order is wrong:\n%s", calls)
	}
	for _, path := range []string{rulesetPath, listingPath, unitPath, dropIn} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("%s: installed mode %v, want 0644 (err %v)", path, info, err)
		}
	}
	for _, name := range []string{"candidate.nft", "candidate-sshd.conf", "rollback.nft", "rollback-copy.nft", "rollback-copy-off.nft", "applied.listing", "ssh-peers-at-apply", "rollback.sh", "sshd-previous.conf", "unconfirmed"} {
		if _, err := os.Stat(filepath.Join(runDir, name)); !os.IsNotExist(err) {
			t.Fatalf("confirm must remove %s, stat err=%v", name, err)
		}
	}

	// Status: everything that it checks is as it should be.
	stdout, _, code = runHostFirewall(t, env, "--status")
	if code != 0 || !strings.Contains(stdout, hostFirewallHealthy) || !strings.Contains(stdout, "host to Vault source: ") ||
		!strings.Contains(stdout, "every bridge is a container interface: pass") || !strings.Contains(stdout, "no container interface has IPv6: pass") ||
		!strings.Contains(stdout, "every loaded chain, set and counter is one of the ruleset: pass") {
		t.Fatalf("status: exit %d\n%s", code, stdout)
	}
	// Host drift that --apply would refuse: a bridge that is not a container
	// interface, or a container interface with IPv6, appears later.
	for _, drift := range []struct{ name, env, want string }{
		{"other bridge", "FAKE_IP_BRIDGES=12: virbr0: <BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN mode DEFAULT", "every bridge is a container interface: FAIL\n  bridge docker0"},
		{"container ipv6", "FAKE_IP_V6=3: docker0    inet6 fd00:dead:beef::1/64 scope global", "no container interface has IPv6: FAIL\n  container interface with IPv6: docker0 fd00:dead:beef::1/64"},
	} {
		stdout, _, code = runHostFirewall(t, append(append([]string{}, env...), drift.env), "--status")
		if code != 1 || !strings.Contains(stdout, drift.want) || !strings.Contains(stdout, "RESULT: not installed, changed, or a host check failed") {
			t.Fatalf("status with %s: exit %d\n%s", drift.name, code, stdout)
		}
	}
	// Drift: the sshd drop-in edited by hand.
	writeFile(t, dropIn, []byte(renderedDropIn+"PasswordAuthentication yes\n"), 0o644)
	stdout, _, code = runHostFirewall(t, env, "--status")
	if code != 1 || !strings.Contains(stdout, "DIFFERS from the current settings") {
		t.Fatalf("status after sshd drift: exit %d\n%s", code, stdout)
	}
	// Drift: the drop-in alone is gone.
	if err := os.Remove(dropIn); err != nil {
		t.Fatal(err)
	}
	stdout, _, code = runHostFirewall(t, env, "--status")
	if code != 1 || !strings.Contains(stdout, "sshd drop-in "+dropIn+": none\n") {
		t.Fatalf("status without the sshd drop-in: exit %d\n%s", code, stdout)
	}
	writeFile(t, dropIn, []byte(renderedDropIn), 0o644)
	// Drift: sshd itself no longer does what the drop-in says.
	stdout, _, code = runHostFirewall(t, append(append([]string{}, env...), "FAKE_SSHD_WRONG_FOR="+sshdConfig), "--status")
	if code != 1 || !strings.Contains(stdout, "FAIL  from 192.0.2.1") {
		t.Fatalf("status with sshd granting passwords elsewhere: exit %d\n%s", code, stdout)
	}

	// Drift: the unit is no longer enabled.
	if err := os.Remove(filepath.Join(state, "enabled")); err != nil {
		t.Fatal(err)
	}
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 1 || !strings.Contains(stdout, "unit es-host-firewall.service: NOT enabled") {
		t.Fatalf("status with disabled unit: exit %d\n%s", code, stdout)
	}
	writeFile(t, filepath.Join(state, "enabled"), nil, 0o644)
	oldListing := mustRead(t, listingPath)

	// A failed second confirm restores the previous installed files and tables.
	normalUnit := mustRead(t, unitPath)
	writeFile(t, unitPath, []byte(normalUnit+"# previous unit text\n"), 0o644)
	oldRuleset, oldUnit, oldEnabled := mustRead(t, rulesetPath), mustRead(t, unitPath), mustRead(t, filepath.Join(state, "enabled"))
	env2 := append(append([]string{}, env...), "REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS=10.0.0.31/32")
	if stdout, stderr, code := runHostFirewall(t, env2, "--apply"); code != 0 {
		t.Fatalf("second apply: exit %d\n%s\n%s", code, stdout, stderr)
	}
	rollbackFile = mustRead(t, filepath.Join(runDir, "rollback.nft"))
	assertContainsAll(t, "rollback.nft with existing tables", rollbackFile,
		"table inet es_host_firewall\ndelete table inet es_host_firewall\ntable bridge es_host_firewall\ndelete table bridge es_host_firewall\ntable inet es_host_firewall {",
		"table bridge es_host_firewall {", "10.0.0.30/32")
	assertContainsNone(t, "rollback.nft with existing tables", rollbackFile, "10.0.0.31/32")
	// Its copy is the same with another name.
	named := regexp.MustCompile(`(?m)^((?:delete )?table (?:inet|bridge) es_host_firewall)( \{)?$`)
	if got := mustRead(t, filepath.Join(runDir, "rollback-copy.nft")); got != named.ReplaceAllString(rollbackFile, "${1}_copy$2") {
		t.Fatalf("the copy differs from the rollback file by more than the name of its tables:\n%s", got)
	}
	writeFile(t, filepath.Join(state, "established"), []byte("0 0 10.0.0.10:22 10.0.0.30:50000\n0 0 10.0.0.10:22 10.0.0.30:50010\n0 0 10.0.0.10:22 10.0.0.30:50020\n"), 0o644)
	if _, stderr, code := runHostFirewall(t, append(append([]string{}, env2...), "FAKE_SYSTEMCTL_RESTART_FAIL=1"), "--confirm"); code != 1 || !strings.Contains(stderr, "install failed; restoring the previous files") {
		t.Fatalf("confirm with failing restart: exit %d: %s", code, stderr)
	}
	if mustRead(t, rulesetPath) != oldRuleset || mustRead(t, unitPath) != oldUnit || mustRead(t, dropIn) != renderedDropIn ||
		mustRead(t, listingPath) != oldListing || mustRead(t, filepath.Join(state, "enabled")) != oldEnabled {
		t.Fatal("a failed confirm must restore the previous installed files")
	}
	if loadedNow := mustRead(t, filepath.Join(state, "loaded")); !strings.Contains(loadedNow, "10.0.0.30/32") || strings.Contains(loadedNow, "10.0.0.31/32") {
		t.Fatalf("a failed confirm must restore the previous tables: %s", loadedNow)
	}
	if _, err := os.Stat(filepath.Join(state, "loaded-copy")); !os.IsNotExist(err) {
		t.Fatalf("the copy of the old rules must go when they are back, stat err=%v", err)
	}
	writeFile(t, unitPath, []byte(normalUnit), 0o644)

	// Drift: the loaded tables change behind the script's back.
	loaded := filepath.Join(state, "loaded")
	writeFile(t, loaded, []byte(strings.Replace(mustRead(t, loaded), "tcp dport 8200 accept", "tcp dport 8201 accept", 1)), 0o644)
	stdout, _, code = runHostFirewall(t, env, "--status")
	if code != 1 || !strings.Contains(stdout, "loaded tables: DIFFER") {
		t.Fatalf("status after drift: exit %d\n%s", code, stdout)
	}

	// A rollback whose nft removal fails leaves the files and tables in place.
	if _, stderr, code := runHostFirewall(t, append(append([]string{}, env...), "FAKE_NFT_REMOVE_FAIL=1"), "--rollback"); code != 1 || !strings.Contains(stderr, "nft could not remove the tables") {
		t.Fatalf("rollback with failing nft removal: exit %d: %s", code, stderr)
	}
	for _, path := range []string{rulesetPath, listingPath, dropIn, loaded} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("a failed rollback must leave %s in place: %v", path, err)
		}
	}

	// Rollback removes tables, unit and files.
	stdout, stderr, code = runHostFirewall(t, env, "--rollback")
	if code != 0 || !strings.Contains(stdout, "RESULT: removed") {
		t.Fatalf("rollback: exit %d\n%s\n%s", code, stdout, stderr)
	}
	for _, path := range []string{unitPath, filepath.Join(root, "state", "es-host-firewall.nft"), filepath.Join(root, "state", "es-host-firewall.listing"), filepath.Join(root, "state"), loaded, dropIn} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("rollback must remove %s, stat err=%v", path, err)
		}
	}

	// If sshd does not do what the installed drop-in says, apply undoes
	// itself at once: tables, drop-in and the timer.
	if err := os.WriteFile(filepath.Join(state, "calls.log"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// (install is faked here, so recreate the run directory --rollback removed.)
	if err := os.MkdirAll(filepath.Join(root, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	wrongEnv := append(append([]string{}, env...), "FAKE_SSHD_WRONG_FOR="+sshdConfig)
	stdout, stderr, code = runHostFirewall(t, wrongEnv, "--apply")
	if code != 1 || !strings.Contains(stderr, "sshd does not do what the drop-in says; restored the state from before --apply") {
		t.Fatalf("apply with sshd disagreeing: exit %d\n%s\n%s", code, stdout, stderr)
	}
	for _, path := range []string{dropIn, loaded} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("a self-undone apply must leave no %s, stat err=%v", path, err)
		}
	}
	if timer := strings.TrimSpace(readIfExists(filepath.Join(state, "timer"))); timer != "dead" {
		t.Fatalf("a self-undone apply must stop the timer, got %q", timer)
	}
	assertContainsNone(t, "self-undone apply", readCalls(t, state), "systemctl reload ssh.service\nsystemctl reload")
	writeFile(t, dropIn, []byte("PasswordAuthentication no\n"), 0o644)
	if _, stderr, code := runHostFirewall(t, env, "--rollback"); code != 0 || !strings.Contains(stderr, "is not managed by this script; left in place") || mustRead(t, dropIn) != "PasswordAuthentication no\n" {
		t.Fatalf("unmanaged drop-in rollback: exit %d: %s", code, stderr)
	}
}

// TestRemoteAlphaHostFirewallApplyRefusesSSHPeerOutsideSources: an SSH
// connection from outside SSH_SOURCES would be cut by the new rules, so
// --plan and --apply refuse before any effect.
func TestRemoteAlphaHostFirewallApplyRefusesSSHPeerOutsideSources(t *testing.T) {
	t.Parallel()
	fakeBin, state := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.9.9.9:50000\n")
	root := t.TempDir()
	env := hostFirewallBaseEnv(t, fakeBin,
		"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
		"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+filepath.Join(root, "run"),
		"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+filepath.Join(root, "es-host-firewall.service"),
	)
	for _, mode := range []string{"--plan", "--apply"} {
		stdout, _, code := runHostFirewall(t, env, mode)
		if code != 1 || !strings.Contains(stdout, "current SSH peers stay allowed: FAIL") || !strings.Contains(stdout, "10.9.9.9") {
			t.Fatalf("%s with an SSH peer outside SSH_SOURCES: exit %d\n%s", mode, code, stdout)
		}
	}
	assertContainsNone(t, "calls", readCalls(t, state), "nft -f", "systemd-run", "systemctl reload")
}

// TestRemoteAlphaHostFirewallApplyRefusesOtherBridgesAndContainerIPv6: the
// bridge table's IPv6 rule covers every bridge, and container IPv6 would
// reach the LAN's IPv6 prefix, so --plan and --apply refuse both.
func TestRemoteAlphaHostFirewallApplyRefusesOtherBridgesAndContainerIPv6(t *testing.T) {
	t.Parallel()
	fakeBin, state := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.0.0.30:50000\n")
	root := t.TempDir()
	base := hostFirewallBaseEnv(t, fakeBin,
		"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
		"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+filepath.Join(root, "run"),
		"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+filepath.Join(root, "es-host-firewall.service"),
	)
	stdout, _, code := runHostFirewall(t, base, "--plan")
	if code != 0 || !strings.Contains(stdout, "every bridge is a container interface: pass") || !strings.Contains(stdout, "no container interface has IPv6: pass") {
		t.Fatalf("plan with only docker0: exit %d\n%s", code, stdout)
	}
	// br_netfilter is read from its sysctl file, which exists whether it is
	// a module or built in.
	want := "br_netfilter: not active"
	if _, err := os.Stat("/proc/sys/net/bridge/bridge-nf-call-iptables"); err == nil {
		want = "br_netfilter: active (bridged traffic also passes the inet rules: iptables "
	}
	if !strings.Contains(stdout, want) {
		t.Fatalf("plan must report br_netfilter from /proc/sys/net/bridge (want %q):\n%s", want, stdout)
	}
	assertContainsNone(t, "calls", readCalls(t, state), "nft -f", "systemd-run", "systemctl reload")
	for _, tc := range []struct{ env, fail string }{
		{"REMOTE_ALPHA_HOST_FIREWALL_VAULT_ADDRESS=172.20.0.1", "the Vault address is on a container interface: FAIL"},
		{"FAKE_SS_LISTENERS=tcp LISTEN 0 5 0.0.0.0:5900 0.0.0.0:* users:((\"vnc\",pid=7,fd=3))", "every newly blocked listener is accepted: FAIL"},
	} {
		stdout, _, code := runHostFirewall(t, append(append([]string{}, base...), tc.env), "--apply")
		if code != 1 || !strings.Contains(stdout, tc.fail) || !strings.Contains(stdout, "RESULT: not applied; nothing was changed") {
			t.Fatalf("apply with %s: exit %d\n%s", tc.env, code, stdout)
		}
	}
	assertContainsNone(t, "refused apply calls", readCalls(t, state), "nft -f", "systemd-run", "install ")
	cases := []struct{ name, env, fail string }{
		{"other_bridge", "FAKE_IP_BRIDGES=12: virbr0: <BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN mode DEFAULT", "every bridge is a container interface: FAIL"},
		{"container_ipv6", "FAKE_IP_V6=3: docker0    inet6 fd00:dead:beef::1/64 scope global", "no container interface has IPv6: FAIL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			subFakeBin, subState := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.0.0.30:50000\n")
			subRoot := t.TempDir()
			env := hostFirewallBaseEnv(t, subFakeBin,
				"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(subRoot, "state"),
				"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+filepath.Join(subRoot, "run"),
				"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+filepath.Join(subRoot, "es-host-firewall.service"),
				tc.env,
			)
			for _, mode := range []string{"--plan", "--apply"} {
				stdout, _, code := runHostFirewall(t, env, mode)
				if code != 1 || !strings.Contains(stdout, tc.fail) {
					t.Fatalf("%s: exit %d\n%s", mode, code, stdout)
				}
			}
			assertContainsNone(t, "calls", readCalls(t, subState), "nft -f", "systemd-run", "systemctl reload")
		})
	}
}

// An --apply that stops before the ruleset is loaded changes nothing, so it
// must not leave the unconfirmed marker behind: a later --plan or --apply
// would otherwise refuse with "never confirmed" until --rollback.
func TestRemoteAlphaHostFirewallApplyFailuresLeaveNoUnconfirmedMarker(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, env, stderr string
		timerStopped      bool
	}{
		{"undo_step_does_not_load", "FAKE_NFT_CHECK_FAIL=rollback.nft", "the rollback file for the current rules does not load; nothing was changed", false},
		{"copy_of_the_undo_step_does_not_load", "FAKE_NFT_CHECK_FAIL=rollback-copy.nft", "the rollback file for the current rules does not load; nothing was changed", false},
		{"timer_cannot_be_armed", "FAKE_SYSTEMD_RUN_FAIL=1", "could not arm the rollback timer; nothing was changed", false},
		{"timer_not_active_after_arming", "FAKE_SYSTEMD_RUN_NO_TIMER=1", "the rollback timer is not active after arming it; nothing was changed", false},
		{"nft_refuses_the_ruleset", "FAKE_NFT_LOAD_FAIL=1", "nft refused the ruleset; the transaction changed nothing", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fakeBin, state := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.0.0.30:50000\n")
			root := t.TempDir()
			unitPath := filepath.Join(root, "systemd", "es-host-firewall.service")
			runDir := filepath.Join(root, "run")
			for _, dir := range []string{filepath.Dir(unitPath), filepath.Join(root, "state"), runDir} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			env := hostFirewallBaseEnv(t, fakeBin,
				"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
				"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+runDir,
				"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+unitPath,
				"FAKE_UNIT_PATH="+unitPath,
			)
			var dropIn string
			for _, entry := range env {
				if k, v, _ := strings.Cut(entry, "="); k == "REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN" {
					dropIn = v
				}
			}
			stdout, stderr, code := runHostFirewall(t, append(append([]string{}, env...), tc.env), "--apply")
			if code != 1 || !strings.Contains(stderr, tc.stderr) {
				t.Fatalf("apply: expected exit 1 and %q, got %d\n%s\n%s", tc.stderr, code, stdout, stderr)
			}
			if _, err := os.Stat(filepath.Join(runDir, "unconfirmed")); !os.IsNotExist(err) {
				t.Fatalf("a failed apply must not leave the unconfirmed marker, stat err=%v", err)
			}
			if _, err := os.Stat(filepath.Join(state, "loaded")); !os.IsNotExist(err) {
				t.Fatalf("no ruleset may be loaded, stat err=%v", err)
			}
			if _, err := os.Stat(dropIn); !os.IsNotExist(err) {
				t.Fatalf("no sshd drop-in may be installed, stat err=%v", err)
			}
			if tc.timerStopped {
				if got := strings.TrimSpace(readIfExists(filepath.Join(state, "timer"))); got != "dead" {
					t.Fatalf("the armed rollback timer must be stopped, got %q", got)
				}
			}
			// Nothing left over: the next plan passes, with no complaint about
			// an earlier apply.
			if stdout, _, code := runHostFirewall(t, env, "--plan"); code != 0 || !strings.Contains(stdout, "no earlier apply awaiting confirm: pass") {
				t.Fatalf("plan after the failed apply: exit %d\n%s", code, stdout)
			}
		})
	}
}

// appliedHostFirewallFakes runs --apply against the fakes and opens a new
// SSH-like connection, so that --confirm can follow. It returns the
// environment, the fakes' state directory and the paths --confirm installs
// the ruleset and its listing at.
func appliedHostFirewallFakes(t *testing.T) (env []string, state, ruleset, listing string) {
	t.Helper()
	fakeBin, state := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.0.0.30:50000\n")
	root := t.TempDir()
	unitPath := filepath.Join(root, "systemd", "es-host-firewall.service")
	for _, dir := range []string{filepath.Dir(unitPath), filepath.Join(root, "state"), filepath.Join(root, "run")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	env = hostFirewallBaseEnv(t, fakeBin,
		"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
		"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+filepath.Join(root, "run"),
		"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+unitPath,
		"FAKE_UNIT_PATH="+unitPath,
	)
	if stdout, stderr, code := runHostFirewall(t, env, "--apply"); code != 0 {
		t.Fatalf("apply: exit %d\n%s\n%s", code, stdout, stderr)
	}
	writeFile(t, filepath.Join(state, "established"),
		[]byte("0 0 10.0.0.10:22 10.0.0.30:50000\n0 0 10.0.0.10:22 10.0.0.30:50010\n"), 0o644)
	return env, state, filepath.Join(root, "state", "es-host-firewall.nft"), filepath.Join(root, "state", "es-host-firewall.listing")
}

// confirmedHostFirewallFakes is appliedHostFirewallFakes followed by a
// --confirm and a healthy --status.
func confirmedHostFirewallFakes(t *testing.T) (env []string, state, ruleset, listing string) {
	t.Helper()
	env, state, ruleset, listing = appliedHostFirewallFakes(t)
	if stdout, stderr, code := runHostFirewall(t, env, "--confirm"); code != 0 || !strings.Contains(stdout, "RESULT: confirmed") {
		t.Fatalf("confirm: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 0 || !strings.Contains(stdout, hostFirewallTablesKept) {
		t.Fatalf("status after confirm must be healthy: exit %d\n%s", code, stdout)
	}
	return env, state, ruleset, listing
}

// TestRemoteAlphaHostFirewallStatusChecksTheTablesAreLoaded: --status
// checks the tables themselves, not only the installed listing against the
// loaded tables, and an empty installed file counts as not installed.
// (RT07-1: after a crash left both files empty and no tables loaded, an
// empty listing matched the empty set of loaded tables and --status said
// that all was well.)
func TestRemoteAlphaHostFirewallStatusChecksTheTablesAreLoaded(t *testing.T) {
	t.Parallel()
	const missing = "loaded tables: MISSING (table inet es_host_firewall, table bridge es_host_firewall not loaded); the firewall is not in force"
	const restart = missing + "; run systemctl restart es-host-firewall.service\n"
	const failed = "RESULT: not installed, changed, or a host check failed"
	for _, tc := range []struct {
		name          string
		emptyRuleset  bool
		emptyListing  bool
		dropTables    bool
		want, notWant []string
	}{
		{name: "tables_gone_files_intact", dropTables: true,
			want:    []string{restart, "installed ruleset: /"},
			notWant: []string{hostFirewallTablesKept, "loaded tables: DIFFER"}},
		{name: "ruleset_empty_tables_loaded", emptyRuleset: true,
			want:    []string{"installed ruleset: EMPTY (", "for example after a crash during an install); run --plan, --apply and --confirm\n"},
			notWant: []string{"loaded tables: MISSING", hostFirewallTablesKept}},
		{name: "listing_empty_tables_loaded", emptyListing: true,
			want:    []string{"installed ruleset: EMPTY ("},
			notWant: []string{"loaded tables: MISSING", hostFirewallTablesKept}},
		{name: "both_empty_tables_gone", emptyRuleset: true, emptyListing: true, dropTables: true,
			want:    []string{missing + "; run --plan, --apply and --confirm\n", "installed ruleset: EMPTY ("},
			notWant: []string{hostFirewallTablesKept}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env, state, ruleset, listing := confirmedHostFirewallFakes(t)
			if tc.emptyRuleset {
				writeFile(t, ruleset, nil, 0o644)
			}
			if tc.emptyListing {
				writeFile(t, listing, nil, 0o644)
			}
			if tc.dropTables {
				if err := os.Remove(filepath.Join(state, "loaded")); err != nil {
					t.Fatal(err)
				}
			}
			stdout, _, code := runHostFirewall(t, env, "--status")
			if code != 1 || !strings.Contains(stdout, failed) {
				t.Fatalf("status: expected exit 1 and %q, got %d\n%s", failed, code, stdout)
			}
			assertContainsAll(t, "status", stdout, tc.want...)
			assertContainsNone(t, "status", stdout, tc.notWant...)
		})
	}
}

// RT07-1 (Low; bug + monitoring gap): the installer (install_file) renames the
// ruleset and listing into place without fsync, so a crash or power loss just
// after --confirm can leave both files present but empty. --status then reports
// that the tables match the installed ruleset, and exits 0, although no es_host_firewall tables are loaded: the box is open at
// the nft layer while every signal says healthy. The es-host-firewall.service
// unit makes it worse: ExecStart runs `nft -f <empty .nft>`, which loads no
// tables and succeeds, so after a reboot the unit is active with no firewall.
//
// Fix: --status must treat an empty or no-longer-parseable installed ruleset as
// not installed, and should check the tables actually exist (nft list table ...)
// rather than comparing a possibly-empty listing; the installer should fsync the
// file and its directory before and after the rename.
func TestRemoteAlphaHostFirewallStatusRefusesEmptyInstalledRulesetAfterCrash(t *testing.T) {
	t.Parallel()
	fakeBin, state := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.0.0.30:50000\n")
	root := t.TempDir()
	unitPath := filepath.Join(root, "systemd", "es-host-firewall.service")
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		t.Fatal(err)
	}
	env := hostFirewallBaseEnv(t, fakeBin,
		"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
		"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+filepath.Join(root, "run"),
		"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+unitPath,
		"FAKE_UNIT_PATH="+unitPath,
	)
	for _, dir := range []string{filepath.Join(root, "state"), filepath.Join(root, "run")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// A clean, fully installed and confirmed box.
	if _, stderr, code := runHostFirewall(t, env, "--apply"); code != 0 {
		t.Fatalf("apply: exit %d\n%s", code, stderr)
	}
	writeFile(t, filepath.Join(state, "established"),
		[]byte("0 0 10.0.0.10:22 10.0.0.30:50000\n0 0 10.0.0.10:22 10.0.0.30:50010\n"), 0o644)
	if stdout, stderr, code := runHostFirewall(t, env, "--confirm"); code != 0 || !strings.Contains(stdout, "RESULT: confirmed") {
		t.Fatalf("confirm: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if _, _, code := runHostFirewall(t, env, "--status"); code != 0 {
		t.Fatalf("baseline --status must be healthy, got exit %d", code)
	}

	// Simulate the crash: both installed files survive the rename as 0 bytes and
	// no tables are loaded (the fake records loaded tables in state/loaded).
	writeFile(t, filepath.Join(root, "state", "es-host-firewall.nft"), []byte{}, 0o644)
	writeFile(t, filepath.Join(root, "state", "es-host-firewall.listing"), []byte{}, 0o644)
	if err := os.Remove(filepath.Join(state, "loaded")); err != nil {
		t.Fatal(err)
	}

	stdout, _, code := runHostFirewall(t, env, "--status")
	if strings.Contains(stdout, hostFirewallTablesKept) {
		t.Errorf("RT07-1: --status reports the empty ruleset as loaded; no tables are loaded:\n%s", stdout)
	}
	if code == 0 || strings.Contains(stdout, hostFirewallHealthy) {
		t.Errorf("RT07-1: --status reports a healthy box (exit %d) while no firewall tables are loaded:\n%s", code, stdout)
	}
}

// TestRemoteAlphaHostFirewallInstallsFilesDurably: every file the script
// installs (the drop-in at --apply; the ruleset, the unit and the listing at
// --confirm) is flushed under its temporary name before the rename and its
// directory after it, and a failed flush fails the install.
func TestRemoteAlphaHostFirewallInstallsFilesDurably(t *testing.T) {
	t.Parallel()
	env, state, ruleset, listing := confirmedHostFirewallFakes(t)
	calls := readCalls(t, state)
	if strings.Contains(calls, "sync dir before rename") {
		t.Fatalf("a directory was flushed before the rename into it:\n%s", calls)
	}
	var unitPath, dropIn string
	for _, entry := range env {
		switch k, v, _ := strings.Cut(entry, "="); k {
		case "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH":
			unitPath = v
		case "REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN":
			dropIn = v
		}
	}
	lines := strings.Split(calls, "\n")
	for _, target := range []string{dropIn, ruleset, unitPath, listing} {
		fileAt, dirAt := -1, -1
		for i, line := range lines {
			if fileAt < 0 && strings.HasPrefix(line, "sync file "+target+".") && len(line) == len("sync file "+target+".XXXXXX") {
				fileAt = i
			}
			if fileAt >= 0 && dirAt < 0 && i > fileAt && line == "sync dir "+filepath.Dir(target) {
				dirAt = i
			}
		}
		if fileAt < 0 || dirAt < 0 {
			t.Fatalf("%s: expected its temporary file flushed, then its directory:\n%s", target, calls)
		}
	}

	// A flush that fails fails the install, which then restores the state
	// from before --apply and leaves no temporary file. So does a chown that
	// fails: every step of the install counts.
	for _, failure := range []string{"FAKE_SYNC_FAIL=1", "FAKE_SYNC_FAIL_DIRS=1", "FAKE_CHOWN_FAIL=1"} {
		failEnv, failState, failRuleset, _ := appliedHostFirewallFakes(t)
		stdout, stderr, code := runHostFirewall(t, append(append([]string{}, failEnv...), failure), "--confirm")
		if code != 1 || !strings.Contains(stderr, "install failed; restoring the previous files") {
			t.Fatalf("confirm with %s: expected the install to fail, got %d\n%s\n%s", failure, code, stdout, stderr)
		}
		if _, err := os.Stat(failRuleset); !os.IsNotExist(err) {
			t.Fatalf("%s: a failed install must not leave the ruleset in place, stat err=%v", failure, err)
		}
		if entries, _ := filepath.Glob(failRuleset + ".*"); len(entries) != 0 {
			t.Fatalf("%s: a failed install must not leave temporary files: %v", failure, entries)
		}
		if _, err := os.Stat(filepath.Join(failState, "loaded")); !os.IsNotExist(err) {
			t.Fatalf("%s: a failed install must restore the state from before --apply (no tables), stat err=%v", failure, err)
		}
	}
}

func TestRemoteAlphaHostFirewallConfirmComparesTablesAfterUnitRestart(t *testing.T) {
	t.Parallel()
	env, state, ruleset, listing := appliedHostFirewallFakes(t)
	failEnv := append(append([]string{}, env...), "FAKE_SYSTEMCTL_RESTART_DRIFT=1")
	_, stderr, code := runHostFirewall(t, failEnv, "--confirm")
	wantErr := "install failed; restoring the previous files and the state from before --apply\n"
	if code != 1 || stderr != wantErr {
		t.Fatalf("confirm with tables changed by restart: exit %d stderr=%q", code, stderr)
	}
	for _, path := range []string{ruleset, listing} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("a failed confirm must not leave %s, stat err=%v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(state, "loaded")); !os.IsNotExist(err) {
		t.Fatalf("a failed confirm must restore the state from before --apply, stat err=%v", err)
	}
	unitPath := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH")
	if _, err := os.Stat(unitPath); !os.IsNotExist(err) {
		t.Fatalf("a failed confirm must remove the unit, stat err=%v", err)
	}
	assertContainsAll(t, "confirm restart drift calls", readCalls(t, state),
		"systemctl restart es-host-firewall.service",
		"nft -f "+filepath.Join(filepath.Dir(filepath.Dir(ruleset)), "run", "rollback.nft"))
}

func TestRemoteAlphaHostFirewallRollbackStopsTheRollbackTimer(t *testing.T) {
	t.Parallel()
	env, state, _, _ := appliedHostFirewallFakes(t)
	if got := strings.TrimSpace(readIfExists(filepath.Join(state, "timer"))); got != "waiting" {
		t.Fatalf("apply must leave the rollback timer waiting, got %q", got)
	}
	if err := os.WriteFile(filepath.Join(state, "calls.log"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runHostFirewall(t, env, "--rollback")
	if code != 0 || !strings.Contains(stdout, "RESULT: removed") {
		t.Fatalf("rollback: exit %d\n%s\n%s", code, stdout, stderr)
	}
	assertContainsAll(t, "rollback timer calls", readCalls(t, state),
		"systemctl stop es-host-firewall-rollback.timer")
	if got := strings.TrimSpace(readIfExists(filepath.Join(state, "timer"))); got != "dead" {
		t.Fatalf("--rollback must stop the rollback timer, got %q", got)
	}
}

// The timer can run out at the very moment when --confirm, an --apply that undoes
// itself or --rollback works on the same rules and files. One of the two goes
// first, and the other finds nothing left to do.
func TestRemoteAlphaHostFirewallEndsAnApplyOnce(t *testing.T) {
	t.Parallel()
	const stop, listing = "systemctl stop es-host-firewall-rollback.timer", "nft -s list table inet es_host_firewall"
	for _, tc := range []struct {
		name, mode, at, extra string
		code                  int
		said, left            string
		undone                int
	}{
		{"the undo step goes before --confirm", "--confirm", stop, "", 1,
			"error: the rollback timer has just undone --apply, or another run of this script has ended it; nothing was installed. Run --status\n", "earlier", 1},
		{"--confirm goes first", "--confirm", "systemctl daemon-reload", "", 0, "RESULT: confirmed\n", "new", 0},
		{"--rollback goes second", "--rollback", stop, "", 0, "RESULT: removed (", "nothing", 1},
		{"an --apply that fails finds itself undone", "--apply", stop, "FAKE_SSHD_RELOAD_FAIL=1", 1,
			"error: sshd did not reload; restored the state from before --apply\n", "earlier", 1},
		{"the timer runs out within --apply", "--apply", listing, "FAKE_CALLER_WAITS=1", 1,
			"error: the rollback timer ran out before --apply ended; restored the state from before --apply. Run --apply again\n", "earlier", 2},
		{"it takes the first tables away while --apply reads them", "first --apply", listing, "FAKE_CALLER_WAITS=1", 1,
			"error: the loaded tables went away before --apply ended, as when the rollback timer runs out; restored the state from before --apply. Run --apply again\n", "nothing", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			earlier, state, ruleset, _ := confirmedHostFirewallFakes(t)
			env := hostFirewallEnvWith(earlier, "REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS=10.0.0.31/32", "REMOTE_ALPHA_HOST_FIREWALL_SSH_PASSWORD_SOURCES=10.0.0.29/32")
			mode, first := strings.CutPrefix(tc.mode, "first ")
			if first {
				hostFirewallRun(t, env, "--rollback")
				if err := os.MkdirAll(hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR"), 0o700); err != nil { // the stand-in for install makes none
					t.Fatal(err)
				}
			}
			if mode == "--apply" {
				// Only the timer of the --apply below may run out.
				if err := os.Remove(filepath.Join(state, "rollback-command")); err != nil {
					t.Fatal(err)
				}
			} else {
				hostFirewallRun(t, env, "--apply")
				writeFile(t, filepath.Join(state, "established"), []byte("0 0 10.0.0.10:22 10.0.0.30:50000\n0 0 10.0.0.10:22 10.0.0.30:50010\n0 0 10.0.0.10:22 10.0.0.30:50020\n"), 0o644)
			}
			before := readCalls(t, state)
			now := hostFirewallEnvWith(env, "FAKE_TIMER_RUNS_OUT_AT="+tc.at)
			if tc.extra != "" {
				now = hostFirewallEnvWith(now, tc.extra)
			}
			stdout, stderr, code := runHostFirewall(t, now, mode)
			if code != tc.code || !strings.Contains(stdout+stderr, tc.said) {
				t.Errorf("%s: exit %d\n%s%s", tc.mode, code, stdout, stderr)
			}
			for ended := time.Now().Add(30 * time.Second); readIfExists(filepath.Join(state, "undo", "ended")) == "<missing>"; time.Sleep(20 * time.Millisecond) {
				if time.Now().After(ended) {
					t.Fatalf("the undo step did not end:\n%s", readIfExists(filepath.Join(state, "undo", "output")))
				}
			}
			if got := strings.Count(strings.TrimPrefix(readCalls(t, state), before), "nft -f "+filepath.Join(hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR"), "rollback.nft")+"\n"); got != tc.undone {
				t.Errorf("the earlier rules were loaded %d times, want %d", got, tc.undone)
			}
			if tc.left == "nothing" {
				for _, path := range []string{filepath.Join(state, "loaded"), ruleset, hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN"), hostFirewallEnvValue(t, env, "FAKE_UNIT_PATH")} {
					if _, err := os.Stat(path); !os.IsNotExist(err) {
						t.Errorf("%s is there again: %v", path, err)
					}
				}
				return
			}
			settings := map[string][]string{"earlier": earlier, "new": env}[tc.left]
			if stdout, stderr, code := runHostFirewall(t, settings, "--status"); code != 0 || !strings.Contains(stdout, "current settings: render the installed ruleset\n") {
				t.Errorf("--status with the %s settings: exit %d\n%s%s", tc.left, code, stdout, stderr)
			}
		})
	}
}

// Without the lock or the marker the undo step would do nothing, so --apply loads
// no rules then. And nobody goes on beside another one who does not end.
func TestRemoteAlphaHostFirewallChangesNothingOutOfTurn(t *testing.T) {
	t.Parallel()
	env, state, _, _ := appliedHostFirewallFakes(t)
	runDir := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR")
	late := " has not ended after 60 seconds (see systemctl status es-host-firewall-rollback.service); nothing was "
	for _, tc := range []struct{ mode, said string }{{"--confirm", late + "installed\n"}, {"--rollback", late + "removed\n"}} {
		before := readCalls(t, state)
		stdout, stderr, code := runHostFirewall(t, hostFirewallEnvWith(env, "FAKE_FLOCK_FAIL=1"), tc.mode)
		if code != 1 || !strings.HasSuffix(stderr, tc.said) {
			t.Errorf("%s: exit %d\n%s%s", tc.mode, code, stdout, stderr)
		}
		assertContainsNone(t, tc.mode, strings.TrimPrefix(readCalls(t, state), before), "nft -f", "systemctl restart", "systemctl disable", "systemctl daemon-reload", "install -d")
		writeFile(t, filepath.Join(state, "timer"), []byte("waiting\n"), 0o644)
	}
	hostFirewallRun(t, env, "--rollback")
	for _, name := range []string{"turn.lock", "unconfirmed"} {
		if err := os.MkdirAll(filepath.Join(runDir, name, "taken"), 0o700); err != nil {
			t.Fatal(err)
		}
		before := readCalls(t, state)
		stdout, stderr, code := runHostFirewall(t, env, "--apply")
		if code == 0 || name == "turn.lock" && !strings.HasSuffix(stderr, "error: could not write under "+runDir+"; nothing was changed\n") {
			t.Errorf("--apply with a folder in the place of %s: exit %d\n%s%s", name, code, stdout, stderr)
		}
		assertContainsNone(t, "--apply that cannot be undone", strings.TrimPrefix(readCalls(t, state), before), "nft -f", "systemd-run")
		if err := os.RemoveAll(runDir); err != nil {
			t.Fatal(err)
		}
	}
}

// Without unshare, the check of the installed rules would call good ones refused.
func TestRemoteAlphaHostFirewallSaysThatItNeedsUnshare(t *testing.T) {
	t.Parallel()
	env, _, _, _ := confirmedHostFirewallFakes(t)
	others := t.TempDir()
	for i, entry := range env {
		if path, ok := strings.CutPrefix(entry, "PATH="); ok {
			for _, folder := range filepath.SplitList(path) {
				files, _ := os.ReadDir(folder)
				for _, file := range files {
					if file.Name() != "unshare" { // of two with the same name, the first one counts
						_ = os.Symlink(filepath.Join(folder, file.Name()), filepath.Join(others, file.Name()))
					}
				}
			}
			env[i] = "PATH=" + others
		}
	}
	for _, mode := range []string{"--plan", "--apply", "--status"} {
		if stdout, stderr, code := runHostFirewall(t, env, mode); code != 1 || stdout != "" || stderr != "error: unshare is required\n" {
			t.Errorf("%s: exit %d\n%s%s", mode, code, stdout, stderr)
		}
	}
}

// A restart of nftables.service removes every table, whatever its file says, and
// an update of its package restarts it when it runs, also when it is not enabled.
// The rules come back only with a unit that is active, that follows that service
// and whose file nft accepts. Each line that names a step names one that helps in
// that state.
func TestRemoteAlphaHostFirewallNamesWhatNFTablesServiceDoes(t *testing.T) {
	t.Parallel()
	type box struct {
		env            []string
		state, ruleset string
	}
	var installed, first, again box
	installed.env, installed.state, installed.ruleset, _ = confirmedHostFirewallFakes(t)
	first.env, first.state, first.ruleset, _ = appliedHostFirewallFakes(t)
	// An --apply that waits for --confirm over an installed version.
	again.env, again.state, again.ruleset, _ = confirmedHostFirewallFakes(t)
	hostFirewallRun(t, again.env, "--apply")
	const (
		refused = "FAKE_NFT_REFUSE_ALONE=es-host-firewall.nft" // nft accepts it beside the loaded tables
		masked  = "FAKE_UNIT_LOAD_STATE=masked"
		effect  = `its restart empties the tables of every program, and so does its reload when its file begins with "flush ruleset"; `
		gone    = effect + "do not count on this firewall to come back, because "
		old     = gone + "es-host-firewall.service does not follow that service, like the unit of an earlier version: run --plan, --apply and --confirm\n"
		stopped = gone + "es-host-firewall.service is not active: run "
		install = "--plan, --apply and --confirm\n"
		restart = "systemctl restart es-host-firewall.service\n"
		confirm = "--confirm\n"
		anew    = "--confirm, which puts back what was there before --apply, then --plan, --apply and --confirm\n"
		undo    = "--rollback, --plan, --apply and --confirm\n"
		missing = "<missing>" // readIfExists
		never   = `NOT enabled for every boot (systemd calls it "`
	)
	back := func(ruleset string) string {
		return effect + "es-host-firewall.service is set up to load its installed ruleset again: it follows that service and is active, and nft accepts " + ruleset + ". Docker loads its rules only when it is restarted\n"
	}
	for _, tc := range []struct {
		name    string
		on      box
		extra   []string
		changes []string // lines of the installed unit, each with what stands there instead
		active  string
		file    string // what happened to the installed ruleset
		service string // what --status and --plan say of nftables.service
		code    int    // of --status
		unit    string // what --status says of the unit
	}{
		{"as confirmed", installed, nil, nil, "active", "", back(installed.ruleset), 0, "enabled, active\n"},
		{"enabled until the next boot only", installed, []string{"FAKE_UNIT_ENABLED=enabled-runtime"}, nil, "active", "", back(installed.ruleset), 1, never + `enabled-runtime"); run ` + install},
		{"an earlier version's unit", installed, nil, []string{"PartOf=nftables.service\n", "", "ReloadPropagatedFrom=nftables.service\n", ""}, "active", "", old, 1, "enabled, active\n"},
		{"a unit that follows a reload alone", installed, nil, []string{"PartOf=nftables.service\n", ""}, "active", "", old, 1, "enabled, active\n"},
		{"a unit that follows a restart alone", installed, nil, []string{"ReloadPropagatedFrom=nftables.service\n", ""}, "active", "", old, 1, "enabled, active\n"},
		{"a unit that follows a service with a longer name", installed, nil, []string{"PartOf=nftables.service\n", "PartOf=x-nftables.service\n"}, "active", "", old, 1, "enabled, active\n"},
		{"stopped", installed, nil, nil, "inactive", "", stopped + restart, 1, "enabled, but NOT active (inactive); run " + restart},
		{"failed", installed, nil, nil, "failed", "", stopped + restart, 1, "enabled, but NOT active (failed); run " + restart},
		{"masked", installed, []string{masked}, nil, "active", "", gone + `systemd calls es-host-firewall.service "masked": run ` + install, 1, "enabled, active\n"},
		{"masked and stopped", installed, []string{masked}, nil, "inactive", "", gone + `systemd calls es-host-firewall.service "masked": run ` + install, 1, "enabled, but NOT active (inactive); run " + install},
		{"a ruleset that nft refuses", installed, []string{refused}, nil, "active", "refused", gone + "nft refuses " + installed.ruleset + ": run " + install, 1, "enabled, active\n"},
		{"one that nft refused at the last start", installed, []string{refused}, nil, "failed", "refused", gone + "nft refuses " + installed.ruleset + ": run " + install, 1, "enabled, but NOT active (failed); run " + install},
		{"an empty ruleset", installed, nil, nil, "active", "empty", gone + installed.ruleset + " is missing or empty: run " + install, 1, "enabled, active\n"},
		{"no ruleset", installed, nil, nil, "active", "missing", gone + installed.ruleset + " is missing or empty: run " + install, 1, "enabled, active\n"},
		{"the first --apply waits", first, nil, nil, "", "", gone + "es-host-firewall.service is not installed: run " + confirm, 3, never + `disabled"); run ` + confirm},
		{"a later --apply waits", again, nil, nil, "active", "", back(again.ruleset), 3, "enabled, active\n"},
		{"a later --apply waits, the unit is stopped", again, nil, nil, "inactive", "", stopped + confirm, 3, "enabled, but NOT active (inactive); run " + confirm},
		{"a later --apply waits, nft refuses the installed ruleset", again, []string{refused}, nil, "failed", "refused", gone + "nft refuses " + again.ruleset + ": run " + confirm, 3, "enabled, but NOT active (failed); run " + confirm},
		// --confirm refuses when the tables are not those of --apply any more, and
		// puts back what was there before. The installed rules are better than none.
		{"a later --apply waits, the tables are gone", again, nil, nil, "inactive", "tables", stopped + restart, 3, "enabled, but NOT active (inactive); run " + restart},
		{"a later --apply waits, one table is gone", again, []string{"FAKE_NFT_WITHOUT=bridge"}, nil, "inactive", "", stopped + restart, 3, "enabled, but NOT active (inactive); run " + restart},
		{"a later --apply waits, the tables are gone and nft refuses the installed ruleset", again, []string{refused}, nil, "failed", "tables", gone + "nft refuses " + again.ruleset + ": run " + anew, 3, "enabled, but NOT active (failed); run " + anew},
		{"the first --apply waits, the tables are gone", first, nil, nil, "", "tables", gone + "es-host-firewall.service is not installed: run " + anew, 3, never + `disabled"); run ` + anew},
		{"the first --apply waits, somebody changed the tables", first, nil, nil, "", "edited", gone + "es-host-firewall.service is not installed: run " + anew, 3, never + `disabled"); run ` + anew},
		// --plan refuses until --rollback.
		{"a reboot while the first --apply waited", first, nil, nil, "", "reboot", gone + "es-host-firewall.service is not installed: run " + undo, 1, never + `disabled"); run ` + undo},
	} {
		path, loaded := hostFirewallEnvValue(t, tc.on.env, "FAKE_UNIT_PATH"), filepath.Join(tc.on.state, "loaded")
		unit, text, tables := readIfExists(path), readIfExists(tc.on.ruleset), mustRead(t, loaded)
		changed := unit
		for change := range slices.Chunk(tc.changes, 2) {
			if strings.Count(changed, change[0]) != 1 {
				t.Fatalf("%s: the unit has not one line %q", tc.name, change[0])
			}
			changed = strings.Replace(changed, change[0], change[1], 1)
		}
		if unit != missing {
			writeFile(t, path, []byte(changed), 0o644)
		}
		writeFile(t, filepath.Join(tc.on.state, "active"), []byte(tc.active+"\n"), 0o644)
		accepted := "nft accepts the installed ruleset: pass\n"
		if text == missing {
			accepted = "installed ruleset: none\n"
		}
		timer := filepath.Join(tc.on.state, "timer")
		waits := readIfExists(timer)
		_, step, _ := strings.Cut(tc.unit, "; run ")
		switch tc.file {
		case "refused":
			accepted = "nft accepts the installed ruleset: FAIL (a start of the unit now would not load it); run " + install
			if tc.code == 3 {
				accepted = strings.Replace(accepted, install, confirm, 1)
			}
		case "empty":
			writeFile(t, tc.on.ruleset, nil, 0o644)
			accepted = "for example after a crash during an install); run " + install
		case "missing":
			if err := os.Remove(tc.on.ruleset); err != nil {
				t.Fatal(err)
			}
			accepted = "installed ruleset: none\n"
		case "edited":
			writeFile(t, loaded, []byte(strings.Replace(tables, "tcp dport 8200 accept", "tcp dport 8201 accept", 1)), 0o644)
		case "reboot", "tables":
			if err := os.Remove(loaded); err != nil {
				t.Fatal(err)
			}
			accepted = "the firewall is not in force; run " + step
			if tc.file == "reboot" {
				writeFile(t, timer, []byte("dead\n"), 0o644)
			}
		}
		status := "WARNING: " + tc.service
		if strings.Contains(tc.service, " is set up to ") {
			status = tc.service
		}
		now := hostFirewallEnvWith(tc.on.env, tc.extra...)
		planned := make(chan string, 1)
		go func() {
			defer close(planned)
			stdout, stderr, _ := runHostFirewall(t, now, "--plan")
			planned <- stdout + stderr
		}()
		stdout, stderr, code := runHostFirewall(t, now, "--status")
		said := ""
		if _, rest, found := strings.Cut(stdout, "\nnftables.service: "); found {
			said, _, _ = strings.Cut(rest, "\n")
			said += "\n"
		}
		if code != tc.code || said != status || !strings.Contains(stdout, "\nunit es-host-firewall.service: "+tc.unit) || !strings.Contains(stdout, accepted) || strings.Contains(stdout, hostFirewallHealthy+"\n") != (tc.code == 0) {
			t.Errorf("%s: --status, exit %d, want %d, %q and %q\n%s%s", tc.name, code, tc.code, accepted, status, stdout, stderr)
		}
		if said := <-planned; !strings.Contains(said, "\nnftables.service: "+tc.service) || tc.active != "" && !strings.Contains(said, ", "+tc.active+"\n") {
			t.Errorf("%s: --plan, want %q\n%s", tc.name, tc.service, said)
		}
		if unit != missing {
			writeFile(t, path, []byte(unit), 0o644)
			writeFile(t, tc.on.ruleset, []byte(text), 0o644)
		}
		writeFile(t, loaded, []byte(tables), 0o644)
		writeFile(t, timer, []byte(waits), 0o644)
	}
	// With nothing installed, and with an --apply over an earlier version's unit.
	unitPath := hostFirewallEnvValue(t, installed.env, "FAKE_UNIT_PATH")
	writeFile(t, unitPath, []byte(strings.Replace(mustRead(t, unitPath), "PartOf=nftables.service\n", "", 1)), 0o644)
	for _, tc := range []struct{ mode, want string }{
		{"--apply", "does not follow that service, like the unit of an earlier version: run --confirm\n"},
		{"--rollback", "is not installed: run --plan, --apply and --confirm\n"},
	} {
		hostFirewallRun(t, installed.env, tc.mode)
		if stdout, stderr, _ := runHostFirewall(t, installed.env, "--plan"); !strings.Contains(stdout, "\nnftables.service: "+gone+"es-host-firewall.service "+tc.want) {
			t.Errorf("--plan after %s\n%s%s", tc.mode, stdout, stderr)
		}
	}
}

// TestRemoteAlphaHostFirewallUnitFollowsNFTablesService runs the unit on the
// machine's own systemd, with a program in nft's place that only writes down what
// it is asked for and refuses a file that says so, and another service in the
// place of nftables.service. In each state of the unit, what the tool says is what
// happens.
func TestRemoteAlphaHostFirewallUnitFollowsNFTablesService(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat("/run/systemd/system"); err != nil || os.Geteuid() != 0 {
		t.Skip("needs root and a running systemd")
	}
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	writeExecutable(t, dir, "nft", fmt.Sprintf("#!/bin/sh\necho \"$*\" >>%[1]s/calls\n[ \"$*\" != \"theirs start\" ] || [ ! -e %[1]s/broken ] || exit 1\n[ \"$1\" = -c ] && shift\n[ \"$1\" != -f ] || ! grep -q refuse \"$2\"\n", dir))
	nft := filepath.Join(dir, "nft")
	name := fmt.Sprintf("es-host-firewall-test-%d", os.Getpid())
	ours, theirs := name+".service", name+"-nftables.service"
	rules := filepath.Join(dir, "es-host-firewall.nft")
	writeFile(t, rules, []byte("rules\n"), 0o644)
	unit, code := runHostFirewallPython(t, hostFirewallBaseEnv(t, ""), "", "render-unit", rules, nft)
	if code != 0 {
		t.Fatalf("render-unit: exit %d\n%s", code, unit)
	}
	systemctl := func(args ...string) error {
		cmd := exec.Command("systemctl", args...)
		cmd.Dir = executionSubstrateRepoRoot
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl %q: %w: %s", args, err, out)
		}
		return nil
	}
	t.Cleanup(func() {
		_ = systemctl("stop", theirs, ours)
		for _, unit := range []string{ours, theirs} {
			_ = os.Remove(filepath.Join("/run/systemd/system", unit))
		}
		_ = systemctl("daemon-reload")
		_ = systemctl("reset-failed", theirs, ours)
	})
	writeFile(t, filepath.Join("/run/systemd/system", ours), []byte(strings.ReplaceAll(unit, "nftables.service", theirs)), 0o644)
	writeFile(t, filepath.Join("/run/systemd/system", theirs), []byte(fmt.Sprintf(
		"[Unit]\nStartLimitIntervalSec=0\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=%[1]s theirs start\nExecReload=%[1]s theirs reload\nExecStop=%[1]s theirs stop\n", nft)), 0o644)
	load := "-f " + rules + "\n"
	start := load + "list table inet es_host_firewall\nlist table bridge es_host_firewall\n"
	for _, args := range [][]string{{"daemon-reload"}, {"start", theirs, ours}} {
		if err := systemctl(args...); err != nil {
			t.Fatal(err)
		}
	}
	if got := mustRead(t, calls); got != "theirs start\n"+start {
		t.Fatalf("at the start: %q", got)
	}
	for _, tc := range []struct {
		name   string
		args   []string
		broken bool
		want   string
	}{
		{"a reload", []string{"reload", theirs}, false, "theirs reload\n" + load},
		{"a restart", []string{"restart", theirs}, false, "theirs stop\ntheirs start\n" + start},
		{"what an update of the package does", []string{"try-restart", theirs}, false, "theirs stop\ntheirs start\n" + start},
		// More starts than systemd allows a unit in a short time.
		{"one restart more", []string{"restart", theirs}, false, "theirs stop\ntheirs start\n" + start},
		{"a restart that fails", []string{"restart", theirs}, true, "theirs stop\ntheirs start\n" + start},
		{"one more of these", []string{"restart", theirs}, true, "theirs start\n" + start},
		{"a restart of its own", []string{"restart", ours}, false, start},
	} {
		if err := os.Remove(calls); err != nil {
			t.Fatal(err)
		}
		if tc.broken {
			writeFile(t, filepath.Join(dir, "broken"), nil, 0o644)
		}
		if err := systemctl(tc.args...); (err != nil) != tc.broken {
			t.Errorf("%s: %v", tc.name, err)
		}
		// systemctl does not wait for the unit that follows.
		for range 100 {
			if readIfExists(calls) == tc.want {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if got := readIfExists(calls); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	if err := os.Remove(filepath.Join(dir, "broken")); err != nil {
		t.Fatal(err)
	}
	if err := systemctl("start", theirs); err != nil {
		t.Fatal(err)
	}

	ourFile := filepath.Join("/run/systemd/system", ours)
	followed := mustRead(t, ourFile)
	reloads, restarts := strings.Replace(followed, "PartOf="+theirs+"\n", "", 1), strings.Replace(followed, "ReloadPropagatedFrom="+theirs+"\n", "", 1)
	earlier := strings.Replace(reloads, "ReloadPropagatedFrom="+theirs+"\n", "", 1)
	const again, install = "", ": run --plan, --apply and --confirm\n"
	restart := ": run systemctl restart " + ours + "\n"
	for _, tc := range []struct {
		name, unit string
		args       []string // brings the unit into the state
		refused    bool     // nft refuses the ruleset then
		damaged    bool     // nft refuses the ruleset from then on
		order      string   // what somebody does with the other service
		why        string   // the rules do not come back, and the tool says
		does       string   // what the unit does
	}{
		{"active", followed, []string{"restart", ours}, false, false, "restart", again, start},
		{"active, a reload", followed, []string{"restart", ours}, false, false, "reload", again, load},
		{"stopped", followed, []string{"stop", ours}, false, false, "restart", ours + " is not active" + restart, ""},
		{"failed", followed, []string{"restart", ours}, true, false, "restart", ours + " is not active" + restart, ""},
		{"active again", followed, []string{"restart", ours}, false, false, "restart", again, start},
		{"active, and then the ruleset is damaged", followed, []string{"restart", ours}, false, true, "restart", "nft refuses " + rules + install, load},
		{"of an earlier version", earlier, []string{"restart", ours}, false, false, "restart", ours + " does not follow that service, like the unit of an earlier version" + install, ""},
		{"with a reload alone", reloads, []string{"restart", ours}, false, false, "restart", ours + " does not follow that service, like the unit of an earlier version" + install, ""},
		{"with a restart alone", restarts, []string{"restart", ours}, false, false, "reload", ours + " does not follow that service, like the unit of an earlier version" + install, ""},
		{"not installed", "", nil, false, false, "restart", ours + " is not installed" + install, ""},
	} {
		writeFile(t, ourFile, []byte(tc.unit), 0o644)
		if tc.unit == "" {
			if err := os.Remove(ourFile); err != nil {
				t.Fatal(err)
			}
		}
		text := map[bool][]byte{false: []byte("rules\n"), true: []byte("refuse\n")}
		writeFile(t, rules, text[tc.refused], 0o644)
		if err := systemctl("daemon-reload"); err != nil {
			t.Fatal(err)
		}
		if tc.args != nil {
			if err := systemctl(tc.args...); (err != nil) != tc.refused {
				t.Errorf("%s: %v", tc.name, err)
			}
		}
		writeFile(t, rules, text[tc.damaged], 0o644)
		want := "do not count on this firewall to come back, because " + tc.why
		if tc.why == again {
			want = "; " + ours + " is set up to load its installed ruleset again: it follows that service and is active, and nft accepts " + rules + ". Docker loads its rules only when it is restarted\n"
		}
		cmd := exec.Command("/bin/bash", "-c", fmt.Sprintf("source scripts/internal/remote_alpha_host_firewall.sh\nremote_alpha_host_firewall_unit=%s\nremote_alpha_host_firewall_nftables_service=%s\nREMOTE_ALPHA_HOST_FIREWALL_STATE_DIR=%q\nPATH=%q:$PATH\nremote_alpha_host_firewall_nftables_service_effect\n", ours, theirs, dir, dir))
		cmd.Dir = executionSubstrateRepoRoot
		if said, err := cmd.Output(); (err == nil) != (tc.why == again) || !strings.HasSuffix(string(said), want) {
			t.Errorf("%s: the tool says %q, %v", tc.name, said, err)
		}
		if err := os.Remove(calls); err != nil {
			t.Fatal(err)
		}
		if err := systemctl(tc.order, theirs); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		// systemctl does not wait for a job of the unit that follows.
		for range 100 {
			job := exec.Command("systemctl", "show", "-p", "Job", "--value", ours)
			job.Dir = executionSubstrateRepoRoot
			if out, err := job.Output(); err == nil && strings.Trim(string(out), "0\n") == "" {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		did := map[string]string{"restart": "theirs stop\ntheirs start\n", "reload": "theirs reload\n"}[tc.order] + tc.does
		if got := readIfExists(calls); got != did {
			t.Errorf("%s: after a %s %q, want %q", tc.name, tc.order, got, did)
		}
	}
}

// Loading the ruleset takes no chain, set or counter out of its tables. A chain
// that it lacks would stay with what its policy says, one with another place
// refuses the load, and the rest would be gone only after the next boot.
func TestRemoteAlphaHostFirewallRefusesWhatTheRulesetLacks(t *testing.T) {
	t.Parallel()
	env, state, _, listing := confirmedHostFirewallFakes(t)
	loaded := filepath.Join(state, "loaded")
	rules, recorded := mustRead(t, loaded), mustRead(t, listing)
	const wanted = "type filter hook input priority filter - 10; policy drop;"
	const bridge = "table bridge es_host_firewall {\n"
	for _, tc := range []struct{ name, old, new, want string }{
		{"one chain more", "\tchain input {", "\tchain more {\n\t\ttype filter hook input priority filter + 5; policy drop;\n\t}\n\n\tchain input {",
			"  table inet es_host_firewall, chain more (type filter hook input priority filter + 5)\n"},
		{"one more that no packet enters by itself", "\tchain input {", "\tchain more {\n\t}\n\n\tchain input {",
			"  table inet es_host_firewall, chain more (no place of its own)\n"},
		{"two of them and a set", "\tchain input {", "\tset more {\n\t\ttype ipv4_addr\n\t}\n\n\tchain more {\n\t}\n\n\tchain last {\n\t\ttype filter hook forward priority filter; policy accept;\n\t}\n\n\tchain input {",
			"  table inet es_host_firewall, set more\n  table inet es_host_firewall, chain more (no place of its own)\n  table inet es_host_firewall, chain last (type filter hook forward priority filter)\n"},
		{"a counter", bridge, bridge + "\tcounter more {\n\t}\n\n", "  table bridge es_host_firewall, counter more\n"},
		{"a counter with the name of a chain", bridge, bridge + "\tcounter forward {\n\t}\n\n", "  table bridge es_host_firewall, counter forward\n"},
		{"another priority", wanted, "type filter hook input priority filter - 20; policy drop;",
			"  table inet es_host_firewall, chain input (type filter hook input priority filter - 20)\n"},
		{"another hook", wanted, "type filter hook output priority filter - 10; policy drop;",
			"  table inet es_host_firewall, chain input (type filter hook output priority filter - 10)\n"},
		{"in the table for bridges", bridge, bridge + "\tchain input {\n\t\t" + wanted + "\n\t}\n",
			"  table bridge es_host_firewall, chain input (type filter hook input priority filter - 10)\n"},
		{"what is left of a copy", "", "table bridge es_host_firewall_copy {\n\tchain forward {\n\t\ttype filter hook forward priority filter - 10; policy accept;\n\t}\n}\n",
			"  table bridge es_host_firewall_copy, chain forward (type filter hook forward priority filter - 10)\n"},
	} {
		if tc.old == "" {
			writeFile(t, loaded+"-copy", []byte(tc.new), 0o644)
		} else {
			if strings.Count(rules, tc.old) != 1 || strings.Count(recorded, tc.old) != 1 {
				t.Fatalf("%s: %q is not there once", tc.name, tc.old)
			}
			writeFile(t, loaded, []byte(strings.Replace(rules, tc.old, tc.new, 1)), 0o644)
			// --confirm may have recorded that chain.
			writeFile(t, listing, []byte(strings.Replace(recorded, tc.old, tc.new, 1)), 0o644)
		}
		want := "every loaded chain, set and counter is one of the ruleset: FAIL (--apply cannot take these away; run --rollback, then --apply)\n" + tc.want
		for _, mode := range []string{"--status", "--plan", "--apply"} {
			before := readCalls(t, state)
			stdout, stderr, code := runHostFirewall(t, env, mode)
			if code != 1 || !strings.Contains(stdout, want) || mode == "--status" && !strings.Contains(stdout, hostFirewallTablesKept) {
				t.Errorf("%s: %s, exit %d\n%s%s", tc.name, mode, code, stdout, stderr)
			}
			if calls := strings.TrimPrefix(readCalls(t, state), before); strings.Contains(calls, "nft -f") || strings.Contains(calls, "systemd-run") {
				t.Errorf("%s: %s changed something:\n%s", tc.name, mode, calls)
			}
		}
		if err := os.RemoveAll(loaded + "-copy"); err != nil {
			t.Fatal(err)
		}
		writeFile(t, loaded, []byte(rules), 0o644)
		writeFile(t, listing, []byte(recorded), 0o644)
	}
	// While an --apply waits for --confirm, --status says that first.
	pending, state2, _, _ := confirmedHostFirewallFakes(t)
	hostFirewallRun(t, pending, "--apply")
	writeFile(t, filepath.Join(state2, "loaded"), []byte(strings.Replace(rules, bridge, bridge+"\tchain more {\n\t}\n", 1)), 0o644)
	if stdout, stderr, code := runHostFirewall(t, pending, "--status"); code != 3 || !strings.Contains(stdout, "\n  table bridge es_host_firewall, chain more (no place of its own)\n") || !strings.Contains(stdout, "RESULT: apply awaiting confirm\n") {
		t.Errorf("--status while an --apply waits, exit %d\n%s%s", code, stdout, stderr)
	}
	// A chain that is missing comes with the load, and the policy is set by it.
	for name, text := range map[string]string{
		"a chain is missing": strings.Replace(rules, "\tchain input {\n\t\t"+wanted+"\n", "", 1),
		"another policy":     strings.Replace(rules, wanted, strings.Replace(wanted, "drop", "accept", 1), 1),
	} {
		writeFile(t, loaded, []byte(text), 0o644)
		if stdout, stderr, code := runHostFirewall(t, env, "--plan"); code != 0 || text == rules {
			t.Errorf("%s: --plan, exit %d\n%s%s", name, code, stdout, stderr)
		}
	}
	// The way out that the message names.
	writeFile(t, loaded, []byte(rules), 0o644)
	writeFile(t, loaded+"-copy", []byte(rules), 0o644)
	if stdout, stderr, code := runHostFirewall(t, env, "--rollback"); code != 0 {
		t.Fatalf("--rollback: exit %d\n%s%s", code, stdout, stderr)
	}
	if left, err := filepath.Glob(loaded + "*"); err != nil || len(left) != 0 {
		t.Errorf("--rollback leaves %q, %v", left, err)
	}
}

// TestRemoteAlphaHostFirewallApplyRestoresAfterAFailedDropInInstall: when
// --apply cannot install the sshd drop-in (a flush of the temporary file or
// of the directory fails, or chown fails), it stops the timer and runs
// rollback.sh: the previous drop-in is back, no tables stay loaded, no
// temporary file or unconfirmed marker stays, and the next --plan passes.
func TestRemoteAlphaHostFirewallApplyRestoresAfterAFailedDropInInstall(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"FAKE_SYNC_FAIL", "FAKE_SYNC_FAIL_DIRS", "FAKE_CHOWN_FAIL"} {
		t.Run(strings.ToLower(failure), func(t *testing.T) {
			t.Parallel()
			fakeBin, state := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.0.0.30:50000\n")
			root := t.TempDir()
			unitPath := filepath.Join(root, "systemd", "es-host-firewall.service")
			runDir := filepath.Join(root, "run")
			for _, dir := range []string{filepath.Dir(unitPath), filepath.Join(root, "state"), runDir} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			env := hostFirewallBaseEnv(t, fakeBin,
				"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
				"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+runDir,
				"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+unitPath,
				"FAKE_UNIT_PATH="+unitPath,
			)
			var dropIn string
			for _, entry := range env {
				if k, v, _ := strings.Cut(entry, "="); k == "REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN" {
					dropIn = v
				}
			}
			previous := "# Managed by Execution-Substrate scripts/remote_alpha_host_firewall.sh.\n# earlier settings\nPasswordAuthentication no\n"
			writeFile(t, dropIn, []byte(previous), 0o644)
			stdout, stderr, code := runHostFirewall(t, append(append([]string{}, env...), failure+"=1"), "--apply")
			if code != 1 || !strings.Contains(stderr, "could not install the sshd drop-in; restored the state from before --apply") {
				t.Fatalf("apply with %s: expected the drop-in install to fail and restore, got %d\n%s\n%s", failure, code, stdout, stderr)
			}
			if got := mustRead(t, dropIn); got != previous {
				t.Fatalf("the previous drop-in must be back, got:\n%s", got)
			}
			if entries, _ := filepath.Glob(dropIn + ".*"); len(entries) != 0 {
				t.Fatalf("a failed install must not leave temporary files: %v", entries)
			}
			if _, err := os.Stat(filepath.Join(state, "loaded")); !os.IsNotExist(err) {
				t.Fatalf("no tables may stay loaded, stat err=%v", err)
			}
			if _, err := os.Stat(filepath.Join(runDir, "unconfirmed")); !os.IsNotExist(err) {
				t.Fatalf("no unconfirmed marker may stay, stat err=%v", err)
			}
			if timer := strings.TrimSpace(readIfExists(filepath.Join(state, "timer"))); timer == "waiting" {
				t.Fatal("the rollback timer must be stopped")
			}
			if stdout, _, code := runHostFirewall(t, env, "--plan"); code != 0 {
				t.Fatalf("plan after the failed apply: exit %d\n%s", code, stdout)
			}
		})
	}
}

// TestRemoteAlphaHostFirewallUnconfirmedApplyRecords: rollback.sh (what the
// timer runs) puts back a drop-in that existed before --apply and clears the
// unconfirmed marker; an apply whose timer vanished (a reboot inside the
// confirm window) leaves the marker, which --status reports and --plan and
// --apply refuse until --rollback.
func TestRemoteAlphaHostFirewallUnconfirmedApplyRecords(t *testing.T) {
	t.Parallel()
	fakeBin, state := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.0.0.30:50000\n")
	root := t.TempDir()
	unitPath := filepath.Join(root, "systemd", "es-host-firewall.service")
	runDir := filepath.Join(root, "run")
	for _, dir := range []string{filepath.Dir(unitPath), filepath.Join(root, "state"), runDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	env := hostFirewallBaseEnv(t, fakeBin,
		"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
		"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+runDir,
		"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+unitPath,
		"FAKE_UNIT_PATH="+unitPath,
	)
	var dropIn string
	for _, entry := range env {
		if k, v, _ := strings.Cut(entry, "="); k == "REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN" {
			dropIn = v
		}
	}
	// A drop-in from an earlier confirmed apply (other settings).
	previous := "# Managed by Execution-Substrate scripts/remote_alpha_host_firewall.sh.\n# earlier settings\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nX11Forwarding no\n"
	writeFile(t, dropIn, []byte(previous), 0o644)
	marker := filepath.Join(runDir, "unconfirmed")

	stdout, stderr, code := runHostFirewall(t, env, "--apply")
	if code != 0 {
		t.Fatalf("apply: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if mustRead(t, dropIn) == previous {
		t.Fatal("apply must install the new drop-in")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("apply must leave the unconfirmed marker: %v", err)
	}
	rollbackScript := mustRead(t, filepath.Join(runDir, "rollback.sh"))
	assertContainsAll(t, "rollback script", rollbackScript, "-p '"+filepath.Join(runDir, "sshd-previous.conf")+"' '"+dropIn+"'", "-f '"+marker+"'")

	// The timer fires: the previous drop-in is back and the marker is gone.
	rollbackCmd := exec.Command("/bin/sh", filepath.Join(runDir, "rollback.sh"))
	rollbackCmd.Dir = executionSubstrateRepoRoot
	if output, err := rollbackCmd.CombinedOutput(); err != nil {
		t.Fatalf("rollback.sh: %v\n%s", err, output)
	}
	writeFile(t, filepath.Join(state, "timer"), []byte("dead\n"), 0o644)
	if got := mustRead(t, dropIn); got != previous {
		t.Fatalf("rollback.sh must put the previous drop-in back, got:\n%s", got)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("rollback.sh must remove the unconfirmed marker, stat err=%v", err)
	}
	if stdout, _, code := runHostFirewall(t, env, "--plan"); code != 0 || !strings.Contains(stdout, "no earlier apply awaiting confirm: pass") {
		t.Fatalf("plan after a rollback: exit %d\n%s", code, stdout)
	}

	// Apply again, then the timer vanishes without running (a reboot).
	if stdout, stderr, code := runHostFirewall(t, env, "--apply"); code != 0 {
		t.Fatalf("second apply: exit %d\n%s\n%s", code, stdout, stderr)
	}
	writeFile(t, filepath.Join(state, "timer"), []byte("dead\n"), 0o644)
	stdout, _, code = runHostFirewall(t, env, "--status")
	if code != 1 || !strings.Contains(stdout, "unconfirmed apply: an --apply of ") || !strings.Contains(stdout, "run --rollback, then --apply again") {
		t.Fatalf("status with an unconfirmed apply left behind: exit %d\n%s", code, stdout)
	}
	for _, mode := range []string{"--plan", "--apply"} {
		stdout, _, code := runHostFirewall(t, env, mode)
		if code != 1 || !strings.Contains(stdout, "no earlier apply awaiting confirm: FAIL (an earlier --apply was never confirmed and its rollback timer is gone") {
			t.Fatalf("%s with an unconfirmed apply left behind: exit %d\n%s", mode, code, stdout)
		}
	}
	if _, stderr, code := runHostFirewall(t, env, "--confirm"); code != 1 || !strings.Contains(stderr, "no apply is awaiting confirm") {
		t.Fatalf("confirm after the timer vanished: exit %d: %s", code, stderr)
	}
	if stdout, stderr, code := runHostFirewall(t, env, "--rollback"); code != 0 {
		t.Fatalf("rollback: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("--rollback must remove the unconfirmed marker, stat err=%v", err)
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if stdout, _, code := runHostFirewall(t, env, "--plan"); code != 0 {
		t.Fatalf("plan after --rollback: exit %d\n%s", code, stdout)
	}
}

// ---------------------------------------------------------------------------
// Real-kernel tests. They need root, iproute2 and nft, build a small network
// of namespaces (a "box" with a docker0 bridge and two containers, a LAN with
// a router, the operator Mac and another device, and an "internet" host),
// load the rendered ruleset into the box namespace, and check real traffic.
// They skip themselves without root; .github/ci/environment-only-tests.txt
// lists them.
// ---------------------------------------------------------------------------

type hostFirewallLab struct {
	t      *testing.T
	prefix string
	names  map[string]string
	// ipv6 is true when the kernel has IPv6 (some sandboxes boot with
	// ipv6.disable=1); the IPv6 checks run only then, as a visible subtest.
	ipv6 bool
}

func requireHostFirewallLab(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create network namespaces")
	}
	// A root CI step may run with PATH=/usr/bin:/bin; nft and ip live in
	// /usr/sbin. Add the sbin directories for the test and the scripts.
	t.Setenv("PATH", os.Getenv("PATH")+string(os.PathListSeparator)+"/usr/sbin"+string(os.PathListSeparator)+"/sbin")
	for _, tool := range []string{"ip", "nft", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("running as root but %s is missing: install it to run this real-kernel test", tool)
		}
	}
}

func (l *hostFirewallLab) run(args ...string) string {
	l.t.Helper()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = executionSubstrateRepoRoot
	output, err := cmd.CombinedOutput()
	if err != nil {
		l.t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

func (l *hostFirewallLab) ns(name string) string { return l.names[name] }

// keepFramesFromIPRules turns br_netfilter off in the box: what one bridge
// port sends to another then meets the bridge table only.
func (l *hostFirewallLab) keepFramesFromIPRules() {
	l.t.Helper()
	if _, err := os.Stat("/proc/sys/net/bridge/bridge-nf-call-iptables"); err != nil {
		return
	}
	for _, key := range []string{"bridge-nf-call-iptables", "bridge-nf-call-ip6tables", "bridge-nf-call-arptables"} {
		l.run("ip", "netns", "exec", l.ns("box"), "sysctl", "-qw", "net.bridge."+key+"=0")
	}
}

func newHostFirewallLab(t *testing.T) *hostFirewallLab {
	t.Helper()
	requireHostFirewallLab(t)
	l := &hostFirewallLab{t: t, prefix: fmt.Sprintf("esfw%d", os.Getpid()%100000), names: map[string]string{}}
	if _, err := os.Stat("/proc/sys/net/ipv6"); err == nil {
		l.ipv6 = true
	}
	for _, name := range []string{"box", "c1", "c2", "lan", "wan"} {
		l.names[name] = l.prefix + name
	}
	t.Cleanup(func() {
		for _, ns := range l.names {
			del := exec.Command("ip", "netns", "del", ns)
			del.Dir = executionSubstrateRepoRoot
			_ = del.Run()
		}
	})
	for _, name := range []string{"box", "c1", "c2", "lan", "wan"} {
		l.run("ip", "netns", "add", l.ns(name))
		l.run("ip", "-n", l.ns(name), "link", "set", "lo", "up")
	}
	// The two containers have IPv6 off before their eth0 exists. With IPv6
	// on, each container sends router solicitations and MLD reports on its
	// own schedule. Those cross docker0 from one port to the other, so the
	// bridge counter would count them along with the probe's frames. A CI
	// runner with IPv6 counted 16 where the probe sent 15. No lab check sends
	// IPv6 from a container, and the layer-2 probe writes its IPv6 frames raw.
	if l.ipv6 {
		for _, c := range []string{"c1", "c2"} {
			for _, scope := range []string{"all", "default"} {
				l.run("ip", "netns", "exec", l.ns(c), "sysctl", "-qw", "net.ipv6.conf."+scope+".disable_ipv6=1")
			}
		}
	}
	box := l.ns("box")
	lan := l.ns("lan")
	// The LAN interface comes first, as on the box (Docker creates docker0
	// after the network cards): when Docker's masquerade rule rewrites a
	// connection that leaves through lo, the kernel picks the first
	// interface's global address, the LAN address.
	l.run("ip", "link", "add", "wlp2s0", "netns", box, "type", "veth", "peer", "name", "lan0", "netns", lan)
	l.run("ip", "-n", box, "addr", "add", "10.0.0.10/24", "dev", "wlp2s0")
	l.run("ip", "-n", box, "link", "set", "wlp2s0", "up")
	l.run("ip", "-n", box, "link", "add", "docker0", "type", "bridge")
	l.run("ip", "-n", box, "addr", "add", "172.17.0.1/16", "dev", "docker0")
	l.run("ip", "-n", box, "link", "set", "docker0", "up")
	for i, c := range []string{"c1", "c2"} {
		ns := l.ns(c)
		hostSide := fmt.Sprintf("veth%d", i+1)
		l.run("ip", "link", "add", "eth0", "netns", ns, "type", "veth", "peer", "name", hostSide, "netns", box)
		l.run("ip", "-n", box, "link", "set", hostSide, "master", "docker0", "up")
		l.run("ip", "-n", ns, "addr", "add", fmt.Sprintf("172.17.0.%d/16", i+2), "dev", "eth0")
		l.run("ip", "-n", ns, "link", "set", "eth0", "up")
		l.run("ip", "-n", ns, "route", "add", "default", "via", "172.17.0.1")
	}
	for _, addr := range []string{"10.0.0.1/24", "10.0.0.30/24", "10.0.0.50/24"} {
		l.run("ip", "-n", lan, "addr", "add", addr, "dev", "lan0")
	}
	l.run("ip", "-n", lan, "link", "set", "lan0", "up")
	// IPv6 on the LAN link, as on the box: a global prefix (the ISP's, which
	// may be reachable from the internet) and link-local addresses. nodad
	// makes the addresses usable at once.
	if l.ipv6 {
		for _, addr := range []string{"2001:db8:1::10/64", "fe80::10/64"} {
			l.run("ip", "-n", box, "addr", "add", addr, "dev", "wlp2s0", "nodad")
		}
		for _, addr := range []string{"2001:db8:1::1/64", "2001:db8:1::30/64", "2001:db8:1::50/64", "fe80::30/64"} {
			l.run("ip", "-n", lan, "addr", "add", addr, "dev", "lan0", "nodad")
		}
	}
	l.run("ip", "-n", box, "route", "add", "default", "via", "10.0.0.1")
	l.run("ip", "netns", "exec", box, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	wan := l.ns("wan")
	l.run("ip", "link", "add", "wan0", "netns", lan, "type", "veth", "peer", "name", "wan1", "netns", wan)
	l.run("ip", "-n", lan, "addr", "add", "198.51.100.1/24", "dev", "wan0")
	l.run("ip", "-n", lan, "link", "set", "wan0", "up")
	l.run("ip", "-n", wan, "addr", "add", "198.51.100.10/24", "dev", "wan1")
	l.run("ip", "-n", wan, "addr", "add", "203.0.113.10/24", "dev", "wan1")
	l.run("ip", "-n", wan, "link", "set", "wan1", "up")
	l.run("ip", "-n", wan, "route", "add", "default", "via", "198.51.100.1")
	l.run("ip", "-n", lan, "route", "add", "203.0.113.0/24", "via", "198.51.100.10")
	l.run("ip", "-n", lan, "route", "add", "172.17.0.0/16", "via", "10.0.0.10")
	l.run("ip", "netns", "exec", lan, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	return l
}

// hostFirewallLabServer is a python helper that listens on TCP (keeping
// connections open until the peer closes) and answers DNS A queries on UDP.
const hostFirewallLabServer = `
import socket, sys, threading
def hold(conn):
    try:
        while conn.recv(1024):
            pass
    except OSError:
        pass
    conn.close()
for spec in sys.argv[1:]:
    proto, host, port = spec.split(",")
    if proto == "tcp":
        s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if ":" in host:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind((host, int(port)))
        s.listen(16)
        def accept(s=s):
            while True:
                conn, _ = s.accept()
                threading.Thread(target=hold, args=(conn,), daemon=True).start()
        threading.Thread(target=accept, daemon=True).start()
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((host, int(port)))
        def answer(s=s):
            while True:
                data, peer = s.recvfrom(4096)
                end = 12
                while data[end] != 0:
                    end += data[end] + 1
                end += 5
                s.sendto(data[:2] + b"\x81\x80" + data[4:6] + b"\x00\x01\x00\x00\x00\x00" + data[12:end]
                         + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + bytes([203, 0, 113, 10]), peer)
        threading.Thread(target=answer, daemon=True).start()
print("ready", flush=True)
sys.stdin.read()
`

func (l *hostFirewallLab) serve(name string, specs ...string) {
	l.t.Helper()
	cmd := exec.Command("ip", append([]string{"netns", "exec", l.ns(name), "python3", "-I", "-c", hostFirewallLabServer}, specs...)...)
	cmd.Dir = executionSubstrateRepoRoot
	stdin, err := cmd.StdinPipe()
	if err != nil {
		l.t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		l.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ready" {
		l.t.Fatalf("lab server in %s did not start: %q %v", name, line, err)
	}
	go func() { _, _ = io.Copy(io.Discard, stdout) }()
}

const hostFirewallLabProbe = `
import socket, struct, sys
kind, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
src = sys.argv[4] if len(sys.argv) > 4 else None
if kind == "tcp":
    family, _, _, _, target = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)[0]
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(1.5)
    if src:
        s.bind(socket.getaddrinfo(src, 0, family, socket.SOCK_STREAM)[0][4])
    try:
        s.connect(target); print("connected")
    except socket.timeout:
        print("timeout")
    except ConnectionRefusedError:
        print("refused")
    except OSError as exc:
        print("error", exc.errno)
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    s.sendto(struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 0) + b"\x06github\x03com\x00" + struct.pack(">HH", 1, 1), (host, port))
    try:
        s.recvfrom(512); print("answer")
    except socket.timeout:
        print("timeout")
`

func (l *hostFirewallLab) probe(name, kind, host string, port int, src string) string {
	l.t.Helper()
	args := []string{"netns", "exec", l.ns(name), "python3", "-I", "-c", hostFirewallLabProbe, kind, host, fmt.Sprint(port)}
	if src != "" {
		args = append(args, src)
	}
	cmd := exec.Command("ip", args...)
	cmd.Dir = executionSubstrateRepoRoot
	output, err := cmd.CombinedOutput()
	if err != nil {
		l.t.Fatalf("probe %s %s %s:%d: %v\n%s", name, kind, host, port, err, output)
	}
	return strings.TrimSpace(string(output))
}

// hostVaultSource runs the script's source check inside the box namespace,
// with the test settings (Vault at 172.17.0.1 tcp/8200, as in the lab).
func (l *hostFirewallLab) hostVaultSource() (string, int) {
	l.t.Helper()
	internal := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_host_firewall.sh")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\nremote_alpha_host_firewall_defaults\nremote_alpha_host_firewall_py host-vault-source\n", internal)
	cmd := exec.Command("ip", "netns", "exec", l.ns("box"), "/bin/bash", "-c", script)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = hostFirewallBaseEnv(l.t, "")
	output, err := cmd.CombinedOutput()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		l.t.Fatal(err)
	}
	return string(output), code
}

func (l *hostFirewallLab) counter(family, name string) string {
	l.t.Helper()
	output := l.run("ip", "netns", "exec", l.ns("box"), "nft", "list", "counter", family, "es_host_firewall", name)
	fields := strings.Fields(output)
	for i, field := range fields {
		if field == "packets" && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	l.t.Fatalf("no packets field in counter %s %s:\n%s", family, name, output)
	return ""
}

func (l *hostFirewallLab) startLabServers() {
	if l.ipv6 {
		// sshd and the unlisted service listen on both families, as on the box.
		l.serve("box", "tcp,10.0.0.10,8445", "tcp,10.0.0.10,8444", "tcp,2001:db8:1::10,8445", "tcp,::,22", "tcp,172.17.0.1,8200", "tcp,::,5900")
		l.serve("lan", "tcp,10.0.0.1,80", "udp,10.0.0.1,53", "tcp,10.0.0.1,53", "tcp,2001:db8:1::1,80")
	} else {
		l.serve("box", "tcp,10.0.0.10,8445", "tcp,10.0.0.10,8444", "tcp,0.0.0.0,22", "tcp,172.17.0.1,8200", "tcp,0.0.0.0,5900")
		l.serve("lan", "tcp,10.0.0.1,80", "udp,10.0.0.1,53", "tcp,10.0.0.1,53")
	}
	l.serve("wan", "tcp,203.0.113.10,443")
	l.serve("c2", "tcp,0.0.0.0,9", "tcp,0.0.0.0,8080")
}

type hostFirewallExpectation struct {
	from, kind, host string
	port             int
	src, want        string
}

func (l *hostFirewallLab) expectAll(label string, expectations []hostFirewallExpectation) {
	l.t.Helper()
	for _, e := range expectations {
		if got := l.probe(e.from, e.kind, e.host, e.port, e.src); got != e.want {
			l.t.Errorf("%s: %s %s %s:%d src=%q: want %s, got %s", label, e.from, e.kind, e.host, e.port, e.src, e.want, got)
		}
	}
}

// expectIPv6 runs IPv6 expectations as a subtest that is skipped, visibly,
// when the kernel has no IPv6.
func (l *hostFirewallLab) expectIPv6(label string, expectations []hostFirewallExpectation) {
	l.t.Helper()
	parent := l.t
	parent.Run("ipv6 "+label, func(t *testing.T) {
		if !l.ipv6 {
			t.Skip("kernel without IPv6 (/proc/sys/net/ipv6 missing): IPv6 traffic not exercised here")
		}
		l.t = t
		defer func() { l.t = parent }()
		l.expectAll(label, expectations)
	})
}

func TestRemoteAlphaHostFirewallRealKernelTraffic(t *testing.T) {
	// Not parallel: the lab calls t.Setenv and uses the same fixed namespace names.
	l := newHostFirewallLab(t)
	l.startLabServers()

	// Without the firewall every path is open: the finding this closes.
	l.expectAll("without firewall", []hostFirewallExpectation{
		{"c1", "tcp", "10.0.0.1", 80, "", "connected"},
		{"c1", "tcp", "10.0.0.10", 8445, "", "connected"},
		{"c1", "tcp", "172.17.0.3", 9, "", "connected"},
		{"lan", "tcp", "10.0.0.10", 8445, "10.0.0.50", "connected"},
		{"lan", "tcp", "172.17.0.1", 8200, "10.0.0.50", "connected"},
	})
	l.expectIPv6("without firewall", []hostFirewallExpectation{
		{"lan", "tcp", "2001:db8:1::10", 22, "2001:db8:1::50", "connected"},
		{"lan", "tcp", "2001:db8:1::10", 8445, "2001:db8:1::50", "connected"},
	})

	// Docker's masquerade rule, as on the box: everything from the bridge
	// subnet that leaves through another interface. The box's own
	// connection to the bridge address leaves through lo, so Vault sees the
	// box's LAN address: a Vault role limited to the bridge subnet refuses
	// the box. Everything above still works with it.
	dockerNAT := filepath.Join(t.TempDir(), "docker-nat.nft")
	writeFile(t, dockerNAT, []byte("table ip docker_like_nat {\n\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n"+
		"\t\tip saddr 172.17.0.0/16 oifname != \"docker0\" masquerade\n\t}\n}\n"), 0o600)
	l.run("ip", "netns", "exec", l.ns("box"), "nft", "-f", dockerNAT)
	if output, code := l.hostVaultSource(); code != 8 || !strings.Contains(output, "host to Vault source: REWRITTEN (Vault sees 10.0.0.10, not 172.17.0.1;") {
		t.Fatalf("with Docker's masquerade and no firewall the source must be rewritten: exit %d\n%s", code, output)
	}
	l.expectAll("with Docker's masquerade, without firewall", []hostFirewallExpectation{
		{"c1", "tcp", "10.0.0.1", 80, "", "connected"},
		{"c1", "tcp", "203.0.113.10", 443, "", "connected"},
		{"box", "tcp", "172.17.0.1", 8200, "", "connected"},
	})

	ruleset, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, ""), "--render")
	if code != 0 {
		t.Fatalf("render: %d %s", code, stderr)
	}
	path := filepath.Join(t.TempDir(), "ruleset.nft")
	writeFile(t, path, []byte(ruleset), 0o600)
	l.run("ip", "netns", "exec", l.ns("box"), "nft", "-c", "-f", path)
	l.run("ip", "netns", "exec", l.ns("box"), "nft", "-f", path)
	// Loading twice is an atomic replace, not an error.
	l.run("ip", "netns", "exec", l.ns("box"), "nft", "-f", path)
	// The kernel also accepts the IPv6 form of the source chain.
	v6, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, "", "REMOTE_ALPHA_HOST_FIREWALL_VAULT_ADDRESS=fd00:17::1"), "--render")
	if code != 0 {
		t.Fatalf("render with an IPv6 Vault address: %d %s", code, stderr)
	}
	v6Path := filepath.Join(t.TempDir(), "ruleset-v6.nft")
	writeFile(t, v6Path, []byte(v6), 0o600)
	l.run("ip", "netns", "exec", l.ns("box"), "nft", "-c", "-f", v6Path)

	// With the firewall, Vault sees the box's own connections from the
	// bridge address, Docker's rule notwithstanding.
	if output, code := l.hostVaultSource(); code != 0 || strings.TrimSpace(output) != "host to Vault source: kept (Vault sees 172.17.0.1)" {
		t.Fatalf("with the firewall the source must be kept: exit %d\n%s", code, output)
	}

	l.expectAll("with firewall", []hostFirewallExpectation{
		// From a container: Vault, the resolver and the internet work.
		{"c1", "tcp", "172.17.0.1", 8200, "", "connected"},
		{"c1", "udp", "10.0.0.1", 53, "", "answer"},
		{"c1", "tcp", "10.0.0.1", 53, "", "connected"},
		{"c1", "tcp", "203.0.113.10", 443, "", "connected"},
		// The box's LAN services, SSH and other ports are unreachable.
		{"c1", "tcp", "10.0.0.10", 8445, "", "timeout"},
		{"c1", "tcp", "10.0.0.10", 8444, "", "timeout"},
		{"c1", "tcp", "10.0.0.10", 22, "", "timeout"},
		{"c1", "tcp", "172.17.0.1", 22, "", "timeout"},
		{"c1", "tcp", "172.17.0.1", 5900, "", "timeout"},
		// The LAN (router admin page) and the other container are unreachable.
		{"c1", "tcp", "10.0.0.1", 80, "", "timeout"},
		{"c1", "tcp", "172.17.0.3", 9, "", "timeout"},
		{"c1", "tcp", "172.17.0.3", 8080, "", "timeout"},
		// From the LAN: the Mac reaches ES and AGS; another device does not.
		{"lan", "tcp", "10.0.0.10", 8445, "10.0.0.30", "connected"},
		{"lan", "tcp", "10.0.0.10", 8444, "10.0.0.30", "connected"},
		{"lan", "tcp", "10.0.0.10", 8445, "10.0.0.50", "timeout"},
		{"lan", "tcp", "10.0.0.10", 8444, "10.0.0.50", "timeout"},
		// SSH stays open to the LAN; an unlisted service is closed.
		{"lan", "tcp", "10.0.0.10", 22, "10.0.0.50", "connected"},
		{"lan", "tcp", "10.0.0.10", 22, "10.0.0.30", "connected"},
		{"lan", "tcp", "10.0.0.10", 5900, "10.0.0.30", "timeout"},
		// Vault and containers are not reachable from the LAN, even through
		// a route to the bridge subnet.
		{"lan", "tcp", "172.17.0.1", 8200, "10.0.0.30", "timeout"},
		{"lan", "tcp", "172.17.0.3", 8080, "10.0.0.50", "timeout"},
		// The box itself still reaches its own services.
		{"box", "tcp", "10.0.0.10", 8445, "", "connected"},
		{"box", "tcp", "172.17.0.1", 8200, "", "connected"},
	})
	// A published port (Docker-style DNAT to a container) is not reachable
	// from the LAN or from a public source: no new connection into a
	// container is forwarded.
	dnat := filepath.Join(t.TempDir(), "dnat.nft")
	writeFile(t, dnat, []byte("table ip docker_like_dnat {\n\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n"+
		"\t\tiifname \"wlp2s0\" tcp dport 18080 dnat to 172.17.0.3:8080\n\t}\n}\n"), 0o600)
	l.run("ip", "netns", "exec", l.ns("box"), "nft", "-f", dnat)
	l.expectAll("published port", []hostFirewallExpectation{
		{"lan", "tcp", "10.0.0.10", 18080, "10.0.0.30", "timeout"},
		{"wan", "tcp", "10.0.0.10", 18080, "198.51.100.10", "timeout"},
	})

	// IPv6: the global address (which may be reachable from the internet)
	// takes no new connections, SSH included; SSH over link-local stays
	// open; neighbour discovery and replies to the box's own connections
	// still work.
	l.expectIPv6("with firewall", []hostFirewallExpectation{
		{"lan", "tcp", "2001:db8:1::10", 22, "2001:db8:1::50", "timeout"},
		{"lan", "tcp", "2001:db8:1::10", 22, "2001:db8:1::30", "timeout"},
		{"lan", "tcp", "2001:db8:1::10", 8445, "2001:db8:1::30", "timeout"},
		{"lan", "tcp", "2001:db8:1::10", 5900, "2001:db8:1::30", "timeout"},
		{"lan", "tcp", "fe80::10%lan0", 22, "fe80::30%lan0", "connected"},
		{"lan", "tcp", "fe80::10%lan0", 5900, "fe80::30%lan0", "timeout"},
		{"box", "tcp", "2001:db8:1::1", 80, "", "connected"},
	})

	for _, c := range []struct{ family, name string }{
		{"inet", "container_to_private"},
		{"inet", "container_to_host"},
		{"inet", "into_container"},
		{"inet", "lan_to_host"},
		{"inet", "host_to_vault_source_kept"},
		{"bridge", "container_to_container"},
	} {
		if got := l.counter(c.family, c.name); got == "0" {
			t.Errorf("counter %s %s did not move", c.family, c.name)
		}
	}

	// The rendered rules must survive an unrelated table with an accept-all
	// policy: a drop in our table is final.
	other := filepath.Join(t.TempDir(), "other.nft")
	writeFile(t, other, []byte("table inet other {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\taccept\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n\t\taccept\n\t}\n}\n"), 0o600)
	l.run("ip", "netns", "exec", l.ns("box"), "nft", "-f", other)
	l.expectAll("with an accept-all table beside it", []hostFirewallExpectation{
		{"c1", "tcp", "10.0.0.1", 80, "", "timeout"},
		{"lan", "tcp", "10.0.0.10", 8445, "10.0.0.50", "timeout"},
		{"c1", "tcp", "172.17.0.1", 8200, "", "connected"},
	})
}

// hostFirewallLabL2Receiver counts, on eth0 of its namespace, raw frames
// that carry a marker: IPv4 (0x0800) and IPv6 (0x86dd) separately. It works
// below the namespace's IP stack, so it needs no IPv6 in the kernel.
const hostFirewallLabL2Receiver = `
import socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
s.bind(("eth0", 0))
s.settimeout(0.2)
print("ready", flush=True)
seen = {"ipv4": set(), "ipv6": set(), "tagged": set(), "arp": set()}
deadline = time.monotonic() + float(sys.argv[1])
while time.monotonic() < deadline:
    try:
        frame, address = s.recvfrom(2048)
    except socket.timeout:
        continue
    # Count arriving frames only, not what this namespace sends (such as an
    # ICMP error that quotes the marker). Each frame carries a marker and an
    # id; a tagged frame can be seen twice (with and without its tag).
    if address[2] == socket.PACKET_OUTGOING:
        continue
    for marker, kinds in ((b"ESFWL2MARK", {b"\x08\x00": "ipv4", b"\x86\xdd": "ipv6", b"\x08\x06": "arp"}), (b"ESFWL2VLAN", None)):
        at = frame.find(marker)
        if at < 0:
            continue
        frame_id = frame[at + len(marker):at + len(marker) + 1]
        kind = "tagged" if kinds is None else kinds.get(frame[12:14])
        if kind:
            seen[kind].add(frame_id)
print("ipv4=%d ipv6=%d tagged=%d arp=%d" % tuple(len(seen[k]) for k in ("ipv4", "ipv6", "tagged", "arp")), flush=True)
`

// hostFirewallLabL2Sender writes, from eth0 of its namespace, an IPv4/UDP
// frame with a forged source address and an IPv6/UDP frame between
// link-local addresses, both to the destination MAC address given.
const hostFirewallLabL2Sender = `
import socket, struct, sys
dst_mac = bytes.fromhex(sys.argv[1].replace(":", ""))
forged, target = socket.inet_aton(sys.argv[2]), socket.inet_aton(sys.argv[3])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("eth0", 0))
src_mac = s.getsockname()[4]
payload = b"ESFWL2MARK"
udp = struct.pack(">HHHH", 40000, 9999, 8 + len(payload), 0) + payload
header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, forged, target)
total = sum(struct.unpack(">10H", header))
total = (total & 0xFFFF) + (total >> 16)
checksum = ~((total & 0xFFFF) + (total >> 16)) & 0xFFFF
header = header[:10] + struct.pack(">H", checksum) + header[12:]
ipv6 = struct.pack(">IHBB16s16s", 6 << 28, len(udp), 17, 64,
                   socket.inet_pton(socket.AF_INET6, "fe80::2"), socket.inet_pton(socket.AF_INET6, "fe80::3"))
def frames(marker, i):
    data = marker + bytes([48 + i])
    u = struct.pack(">HHHH", 40000, 9999, 8 + len(data), 0) + data
    h = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, forged, target)
    t = sum(struct.unpack(">10H", h))
    t = (t & 0xFFFF) + (t >> 16)
    h = h[:10] + struct.pack(">H", ~((t & 0xFFFF) + (t >> 16)) & 0xFFFF) + h[12:]
    v6 = struct.pack(">IHBB16s16s", 6 << 28, len(u), 17, 64,
                     socket.inet_pton(socket.AF_INET6, "fe80::2"), socket.inet_pton(socket.AF_INET6, "fe80::3"))
    return h + u, v6 + u
gateway, own = socket.inet_aton("172.17.0.1"), socket.inet_aton("172.17.0.2")
for i in range(3):
    v4, v6 = frames(b"ESFWL2MARK", i)
    s.send(dst_mac + src_mac + b"\x08\x00" + v4)
    s.send(dst_mac + src_mac + b"\x86\xdd" + v6)
    # The same with an 802.1Q priority tag (VLAN 0), which the receiving
    # kernel strips and delivers like an untagged frame.
    v4, v6 = frames(b"ESFWL2VLAN", 2 * i)
    s.send(dst_mac + src_mac + b"\x81\x00\x00\x00\x08\x00" + v4)
    v4, v6 = frames(b"ESFWL2VLAN", 2 * i + 1)
    s.send(dst_mac + src_mac + b"\x81\x00\x00\x00\x86\xdd" + v6)
    # An ARP reply that claims the gateway's address for the sender.
    arp = struct.pack(">HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, src_mac, gateway, dst_mac, target)
    s.send(dst_mac + src_mac + b"\x08\x06" + arp + b"ESFWL2MARK" + bytes([48 + i]))
print("sent", flush=True)
`

// l2Probe sends the two raw frames from c1 to c2 and returns what c2 saw.
func (l *hostFirewallLab) l2Probe() string {
	l.t.Helper()
	link := l.run("ip", "-n", l.ns("c2"), "-o", "link", "show", "eth0")
	fields := strings.Fields(link)
	mac := ""
	for i, field := range fields {
		if field == "link/ether" && i+1 < len(fields) {
			mac = fields[i+1]
		}
	}
	if mac == "" {
		l.t.Fatalf("no MAC address for c2 eth0:\n%s", link)
	}
	receiver := exec.Command("ip", "netns", "exec", l.ns("c2"), "python3", "-I", "-c", hostFirewallLabL2Receiver, "2.5")
	receiver.Dir = executionSubstrateRepoRoot
	stdout, err := receiver.StdoutPipe()
	if err != nil {
		l.t.Fatal(err)
	}
	receiver.Stderr = os.Stderr
	if err := receiver.Start(); err != nil {
		l.t.Fatal(err)
	}
	reader := bufio.NewReader(stdout)
	if line, err := reader.ReadString('\n'); err != nil || strings.TrimSpace(line) != "ready" {
		_ = receiver.Process.Kill()
		_ = receiver.Wait()
		l.t.Fatalf("layer-2 receiver did not start: %q %v", line, err)
	}
	l.run("ip", "netns", "exec", l.ns("c1"), "python3", "-I", "-c", hostFirewallLabL2Sender, mac, "203.0.113.99", "172.17.0.3")
	result, _ := reader.ReadString('\n')
	if err := receiver.Wait(); err != nil {
		l.t.Fatalf("layer-2 receiver: %v", err)
	}
	return strings.TrimSpace(result)
}

// TestRemoteAlphaHostFirewallRealKernelBridgeIsolation turns br_netfilter's
// bridge calls off in the box namespace, so the inet rules never see frames
// between two containers on docker0 and only the bridge table stands between
// them, then sends a forged-source IPv4 frame and an IPv6 frame from one
// container to the other.
func TestRemoteAlphaHostFirewallRealKernelBridgeIsolation(t *testing.T) {
	// Not parallel: the lab calls t.Setenv and uses the same fixed namespace names.
	l := newHostFirewallLab(t)
	box := l.ns("box")
	l.keepFramesFromIPRules()
	if got := l.l2Probe(); got != "ipv4=3 ipv6=3 tagged=6 arp=3" {
		t.Fatalf("without the firewall every frame must arrive (the lab can see them), got %q", got)
	}
	ruleset, stderr, code := runHostFirewall(t, hostFirewallBaseEnv(t, ""), "--render")
	if code != 0 {
		t.Fatalf("render: %d %s", code, stderr)
	}
	path := filepath.Join(t.TempDir(), "ruleset.nft")
	writeFile(t, path, []byte(ruleset), 0o600)
	l.run("ip", "netns", "exec", box, "nft", "-f", path)
	if got := l.l2Probe(); got != "ipv4=0 ipv6=0 tagged=0 arp=0" {
		t.Fatalf("with the firewall no frame may pass between containers (forged-source IPv4, IPv6, VLAN-tagged, ARP), got %q", got)
	}
	if got := l.counter("bridge", "container_to_container"); got != "15" {
		t.Fatalf("the bridge counter must count the fifteen dropped frames, got %s", got)
	}
	// Containers still reach Vault, DNS and the internet: frames to the
	// bridge's own address are local delivery, not bridge forwarding.
	l.startLabServers()
	l.expectAll("bridge isolation, br_netfilter calls off", []hostFirewallExpectation{
		{"c1", "tcp", "172.17.0.1", 8200, "", "connected"},
		{"c1", "udp", "10.0.0.1", 53, "", "answer"},
		{"c1", "tcp", "203.0.113.10", 443, "", "connected"},
		{"c1", "tcp", "172.17.0.3", 9, "", "timeout"},
	})
}

// hostFirewallLabSender sends datagrams to an address and a port without a pause.
const hostFirewallLabSender = `
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.monotonic() + float(sys.argv[3])
while time.monotonic() < end:
    for _ in range(50):
        try:
            s.sendto(b"x", (sys.argv[1], int(sys.argv[2])))
        except OSError:
            pass
`

// tool gives what runs the whole script in the box: real nft, ss and ip there,
// fake systemctl and systemd-run that keep state in files, so no host unit is
// touched.
func (l *hostFirewallLab) tool() (env []string, state, root string, inBox func(env []string, args ...string) (string, string, int)) {
	t := l.t
	t.Helper()
	fakeBin := t.TempDir()
	state, root = t.TempDir(), t.TempDir()
	unitPath := filepath.Join(root, "es-host-firewall.service")
	writeExecutable(t, fakeBin, "sshd", hostFirewallFakeSSHD)
	writeExecutable(t, fakeBin, "systemd-run", fmt.Sprintf(`#!/bin/bash
cmd=()
for arg in "$@"; do case "$arg" in --*) ;; *) cmd+=("$arg") ;; esac; done
printf '%%q ' "${cmd[@]}" >%q/rollback-command
echo waiting >%q/timer
`, state, state))
	writeExecutable(t, fakeBin, "systemctl", fmt.Sprintf(`#!/bin/bash
state=%[1]q
case "$1" in
  show)
    case "$3" in
      SubState) cat "$state/timer" 2>/dev/null || echo dead ;;
      LoadState) if [[ -f "${FAKE_UNIT_PATH:-}" ]]; then echo loaded; else echo not-found; fi ;;
      ActiveState) cat "$state/active" 2>/dev/null || echo inactive ;;
      *) sed -n "s/^$3=//p" "${FAKE_UNIT_PATH:-/dev/null}" ;;
    esac ;;
  stop) echo dead >"$state/timer" ;;
  is-enabled) if [[ -f "$state/enabled" ]]; then echo enabled; else echo disabled; exit 1; fi ;;
  enable) touch "$state/enabled" ;;
  disable) rm -f "$state/enabled" ;;
  restart)
    nft -f "$(sed -n 's/^ExecStart=[^ ]* -f //p' %[2]q)" || exit 1
    while IFS= read -r post; do $post || exit 1; done < <(sed -n 's/^ExecStartPost=//p' %[2]q)
    echo active >"$state/active" ;;
  *) exit 0 ;;
esac
`, state, unitPath))
	env = hostFirewallBaseEnv(t, fakeBin,
		"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
		"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+filepath.Join(root, "run"),
		"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+unitPath,
		"FAKE_UNIT_PATH="+unitPath,
	)
	inBox = func(env []string, args ...string) (string, string, int) {
		t.Helper()
		cmd := exec.Command("ip", append([]string{"netns", "exec", l.ns("box"), "/bin/bash", remoteAlphaHostFirewallScript()}, args...)...)
		cmd.Dir = executionSubstrateRepoRoot
		cmd.Env = env
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return stdout.String(), stderr.String(), code
	}
	return env, state, root, inBox
}

// TestRemoteAlphaHostFirewallRealKernelLoads loads the rules again and again
// while every machine of the lab sends what the firewall refuses.
func TestRemoteAlphaHostFirewallRealKernelLoads(t *testing.T) {
	// Not parallel: the lab calls t.Setenv and uses the same fixed namespace names.
	l := newHostFirewallLab(t)
	l.keepFramesFromIPRules()
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.nft")
	writeFile(t, rules, []byte(hostFirewallRun(t, hostFirewallBaseEnv(t, ""), "--render")), 0o600)
	// Another program's chains at the same place, in which a packet spends
	// most of its time. Made anew after each load, they stand between the
	// firewall's chains and any new ones of the next load.
	other := &strings.Builder{}
	for _, chain := range [][2]string{{"inet", "input"}, {"inet", "forward"}, {"bridge", "forward"}} {
		name := chain[0] + " other_" + chain[1]
		fmt.Fprintf(other, "table %[1]s\ndelete table %[1]s\ntable %[1]s {\n\tchain long {\n%[3]s\t}\n\tchain c {\n\t\ttype filter hook %[2]s priority filter - 10; policy accept;\n%[4]s\t}\n}\n",
			name, chain[1], strings.Repeat("\t\tmeta mark 1 accept\n", 200), strings.Repeat("\t\tjump long\n", 200))
	}
	slow := filepath.Join(dir, "other.nft")
	writeFile(t, slow, []byte(other.String()), 0o600)

	// The firewall drops ARP between containers, so what the kernel knows of a
	// neighbour must not age.
	_, mac, _ := strings.Cut(l.run("ip", "-n", l.ns("c2"), "-o", "link", "show", "eth0"), "link/ether ")
	l.run("ip", "-n", l.ns("c1"), "neigh", "replace", "172.17.0.3", "lladdr", strings.Fields(mac)[0], "dev", "eth0", "nud", "permanent")

	// Who sends where, and the machine that counts what arrived.
	paths := []struct{ name, from, to, at, hook string }{
		{"a container to the home network", "c1", "10.0.0.1", "lan", "prerouting"},
		{"a container to another", "c1", "172.17.0.3", "c2", "prerouting"},
		{"a container to the box", "c1", "10.0.0.10", "box", "input"},
		{"the home network to a container", "lan", "172.17.0.2", "c1", "prerouting"},
		{"the home network to the box", "lan", "10.0.0.10", "box", "input"},
	}
	port := 7000
	count := func(ns, family string, port int) (n int) {
		t.Helper()
		listing := l.run("ip", "netns", "exec", l.ns(ns), "nft", "list", "counter", family, fmt.Sprintf("arrived%d", port), "n")
		_, after, _ := strings.Cut(listing, "packets ")
		if _, err := fmt.Sscan(after, &n); err != nil {
			t.Fatalf("no number of packets in %q: %v", listing, err)
		}
		return n
	}
	// What arrived on each path while the script ran in the box, which sees
	// every packet before the firewall does.
	arrived := func(seconds, script string, args ...string) (counts []int) {
		t.Helper()
		port += 10
		var senders []*exec.Cmd
		family := map[string]string{"c1": "bridge", "lan": "ip"}
		for i, p := range paths {
			l.run("ip", "netns", "exec", l.ns(p.at), "nft", fmt.Sprintf(
				"table inet arrived%[1]d { counter n { }; chain c { type filter hook %[2]s priority 100; udp dport %[1]d counter name n; }; }", port+i, p.hook))
			l.run("ip", "netns", "exec", l.ns("box"), "nft", fmt.Sprintf(
				"table %[2]s arrived%[1]d { counter n { }; chain c { type filter hook prerouting priority -350; udp dport %[1]d counter name n; }; }", port+i, family[p.from]))
			cmd := exec.Command("ip", "netns", "exec", l.ns(p.from), "python3", "-I", "-c", hostFirewallLabSender, p.to, fmt.Sprint(port+i), seconds)
			cmd.Dir = executionSubstrateRepoRoot
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			senders = append(senders, cmd)
		}
		l.run(append([]string{"ip", "netns", "exec", l.ns("box"), "/bin/sh", "-c", script, "sh", rules, slow}, args...)...)
		for i, p := range paths {
			if err := senders[i].Wait(); err != nil {
				t.Fatal(err)
			}
			if sent := count("box", family[p.from], port+i); sent < 1000 {
				t.Errorf("only %d packets came from %s, so this round shows nothing", sent, p.name)
			}
			counts = append(counts, count(p.at, "inet", port+i))
		}
		return counts
	}
	for i, n := range arrived("0.3", "true") {
		if n == 0 {
			t.Fatalf("without the firewall nothing came from %s, so this test shows nothing", paths[i].name)
		}
	}
	// Before --apply the box has rules of an earlier version, with a list in
	// a rule that drops. The undo step brings them back.
	single := regexp.MustCompile(`(?m)^\t\tip daddr (\S+) counter name "container_to_private" drop\n`)
	var networks []string
	old := single.ReplaceAllStringFunc(mustRead(t, rules), func(rule string) string {
		networks = append(networks, single.FindStringSubmatch(rule)[1])
		return ""
	})
	old = strings.Replace(old, "\t\tip6 daddr ::1/128 ", "\t\tip daddr { "+strings.Join(networks, ", ")+" } counter name \"container_to_private\" drop\n\t\tip6 daddr ::1/128 ", 1)
	earlier := filepath.Join(dir, "earlier.nft")
	writeFile(t, earlier, []byte(old), 0o600)
	l.run("ip", "netns", "exec", l.ns("box"), "nft", "-f", earlier)
	env, _, root, inBox := l.tool()
	if stdout, stderr, code := inBox(append(env, "REMOTE_ALPHA_HOST_FIREWALL_ACCEPT_BLOCKED_LISTENERS=tcp/5900"), "--apply"); code != 0 {
		t.Fatalf("--apply: exit %d\n%s%s", code, stdout, stderr)
	}
	for _, round := range []struct{ name, script string }{
		{"the rules were loaded", `nft -f "$1"`},
		{"the rules were loaded, with another program's chains between", `nft -f "$1" && nft -f "$2"`},
		{"the undo step brought the rules of an earlier version back", `nft -f "$1" && nft -f "$2" && : >"$4" && sh "$3"`}, // with its marker, or it does nothing
	} {
		script := `end=$(($(date +%s) + 4)); while [ $(date +%s) -lt $end ]; do ` + round.script + ` || exit; done`
		for i, n := range arrived("5", script, filepath.Join(root, "run", "rollback.sh"), filepath.Join(root, "run", "unconfirmed")) {
			if n != 0 {
				t.Errorf("%d packets went from %s while %s", n, paths[i].name, round.name)
			}
		}
	}
	if loaded := l.run("ip", "netns", "exec", l.ns("box"), "nft", "list", "ruleset"); len(networks) < 5 || !strings.Contains(loaded, "ip daddr { "+networks[0]+", ") || strings.Contains(loaded, "es_host_firewall_copy") {
		t.Errorf("the undo step left other rules than those of the earlier version:\n%s", loaded)
	}
	l.run("ip", "netns", "exec", l.ns("box"), "nft", "-f", rules)
	// A few packets for the counters.
	arrived("0.3", "true")
	// The counters go on over a load.
	before := l.counter("inet", "container_to_private")
	l.run("ip", "netns", "exec", l.ns("box"), "nft", "-f", rules)
	if after := l.counter("inet", "container_to_private"); before == "0" || after != before {
		t.Errorf("the counter of refused packets went from %s to %s with a load", before, after)
	}
}

func TestRemoteAlphaHostFirewallRealKernelApplyConfirmRollback(t *testing.T) {
	// Not parallel: the lab calls t.Setenv and uses the same fixed namespace names.
	l := newHostFirewallLab(t)
	l.startLabServers()
	box := l.ns("box")
	env, state, root, inBox := l.tool()
	unitPath := filepath.Join(root, "es-host-firewall.service")

	// The lab's VNC-like listener on 5900 would become unreachable: plan and
	// apply refuse until it is accepted.
	stdout, _, code := inBox(env, "--plan")
	if code != 1 || !strings.Contains(stdout, "not accepted: tcp/5900") {
		t.Fatalf("plan must refuse an unaccepted listener: %d\n%s", code, stdout)
	}
	if stdout, _, code := inBox(env, "--apply"); code != 1 || !strings.Contains(stdout, "nothing was changed") {
		t.Fatalf("apply must refuse an unaccepted listener: %d\n%s", code, stdout)
	}
	if got := l.probe("c1", "tcp", "10.0.0.1", 80, ""); got != "connected" {
		t.Fatalf("a refused apply must change nothing, got %s", got)
	}

	env = append(env, "REMOTE_ALPHA_HOST_FIREWALL_ACCEPT_BLOCKED_LISTENERS=tcp/5900")
	stdout, stderr, code := inBox(env, "--plan")
	if code != 0 || !strings.Contains(stdout, "nft -c (kernel accepts the ruleset): pass") {
		t.Fatalf("plan: %d\n%s\n%s", code, stdout, stderr)
	}

	// Apply, then let the "timer" fire: the box returns to no tables.
	stdout, stderr, code = inBox(env, "--apply")
	if code != 0 {
		t.Fatalf("apply: %d\n%s\n%s", code, stdout, stderr)
	}
	if got := l.probe("c1", "tcp", "10.0.0.1", 80, ""); got != "timeout" {
		t.Fatalf("applied rules must block the LAN, got %s", got)
	}
	rollbackCommand := strings.TrimSpace(readIfExists(filepath.Join(state, "rollback-command")))
	l.run("ip", "netns", "exec", box, "/bin/bash", "-c", rollbackCommand)
	writeFile(t, filepath.Join(state, "timer"), []byte("dead\n"), 0o644)
	if got := l.probe("c1", "tcp", "10.0.0.1", 80, ""); got != "connected" {
		t.Fatalf("the rollback must restore the state before apply, got %s", got)
	}
	if out := l.run("ip", "netns", "exec", box, "nft", "list", "tables"); strings.Contains(out, "es_host_firewall") {
		t.Fatalf("the rollback must remove our tables:\n%s", out)
	}
	if _, stderr, code := inBox(env, "--confirm"); code != 1 || !strings.Contains(stderr, "no apply is awaiting confirm") {
		t.Fatalf("confirm after the rollback fired: %d %s", code, stderr)
	}

	// Apply again, hold an SSH-like connection opened after apply, confirm.
	if stdout, stderr, code := inBox(env, "--apply"); code != 0 {
		t.Fatalf("second apply: %d\n%s\n%s", code, stdout, stderr)
	}
	if _, stderr, code := inBox(env, "--confirm"); code != 1 || !strings.Contains(stderr, "SSH connection opened after --apply") {
		t.Fatalf("confirm without a new SSH connection: %d %s", code, stderr)
	}
	holder := exec.Command("ip", "netns", "exec", l.ns("lan"), "python3", "-I", "-c",
		"import socket,sys\ns=socket.create_connection(('10.0.0.10',22),source_address=('10.0.0.30',0))\nprint('up',flush=True)\nsys.stdin.read()")
	holder.Dir = executionSubstrateRepoRoot
	holderIn, _ := holder.StdinPipe()
	holderOut, _ := holder.StdoutPipe()
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holderIn.Close(); _ = holder.Wait() }()
	if line, _ := bufio.NewReader(holderOut).ReadString('\n'); strings.TrimSpace(line) != "up" {
		t.Fatalf("SSH-like connection from the Mac failed after apply: %q", line)
	}
	time.Sleep(200 * time.Millisecond)
	stdout, stderr, code = inBox(env, "--confirm")
	if code != 0 || !strings.Contains(stdout, "RESULT: confirmed") {
		t.Fatalf("confirm: %d\n%s\n%s", code, stdout, stderr)
	}
	stdout, _, code = inBox(env, "--status")
	if code != 0 || !strings.Contains(stdout, hostFirewallHealthy) || !strings.Contains(stdout, "lan_to_host") ||
		!strings.Contains(stdout, "host to Vault source: kept (Vault sees 172.17.0.1)") || !strings.Contains(stdout, "host_to_vault_source_kept") {
		t.Fatalf("status: %d\n%s", code, stdout)
	}

	// Drift: a rule added behind the script's back is reported.
	l.run("ip", "netns", "exec", box, "nft", "insert", "rule", "inet", "es_host_firewall", "input", "accept")
	if stdout, _, code := inBox(env, "--status"); code != 1 || !strings.Contains(stdout, "DIFFER") {
		t.Fatalf("status after drift: %d\n%s", code, stdout)
	}
	// Reloading the installed file (what the unit does at boot) repairs it.
	l.run("ip", "netns", "exec", box, "nft", "-f", filepath.Join(root, "state", "es-host-firewall.nft"))
	if stdout, _, code := inBox(env, "--status"); code != 0 {
		t.Fatalf("status after reload: %d\n%s", code, stdout)
	}
	// It does not take a chain away, so that is named, and --apply refuses.
	l.run("ip", "netns", "exec", box, "nft", "add chain inet es_host_firewall more { type filter hook input priority filter + 5; policy drop; }")
	l.run("ip", "netns", "exec", box, "nft", "-f", filepath.Join(root, "state", "es-host-firewall.nft"))
	for _, mode := range []string{"--status", "--apply"} {
		if stdout, _, code := inBox(env, mode); code != 1 || !strings.Contains(stdout, "run --rollback, then --apply)\n  table inet es_host_firewall, chain more (type filter hook input priority filter + 5)\n") {
			t.Fatalf("%s with one chain more: %d\n%s", mode, code, stdout)
		}
	}
	l.run("ip", "netns", "exec", box, "nft", "delete chain inet es_host_firewall more")

	// Somebody edits the installed file. --status finds a file that the next
	// start could not load, and other rules only by what the settings render.
	rulesetPath := filepath.Join(root, "state", "es-host-firewall.nft")
	installed := mustRead(t, rulesetPath)
	for _, tc := range []struct {
		old, new string
		code     int
		want     string
	}{
		{"8444, 8445", "8444 8445", 1, "nft accepts the installed ruleset: FAIL (a start of the unit now would not load it); run --plan, --apply and --confirm\n"},
		// nft accepts this one beside the loaded tables, and refuses it after a boot.
		{"\ntable inet es_host_firewall\n", "\n", 1, "nft accepts the installed ruleset: FAIL (a start of the unit now would not load it); run --plan, --apply and --confirm\n"},
		{"8444, 8445", "8444, 9999", 0, "current settings: do not render the installed ruleset (settings or host resolvers changed, this script is newer than the last --confirm, or the file was edited; --plan shows the new one)\n"},
	} {
		if !strings.Contains(installed, tc.old) {
			t.Fatalf("the installed ruleset has no %q", tc.old)
		}
		writeFile(t, rulesetPath, []byte(strings.ReplaceAll(installed, tc.old, tc.new)), 0o644)
		if stdout, _, code := inBox(env, "--status"); code != tc.code || !strings.Contains(stdout, tc.want) {
			t.Errorf("status with %q in the installed file, exit %d\n%s", tc.new, code, stdout)
		}
	}
	writeFile(t, rulesetPath, []byte(installed), 0o644)

	// A crash that left both installed files empty, then a boot (RT07-1):
	// nothing is loaded, --status says so, and the unit's own lines fail
	// although `nft -f` of the empty file succeeds.
	listingPath := filepath.Join(root, "state", "es-host-firewall.listing")
	savedRuleset, savedListing := mustRead(t, rulesetPath), mustRead(t, listingPath)
	writeFile(t, rulesetPath, nil, 0o644)
	writeFile(t, listingPath, nil, 0o644)
	l.run("ip", "netns", "exec", box, "nft", "delete", "table", "inet", "es_host_firewall")
	l.run("ip", "netns", "exec", box, "nft", "delete", "table", "bridge", "es_host_firewall")
	stdout, _, code = inBox(env, "--status")
	if code != 1 || !strings.Contains(stdout, "loaded tables: MISSING (table inet es_host_firewall, table bridge es_host_firewall not loaded)") ||
		!strings.Contains(stdout, "installed ruleset: EMPTY (") || strings.Contains(stdout, hostFirewallTablesKept) {
		t.Fatalf("status after a crash emptied the installed files: %d\n%s", code, stdout)
	}
	unitLines := func(prefix string) [][]string {
		var lines [][]string
		for _, line := range strings.Split(mustRead(t, unitPath), "\n") {
			if rest, ok := strings.CutPrefix(line, prefix); ok {
				lines = append(lines, strings.Fields(rest))
			}
		}
		if len(lines) == 0 {
			t.Fatalf("the unit has no %s line", prefix)
		}
		return lines
	}
	runUnitLines := func() error {
		t.Helper()
		for _, argv := range append(unitLines("ExecStart="), unitLines("ExecStartPost=")...) {
			cmd := exec.Command("ip", append([]string{"netns", "exec", box}, argv...)...)
			cmd.Dir = executionSubstrateRepoRoot
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("%v: %v: %s", argv, err, out)
			}
		}
		return nil
	}
	if err := runUnitLines(); err == nil || !strings.Contains(err.Error(), "list table inet es_host_firewall") {
		t.Fatalf("the unit must fail when the installed ruleset loads no tables, got %v", err)
	}
	writeFile(t, rulesetPath, []byte(savedRuleset), 0o644)
	writeFile(t, listingPath, []byte(savedListing), 0o644)
	if err := runUnitLines(); err != nil {
		t.Fatalf("the unit must load the intact ruleset and pass its checks: %v", err)
	}
	if stdout, _, code := inBox(env, "--status"); code != 0 {
		t.Fatalf("status after the unit reloaded the intact ruleset: %d\n%s", code, stdout)
	}

	// Rollback removes everything; traffic is as before the firewall.
	if stdout, stderr, code := inBox(env, "--rollback"); code != 0 {
		t.Fatalf("rollback: %d\n%s\n%s", code, stdout, stderr)
	}
	if got := l.probe("c1", "tcp", "10.0.0.1", 80, ""); got != "connected" {
		t.Fatalf("after rollback the LAN is reachable again, got %s", got)
	}
	if _, err := os.Stat(unitPath); !os.IsNotExist(err) {
		t.Fatalf("rollback must remove the unit, stat err=%v", err)
	}
}

// TestRemoteAlphaHostFirewallDocsContract pins the documented contract of
// the host firewall (standing rule slice and the system-overview section) to the
// behaviour the tests above check.
func TestRemoteAlphaHostFirewallDocsContract(t *testing.T) {
	t.Parallel()
	slice := compactDocSection(t, mustRead(t, standingHostRuntimePath), "## Current Remote Alpha Host Network Boundary Slice", "")
	assertContainsAll(t, "host network boundary slice standing rules", slice,
		"INF-01 (containers reach the home LAN), INF-13 (ES and AGS listeners open to the whole LAN) and INF-23",
		"`scripts/remote_alpha_host_firewall.sh`",
		"It owns only the nftables tables `inet es_host_firewall` and `bridge es_host_firewall` (and a copy of them while an undo runs)",
		"It never touches Docker's, ufw's or other rules, other sshd files, Vault, Nomad or ES, and reads no secrets.",
		"an identity snat ahead of Docker's masquerade rule",
		"It is the ruleset's only address rewrite.",
		"`/etc/execution-substrate/host-firewall/settings.env`",
		"`--apply` arms an automatic rollback that only `--confirm` from an SSH connection opened after `--apply` cancels.",
	)

	section := compactDocSection(t, mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"), "## Remote Alpha Host Firewall", "## Python In The Scripts")
	assertContainsAll(t, "host firewall docs section", section,
		"`execution-substrate.remote-alpha.host-firewall.v1`",
		"`testdata/remote_alpha_host_firewall/ruleset.golden.nft`",
		"A load gives them new rules in one transaction and keeps their chains, so each packet meets the rules from before or the new ones.",
		"The undo step of `--apply` makes them anew instead, and until it is done a copy of the old rules in tables named `es_host_firewall_copy` refuses what they refuse.",
		"A restart of `nftables.service`, and so an update of its package while it runs, empties the tables of every program. So does a reload of it when its file begins with `flush ruleset`, as Ubuntu's does. While this unit is active, systemd passes both on to it, and it loads its ruleset again when that has ended; the known limits below name the cases where it does not",
		"a rule that drops, or that leads to another chain, has no list (`{ ... }`).",
		"Rules that accept may have lists: a packet that misses one is at worst dropped, as if it was lost on the way",
		"They go on counting when the rules are loaded again, and start from 0 when the tables are made anew: after an undo, a restart of `nftables.service` or a boot",
		"rules that an earlier version installed have lists in more places. A start of the unit before `--confirm` loads them, and a packet can miss one then",
		"every chain, set and counter of the loaded tables is one of the ruleset",
		"A chain, a set or a counter that somebody added stays, and a chain that stands at another type, hook or priority makes the load fail.",
		"`--status` names both kinds and `--apply` refuses over them. `--rollback` and then `--apply` takes them away; in between the box has no such rules",
		"from the moment when `nftables.service` empties all tables until it has ended its restart or reload and this unit has loaded them again, the rules are missing. That is well under a second, and longer when its file names hosts that have to be looked up.",
		"A connection to the box that opens in that time goes on afterwards, until one side ends it. So does one into a container from a public address. What one from a private address sends still arrives there, but no answer gets back to it",
		"the rules stay away after a restart of `nftables.service` while this unit is not active (somebody stopped it, or its last start failed), while it is one that an earlier version installed, while the installed ruleset is missing, empty or one that nft refuses, and before the first `--confirm`. They also stay away after a stop of that service, and after a start of it while it does not run when its file begins with `flush ruleset`. `--status` names each of these and the next step, and does not exit with 0",
		"they can stay away, too, when `nftables.service` is reloaded while this unit is still loading them, for example right after a restart or another reload: systemd may then not pass the reload on. Then the tables are missing until `systemctl restart es-host-firewall.service`. `--status` says so afterwards, not before.",
		"`--status` and `--plan` judge the next start of this unit by what systemd has loaded of it and by whether nft accepts the installed file now on a host without tables (they ask in a network namespace of its own). They do not see a change to the unit, in its file or beside it, that changes what it runs or when, or a unit file that systemd has not read yet. Nor do they compare the rules in the file with the loaded ones: one that somebody edited into other rules that nft accepts shows only as \"current settings: do not render the installed ruleset\", which a change of the settings and a newer version of this script cause too, and the next start loads it",
		"one loads the rules again and again while the LAN and a container send what the firewall refuses, of which nothing may arrive, also with another program's chains at the same place and when the undo step brings lists back",
		"input, default drop, at priority `filter - 10`",
		"from container interfaces (`CONTAINER_INTERFACES`, default `docker0 br-* nomad`): only `VAULT_ADDRESS:VAULT_PORT` (default `172.17.0.1:8200`)",
		"no new connection into a container is forwarded, published ports (Docker DNAT) included",
		"containers cannot reach each other at layer 2, whatever the `br_netfilter` state: no frame passes from one bridge port to another (IPv4 whatever its addresses, IPv6, VLAN-tagged frames, ARP)",
		"Only one at a time ends or undoes an `--apply`: `--confirm`, the undo step of the timer, an `--apply` that fails, or `--rollback`. Each holds the lock `turn.lock` beside the records until it has ended, and whoever comes second waits for it. So when the timer runs out at the very moment of `--confirm`, either everything is confirmed and the undo step does nothing, or `--apply` is undone, `--confirm` installs nothing and does not exit with 0. After a wait of 60 seconds `--confirm` and `--rollback` give up and change nothing. An `--apply` that takes so long that its own timer runs out undoes everything and says so.",
		"`--apply` refuses while a bridge exists that is not a container interface",
		"which loads the installed ruleset at boot and then fails unless both tables exist (`nft -f` succeeds on an empty file and loads nothing)",
		"is written to a temporary file, flushed to disk, renamed into place, and its directory flushed, so a crash or power cut leaves the old file or the new one, never an empty one.",
		"whether both tables are loaded at all (an empty installed ruleset or listing counts as not installed)",
		"Exit 0 only when both tables are loaded and as the last `--confirm` left them, nothing else is in them, nft accepts the installed ruleset, the drop-in and `sshd -T` are as the settings say, the unit is enabled for every boot and active and follows `nftables.service`, no apply is pending, and both host checks pass. Two results do not count: the source Vault sees, and whether the current settings render the installed ruleset. What it does not look at stands in the known limits",
		"whether every bridge is still a container interface and no container interface has a global or unique-local IPv6 address (so a bridge or an IPv6 network added after `--apply` shows up here, not only at the next `--apply`)",
		"a bridge created after `--apply` that is not a container interface (for example a libvirt bridge) loses every frame between its ports",
		"the Vault address is on a container interface, every bridge is a container interface",
		"no container interface has a global or unique-local IPv6 address",
		"The new connection must come from an address inside `SSH_SOURCES` and not from loopback",
		"under `/var/lib/es-host-firewall`. They are on disk so that an apply cut short by a reboot (which also ends the timer) stays visible",
		"`/proc/sys/net/bridge/bridge-nf-call-iptables`, which exists whether it is a module or built in",
		"a real UDP service on such a port is blocked like any other unlisted listener",
		"the bound CIDR limits by network, not by workload",
		"one turns `br_netfilter` off in the lab and sends forged-source IPv4, raw IPv6, VLAN-tagged and ARP frames between two containers, which must not arrive",
		"chain `host_to_vault_source` (nat, postrouting, priority `srcnat - 10`) applies an identity snat",
		"Without the chain Vault sees the box as its LAN address, and the workload role's `token_bound_cidrs` (`172.17.0.0/16`, P0q-R1) refuses the box's own workload-auth check with a plain 403",
		"an `accept` would not do this. It is the only address rewrite in the ruleset",
		"(`host_to_vault_source_kept`)",
		"`SSH_SOURCES` and `SERVICE_CALLERS` have no default: every LAN has its own range, so the host's settings file names both, and with either unset `--plan` and `--apply` refuse before any change.",
		"Adding a device that may call ES and AGS is one address added to `SERVICE_CALLERS`, then `--plan`, `--apply` and `--confirm`",
		"`PROBE_LAN_ADDRESS` defaults to `auto`: `--probe` aims at the source address of the box's default IPv4 route (on Wi-Fi or cable alike) and refuses before starting a container when there is no default route",
		"and `SERVICE_PORTS` (default `8444 8445`, AGS and ES) from `SERVICE_CALLERS` (neither source list has a default: the host's settings file names both);",
		"the box's LAN services (at `PROBE_LAN_ADDRESS`, default `auto`: the source address of the default IPv4 route, so Wi-Fi or cable alike), the LAN gateway and the other container must not;",
		"`SSH_PASSWORD_SOURCES` (default empty: keys only) must lie inside `SSH_SOURCES`",
		"`PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `X11Forwarding no`, then `Match Address <SSH_PASSWORD_SOURCES>`",
		"a `Match` block in an included file ends at the end of that file",
		"`ROLLBACK_SECONDS`, default 180",
		"`REMOTE_ALPHA_HOST_FIREWALL_CONFIRM_WITHOUT_NEW_SSH=1`",
		"Vault must see the box's own connections from `VAULT_ADDRESS`",
		"it opens a TCP connection to `VAULT_ADDRESS:VAULT_PORT`, sends nothing, and reads the accepted side of that connection from `/proc/net/tcp`",
		"`sudo bash scripts/remote_alpha_host_firewall.sh --rollback`",
		"the source check reports `REWRITTEN` to the LAN address without the firewall and `kept` with it",
		"Non-claims: not egress lanes",
	)
}
