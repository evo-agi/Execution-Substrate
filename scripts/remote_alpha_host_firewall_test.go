package scripts_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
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
		"REMOTE_ALPHA_HOST_FIREWALL_NFTABLES_CONF":         filepath.Join(dir, "absent-nftables.conf"),
		"REMOTE_ALPHA_HOST_FIREWALL_SETTINGS_FILE":         filepath.Join(dir, "absent-settings.env"),
		"REMOTE_ALPHA_HOST_FIREWALL_CLOCK":                 filepath.Join(dir, "clock"),
		"REMOTE_ALPHA_HOST_FIREWALL_LOCK":                  filepath.Join(dir, "lock"),
	}
	writeFile(t, settings["REMOTE_ALPHA_HOST_FIREWALL_CLOCK"], []byte("1000.99 5000.00\n"), 0o644)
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
  [[ -n "${FAKE_SSHD_T_FAIL:-}" || "$config" == "${FAKE_SSHD_T_FAIL_FOR:-none}" ]] && { echo "fake sshd: bad configuration" >&2; exit 1; }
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
		// Only our two tables are replaced, in one transaction.
		"table inet es_host_firewall\ndelete table inet es_host_firewall\ntable bridge es_host_firewall\ndelete table bridge es_host_firewall\n",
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
		"oifname { \"docker0\", \"nomad\" } ct state new counter name \"into_container\" drop",
		// The box's own connections to Vault keep the bridge address as their
		// source: an identity snat, before Docker's masquerade (srcnat), as
		// the last chain of the inet table.
		"\tchain host_to_vault_source {\n\t\ttype nat hook postrouting priority srcnat - 10; policy accept;\n"+
			"\t\toifname \"lo\" ip saddr 172.17.0.1 ip daddr 172.17.0.1 tcp dport 8200 counter name \"host_to_vault_source_kept\" snat ip to 172.17.0.1\n\t}\n}\n",
	)
	assertContainsNone(t, "ruleset", stdout,
		"flush ruleset",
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
	nat := 0
	for _, rule := range rules {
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
		{"clock relative", []string{"REMOTE_ALPHA_HOST_FIREWALL_CLOCK=proc/uptime"}, "error: proc/uptime is not a plain absolute path"},
		{"lock relative", []string{"REMOTE_ALPHA_HOST_FIREWALL_LOCK=run/lock"}, "error: run/lock is not a plain absolute path"},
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
		`iifname { "docker0", "abcdefghijklmno" } goto container_to_host`,
		`iifname "abcdefghijklmn*" goto container_to_host`,
		`oifname { "docker0", "abcdefghijklmno" } ct state new counter name "into_container" drop`,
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
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	marker, begun := filepath.Join(runDir, "unconfirmed"), filepath.Join(runDir, "rollback-begun")
	write()
	scriptPath := filepath.Join(runDir, "rollback.sh")
	want := strings.Join([]string{
		"#!/bin/sh",
		"# Restores the state from before es-host-firewall --apply.",
		"true >'" + begun + "'",
		"failed=",
		"'" + nftPath + "' -f '" + filepath.Join(runDir, "rollback.nft") + "' || failed=\"$failed rules\"",
		"'" + rmPath + "' -f '" + dropIn + "' || failed=\"$failed sshd-drop-in\"",
		"tries=1",
		"until state=$('" + systemctlPath + "' show -p ActiveState --value 'ssh.service') && case \"$state\" in inactive | failed) ;; active | reloading) '" + systemctlPath + "' reload 'ssh.service' ;; *) false ;; esac; do",
		"  [ \"$tries\" -lt 10 ] || { failed=\"$failed sshd-reload\"; break; }",
		"  tries=$((tries + 1)); '" + sleepPath + "' 1",
		"done",
		"[ -z \"$failed\" ] || { echo \"error: the rollback of es-host-firewall could not finish:$failed\" >&2; exit 1; }",
		"'" + rmPath + "' -f '" + begun + "' '" + marker + "'",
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

// While systemd re-executes itself, systemctl fails. While sshd is only starting,
// "systemctl reload" does nothing and says nothing. Without the reload sshd goes on
// with the unconfirmed drop-in, so the rollback asks again, ten times in all. A
// rollback that could not finish does the rest, fails and leaves both markers.
func TestRemoteAlphaHostFirewallRollbackAsksAgainForTheReload(t *testing.T) {
	t.Parallel()
	const (
		show   = "show -p ActiveState --value ssh.service\n"
		reload = "reload ssh.service\n"
		pause  = "sleep 1\n"
		failed = "error: the rollback of es-host-firewall could not finish:"
	)
	for name, tc := range map[string]struct {
		// states are what systemd says about sshd, one after the other; the last one
		// stays, and "-" is no answer.
		states string
		// failedReloads says how often the reload fails first.
		failedReloads int
		// broken is a step that fails.
		broken, want, output string
	}{
		"sshd runs":                          {"active", 0, "", show + reload, ""},
		"sshd reloads already":               {"reloading", 0, "", show + reload, ""},
		"sshd does not run":                  {"inactive", 0, "", show, ""},
		"sshd has failed":                    {"failed", 0, "", show, ""},
		"sshd is just starting":              {"activating activating active", 0, "", show + pause + show + pause + show + reload, ""},
		"systemd does not answer at first":   {"- - active", 0, "", show + pause + show + pause + show + reload, ""},
		"systemd does not answer the reload": {"active", 1, "", show + reload + pause + show + reload, ""},
		"systemd never answers":              {"-", 0, "", strings.Repeat(show+pause, 9) + show, failed + " sshd-reload\n"},
		"sshd refuses every reload":          {"active", 99, "", strings.Repeat(show+reload+pause, 9) + show + reload, failed + " sshd-reload\n"},
		"nft refuses the old rules":          {"active", 0, "nft", show + reload, failed + " rules\n"},
		"the drop-in cannot be put back":     {"active", 0, "cp", show + reload, failed + " sshd-drop-in\n"},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			fakeBin, runDir := t.TempDir(), t.TempDir()
			said := filepath.Join(runDir, "said")
			marker, begun := filepath.Join(runDir, "unconfirmed"), filepath.Join(runDir, "rollback-begun")
			for _, name := range []string{"nft", "cp"} {
				writeExecutable(t, fakeBin, name, fmt.Sprintf("#!/bin/sh\n[ -e %q ] || echo 'it does not say that it has begun'\n[ %s != '%s' ]\n", begun, name, tc.broken))
			}
			writeExecutable(t, fakeBin, "sleep", fmt.Sprintf("#!/bin/sh\necho \"sleep $*\" >>%q\n", said))
			writeExecutable(t, fakeBin, "systemctl", fmt.Sprintf(`#!/bin/sh
echo "$*" >>%[1]q
case "$1" in
  show)
    asked=$(grep -c show %[1]q)
    set -- %[2]s
    [ "$asked" -le "$#" ] || asked=$#
    eval "state=\${$asked}"
    [ "$state" != - ] && echo "$state" ;;
  reload) [ "$(grep -c reload %[1]q)" -gt %[3]d ] ;;
esac
`, said, tc.states, tc.failedReloads))
			writeFile(t, marker, nil, 0o600)
			writeFile(t, filepath.Join(runDir, "sshd-previous.conf"), []byte("previous\n"), 0o600)
			internal := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_host_firewall.sh")
			cmd := exec.Command("/bin/bash", "-c", fmt.Sprintf("set -euo pipefail\nsource %q\nremote_alpha_host_firewall_defaults\nremote_alpha_host_firewall_write_rollback_script %[2]q\nexec /bin/sh %[2]q/rollback.sh\n", internal, runDir))
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = hostFirewallBaseEnv(t, fakeBin, "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+runDir)
			output, err := cmd.CombinedOutput()
			if got := readIfExists(said); (err == nil) != (tc.output == "") || got != tc.want || string(output) != tc.output {
				t.Fatalf("got %q (%v, %q), want %q and the output %q", got, err, output, tc.want, tc.output)
			}
			for _, path := range []string{marker, begun} {
				if _, err := os.Stat(path); os.IsNotExist(err) != (tc.output == "") {
					t.Fatalf("%s goes only when everything is back: stat err=%v, output %q", path, err, output)
				}
			}
		})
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
		"(an\n              empty installed file counts as not installed)",
		"every bridge is still a\n              container interface and no container interface has IPv6",
		"when both tables are loaded, the installed rules are not empty\n              and unchanged, and both host checks pass",
		"records of an earlier --apply in\n              RUN_DIR",
		"(/var/lib/es-host-firewall\n  by default",
		"and a transient es-host-firewall-rollback\n  service, which is the rollback timer. One --apply, --confirm or --rollback\n  runs at a time (/run/es-host-firewall.lock).",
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

// hostFirewallFakes installs fake root-only commands that record every call.
// The fake nft keeps a "loaded" copy of the last ruleset it loaded and lists
// it in place of the kernel; the fake systemd-run records the rollback
// command; the fake systemctl keeps the state of the rollback service and of
// the unit in files.
// FAKE_NFT_LOAD_FAIL makes nft refuse to load a ruleset of this script,
// FAKE_SYSTEMD_RUN_FAIL makes systemd-run fail, and FAKE_SYSTEMD_RUN_NO_TIMER
// makes it succeed without a rollback service. FAKE_SYSTEMCTL_RESTART_DRIFT
// changes the loaded rules after a successful unit restart. sshd runs, unless
// FAKE_SYSTEMCTL_SSHD_STATE says something else; "activating" ends with the first
// sleep. As while systemd re-executes itself, systemctl does not say it with
// FAKE_SYSTEMCTL_SSHD_NO_ANSWER, and all commands fail for some seconds, that is
// until sleep has been called as often: from the first stop on with
// FAKE_SYSTEMCTL_SILENT_FROM_STOP=<seconds>, right after the first stop with
// FAKE_SYSTEMCTL_SILENT_AFTER_STOP=<seconds>, as soon as the rollback service runs
// with FAKE_SYSTEMCTL_SILENT_FROM_ARMING=<seconds>, and with
// FAKE_SYSTEMCTL_SILENT_SECONDS=<seconds> from the first command on that is called
// FAKE_SYSTEMCTL_SILENT_FROM. With FAKE_SYSTEMD_RUN_LOST=1 systemd-run fails
// although the service runs. The first FAKE_SYSTEMCTL_RELOAD_FAIL=<count> reloads
// of sshd fail, the others say FAKE_SYSTEMCTL_RELOAD_SAYS. With
// FAKE_SYSTEMCTL_RELOAD_ENDS_ROLLBACK a reload lasts until the time of the rollback
// (clock) or until the rollback service has ended (service), and with
// FAKE_SYSTEMCTL_RELOAD_LASTS=<seconds> it lasts that long.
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
	// Whoever asks again must wait between two tries: only a sleep ends the silence of
	// the fake systemctl and the start of the fake sshd.
	writeExecutable(t, fakeBin, "sleep", fmt.Sprintf(`#!/bin/sh
state=%q
touch "$state/slept"
silent=$(cat "$state/silent" 2>/dev/null || echo 0)
[ "$silent" -eq 0 ] || echo $((silent - 1)) >"$state/silent"
`, state))
	writeExecutable(t, fakeBin, "nft", fmt.Sprintf(`#!/bin/bash
state=%q
echo "nft $*" >>%q
if [[ "$1" == "-c" ]]; then
  [[ -n "${FAKE_NFT_CHECK_FAIL:-}" ]] && { echo "check failed" >&2; exit 1; }
  exit 0
fi
if [[ "$1" == "-f" ]]; then
  if [[ -n "${FAKE_NFT_REMOVE_FAIL:-}" && "$2" == *remove.nft ]]; then echo "Error: Could not process rule" >&2; exit 1; fi
  if [[ -n "${FAKE_NFT_LOAD_FAIL:-}" ]] && grep -q "^table inet es_host_firewall {" "$2"; then echo "Error: Could not process rule" >&2; exit 1; fi
  if grep -q "^table inet es_host_firewall {" "$2"; then cp "$2" "$state/loaded"; else rm -f "$state/loaded"; fi
  exit 0
fi
if [[ "$1" == "list" && "$2" == "table" ]]; then [[ -f "$state/loaded" ]]; exit; fi
if [[ "$1" == "-s" && "$2" == "list" ]]; then
  [[ -f "$state/loaded" ]] || exit 1
  if [[ "$4" == "inet" ]]; then sed -n '/^table inet es_host_firewall {/,/^}/p' "$state/loaded"; else sed -n '/^table bridge es_host_firewall {/,/^}/p' "$state/loaded"; fi
  exit 0
fi
exit 0
`, state, log))
	writeExecutable(t, fakeBin, "systemd-run", fmt.Sprintf(`#!/bin/bash
echo "systemd-run $*" >>%q
[[ -n "${FAKE_SYSTEMD_RUN_FAIL:-}" ]] && { echo "Failed to start transient service unit" >&2; exit 1; }
cmd=()
for arg in "$@"; do case "$arg" in --*) ;; *) cmd+=("$arg") ;; esac; done
printf '%%q ' "${cmd[@]}" >%q/rollback-command
[[ -n "${FAKE_SYSTEMD_RUN_NO_TIMER:-}" ]] && exit 0
echo active >%q/timer
[[ -z "${FAKE_SYSTEMCTL_SILENT_FROM_ARMING:-}" ]] || echo "$FAKE_SYSTEMCTL_SILENT_FROM_ARMING" >%q/silent
[[ -z "${FAKE_SYSTEMD_RUN_LOST:-}" ]] || { echo "Transport endpoint is not connected" >&2; exit 1; }
`, log, state, state, state))
	writeExecutable(t, fakeBin, "systemctl", fmt.Sprintf(`#!/bin/bash
state=%q
echo "systemctl $*" >>%q
if [[ "$1" == "${FAKE_SYSTEMCTL_SILENT_FROM:-}" && ! -e "$state/was-silent" ]]; then touch "$state/was-silent"; echo "$FAKE_SYSTEMCTL_SILENT_SECONDS" >"$state/silent"; fi
no_answer() { echo "Failed to connect to system scope bus via local transport: Connection refused" >&2; exit 1; }
if [[ "$(cat "$state/silent" 2>/dev/null)" -gt 0 ]]; then no_answer; fi
rollback=$(cat "$state/timer" 2>/dev/null || echo inactive)
case "$1" in
  show)
    case "$*" in
      # An empty second line: systemd has no job for the service.
      "show -p ActiveState,Job --value es-host-firewall-rollback.service") echo "$rollback"; echo ;;
      "show -p ActiveState --value ssh.service") [[ -z "${FAKE_SYSTEMCTL_SSHD_NO_ANSWER:-}" ]] || no_answer
        if [[ "${FAKE_SYSTEMCTL_SSHD_STATE:-active}" == activating && -e "$state/slept" ]]; then echo active; else echo "${FAKE_SYSTEMCTL_SSHD_STATE:-active}"; fi ;;
      *) exit 1 ;;
    esac ;;
  stop)
    [[ -n "${FAKE_SYSTEMCTL_STOP_FAIL:-}" || "$2" != es-host-firewall-rollback.service ]] && exit 1
    [[ -e "$state/stopped" ]] || { touch "$state/stopped"; [[ -z "${FAKE_SYSTEMCTL_SILENT_FROM_STOP:-}" ]] || { echo "$FAKE_SYSTEMCTL_SILENT_FROM_STOP" >"$state/silent"; no_answer; }; echo "${FAKE_SYSTEMCTL_SILENT_AFTER_STOP:-0}" >"$state/silent"; }
    [[ "$rollback" != inactive ]] || { echo "Failed to stop $2: Unit $2 not loaded." >&2; exit 5; }
    echo inactive >"$state/timer" ;;
  reset-failed) [[ "$rollback" == failed ]] || { echo "Failed to reset failed state of unit $2: Unit $2 not loaded." >&2; exit 1; } ;;
  is-enabled) if [[ "$*" == *nftables.service* ]]; then [[ -n "${FAKE_SYSTEMCTL_NFTABLES_ENABLED:-}" ]]; else [[ "$*" == *es-host-firewall.service* && -f "$state/enabled" ]]; fi ;;
  enable) touch "$state/enabled" ;;
  disable) rm -f "$state/enabled" ;;
  reload)
    # As systemd does while a unit is starting: no error, and no reload.
    [[ "${FAKE_SYSTEMCTL_SSHD_STATE:-}" != activating || -e "$state/slept" ]] || { echo "reloads nothing yet" >>"$state/calls.log"; exit 0; }
    case "${FAKE_SYSTEMCTL_RELOAD_ENDS_ROLLBACK:-}" in
      clock) echo "1180.00 5000.00" >"$REMOTE_ALPHA_HOST_FIREWALL_CLOCK" ;;
      service) echo inactive >"$state/timer" ;;
    esac
    [[ -z "${FAKE_SYSTEMCTL_RELOAD_LASTS:-}" ]] || echo "$((1000 + FAKE_SYSTEMCTL_RELOAD_LASTS)).99 5000.00" >"$REMOTE_ALPHA_HOST_FIREWALL_CLOCK"
    failures=$(cat "$state/reload-failures" 2>/dev/null || echo "${FAKE_SYSTEMCTL_RELOAD_FAIL:-0}")
    ((failures == 0)) || { echo "$((failures - 1))" >"$state/reload-failures"; exit 1; }
    [[ -z "${FAKE_SYSTEMCTL_RELOAD_SAYS:-}" ]] || echo "$FAKE_SYSTEMCTL_RELOAD_SAYS" ;;
  restart)
    [[ -n "${FAKE_SYSTEMCTL_RESTART_FAIL:-}" ]] && exit 1
    nft -f "$(sed -n 's/^ExecStart=[^ ]* -f //p' "$FAKE_UNIT_PATH")" || exit 1
    while IFS= read -r post; do $post || exit 1; done < <(sed -n 's/^ExecStartPost=//p' "$FAKE_UNIT_PATH")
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

// hostFirewallRollbackCommand is the program of the rollback service. Its
// arguments are the time of the rollback, the rollback script, the clock and sleep.
const hostFirewallRollbackCommand = `while IFS=. read -r now rest <"$3" && [ "$now" -lt "$1" ]; do "$4" 1; done; trap "" TERM; exec /bin/sh "$2"`

// The rollback comes at its time, also when the service was restarted since: the
// time does not begin again. systemctl stop, as --confirm and --rollback run it,
// sends SIGTERM and waits for the end of the service: while it waits, there is no
// rollback any more, and a rollback that has begun runs to its end.
func TestRemoteAlphaHostFirewallRollbackIsStoppedWholeOrNotAtAll(t *testing.T) {
	t.Parallel()
	const wait, rollback = "sleep 1\n", "begin\nend\n"
	for name, tc := range map[string]struct{ clock, sleep, stopAt, want string }{
		"not stopped":              {"1000.99 5000.00", "", "", wait + wait + wait + rollback},
		"restarted":                {"1002.00 5000.00", "", "", wait + rollback},
		"restarted at its time":    {"1003.00 5000.00", "", "", rollback},
		"restarted after its time": {"12000.00 5000.00", "", "", rollback},
		"no clock":                 {"", "", "", rollback},
		"stopped in the wait":      {"1000.99 5000.00", `kill -s TERM "$PPID"; exec /bin/sleep 5`, "", wait},
		"stopped in the rollback":  {"1003.00 5000.00", "", `kill -s TERM $$; /bin/sh -c 'kill -s TERM $$; echo "still runs"'`, "begin\nstill runs\nend\n"},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			dir, fakeBin := t.TempDir(), t.TempDir()
			said, script, clock := filepath.Join(dir, "said"), filepath.Join(dir, "rollback.sh"), filepath.Join(dir, "clock")
			if tc.clock != "" {
				writeFile(t, clock, []byte(tc.clock+"\n"), 0o600)
			}
			writeExecutable(t, fakeBin, "sleep", `#!/bin/sh
echo "sleep $*" >>said
IFS=. read -r now rest <clock
echo "$((now + $1)).$rest" >clock
`+tc.sleep+"\n")
			writeFile(t, script, []byte("exec >>said\necho begin\n"+tc.stopAt+"\necho end\n"), 0o700)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", hostFirewallRollbackCommand, "sh", "1003", script, clock, filepath.Join(fakeBin, "sleep"))
			cmd.Dir = dir
			output, err := cmd.CombinedOutput()
			if got := readIfExists(said); got != tc.want || len(output) != 0 && tc.clock != "" {
				t.Fatalf("got %q (%v, %s), want %q", got, err, output, tc.want)
			}
		})
	}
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
	failEnv := append(append([]string{}, env...), "FAKE_NFT_CHECK_FAIL=1")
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
	// Not a timer of systemd: a reload of systemd starts its time again. The service is
	// started again after a failure too, and systemctl isolate does not end it.
	if want := "systemd-run --quiet --collect --property=Restart=on-failure --property=RestartSec=5 --property=StartLimitIntervalSec=0 --property=RestartForceExitStatus=SIGHUP SIGINT SIGPIPE SIGTERM --property=IgnoreOnIsolate=yes --property=DefaultDependencies=no --unit=es-host-firewall-rollback --description=Roll back an unconfirmed es-host-firewall apply " +
		"/bin/sh -c " + hostFirewallRollbackCommand + " sh 1180 " + filepath.Join(root, "run", "rollback.sh") + " " + envValue("REMOTE_ALPHA_HOST_FIREWALL_CLOCK") + " " + filepath.Join(fakeBin, "sleep") + "\n"; !strings.Contains(calls, want) {
		t.Fatalf("got the commands\n%s\nwant the rollback timer to be %q", calls, want)
	}
	rollbackScript := mustRead(t, filepath.Join(root, "run", "rollback.sh"))
	assertContainsAll(t, "rollback script", rollbackScript,
		"-f '"+filepath.Join(root, "run", "rollback.nft")+"'",
		"-f '"+dropIn+"'",
		"show -p ActiveState --value 'ssh.service'",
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
	assertContainsAll(t, "apply records and timer", calls,
		"install -d -m 0700 -o root -g root "+runDir,
		"systemctl reset-failed es-host-firewall-rollback.service\n")
	for path, wantMode := range map[string]os.FileMode{
		filepath.Join(runDir, "rollback.sh"): 0o700, filepath.Join(runDir, "rollback.nft"): 0o600,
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
	recordModes := map[string]os.FileMode{"candidate.nft": 0o600, "candidate-sshd.conf": 0o600, "rollback.nft": 0o600, "applied.listing": 0o644, "ssh-peers-at-apply": 0o644, "rollback.sh": 0o700}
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
		writeFile(t, filepath.Join(state, "timer"), []byte("active\n"), 0o644)
	}
	for _, tc := range []struct{ name, envExtra, want string }{
		{"tables", "", "the loaded tables changed since --apply (or the rollback already ran); restored the state from before --apply. Nothing was installed"},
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
	stopIndex := strings.Index(calls, "systemctl stop es-host-firewall-rollback.service")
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
	for _, name := range []string{"candidate.nft", "candidate-sshd.conf", "rollback.nft", "applied.listing", "ssh-peers-at-apply", "rollback.sh", "sshd-previous.conf", "unconfirmed"} {
		if _, err := os.Stat(filepath.Join(runDir, name)); !os.IsNotExist(err) {
			t.Fatalf("confirm must remove %s, stat err=%v", name, err)
		}
	}

	// Status: installed and unchanged.
	nftablesConf := filepath.Join(root, "nftables.conf")
	writeFile(t, nftablesConf, []byte("flush ruleset\n"), 0o644)
	statusEnv := hostFirewallEnvWith(env, "REMOTE_ALPHA_HOST_FIREWALL_NFTABLES_CONF="+nftablesConf, "FAKE_SYSTEMCTL_NFTABLES_ENABLED=1")
	stdout, _, code = runHostFirewall(t, statusEnv, "--status")
	if code != 0 || !strings.Contains(stdout, "RESULT: installed and unchanged") || !strings.Contains(stdout, "host to Vault source: ") ||
		!strings.Contains(stdout, "every bridge is a container interface: pass") || !strings.Contains(stdout, "no container interface has IPv6: pass") ||
		!strings.Contains(stdout, "warning: nftables.service is enabled and flushes the whole ruleset when restarted") {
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
		"table inet es_host_firewall {", "table bridge es_host_firewall {", "10.0.0.30/32")
	assertContainsNone(t, "rollback.nft with existing tables", rollbackFile, "10.0.0.31/32")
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
	if timer := strings.TrimSpace(readIfExists(filepath.Join(state, "timer"))); timer != "inactive" {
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
		{"timer_cannot_be_armed", "FAKE_SYSTEMD_RUN_FAIL=1", "could not arm the rollback timer; nothing was changed", false},
		{"timer_armed_but_systemd_run_lost", "FAKE_SYSTEMD_RUN_LOST=1", "could not arm the rollback timer; nothing was changed", true},
		{"timer_not_active_after_arming", "FAKE_SYSTEMD_RUN_NO_TIMER=1", "the rollback timer is not active after arming it; nothing was changed", false},
		{"no_answer_after_arming", "FAKE_SYSTEMCTL_SILENT_FROM_ARMING=10", "the rollback timer is not active after arming it; nothing was changed", true},
		{"no_clock", "REMOTE_ALPHA_HOST_FIREWALL_CLOCK=/nonexistent/clock", "cannot read /nonexistent/clock; nothing was changed", false},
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
			if code != 1 || strings.Count(stderr, "error: ") != 1 || !strings.HasSuffix(stderr, "error: "+tc.stderr+"\n") {
				t.Fatalf("apply: expected exit 1 and only the error %q, got %d\n%s\n%s", tc.stderr, code, stdout, stderr)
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
				if got := strings.TrimSpace(readIfExists(filepath.Join(state, "timer"))); got != "inactive" {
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
// SSH-like connection, so that --confirm can follow. Only the --apply gets
// applyEnv. It returns the environment, the fakes' state directory and the
// paths --confirm installs the ruleset and its listing at.
func appliedHostFirewallFakes(t *testing.T, applyEnv ...string) (env []string, state, ruleset, listing string) {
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
	if stdout, stderr, code := runHostFirewall(t, append(append([]string{}, env...), applyEnv...), "--apply"); code != 0 {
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
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 0 || !strings.Contains(stdout, "loaded tables: match the installed ruleset") {
		t.Fatalf("status after confirm must be healthy: exit %d\n%s", code, stdout)
	}
	return env, state, ruleset, listing
}

// TestRemoteAlphaHostFirewallStatusChecksTheTablesAreLoaded: --status
// checks the tables themselves, not only the installed listing against the
// loaded tables, and an empty installed file counts as not installed.
// (RT07-1: after a crash left both files empty and no tables loaded, an
// empty listing matched the empty set of loaded tables and --status said
// "installed and unchanged".)
func TestRemoteAlphaHostFirewallStatusChecksTheTablesAreLoaded(t *testing.T) {
	t.Parallel()
	const missing = "loaded tables: MISSING (table inet es_host_firewall, table bridge es_host_firewall not loaded); the firewall is not in force"
	const failed = "RESULT: not installed, changed, or a host check failed"
	for _, tc := range []struct {
		name          string
		emptyRuleset  bool
		emptyListing  bool
		dropTables    bool
		want, notWant []string
	}{
		{name: "tables_gone_files_intact", dropTables: true,
			want:    []string{missing, "installed ruleset: /"},
			notWant: []string{"loaded tables: match", "loaded tables: DIFFER"}},
		{name: "ruleset_empty_tables_loaded", emptyRuleset: true,
			want:    []string{"installed ruleset: EMPTY (", "for example after a crash during an install); run --plan, --apply and --confirm again"},
			notWant: []string{"loaded tables: MISSING", "loaded tables: match"}},
		{name: "listing_empty_tables_loaded", emptyListing: true,
			want:    []string{"installed ruleset: EMPTY ("},
			notWant: []string{"loaded tables: MISSING", "loaded tables: match"}},
		{name: "both_empty_tables_gone", emptyRuleset: true, emptyListing: true, dropTables: true,
			want:    []string{missing, "installed ruleset: EMPTY ("},
			notWant: []string{"loaded tables: match"}},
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
// "loaded tables: match the installed ruleset" and exit 0 "installed and
// unchanged" although no es_host_firewall tables are loaded: the box is open at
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
	if strings.Contains(stdout, "loaded tables: match the installed ruleset") {
		t.Errorf("RT07-1: --status reports the empty ruleset as loaded; no tables are loaded:\n%s", stdout)
	}
	if code == 0 || strings.Contains(stdout, "RESULT: installed and unchanged") {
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
	wantErr := "install failed; restoring the previous files\nerror: the installation failed; restored the state from before --apply\n"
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
	if got := strings.TrimSpace(readIfExists(filepath.Join(state, "timer"))); got != "active" {
		t.Fatalf("apply must leave the rollback timer running, got %q", got)
	}
	if err := os.WriteFile(filepath.Join(state, "calls.log"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runHostFirewall(t, env, "--rollback")
	if code != 0 || !strings.Contains(stdout, "RESULT: removed") {
		t.Fatalf("rollback: exit %d\n%s\n%s", code, stdout, stderr)
	}
	assertContainsAll(t, "rollback timer calls", readCalls(t, state),
		"systemctl stop es-host-firewall-rollback.service")
	if got := strings.TrimSpace(readIfExists(filepath.Join(state, "timer"))); got != "inactive" {
		t.Fatalf("--rollback must stop the rollback timer, got %q", got)
	}
}

func TestRemoteAlphaHostFirewallNFTablesWarningNeedsEnabledUnitAndFlushingFile(t *testing.T) {
	t.Parallel()
	env, _, _, _ := confirmedHostFirewallFakes(t)
	dir := t.TempDir()
	flushing := filepath.Join(dir, "flushing.conf")
	writeFile(t, flushing, []byte("flush ruleset\n"), 0o644)
	other := filepath.Join(dir, "other.conf")
	writeFile(t, other, []byte("#!/usr/sbin/nft -f\n"), 0o644)
	const warning = "warning: nftables.service is enabled and flushes the whole ruleset when restarted"
	const facts = " flushes the whole ruleset: restarting nftables.service would also drop these rules"
	for _, tc := range []struct {
		name        string
		conf        string
		enabled     bool
		wantWarning bool
	}{
		{name: "enabled and flushing", conf: flushing, enabled: true, wantWarning: true},
		{name: "enabled without flushing", conf: other, enabled: true, wantWarning: false},
		{name: "disabled and flushing", conf: flushing, enabled: false, wantWarning: false},
	} {
		extra := []string{"REMOTE_ALPHA_HOST_FIREWALL_NFTABLES_CONF=" + tc.conf}
		if tc.enabled {
			extra = append(extra, "FAKE_SYSTEMCTL_NFTABLES_ENABLED=1")
		}
		statusEnv := hostFirewallEnvWith(env, extra...)
		statusOut, stderr, code := runHostFirewall(t, statusEnv, "--status")
		if code != 0 || !strings.Contains(statusOut, "RESULT: installed and unchanged") {
			t.Fatalf("%s status: exit %d\n%s\n%s", tc.name, code, statusOut, stderr)
		}
		planOut, stderr, code := runHostFirewall(t, statusEnv, "--plan")
		if code != 0 {
			t.Fatalf("%s plan: exit %d\n%s\n%s", tc.name, code, planOut, stderr)
		}
		if strings.Contains(statusOut, warning) != tc.wantWarning {
			t.Fatalf("%s status warning presence: %v\n%s", tc.name, !tc.wantWarning, statusOut)
		}
		if tc.wantWarning {
			if !strings.Contains(planOut, "nftables.service: enabled and "+tc.conf+facts) {
				t.Fatalf("%s plan warning missing:\n%s", tc.name, planOut)
			}
		} else {
			if strings.Contains(planOut, "flushes the whole ruleset") {
				t.Fatalf("%s plan must not warn about flushing:\n%s", tc.name, planOut)
			}
			if tc.enabled && !strings.Contains(planOut, "nftables.service: enabled\n") {
				t.Fatalf("%s plan must say enabled without flushing:\n%s", tc.name, planOut)
			}
			if !tc.enabled && !strings.Contains(planOut, "nftables.service: not enabled\n") {
				t.Fatalf("%s plan must say not enabled:\n%s", tc.name, planOut)
			}
		}
	}
}

// When --apply fails after it has loaded the tables, it stops the rollback timer
// and restores the state from before: the previous drop-in is back, no tables stay
// loaded, no temporary file stays, and the next --plan passes. It says what it could
// not do: sshd does not reload then either, or the timer does not stop.
func TestRemoteAlphaHostFirewallApplyRestoresTheStateFromBefore(t *testing.T) {
	t.Parallel()
	const (
		restored   = "; restored the state from before --apply\n"
		unfinished = "; could not restore all of the state from before --apply, so run --rollback\n"
		noDropIn   = "error: could not install the sshd drop-in"
		noReload   = "error: sshd did not reload"
		ended      = "error: the rollback timer ended before --apply did"
		noStop     = ". systemd does not say that the rollback timer is stopped: it may restore that state once more, see --status\n"
	)
	for name, tc := range map[string]struct{ env, want string }{
		"the flush of a file fails":              {"FAKE_SYNC_FAIL=1", noDropIn + restored},
		"the flush of a directory fails":         {"FAKE_SYNC_FAIL_DIRS=1", noDropIn + restored},
		"chown fails":                            {"FAKE_CHOWN_FAIL=1", noDropIn + restored},
		"sshd reloads only later":                {"FAKE_SYSTEMCTL_RELOAD_FAIL=10", noReload + restored},
		"sshd reloads only after the rollback":   {"FAKE_SYSTEMCTL_RELOAD_FAIL=20", noReload + unfinished},
		"systemd does not say whether sshd runs": {"FAKE_SYSTEMCTL_SSHD_NO_ANSWER=1", noReload + unfinished},
		"systemd is silent from the stop on":     {"FAKE_CHOWN_FAIL=1 FAKE_SYSTEMCTL_SILENT_FROM_STOP=3", noDropIn + restored},
		"systemd is silent after the stop":       {"FAKE_CHOWN_FAIL=1 FAKE_SYSTEMCTL_SILENT_AFTER_STOP=3", noDropIn + restored},
		"the timer does not stop": {"FAKE_CHOWN_FAIL=1 FAKE_SYSTEMCTL_STOP_FAIL=1",
			noDropIn + strings.TrimSuffix(restored, "\n") + noStop},
		"the timer does not stop, before any change": {"FAKE_SYSTEMD_RUN_LOST=1 FAKE_SYSTEMCTL_STOP_FAIL=1",
			"error: could not arm the rollback timer; nothing was changed" + noStop},
		"a command says something":          {"FAKE_CHOWN_FAIL=1 FAKE_SYSTEMCTL_RELOAD_SAYS=reloaded", noDropIn + restored},
		"sshd refuses the drop-in":          {"FAKE_SSHD_T_FAIL_FOR=<sshd_config>", "error: sshd does not do what the drop-in says" + restored},
		"the time of the rollback has come": {"FAKE_SYSTEMCTL_RELOAD_ENDS_ROLLBACK=clock", ended + restored},
		"the rollback service has ended":    {"FAKE_SYSTEMCTL_RELOAD_ENDS_ROLLBACK=service", ended + restored},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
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
			dropIn := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN")
			fails := strings.Fields(strings.ReplaceAll(tc.env, "<sshd_config>", hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG")))
			previous := "# Managed by Execution-Substrate scripts/remote_alpha_host_firewall.sh.\n# earlier settings\nPasswordAuthentication no\n"
			writeFile(t, dropIn, []byte(previous), 0o644)
			stdout, stderr, code := runHostFirewall(t, append(append([]string{}, env...), fails...), "--apply")
			if code != 1 || !strings.HasSuffix(stderr, tc.want) || strings.Contains(stdout, "RESULT: applied") {
				t.Fatalf("apply with %s: expected %q and exit 1, got %d\n%s\n%s", tc.env, tc.want, code, stdout, stderr)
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
			if stops := strings.TrimSpace(readIfExists(filepath.Join(state, "timer"))) == "inactive"; stops != !strings.Contains(tc.env, "STOP_FAIL") {
				t.Fatalf("the rollback timer is stopped: %v", stops)
			} else if !stops {
				return
			}
			if strings.HasSuffix(tc.want, unfinished) {
				// sshd may follow the drop-in that is gone: --plan and --status say so
				// until --rollback has had it reloaded.
				hostFirewallUnfinished(t, env, runDir)
				if stdout, stderr, code := runHostFirewall(t, env, "--rollback"); code != 0 {
					t.Fatalf("rollback after the failed apply: exit %d\n%s\n%s", code, stdout, stderr)
				}
			}
			if _, err := os.Stat(filepath.Join(runDir, "unconfirmed")); !os.IsNotExist(err) {
				t.Fatalf("no unconfirmed marker may stay, stat err=%v", err)
			}
			if stdout, _, code := runHostFirewall(t, env, "--plan"); code != 0 {
				t.Fatalf("plan after the failed apply: exit %d\n%s", code, stdout)
			}
		})
	}
}

// hostFirewallUnfinished checks that an unfinished rollback is seen: its marker is
// there, --status names it, and --plan refuses the next --apply.
func hostFirewallUnfinished(t *testing.T, env []string, runDir string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(runDir, "unconfirmed")); err != nil {
		t.Fatalf("an unfinished rollback must leave the unconfirmed marker: %v", err)
	}
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 1 || !strings.Contains(stdout, "\nunconfirmed apply: an --apply of ") ||
		!strings.Contains(stdout, "or a rollback that could not finish?). Its sshd drop-in may still be installed; run --rollback, then --apply again\n") {
		t.Fatalf("status after an unfinished rollback: exit %d\n%s", code, stdout)
	}
	if stdout, _, code := runHostFirewall(t, env, "--plan"); code != 1 || !strings.Contains(stdout, "no earlier apply awaiting confirm: FAIL (an earlier --apply was never confirmed") ||
		!strings.Contains(stdout, "or a rollback that could not finish?;") {
		t.Fatalf("plan after an unfinished rollback: exit %d\n%s", code, stdout)
	}
}

// When the rollback cannot reload sshd, it fails and stays seen until a --rollback
// has had sshd reloaded, also when nothing else is left to remove.
func TestRemoteAlphaHostFirewallUnfinishedRollbackStaysSeen(t *testing.T) {
	t.Parallel()
	env, state, _, _ := appliedHostFirewallFakes(t)
	var runDir, clock string
	for _, entry := range env {
		switch k, v, _ := strings.Cut(entry, "="); k {
		case "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR":
			runDir = v
		case "REMOTE_ALPHA_HOST_FIREWALL_CLOCK":
			clock = v
		}
	}
	marker := filepath.Join(runDir, "unconfirmed")
	appliedAt := mustRead(t, marker)
	writeFile(t, clock, []byte("1180.00 5000.00\n"), 0o644)
	failEnv := append(append([]string{}, env...), "FAKE_SYSTEMCTL_RELOAD_FAIL=20")
	cmd := exec.Command("/bin/bash", "-c", mustRead(t, filepath.Join(state, "rollback-command")))
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = failEnv
	if output, err := cmd.CombinedOutput(); err == nil || string(output) != "error: the rollback of es-host-firewall could not finish: sshd-reload\n" {
		t.Fatalf("the rollback must fail when sshd does not reload: %v\n%s", err, output)
	}
	writeFile(t, filepath.Join(state, "timer"), []byte("failed\n"), 0o644)
	hostFirewallUnfinished(t, env, runDir)

	stdout, stderr, code := runHostFirewall(t, failEnv, "--rollback")
	if code != 1 || strings.Contains(stdout, "RESULT") || !strings.HasSuffix(stderr, "error: sshd did not reload, so it may still follow the removed drop-in; run --rollback again. Everything else is removed\n") {
		t.Fatalf("rollback when sshd does not reload: exit %d\n%s\n%s", code, stdout, stderr)
	}
	hostFirewallUnfinished(t, env, runDir)
	if got := mustRead(t, marker); got != appliedAt {
		t.Fatalf("the marker must keep the time of the --apply: got %q, want %q", got, appliedAt)
	}

	if err := os.WriteFile(filepath.Join(state, "calls.log"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runHostFirewall(t, env, "--rollback")
	if code != 0 || !strings.Contains(stdout, "RESULT: removed") || !strings.Contains(readCalls(t, state), "systemctl reload ssh.service\n") {
		t.Fatalf("rollback when sshd reloads again: exit %d\n%s\n%s\n%s", code, stdout, stderr, readCalls(t, state))
	}
	if _, err := os.Stat(runDir); !os.IsNotExist(err) {
		t.Fatalf("a rollback that could finish must remove %s, stat err=%v", runDir, err)
	}
}

// A rollback that has failed is run again. Until it has worked, --status and --plan say
// so, and --apply and --confirm refuse and leave it alone.
func TestRemoteAlphaHostFirewallFailedRollbackIsRunAgain(t *testing.T) {
	t.Parallel()
	const begun = "the rollback of the last --apply has begun and has not finished yet; when it fails, systemd runs it again after 5 seconds " +
		"(see: sudo journalctl -u es-host-firewall-rollback). Wait for its end, or run --rollback"
	env, state, ruleset, _ := appliedHostFirewallFakes(t)
	runDir, dropIn := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR"), hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN")
	writeFile(t, hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_CLOCK"), []byte("1180.00 5000.00\n"), 0o644)
	rollback := func(extra ...string) error {
		cmd := exec.Command("/bin/bash", "-c", mustRead(t, filepath.Join(state, "rollback-command")))
		cmd.Dir = executionSubstrateRepoRoot
		cmd.Env = append(append([]string{}, env...), extra...)
		return cmd.Run()
	}
	if err := rollback("FAKE_SYSTEMCTL_RELOAD_FAIL=10"); err == nil {
		t.Fatal("the rollback must fail when sshd does not reload")
	}
	// What systemd says between two tries.
	writeFile(t, filepath.Join(state, "timer"), []byte("activating\n"), 0o644)
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 1 || !strings.Contains(stdout, "\nrollback timer: OVER, "+begun+"\n") {
		t.Fatalf("status between two tries: exit %d\n%s", code, stdout)
	}
	for _, mode := range []string{"--plan", "--apply"} {
		stdout, _, code := runHostFirewall(t, env, mode)
		if code != 1 || !strings.Contains(stdout, "\nno earlier apply awaiting confirm: FAIL ("+begun+")\n") ||
			mode == "--plan" && !strings.Contains(stdout, "\nrollback timer: OVER, "+begun+"\n") {
			t.Fatalf("%s between two tries: exit %d\n%s", mode, code, stdout)
		}
	}
	if _, stderr, code := runHostFirewall(t, env, "--confirm"); code != 1 || stderr != "error: too late, nothing was installed: "+begun+"\n" {
		t.Fatalf("confirm between two tries: exit %d: %s", code, stderr)
	}
	if got := mustRead(t, filepath.Join(state, "timer")); got != "activating\n" {
		t.Fatalf("only --rollback may stop a rollback that is run again, the service is %q", got)
	}
	if err := rollback(); err != nil {
		t.Fatalf("the next try must work: %v", err)
	}
	for _, path := range []string{ruleset, dropIn, filepath.Join(state, "loaded"), filepath.Join(runDir, "unconfirmed"), filepath.Join(runDir, "rollback-begun")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s must not be there after the rollback, stat err=%v", path, err)
		}
	}
	writeFile(t, filepath.Join(state, "timer"), []byte("inactive\n"), 0o644)
	// What an earlier rollback has left says nothing about the next --apply. A
	// rollback that cannot write that it has begun does its work all the same.
	begunMarker := filepath.Join(runDir, "rollback-begun")
	writeFile(t, begunMarker, nil, 0o600)
	writeFile(t, hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_CLOCK"), []byte("1000.00 5000.00\n"), 0o644)
	hostFirewallRun(t, env, "--apply")
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 3 || !strings.Contains(stdout, "rollback timer: PENDING (an apply awaits --confirm)") {
		t.Fatalf("status after the next --apply: exit %d\n%s", code, stdout)
	}
	if stdout, _, code := runHostFirewall(t, env, "--plan"); code != 1 || !strings.Contains(stdout, "\nrollback timer: PENDING (an earlier --apply awaits --confirm)\n") ||
		!strings.Contains(stdout, "\nno earlier apply awaiting confirm: FAIL (run --confirm or --rollback first)\n") {
		t.Fatalf("plan after the next --apply: exit %d\n%s", code, stdout)
	}
	if err := os.Symlink(filepath.Join(runDir, "nowhere", "file"), begunMarker); err != nil {
		t.Fatal(err)
	}
	writeFile(t, hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_CLOCK"), []byte("1180.00 5000.00\n"), 0o644)
	if err := rollback(); err != nil {
		t.Fatalf("a rollback that cannot write that it has begun: %v", err)
	}
	if _, err := os.Stat(dropIn); !os.IsNotExist(err) {
		t.Fatalf("the drop-in must not be there after the rollback, stat err=%v", err)
	}
}

// A --rollback that removes a confirmed firewall leaves the marker too when sshd does
// not reload, and warns when systemd does not say that the timer is stopped.
func TestRemoteAlphaHostFirewallRollbackOfAConfirmedFirewallWithoutTheReload(t *testing.T) {
	t.Parallel()
	env, state, ruleset, _ := confirmedHostFirewallFakes(t)
	var runDir string
	for _, entry := range env {
		if k, v, _ := strings.Cut(entry, "="); k == "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR" {
			runDir = v
		}
	}
	writeFile(t, filepath.Join(state, "timer"), []byte("active\n"), 0o644)
	_, stderr, code := runHostFirewall(t, append(append([]string{}, env...), "FAKE_SYSTEMCTL_RELOAD_FAIL=10", "FAKE_SYSTEMCTL_STOP_FAIL=1"), "--rollback")
	if code != 1 || stderr != "warning: systemd does not say that the rollback timer is stopped\n"+
		"error: sshd did not reload, so it may still follow the removed drop-in; run --rollback again. Everything else is removed\n" {
		t.Fatalf("rollback when sshd does not reload: exit %d: %s", code, stderr)
	}
	if _, err := os.Stat(ruleset); !os.IsNotExist(err) {
		t.Fatalf("the ruleset must be removed, stat err=%v", err)
	}
	if info, err := os.Stat(runDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("only root may look into %s: %v, %v", runDir, info, err)
	}
	writeFile(t, filepath.Join(state, "timer"), []byte("inactive\n"), 0o644)
	hostFirewallUnfinished(t, env, runDir)
	if stdout, stderr, code := runHostFirewall(t, env, "--rollback"); code != 0 || !strings.Contains(stdout, "RESULT: removed") || stderr != "" {
		t.Fatalf("rollback when sshd reloads again: exit %d\n%s\n%s", code, stdout, stderr)
	}
	calls := readCalls(t, state)
	if _, stderr, code := runHostFirewall(t, env, "--rollback"); code != 0 || strings.Count(readCalls(t, state), "systemctl reload") != strings.Count(calls, "systemctl reload") {
		t.Fatalf("a rollback with nothing to remove must not reload sshd: exit %d\n%s", code, stderr)
	}
}

// --rollback asks again when systemd does not answer, and removes the rest all the
// same when it never does.
func TestRemoteAlphaHostFirewallRollbackAsksAgainToRemoveTheUnit(t *testing.T) {
	t.Parallel()
	const (
		disable  = "systemctl disable --quiet es-host-firewall.service\n"
		reload   = "systemctl daemon-reload\n"
		noReload = "warning: systemd has not read that es-host-firewall.service is gone; run: sudo systemctl daemon-reload\n" +
			"error: sshd did not reload, so it may still follow the removed drop-in; run --rollback again. Everything else is removed\n"
	)
	for name, tc := range map[string]struct {
		from, seconds, stderr string
		disables, reloads     int
	}{
		"silent from the disable on":   {"disable", "3", "", 4, 1},
		"silent from the reload on":    {"daemon-reload", "3", "", 1, 4},
		"no answer from the disable":   {"disable", "99", "warning: systemd did not disable es-host-firewall.service; the rest is removed all the same\n" + noReload, 10, 10},
		"no answer from the reload on": {"daemon-reload", "99", noReload, 1, 10},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			env, state, ruleset, _ := confirmedHostFirewallFakes(t)
			if err := os.WriteFile(filepath.Join(state, "calls.log"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			stdout, stderr, code := runHostFirewall(t, append(append([]string{}, env...), "FAKE_SYSTEMCTL_SILENT_FROM="+tc.from, "FAKE_SYSTEMCTL_SILENT_SECONDS="+tc.seconds), "--rollback")
			if (code == 0) != (tc.stderr == "") || stderr != tc.stderr {
				t.Fatalf("rollback: exit %d\n%s\n%s\nwant the messages %q", code, stdout, stderr, tc.stderr)
			}
			calls := readCalls(t, state)
			if disables, reloads := strings.Count(calls, disable), strings.Count(calls, reload); disables != tc.disables || reloads != tc.reloads {
				t.Fatalf("got %d disables and %d reloads, want %d and %d:\n%s", disables, reloads, tc.disables, tc.reloads, calls)
			}
			for _, path := range []string{ruleset, filepath.Join(state, "loaded")} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("the rules must be removed, %s: stat err=%v", path, err)
				}
			}
		})
	}
}

// --confirm asks for the stop until systemd says that the rollback timer is gone. It
// promises the previous rules only while the timer runs.
func TestRemoteAlphaHostFirewallConfirmAsksUntilTheTimerIsGone(t *testing.T) {
	t.Parallel()
	const (
		refused = "error: could not stop the rollback timer; it will restore the previous rules. Nothing was installed\n"
		unknown = "error: systemd does not say whether the rollback timer is stopped, so the previous rules may come back or not. Nothing was installed; look at --status\n"
	)
	for name, tc := range map[string]struct{ env, timer, stderr string }{
		"silent from the stop on":           {"FAKE_SYSTEMCTL_SILENT_FROM_STOP=3", "active", ""},
		"silent after the stop":             {"FAKE_SYSTEMCTL_SILENT_AFTER_STOP=3", "active", ""},
		"the timer is just being restarted": {"", "inactive\n4711", ""},
		"a stop is under way already":       {"", "deactivating", ""},
		"the timer does not stop":           {"FAKE_SYSTEMCTL_STOP_FAIL=1", "active", refused},
		"no answer any more":                {"FAKE_SYSTEMCTL_SILENT_AFTER_STOP=99", "active", unknown},
		"no answer from the stop on":        {"FAKE_SYSTEMCTL_SILENT_FROM_STOP=99", "active", unknown},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			env, state, ruleset, _ := appliedHostFirewallFakes(t)
			writeFile(t, filepath.Join(state, "timer"), []byte(tc.timer+"\n"), 0o644)
			if stdout, _, code := runHostFirewall(t, env, "--status"); code != 3 || !strings.Contains(stdout, "rollback timer: PENDING") {
				t.Fatalf("status while pending: exit %d\n%s", code, stdout)
			}
			stdout, stderr, code := runHostFirewall(t, append(append([]string{}, env...), strings.Fields(tc.env)...), "--confirm")
			if stderr != tc.stderr || (code == 0) != (tc.stderr == "") || strings.Contains(stdout, "RESULT: confirmed") != (tc.stderr == "") {
				t.Fatalf("confirm: exit %d\n%s\n%s\nwant the error %q", code, stdout, stderr, tc.stderr)
			}
			if _, err := os.Stat(ruleset); os.IsNotExist(err) != (tc.stderr != "") {
				t.Fatalf("installed only when confirmed: stat err=%v", err)
			}
		})
	}
}

// --apply says when the old rules come back, also after a slow step: 180 seconds
// after the timer began, not after --apply has ended.
func TestRemoteAlphaHostFirewallApplyAnnouncesTheTimeOfTheRollback(t *testing.T) {
	t.Parallel()
	fakeBin, _ := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.0.0.30:50000\n")
	root := t.TempDir()
	env := hostFirewallBaseEnv(t, fakeBin,
		"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
		"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+t.TempDir(),
		"FAKE_SYSTEMCTL_RELOAD_LASTS=100",
	)
	started := time.Now().Truncate(time.Second)
	stdout, stderr, code := runHostFirewall(t, env, "--apply")
	ended := time.Now()
	announced := regexp.MustCompile(`(?m)^ROLLBACK at (.*?) unless confirmed\.`).FindStringSubmatch(stdout)
	// What the commands say that may fail, such as reset-failed, is not shown.
	if code != 0 || announced == nil || stderr != "" {
		t.Fatalf("apply: exit %d\n%s\n%s", code, stdout, stderr)
	}
	// Not every date command can add seconds.
	if announced[1] == "in 80 s" {
		return
	}
	if at, err := time.Parse(time.RFC3339, announced[1]); err != nil || at.Before(started.Add(80*time.Second)) || at.After(ended.Add(80*time.Second)) {
		t.Fatalf("the rollback comes 80 s after the end of --apply (%s to %s), not at %s: %v", started, ended, announced[1], err)
	}
}

// A systemd that does not answer for a moment changes nothing: --apply, --status and
// --confirm wait for its answer.
func TestRemoteAlphaHostFirewallWaitsForAnAnswerAboutTheTimer(t *testing.T) {
	t.Parallel()
	env, state, _, _ := appliedHostFirewallFakes(t, "FAKE_SYSTEMCTL_SILENT_FROM_ARMING=3")
	silent := func(seconds string) {
		writeFile(t, filepath.Join(state, "silent"), []byte(seconds+"\n"), 0o644)
	}
	silent("9")
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 3 || !strings.Contains(stdout, "rollback timer: PENDING") {
		t.Fatalf("status: exit %d\n%s", code, stdout)
	}
	silent("9")
	if stdout, stderr, code := runHostFirewall(t, env, "--confirm"); code != 0 || !strings.Contains(stdout, "RESULT: confirmed") {
		t.Fatalf("confirm: exit %d\n%s\n%s", code, stdout, stderr)
	}
}

// Without settings the rollback timer follows the clock of the host, and all runs
// share one lock.
func TestRemoteAlphaHostFirewallClockAndLockOfTheHost(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("/bin/bash", "-c", `set -euo pipefail
source "$1"
remote_alpha_host_firewall_defaults
echo "$REMOTE_ALPHA_HOST_FIREWALL_CLOCK $REMOTE_ALPHA_HOST_FIREWALL_LOCK"`,
		"bash", filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_host_firewall.sh"))
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	output, err := cmd.CombinedOutput()
	if want := "/proc/uptime /run/es-host-firewall.lock\n"; err != nil || string(output) != want {
		t.Fatalf("defaults: %v\n%s\nwant %s", err, output, want)
	}
}

// One --apply, --confirm or --rollback at a time.
func TestRemoteAlphaHostFirewallApplyConfirmAndRollbackRunOneAtATime(t *testing.T) {
	t.Parallel()
	env, state, _, _ := appliedHostFirewallFakes(t)
	set := map[string]string{}
	for _, entry := range env {
		k, v, _ := strings.Cut(entry, "=")
		set[k] = v
	}
	path := set["REMOTE_ALPHA_HOST_FIREWALL_LOCK"]
	// Another account that can open the file could hold the lock.
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the lock file must be for root alone: %v (err %v)", info, err)
	}
	lock, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("a run that has ended must not hold the lock: %v", err)
	}
	if err := os.WriteFile(filepath.Join(state, "calls.log"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"--apply", "--confirm", "--rollback"} {
		stdout, stderr, code := runHostFirewall(t, env, mode)
		if code != 1 || strings.Contains(stdout, "RESULT") || stderr != "error: another --apply, --confirm or --rollback has not ended, so nothing was changed; its process is shown by: sudo fuser -v "+path+"\n" {
			t.Fatalf("%s beside another run: exit %d\n%s\n%s", mode, code, stdout, stderr)
		}
		noFolder := append(append([]string{}, env...), "REMOTE_ALPHA_HOST_FIREWALL_LOCK=/nonexistent/lock")
		if _, stderr, code := runHostFirewall(t, noFolder, mode); code != 1 || !strings.HasSuffix(stderr, "error: cannot open /nonexistent/lock; nothing was changed\n") {
			t.Fatalf("%s without a lock file: exit %d: %s", mode, code, stderr)
		}
	}
	if calls := readCalls(t, state); calls != "" {
		t.Fatalf("a refused run must do nothing, got:\n%s", calls)
	}
	// --status only reads, so it needs no lock.
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 3 {
		t.Fatalf("status beside another run: exit %d\n%s", code, stdout)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	// A run holds the lock until it has ended, and no other run can share it.
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	asks, seen := t.TempDir(), filepath.Join(state, "lock-seen")
	writeExecutable(t, asks, "systemctl", fmt.Sprintf(`#!/bin/sh
%q -I -c 'import fcntl, sys
try:
    fcntl.flock(open(sys.argv[1]), fcntl.LOCK_SH | fcntl.LOCK_NB)
    print("free")
except BlockingIOError:
    print("held")' %q >>%q
exec %q "$@"
`, python, path, seen, filepath.Join(filepath.SplitList(set["PATH"])[0], "systemctl")))
	env = append(append([]string{}, env...), "PATH="+asks+string(filepath.ListSeparator)+set["PATH"])
	for _, mode := range []string{"--confirm", "--rollback", "--apply"} {
		// The stand-in for install makes no folder.
		if err := os.MkdirAll(set["REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR"], 0o700); err != nil {
			t.Fatal(err)
		}
		if stdout, stderr, code := runHostFirewall(t, env, mode); code != 0 {
			t.Fatalf("%s after the other run has ended: exit %d\n%s\n%s", mode, code, stdout, stderr)
		}
		if got := readIfExists(seen); strings.ReplaceAll(got, "held\n", "") != "" {
			t.Fatalf("%s must hold the lock for itself alone while it works, got:\n%s", mode, got)
		}
		if err := os.Remove(seen); err != nil {
			t.Fatal(err)
		}
	}
}

// --apply names a command that is missing, and fails before it changes anything.
func TestRemoteAlphaHostFirewallApplyNeedsItsCommands(t *testing.T) {
	t.Parallel()
	needed := []string{"nft", "ip", "ss", "systemctl", "systemd-run", "python3", "sha256sum", "install", "sshd", "sync", "sleep"}
	dirname, err := exec.LookPath("dirname")
	if err != nil {
		t.Fatal(err)
	}
	for _, missing := range needed {
		t.Run(missing, func(t *testing.T) {
			t.Parallel()
			bin, called := t.TempDir(), filepath.Join(t.TempDir(), "called")
			if err := os.Symlink(dirname, filepath.Join(bin, "dirname")); err != nil {
				t.Fatal(err)
			}
			writeExecutable(t, bin, "id", "#!/bin/sh\necho 0\n")
			for _, name := range needed {
				if name != missing {
					writeExecutable(t, bin, name, fmt.Sprintf("#!/bin/sh\necho %s >>%q\n", name, called))
				}
			}
			stdout, stderr, code := runHostFirewall(t, append(hostFirewallBaseEnv(t, ""), "PATH="+bin), "--apply")
			if want := "error: " + missing + " is required\n"; code != 1 || stderr != want || stdout != "" {
				t.Fatalf("apply without %s: exit %d\n%s\n%s\nwant %s", missing, code, stdout, stderr, want)
			}
			if _, err := os.Stat(called); !os.IsNotExist(err) {
				t.Fatalf("apply without %s has run %s", missing, readIfExists(called))
			}
		})
	}
}

// --apply reloads only an sshd that runs: another one reads the drop-in at its
// start. When sshd is just starting, --apply waits until it runs.
func TestRemoteAlphaHostFirewallApplyReloadsOnlyAnSSHDThatRuns(t *testing.T) {
	t.Parallel()
	for sshdState, want := range map[string]int{"active": 1, "reloading": 1, "activating": 1, "inactive": 0, "failed": 0} {
		t.Run(sshdState, func(t *testing.T) {
			t.Parallel()
			fakeBin, state := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.0.0.30:50000\n")
			root := t.TempDir()
			runDir := filepath.Join(root, "run")
			if err := os.Mkdir(runDir, 0o700); err != nil {
				t.Fatal(err)
			}
			hostFirewallRun(t, hostFirewallBaseEnv(t, fakeBin,
				"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
				"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+runDir,
				"FAKE_SYSTEMCTL_SSHD_STATE="+sshdState,
			), "--apply")
			if calls := readCalls(t, state); strings.Count(calls, "systemctl reload ssh.service\n") != want || strings.Contains(calls, "reloads nothing yet") {
				t.Fatalf("got the commands\n%s\nwant %d reloads of sshd", calls, want)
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
	assertContainsAll(t, "rollback script", rollbackScript, "-p '"+filepath.Join(runDir, "sshd-previous.conf")+"' '"+dropIn+"'", "' '"+marker+"'")

	// The timer fires: the previous drop-in is back and the marker is gone.
	rollbackCmd := exec.Command("/bin/sh", filepath.Join(runDir, "rollback.sh"))
	rollbackCmd.Dir = executionSubstrateRepoRoot
	if output, err := rollbackCmd.CombinedOutput(); err != nil {
		t.Fatalf("rollback.sh: %v\n%s", err, output)
	}
	writeFile(t, filepath.Join(state, "timer"), []byte("inactive\n"), 0o644)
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
	writeFile(t, filepath.Join(state, "timer"), []byte("inactive\n"), 0o644)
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
	if _, err := os.Stat("/proc/sys/net/bridge/bridge-nf-call-iptables"); err == nil {
		for _, key := range []string{"bridge-nf-call-iptables", "bridge-nf-call-ip6tables", "bridge-nf-call-arptables"} {
			l.run("ip", "netns", "exec", box, "sysctl", "-qw", "net.bridge."+key+"=0")
		}
	}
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

func TestRemoteAlphaHostFirewallRealKernelApplyConfirmRollback(t *testing.T) {
	// Not parallel: the lab calls t.Setenv and uses the same fixed namespace names.
	l := newHostFirewallLab(t)
	l.startLabServers()
	box := l.ns("box")

	// Real nft, ss and ip in the box namespace; fake systemctl and
	// systemd-run that keep state in files, so no host unit is touched.
	fakeBin := t.TempDir()
	state := t.TempDir()
	root := t.TempDir()
	unitPath := filepath.Join(root, "es-host-firewall.service")
	writeExecutable(t, fakeBin, "sshd", hostFirewallFakeSSHD)
	writeExecutable(t, fakeBin, "systemd-run", fmt.Sprintf(`#!/bin/bash
cmd=()
for arg in "$@"; do case "$arg" in --*) ;; *) cmd+=("$arg") ;; esac; done
printf '%%q ' "${cmd[@]}" >%q/rollback-command
echo active >%q/timer
`, state, state))
	writeExecutable(t, fakeBin, "systemctl", fmt.Sprintf(`#!/bin/bash
state=%[1]q
case "$1" in
  show) if [[ "$*" == *es-host-firewall-rollback.service ]]; then cat "$state/timer" 2>/dev/null || echo inactive; else echo active; fi ;;
  stop) echo inactive >"$state/timer" ;;
  is-enabled) [[ "$*" == *es-host-firewall.service* && -f "$state/enabled" ]] ;;
  enable) touch "$state/enabled" ;;
  disable) rm -f "$state/enabled" ;;
  restart)
    nft -f "$(sed -n 's/^ExecStart=[^ ]* -f //p' %[2]q)" || exit 1
    while IFS= read -r post; do $post || exit 1; done < <(sed -n 's/^ExecStartPost=//p' %[2]q) ;;
  *) exit 0 ;;
esac
`, state, unitPath))
	env := hostFirewallBaseEnv(t, fakeBin,
		"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
		"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+filepath.Join(root, "run"),
		"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+unitPath,
	)
	var clock string
	for _, entry := range env {
		if k, v, _ := strings.Cut(entry, "="); k == "REMOTE_ALPHA_HOST_FIREWALL_CLOCK" {
			clock = v
		}
	}
	inBox := func(env []string, args ...string) (string, string, int) {
		t.Helper()
		cmd := exec.Command("ip", append([]string{"netns", "exec", box, "/bin/bash", remoteAlphaHostFirewallScript()}, args...)...)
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
	writeFile(t, clock, []byte("1180.00 5000.00\n"), 0o644)
	l.run("ip", "netns", "exec", box, "/bin/bash", "-c", rollbackCommand)
	writeFile(t, filepath.Join(state, "timer"), []byte("inactive\n"), 0o644)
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
	if code != 0 || !strings.Contains(stdout, "RESULT: installed and unchanged") || !strings.Contains(stdout, "lan_to_host") ||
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

	// A crash that left both installed files empty, then a boot (RT07-1):
	// nothing is loaded, --status says so, and the unit's own lines fail
	// although `nft -f` of the empty file succeeds.
	rulesetPath := filepath.Join(root, "state", "es-host-firewall.nft")
	listingPath := filepath.Join(root, "state", "es-host-firewall.listing")
	savedRuleset, savedListing := mustRead(t, rulesetPath), mustRead(t, listingPath)
	writeFile(t, rulesetPath, nil, 0o644)
	writeFile(t, listingPath, nil, 0o644)
	l.run("ip", "netns", "exec", box, "nft", "delete", "table", "inet", "es_host_firewall")
	l.run("ip", "netns", "exec", box, "nft", "delete", "table", "bridge", "es_host_firewall")
	stdout, _, code = inBox(env, "--status")
	if code != 1 || !strings.Contains(stdout, "loaded tables: MISSING (table inet es_host_firewall, table bridge es_host_firewall not loaded)") ||
		!strings.Contains(stdout, "installed ruleset: EMPTY (") || strings.Contains(stdout, "loaded tables: match") {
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
		"It owns only the nftables tables `inet es_host_firewall` and `bridge es_host_firewall`",
		"a transient rollback service with its records under `/var/lib/es-host-firewall`, and the lock `/run/es-host-firewall.lock`. It never touches Docker's, ufw's or other rules, other sshd files, Vault, Nomad or ES, and reads no secrets.",
		"an identity snat ahead of Docker's masquerade rule",
		"It is the ruleset's only address rewrite.",
		"`/etc/execution-substrate/host-firewall/settings.env`",
		"`--apply` arms an automatic rollback that only `--confirm` from an SSH connection opened after `--apply` cancels.",
	)

	section := compactDocSection(t, mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"), "## Remote Alpha Host Firewall", "## Python In The Scripts")
	assertContainsAll(t, "host firewall docs section", section,
		"`execution-substrate.remote-alpha.host-firewall.v1`",
		"`testdata/remote_alpha_host_firewall/ruleset.golden.nft`",
		"input, default drop, at priority `filter - 10`",
		"from container interfaces (`CONTAINER_INTERFACES`, default `docker0 br-* nomad`): only `VAULT_ADDRESS:VAULT_PORT` (default `172.17.0.1:8200`)",
		"no new connection into a container is forwarded, published ports (Docker DNAT) included",
		"containers cannot reach each other at layer 2, whatever the `br_netfilter` state: no frame passes from one bridge port to another (IPv4 whatever its addresses, IPv6, VLAN-tagged frames, ARP)",
		"`--apply` refuses while a bridge exists that is not a container interface",
		"which loads the installed ruleset at boot and then fails unless both tables exist (`nft -f` succeeds on an empty file and loads nothing)",
		"is written to a temporary file, flushed to disk, renamed into place, and its directory flushed, so a crash or power cut leaves the old file or the new one, never an empty one.",
		"whether both tables are loaded at all (an empty installed ruleset or listing counts as not installed)",
		"Exit 0 only when both tables are loaded, the installed ruleset is not empty and is unchanged, and both host checks pass",
		"whether every bridge is still a container interface and no container interface has a global or unique-local IPv6 address (so a bridge or an IPv6 network added after `--apply` shows up here, not only at the next `--apply`)",
		"a bridge created after `--apply` that is not a container interface (for example a libvirt bridge) loses every frame between its ports",
		"the Vault address is on a container interface, every bridge is a container interface",
		"no container interface has a global or unique-local IPv6 address",
		"The new connection must come from an address inside `SSH_SOURCES` and not from loopback",
		"a transient `es-host-firewall-rollback` service and the records of an apply that awaits `--confirm`, under `/var/lib/es-host-firewall`. They are on disk so that an apply cut short by a reboot (which also ends the timer) stays visible",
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
		"A rollback that has not finished leaves the marker too",
		"`/run/es-host-firewall.lock`, which only root can open: one `--apply`, `--confirm` or `--rollback` runs at a time, and a second one refuses",
		"The rollback timer is the service `es-host-firewall-rollback`, which waits until a fixed time and then rolls back. It is no timer of systemd, because systemd counts the time of one set with `--on-active` from zero again when it reloads.",
		"A restart of the service, as after an update of a library, does not begin the time again, and systemd starts it again when it was killed or has failed. `systemctl isolate` leaves it alone, also with emergency mode. `systemctl stop` of it and a reboot end it without a rollback.",
		"When the time of the rollback comes before `--apply` has ended, `--apply` restores the state from before.",
		"While systemd re-executes itself, it answers nobody: so all modes ask up to ten times, and without an answer `--apply` restores the state from before, and `--confirm` installs nothing.",
		"When the rollback cannot restore the rules or the drop-in, or sshd does not reload, it does the rest, and systemd runs it again after 5 seconds, until all of it has worked. Until then `--status` says so, and `--confirm` refuses. `--rollback` ends it too",
		"When sshd does not reload, `--rollback` fails and can be run again",
		"When the rollback has already begun, it lets the rollback finish and installs nothing.",
		"`REMOTE_ALPHA_HOST_FIREWALL_CONFIRM_WITHOUT_NEW_SSH=1`",
		"Vault must see the box's own connections from `VAULT_ADDRESS`",
		"it opens a TCP connection to `VAULT_ADDRESS:VAULT_PORT`, sends nothing, and reads the accepted side of that connection from `/proc/net/tcp`",
		"`sudo bash scripts/remote_alpha_host_firewall.sh --rollback`",
		"the source check reports `REWRITTEN` to the LAN address without the firewall and `kept` with it",
		"Non-claims: not egress lanes",
	)
}
