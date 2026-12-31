package scripts_test

// Tests for the host firewall's look at its unit file, its drop-ins and the
// folders where systemd finds them. The rule itself has its own tests.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const hostFirewallUnitFilesPass, hostFirewallUnitFilesFail = "the files that systemd reads for the firewall: pass\n", "the files that systemd reads for the firewall: FAIL\n  "

// hostFirewallLooseUnitFile is what the look says of a unit file that another
// account can write.
const hostFirewallLooseUnitFile = " belongs to another account than root, or can be written by others, and systemd runs what it says as root; "

func hostFirewallInstallRefusal(path string) string {
	return serviceInstallRefusal("es-host-firewall.service", path, "Alias = x.service") + "\n"
}

// hostFirewallLooseUnitFolders are folders that another account can write to,
// and what the look says of each: some below the folder where systemd looks for
// units besides that of the unit file, and this folder itself.
var hostFirewallLooseUnitFolders = []struct{ folder, says string }{
	{"es-host-firewall.service.d", " is a link, belongs to another account than root, or can be written by others, and systemd runs what the files in it say as root; "},
	{"es-host-firewall.service.wants", " belongs to another account than root, or can be written by others, and systemd looks there for what es-host-firewall.service runs; "},
	{"es-host-firewall-rollback.service.d", " is a link, belongs to another account than root, or can be written by others, and systemd runs what the files in it say as root; "},
	{"es-host-firewall-rollback.timer.requires", " belongs to another account than root, or can be written by others, and systemd looks there for what es-host-firewall-rollback.timer runs; "},
	{".", " belongs to another account than root, or can be written by others, and systemd looks there for what es-host-firewall.service runs; "},
}

func makeLooseFolder(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o775); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteAlphaHostFirewallPlanAndApplyLookAtTheUnitFiles(t *testing.T) {
	t.Parallel()
	start := func(t *testing.T) (env []string, state, more string) {
		fakeBin, state := hostFirewallFakes(t, "0 0 10.0.0.10:22 10.0.0.30:50000\n")
		root := t.TempDir()
		for _, dir := range []string{"systemd", "state", "run", "more"} {
			if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		more = filepath.Join(root, "more")
		unitPath := filepath.Join(root, "systemd", "es-host-firewall.service")
		return hostFirewallBaseEnv(t, fakeBin,
			"REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR="+filepath.Join(root, "state"),
			"REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR="+filepath.Join(root, "run"),
			"REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH="+unitPath,
			"FAKE_UNIT_PATH="+unitPath,
			"FAKE_UNIT_FOLDER="+more,
		), state, more
	}
	for _, tc := range hostFirewallLooseUnitFolders {
		t.Run(tc.folder, func(t *testing.T) {
			t.Parallel()
			env, state, more := start(t)
			loose := filepath.Join(more, tc.folder)
			makeLooseFolder(t, loose)
			for _, mode := range []string{"--plan", "--apply"} {
				if stdout, _, code := runHostFirewall(t, env, mode); code != 1 || !strings.Contains(stdout, hostFirewallUnitFilesFail+loose+tc.says) {
					t.Fatalf("%s: exit %d\n%s", mode, code, stdout)
				}
			}
			assertContainsNone(t, "calls", readCalls(t, state), "nft -f", "systemd-run", "systemctl reload")
		})
	}
	// Once the unit is enabled, systemd would take files for its other name too.
	t.Run("another name once it is enabled", func(t *testing.T) {
		t.Parallel()
		env, state, more := start(t)
		settings, blank := filepath.Join(more, "es-host-firewall.service.d", "50.conf"), filepath.Join(more, "a b", "50.conf")
		for _, path := range []string{settings, blank} {
			writeFile(t, path, []byte("[Install]\n# Alias=x.service\n"), 0o644)
		}
		// systemd still shows a file that is gone.
		env = append(env, `FAKE_UNIT_DROPINS=/nonexistent/50.conf "`+blank+`" `)
		if stdout, stderr, code := runHostFirewall(t, env, "--plan"); code != 0 || !strings.Contains(stdout, hostFirewallUnitFilesPass) {
			t.Fatalf("plan: exit %d\n%s\n%s", code, stdout, stderr)
		}
		for _, path := range []string{settings, blank} {
			writeFile(t, path, []byte("[Install]\nWantedBy=a.target\n Alias = x.service\n"), 0o644)
			for _, mode := range []string{"--plan", "--apply"} {
				if stdout, _, code := runHostFirewall(t, env, mode); code != 1 || !strings.Contains(stdout, hostFirewallUnitFilesFail+hostFirewallInstallRefusal(path)) {
					t.Fatalf("%s: exit %d\n%s", mode, code, stdout)
				}
			}
			writeFile(t, path, []byte("[Install]\n"), 0o644)
		}
		assertContainsNone(t, "calls", readCalls(t, state), "nft -f", "systemd-run", "systemctl reload")
		// Nothing enables the rollback timer.
		writeFile(t, filepath.Join(more, "es-host-firewall-rollback.timer.d", "50.conf"), []byte("[Install]\nAlias = x.timer\n"), 0o644)
		if stdout, stderr, code := runHostFirewall(t, env, "--plan"); code != 0 || !strings.Contains(stdout, hostFirewallUnitFilesPass) {
			t.Fatalf("plan: exit %d\n%s\n%s", code, stdout, stderr)
		}
	})
	// The confirm would replace the link, but what it had systemctl enable
	// before would stay enabled.
	t.Run("a link for the unit file to another unit", func(t *testing.T) {
		t.Parallel()
		env, state, more := start(t)
		unitPath := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH")
		if err := os.Symlink(filepath.Join(more, "x.service"), unitPath); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"--plan", "--apply"} {
			if stdout, _, code := runHostFirewall(t, env, mode); code != 1 || !strings.Contains(stdout, hostFirewallUnitFilesFail+serviceLinkRefusal("es-host-firewall.service", unitPath)+"\n") {
				t.Fatalf("%s: exit %d\n%s", mode, code, stdout)
			}
		}
		assertContainsNone(t, "calls", readCalls(t, state), "nft -f", "systemd-run", "systemctl reload")
	})
	// A confirm that fails puts the old unit file back.
	t.Run("a unit file that others can write", func(t *testing.T) {
		t.Parallel()
		env, state, _ := start(t)
		unitPath := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH")
		writeFile(t, unitPath, []byte("[Service]\n"), 0o644)
		if err := os.Chmod(unitPath, 0o666); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"--plan", "--apply"} {
			if stdout, _, code := runHostFirewall(t, env, mode); code != 1 || !strings.Contains(stdout, hostFirewallUnitFilesFail+unitPath+hostFirewallLooseUnitFile) {
				t.Fatalf("%s: exit %d\n%s", mode, code, stdout)
			}
		}
		assertContainsNone(t, "calls", readCalls(t, state), "nft -f", "systemd-run", "systemctl reload")
	})
}

func TestRemoteAlphaHostFirewallStopsWhenSystemdDoesNotTellTheUnitFiles(t *testing.T) {
	t.Parallel()
	env, state, _, _ := appliedHostFirewallFakes(t)
	for words, unit := range map[string]string{
		"es-host-firewall.service -p Names":        "es-host-firewall.service",
		"es-host-firewall-rollback.timer -p Names": "es-host-firewall-rollback.timer",
		"-p UnitPath": "es-host-firewall.service",
	} {
		_, stderr, code := runHostFirewall(t, hostFirewallEnvWith(env, "FAKE_SYSTEMCTL_SHOW_FAIL="+words), "--confirm")
		if code != 1 || !strings.HasPrefix(stderr, "  cannot ask systemd for the files of "+unit+"\n") {
			t.Fatalf("confirm without an answer to %q: exit %d\n%s", words, code, stderr)
		}
	}
	assertContainsNone(t, "calls", readCalls(t, state), "systemctl stop", "systemctl daemon-reload", "systemctl enable", "systemctl restart")
}

func TestRemoteAlphaHostFirewallConfirmLooksAtTheUnitFiles(t *testing.T) {
	t.Parallel()
	loosened := func(t *testing.T, env []string) (more []string, folder string) {
		folder = filepath.Join(t.TempDir(), "more")
		if err := os.Mkdir(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		return hostFirewallEnvWith(env, "FAKE_UNIT_FOLDER="+folder), folder
	}
	nothingInstalled := func(t *testing.T, env []string, paths ...string) {
		t.Helper()
		for _, path := range append(paths, hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH")) {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("%s is there (%v)", path, err)
			}
		}
	}
	for _, tc := range hostFirewallLooseUnitFolders {
		t.Run("before the install, "+tc.folder, func(t *testing.T) {
			t.Parallel()
			env, state, ruleset, listing := appliedHostFirewallFakes(t)
			env, more := loosened(t, env)
			loose := filepath.Join(more, tc.folder)
			makeLooseFolder(t, loose)
			_, stderr, code := runHostFirewall(t, env, "--confirm")
			if code != 1 || !strings.HasPrefix(stderr, "  "+loose+tc.says) || !strings.HasSuffix(stderr, "the files that systemd reads for the firewall are not in order; nothing was installed, and the rollback timer goes on\n") {
				t.Fatalf("confirm: exit %d\n%s", code, stderr)
			}
			nothingInstalled(t, env, ruleset, listing)
			assertContainsNone(t, "calls", readCalls(t, state), "systemctl stop", "systemctl daemon-reload", "systemctl enable", "systemctl restart")
		})
	}
	// A confirm that fails puts the old unit file back.
	t.Run("before the install, a unit file that others can write", func(t *testing.T) {
		t.Parallel()
		env, state, _, _ := appliedHostFirewallFakes(t)
		unitPath := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH")
		writeFile(t, unitPath, []byte("[Service]\n"), 0o644)
		if err := os.Chmod(unitPath, 0o666); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := runHostFirewall(t, env, "--confirm")
		if code != 1 || !strings.HasPrefix(stderr, "  "+unitPath+hostFirewallLooseUnitFile) || mustRead(t, unitPath) != "[Service]\n" {
			t.Fatalf("confirm: exit %d\n%s", code, stderr)
		}
		assertContainsNone(t, "calls", readCalls(t, state), "systemctl stop", "systemctl daemon-reload", "systemctl enable", "systemctl restart")
	})
	// systemd knows only after a reload what changed on disk since the last one.
	for name, tc := range map[string]struct {
		command string
		says    func(folder, unitPath string) string
	}{
		"a loose folder": {"chmod 775 '%[1]s'", func(folder, _ string) string { return folder + hostFirewallLooseUnitFolders[0].says }},
		"another name":   {"printf '[Install]\\nAlias = x.service\\n' >'%[1]s/50.conf'", func(folder, _ string) string { return hostFirewallInstallRefusal(folder + "/50.conf") }},
		// systemd also reloads when the confirm has removed the file again.
		"another name in the new unit file": {"[[ ! -e '%[2]s' ]] || printf '[Install]\\nAlias = x.service\\n' >>'%[2]s'", func(_, unitPath string) string { return hostFirewallInstallRefusal(unitPath) }},
	} {
		t.Run("after the reload, "+name, func(t *testing.T) {
			t.Parallel()
			env, state, ruleset, listing := appliedHostFirewallFakes(t)
			env, more := loosened(t, env)
			folder := filepath.Join(more, "es-host-firewall.service.d")
			unitPath := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH")
			env = append(env, "FAKE_AT_RELOAD="+fmt.Sprintf("mkdir -p '%[1]s'; : '%[2]s'; "+tc.command, folder, unitPath))
			_, stderr, code := runHostFirewall(t, env, "--confirm")
			if code != 1 || !strings.HasPrefix(stderr, "  "+tc.says(folder, unitPath)) || !strings.HasSuffix(stderr, "install failed; restoring the previous files and the state from before --apply\n") {
				t.Fatalf("confirm: exit %d\n%s", code, stderr)
			}
			nothingInstalled(t, env, ruleset, listing)
			assertContainsNone(t, "calls", readCalls(t, state), "systemctl enable", "systemctl restart")
		})
	}
}

// A confirm that fails after it has enabled the unit leaves the unit file as it
// was, and the unit enabled only when it was enabled before.
func TestRemoteAlphaHostFirewallFailedConfirmLeavesTheUnitAsItWas(t *testing.T) {
	t.Parallel()
	const old = "[Service]\nExecStart=/old\n"
	for _, failure := range []string{"FAKE_SYSTEMCTL_RESTART_FAIL=1", "FAKE_SYSTEMCTL_RESTART_DRIFT=1"} {
		for name, before := range map[string]struct{ file, enabled bool }{
			"no unit":             {},
			"a unit":              {file: true},
			"a unit, and enabled": {file: true, enabled: true},
		} {
			t.Run(name+", "+failure, func(t *testing.T) {
				t.Parallel()
				env, state, _, _ := appliedHostFirewallFakes(t)
				unitPath, enabled := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH"), filepath.Join(state, "enabled")
				if before.file {
					writeFile(t, unitPath, []byte(old), 0o644)
				}
				if before.enabled {
					writeFile(t, enabled, nil, 0o644)
				}
				_, stderr, code := runHostFirewall(t, hostFirewallEnvWith(env, failure), "--confirm")
				if code != 1 || !strings.HasSuffix(stderr, "install failed; restoring the previous files and the state from before --apply\n") {
					t.Fatalf("confirm: exit %d\n%s", code, stderr)
				}
				assertContainsAll(t, "calls", readCalls(t, state), "systemctl enable", "systemctl restart")
				if _, err := os.Lstat(unitPath); (err == nil) != before.file || before.file && mustRead(t, unitPath) != old {
					t.Errorf("the unit file is not as it was (%v)", err)
				}
				if _, err := os.Lstat(enabled); (err == nil) != before.enabled {
					t.Errorf("enabled is %t, and was %t", err == nil, before.enabled)
				}
			})
		}
	}
}

func TestRemoteAlphaHostFirewallStatusLooksAtTheUnitFiles(t *testing.T) {
	t.Parallel()
	env, _, _, _ := confirmedHostFirewallFakes(t)
	if stdout := hostFirewallRun(t, env, "--status"); !strings.Contains(stdout, hostFirewallUnitFilesPass) {
		t.Fatalf("status says\n%s", stdout)
	}
	more := filepath.Join(t.TempDir(), "more")
	env = hostFirewallEnvWith(env, "FAKE_UNIT_FOLDER="+more)
	const failed = "RESULT: not installed, changed, or a host check failed"
	for _, tc := range hostFirewallLooseUnitFolders {
		loose := filepath.Join(more, tc.folder)
		makeLooseFolder(t, loose)
		if stdout, _, code := runHostFirewall(t, env, "--status"); code != 1 || !strings.Contains(stdout, hostFirewallUnitFilesFail+loose+tc.says) || !strings.Contains(stdout, failed) {
			t.Fatalf("status with a loose %s: exit %d\n%s", tc.folder, code, stdout)
		}
		if err := os.Remove(loose); err != nil {
			t.Fatal(err)
		}
	}
	unitPath := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH")
	if err := os.Chmod(unitPath, 0o664); err != nil {
		t.Fatal(err)
	}
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 1 || !strings.Contains(stdout, hostFirewallUnitFilesFail+unitPath+hostFirewallLooseUnitFile) {
		t.Fatalf("status with a loose unit file: exit %d\n%s", code, stdout)
	}
}
