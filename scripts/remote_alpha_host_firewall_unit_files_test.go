package scripts_test

// Tests for the host firewall's look at its unit file, its drop-ins and the
// folders where systemd finds them. The rule itself has its own tests.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
			// Nothing was enabled, and systemctl disable would also do what the
			// refused line says.
			assertContainsNone(t, "calls", readCalls(t, state), "systemctl enable", "systemctl restart", "systemctl disable")
		})
	}
}

// A confirm that fails after it has enabled the unit leaves the unit file as it
// was, and the unit enabled only when it was enabled before.
func TestRemoteAlphaHostFirewallFailedConfirmLeavesTheUnitAsItWas(t *testing.T) {
	t.Parallel()
	const old = "[Service]\nExecStart=/old\n"
	for _, failure := range []string{"FAKE_SYSTEMCTL_RESTART_FAIL=1", "FAKE_SYSTEMCTL_RESTART_DRIFT=1"} {
		for name, before := range map[string]struct{ file, enabled, static bool }{
			"no unit":                  {},
			"a unit without [Install]": {file: true, static: true},
			"a unit":                   {file: true},
			"a unit, and enabled":      {file: true, enabled: true},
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
				if before.static {
					env = append(env, "FAKE_SYSTEMCTL_UNIT_STATIC=1")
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

// Of a confirm that fails, each step that puts something back runs, also after
// one that failed, and the one that failed is named. The rules that let people
// in come first.
func TestRemoteAlphaHostFirewallFailedConfirmGoesOnAfterAStepThatFails(t *testing.T) {
	t.Parallel()
	const old, unit = "[Service]\nExecStart=/old\n", "es-host-firewall.service"
	// A program of this name fails for these paths, and is the real one otherwise.
	failing := func(t *testing.T, env []string, name, paths string) []string {
		t.Helper()
		bin := t.TempDir()
		program, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		writeExecutable(t, bin, name, "#!/bin/sh\nfor last; do :; done\ncase \"$last\" in "+paths+") exit 1 ;; esac\nexec "+program+" \"$@\"\n")
		return hostFirewallEnvWith(env, "PATH="+bin+":"+hostFirewallEnvValue(t, env, "PATH"))
	}
	for name, tc := range map[string]struct {
		breaks                                 func(t *testing.T, env []string, ruleset, listing string) []string
		says                                   func(ruleset, listing string) []string
		nothingBefore, filesStay, rulesStay    bool
		unitStaysEnabled, unitIsNeverActivated bool
	}{
		"two files cannot be put back": {
			breaks: func(t *testing.T, env []string, ruleset, listing string) []string {
				return failing(t, env, "cp", ruleset+"|"+listing)
			},
			says: func(ruleset, listing string) []string {
				return []string{"error: could not put " + ruleset + " back; copy it from ", "error: could not put " + listing + " back; copy it from "}
			},
			filesStay: true,
		},
		"two files that were not there cannot be removed": {
			breaks: func(t *testing.T, env []string, ruleset, listing string) []string {
				return failing(t, env, "rm", ruleset+"|"+listing)
			},
			says: func(ruleset, listing string) []string {
				return []string{"error: could not remove " + ruleset + ", which was not there before; remove it", "error: could not remove " + listing + ", which was not there before; remove it"}
			},
			nothingBefore: true, filesStay: true,
		},
		"the rules cannot be loaded": {
			breaks: func(_ *testing.T, env []string, _, _ string) []string { return append(env, "FAKE_NFT_ROLLBACK_FAIL=1") },
			says: func(_, _ string) []string {
				return []string{"error: could not restore the state from before --apply; run --rollback, then --apply again"}
			},
			rulesStay: true,
		},
		"the unit cannot be disabled": {
			breaks: func(_ *testing.T, env []string, _, _ string) []string {
				return append(env, "FAKE_SYSTEMCTL_FAIL=disable --quiet "+unit)
			},
			says: func(_, _ string) []string {
				return []string{"error: could not disable " + unit + ", which was not enabled before; run systemctl disable " + unit}
			},
			unitStaysEnabled: true,
		},
		"systemd does not reload": {
			breaks: func(_ *testing.T, env []string, _, _ string) []string {
				return append(env, "FAKE_SYSTEMCTL_FAIL=daemon-reload")
			},
			says: func(_, _ string) []string {
				return []string{"error: systemd did not reload; run systemctl daemon-reload"}
			},
			unitIsNeverActivated: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env, state, ruleset, listing := appliedHostFirewallFakes(t)
			unitPath, runDir := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH"), hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR")
			if !tc.nothingBefore {
				for _, path := range []string{ruleset, listing, unitPath} {
					writeFile(t, path, []byte(old), 0o644)
				}
			}
			temp := t.TempDir()
			// The listing is the last file of the install. Its folder fails to reach
			// the disk, so that all steps before have to be undone.
			_, stderr, code := runHostFirewall(t, tc.breaks(t, append(env, "TMPDIR="+temp, "FAKE_SYNC_FAIL_AFTER="+listing), ruleset, listing), "--confirm")
			if code != 1 || !strings.Contains(stderr, "install failed; restoring the previous files and the state from before --apply\n") {
				t.Fatalf("confirm: exit %d\n%s", code, stderr)
			}
			says := tc.says(ruleset, listing)
			assertContainsAll(t, "stderr", stderr, says...)
			if n := strings.Count(stderr, "error: "); n != len(says) {
				t.Errorf("%d errors, want %d:\n%s", n, len(says), stderr)
			}
			for path, stays := range map[string]bool{ruleset: tc.filesStay, listing: tc.filesStay, unitPath: false} {
				got, err := os.ReadFile(path)
				if back := tc.nothingBefore && os.IsNotExist(err) || !tc.nothingBefore && string(got) == old; back == stays {
					t.Errorf("%s: back as it was: %t (%v)\n%s", path, back, err, got)
				}
			}
			// The copy that a message names is there, and no copy stays otherwise.
			// The path comes from the message, since mktemp may go by more than TMPDIR.
			if tc.filesStay && !tc.nothingBefore {
				for _, path := range []string{ruleset, listing} {
					_, rest, _ := strings.Cut(stderr, "error: could not put "+path+" back; copy it from ")
					copied, _, _ := strings.Cut(rest, "\n")
					if got := mustRead(t, copied); got != old {
						t.Errorf("%s holds\n%s", copied, got)
					}
					if folder := filepath.Dir(copied); filepath.Base(folder) == "previous" {
						t.Cleanup(func() { os.RemoveAll(filepath.Dir(folder)) })
					}
				}
			} else if left, err := os.ReadDir(temp); err != nil || len(left) != 0 {
				t.Errorf("left behind: %v (%v)", left, err)
			}
			if _, err := os.Lstat(filepath.Join(state, "loaded")); (err == nil) != tc.rulesStay {
				t.Errorf("the applied rules are loaded: %t", err == nil)
			}
			if _, err := os.Lstat(hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN")); !os.IsNotExist(err) {
				t.Errorf("sshd's settings are not back (%v)", err)
			}
			// --status and the next --plan go by this marker.
			if _, err := os.Lstat(filepath.Join(runDir, "unconfirmed")); (err == nil) != tc.rulesStay {
				t.Errorf("marked as unconfirmed: %t", err == nil)
			}
			if _, err := os.Lstat(filepath.Join(state, "enabled")); (err == nil) != tc.unitStaysEnabled {
				t.Errorf("the unit is enabled: %t", err == nil)
			}
			calls := readCalls(t, state)
			if tc.unitIsNeverActivated {
				assertContainsNone(t, "calls", calls, "systemctl enable", "systemctl disable")
				return
			}
			rules, disabled := strings.Index(calls, "nft -f "+filepath.Join(runDir, "rollback.nft")), strings.Index(calls, "systemctl disable")
			if rules < 0 || disabled < rules {
				t.Errorf("the rules come back at %d, and the unit is disabled at %d:\n%s", rules, disabled, calls)
			}
		})
	}
}

// Without copies of the installed files nothing can be undone, so the confirm
// makes them while the rollback timer still runs, and leaves it running when
// it cannot.
func TestRemoteAlphaHostFirewallConfirmCopiesTheInstalledFilesBeforeTheTimerStops(t *testing.T) {
	t.Parallel()
	env, state, ruleset, listing := appliedHostFirewallFakes(t)
	unitPath := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH")
	for _, path := range []string{ruleset, listing, unitPath} {
		writeFile(t, path, []byte("old\n"), 0o644)
		bin := t.TempDir()
		writeExecutable(t, bin, "cp", "#!/bin/sh\n[ \"$2\" != \""+path+"\" ] || { echo 'cp: No space left on device' >&2; exit 1; }\nexec /bin/cp \"$@\"\n")
		_, stderr, code := runHostFirewall(t, hostFirewallEnvWith(env, "PATH="+bin+":"+hostFirewallEnvValue(t, env, "PATH")), "--confirm")
		if code != 1 || !strings.Contains(stderr, "could not copy the installed files; free space in ") || !strings.Contains(stderr, "Nothing was installed, and the rollback timer goes on") {
			t.Fatalf("confirm without a copy of %s: exit %d\n%s", path, code, stderr)
		}
		assertContainsNone(t, "calls", readCalls(t, state), "systemctl stop", "systemctl enable", "systemctl daemon-reload")
		if timer := mustRead(t, filepath.Join(state, "timer")); timer != "waiting\n" {
			t.Fatalf("the rollback timer is %q", timer)
		}
	}
	for _, path := range []string{ruleset, listing, unitPath} {
		if got := mustRead(t, path); got != "old\n" {
			t.Fatalf("%s holds\n%s", path, got)
		}
	}
	// With space again the same confirm goes through.
	if stdout, stderr, code := runHostFirewall(t, env, "--confirm"); code != 0 || !strings.Contains(stdout, "RESULT: confirmed") {
		t.Fatalf("confirm: exit %d\n%s\n%s", code, stdout, stderr)
	}
}

// While one run changes something, a second one that would change something too
// says so and does nothing, and the first one ends as if it were alone. The
// modes that only read still answer.
func TestRemoteAlphaHostFirewallOneRunAtATimeChangesSomething(t *testing.T) {
	t.Parallel()
	env, state, ruleset, listing := appliedHostFirewallFakes(t)
	lock := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR") + ".lock"
	asked, goOn := filepath.Join(state, "asked"), filepath.Join(state, "go-on")
	type result struct {
		stdout, stderr string
		code           int
	}
	first := make(chan result, 1)
	go func() {
		stdout, stderr, code := runHostFirewall(t, hostFirewallEnvWith(env, fmt.Sprintf(
			"FAKE_AT_ENABLED=[[ -e '%[1]s' ]] || { touch '%[1]s'; for i in {1..1200}; do [[ ! -e '%[2]s' ]] || break; sleep 0.05; done; }", asked, goOn)), "--confirm")
		first <- result{stdout, stderr, code}
	}()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Lstat(asked); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("the first confirm does not ask whether the unit is enabled")
		}
	}
	before := readCalls(t, state)
	for _, mode := range []string{"--apply", "--confirm", "--rollback"} {
		stdout, stderr, code := runHostFirewall(t, env, mode)
		if code != 1 || stdout != "" || stderr != "error: another run holds "+lock+"; wait until it ends, then run --status. This one changed nothing\n" {
			t.Errorf("%s next to a confirm: exit %d\n%s\n%s", mode, code, stdout, stderr)
		}
	}
	if after := readCalls(t, state); after != before {
		t.Errorf("the runs that were refused called\n%s", strings.TrimPrefix(after, before))
	}
	if stdout, stderr, _ := runHostFirewall(t, env, "--status"); !strings.Contains(stdout, "RESULT: ") {
		t.Errorf("status next to a confirm:\n%s\n%s", stdout, stderr)
	}
	writeFile(t, goOn, nil, 0o644)
	if got := <-first; got.code != 0 || !strings.Contains(got.stdout, "RESULT: confirmed") {
		t.Errorf("the first confirm: exit %d\n%s\n%s", got.code, got.stdout, got.stderr)
	}
	for _, path := range []string{ruleset, listing, hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH"), filepath.Join(state, "enabled"), filepath.Join(state, "loaded")} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("confirmed, and then gone: %v", err)
		}
	}
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 0 {
		t.Errorf("status: exit %d\n%s", code, stdout)
	}
	// The lock went with the first run, and nobody else can open its file.
	if stdout, stderr, code := runHostFirewall(t, env, "--rollback"); code != 0 {
		t.Errorf("rollback: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if info, err := os.Lstat(lock); err != nil || info.Mode() != 0o600 || info.Size() != 0 {
		t.Errorf("%s: %v (%v)", lock, info, err)
	}
}

// A lock that cannot be opened stops the run before it changes anything.
func TestRemoteAlphaHostFirewallNeedsItsLock(t *testing.T) {
	t.Parallel()
	env, state, _, _ := appliedHostFirewallFakes(t)
	lock := hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR") + ".lock"
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lock, 0o755); err != nil {
		t.Fatal(err)
	}
	before := readCalls(t, state)
	for _, mode := range []string{"--apply", "--confirm", "--rollback"} {
		if stdout, stderr, code := runHostFirewall(t, env, mode); code != 1 || stdout != "" || !strings.HasSuffix(stderr, "error: could not open "+lock+", for the reason above; nothing was changed\n") {
			t.Errorf("%s: exit %d\n%s\n%s", mode, code, stdout, stderr)
		}
	}
	if after := readCalls(t, state); after != before {
		t.Errorf("called\n%s", strings.TrimPrefix(after, before))
	}
}

// A message says that the state from before --apply is back only when it is.
func TestRemoteAlphaHostFirewallSaysWhatCannotBeRestored(t *testing.T) {
	t.Parallel()
	const failed = "could not restore the state from before --apply, so run --rollback, then --apply again"
	env, state, _, _ := appliedHostFirewallFakes(t)
	marker := filepath.Join(hostFirewallEnvValue(t, env, "REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR"), "unconfirmed")
	loaded := filepath.Join(state, "loaded")
	writeFile(t, loaded, []byte(strings.Replace(mustRead(t, loaded), "tcp dport 8200 accept", "tcp dport 8201 accept", 1)), 0o644)
	if _, stderr, code := runHostFirewall(t, append(env, "FAKE_NFT_ROLLBACK_FAIL=1"), "--confirm"); code != 1 || !strings.Contains(stderr, "the loaded tables changed since --apply (or the rollback already ran); "+failed+". Nothing was installed") {
		t.Fatalf("confirm: exit %d\n%s", code, stderr)
	}
	if stdout, _, code := runHostFirewall(t, env, "--status"); code != 1 || !strings.Contains(stdout, "unconfirmed apply: ") {
		t.Fatalf("status: exit %d\n%s", code, stdout)
	}
	if stdout, stderr, code := runHostFirewall(t, env, "--rollback"); code != 0 {
		t.Fatalf("rollback: exit %d\n%s\n%s", code, stdout, stderr)
	}
	// The stand-in for install makes no folder.
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runHostFirewall(t, append(env, "FAKE_NFT_ROLLBACK_FAIL=1", "FAKE_SYNC_FAIL=1"), "--apply"); code != 1 || !strings.Contains(stderr, "could not install the sshd drop-in; "+failed) {
		t.Fatalf("apply: exit %d\n%s", code, stderr)
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatalf("the apply is not marked as unconfirmed: %v", err)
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
