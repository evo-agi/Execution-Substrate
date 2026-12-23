package scripts_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Every Remote Alpha tool that rewrites a service config in
// /etc/execution-substrate holds the user identity helper's lock for its
// whole run. This file holds the three shell tools to it: the ES config/TLS
// preparation and the ARS and EGS hardening. Each reads a config and later
// replaces the whole file, so without the lock it could put back what a
// revoke, a rotation or an upgrade changed in between.

const (
	serviceConfigLockDefinitionPath = "scripts/internal/remote_alpha_user_identity_lock.sh"
	serviceConfigLockDefaultPath    = "/run/execution-substrate-remote-alpha-user-identity.lock"
)

// serviceConfigLockPath is the lock file of a test run whose tool rewrites
// the config at configPath.
func serviceConfigLockPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "user-identity.lock")
}

// serviceConfigLockHeldAtRestart is shell for the start of a systemctl
// stand-in: a restart fails unless some process holds the lock then, so a
// tool's whole run passes only when it keeps the lock past its write of the
// config.
func serviceConfigLockHeldAtRestart(configPath string) string {
	return fmt.Sprintf(`if [ "$1" = "restart" ]; then
  python3 -I -c 'import fcntl, sys
try:
    fcntl.flock(open(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(75)' %q
  if [ $? -ne 75 ]; then
    echo "systemctl restart ran without the user identity lock" >&2
    exit 97
  fi
fi
`, serviceConfigLockPath(configPath))
}

type serviceConfigLockTool struct {
	name   string
	source string
	// main is the tool's main function and prefix its variables' prefix.
	main, prefix string
}

var serviceConfigLockTools = []serviceConfigLockTool{
	{"ES config/TLS preparation", "scripts/internal/remote_alpha_prepare_es_config_tls.sh",
		"remote_alpha_es_config_tls_prep_main", "remote_alpha_es_config_tls_prep"},
	{"ARS hardening", "scripts/internal/remote_alpha_harden_ars_service.sh",
		"remote_alpha_ars_hardening_main", "remote_alpha_ars_hardening"},
	{"EGS hardening", "scripts/internal/remote_alpha_harden_egs_service.sh",
		"remote_alpha_egs_hardening_main", "remote_alpha_egs_hardening"},
}

func serviceConfigLockFunction(t *testing.T, path string) string {
	t.Helper()
	text := mustRead(t, path)
	const start, end = "\nremote_alpha_take_user_identity_lock() {\n", "\nREMOTE_ALPHA_USER_IDENTITY_LOCK_PY\n}\n"
	if strings.Count(text, start) != 1 || strings.Count(text, end) != 1 {
		t.Fatalf("%s does not define remote_alpha_take_user_identity_lock once", path)
	}
	from := strings.Index(text, start) + 1
	return text[from : strings.Index(text, end)+len(end)]
}

func TestRemoteAlphaUserIdentityLockCopiesMatch(t *testing.T) {
	definition := serviceConfigLockFunction(t, serviceConfigLockDefinitionPath)
	for _, tool := range serviceConfigLockTools {
		if serviceConfigLockFunction(t, tool.source) != definition {
			t.Errorf("%s holds a copy of remote_alpha_take_user_identity_lock that differs from %s; change it there and copy it here",
				tool.source, serviceConfigLockDefinitionPath)
		}
	}
}

// serviceConfigLockTakers are the scripts that rewrite a service config on a
// Remote Alpha host, each with the wrapper an operator runs. They take the
// lock, and each one's refusal names every other one.
var serviceConfigLockTakers = map[string]string{
	"scripts/internal/remote_alpha_harden_ars_service.sh":    "scripts/remote_alpha_harden_ars_service.sh",
	"scripts/internal/remote_alpha_harden_egs_service.sh":    "scripts/remote_alpha_harden_egs_service.sh",
	"scripts/internal/remote_alpha_prepare_es_config_tls.sh": "scripts/remote_alpha_prepare_es_config_tls.sh",
	"scripts/internal/remote_alpha_rotate_signing_keys.py":   "scripts/remote_alpha_rotate_signing_keys.sh",
	"scripts/internal/remote_alpha_upgrade_ags.py":           "scripts/remote_alpha_upgrade_ags.sh",
	"scripts/internal/remote_alpha_upgrade_es.py":            "scripts/remote_alpha_upgrade_es.sh",
	"scripts/internal/remote_alpha_user_identity.py":         "scripts/remote_alpha_user_identity.sh",
}

// serviceConfigReaders are the other scripts that name a service config, and
// why they need no lock.
var serviceConfigReaders = map[string]string{
	"scripts/01_bringup.sh":                                            "reads es.json",
	"scripts/70_linux_setup.sh":                                        "names es.json in its closing advice",
	"scripts/72_supported_local_setup.sh":                              "writes the configs of the supported-local environment, which no Remote Alpha tool changes",
	"scripts/73_supported_local_proof.sh":                              "reads the supported-local proof's own es.json",
	"scripts/internal/control_plane.sh":                                "reads the supported-local proof's own es.json",
	"scripts/internal/es_state_dir_host_check.py":                      "reads es.json",
	"scripts/internal/remote_alpha_deploy_es_binaries.sh":              "reads the configs",
	"scripts/internal/remote_alpha_es_service_tls_renew.sh":            "reads the configs; renews certificate files",
	"scripts/internal/remote_alpha_harden_ags_service.sh":              "sets the owner and mode of ags.json, not its content; writes AGS's systemd drop-in",
	"scripts/internal/remote_alpha_migrate_vault_service_user.sh":      "reads es.json",
	"scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh":  "reads es.json; renews the operator certificate",
	"scripts/internal/remote_alpha_runtime_security_boundary_check.sh": "reads es.json",
	"scripts/internal/remote_alpha_stage_es_config_tls_prep.sh":        "starts the ES config/TLS preparation, which takes the lock",
	"scripts/internal/supported_local_execution_roots.py":              "reads the supported-local proof's own es.json",
	"scripts/internal/supported_local_proof_cleanup.sh":                "removes the supported-local proof's own configs",
	"scripts/internal/test_supported_local_execution_roots.py":         "tests the supported-local roots",
	"scripts/nomad_acl_setup.sh":                                       "reads es.json",
}

// TestEveryServiceConfigWriterTakesTheUserIdentityLock: a script that names
// a service config is either listed as one that takes the lock, and then
// does, or listed as one that rewrites none of them. A new script fails here
// until it is one of the two.
func TestEveryServiceConfigWriterTakesTheUserIdentityLock(t *testing.T) {
	config := regexp.MustCompile(`\b(?:es|ags|egs|ars)\.json\b`)
	seen := map[string]bool{}
	err := filepath.WalkDir(repoPath("scripts"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !(strings.HasSuffix(path, ".sh") || strings.HasSuffix(path, ".py")) {
			return nil
		}
		rel, err := filepath.Rel(executionSubstrateRepoRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		text := mustRead(t, rel)
		_, takes := serviceConfigLockTakers[rel]
		_, reads := serviceConfigReaders[rel]
		if takes || reads {
			seen[rel] = true
		}
		if config.MatchString(text) && takes == reads {
			t.Errorf("%s names a service config: list it in serviceConfigLockTakers and take the lock if it rewrites one on a Remote Alpha host, or in serviceConfigReaders with the reason it needs no lock", rel)
		}
		if strings.Contains(text, serviceConfigLockDefaultPath) != takes {
			t.Errorf("%s: names the lock file %v, listed in serviceConfigLockTakers %v", rel, !takes, takes)
		}
		if !takes {
			return nil
		}
		call := regexp.MustCompile(`(?m)^ +(?:take_user_identity_lock\(\)|lock_fd = take_lock\(layout\))$`)
		if strings.HasSuffix(rel, ".sh") {
			call = regexp.MustCompile(`(?m)^ +remote_alpha_take_user_identity_lock "\$\{[a-z_]+_expected_user_identity_lock_path\}" \|\| return 1$`)
		}
		if !call.MatchString(text) {
			t.Errorf("%s names the lock file but does not take the lock", rel)
		}
		for other, wrapper := range serviceConfigLockTakers {
			if other != rel && !strings.Contains(text, wrapper) {
				t.Errorf("%s: its refusal of a held lock does not name %s", rel, wrapper)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, listed := range []map[string]string{serviceConfigLockTakers, serviceConfigReaders} {
		for path := range listed {
			if !seen[path] {
				t.Errorf("%s is listed but is not there", path)
			}
		}
	}
}

// serviceConfigLockBusy and serviceConfigLockLoose are the shell function's
// refusals of a held lock and of a lock file other accounts can open.
func serviceConfigLockBusy(lock string) string {
	return "remote alpha user identity lock: another run of this step, a run of the user identity helper " +
		"(scripts/remote_alpha_user_identity.sh), of the ES upgrade (scripts/remote_alpha_upgrade_es.sh), of the AGS " +
		"upgrade (scripts/remote_alpha_upgrade_ags.sh), of the signing key rotation " +
		"(scripts/remote_alpha_rotate_signing_keys.sh), of the ES config/TLS preparation " +
		"(scripts/remote_alpha_prepare_es_config_tls.sh), of the ARS or EGS hardening " +
		"(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh) or of the recovery " +
		"reissue, or a shell opened at step 6 of the user identity runbook (Network access), holds " + lock +
		"; nothing was changed. Run this again once it has finished (fuser -v " + lock + " lists each process that has it open)\n"
}

func serviceConfigLockLoose(lock string, mode os.FileMode) string {
	return fmt.Sprintf("remote alpha user identity lock: the lock file %[1]s can be opened by other accounts (mode %04[2]o), "+
		"and any of them could hold it and keep this step, the user identity helper, the ES upgrade, the AGS upgrade, "+
		"the signing key rotation, the ES config/TLS preparation, the ARS and EGS hardening and the recovery reissue "+
		"out; nothing was changed. Once none of them runs (fuser -v %[1]s lists each process that has it open), "+
		"remove it and run this again: the next run makes it 0600\n", lock, mode)
}

func serviceConfigLockNotRegular(lock string) string {
	return "remote alpha user identity lock: the lock file " + lock + " is not a regular file owned by this user; nothing was changed\n"
}

// holdServiceConfigLock takes the lock as another tool would, until the test
// releases it.
func holdServiceConfigLock(t *testing.T, lock string, how int) (release func()) {
	t.Helper()
	f, err := os.OpenFile(lock, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return func() { f.Close() }
}

func serviceConfigLockIsHeld(t *testing.T, lock string) bool {
	t.Helper()
	f, err := os.Open(lock)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil && !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal(err)
	}
	return err != nil
}

// serviceConfigLockShell runs body in a shell that has the lock function. A
// function that waits, at a named pipe or for the lock, is killed after a
// minute and so fails its test.
func serviceConfigLockShell(t *testing.T, body string, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, "/bin/bash", append([]string{"-c", "set -euo pipefail\numask 022\nsource " + repoPath(serviceConfigLockDefinitionPath) + "\n" + body, "lock-test"}, args...)...)
	cmd.Dir = t.TempDir()
	cmd.WaitDelay = time.Second
	return cmd
}

const takeServiceConfigLock = `remote_alpha_take_user_identity_lock "$1"`

// TestRemoteAlphaUserIdentityLockIsHeldUntilTheShellEnds: the function makes
// a missing lock file 0600 whatever the umask, leaves the caller's umask as
// it was, and the shell holds the lock until it ends.
func TestRemoteAlphaUserIdentityLockIsHeldUntilTheShellEnds(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "user-identity.lock")
	cmd := serviceConfigLockShell(t, takeServiceConfigLock+` && umask && read -r _ || exit 1`, lock)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, _ := stdout.Read(buf)
	if got := string(buf[:n]); got != "0022\n" {
		t.Errorf("after the lock the shell's umask reads %q, want 0022", got)
	}
	info, err := os.Lstat(lock)
	if err != nil || info.Mode() != 0o600 {
		t.Errorf("lock file %v (%v), want a regular file of mode 0600", info, err)
	}
	if !serviceConfigLockIsHeld(t, lock) {
		t.Error("the lock is free while the shell runs")
	}
	if _, err := stdin.Write([]byte("go\n")); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the shell failed: %v", err)
	}
	if serviceConfigLockIsHeld(t, lock) {
		t.Error("the lock is still held once the shell has ended")
	}
}

// TestRemoteAlphaUserIdentityLockRefusals: the refusals are the other tools'
// (a lock another run holds, exclusive or shared; a link, a folder or a pipe
// in the file's place; each mode bit of the group and of other accounts; an
// ACL entry), and none changes what is there.
func TestRemoteAlphaUserIdentityLockRefusals(t *testing.T) {
	refused := func(t *testing.T, lock, want string) {
		t.Helper()
		before, err := os.Lstat(lock)
		if err != nil {
			t.Fatal(err)
		}
		out, err := serviceConfigLockShell(t, takeServiceConfigLock, lock).CombinedOutput()
		if err == nil || string(out) != want {
			t.Errorf("the function returned %v and said\n%s\nwant\n%s", err, out, want)
		}
		if after, err := os.Lstat(lock); err != nil || after.Mode() != before.Mode() || !os.SameFile(before, after) {
			t.Errorf("the refused lock file changed: %v, was %v (%v)", after, before, err)
		}
	}
	for name, how := range map[string]int{"held exclusive": syscall.LOCK_EX, "held shared": syscall.LOCK_SH} {
		t.Run(name, func(t *testing.T) {
			lock := filepath.Join(t.TempDir(), "user-identity.lock")
			release := holdServiceConfigLock(t, lock, how)
			refused(t, lock, serviceConfigLockBusy(lock))
			release()
			if out, err := serviceConfigLockShell(t, takeServiceConfigLock, lock).CombinedOutput(); err != nil || len(out) != 0 {
				t.Errorf("with the lock free again: %v\n%s", err, out)
			}
		})
	}
	for _, mode := range append(slices.Clone(lockFileModes), 0o601, 0o610) {
		t.Run(fmt.Sprintf("mode %04o", mode), func(t *testing.T) {
			lock := filepath.Join(t.TempDir(), "user-identity.lock")
			if err := os.WriteFile(lock, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(lock, mode); err != nil {
				t.Fatal(err)
			}
			refused(t, lock, serviceConfigLockLoose(lock, mode))
		})
	}
	t.Run("access control list", func(t *testing.T) {
		lock := filepath.Join(t.TempDir(), "user-identity.lock")
		if err := os.WriteFile(lock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if !giveLockFileAReadACL(t, lock) {
			t.Skip("no POSIX ACLs here")
		}
		refused(t, lock, serviceConfigLockLoose(lock, 0o640))
	})
	for name, plant := range map[string]func(lock, target string) error{
		"link to a file": func(lock, target string) error {
			return errors.Join(os.WriteFile(target, nil, 0o600), os.Symlink(target, lock))
		},
		"link to no file": func(lock, target string) error { return os.Symlink(target, lock) },
		"folder":          func(lock, _ string) error { return os.Mkdir(lock, 0o700) },
		"named pipe":      func(lock, _ string) error { return syscall.Mkfifo(lock, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			lock, target := filepath.Join(dir, "user-identity.lock"), filepath.Join(dir, "target")
			if err := plant(lock, target); err != nil {
				t.Fatal(err)
			}
			_, before := os.Lstat(target)
			refused(t, lock, serviceConfigLockNotRegular(lock))
			if _, after := os.Lstat(target); (before == nil) != (after == nil) {
				t.Errorf("the refusal made or removed the link's target: %v, was %v", after, before)
			}
		})
	}
	t.Run("no folder", func(t *testing.T) {
		lock := filepath.Join(t.TempDir(), "missing", "user-identity.lock")
		out, err := serviceConfigLockShell(t, takeServiceConfigLock, lock).CombinedOutput()
		want := "remote alpha user identity lock: cannot open the lock file " + lock + "; nothing was changed\n"
		if err == nil || !strings.HasSuffix(string(out), want) {
			t.Errorf("the function returned %v and said\n%s\nwant\n%s", err, out, want)
		}
	})
}

// TestRemoteAlphaServiceConfigToolsRefuseWhileTheLockIsHeld: each tool takes
// the lock before it reads a config, here one that is not JSON, or makes a
// folder. With the lock free the same run goes on to that config.
func TestRemoteAlphaServiceConfigToolsRefuseWhileTheLockIsHeld(t *testing.T) {
	t.Parallel()
	for _, tool := range serviceConfigLockTools {
		t.Run(tool.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			fakeBin := filepath.Join(dir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatal(err)
			}
			writeExecutable(t, fakeBin, "id", "#!/bin/sh\necho 0\n")
			calls := filepath.Join(dir, "calls.log")
			for _, name := range []string{"systemctl", "getent", "groupadd", "useradd", "chown"} {
				writeExecutable(t, fakeBin, name, "#!/bin/sh\necho "+name+" >> '"+calls+"'\nexit 1\n")
			}
			config := filepath.Join(dir, "service.json")
			if err := os.WriteFile(config, []byte("not JSON\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			lock := serviceConfigLockPath(config)
			run := func(args string) (string, error) {
				t.Helper()
				cmd := exec.Command("/bin/bash", "-c", fmt.Sprintf("set -euo pipefail\nsource %q\n%[2]s_expected_config_path=%[3]q\n%[2]s_expected_user_identity_lock_path=%[4]q\n%[5]s %[6]s\n",
					repoPath(tool.source), tool.prefix, config, lock, tool.main, args))
				cmd.Dir = dir
				cmd.Env = envWithPath(fakeBin,
					"REMOTE_ALPHA_SUMMARY_PATH="+filepath.Join(dir, "summary", "summary.json"),
					"REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(dir, "backup"))
				out, err := cmd.CombinedOutput()
				return string(out), err
			}

			release := holdServiceConfigLock(t, lock, syscall.LOCK_EX)
			if out, err := run(""); err == nil || out != serviceConfigLockBusy(lock) {
				t.Fatalf("with the lock held the tool returned %v and said\n%s\nwant\n%s", err, out, serviceConfigLockBusy(lock))
			}
			for _, path := range []string{calls, filepath.Join(dir, "summary"), filepath.Join(dir, "backup")} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Errorf("the refused run left %s (%v)", path, err)
				}
			}
			if strings.Contains(tool.source, "prepare_es_config_tls") {
				// Check-only changes nothing, so it runs beside another tool.
				if out, err := run("--check-only"); err == nil || !strings.Contains(out, "read or decode ") {
					t.Errorf("check-only with the lock held returned %v and said\n%s", err, out)
				}
			}
			release()
			if out, err := run(""); err == nil || strings.Contains(out, "user identity lock") || !strings.Contains(out, "read or decode ") {
				t.Errorf("with the lock free the tool returned %v and said\n%s\nwant its refusal of the config", err, out)
			}
			if got, err := os.ReadFile(config); err != nil || string(got) != "not JSON\n" {
				t.Errorf("the config changed to %q (%v)", got, err)
			}
		})
	}
}
