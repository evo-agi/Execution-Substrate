package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The user identity helper, the ES upgrade, the service upgrade, the signing key
// rotation, the host updates tool and the shell tools that rewrite a service
// config take one lock,
// /run/execution-substrate-remote-alpha-user-identity.lock, and each refuses
// a lock file that another account owns: that account could open it, and
// flock needs only a descriptor open for reading, so it could hold the lock
// and keep every tool that takes it out (re-check 18, N18-1).
// Only root can give a file to another account, so the test runs as root and
// skips itself otherwise; go.yml runs it as root. Each tool's own lock
// function runs in its own process, under a temporary host root; the shell
// tools' copies of theirs are held identical to its definition, which runs
// here.

const userIdentityLockOwnerDriver = `
import importlib.util, sys, types
path, root, which = sys.argv[1:4]
spec = importlib.util.spec_from_file_location("tool", path)
tool = importlib.util.module_from_spec(spec)
sys.modules["tool"] = tool
spec.loader.exec_module(tool)
try:
    if which == "helper":
        tool.take_lock(types.SimpleNamespace(lock_path=root + "/run/execution-substrate-remote-alpha-user-identity.lock"))
    elif which in ("upgrade", "updates"):
        tool.HOST_ROOT = root
        tool.take_user_identity_lock()
    else:
        tool.set_host_root(root)
        tool.take_user_identity_lock()
except tool.Refusal as exc:
    print("refused:", exc)
else:
    print("took the lock")
`

func TestUserIdentityLockFileOfAnotherOwnerIsRefusedAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give the lock file to another account")
	}
	const shellTools = "the shell tools"
	for _, tool := range []struct{ name, which, source, want string }{
		{"the user identity helper", "helper", "scripts/internal/remote_alpha_user_identity.py",
			"lock file %s is not a regular file owned by this user"},
		{"the ES upgrade", "upgrade", "scripts/internal/remote_alpha_upgrade_es.py",
			"the lock file /run/execution-substrate-remote-alpha-user-identity.lock is not a regular file owned by this user; nothing was changed"},
		{"the signing key rotation", "rotation", "scripts/internal/remote_alpha_rotate_signing_keys.py",
			"the lock file /run/execution-substrate-remote-alpha-user-identity.lock is not a regular file owned by this user; nothing was changed"},
		{"the service upgrade", "ags", "scripts/internal/remote_alpha_upgrade_service.py",
			"the lock file /run/execution-substrate-remote-alpha-user-identity.lock is not a regular file owned by this user; nothing was changed"},
		{"the host updates tool", "updates", hostUpdatesTool,
			"/run/execution-substrate-remote-alpha-user-identity.lock is not a file that only root can open, so another account could hold it; remove it once no Remote Alpha tool runs"},
		{shellTools, "", serviceConfigLockDefinitionPath,
			"remote alpha user identity lock: the lock file %s is not a regular file owned by this user; nothing was changed"},
	} {
		t.Run(tool.name, func(t *testing.T) {
			// 65534 (nobody) stands for a service account, 1000 for the first
			// ordinary user of a Linux host.
			for _, uid := range []int{65534, 1000} {
				root := t.TempDir()
				if err := os.Mkdir(filepath.Join(root, "run"), 0o755); err != nil {
					t.Fatal(err)
				}
				lock := filepath.Join(root, "run", "execution-substrate-remote-alpha-user-identity.lock")
				if err := os.WriteFile(lock, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				take := func() string {
					t.Helper()
					cmd := exec.Command("python3", "-I", "-B", "-c", userIdentityLockOwnerDriver, repoPath(tool.source), root, tool.which)
					if tool.name == shellTools {
						cmd = serviceConfigLockShell(t, `if refusal="$(`+takeServiceConfigLock+` 2>&1)"; then echo took the lock; else echo "refused: $refusal"; fi`, lock)
					}
					cmd.Dir = root
					out, err := cmd.CombinedOutput()
					if err != nil {
						t.Fatalf("%s's lock function: %v\n%s", tool.name, err, out)
					}
					return strings.TrimSpace(string(out))
				}
				if err := os.Chown(lock, uid, uid); err != nil {
					t.Fatal(err)
				}
				want := "refused: " + strings.Replace(tool.want, "%s", lock, 1)
				if got := take(); got != want {
					t.Errorf("a lock file uid %d owns: %s\nwant %s", uid, got, want)
				}
				info, err := os.Lstat(lock)
				if err != nil {
					t.Fatal(err)
				}
				if owner := int(info.Sys().(*syscall.Stat_t).Uid); owner != uid || info.Mode().Perm() != 0o600 {
					t.Errorf("the refused lock file changed: owner %d mode %04o", owner, info.Mode().Perm())
				}
				// The same file given back to root is taken.
				if err := os.Chown(lock, 0, 0); err != nil {
					t.Fatal(err)
				}
				if got := take(); got != "took the lock" {
					t.Errorf("the lock file root owns: %s", got)
				}
			}
		})
	}
}
