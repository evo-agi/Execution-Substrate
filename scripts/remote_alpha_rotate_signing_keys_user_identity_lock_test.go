package scripts_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

// The rotation and the user identity helper (scripts/remote_alpha_user_identity.sh)
// both write ags.json and es.json, and so do the ES upgrade and the recovery
// reissue. Without one lock between them, an allow could land between the
// rotation's read and write of a config and lose its namespace binding while
// the client CA files keep the user CA, or a rollback of either could put
// back a config the other wrote. apply and rollback hold the helper's lock
// for their whole run, from before their first read of a config.

const rotationUserIdentityLock = "run/execution-substrate-remote-alpha-user-identity.lock"

// holdUserIdentityLock takes the user identity helper's lock as another
// process would (how: syscall.LOCK_EX or syscall.LOCK_SH) until the test
// releases it.
func (h *rotationHost) holdUserIdentityLock(how int) (release func()) {
	h.t.Helper()
	f, err := os.OpenFile(h.path(rotationUserIdentityLock), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB); err != nil {
		f.Close()
		h.t.Fatal(err)
	}
	return func() { f.Close() }
}

// userIdentityLockHeld reports whether some process holds the user identity
// helper's lock now.
func (h *rotationHost) userIdentityLockHeld() bool {
	h.t.Helper()
	f, err := os.OpenFile(h.path(rotationUserIdentityLock), os.O_RDWR, 0)
	if err != nil {
		h.t.Fatal(err)
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true
	}
	h.t.Fatal(err)
	return false
}

func TestSigningKeyRotationHoldsTheUserIdentityLock(t *testing.T) {
	const held = "holds /run/execution-substrate-remote-alpha-user-identity.lock; nothing was changed"
	// The run holding the lock may be another rotation, so the refusal names it too.
	const holders = "another apply or rollback of this rotation, or a run of the user identity helper"

	// While a run of the helper holds the lock, exclusive or shared, apply and
	// rollback refuse before they read a config or a backup: here ags.json is
	// not JSON and the backup folder is missing, and each refusal still names
	// the lock, with no report. Nothing changes, and once the lock is free
	// both run.
	t.Run("held by another run", func(t *testing.T) {
		for _, how := range []struct {
			name string
			lock int
		}{{"exclusive", syscall.LOCK_EX}, {"shared", syscall.LOCK_SH}} {
			t.Run(how.name, func(t *testing.T) {
				h := newRotationHost(t)
				backup := h.apply()["backup_dir"].(string)
				good := h.read(rotationConfigPaths["ags"])
				h.write(rotationConfigPaths["ags"], []byte("not JSON\n"), 0o640)
				release := h.holdUserIdentityLock(how.lock)
				before, backups, calls := h.snapshot(), h.backupDirs(), len(h.serviceCalls())
				for _, args := range [][]string{{"apply"}, {"rollback", "--backup-dir", backup + "-missing"}} {
					stdout, stderr, code := h.run(args...)
					if code != 1 || !strings.Contains(stderr, held) || !strings.Contains(stderr, holders) || strings.TrimSpace(stdout) != "" {
						t.Errorf("%v while the helper's lock is held: exit %d\nstdout %s\nstderr %s", args, code, stdout, stderr)
					}
				}
				if !reflect.DeepEqual(h.snapshot(), before) || !reflect.DeepEqual(h.backupDirs(), backups) || len(h.serviceCalls()) != calls {
					t.Error("a run refused on the helper's lock changed something")
				}
				release()
				h.write(rotationConfigPaths["ags"], good, 0o640)
				stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
				if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
					t.Fatalf("rollback once the lock is free: exit %d result %v\n%s", code, r["result"], stderr)
				}
				h.apply()
			})
		}
	})

	// The lock is held at each step from just after it is taken, and when
	// apply starts to read the configs, to the last record each run writes,
	// and free again once the run has ended: no process the run started (the
	// services' stand-ins among them) keeps it. rollback's first read, of the
	// backup, comes after the lock: "held by another run" shows it.
	t.Run("held from before the first read to the last write", func(t *testing.T) {
		h := newRotationHost(t)
		for _, point := range []string{"user-identity-locked", "inspect-reading", "inspected", "backup-written", "config-temp-written:es",
			"index-temp-written", "write-summary.json"} {
			stdout, stderr, code := h.runPausedAt(point, func() {
				if !h.userIdentityLockHeld() {
					t.Errorf("apply at %s: the user identity helper's lock is free", point)
				}
			}, "apply")
			if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rotated" {
				t.Fatalf("apply paused at %s: exit %d result %v\n%s", point, code, r["result"], stderr)
			}
			if h.userIdentityLockHeld() {
				t.Errorf("after apply paused at %s: the user identity helper's lock is still held", point)
			}
		}
		for _, point := range []string{"user-identity-locked", "write-rollback-started.json", "restored-ags.json",
			"restored-es.json", "write-rollback.json"} {
			backup := h.apply()["backup_dir"].(string)
			stdout, stderr, code := h.runPausedAt(point, func() {
				if !h.userIdentityLockHeld() {
					t.Errorf("rollback at %s: the user identity helper's lock is free", point)
				}
			}, "rollback", "--backup-dir", backup)
			if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
				t.Fatalf("rollback paused at %s: exit %d result %v\n%s", point, code, r["result"], stderr)
			}
			if h.userIdentityLockHeld() {
				t.Errorf("after rollback paused at %s: the user identity helper's lock is still held", point)
			}
		}
	})

	// On a box with user identities the rotation keeps what the helper wrote:
	// the user binding and the user/ allowlist entries in ags.json and
	// es.json are the same after apply as before it.
	t.Run("keeps the user identity binding and allowlist", func(t *testing.T) {
		h := newRotationHost(t)
		binding := []any{map[string]any{"path_prefix": "user", "issuer_certificate_sha256": strings.Repeat("ab", 32)}}
		kept := map[string][2]any{}
		for _, name := range []string{"ags", "es"} {
			h.edit(name, func(d map[string]any) {
				security, _ := d["security"].(map[string]any)
				if security == nil {
					security = map[string]any{}
					d["security"] = security
				}
				security["namespace_issuers"] = binding
				authz := d["authorization"].(map[string]any)
				authz["allowed_spiffe_path_prefixes"] = append(authz["allowed_spiffe_path_prefixes"].([]any), "user/claude")
			})
			d := h.doc(name)
			kept[name] = [2]any{d["security"], d["authorization"]}
		}
		h.apply()
		for _, name := range []string{"ags", "es"} {
			d := h.doc(name)
			if got := [2]any{d["security"], d["authorization"]}; !reflect.DeepEqual(got, kept[name]) {
				t.Errorf("%s.json after apply: security and authorization %v, want %v", name, got, kept[name])
			}
		}
	})

	// A lock path that is a symbolic link, a folder or a FIFO is refused, as
	// the helper refuses it, and nothing changes.
	t.Run("a lock path that is not a regular file", func(t *testing.T) {
		const cannotOpen = "cannot open the user identity helper's lock file"
		for _, bad := range []struct {
			name, want string
			make       func(path string) error
		}{
			{"a link", cannotOpen, func(path string) error { return os.Symlink("elsewhere", path) }},
			{"a folder", cannotOpen, func(path string) error { return os.Mkdir(path, 0o700) }},
			{"a FIFO", "is not a regular file owned by this user", func(path string) error { return syscall.Mkfifo(path, 0o600) }},
		} {
			t.Run(bad.name, func(t *testing.T) {
				h := newRotationHost(t)
				backup := h.apply()["backup_dir"].(string)
				// apply made the lock file; another hand puts something else there.
				if err := os.Remove(h.path(rotationUserIdentityLock)); err != nil {
					t.Fatal(err)
				}
				if err := bad.make(h.path(rotationUserIdentityLock)); err != nil {
					t.Fatal(err)
				}
				before, backups := h.snapshot(), h.backupDirs()
				for _, args := range [][]string{{"apply"}, {"rollback", "--backup-dir", backup}} {
					_, stderr, code := h.run(args...)
					if code != 1 || !strings.Contains(stderr, bad.want) {
						t.Errorf("%v with %s at the lock path: exit %d\n%s", args, bad.name, code, stderr)
					}
				}
				if !reflect.DeepEqual(h.snapshot(), before) || !reflect.DeepEqual(h.backupDirs(), backups) {
					t.Error("a run refused on the lock path changed something")
				}
				if _, err := os.Lstat(filepath.Join(filepath.Dir(h.path(rotationUserIdentityLock)), "elsewhere")); err == nil {
					t.Error("the run followed the link")
				}
			})
		}
	})
}
