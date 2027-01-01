package scripts_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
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

// giveLockFileAReadACL gives the 0600 file at path a POSIX ACL entry that
// lets the account 65534 (nobody) read it, as setfacl -m u:nobody:r would,
// and requires its mode to read 0640 then: the group bits show the ACL's
// mask, so the tools' mode check sees the entry. It writes the kernel's ACL
// attribute directly (version 2, then each entry's tag, permission bits and
// ID, little-endian), so the acl package is not needed. It reports false,
// and changes nothing, where there are no POSIX ACLs (macOS).
func giveLockFileAReadACL(t *testing.T, path string) bool {
	t.Helper()
	if runtime.GOOS != "linux" {
		return false
	}
	const script = `import os, struct, sys
none = 0xffffffff
entries = [(0x01, 6, none), (0x02, 4, 65534), (0x04, 0, none), (0x10, 4, none), (0x20, 0, none)]
os.setxattr(sys.argv[1], "system.posix_acl_access", struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries))
`
	cmd := exec.Command("python3", "-I", "-c", script, path)
	cmd.Dir = t.TempDir()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("giving %s an ACL entry for uid 65534: %v\n%s", path, err, out)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("%s with an ACL entry for uid 65534 has mode %04o, want 0640", path, info.Mode().Perm())
	}
	return true
}

// lockFileModes are the modes the tools' lock file tests try: each read and
// write bit of the group and of other accounts on its own, and both read
// bits together (re-check 18, F18-1; re-check 19, S19-1).
var lockFileModes = []os.FileMode{0o640, 0o604, 0o620, 0o602, 0o644}

// makeUserIdentityLockFile makes the user identity helper's lock file, 0600,
// as the first tool since boot that takes the lock would. apply and rollback
// take that lock before anything else, so on a host without the file a
// rollback refused later makes it; tests that require a refused rollback to
// change nothing under the host root make it first, as a box that has run
// any of those tools has it.
func (h *rotationHost) makeUserIdentityLockFile() {
	h.t.Helper()
	if err := os.WriteFile(h.path(rotationUserIdentityLock), nil, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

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
	// The run holding the lock may be another rotation, any other tool that
	// takes it or the runbook's hand edit, so the refusal names each, and
	// how to find it (re-check 18, O18-1; AR #29 audit, N29-1).
	const holders = "another apply or rollback of this rotation, a run of the user identity helper " +
		"(scripts/remote_alpha_user_identity.sh), of the ES upgrade (scripts/remote_alpha_upgrade_es.sh), of the " +
		"service upgrade (scripts/remote_alpha_upgrade_service.sh), of the host updates (scripts/remote_alpha_host_updates.sh), " +
		"of the ES config/TLS preparation " +
		"(scripts/remote_alpha_prepare_es_config_tls.sh), of the ARS or EGS hardening " +
		"(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh), of the recovery " +
		"reissue or of the SPIRE switch (scripts/remote_alpha_identity_services.sh), or a shell opened at step 6 " +
		"of the user identity runbook (Network access), " + held +
		". Run this again once it has finished (fuser -v /run/execution-substrate-remote-alpha-user-identity.lock " +
		"lists each process that has it open)"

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
					if code != 1 || !strings.Contains(stderr, holders) || strings.TrimSpace(stdout) != "" {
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
			h.makeNextKeys()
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

	// An apply that fails after it wrote the configs puts the old ones back
	// itself, without comparing what they hold now, as rollback does. It
	// holds the lock then too, to the last record it writes, so no allow or
	// revoke lands between its rollback's read and write of a config; and the
	// lock is free once it has ended (re-check 18, F18-2). The failure here is
	// ES's restart, after both configs and the index were written.
	t.Run("held while a failed apply rolls itself back", func(t *testing.T) {
		h := newRotationHost(t)
		for _, point := range []string{"restored-ags.json", "restored-es.json", "restored-index", "write-summary.json"} {
			h.mark("fail-restart-es-once")
			stdout, stderr, code := h.runPausedAt(point, func() {
				if !h.userIdentityLockHeld() {
					t.Errorf("a failed apply at %s: the user identity helper's lock is free", point)
				}
			}, "apply")
			if r := h.report(stdout, stderr, code); code != 1 || r["result"] != "rolled_back" {
				t.Fatalf("a failed apply paused at %s: exit %d result %v failure %v\n%s", point, code, r["result"], r["failure"], stderr)
			}
			if h.userIdentityLockHeld() {
				t.Errorf("after a failed apply paused at %s: the user identity helper's lock is still held", point)
			}
		}
	})

	// A lock file that gives its group or other accounts any access is
	// refused before the lock is taken, and nothing changes: flock needs
	// only a descriptor open for reading, so an account that can open it
	// could hold the lock and keep every tool that takes it out (re-check
	// 18, F18-1). Each mode bit on its own, an ACL entry for another
	// account, and a loose file another process holds: that run is refused
	// for the mode, not sent to wait for a holder (re-check 19, F19-1). The
	// refusal is matched whole (N19-1). Back at 0600, both run.
	t.Run("a lock file other accounts can open", func(t *testing.T) {
		h := newRotationHost(t)
		backup := h.apply()["backup_dir"].(string)
		lock := h.path(rotationUserIdentityLock)
		refused := func(what string, mode os.FileMode) {
			t.Helper()
			want := fmt.Sprintf("the lock file %[1]s can be opened by other accounts (mode %04[2]o), and any of them could "+
				"hold it and keep this rotation, the user identity helper, the ES upgrade, the service upgrade, the ES "+
				"config/TLS preparation, the ARS and EGS hardening, the recovery reissue and the SPIRE switch out; "+
				"nothing was changed. Once none of them runs (fuser -v %[1]s lists each process that has it open), "+
				"remove it and run this again: the next run makes it 0600",
				"/run/execution-substrate-remote-alpha-user-identity.lock", mode)
			before, backups, calls := h.snapshot(), h.backupDirs(), len(h.serviceCalls())
			for _, args := range [][]string{{"apply"}, {"rollback", "--backup-dir", backup}} {
				stdout, stderr, code := h.run(args...)
				if code != 1 || !strings.Contains(stderr, want) || strings.TrimSpace(stdout) != "" {
					t.Errorf("%v with the lock file %s: exit %d\nstdout %s\nstderr %s\nwant %s", args, what, code, stdout, stderr, want)
				}
			}
			if !reflect.DeepEqual(h.snapshot(), before) || !reflect.DeepEqual(h.backupDirs(), backups) || len(h.serviceCalls()) != calls {
				t.Errorf("a run refused on the lock file %s changed something", what)
			}
		}
		for _, mode := range lockFileModes {
			if err := os.Chmod(lock, mode); err != nil {
				t.Fatal(err)
			}
			refused(fmt.Sprintf("at %04o", mode), mode)
		}
		if err := os.Chmod(lock, 0o600); err != nil {
			t.Fatal(err)
		}
		if giveLockFileAReadACL(t, lock) {
			refused("with an ACL entry for uid 65534", 0o640)
			if err := os.Remove(lock); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(lock, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(lock, 0o644); err != nil {
			t.Fatal(err)
		}
		release := h.holdUserIdentityLock(syscall.LOCK_SH)
		refused("at 0644 while another process holds it", 0o644)
		release()
		if err := os.Chmod(lock, 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
			t.Fatalf("rollback with the lock file back at 0600: exit %d result %v\n%s", code, r["result"], stderr)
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
