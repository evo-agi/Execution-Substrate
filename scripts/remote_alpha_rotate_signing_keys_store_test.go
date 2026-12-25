package scripts_test

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSigningKeyRotationTriesTheNewKeysBeforeItStopsAService: AGS and EGS do
// not start when the secret store does not sign for them. The rotation finds
// that out while they still run, on every kind of host that it moves.
func TestSigningKeyRotationTriesTheNewKeysBeforeItStopsAService(t *testing.T) {
	t.Parallel()

	const notStart = "AGS and EGS could not sign with their new keys, so they would not start: "
	for name, host := range map[string]struct {
		arrange func(h *rotationHost)
		options []string
	}{
		"keys in the store":    {func(*rotationHost) {}, nil},
		"keys in the files":    {func(h *rotationHost) { h.keysInConfigs() }, nil},
		"keys of an old store": {func(h *rotationHost) { h.newStore("ags", "egs") }, []string{"--new-store"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newRotationHost(t)
			host.arrange(h)
			for _, said := range []struct{ output, want string }{
				{"[fail] Vault is open: it is sealed: run unseal\nResult: something needs attention\n", notStart + "Vault is open: it is sealed: run unseal]"},
				{"[ok] Vault is open\n[fail] ags can sign: HTTP 403\n[fail] egs can sign: HTTP 404\n", notStart + "ags can sign: HTTP 403; egs can sign: HTTP 404]"},
				{"vault setup: the user ags does not exist\n", notStart + "vault setup: the user ags does not exist]"},
				{"Traceback\n", notStart + "scripts/vault_setup.sh ended with status 1]"},
			} {
				h.markWith("store-says", said.output)
				for _, command := range []string{"check", "apply"} {
					h.refuses(said.want, append([]string{command}, host.options...)...)
				}
			}
			for _, call := range h.calls("vault_setup") {
				if call != "vault_setup check --newest-signing-keys" {
					t.Errorf("the rotation runs %q", call)
				}
			}
			h.unmark("store-says")
			stdout, stderr, code := h.run(append([]string{"apply"}, host.options...)...)
			if report := h.report(stdout, stderr, code); code != 0 || report["result"] != "rotated" {
				t.Fatalf("apply exit %d result %v problems %v\nstderr %s", code, report["result"], report["problems"], stderr)
			}
		})
	}
}

// TestSigningKeyRotationTriesTheKeysInVault: the rotation runs the real
// vault_setup.sh, and says what that says about a sealed Vault.
func TestSigningKeyRotationTriesTheKeysInVault(t *testing.T) {
	t.Parallel()

	v := newVaultHost(t)
	v.init(t)
	try := v.command(t, v.layout, nil)
	line := ""
	for _, word := range try.Args {
		line += "'" + strings.ReplaceAll(word, "'", `'\''`) + "' "
	}
	h := newRotationHost(t)
	script := fmt.Sprintf("#!/usr/bin/env bash\ncd '%s' && exec %s\"$@\" --account 'ags=%s' --account 'egs=%s'\n", v.folder, line, v.accounts["ags"], v.accounts["egs"])
	if err := os.WriteFile(filepath.Join(h.bin, "vault_setup.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	h.requireReady()
	v.systemctl(t, "stop")
	v.systemctl(t, "start")
	for _, command := range []string{"check", "apply"} {
		h.refuses("so they would not start: Vault is open: it is sealed: run unseal]", command)
	}
}

// TestSigningKeyRotationTakesNoKeyBackThatItReplaced: after a way back to an
// earlier store, the newest key there can be one that a rotation has replaced,
// for example because somebody else had it. EGS's list of revoked AGS keys
// does not show that for an EGS key, nor for an AGS key whose ID was given by
// hand, as in the example configuration.
func TestSigningKeyRotationTakesNoKeyBackThatItReplaced(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	earlier := map[string]any{}
	for _, role := range []string{"ags", "egs"} {
		h.editStore(role, func(d map[string]any) { d["signing_keys"] = d["signing_keys"].([]any)[:1] })
		earlier[role] = h.storeDoc(role)
	}
	h.newStore("ags", "egs")
	stdout, stderr, code := h.run("apply", "--new-store")
	report := h.report(stdout, stderr, code)
	if code != 0 || report["result"] != "rotated" {
		t.Fatalf("apply --new-store exit %d problems %v\nstderr %s", code, report["problems"], stderr)
	}
	backup := "/" + rotationBackupRoot + "/" + filepath.Base(report["backup_dir"].(string))
	// An older backup, without the copies that held private keys.
	older := h.path(rotationBackupRoot + "/20260101T000000Z-ags-0123456789abcdef")
	if err := os.Mkdir(older, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(older, "summary.json"), []byte("{\"result\": \"rotated\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(h.state, "calls.log")); err != nil {
		t.Fatal(err)
	}
	for role, doc := range earlier {
		h.writeJSON(rotationStorePaths[role], doc, 0o644)
	}
	for _, role := range []string{"ags", "egs"} {
		h.refuses(role+".json would get "+role+"-signing-1 again, the key that the rotation with the backup "+backup+
			" replaced: make another with `scripts/vault_setup.sh configure --new-signing-key "+role+"`", "check", "--new-store")
	}
	h.makeNextKey("ags")
	h.refuses("egs.json would get egs-signing-1 again", "apply", "--new-store")
	h.makeNextKey("egs")
	stdout, stderr, code = h.run("apply", "--new-store")
	if report := h.report(stdout, stderr, code); code != 0 || report["result"] != "rotated" {
		t.Fatalf("apply --new-store with new keys exit %d problems %v\nstderr %s", code, report["problems"], stderr)
	}
}

// TestSigningKeyRotationGoesOnWithoutTheCopiesOfPrivateKeys: once a rotation
// has moved a host to the store, the operator deletes the backup's copies that
// hold private keys. The next rotation does not need them.
func TestSigningKeyRotationGoesOnWithoutTheCopiesOfPrivateKeys(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	h.keysInConfigs()
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)
	if code != 0 || report["result"] != "rotated" {
		t.Fatalf("apply exit %d problems %v\nstderr %s", code, report["problems"], stderr)
	}
	for _, role := range []string{"ags", "egs"} {
		if err := os.Remove(h.path(rotationBackupRoot + "/" + filepath.Base(report["backup_dir"].(string)) + "/" + role + ".json")); err != nil {
			t.Fatal(err)
		}
		h.makeNextKey(role)
	}
	h.requireReady()
	stdout, stderr, code = h.run("apply")
	if report := h.report(stdout, stderr, code); code != 0 || report["result"] != "rotated" {
		t.Fatalf("the next apply exit %d problems %v\nstderr %s", code, report["problems"], stderr)
	}
}

// TestSigningKeyRotationStopsWhileItWaitsForAName: a signal ends the wait for
// a backup name that is free.
func TestSigningKeyRotationStopsWhileItWaitsForAName(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	public, err := hex.DecodeString(h.storeKeys("ags")[1].(map[string]any)["public_key_hex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	before := h.snapshot()
	const taken = 60
	signalled := make(chan time.Time, 1)
	stdout, stderr, code := h.runPausedAt("inspected", func() {
		now := time.Now().UTC()
		for i := range taken {
			folder := h.path(rotationBackupRoot + "/" + now.Add(time.Duration(i)*time.Second).Format("20060102T150405Z") + "-ags-" + sha256Hex(public)[:16])
			if err := os.MkdirAll(folder, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(folder, "summary.json"), []byte("{\"result\": \"rotated\"}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		go func() {
			time.Sleep(3 * time.Second)
			signalled <- time.Now()
			_ = syscall.Kill(h.pid, syscall.SIGTERM)
		}()
	}, "apply")
	if waited := time.Since(<-signalled); waited > taken*time.Second/2 {
		t.Errorf("the rotation went on for %s after the signal", waited)
	}
	if code != 1 || stdout != "" || !strings.Contains(stderr, "SIGTERM received before any change; nothing was changed") {
		t.Fatalf("exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	if dirs := h.backupDirs(); len(dirs) != taken || !reflect.DeepEqual(h.snapshot(), before) || len(h.serviceCalls()) != 0 {
		t.Fatalf("the rotation changed something: %d backups", len(dirs))
	}
}
