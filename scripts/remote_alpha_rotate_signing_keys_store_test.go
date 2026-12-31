package scripts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// movedAway is how a message ends that offers to move a backup away: without
// the backup nothing refuses the keys that its rotation replaced.
func movedAway(backup string) string {
	return "move " + backup + " out of /" + rotationBackupRoot + ", and see for yourself that neither service gets a key again that this rotation replaced: after that a check can miss it"
}

// TestSigningKeyRotationTakesNoKeyBackThatItReplaced: after a way back to an
// earlier store, the newest key there can be one that a rotation has replaced,
// for example because somebody else had it. EGS's list of revoked AGS keys
// does not show that for an EGS key, nor for an AGS key whose ID was given by
// hand, as in the example configuration. Every backup counts, not the latest
// alone, and also one whose copies of AGS's and EGS's configuration are damaged
// or were deleted by the operator.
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
	h.makeNextKeys()
	h.apply()
	if err := os.Remove(filepath.Join(h.state, "calls.log")); err != nil {
		t.Fatal(err)
	}
	for role, doc := range earlier {
		h.writeJSON(rotationStorePaths[role], doc, 0o644)
	}
	requireRefusals := func() {
		t.Helper()
		for _, role := range []string{"ags", "egs"} {
			h.refuses(role+".json would get "+role+"-signing-1 again, the key that the rotation with the backup "+backup+
				" replaced: make another with `scripts/vault_setup.sh configure --new-signing-key "+role+"`", "check", "--new-store")
		}
	}
	// Whether it is the first backup or the last one makes no difference. Only
	// the time in its name says which: two rotations here can share a second.
	for _, at := range []string{"20000101T000000Z", "99991231T235959Z"} {
		_, keyID, _ := strings.Cut(filepath.Base(backup), "-")
		renamed := "/" + rotationBackupRoot + "/" + at + "-" + keyID
		if err := os.Rename(h.path(backup), h.path(renamed)); err != nil {
			t.Fatal(err)
		}
		backup = renamed
		requireRefusals()
	}
	for _, change := range []func(path string) error{
		func(path string) error {
			return os.WriteFile(path, []byte(`{"signer": {"public_key_hex": ""}}`), 0o600)
		},
		func(path string) error { return os.Remove(path) },
	} {
		for _, role := range []string{"ags", "egs"} {
			if err := change(h.path(backup + "/" + role + ".json")); err != nil {
				t.Fatal(err)
			}
			requireRefusals()
		}
	}
	h.makeNextKey("ags")
	h.refuses("egs.json would get egs-signing-1 again", "apply", "--new-store")
	h.makeNextKey("egs")
	stdout, stderr, code = h.run("apply", "--new-store")
	if report := h.report(stdout, stderr, code); code != 0 || report["result"] != "rotated" {
		t.Fatalf("apply --new-store with new keys exit %d problems %v\nstderr %s", code, report["problems"], stderr)
	}
}

// TestSigningKeyRotationNamesABackupThatDoesNotSayWhichKeysTheServicesHad: a
// key that a service would get again could be among them. Damage must not make
// one look like another key.
func TestSigningKeyRotationNamesABackupThatDoesNotSayWhichKeysTheServicesHad(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	backup := "/" + rotationBackupRoot + "/" + filepath.Base(h.apply()["backup_dir"].(string))
	copied, manifest := backup+"/es.json", backup+"/manifest.json"
	whole := map[string]string{copied: mustRead(t, h.path(copied)), manifest: mustRead(t, h.path(manifest))}
	h.requireReady()
	if err := os.Remove(filepath.Join(h.state, "calls.log")); err != nil {
		t.Fatal(err)
	}
	put := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(h.path(name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	requireRefusals := func(why string) {
		t.Helper()
		for _, command := range []string{"check", "apply"} {
			h.refuses("[cannot tell which keys the rotation with the backup "+backup+" took from AGS and EGS: "+why+
				"; put that right. If nobody can, "+movedAway(backup)+"]", command)
		}
	}
	var doc struct {
		Verification map[string]struct {
			PublicKeyHex string `json:"public_key_hex"`
		} `json:"verification"`
	}
	if err := json.Unmarshal([]byte(whole[copied]), &doc); err != nil {
		t.Fatal(err)
	}
	key := doc.Verification["trust_model"].PublicKeyHex
	other := "0" + key[1:]
	if other == key {
		other = "1" + key[1:]
	}

	const notThatCopy = "/es.json is not the copy that manifest.json there describes"
	for _, damaged := range []string{"", key[:62], strings.ToUpper(key), other} {
		put(copied, strings.ReplaceAll(whole[copied], key, damaged))
		requireRefusals(backup + notThatCopy)
	}
	put(copied, whole[copied][:len(whole[copied])/2])
	requireRefusals(backup + notThatCopy)
	put(copied, whole[copied])
	for _, damaged := range []string{"{}", `{"files": 1}`, `{"files": [1]}`, strings.ReplaceAll(whole[manifest], "es.json", "other.json"),
		strings.ReplaceAll(whole[manifest], "ags.json", "es.json")} {
		put(manifest, damaged)
		requireRefusals(backup + notThatCopy)
	}
	// Copies that their manifest describes, and that never named both keys.
	for _, content := range []string{"{}", `{"verification": null}`, strings.ReplaceAll(whole[copied], "trust_model", "other"),
		strings.ReplaceAll(whole[copied], key, ""), strings.ReplaceAll(whole[copied], key, strings.ToUpper(key))} {
		put(copied, content)
		put(manifest, strings.ReplaceAll(whole[manifest], sha256Hex([]byte(whole[copied])), sha256Hex([]byte(content))))
		requireRefusals(copied + " does not name the keys of AGS and EGS")
	}
	put(manifest, whole[manifest])
	if err := os.Remove(h.path(copied)); err != nil {
		t.Fatal(err)
	}
	requireRefusals("cannot open " + copied + ": No such file or directory")
	put(copied, whole[copied])
	if err := os.Remove(h.path(manifest)); err != nil {
		t.Fatal(err)
	}
	requireRefusals(backup + notThatCopy)
	put(manifest, whole[manifest])
	h.requireReady()
}

// TestSigningKeyRotationNamesARecordThatDoesNotSayHowItEnded: a rotation that
// did not put everything back must not pass for one that did.
func TestSigningKeyRotationNamesARecordThatDoesNotSayHowItEnded(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	backup := "/" + rotationBackupRoot + "/" + filepath.Base(h.apply()["backup_dir"].(string))
	// Every backup counts: an older one and a newer one that are whole do not
	// hide this one.
	for _, at := range []string{"20000101T000000Z", "99991231T235959Z"} {
		if err := os.CopyFS(h.path(rotationBackupRoot+"/"+at+"-ags-0123456789abcdef"), os.DirFS(h.path(backup))); err != nil {
			t.Fatal(err)
		}
	}
	h.makeNextKeys()
	if err := os.Remove(filepath.Join(h.state, "calls.log")); err != nil {
		t.Fatal(err)
	}
	summary := h.path(backup + "/summary.json")
	whole := mustRead(t, summary)
	for _, result := range []string{`""`, "null", `"rollback_faile"`, `["rotated"]`} {
		if err := os.WriteFile(summary, []byte(strings.Replace(whole, `"result": "rotated"`, `"result": `+result, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, command := range []string{"check", "apply"} {
			h.refuses("[the last record of "+backup+" does not say how its rotation or rollback ended; put that file right, or, once the host is settled by hand, "+
				movedAway(backup)+"]", command)
		}
	}
	if err := os.WriteFile(summary, []byte(whole), 0o600); err != nil {
		t.Fatal(err)
	}
	h.requireReady()
}

// TestSigningKeyRotationGivesOneAdviceForABackupWithoutAnEnd: no rotation used
// it, or its end is not known. What it says about keys comes later.
func TestSigningKeyRotationGivesOneAdviceForABackupWithoutAnEnd(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	requireOne := func(want string) {
		t.Helper()
		h.refuses(want, "check")
		stdout, stderr, code := h.run("check")
		if problems, _ := h.report(stdout, stderr, code)["problems"].([]any); len(problems) != 1 {
			t.Fatalf("check has %d problems, want 1: %v", len(problems), problems)
		}
	}
	folder := h.path(rotationBackupRoot + "/.incomplete-20260101T000000Z-ags-0123456789abcdef")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "egs.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	requireOne("removes it]")
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.path(rotationBackupRoot+"/notes"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	requireOne(movedAway("/"+rotationBackupRoot+"/notes") + "]")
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
