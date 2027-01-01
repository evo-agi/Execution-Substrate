package scripts_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// newStore leaves what `vault_setup.sh init` does on a host whose services
// sign through the store: settings of a new store, whose keys have the names
// that the earlier store's first keys had, and other public halves.
func (h *rotationHost) newStore(roles ...string) {
	h.t.Helper()
	for _, role := range roles {
		public, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			h.t.Fatal(err)
		}
		h.editStore(role, func(d map[string]any) {
			d["signing_keys"] = []any{map[string]any{"name": role + "-signing-1", "public_key_hex": hex.EncodeToString(public)}}
		})
	}
}

// refuses runs command and requires that it refuses for a problem that holds
// want, and changes nothing.
func (h *rotationHost) refuses(want string, command ...string) {
	h.t.Helper()
	before, backups := h.snapshot(), h.backupDirs()
	stdout, stderr, code := h.run(command...)
	report := h.report(stdout, stderr, code)
	if problems := fmt.Sprint(report["problems"]); code != 1 || !strings.Contains(problems, want) {
		h.t.Fatalf("%v exit %d with the problems %s, want one that says %q", command, code, problems, want)
	}
	if !reflect.DeepEqual(h.snapshot(), before) || !reflect.DeepEqual(h.backupDirs(), backups) || len(h.serviceCalls()) != 0 {
		h.t.Fatalf("%v refused, and changed the host", command)
	}
}

// TestSigningKeyRotationMovesAHostToANewStore: after a new store, AGS and EGS
// have keys that it does not have. The rotation says so and names the way,
// which works while the services run without being able to sign, and when they
// do not run. The host then has the new store's keys, and trusts the old ones
// nowhere: somebody may have a copy of them.
func TestSigningKeyRotationMovesAHostToANewStore(t *testing.T) {
	t.Parallel()

	for name, services := range map[string]func(t *testing.T, h *rotationHost){
		"the services run and cannot sign": func(_ *testing.T, h *rotationHost) { h.mark("unhealthy-before-es-start") },
		"the services do not run": func(_ *testing.T, h *rotationHost) {
			h.mark("unhealthy-before-es-start")
			h.stopListeners()
			h.waitAccepting("egs", false)
			for _, unit := range []string{"ars", "egs", "ags", "es"} {
				h.mark("inactive-" + unit)
			}
			h.markWith("stopped-state-egs", "failed")
			h.markWith("stopped-state-ags", "activating")
			h.mark("start-limit-ars")
			h.mark("start-limit-egs")
			h.mark("start-limit-ags")
			h.mark("start-limit-es")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newRotationHost(t)
			h.newStore("ags", "egs")
			services(t, h)
			before := h.snapshot()
			for _, role := range []string{"ags", "egs"} {
				inUse := h.doc(role)["signer"].(map[string]any)["public_key_hex"].(string)
				for _, command := range []string{"check", "apply"} {
					h.refuses(role+".json signs with "+role+"-signing-1, which is not among the keys in /etc/execution-substrate/secret-store/"+role+
						".json. None there has its public key "+inUse+
						". When `scripts/vault_setup.sh init` has made a new store since that key was made, run this again with --new-store", command)
				}
			}

			stdout, stderr, code := h.run("check", "--new-store")
			report := h.report(stdout, stderr, code)
			changes := fmt.Sprint(report["changes"])
			if code != 0 || report["result"] != "ready" || report["new_store"] != true || len(h.serviceCalls()) != 0 || !reflect.DeepEqual(h.snapshot(), before) {
				t.Fatalf("check --new-store exit %d result %v problems %v\nstderr %s", code, report["result"], report["problems"], stderr)
			}
			for _, want := range []string{
				"ags.json signer: the AGS key ags-signing-1 instead of ags-signing-1 of another secret store",
				"egs.json signer: the EGS key egs-signing-1 instead of egs-signing-1 of another secret store",
				"revoked_signers: add ags-key-1",
				"a rollback puts back keys that the present secret store does not have",
			} {
				if !strings.Contains(changes, want) {
					t.Errorf("check --new-store does not say %q: %s", want, changes)
				}
			}

			stdout, stderr, code = h.run("apply", "--new-store")
			report = h.report(stdout, stderr, code)
			if code != 0 || report["result"] != "rotated" {
				t.Fatalf("apply --new-store exit %d result %v failure %v problems %v\nstderr %s", code, report["result"], report["failure"], report["problems"], stderr)
			}
			agsPublic, agsID := h.rotatedSigner("ags")
			egsPublic, egsID := h.rotatedSigner("egs")
			policy := h.doc("egs")["runtime_trust"].(map[string]any)["signer_policy"].(map[string]any)
			if !reflect.DeepEqual(policy["allowed_signers"], []any{agsID}) || !reflect.DeepEqual(policy["revoked_signers"], []any{"ags-key-1"}) {
				t.Errorf("EGS allows and revokes %v, want the new AGS key and the old one", policy)
			}
			agsKey := map[string]any{"algorithm": "ed25519", "key_id": agsID, "public_key_hex": agsPublic}
			if got, want := h.doc("es")["verification"], map[string]any{
				"trust_model":            map[string]any{"algorithm": "ed25519", "key_id": egsID, "public_key_hex": egsPublic},
				"provenance":             agsKey,
				"derivation_attestation": agsKey, "workload_identity_binding": agsKey,
			}; !reflect.DeepEqual(got, want) {
				t.Errorf("ES verifies with %v, want %v", got, want)
			}
			if got := string(h.read(rotationIndex)); got != "{}\n" {
				t.Errorf("ARS's index is %q, want an empty one", got)
			}
			if got := strings.Join(h.serviceCalls(), " | "); got != rotationOrder {
				t.Errorf("apply --new-store ran %q, want %q", got, rotationOrder)
			}
			h.requireReady()
			stdout, stderr, code = h.run("check")
			if report := h.report(stdout, stderr, code); report["new_store"] != false {
				t.Errorf("the report of check without --new-store says new_store %v", report["new_store"])
			}
		})
	}
}

// TestSigningKeyRotationTakesNewStoreOnlyForANewStore: --new-store gives up
// none of the other rules. It is refused where the ordinary way works, and it
// goes on only with a key that the present store has.
func TestSigningKeyRotationTakesNewStoreOnlyForANewStore(t *testing.T) {
	t.Parallel()

	const leaveOut = "neither AGS nor EGS signs with a key of another secret store: leave out --new-store"
	for _, c := range []struct {
		name    string
		arrange func(t *testing.T, h *rotationHost)
		want    string
	}{
		{"the store has both keys", func(*testing.T, *rotationHost) {}, leaveOut},
		{"both keys are in the files", func(_ *testing.T, h *rotationHost) { h.keysInConfigs() }, leaveOut},
		{"EGS uses the newest key of the new store", func(_ *testing.T, h *rotationHost) {
			h.newStore("ags")
			h.editStore("egs", func(d map[string]any) { d["signing_keys"] = d["signing_keys"].([]any)[:1] })
		}, "egs.json signs with egs-signing-1, the newest key in"},
		{"the store has AGS's key under another name", func(_ *testing.T, h *rotationHost) {
			h.newStore("egs")
			h.editStore("ags", func(d map[string]any) { d["signing_keys"].([]any)[0].(map[string]any)["name"] = "ags-signing-7" })
		}, "ags.json calls its key ags-signing-1, and /etc/execution-substrate/secret-store/ags.json calls it ags-signing-7"},
		{"EGS revokes the new store's AGS key", func(t *testing.T, h *rotationHost) {
			h.newStore("ags", "egs")
			public, err := hex.DecodeString(h.storeKeys("ags")[0].(map[string]any)["public_key_hex"].(string))
			if err != nil {
				t.Fatal(err)
			}
			h.edit("egs", func(d map[string]any) {
				d["runtime_trust"].(map[string]any)["signer_policy"].(map[string]any)["revoked_signers"] = []any{"ags-" + sha256Hex(public)[:16]}
			})
		}, "the key that AGS would get: make another with"},
		{"the new store has no finished key", func(_ *testing.T, h *rotationHost) {
			h.newStore("ags", "egs")
			h.editStore("ags", func(d map[string]any) { d["unfinished_signing_key"] = "ags-signing-2" })
		}, "names a signing key that is not finished"},
		{"AGS runs and sees another config than the host has", func(_ *testing.T, h *rotationHost) {
			h.newStore("ags", "egs")
			h.mark("unhealthy")
			h.showRoot("ags", h.otherRoot())
		}, "ags sees another file at /etc/execution-substrate/ags.json than the host has there"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := newRotationHost(t)
			c.arrange(t, h)
			h.refuses(c.want, "check", "--new-store")
			h.refuses(c.want, "apply", "--new-store")
		})
	}
	// One of the two moved already, for example by hand.
	t.Run("only AGS signs with a key of another store", func(t *testing.T) {
		t.Parallel()
		h := newRotationHost(t)
		h.newStore("ags")
		stdout, stderr, code := h.run("apply", "--new-store")
		if report := h.report(stdout, stderr, code); code != 0 || report["result"] != "rotated" {
			t.Fatalf("apply --new-store exit %d problems %v\nstderr %s", code, report["problems"], stderr)
		}
		h.rotatedSigner("ags")
		h.rotatedSigner("egs")
	})
	// The way to the new store can be another one than that to the old.
	t.Run("the new store has another address", func(t *testing.T) {
		t.Parallel()
		h := newRotationHost(t)
		h.newStore("ags", "egs")
		for _, role := range []string{"ags", "egs"} {
			h.editStore(role, func(d map[string]any) { d["secret_store"].(map[string]any)["base_url"] = "https://127.0.0.1:8300" })
		}
		stdout, stderr, code := h.run("apply", "--new-store")
		if report := h.report(stdout, stderr, code); code != 0 || report["result"] != "rotated" {
			t.Fatalf("apply --new-store exit %d problems %v\nstderr %s", code, report["problems"], stderr)
		}
		for _, role := range []string{"ags", "egs"} {
			if got, want := h.doc(role)["secret_store"], h.storeDoc(role)["secret_store"]; !reflect.DeepEqual(got, want) {
				t.Errorf("%s.json secret_store is %v, want %v", role, got, want)
			}
		}
	})
}

// TestSigningKeyRotationToANewStoreCanBeTriedAgain: when the services do not
// start with the new store's keys, for example because Vault is sealed, the
// configs are put back, and the same command works later.
func TestSigningKeyRotationToANewStoreCanBeTriedAgain(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	h.newStore("ags", "egs")
	h.mark("unhealthy")
	h.mark("fail-restart-ags-always")
	before, env := h.snapshot(), h.env
	h.env = append(h.env, "SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=2")
	stdout, stderr, code := h.run("apply", "--new-store")
	h.env = env
	if report := h.report(stdout, stderr, code); code != 1 || report["result"] != "rolled_back_unhealthy" || !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatalf("apply --new-store exit %d result %v, want the configs and the index put back\nstderr %s", code, report["result"], stderr)
	}
	h.unmark("unhealthy")
	h.unmark("fail-restart-ags-always")
	h.mark("start-limit-ags")
	stdout, stderr, code = h.run("apply", "--new-store")
	if report := h.report(stdout, stderr, code); code != 0 || report["result"] != "rotated" {
		t.Fatalf("the second apply --new-store exit %d problems %v failure %v\nstderr %s", code, report["problems"], report["failure"], stderr)
	}
	h.rotatedSigner("ags")
	h.rotatedSigner("egs")
}
