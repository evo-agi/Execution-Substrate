package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	arsstore "execution-substrate/ars/store"
	"execution-substrate/internal/contracts/evidence"
	"execution-substrate/internal/secretstore/secretstoretest"
	"execution-substrate/internal/testutil"
)

// The fixture files testdata/registry_*.json are what the AGS of trunk_dev
// f173058 (claims schema v1) wrote into a real ARS: two artifacts of the same
// payload, one published by operator/local and one, with another intent digest,
// mount targets and network access, by service/control-plane, a caller that
// has since been retired; the recording is signed, so its name stays. The index and
// the blobs (each named by its SHA-256) hold claims schema v1, hence _v1;
// registry_key.json is that AGS's public provenance key. The test writes them
// into a fresh ARS. The v1 and v2 digests below were computed independently
// (Python hashlib over the written-out projections). claimsV1Registry is the
// folder that holds them, named from the repository root (package testutil
// says why).
var claimsV1Registry = testutil.Path("scripts/internal/revocationcarryover/testdata")

const (
	operatorV1Digest     = "sha256:0b9d943be2ba9194efb91cdb0c9c4b9f3b1e44999e3a47abffb583ee497df3b0"
	controlPlaneV1Digest = "sha256:db6599957fafa7982d784b6e3fa68a1aa1cd1eda45b9634d22057304ba29f7cb"
	operatorV2Digest     = "sha256:51ba4c081a7f2c2ec56653c0e5ba2494861a6be7dd0a1c4c7338bd57765d960e"
	controlPlaneV2Digest = "sha256:483427555d13471bfd9a49ed992abd02cbd110a00f1744f05c43c4ba4eb33257"
	operatorPrincipal    = "spiffe://execution.internal/operator/local"
	controlPlanePrinc    = "spiffe://execution.internal/service/control-plane"
	unknownDigest        = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

	// egsPrivateKeyMarker is a private key in an egs.json from before the
	// secret store; no output may hold it.
	egsPrivateKeyMarker = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00"

	// otherVerificationKeyHex is the public key of the Ed25519 seed
	// 0x00, 0x01, ..., 0x1f: the key of es.json's verification parts the
	// command does not read.
	otherVerificationKeyHex = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
	// knownAGSKeyHex is the public key of the seed 0x11 repeated, the AGS key
	// the repository's example configurations once published
	// (internal/knownkeys).
	knownAGSKeyHex = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
)

type indexEntry struct {
	ArtifactDigest   string `json:"artifact_digest"`
	DiscoveryDigest  string `json:"discovery_digest"`
	DescriptorDigest string `json:"descriptor_digest"`
	CreatedAt        string `json:"created_at"`
}

type fixture struct {
	t         *testing.T
	dir       string
	rootDir   string
	indexPath string
	egsPath   string
	arsPath   string
	esPath    string
	backups   string
	store     *arsstore.FilesystemStore
	keyID     string
	keyHex    string
	pki       pki
	egs       runningEGS
	egsStore  *secretstoretest.Server
	egsKey    ed25519.PublicKey
	egsPort   int // when not 0, EGS listens on this port on every start, as on the host
	clock     uint64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{
		t:         t,
		dir:       dir,
		rootDir:   filepath.Join(dir, "ars-data", "blobs"),
		indexPath: filepath.Join(dir, "ars-data", "index.json"),
		egsPath:   filepath.Join(dir, "egs.json"),
		arsPath:   filepath.Join(dir, "ars.json"),
		esPath:    filepath.Join(dir, "es.json"),
		backups:   filepath.Join(dir, "signing-key-backups"),
	}
	if err := os.MkdirAll(f.rootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f.pki = writePKI(t, filepath.Join(dir, "tls"))
	f.installSystemctl()
	f.egsStore = secretstoretest.NewServer(t, "egs")
	f.egsKey = f.egsStore.Memory.AddSigningKey("egs-signing-1")
	t.Cleanup(f.stopEGS)
	store, err := arsstore.NewFilesystemStore(f.rootDir)
	if err != nil {
		t.Fatal(err)
	}
	f.store = store
	blobs, err := filepath.Glob(filepath.Join(claimsV1Registry, "registry_blob_*_v1.json"))
	if err != nil || len(blobs) == 0 {
		t.Fatalf("no registry blob fixtures in %s: %v", claimsV1Registry, err)
	}
	for _, blob := range blobs {
		f.writeBlob(mustRead(t, blob))
	}
	writeFile(t, f.indexPath, mustRead(t, filepath.Join(claimsV1Registry, "registry_index_v1.json")))
	var key struct {
		KeyID  string `json:"ags_key_id"`
		KeyHex string `json:"ags_public_key_hex"`
	}
	if err := json.Unmarshal(mustRead(t, filepath.Join(claimsV1Registry, "registry_key.json")), &key); err != nil {
		t.Fatal(err)
	}
	f.keyID, f.keyHex = key.KeyID, key.KeyHex
	writeJSON(t, f.arsPath, map[string]any{
		"http":    map[string]any{"bind_address": "127.0.0.1", "port": 8442},
		"storage": map[string]any{"root_dir": f.rootDir, "index_file": f.indexPath},
	})
	f.writeESConfig(f.esPath, f.keyID, f.keyHex)
	f.revoke()
	return f
}

func (f *fixture) writeBlob(data []byte) string {
	f.t.Helper()
	digest := arsstore.DigestBytes(data)
	if _, err := f.store.Write(digest, data); err != nil {
		f.t.Fatal(err)
	}
	return digest
}

// writeESConfig writes at path an es.json that ES's own loader accepts, with
// the given provenance key: a signing key backup's copy is a whole es.json
// too. dependencies.execution_governance reaches the running EGS with ES's
// client certificate, and verification.trust_model is EGS's signing key, so
// ES itself starts from the host's es.json (TestReadsEGSsListExactlyWhenESDoes).
// The parts the command does not read differ from the ones it reads in every
// field, so a reader of the wrong part goes wrong.
func (f *fixture) writeESConfig(path, keyID, keyHex string) {
	f.t.Helper()
	otherKey := map[string]any{"algorithm": "ed25519", "key_id": "es-other-key", "public_key_hex": otherVerificationKeyHex}
	writeJSON(f.t, path, map[string]any{
		"http":          map[string]any{"bind_address": "127.0.0.1", "port": 0, "read_timeout_seconds": 5, "write_timeout_seconds": 5, "shutdown_timeout_seconds": 5},
		"tls":           map[string]any{"cert_file": f.pki.egsCertPath, "key_file": f.pki.egsKeyPath, "client_ca_file": f.pki.caPath},
		"security":      map[string]any{"bootstrap_issuer_common_name": bootstrapIssuerCN},
		"authorization": map[string]any{"allowed_spiffe_path_prefixes": []string{"operator/local"}},
		"dependencies": map[string]any{
			"artifact_registry": map[string]any{
				"base_url":         "https://127.0.0.1:1",
				"server_name":      "server.artifact-registry.internal",
				"client_cert_file": f.pki.otherCertPath,
				"client_key_file":  f.pki.otherKeyPath,
				"root_ca_file":     f.pki.otherCAPath,
				"timeout_seconds":  3,
			},
			"execution_governance": f.egsDependencyConfig(),
		},
		"runtime_config": map[string]any{"workload_zone_vault_config_ref": map[string]any{"digest": "sha256:" + strings.Repeat("0123456789abcdef", 4)}},
		"verification": map[string]any{
			"trust_model":               map[string]any{"algorithm": "ed25519", "key_id": egsSignerKeyID, "public_key_hex": hex.EncodeToString(f.egsKey)},
			"provenance":                map[string]any{"algorithm": "ed25519", "key_id": keyID, "public_key_hex": keyHex},
			"derivation_attestation":    otherKey,
			"workload_identity_binding": otherKey,
		},
		"workload_vault_auth": map[string]any{"default_mode": "vault_identity_jwt"},
	})
}

func (f *fixture) index() map[string]indexEntry {
	f.t.Helper()
	var entries map[string]indexEntry
	if err := json.Unmarshal(mustRead(f.t, f.indexPath), &entries); err != nil {
		f.t.Fatal(err)
	}
	return entries
}

func (f *fixture) writeIndex(entries map[string]indexEntry) {
	f.t.Helper()
	writeJSON(f.t, f.indexPath, entries)
}

func (f *fixture) readJSONBlob(digest string) map[string]any {
	f.t.Helper()
	data, err := f.store.Read(digest)
	if err != nil {
		f.t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(data, &value); err != nil {
		f.t.Fatal(err)
	}
	return value
}

// rewrite replaces the record the index holds for artifactDigest with one
// whose evidence and discovery record went through the given changes, as an
// ARS whose store or index was changed would serve it.
func (f *fixture) rewrite(artifactDigest string, changeEvidence, changeDiscovery func(map[string]any)) {
	f.t.Helper()
	entries := f.index()
	entry := entries[artifactDigest]
	discovery := f.readJSONBlob(entry.DiscoveryDigest)
	evidenceDigest := discovery["evidence"].(map[string]any)["digest"].(string)
	if changeEvidence != nil {
		artifactEvidence := f.readJSONBlob(evidenceDigest)
		changeEvidence(artifactEvidence)
		discovery["evidence"].(map[string]any)["digest"] = f.writeBlob(mustMarshal(f.t, artifactEvidence))
	}
	if changeDiscovery != nil {
		changeDiscovery(discovery)
	}
	entry.DiscoveryDigest = f.writeBlob(mustMarshal(f.t, discovery))
	entries[artifactDigest] = entry
	f.writeIndex(entries)
}

func (f *fixture) run(extra ...string) (int, string, string) {
	f.t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(f.args(extra...), &stdout, &stderr)
	f.requireNoPrivateKey(stdout.String(), stderr.String())
	return code, stdout.String(), stderr.String()
}

// args is the command line run uses: the fixture's paths, then extra.
func (f *fixture) args(extra ...string) []string {
	return append([]string{"-egs-config", f.egsPath, "-ars-config", f.arsPath, "-es-config", f.esPath, "-signing-key-backups", f.backups}, extra...)
}

func (f *fixture) requireNoPrivateKey(outputs ...string) {
	f.t.Helper()
	for _, out := range outputs {
		if strings.Contains(out, egsPrivateKeyMarker) {
			f.t.Fatalf("output holds EGS's private key:\n%s", out)
		}
	}
}

func requireLines(t *testing.T, out string, want ...string) {
	t.Helper()
	lines := strings.Split(out, "\n")
	for _, line := range want {
		found := false
		for _, have := range lines {
			if have == line {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("output lacks the line %q:\n%s", line, out)
		}
	}
}

func TestCarriesOverRecordsTheBaseAGSSealed(t *testing.T) {
	f := newFixture(t)
	f.revoke(operatorV1Digest, controlPlaneV1Digest)
	code, out, errOut := f.run()
	if code != 1 || errOut != "" {
		t.Fatalf("exit %d, stderr %q, want 1 and nothing on stderr:\n%s", code, errOut, out)
	}
	requireLines(t, out,
		"registry current: "+f.indexPath+", 2 records, AGS key "+f.keyID,
		"signing key backups: none ("+f.backups+" does not exist)",
		"to add: "+operatorV2Digest+" (carries over "+operatorV1Digest+", publisher "+operatorPrincipal+", registry current)",
		"to add: "+controlPlaneV2Digest+" (carries over "+controlPlaneV1Digest+", publisher "+controlPlanePrinc+", registry current)",
		"revoked artifact digests: 2; carried over: 0; already claims schema v2: 0; to add: 2; not found: 0; lapse allowed: 0; refused: 0; not served: 0",
		`not yet carried over: add each "to add" digest with step 2 of the Revoke runbook, restart EGS and then ES, and run this again`,
	)

	f.revoke(operatorV1Digest, controlPlaneV1Digest, operatorV2Digest, controlPlaneV2Digest)
	code, out, errOut = f.run()
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q, want 0 once both are added:\n%s", code, errOut, out)
	}
	requireLines(t, out,
		"carried over: "+operatorV1Digest+" -> "+operatorV2Digest+" (publisher "+operatorPrincipal+", registry current)",
		"carried over: "+controlPlaneV1Digest+" -> "+controlPlaneV2Digest+" (publisher "+controlPlanePrinc+", registry current)",
		"revoked artifact digests: 4; carried over: 2; already claims schema v2: 0; to add: 0; not found: 0; lapse allowed: 0; refused: 0; not served: 0",
		"every revoked artifact digest is carried over to claims schema v2 and in effect",
	)
	if strings.Contains(out, "not found: sha256:") || strings.Contains(out, "to add: sha256:") {
		t.Fatalf("the derived digests must count as carried over, not as missing:\n%s", out)
	}

	// Nothing revoked: nothing to carry over.
	f.revoke()
	if code, out, _ = f.run(); code != 0 || !strings.Contains(out, "revoked artifact digests: 0;") {
		t.Fatalf("an empty list: exit %d:\n%s", code, out)
	}
}

// TestCarriesOverASealESTrims: ES's evidence.Verify trims white space around
// the seal's fields, so a record whose seal carries such white space is still
// the AGS's own record.
func TestCarriesOverASealESTrims(t *testing.T) {
	f := newFixture(t)
	f.rewrite(operatorV1Digest, func(e map[string]any) {
		seal := e["seal"].(map[string]any)
		for _, field := range []string{"algorithm", "key_id", "content_digest", "signature"} {
			seal[field] = " " + seal[field].(string) + "\n"
		}
	}, nil)
	f.revoke(operatorV1Digest)
	code, out, errOut := f.run()
	if code != 1 || errOut != "" {
		t.Fatalf("exit %d, stderr %q, want 1:\n%s", code, errOut, out)
	}
	requireLines(t, out, "to add: "+operatorV2Digest+" (carries over "+operatorV1Digest+", publisher "+operatorPrincipal+", registry current)")
}

func TestRefusesARecordThatFailsACheck(t *testing.T) {
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := func(artifactEvidence map[string]any) map[string]any {
		return artifactEvidence["claims"].(map[string]any)["package"].(map[string]any)["identity"].(map[string]any)
	}
	cases := []struct {
		name   string
		change func(f *fixture)
		want   string
	}{
		{"publisher changed after sealing", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) {
				e["claims"].(map[string]any)["package"].(map[string]any)["publication"].(map[string]any)["invoker"].(map[string]any)["principal"] = "spiffe://execution.internal/user/mallory"
			}, nil)
		}, "content digest mismatch"},
		{"network access changed after sealing", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) {
				e["claims"].(map[string]any)["admission"].(map[string]any)["execution"].(map[string]any)["access"].(map[string]any)["network_access"] = true
			}, nil)
		}, "content digest mismatch"},
		{"content digest recomputed for a changed record", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) {
				e["claims"].(map[string]any)["package"].(map[string]any)["publication"].(map[string]any)["builder_service"] = "someone-else"
				canonical := []byte(`{"schema_version":"v1"}`)
				e["seal"].(map[string]any)["content_digest"] = evidence.ContentDigest(canonical)
			}, nil)
		}, "content digest mismatch"},
		{"a v1 record missing a required claim", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) {
				e["claims"].(map[string]any)["package"].(map[string]any)["publication"].(map[string]any)["builder_service"] = ""
			}, nil)
		}, "claims.package.publication.builder_service is required"},
		{"another record's seal", func(f *fixture) {
			other := f.readJSONBlob(f.readJSONBlob(f.index()[controlPlaneV1Digest].DiscoveryDigest)["evidence"].(map[string]any)["digest"].(string))
			f.rewrite(operatorV1Digest, func(e map[string]any) { e["seal"] = other["seal"] }, nil)
		}, "content digest mismatch"},
		{"sealed by another key", func(f *fixture) {
			f.writeESConfig(f.esPath, f.keyID, hex.EncodeToString(otherPublic))
		}, "signature verification failed"},
		{"sealed under another key ID", func(f *fixture) {
			f.writeESConfig(f.esPath, "ags-other", f.keyHex)
		}, `sealed with key "` + "ags-artifact-fact-signer" + `", not the registry's AGS key "ags-other"`},
		{"signature not base64", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) { e["seal"].(map[string]any)["signature"] = "%%%" }, nil)
		}, "decode signature"},
		{"sealed with another algorithm", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) { e["seal"].(map[string]any)["algorithm"] = "rsa" }, nil)
		}, "unexpected signing algorithm"},
		{"index entry names another artifact's record", func(f *fixture) {
			entries := f.index()
			entry := entries[operatorV1Digest]
			entry.DiscoveryDigest = entries[controlPlaneV1Digest].DiscoveryDigest
			entries[operatorV1Digest] = entry
			f.writeIndex(entries)
		}, "names artifact " + controlPlaneV1Digest},
		{"evidence claims another artifact digest", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) { identity(e)["artifact_digest"] = controlPlaneV1Digest }, nil)
		}, "claims artifact " + controlPlaneV1Digest},
		{"digest is not the v1 digest of the identity", func(f *fixture) {
			intent := "sha256:" + strings.Repeat("ab", 32)
			f.rewrite(operatorV1Digest, func(e map[string]any) { identity(e)["intent_digest"] = intent },
				func(d map[string]any) { d["artifact"].(map[string]any)["intent_digest"] = intent })
		}, "artifact digest " + operatorV1Digest + " is not the claims schema v1 digest of its payload digest, artifact type and intent digest"},
		{"discovery record does not match the evidence", func(f *fixture) {
			f.rewrite(operatorV1Digest, nil, func(d map[string]any) { d["payload"].(map[string]any)["digest"] = unknownDigest })
		}, "does not match the identity of evidence"},
		{"discovery record's artifact type does not match the evidence", func(f *fixture) {
			f.rewrite(operatorV1Digest, nil, func(d map[string]any) { d["artifact"].(map[string]any)["artifact_type"] = "another-type" })
		}, "does not match the identity of evidence"},
		{"discovery record's intent digest does not match the evidence", func(f *fixture) {
			f.rewrite(operatorV1Digest, nil, func(d map[string]any) { d["artifact"].(map[string]any)["intent_digest"] = unknownDigest })
		}, "does not match the identity of evidence"},
		{"evidence's payload digest does not match the discovery record", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) { identity(e)["payload_digest"] = unknownDigest }, nil)
		}, "does not match the identity of evidence"},
		{"evidence's artifact type does not match the discovery record", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) { identity(e)["artifact_type"] = "another-type" }, nil)
		}, "does not match the identity of evidence"},
		{"evidence's intent digest does not match the discovery record", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) { identity(e)["intent_digest"] = unknownDigest }, nil)
		}, "does not match the identity of evidence"},
		{"a v1 record that names a publisher_principal", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) { identity(e)["publisher_principal"] = operatorPrincipal }, nil)
		}, "a claims schema v1 record carries no publisher_principal"},
		{"empty invoker principal", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) {
				e["claims"].(map[string]any)["package"].(map[string]any)["publication"].(map[string]any)["invoker"].(map[string]any)["principal"] = " "
			}, nil)
		}, "claims.package.publication.invoker.principal is empty"},
		{"unknown claims schema", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) { e["claims"].(map[string]any)["schema_version"] = "v3" }, nil)
		}, `has claims schema_version "v3"`},
		{"unknown evidence field", func(f *fixture) {
			f.rewrite(operatorV1Digest, func(e map[string]any) { e["extra"] = true }, nil)
		}, `unknown field "extra"`},
		{"evidence blob changed on disk", func(f *fixture) {
			evidenceDigest := f.readJSONBlob(f.index()[operatorV1Digest].DiscoveryDigest)["evidence"].(map[string]any)["digest"].(string)
			path, err := arsstore.ResolvePath(f.rootDir, evidenceDigest)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, path, append(mustRead(t, path), ' '))
		}, "blob digest mismatch"},
		{"discovery blob changed on disk", func(f *fixture) {
			path, err := arsstore.ResolvePath(f.rootDir, f.index()[operatorV1Digest].DiscoveryDigest)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, path, append(mustRead(t, path), ' '))
		}, "blob digest mismatch"},
		{"discovery record not JSON", func(f *fixture) {
			entries := f.index()
			entry := entries[operatorV1Digest]
			entry.DiscoveryDigest = f.writeBlob([]byte("{"))
			entries[operatorV1Digest] = entry
			f.writeIndex(entries)
		}, "unexpected EOF"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.revoke(operatorV1Digest, controlPlaneV1Digest, controlPlaneV2Digest)
			tc.change(f)
			code, out, errOut := f.run()
			if code != 1 || errOut != "" {
				t.Fatalf("exit %d, stderr %q, want 1:\n%s", code, errOut, out)
			}
			prefix := "refused: " + operatorV1Digest + " in registry current: "
			var refusal string
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, prefix) {
					refusal = line
				}
			}
			if !strings.Contains(refusal, tc.want) {
				t.Fatalf("want a refusal of %s containing %q:\n%s", operatorV1Digest, tc.want, out)
			}
			if strings.Contains(out, operatorV2Digest) {
				t.Fatalf("a refused record must yield no digest:\n%s", out)
			}
			if tc.name == "sealed by another key" || tc.name == "sealed under another key ID" {
				return
			}
			requireLines(t, out, "carried over: "+controlPlaneV1Digest+" -> "+controlPlaneV2Digest+" (publisher "+controlPlanePrinc+", registry current)")
			if !strings.HasPrefix(strings.Split(out, "\n")[len(strings.Split(out, "\n"))-2], "not carried over: ") {
				t.Fatalf("the verdict must say not carried over:\n%s", out)
			}
		})
	}
}

// TestRefusesAV1RecordWhoseIdentityIsNotValid: the schema v2 digest is only
// derived after DeriveArtifactDigest accepts the identity's payload digest,
// artifact type and intent digest.
func TestRefusesAV1RecordWhoseIdentityIsNotValid(t *testing.T) {
	f := newFixture(t)
	f.writeIndex(map[string]indexEntry{})
	const badPayload = "not-a-digest"
	const artifactType = "static-service"
	intent := "sha256:" + strings.Repeat("aa", 32)
	v1Digest := deriveV1ArtifactDigest(badPayload, artifactType, intent)
	evidenceDigest := f.writeBlob(mustMarshal(t, map[string]any{
		"claims": map[string]any{
			"schema_version": "v1",
			"package": map[string]any{
				"identity": map[string]any{
					"artifact_digest": v1Digest,
					"payload_digest":  badPayload,
					"artifact_type":   artifactType,
					"intent_digest":   intent,
				},
				"publication": map[string]any{"invoker": map[string]any{"principal": operatorPrincipal}},
			},
		},
		"seal": map[string]any{},
	}))
	discoveryDigest := f.writeBlob(mustMarshal(t, map[string]any{
		"schema_version": "v1",
		"artifact":       map[string]any{"artifact_digest": v1Digest, "artifact_type": artifactType, "intent_digest": intent},
		"evidence":       map[string]any{"digest": evidenceDigest, "media_type": "application/json"},
		"payload":        map[string]any{"digest": badPayload, "media_type": "application/octet-stream"},
	}))
	f.writeIndex(map[string]indexEntry{v1Digest: {
		ArtifactDigest: v1Digest, DiscoveryDigest: discoveryDigest, CreatedAt: "2026-12-08T00:00:00Z",
	}})
	f.revoke(v1Digest)
	code, out, errOut := f.run()
	if code != 1 || errOut != "" {
		t.Fatalf("exit %d, stderr %q, want 1:\n%s", code, errOut, out)
	}
	requireLines(t, out, "refused: "+v1Digest+" in registry current: evidence "+evidenceDigest+": package identity payload_digest: must be a labeled sha256 digest")
}

func TestReportsARevokedDigestNoRegistryHolds(t *testing.T) {
	f := newFixture(t)
	f.revoke(operatorV1Digest, operatorV2Digest, unknownDigest)
	code, out, _ := f.run()
	if code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, out)
	}
	requireLines(t, out,
		"not found: "+unknownDigest+" is in no registry index read, so no claims schema v2 digest can be derived for it",
		"revoked artifact digests: 3; carried over: 1; already claims schema v2: 0; to add: 0; not found: 1; lapse allowed: 0; refused: 0; not served: 0",
	)
	if strings.Contains(out, "not found: "+operatorV2Digest) {
		t.Fatalf("a digest the carry-over derived is not missing:\n%s", out)
	}

	code, out, _ = f.run("-allow-lapse", unknownDigest)
	if code != 0 {
		t.Fatalf("with -allow-lapse: exit %d, want 0:\n%s", code, out)
	}
	requireLines(t, out,
		"lapse allowed: "+unknownDigest+" is in no registry index read; its revocation matches nothing after the upgrade",
		"every revoked artifact digest is carried over to claims schema v2 and in effect",
	)

	// Each kind of digest that is not on a "not found" line, as the Revoke
	// runbook's refused: bullet lists them: one a registry holds (revoked or
	// not), the schema v2 digest of a revocation already carried over, and
	// one that is in no registry and not revoked.
	notRevoked := "sha256:" + strings.Repeat("2", 64)
	for _, misuse := range []string{operatorV1Digest, controlPlaneV1Digest, operatorV2Digest, notRevoked} {
		code, out, _ = f.run("-allow-lapse", unknownDigest, "-allow-lapse", misuse)
		if code != 1 {
			t.Fatalf("-allow-lapse %s: exit %d, want 1:\n%s", misuse, code, out)
		}
		requireLines(t, out, "refused: -allow-lapse "+misuse+": not a revoked artifact digest that no registry holds")
	}
	code, out, _ = f.run("-allow-lapse", unknownDigest, "-allow-lapse", notRevoked, "-allow-lapse", notRevoked)
	if code != 1 {
		t.Fatalf("a misuse named twice: exit %d, want 1:\n%s", code, out)
	}
	if got := linesWithPrefix(out, "refused: -allow-lapse "+notRevoked+":"); len(got) != 1 {
		t.Fatalf("want one refusal for a misuse named twice, got %q:\n%s", got, out)
	}

	// A digest to add beside one no registry holds asks for both.
	f.revoke(operatorV1Digest, unknownDigest)
	code, out, _ = f.run()
	if code != 1 {
		t.Fatalf("a digest to add beside a missing one: exit %d, want 1:\n%s", code, out)
	}
	requireLines(t, out,
		"to add: "+operatorV2Digest+" (carries over "+operatorV1Digest+", publisher "+operatorPrincipal+", registry current)",
		`not carried over: resolve each "not found" and "refused" line (see the Revoke runbook), add each "to add" digest, and run this again`,
	)

	// A digest to add beside a refused one asks for both.
	f.revoke(operatorV1Digest)
	code, out, _ = f.run("-allow-lapse", notRevoked)
	if code != 1 {
		t.Fatalf("a digest to add beside a refusal: exit %d, want 1:\n%s", code, out)
	}
	requireLines(t, out,
		"to add: "+operatorV2Digest+" (carries over "+operatorV1Digest+", publisher "+operatorPrincipal+", registry current)",
		"refused: -allow-lapse "+notRevoked+": not a revoked artifact digest that no registry holds",
		`not carried over: resolve each "not found" and "refused" line (see the Revoke runbook), add each "to add" digest, and run this again`,
	)

	if code, _, errOut := f.run("-allow-lapse", "sha256:ABC"); code != 2 || !strings.Contains(errOut, "is not sha256: and 64 lower-case hex characters") {
		t.Fatalf("a malformed -allow-lapse: exit %d, stderr %q, want 2", code, errOut)
	}
}

func TestFindsARecordAKeyRotationRetired(t *testing.T) {
	f := newFixture(t)
	f.revoke(operatorV1Digest, controlPlaneV1Digest)

	// A rotation moved the index into its backup with the ES config holding
	// the retired key, and left an empty index and a new key behind.
	backup := filepath.Join(f.backups, "20261120T120000Z-ags-new")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	entries := f.index()
	writeJSON(t, filepath.Join(backup, backupIndexName), entries)
	f.writeESConfig(filepath.Join(backup, backupESConfigName), f.keyID, f.keyHex)
	newPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.writeESConfig(f.esPath, "ags-new", hex.EncodeToString(newPublic))
	// The operator's record is also in the current index, as after a
	// republish under the new key; it is checked with the new key and
	// refused, while the backup's copy carries over.
	f.writeIndex(map[string]indexEntry{operatorV1Digest: entries[operatorV1Digest]})

	incomplete := filepath.Join(f.backups, ".incomplete-20261121T000000Z-ags-x")
	rolledBack := filepath.Join(f.backups, "20261119T000000Z-ags-y")
	for _, dir := range []string{incomplete, rolledBack} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.writeESConfig(filepath.Join(rolledBack, backupESConfigName), f.keyID, f.keyHex)

	code, out, errOut := f.run()
	if code != 1 || errOut != "" {
		t.Fatalf("exit %d, stderr %q:\n%s", code, errOut, out)
	}
	requireLines(t, out,
		"registry current: "+f.indexPath+", 1 records, AGS key ags-new",
		"registry skipped: "+incomplete+" (an incomplete backup)",
		"registry skipped: "+rolledBack+" (holds no ars-index.json: that rotation did not retire the index)",
		"registry 20261120T120000Z-ags-new: "+filepath.Join(backup, backupIndexName)+", 2 records, AGS key "+f.keyID,
		"to add: "+operatorV2Digest+" (carries over "+operatorV1Digest+", publisher "+operatorPrincipal+", registry 20261120T120000Z-ags-new)",
		"to add: "+controlPlaneV2Digest+" (carries over "+controlPlaneV1Digest+", publisher "+controlPlanePrinc+", registry 20261120T120000Z-ags-new)",
	)
	if !strings.Contains(out, "refused: "+operatorV1Digest+" in registry current: ") {
		t.Fatalf("the current index's copy, sealed with the retired key, must be refused:\n%s", out)
	}

	// The same record in two registries checked with the same key yields one
	// line.
	f.writeESConfig(f.esPath, f.keyID, f.keyHex)
	f.revoke(operatorV1Digest, controlPlaneV1Digest, operatorV2Digest, controlPlaneV2Digest)
	code, out, _ = f.run()
	if code != 0 || strings.Count(out, "carried over: "+operatorV1Digest) != 1 {
		t.Fatalf("exit %d, want 0 and one line for the operator's record:\n%s", code, out)
	}

	// A file in the backups folder is not a backup the command can judge.
	writeFile(t, filepath.Join(f.backups, "notes.txt"), []byte("x"))
	if code, _, errOut = f.run(); code != 2 || !strings.Contains(errOut, "is not a folder") {
		t.Fatalf("a file among the backups: exit %d, stderr %q, want 2", code, errOut)
	}
}

// The command prints and changes no file (Revoke runbook, step 7). It runs as
// root beside the ARS and the AGS whose files it reads, so each index, the
// current one and a backup's, stays the same file, with its owner, mode,
// times and bytes, and nothing is left in a folder.
func TestChangesNoFileOnTheHost(t *testing.T) {
	f := newFixture(t)
	f.revoke(operatorV1Digest)
	backup := filepath.Join(f.backups, "20261120T120000Z-ags-new")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(backup, backupIndexName), f.index())
	f.writeESConfig(filepath.Join(backup, backupESConfigName), f.keyID, f.keyHex)

	hostFiles := func() map[string]string {
		t.Helper()
		files := map[string]string{}
		for _, root := range []string{filepath.Dir(f.indexPath), f.backups, f.egsPath, f.arsPath, f.esPath} {
			if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				info, err := entry.Info()
				if err != nil {
					return err
				}
				var data []byte
				if info.Mode().IsRegular() {
					if data, err = os.ReadFile(path); err != nil {
						return err
					}
				}
				stat := info.Sys().(*syscall.Stat_t)
				files[path] = fmt.Sprintf("inode %d, owner %d:%d, mode %v, changed %v, sha256 %x", stat.Ino, stat.Uid, stat.Gid, info.Mode(), info.ModTime(), sha256.Sum256(data))
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		return files
	}
	before := hostFiles()
	if len(before) < 10 {
		t.Fatalf("host files = %v, want ARS's storage, a backup and the three configs", before)
	}
	for _, extra := range [][]string{nil, {"-rollback"}} {
		code, out, errOut := f.run(extra...)
		if code == 2 {
			t.Fatalf("run %v: exit 2, stderr %q, want both indexes read", extra, errOut)
		}
		requireLines(t, out,
			"registry current: "+f.indexPath+", 2 records, AGS key "+f.keyID,
			"registry 20261120T120000Z-ags-new: "+filepath.Join(backup, backupIndexName)+", 2 records, AGS key "+f.keyID,
		)
		after := hostFiles()
		for path, was := range before {
			if after[path] != was {
				t.Errorf("run %v changed %s:\n was %s\n now %s", extra, path, was, after[path])
			}
			delete(after, path)
		}
		for path := range after {
			t.Errorf("run %v left %s", extra, path)
		}
	}
}

func TestAcceptsARecordAlreadyInClaimsSchemaV2(t *testing.T) {
	f := newFixture(t)
	f.writeIndex(map[string]indexEntry{})
	private := f.newV2Key("ags-v2")
	identity := f.addV2Record(private, "ags-v2", rollbackPayloadDigest, "static-service", rollbackIntentDigest, operatorPrincipal, "operator/local")
	evidenceDigest := f.readJSONBlob(f.index()[identity.ArtifactDigest].DiscoveryDigest)["evidence"].(map[string]any)["digest"].(string)
	f.revoke(identity.ArtifactDigest)

	code, out, _ := f.run()
	if code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out)
	}
	requireLines(t, out, "already claims schema v2: "+identity.ArtifactDigest, "every revoked artifact digest is carried over to claims schema v2 and in effect")

	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.writeESConfig(f.esPath, "ags-v2", hex.EncodeToString(otherPublic))
	if code, out, _ = f.run(); code != 1 || !strings.Contains(out, "refused: "+identity.ArtifactDigest+" in registry current: evidence "+evidenceDigest+": signature verification failed") {
		t.Fatalf("a v2 record under another key: exit %d:\n%s", code, out)
	}
}

func TestRefusesUsageAndInputsItCannotRead(t *testing.T) {
	f := newFixture(t)
	f.revoke(operatorV1Digest)
	cases := []struct {
		name   string
		change func()
		args   []string
		want   string
	}{
		{"an argument", nil, []string{"extra"}, `unexpected argument "extra"`},
		{"an unknown flag", nil, []string{"-index", "x"}, "flag provided but not defined"},
		{"no EGS config", func() { os.Remove(f.egsPath) }, nil, "read EGS config"},
		{"no ES config", func() { os.Remove(f.esPath) }, nil, "read ES config"},
		{"no ARS config", func() { os.Remove(f.arsPath) }, nil, "read ARS config"},
		{"ARS config not JSON", func() { writeFile(t, f.arsPath, []byte("not json")) }, nil, "ars.json: invalid character"},
		{"ARS storage without root_dir", func() {
			writeJSON(t, f.arsPath, map[string]any{"storage": map[string]any{"index_file": f.indexPath}})
		}, nil, "storage.root_dir and storage.index_file are required"},
		{"ARS storage without index_file", func() {
			writeJSON(t, f.arsPath, map[string]any{"storage": map[string]any{"root_dir": f.rootDir}})
		}, nil, "storage.root_dir and storage.index_file are required"},
		{"ARS storage with a blank root_dir", func() {
			writeJSON(t, f.arsPath, map[string]any{"storage": map[string]any{"root_dir": " \t", "index_file": f.indexPath}})
		}, nil, "storage.root_dir and storage.index_file are required"},
		{"ARS storage with a blank index_file", func() {
			writeJSON(t, f.arsPath, map[string]any{"storage": map[string]any{"root_dir": f.rootDir, "index_file": " \t"}})
		}, nil, "storage.root_dir and storage.index_file are required"},
		{"ARS root_dir is not a folder", func() {
			writeJSON(t, f.arsPath, map[string]any{"storage": map[string]any{"root_dir": f.egsPath, "index_file": f.indexPath}})
		}, nil, "storage.root_dir must be a directory"},
		{"ARS index not JSON", func() { writeFile(t, f.indexPath, []byte("not json")) }, nil, "decode artifact index"},
		{"a backup index not JSON", func() {
			backup := filepath.Join(f.backups, "20261120T120000Z-ags-new")
			writeFile(t, filepath.Join(backup, backupIndexName), []byte("not json"))
		}, nil, "decode artifact index"},
		{"a backups folder that is a file", func() { writeFile(t, f.backups, []byte("not a folder")) }, nil, "read signing key backups"},
		{"an upper-case revoked digest", func() {
			writeJSON(t, f.egsPath, map[string]any{"runtime_trust": map[string]any{"artifact_policy": map[string]any{"revoked_artifacts": []string{strings.ToUpper(operatorV1Digest)}}}})
		}, nil, "lower-case hex"},
		{"runtime_trust not as EGS reads it", func() {
			writeJSON(t, f.egsPath, map[string]any{"signer": map[string]any{"private_key_hex": egsPrivateKeyMarker}, "runtime_trust": []string{}})
		}, nil, "runtime_trust is not as EGS reads it"},
		{"no ARS storage", func() { writeJSON(t, f.arsPath, map[string]any{"storage": map[string]any{}}) }, nil, "storage.root_dir and storage.index_file are required"},
		{"no ARS index", func() { os.Remove(f.indexPath) }, nil, "open artifact index"},
		{"a provenance key of the wrong size", func() { f.writeESConfig(f.esPath, f.keyID, "abcd") }, nil, "verification.provenance.public_key_hex must be a 32-byte Ed25519 public key"},
		// ES refuses a provenance key anyone can sign with (es/config,
		// SignerVerifierConfig.Validate); the command's own copy of the
		// check, before it used ES's, accepted both.
		{"a known provenance key", func() { f.writeESConfig(f.esPath, f.keyID, knownAGSKeyHex) }, nil, "/es.json: verification.provenance.public_key_hex is a known key"},
		// In a backup's es.json, the refusal says what to do with the backup
		// (red-team D of PR #122, RT122-1).
		{"a small-order provenance key in a backup", func() {
			backup := filepath.Join(f.backups, "20261120T120000Z-ags-new")
			if err := os.MkdirAll(backup, 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(backup, backupIndexName), []byte("{}\n"))
			f.writeESConfig(filepath.Join(backup, backupESConfigName), f.keyID, strings.Repeat("00", 32))
		}, nil, "/20261120T120000Z-ags-new: its es.json trusts a key anyone can sign with, so no record in it can be checked; move that folder out of "},
		{"a backup without its ES config", func() {
			backup := filepath.Join(f.backups, "20261120T120000Z-ags-new")
			if err := os.MkdirAll(backup, 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(backup, backupIndexName), []byte("{}\n"))
		}, nil, "read ES config"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f = newFixture(t)
			f.revoke(operatorV1Digest)
			if tc.change != nil {
				tc.change()
			}
			code, out, errOut := f.run(tc.args...)
			if code != 2 || !strings.Contains(errOut, tc.want) || out != "" {
				t.Fatalf("exit %d, stdout %q, stderr %q; want 2, no stdout and %q", code, out, errOut, tc.want)
			}
		})
	}
}

// TestUsageNamesTheDefaultHostPaths pins the paths the command reads when
// the operator gives no flags, as the Revoke runbook names them.
func TestUsageNamesTheDefaultHostPaths(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-h"}, &stdout, &stderr); code != 2 {
		t.Fatalf("-h: exit %d, want 2", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("-h wrote to stdout: %q", stdout.String())
	}
	for _, path := range []string{
		"/etc/execution-substrate/egs.json",
		"/etc/execution-substrate/ars.json",
		"/etc/execution-substrate/es.json",
		"/var/backups/execution-substrate-signing-keys",
	} {
		if !strings.Contains(stderr.String(), "(default \""+path+"\")") {
			t.Errorf("usage does not name the default %s:\n%s", path, stderr.String())
		}
	}
}

// TestMainPassesItsArgumentsToRun runs main in a child test process, because
// main exits with run's status.
func TestMainPassesItsArgumentsToRun(t *testing.T) {
	if os.Getenv("REVOCATIONCARRYOVER_MAIN_CHILD") != "" {
		if systemctl := os.Getenv("REVOCATIONCARRYOVER_SYSTEMCTL"); systemctl != "" {
			systemctlPath = systemctl
		}
		var args []string
		if err := json.Unmarshal([]byte(os.Getenv("REVOCATIONCARRYOVER_MAIN_ARGS")), &args); err != nil {
			t.Fatal(err)
		}
		os.Args = append([]string{"revocationcarryover"}, args...)
		main()
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runMain := func(args []string, env ...string) (int, string, string) {
		t.Helper()
		encoded, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command(executable, "-test.run=^TestMainPassesItsArgumentsToRun$")
		command.Dir = t.TempDir()
		command.Env = append(os.Environ(),
			"REVOCATIONCARRYOVER_MAIN_CHILD=1",
			"REVOCATIONCARRYOVER_MAIN_ARGS="+string(encoded))
		command.Env = append(command.Env, env...)
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		err = command.Run()
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("main %v: %v, want an exit status; stderr: %s", args, err, stderr.String())
		}
		return exit.ExitCode(), stdout.String(), stderr.String()
	}
	code, stdout, stderr := runMain([]string{"-h"})
	if code != 2 || stdout != "" || !strings.Contains(stderr, "Usage of revocationcarryover") || !strings.Contains(stderr, "-egs-config") {
		t.Fatalf("main -h: exit %d, stdout %q, stderr %q; want exit 2 and the command's usage on stderr", code, stdout, stderr)
	}

	f := newFixture(t)
	f.revoke(operatorV1Digest, unknownDigest)
	code, stdout, stderr = runMain(f.args(), "REVOCATIONCARRYOVER_SYSTEMCTL="+systemctlPath)
	if code != 1 || stderr != "" {
		t.Fatalf("main on a host with work left: exit %d, stderr %q, want 1 and nothing on stderr", code, stderr)
	}
	requireLines(t, stdout,
		"to add: "+operatorV2Digest+" (carries over "+operatorV1Digest+", publisher "+operatorPrincipal+", registry current)",
		"not found: "+unknownDigest+" is in no registry index read, so no claims schema v2 digest can be derived for it",
	)
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeJSON(t *testing.T, path string, value any) {
	t.Helper()
	writeFile(t, path, append(mustMarshal(t, value), '\n'))
}

func mustMarshal(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// After a key rotation retired the index, a second publisher registered the
// same payload, type and intent (the same claims schema v1 digest) in the
// fresh index. A revocation of that v1 digest blocked both records under v1,
// so both publishers' v2 digests must be carried over, and the command exits
// 0 only when both are revoked (audit 01 of PR #99, F99-1; adopted from the
// auditor's probe). The second publisher's v1 record is built by undoing the
// three v2 changes in the canonical bytes by hand, independently of
// v1CanonicalBytes, and sealed with a new key.
func TestCarriesOverTwoPublishersOfOneV1DigestAcrossAKeyRotation(t *testing.T) {
	f := newFixture(t)
	backup := filepath.Join(f.backups, "20261120T120000Z-ags-new")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	entries := f.index()
	writeJSON(t, filepath.Join(backup, backupIndexName), entries)
	f.writeESConfig(filepath.Join(backup, backupESConfigName), f.keyID, f.keyHex)

	newPublic, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	discovery := f.readJSONBlob(entries[operatorV1Digest].DiscoveryDigest)
	evidenceMap := f.readJSONBlob(discovery["evidence"].(map[string]any)["digest"].(string))
	pkg := evidenceMap["claims"].(map[string]any)["package"].(map[string]any)
	pkg["publication"].(map[string]any)["invoker"] = map[string]any{"service": "service/control-plane", "principal": controlPlanePrinc}

	var claims evidence.Claims
	if err := json.Unmarshal(mustMarshal(t, evidenceMap["claims"]), &claims); err != nil {
		t.Fatal(err)
	}
	id := claims.Package.Identity
	v2cp, err := evidence.DeriveArtifactDigest(id.PayloadDigest, id.ArtifactType, id.IntentDigest, controlPlanePrinc)
	if err != nil {
		t.Fatal(err)
	}
	v2op, err := evidence.DeriveArtifactDigest(id.PayloadDigest, id.ArtifactType, id.IntentDigest, operatorPrincipal)
	if err != nil || v2op != operatorV2Digest {
		t.Fatalf("v2 digest of the operator's record %s %v, want %s", v2op, err, operatorV2Digest)
	}
	v2claims := claims
	v2claims.SchemaVersion = "v2"
	v2claims.Package.Identity.ArtifactDigest = v2cp
	v2claims.Package.Identity.PublisherPrincipal = controlPlanePrinc
	v2bytes, err := v2claims.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	canonical := string(v2bytes)
	for _, c := range [][2]string{
		{`{"schema_version":"v2",`, `{"schema_version":"v1",`},
		{`"artifact_digest":"` + v2cp + `"`, `"artifact_digest":"` + operatorV1Digest + `"`},
		{`,"publisher_principal":"` + controlPlanePrinc + `"`, ``},
	} {
		if strings.Count(canonical, c[0]) != 1 {
			t.Fatalf("canonical bytes lack %s", c[0])
		}
		canonical = strings.Replace(canonical, c[0], c[1], 1)
	}
	seal := evidence.NewSeal([]byte(canonical), "ags-new", "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(newPrivate, []byte(canonical))))
	var sealMap map[string]any
	if err := json.Unmarshal(mustMarshal(t, seal), &sealMap); err != nil {
		t.Fatal(err)
	}
	evidenceMap["seal"] = sealMap
	discovery["evidence"].(map[string]any)["digest"] = f.writeBlob(mustMarshal(t, evidenceMap))
	entry := entries[operatorV1Digest]
	entry.DiscoveryDigest = f.writeBlob(mustMarshal(t, discovery))
	f.writeIndex(map[string]indexEntry{operatorV1Digest: entry})
	f.writeESConfig(f.esPath, "ags-new", hex.EncodeToString(newPublic))

	f.revoke(operatorV1Digest)
	code, out, errOut := f.run()
	if code != 1 || errOut != "" {
		t.Fatalf("exit %d, stderr %q, want 1:\n%s", code, errOut, out)
	}
	requireLines(t, out,
		"to add: "+v2cp+" (carries over "+operatorV1Digest+", publisher "+controlPlanePrinc+", registry current)",
		"to add: "+operatorV2Digest+" (carries over "+operatorV1Digest+", publisher "+operatorPrincipal+", registry 20261120T120000Z-ags-new)",
	)
	f.revoke(operatorV1Digest, v2cp, operatorV2Digest)
	if code, out, _ = f.run(); code != 0 {
		t.Fatalf("both added: exit %d, want 0:\n%s", code, out)
	}
	f.revoke(operatorV1Digest, v2cp)
	if code, out, _ = f.run(); code != 1 || !strings.Contains(out, "to add: "+operatorV2Digest) {
		t.Fatalf("only the current publisher's digest added: exit %d, want 1 with the backup publisher's digest to add:\n%s", code, out)
	}
}
