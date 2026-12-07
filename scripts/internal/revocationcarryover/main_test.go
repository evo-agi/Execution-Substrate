package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	arsstore "execution-substrate/ars/store"
	evidencev1 "execution-substrate/internal/contracts/evidence/v1"
	"execution-substrate/internal/testutil"
)

// The fixture in testdata/claims-v1-registry is what the AGS of trunk_dev
// f173058 (claims schema v1) wrote into a real ARS: two artifacts of the same
// payload, one published by operator/local and one, with another intent digest,
// mount targets and network access, by service/control-plane. key.json is
// that AGS's public provenance key. The v1 and v2 digests below were computed
// independently (Python hashlib over the written-out projections).
// claimsV1Registry is that fixture, named from the repository root (package
// testutil says why).
var claimsV1Registry = testutil.Path("scripts/internal/revocationcarryover/testdata/claims-v1-registry")

const (
	operatorV1Digest     = "sha256:0b9d943be2ba9194efb91cdb0c9c4b9f3b1e44999e3a47abffb583ee497df3b0"
	controlPlaneV1Digest = "sha256:db6599957fafa7982d784b6e3fa68a1aa1cd1eda45b9634d22057304ba29f7cb"
	operatorV2Digest     = "sha256:51ba4c081a7f2c2ec56653c0e5ba2494861a6be7dd0a1c4c7338bd57765d960e"
	controlPlaneV2Digest = "sha256:483427555d13471bfd9a49ed992abd02cbd110a00f1744f05c43c4ba4eb33257"
	operatorPrincipal    = "spiffe://execution.internal/operator/local"
	controlPlanePrinc    = "spiffe://execution.internal/service/control-plane"
	unknownDigest        = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

	// egsPrivateKeyMarker stands in egs.json for EGS's private key; no output
	// may hold it.
	egsPrivateKeyMarker = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00"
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
	store, err := arsstore.NewFilesystemStore(f.rootDir)
	if err != nil {
		t.Fatal(err)
	}
	f.store = store
	blobs, err := os.ReadDir(filepath.Join(claimsV1Registry, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, blob := range blobs {
		data := mustRead(t, filepath.Join(claimsV1Registry, "blobs", blob.Name()))
		f.writeBlob(data)
	}
	writeFile(t, f.indexPath, mustRead(t, filepath.Join(claimsV1Registry, "index.json")))
	var key struct {
		KeyID  string `json:"ags_key_id"`
		KeyHex string `json:"ags_public_key_hex"`
	}
	if err := json.Unmarshal(mustRead(t, filepath.Join(claimsV1Registry, "key.json")), &key); err != nil {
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

func (f *fixture) writeESConfig(path, keyID, keyHex string) {
	f.t.Helper()
	writeJSON(f.t, path, map[string]any{
		"verification": map[string]any{
			"provenance":             map[string]any{"algorithm": "ed25519", "key_id": keyID, "public_key_hex": keyHex},
			"derivation_attestation": map[string]any{"algorithm": "ed25519", "key_id": keyID, "public_key_hex": keyHex},
		},
	})
}

// revoke writes egs.json with EGS's private key marker and the given
// revoked artifact digests.
func (f *fixture) revoke(digests ...string) {
	f.t.Helper()
	writeJSON(f.t, f.egsPath, map[string]any{
		"signer": map[string]any{"algorithm": "ed25519", "key_id": "egs-key", "private_key_hex": egsPrivateKeyMarker},
		"runtime_trust": map[string]any{
			"signer_policy":   map[string]any{"allowed_signers": []string{f.keyID}, "revoked_signers": []string{}},
			"artifact_policy": map[string]any{"revoked_artifacts": append([]string{}, digests...)},
		},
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
		evidence := f.readJSONBlob(evidenceDigest)
		changeEvidence(evidence)
		discovery["evidence"].(map[string]any)["digest"] = f.writeBlob(mustMarshal(f.t, evidence))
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
	args := append([]string{"-egs-config", f.egsPath, "-ars-config", f.arsPath, "-es-config", f.esPath, "-signing-key-backups", f.backups}, extra...)
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	for _, out := range []string{stdout.String(), stderr.String()} {
		if strings.Contains(out, egsPrivateKeyMarker) {
			f.t.Fatalf("output holds EGS's private key:\n%s", out)
		}
	}
	return code, stdout.String(), stderr.String()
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
		"revoked artifact digests: 2; carried over: 0; already claims schema v2: 0; to add: 2; not found: 0; lapse allowed: 0; refused: 0",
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
		"revoked artifact digests: 4; carried over: 2; already claims schema v2: 0; to add: 0; not found: 0; lapse allowed: 0; refused: 0",
		"every revoked artifact digest is carried over to claims schema v2",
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

func TestRefusesARecordThatFailsACheck(t *testing.T) {
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := func(evidence map[string]any) map[string]any {
		return evidence["claims"].(map[string]any)["package"].(map[string]any)["identity"].(map[string]any)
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
				e["seal"].(map[string]any)["content_digest"] = evidencev1.ContentDigest(canonical)
			}, nil)
		}, "content digest mismatch"},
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

func TestReportsARevokedDigestNoRegistryHolds(t *testing.T) {
	f := newFixture(t)
	f.revoke(operatorV1Digest, operatorV2Digest, unknownDigest)
	code, out, _ := f.run()
	if code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, out)
	}
	requireLines(t, out,
		"not found: "+unknownDigest+" is in no registry index read, so no claims schema v2 digest can be derived for it",
		"revoked artifact digests: 3; carried over: 1; already claims schema v2: 0; to add: 0; not found: 1; lapse allowed: 0; refused: 0",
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
		"every revoked artifact digest is carried over to claims schema v2",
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

func TestAcceptsARecordAlreadyInClaimsSchemaV2(t *testing.T) {
	f := newFixture(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payloadDigest := "sha256:ea109919d9750ba3daa089b719969a46e6d7c72c62e01c3b55314bc77263c745"
	identity, err := evidencev1.NewArtifactIdentity(payloadDigest, "static-service", "sha256:"+strings.Repeat("cd", 32), operatorPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	claims := evidencev1.Claims{
		SchemaVersion: evidencev1.Version,
		Package: evidencev1.PackageClaims{
			Identity: identity,
			Publication: evidencev1.Publication{
				BuilderService:  "artifact-governance",
				Invoker:         evidencev1.Invoker{Service: "operator/local", Principal: operatorPrincipal},
				PolicyDecisions: []evidencev1.PolicyDecision{{Rule: "allow", Result: "applied"}},
				BuildLogDigest:  "sha256:" + strings.Repeat("ee", 32),
			},
		},
		Admission: evidencev1.AdmissionClaims{
			Authorization: evidencev1.AuthorizationClaims{Derivation: evidencev1.DerivationAuthorization{DerivationSpecDigest: "sha256:" + strings.Repeat("bb", 32), OutputID: "runtime"}},
			Execution: evidencev1.ExecutionClaims{
				Runtime:  evidencev1.ExecutionRuntime{EnvironmentVariables: []string{"APP_MODE"}, RequiredCapabilities: []string{}},
				Workload: evidencev1.ExecutionWorkload{TargetPlatform: "docker"},
			},
		},
	}
	canonical, err := claims.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	evidence := evidencev1.ArtifactEvidence{Claims: claims, Seal: evidencev1.NewSeal(canonical, "ags-v2", "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)))}
	evidenceDigest := f.writeBlob(mustMarshal(t, evidence))
	discoveryDigest := f.writeBlob(mustMarshal(t, map[string]any{
		"schema_version": "v1",
		"artifact":       map[string]any{"artifact_digest": identity.ArtifactDigest, "artifact_type": "static-service", "intent_digest": identity.IntentDigest},
		"evidence":       map[string]any{"digest": evidenceDigest, "media_type": "application/json"},
		"payload":        map[string]any{"digest": payloadDigest, "media_type": "application/octet-stream"},
	}))
	f.writeIndex(map[string]indexEntry{identity.ArtifactDigest: {ArtifactDigest: identity.ArtifactDigest, DiscoveryDigest: discoveryDigest, CreatedAt: "2026-12-06T00:00:00Z"}})
	f.writeESConfig(f.esPath, "ags-v2", hex.EncodeToString(public))
	f.revoke(identity.ArtifactDigest)

	code, out, _ := f.run()
	if code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out)
	}
	requireLines(t, out, "already claims schema v2: "+identity.ArtifactDigest, "every revoked artifact digest is carried over to claims schema v2")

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
		{"an upper-case revoked digest", func() {
			writeJSON(t, f.egsPath, map[string]any{"runtime_trust": map[string]any{"artifact_policy": map[string]any{"revoked_artifacts": []string{strings.ToUpper(operatorV1Digest)}}}})
		}, nil, "lower-case hex"},
		{"runtime_trust not as EGS reads it", func() {
			writeJSON(t, f.egsPath, map[string]any{"signer": map[string]any{"private_key_hex": egsPrivateKeyMarker}, "runtime_trust": []string{}})
		}, nil, "runtime_trust is not as EGS reads it"},
		{"no ARS storage", func() { writeJSON(t, f.arsPath, map[string]any{"storage": map[string]any{}}) }, nil, "storage.root_dir and storage.index_file are required"},
		{"no ARS index", func() { os.Remove(f.indexPath) }, nil, "open artifact index"},
		{"a provenance key of the wrong size", func() { f.writeESConfig(f.esPath, f.keyID, "abcd") }, nil, "must be a hex Ed25519 public key"},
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

	var claims evidencev1.Claims
	if err := json.Unmarshal(mustMarshal(t, evidenceMap["claims"]), &claims); err != nil {
		t.Fatal(err)
	}
	id := claims.Package.Identity
	v2cp, err := evidencev1.DeriveArtifactDigest(id.PayloadDigest, id.ArtifactType, id.IntentDigest, controlPlanePrinc)
	if err != nil {
		t.Fatal(err)
	}
	v2op, err := evidencev1.DeriveArtifactDigest(id.PayloadDigest, id.ArtifactType, id.IntentDigest, operatorPrincipal)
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
	seal := evidencev1.NewSeal([]byte(canonical), "ags-new", "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(newPrivate, []byte(canonical))))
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
