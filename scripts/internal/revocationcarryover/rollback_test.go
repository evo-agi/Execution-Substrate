package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/internal/contracts/evidence"
	"execution-substrate/internal/contracts/evidence/evidencetest"
)

const (
	rollbackPayloadDigest = "sha256:ea109919d9750ba3daa089b719969a46e6d7c72c62e01c3b55314bc77263c745"
	notYetCarriedBack     = `not yet carried back: add each "to add" digest with step 2 of the Revoke runbook, restart EGS and then ES, and run this again`
	carriedBack           = "every revoked artifact digest is carried back to claims schema v1 and in effect"
)

var rollbackIntentDigest = "sha256:" + strings.Repeat("cd", 32)

// addV2Record seals a claims schema v2 record with private under keyID, as
// AGS on schema v2 does for publisher, writes it into ARS's blob store and
// adds it to the current index.
func (f *fixture) addV2Record(private ed25519.PrivateKey, keyID, payloadDigest, artifactType, intentDigest, publisher, service string) evidence.ArtifactIdentity {
	f.t.Helper()
	identity, err := evidence.NewArtifactIdentity(payloadDigest, artifactType, intentDigest, publisher)
	if err != nil {
		f.t.Fatal(err)
	}
	claims := evidence.Claims{
		SchemaVersion: evidence.Version,
		Package: evidence.PackageClaims{
			Identity: identity,
			Publication: evidence.Publication{
				BuilderService:  "artifact-governance",
				Invoker:         evidence.Invoker{Service: service, Principal: publisher},
				PolicyDecisions: []evidence.PolicyDecision{{Rule: "allow", Result: "applied"}},
				BuildLogDigest:  "sha256:" + strings.Repeat("ee", 32),
			},
		},
		Admission: evidence.AdmissionClaims{
			Authorization: evidence.AuthorizationClaims{Derivation: evidence.DerivationAuthorization{DerivationSpecDigest: "sha256:" + strings.Repeat("bb", 32), OutputID: "runtime"}},
			Execution: evidence.ExecutionClaims{
				Runtime:  evidence.ExecutionRuntime{EnvironmentVariables: []string{"APP_MODE"}, RequiredCapabilities: []string{}},
				Workload: evidence.ExecutionWorkload{TargetPlatform: "docker"},
			},
		},
	}
	canonical, err := claims.CanonicalBytes()
	if err != nil {
		f.t.Fatal(err)
	}
	artifactEvidence := evidence.ArtifactEvidence{Claims: claims, Seal: evidencetest.Seal(f.t, canonical, keyID, private)}
	evidenceDigest := f.writeBlob(mustMarshal(f.t, artifactEvidence))
	discoveryDigest := f.writeBlob(mustMarshal(f.t, map[string]any{
		"schema_version": "v1",
		"artifact":       map[string]any{"artifact_digest": identity.ArtifactDigest, "artifact_type": identity.ArtifactType, "intent_digest": identity.IntentDigest},
		"evidence":       map[string]any{"digest": evidenceDigest, "media_type": "application/json"},
		"payload":        map[string]any{"digest": identity.PayloadDigest, "media_type": "application/octet-stream"},
	}))
	entries := f.index()
	entries[identity.ArtifactDigest] = indexEntry{ArtifactDigest: identity.ArtifactDigest, DiscoveryDigest: discoveryDigest, CreatedAt: "2026-12-08T00:00:00Z"}
	f.writeIndex(entries)
	return identity
}

// newV2Key makes a fresh AGS key and makes it the current ES config's
// provenance key, as after the move or a rotation.
func (f *fixture) newV2Key(keyID string) ed25519.PrivateKey {
	f.t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	f.writeESConfig(f.esPath, keyID, hex.EncodeToString(public))
	return private
}

// TestCarriesBackArtifactTypesGoEscapes is red-team 14 of PR #99, RT99-2: a
// rollback needs the claims schema v1 digest of each artifact revoked under
// schema v2, and the v1 rule hashes the JSON that Go's encoding/json writes,
// which a JSON text written by hand does not match for many artifact types.
// Each want is what evidencev1.DeriveArtifactDigest of trunk_dev cf61f1e
// (the last claims schema v1 rule, run with Go 1.26.5) returns for
// rollbackPayloadDigest, the type and rollbackIntentDigest. A hand-written
// {"schema_version":"v1",...} gives another digest for every type from
// "data&x" on except "café" and "del\x7f", and Python's json.dumps with
// separators=(",",":") and ensure_ascii=False for the first four and the
// last.
func TestCarriesBackArtifactTypesGoEscapes(t *testing.T) {
	for _, tc := range []struct{ artifactType, want string }{
		{"static-script", "sha256:c5f9f997d3ac22f33f5514450bdd8a3dec3422eec2bbd43d512380e944f230cf"},
		{"data&x", "sha256:943d9666ff724781b3ecc9d216d6c68f8244aa14bbd9bc4b78bf8501c2833bed"},
		{"data<x>", "sha256:8d16f5e322d423df26d9cd49ae116edc0778366ad3559aa89d0c95d02c4c9fff"},
		{"a b", "sha256:920a6ad17cef622ddd7d876462048590860ad665ec1361e4be59dc348fcaffb9"},
		{"a b", "sha256:8f771437aa61148ab61b503aa080c2f9668ce321df5a7e5b75a6bf017b6e7f10"},
		{"café", "sha256:87d4fa45782bb5dd27d76cce75f5b0b31c682c991d17b00c16e385ccf2768f54"},
		{`a"b`, "sha256:438f8875c135f6203f09c639ef59bb79ca50baf4f7b565a90df43c42a5c6b584"},
		{`a\b`, "sha256:8195372ae43f8e61abacd7271c4b7171a9c2261080a59cb15d4681447d759b4c"},
		{"a\bb\fc", "sha256:8597bf4cbc69e07da98887449819d1dcd920c5fd212c1e2f854048b1ad20e488"},
		{"x\ty\nz", "sha256:40e0cba55efdcd2e32dce1e7701441ded5eeded6706a229a954609e99df1d500"},
		{"del\x7f", "sha256:cae90c2f55235b97e890ed1e9d3a1babefd9a05f4d8215e5fbad86a04f302988"},
		{"<&>  ", "sha256:de819692b41897dd74ae4c098c546f4881bcd14f0270967e62b0926b20f7e00d"},
	} {
		t.Run(tc.artifactType, func(t *testing.T) {
			f := newFixture(t)
			f.writeIndex(map[string]indexEntry{})
			private := f.newV2Key("ags-v2")
			identity := f.addV2Record(private, "ags-v2", rollbackPayloadDigest, tc.artifactType, rollbackIntentDigest, operatorPrincipal, "operator/local")
			f.revoke(identity.ArtifactDigest)

			code, out, errOut := f.run("-rollback")
			if code != 1 || errOut != "" {
				t.Fatalf("exit %d, stderr %q, want 1:\n%s", code, errOut, out)
			}
			requireLines(t, out,
				"to add: "+tc.want+" (carries back "+identity.ArtifactDigest+", publisher "+operatorPrincipal+", registry current)",
				"revoked artifact digests: 1; carried back: 0; already claims schema v1: 0; to add: 1; not found: 0; lapse allowed: 0; refused: 0; not served: 0",
				notYetCarriedBack,
			)

			f.revoke(identity.ArtifactDigest, tc.want)
			code, out, _ = f.run("-rollback")
			if code != 0 {
				t.Fatalf("with the v1 digest added: exit %d, want 0:\n%s", code, out)
			}
			requireLines(t, out,
				"carried back: "+identity.ArtifactDigest+" -> "+tc.want+" (publisher "+operatorPrincipal+", registry current)",
				carriedBack,
			)

			// The move's direction reads the added v1 digest as derived from
			// a revocation, not as one that lapses.
			code, out, _ = f.run()
			if code != 0 || len(linesWithPrefix(out, "not found: ")) != 0 {
				t.Fatalf("forward: exit %d, want 0 and nothing not found:\n%s", code, out)
			}
			requireLines(t, out, "already claims schema v2: "+identity.ArtifactDigest)
		})
	}
}

// TestCarriesBackARecordSealedBeforeStatements: AGS signed the record itself
// before it signed a statement about it. A revocation of such a record counts
// as before, and another key's signature over the record still does not.
func TestCarriesBackARecordSealedBeforeStatements(t *testing.T) {
	f := newFixture(t)
	f.writeIndex(map[string]indexEntry{})
	private := f.newV2Key("ags-v2")
	identity := f.addV2Record(private, "ags-v2", rollbackPayloadDigest, "static-script", rollbackIntentDigest, operatorPrincipal, "operator/local")
	f.revoke(identity.ArtifactDigest)
	const want = "sha256:c5f9f997d3ac22f33f5514450bdd8a3dec3422eec2bbd43d512380e944f230cf"
	sealWith := func(key ed25519.PrivateKey) {
		f.rewrite(identity.ArtifactDigest, func(record map[string]any) {
			var claims evidence.Claims
			if err := json.Unmarshal(mustMarshal(t, record["claims"]), &claims); err != nil {
				t.Fatal(err)
			}
			canonical, err := claims.CanonicalBytes()
			if err != nil {
				t.Fatal(err)
			}
			record["seal"].(map[string]any)["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(key, canonical))
		}, nil)
	}

	sealWith(private)
	code, out, errOut := f.run("-rollback")
	if code != 1 || errOut != "" {
		t.Fatalf("exit %d, stderr %q, want 1:\n%s", code, errOut, out)
	}
	requireLines(t, out,
		"to add: "+want+" (carries back "+identity.ArtifactDigest+", publisher "+operatorPrincipal+", registry current)")

	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealWith(other)
	code, out, _ = f.run("-rollback")
	if code != 1 || !strings.Contains(out, "signature verification failed") || strings.Contains(out, want) {
		t.Fatalf("another key's signature over the record: exit %d, want 1 and a refusal:\n%s", code, out)
	}
}

// TestDerivesTheV1DigestFromTrimmedInputs: the schema v1 identity rule trims
// the payload digest, artifact type and intent digest, as evidence v1 did, so
// white space around them gives the same digest.
func TestDerivesTheV1DigestFromTrimmedInputs(t *testing.T) {
	plain := deriveV1ArtifactDigest(rollbackPayloadDigest, "data&x", rollbackIntentDigest)
	padded := deriveV1ArtifactDigest(" "+rollbackPayloadDigest+"\n", "\tdata&x ", rollbackIntentDigest+" ")
	if padded != plain {
		t.Fatalf("the v1 digest with white space is %s, without it %s", padded, plain)
	}
}

// TestCarriesBackAMovedHost is a host after the move: the schema v1 records
// in a key rotation's backup, the operator's artifact published again under
// schema v2, and a control-plane artifact first published, and revoked,
// after the move.
func TestCarriesBackAMovedHost(t *testing.T) {
	f := newFixture(t)
	backup := filepath.Join(f.backups, "20261208T000000Z-ags-v2")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	operatorEntry := f.index()[operatorV1Digest]
	// Two rotations' backups hold the same schema v1 records.
	for _, folder := range []string{backup, filepath.Join(f.backups, "20261209T000000Z-ags-v3")} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		writeJSON(t, filepath.Join(folder, backupIndexName), f.index())
		f.writeESConfig(filepath.Join(folder, backupESConfigName), f.keyID, f.keyHex)
	}
	f.writeIndex(map[string]indexEntry{})
	private := f.newV2Key("ags-v2")

	artifact := f.readJSONBlob(operatorEntry.DiscoveryDigest)["artifact"].(map[string]any)
	republished := f.addV2Record(private, "ags-v2", rollbackPayloadDigest, artifact["artifact_type"].(string), artifact["intent_digest"].(string), operatorPrincipal, "operator/local")
	if republished.ArtifactDigest != operatorV2Digest {
		t.Fatalf("the operator's artifact published again is %s, want the carried-over digest %s", republished.ArtifactDigest, operatorV2Digest)
	}
	newArtifact := f.addV2Record(private, "ags-v2", rollbackPayloadDigest, "data&x", rollbackIntentDigest, controlPlanePrinc, "service/control-plane")
	newArtifactV1 := deriveV1ArtifactDigest(rollbackPayloadDigest, "data&x", rollbackIntentDigest)

	revoked := []string{operatorV1Digest, controlPlaneV1Digest, operatorV2Digest, controlPlaneV2Digest, newArtifact.ArtifactDigest}
	f.revoke(revoked...)
	code, out, errOut := f.run("-rollback")
	if code != 1 || errOut != "" {
		t.Fatalf("exit %d, stderr %q, want 1:\n%s", code, errOut, out)
	}
	requireLines(t, out,
		"already claims schema v1: "+operatorV1Digest,
		"already claims schema v1: "+controlPlaneV1Digest,
		"carried back: "+operatorV2Digest+" -> "+operatorV1Digest+" (publisher "+operatorPrincipal+", registry current)",
		"to add: "+newArtifactV1+" (carries back "+newArtifact.ArtifactDigest+", publisher "+controlPlanePrinc+", registry current)",
		"revoked artifact digests: 5; carried back: 1; already claims schema v1: 2; to add: 1; not found: 0; lapse allowed: 0; refused: 0; not served: 0",
		notYetCarriedBack,
	)
	if got := linesWithPrefix(out, "already claims schema v1: "); len(got) != 2 {
		t.Fatalf("want each v1 digest once although two backups hold it, got %q", got)
	}

	// A revoked digest with no record anywhere cannot be carried back.
	f.revoke(append(revoked, newArtifactV1, unknownDigest)...)
	code, out, _ = f.run("-rollback")
	if code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, out)
	}
	requireLines(t, out,
		"not found: "+unknownDigest+" is in no registry index read, so no claims schema v1 digest can be derived for it",
		`not carried back: resolve each "not found" and "refused" line (see the Revoke runbook), add each "to add" digest, and run this again`,
	)
	code, out, _ = f.run("-rollback", "-allow-lapse", unknownDigest)
	if code != 0 {
		t.Fatalf("with -allow-lapse: exit %d, want 0:\n%s", code, out)
	}
	requireLines(t, out,
		"carried back: "+newArtifact.ArtifactDigest+" -> "+newArtifactV1+" (publisher "+controlPlanePrinc+", registry current)",
		"lapse allowed: "+unknownDigest+" is in no registry index read; if it is a claims schema v2 digest, its revocation matches nothing after the rollback",
		"revoked artifact digests: 7; carried back: 2; already claims schema v1: 2; to add: 0; not found: 0; lapse allowed: 1; refused: 0; not served: 0",
		carriedBack,
	)

	// The same host in the move's direction: everything is carried over.
	code, out, _ = f.run("-allow-lapse", unknownDigest)
	if code != 0 {
		t.Fatalf("forward: exit %d, want 0:\n%s", code, out)
	}
	requireLines(t, out,
		"carried over: "+operatorV1Digest+" -> "+operatorV2Digest+" (publisher "+operatorPrincipal+", registry 20261208T000000Z-ags-v2)",
		"already claims schema v2: "+operatorV2Digest,
		"already claims schema v2: "+newArtifact.ArtifactDigest,
		"every revoked artifact digest is carried over to claims schema v2 and in effect",
	)

	// The rollback is in effect only once EGS and then ES restart.
	f.writeRevoked(revoked...)
	f.restartEGS()
	f.writeRevoked(append(revoked, newArtifactV1)...)
	code, out, _ = f.run("-rollback")
	if code != 1 {
		t.Fatalf("added but not restarted: exit %d, want 1:\n%s", code, out)
	}
	requireLines(t, out,
		"not served: "+newArtifactV1+" is in egs.json, but the list EGS serves does not hold it",
		"not in effect: es.service started before egs.service, so ES may hold an older list than EGS serves",
		"carried back, but not in effect: restart EGS and then ES (step 3 of the Revoke runbook), and run this again",
	)
}
