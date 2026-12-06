// Command revocationcarryover carries a host's artifact revocations over to
// claims schema v2. It is read-only: it prints, and changes no file.
//
// Claims schema v2 put the publisher into the artifact digest
// (.docs/system_overview/contracts.md, section 3). An artifact published
// under schema v1 has to be published again, and then gets a new artifact
// digest. EGS's runtime_trust.artifact_policy.revoked_artifacts names
// artifacts by digest, so a revoked v1 artifact that is published again would
// not be revoked under its new digest. For each revoked digest, this command
// reads the record ARS holds for it, checks it as ES did before schema v2
// (the AGS seal, and that the digest is the v1 digest of the record's payload
// digest, artifact type and intent digest), and prints the v2 digest the same
// publisher gets when it publishes the same artifact again. The operator adds
// those digests with step 2 of the Revoke runbook before ES and AGS are
// upgraded (.runbooks/system/Governed Execution ES Revoke An Artifact Or
// Signer.md, "Carry revocations over to claims schema v2").
//
// It reads ARS's current index and every AGS signing key backup the rotation
// tool left (each holds the ARS index and the ES config it retired, and the
// blobs stay in ARS's blob store), so a record retired by a key rotation is
// found and checked with the key that signed it. It reads only
// runtime_trust from egs.json and only verification.provenance from es.json,
// and prints no other field.
//
// Usage: revocationcarryover [-egs-config path] [-ars-config path]
// [-es-config path] [-signing-key-backups dir] [-allow-lapse digest]...
//
// Exit status: 0 every revoked artifact digest is carried over (each digest it
// derives is already revoked, or the record is already in schema v2); 1 not
// yet: a digest to add, a revoked digest no registry holds, or a record that
// fails a check; 2 usage, or a config, index or backup it cannot read.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	arscontract "execution-substrate/ars/contract"
	arsindex "execution-substrate/ars/index"
	arsstore "execution-substrate/ars/store"
	egscontract "execution-substrate/egs/contract"
	evidencev1 "execution-substrate/internal/contracts/evidence/v1"
)

const (
	defaultEGSConfig         = "/etc/execution-substrate/egs.json"
	defaultARSConfig         = "/etc/execution-substrate/ars.json"
	defaultESConfig          = "/etc/execution-substrate/es.json"
	defaultSigningKeyBackups = "/var/backups/execution-substrate-signing-keys"

	// retiredSchemaVersion is claims schema v1, whose artifact digest does not
	// name the publisher. This command is the only code that still reads it.
	retiredSchemaVersion = "v1"
	// backupIndexName and backupESConfigName are the copies the signing key
	// rotation writes into each backup folder
	// (.docs/system_overview/remote_supported_host_alpha.md, "Remote Signing
	// Key Rotation", steps 2 and 5).
	backupIndexName    = "ars-index.json"
	backupESConfigName = "es.json"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type digestList []string

func (d *digestList) String() string { return strings.Join(*d, ",") }

func (d *digestList) Set(value string) error {
	if arsstore.ValidateDigest(value) != nil {
		return fmt.Errorf("%q is not sha256: and 64 lower-case hex characters", value)
	}
	*d = append(*d, value)
	return nil
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("revocationcarryover", flag.ContinueOnError)
	flags.SetOutput(stderr)
	egsPath := flags.String("egs-config", defaultEGSConfig, "EGS config; only runtime_trust is read")
	arsPath := flags.String("ars-config", defaultARSConfig, "ARS config; only storage is read")
	esPath := flags.String("es-config", defaultESConfig, "ES config; only verification.provenance is read")
	backupsDir := flags.String("signing-key-backups", defaultSigningKeyBackups, "folder of AGS signing key backups; a missing folder means none")
	var lapses digestList
	flags.Var(&lapses, "allow-lapse", "a revoked artifact digest that no registry holds, whose revocation you accept will match nothing after the upgrade (repeatable)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "revocationcarryover: unexpected argument %q\n", flags.Arg(0))
		return 2
	}

	report, err := carryOver(*egsPath, *arsPath, *esPath, *backupsDir, lapses)
	if err != nil {
		fmt.Fprintf(stderr, "revocationcarryover: %v\n", err)
		return 2
	}
	report.write(stdout)
	if report.complete() {
		return 0
	}
	return 1
}

// verifier is one AGS provenance key, as ES's verification.provenance names it.
type verifier struct {
	keyID     string
	algorithm string
	publicKey ed25519.PublicKey
}

// registry is one ARS index with the AGS key that sealed its records.
type registry struct {
	label   string
	records int
	index   *arsindex.FileIndex
	key     verifier
}

// carried is one revoked v1 artifact digest carried over for one publisher.
type carried struct {
	from      string
	to        string
	publisher string
	registry  string
}

type report struct {
	registries []string
	revoked    int
	carried    []carried
	toAdd      []carried
	alreadyV2  []string
	notFound   []string
	lapsed     []string
	refused    []string
}

func (r report) complete() bool {
	return len(r.toAdd) == 0 && len(r.notFound) == 0 && len(r.refused) == 0
}

func (r report) write(w io.Writer) {
	for _, line := range r.registries {
		fmt.Fprintln(w, line)
	}
	for _, c := range r.carried {
		fmt.Fprintf(w, "carried over: %s -> %s (publisher %s, registry %s)\n", c.from, c.to, c.publisher, c.registry)
	}
	for _, d := range r.alreadyV2 {
		fmt.Fprintf(w, "already claims schema v2: %s\n", d)
	}
	for _, c := range r.toAdd {
		fmt.Fprintf(w, "to add: %s (carries over %s, publisher %s, registry %s)\n", c.to, c.from, c.publisher, c.registry)
	}
	for _, d := range r.notFound {
		fmt.Fprintf(w, "not found: %s is in no registry index read, so no claims schema v2 digest can be derived for it\n", d)
	}
	for _, d := range r.lapsed {
		fmt.Fprintf(w, "lapse allowed: %s is in no registry index read; its revocation matches nothing after the upgrade\n", d)
	}
	for _, line := range r.refused {
		fmt.Fprintf(w, "refused: %s\n", line)
	}
	fmt.Fprintf(w, "revoked artifact digests: %d; carried over: %d; already claims schema v2: %d; to add: %d; not found: %d; lapse allowed: %d; refused: %d\n",
		r.revoked, len(r.carried), len(r.alreadyV2), len(r.toAdd), len(r.notFound), len(r.lapsed), len(r.refused))
	switch {
	case r.complete():
		fmt.Fprintln(w, "every revoked artifact digest is carried over to claims schema v2")
	case len(r.toAdd) > 0 && len(r.notFound) == 0 && len(r.refused) == 0:
		fmt.Fprintln(w, "not yet carried over: add each \"to add\" digest with step 2 of the Revoke runbook, restart EGS and then ES, and run this again")
	default:
		fmt.Fprintln(w, "not carried over: resolve each \"not found\" and \"refused\" line (see the Revoke runbook), add each \"to add\" digest, and run this again")
	}
}

func carryOver(egsPath, arsPath, esPath, backupsDir string, lapses []string) (report, error) {
	revoked, err := loadRevokedArtifacts(egsPath)
	if err != nil {
		return report{}, err
	}
	rootDir, indexPath, err := loadARSStorage(arsPath)
	if err != nil {
		return report{}, err
	}
	blobs, err := arsstore.NewFilesystemStore(rootDir)
	if err != nil {
		return report{}, fmt.Errorf("%s: %w", arsPath, err)
	}
	currentKey, err := loadProvenanceKey(esPath)
	if err != nil {
		return report{}, err
	}
	registries, out, err := loadRegistries(indexPath, currentKey, backupsDir)
	if err != nil {
		return report{}, err
	}
	out.revoked = len(revoked)

	revokedSet := map[string]bool{}
	for _, digest := range revoked {
		revokedSet[digest] = true
	}

	// First pass: every record any registry holds for a revoked digest.
	targets := map[string]bool{}
	found := map[string]bool{}
	seen := map[[2]string]bool{}
	for _, digest := range revoked {
		for _, reg := range registries {
			entry, ok, err := reg.index.Lookup(digest)
			if err != nil {
				out.refused = append(out.refused, fmt.Sprintf("%s in registry %s: %v", digest, reg.label, err))
				found[digest] = true
				continue
			}
			if !ok {
				continue
			}
			found[digest] = true
			result, err := checkRecord(digest, entry, blobs, reg.key)
			if err != nil {
				out.refused = append(out.refused, fmt.Sprintf("%s in registry %s: %v", digest, reg.label, err))
				continue
			}
			if result.alreadyV2 {
				if !seen[[2]string{digest, digest}] {
					seen[[2]string{digest, digest}] = true
					out.alreadyV2 = append(out.alreadyV2, digest)
				}
				continue
			}
			if seen[[2]string{digest, result.to}] {
				continue
			}
			seen[[2]string{digest, result.to}] = true
			targets[result.to] = true
			c := carried{from: digest, to: result.to, publisher: result.publisher, registry: reg.label}
			if revokedSet[result.to] {
				out.carried = append(out.carried, c)
			} else {
				out.toAdd = append(out.toAdd, c)
			}
		}
	}

	// Second pass: a revoked digest no registry holds is either a digest this
	// command derived (already added) or one it cannot carry over.
	allowed := map[string]bool{}
	for _, digest := range lapses {
		allowed[digest] = true
	}
	for _, digest := range revoked {
		if found[digest] || targets[digest] {
			continue
		}
		if allowed[digest] {
			out.lapsed = append(out.lapsed, digest)
			delete(allowed, digest)
			continue
		}
		out.notFound = append(out.notFound, digest)
	}
	for _, digest := range lapses {
		if allowed[digest] {
			out.refused = append(out.refused, fmt.Sprintf("-allow-lapse %s: not a revoked artifact digest that no registry holds", digest))
			delete(allowed, digest)
		}
	}
	return out, nil
}

func loadRevokedArtifacts(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read EGS config: %w", err)
	}
	// Only runtime_trust is decoded: egs.json also holds EGS's private key.
	var doc struct {
		RuntimeTrust egscontract.RuntimeTrustPolicy `json:"runtime_trust"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode %s: runtime_trust is not as EGS reads it", path)
	}
	if err := doc.RuntimeTrust.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return doc.RuntimeTrust.Normalized().ArtifactPolicy.RevokedArtifacts, nil
}

func loadARSStorage(path string) (string, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", fmt.Errorf("read ARS config: %w", err)
	}
	var doc struct {
		Storage struct {
			RootDir   string `json:"root_dir"`
			IndexFile string `json:"index_file"`
		} `json:"storage"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", "", fmt.Errorf("decode %s: %v", path, err)
	}
	if strings.TrimSpace(doc.Storage.RootDir) == "" || strings.TrimSpace(doc.Storage.IndexFile) == "" {
		return "", "", fmt.Errorf("%s: storage.root_dir and storage.index_file are required", path)
	}
	return doc.Storage.RootDir, doc.Storage.IndexFile, nil
}

func loadProvenanceKey(path string) (verifier, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return verifier{}, fmt.Errorf("read ES config: %w", err)
	}
	var doc struct {
		Verification struct {
			Provenance struct {
				Algorithm    string `json:"algorithm"`
				KeyID        string `json:"key_id"`
				PublicKeyHex string `json:"public_key_hex"`
			} `json:"provenance"`
		} `json:"verification"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return verifier{}, fmt.Errorf("decode %s: %v", path, err)
	}
	p := doc.Verification.Provenance
	if strings.TrimSpace(p.Algorithm) != "ed25519" {
		return verifier{}, fmt.Errorf("%s: verification.provenance.algorithm must be ed25519", path)
	}
	if strings.TrimSpace(p.KeyID) == "" {
		return verifier{}, fmt.Errorf("%s: verification.provenance.key_id is required", path)
	}
	key, err := hex.DecodeString(strings.TrimSpace(p.PublicKeyHex))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return verifier{}, fmt.Errorf("%s: verification.provenance.public_key_hex must be a hex Ed25519 public key", path)
	}
	return verifier{keyID: strings.TrimSpace(p.KeyID), algorithm: "ed25519", publicKey: ed25519.PublicKey(key)}, nil
}

func loadRegistries(indexPath string, currentKey verifier, backupsDir string) ([]registry, report, error) {
	var out report
	current, err := arsindex.Load(indexPath)
	if err != nil {
		return nil, out, fmt.Errorf("%s: %w", indexPath, err)
	}
	registries := []registry{{label: "current", records: current.Count(), index: current, key: currentKey}}
	out.registries = append(out.registries, fmt.Sprintf("registry current: %s, %d records, AGS key %s", indexPath, current.Count(), currentKey.keyID))

	entries, err := os.ReadDir(backupsDir)
	if errors.Is(err, os.ErrNotExist) {
		out.registries = append(out.registries, fmt.Sprintf("signing key backups: none (%s does not exist)", backupsDir))
		return registries, out, nil
	}
	if err != nil {
		return nil, out, fmt.Errorf("read signing key backups: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		folder := filepath.Join(backupsDir, name)
		info, err := os.Lstat(folder)
		if err != nil {
			return nil, out, fmt.Errorf("read signing key backup %s: %w", folder, err)
		}
		if !info.IsDir() {
			return nil, out, fmt.Errorf("%s is not a folder: the signing key backups folder holds only backup folders", folder)
		}
		if strings.HasPrefix(name, ".") {
			// The rotation builds a backup under a .incomplete- name and
			// renames it only once every copy is on disk.
			out.registries = append(out.registries, fmt.Sprintf("registry skipped: %s (an incomplete backup)", folder))
			continue
		}
		backupIndex := filepath.Join(folder, backupIndexName)
		if _, err := os.Lstat(backupIndex); errors.Is(err, os.ErrNotExist) {
			// The rotation copies the index at its step 5; a backup without
			// one never retired the index it left in place.
			out.registries = append(out.registries, fmt.Sprintf("registry skipped: %s (holds no %s: that rotation did not retire the index)", folder, backupIndexName))
			continue
		}
		index, err := arsindex.Load(backupIndex)
		if err != nil {
			return nil, out, fmt.Errorf("%s: %w", backupIndex, err)
		}
		key, err := loadProvenanceKey(filepath.Join(folder, backupESConfigName))
		if err != nil {
			return nil, out, err
		}
		registries = append(registries, registry{label: name, records: index.Count(), index: index, key: key})
		out.registries = append(out.registries, fmt.Sprintf("registry %s: %s, %d records, AGS key %s", name, backupIndex, index.Count(), key.keyID))
	}
	return registries, out, nil
}

type recordResult struct {
	alreadyV2 bool
	to        string
	publisher string
}

// checkRecord follows the index entry to the evidence ARS holds for digest
// and checks it as ES does: the discovery record names digest and the
// evidence's identity, the evidence is sealed by key, and its artifact digest
// is the one its schema's rule derives.
func checkRecord(digest string, entry arsindex.Entry, blobs *arsstore.FilesystemStore, key verifier) (recordResult, error) {
	discoveryBytes, err := blobs.Read(entry.DiscoveryDigest)
	if err != nil {
		return recordResult{}, fmt.Errorf("discovery record %s: %v", entry.DiscoveryDigest, err)
	}
	var discovery arscontract.ArtifactDiscovery
	if err := decodeStrict(discoveryBytes, &discovery); err != nil {
		return recordResult{}, fmt.Errorf("discovery record %s: %v", entry.DiscoveryDigest, err)
	}
	if discovery.Artifact.ArtifactDigest != digest {
		return recordResult{}, fmt.Errorf("discovery record %s names artifact %s", entry.DiscoveryDigest, discovery.Artifact.ArtifactDigest)
	}
	evidenceBytes, err := blobs.Read(discovery.Evidence.Digest)
	if err != nil {
		return recordResult{}, fmt.Errorf("evidence %s: %v", discovery.Evidence.Digest, err)
	}
	var evidence evidencev1.ArtifactEvidence
	if err := decodeStrict(evidenceBytes, &evidence); err != nil {
		return recordResult{}, fmt.Errorf("evidence %s: %v", discovery.Evidence.Digest, err)
	}
	identity := evidence.Claims.Package.Identity
	if strings.TrimSpace(identity.ArtifactDigest) != digest {
		return recordResult{}, fmt.Errorf("evidence %s claims artifact %s", discovery.Evidence.Digest, strings.TrimSpace(identity.ArtifactDigest))
	}
	if discovery.Payload.Digest != strings.TrimSpace(identity.PayloadDigest) ||
		discovery.Artifact.ArtifactType != strings.TrimSpace(identity.ArtifactType) ||
		discovery.Artifact.IntentDigest != strings.TrimSpace(identity.IntentDigest) {
		return recordResult{}, fmt.Errorf("discovery record %s does not match the identity of evidence %s", entry.DiscoveryDigest, discovery.Evidence.Digest)
	}

	switch evidence.Claims.SchemaVersion {
	case evidencev1.Version:
		if err := evidencev1.Verify(evidence, key.keyID, key.algorithm, key.publicKey); err != nil {
			return recordResult{}, fmt.Errorf("evidence %s: %v", discovery.Evidence.Digest, err)
		}
		return recordResult{alreadyV2: true}, nil
	case retiredSchemaVersion:
		to, publisher, err := carryOverV1(evidence, digest, key)
		if err != nil {
			return recordResult{}, fmt.Errorf("evidence %s: %v", discovery.Evidence.Digest, err)
		}
		return recordResult{to: to, publisher: publisher}, nil
	default:
		return recordResult{}, fmt.Errorf("evidence %s has claims schema_version %q", discovery.Evidence.Digest, evidence.Claims.SchemaVersion)
	}
}

// carryOverV1 checks a claims schema v1 record and returns the v2 artifact
// digest its publisher gets for the same payload, artifact type and intent.
func carryOverV1(evidence evidencev1.ArtifactEvidence, digest string, key verifier) (string, string, error) {
	identity := evidence.Claims.Package.Identity
	if identity.PublisherPrincipal != "" {
		return "", "", fmt.Errorf("a claims schema v1 record carries no publisher_principal")
	}
	v1Digest := deriveV1ArtifactDigest(identity.PayloadDigest, identity.ArtifactType, identity.IntentDigest)
	if v1Digest != digest {
		return "", "", fmt.Errorf("artifact digest %s is not the claims schema v1 digest of its payload digest, artifact type and intent digest", digest)
	}
	publisher := strings.TrimSpace(evidence.Claims.Package.Publication.Invoker.Principal)
	if publisher == "" {
		return "", "", fmt.Errorf("claims.package.publication.invoker.principal is empty")
	}
	v2Digest, err := evidencev1.DeriveArtifactDigest(identity.PayloadDigest, identity.ArtifactType, identity.IntentDigest, publisher)
	if err != nil {
		return "", "", err
	}
	canonical, err := v1CanonicalBytes(evidence.Claims, v1Digest, v2Digest, publisher)
	if err != nil {
		return "", "", err
	}
	if err := verifySeal(evidence.Seal, canonical, key); err != nil {
		return "", "", err
	}
	return v2Digest, publisher, nil
}

// deriveV1ArtifactDigest is the artifact identity rule of claims schema v1,
// frozen: the SHA-256 of the canonical JSON of the schema version, the payload
// digest, the artifact type and the intent digest. The inputs are checked by
// evidencev1.DeriveArtifactDigest, which carryOverV1 calls with the same ones.
func deriveV1ArtifactDigest(payloadDigest, artifactType, intentDigest string) string {
	canonical, err := json.Marshal(struct {
		SchemaVersion string `json:"schema_version"`
		PayloadDigest string `json:"payload_digest"`
		ArtifactType  string `json:"artifact_type"`
		IntentDigest  string `json:"intent_digest"`
	}{retiredSchemaVersion, strings.TrimSpace(payloadDigest), strings.TrimSpace(artifactType), strings.TrimSpace(intentDigest)})
	if err != nil {
		return ""
	}
	return evidencev1.ContentDigest(canonical)
}

// v1CanonicalBytes returns the bytes AGS sealed for a claims schema v1 record.
// Schema v2 changed exactly three things in the canonical claims bytes: the
// schema_version, the artifact_digest, and a publisher_principal field after
// intent_digest in claims.package.identity. So the v1 bytes are the v2 bytes
// of the same claims with those three undone; every other byte, and every
// check Claims.CanonicalBytes makes on the rest of the record, is shared.
// TestCarriesOverRecordsTheBaseAGSSealed checks this against records the
// AGS of trunk_dev f173058 (schema v1) sealed.
func v1CanonicalBytes(claims evidencev1.Claims, v1Digest, v2Digest, publisher string) ([]byte, error) {
	claims.SchemaVersion = evidencev1.Version
	claims.Package.Identity.ArtifactDigest = v2Digest
	claims.Package.Identity.PublisherPrincipal = publisher
	v2Bytes, err := claims.CanonicalBytes()
	if err != nil {
		return nil, err
	}
	publisherJSON, err := json.Marshal(publisher)
	if err != nil {
		return nil, err
	}
	steps := []struct{ from, to string }{
		{`{"schema_version":"` + evidencev1.Version + `",`, `{"schema_version":"` + retiredSchemaVersion + `",`},
		{`"artifact_digest":"` + v2Digest + `"`, `"artifact_digest":"` + v1Digest + `"`},
		{`,"publisher_principal":` + string(publisherJSON), ``},
	}
	out := v2Bytes
	for i, step := range steps {
		if bytes.Count(out, []byte(step.from)) != 1 || (i == 0 && !bytes.HasPrefix(out, []byte(step.from))) {
			return nil, fmt.Errorf("the canonical claims bytes are not in the shape claims schema v2 gives them")
		}
		out = bytes.Replace(out, []byte(step.from), []byte(step.to), 1)
	}
	return out, nil
}

// verifySeal makes the checks evidencev1.Verify makes, on given canonical bytes.
func verifySeal(seal evidencev1.Seal, canonical []byte, key verifier) error {
	if strings.TrimSpace(seal.KeyID) != key.keyID {
		return fmt.Errorf("sealed with key %q, not the registry's AGS key %q", strings.TrimSpace(seal.KeyID), key.keyID)
	}
	if strings.TrimSpace(seal.Algorithm) != key.algorithm {
		return fmt.Errorf("unexpected signing algorithm")
	}
	if strings.TrimSpace(seal.ContentDigest) != evidencev1.ContentDigest(canonical) {
		return fmt.Errorf("content digest mismatch")
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seal.Signature))
	if err != nil {
		return fmt.Errorf("decode signature: %v", err)
	}
	if !ed25519.Verify(key.publicKey, canonical, signature) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

func decodeStrict(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("trailing data after the JSON document")
	}
	return nil
}
