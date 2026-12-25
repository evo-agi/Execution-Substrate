package contract_test

// FuzzTrustModelRecord checks the EGS trust model record against arbitrary
// JSON and against mutations of each signed field:
//
//   - no reader, validator, canonicalizer or digest function panics or hangs
//     on any input;
//   - what the JSON reader accepts, written out and read again, is the same
//     value;
//   - the signed bytes depend only on the signed value: the same value gives
//     the same bytes each time, and a value changed in any signed field gives
//     other bytes.
//
// The package itself has no signing or verification function (EGS signs and
// ES verifies), so the statement about refusing a changed signed value has no
// function to test here; the signed bytes and their stability are checked
// here. Values that differ only in white space around a normalized list entry
// or in the order of a list are the same signed value, so the mutations
// compare normalized list content.
//
// To fuzz:
//   go test ./egs/contract/ -run '^$' -fuzz '^FuzzTrustModelRecord$' -fuzztime 10m -fuzzminimizetime 1s
//
// A fuzz run minimizes interesting inputs by default; without a short
// -fuzzminimizetime a run can spend most of its time making one input smaller.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"execution-substrate/egs/contract"
)

const (
	fuzzTrustDigestA = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	fuzzTrustDigestB = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	fuzzTrustDigestC = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

func fuzzTrustBaseModel() contract.NoncedTrustModel {
	return contract.NoncedTrustModel{
		Format: contract.NoncedTrustModelFormat,
		Nonce:  base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, contract.NoncedTrustModelNonceBytes)),
		RuntimeTrust: contract.RuntimeTrustPolicy{
			SignerPolicy: contract.SignerPolicy{
				AllowedSigners: []string{"allowed-a", "allowed-b", "allowed-c"},
				RevokedSigners: []string{"revoked-a", "revoked-b", "revoked-c"},
			},
			ArtifactPolicy: contract.ArtifactPolicy{
				RevokedArtifacts: []string{fuzzTrustDigestA, fuzzTrustDigestB, fuzzTrustDigestC},
			},
		},
		Sequence: 7,
	}
}

func fuzzTrustContainsTrimmed(values []string, candidate string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == candidate {
			return true
		}
	}
	return false
}

func fuzzTrustUniqueString(values []string, content string) string {
	candidate := strings.TrimSpace(content)
	if candidate == "" {
		candidate = "fuzz-value"
	}
	for fuzzTrustContainsTrimmed(values, candidate) {
		candidate += "-x"
	}
	return candidate
}

func fuzzTrustUniqueDigest(values []string, content string) string {
	material := content
	for {
		sum := sha256.Sum256([]byte(material))
		digest := "sha256:" + hex.EncodeToString(sum[:])
		if !fuzzTrustContainsTrimmed(values, digest) {
			return digest
		}
		material += "-x"
	}
}

func fuzzTrustFirst(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func fuzzTrustReplaceFirstUpper(values []string) ([]string, bool) {
	if len(values) == 0 {
		return values, false
	}
	before := strings.TrimSpace(values[0])
	upper := strings.ToUpper(before)
	if upper == before {
		return values, false
	}
	next := append([]string(nil), values...)
	next[0] = upper
	return next, true
}

func fuzzTrustNonceFrom(content string) string {
	sum := sha256.Sum256([]byte(content))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func fuzzTrustSequenceFrom(content string, current int64) int64 {
	sum := sha256.Sum256([]byte(content))
	sequence := int64(binary.BigEndian.Uint64(sum[:8])%uint64(contract.MaxTrustModelSequence)) + 1
	if sequence == current {
		sequence = sequence%contract.MaxTrustModelSequence + 1
	}
	return sequence
}

type fuzzTrustFieldMutation struct {
	name   string
	good   func(contract.RuntimeTrustPolicy) string
	mutate func(*contract.RuntimeTrustPolicy, string) bool
}

var fuzzTrustFieldMutations = []fuzzTrustFieldMutation{
	{"signer_policy.allowed_signers", func(trust contract.RuntimeTrustPolicy) string {
		return fuzzTrustFirst(trust.SignerPolicy.AllowedSigners)
	}, func(trust *contract.RuntimeTrustPolicy, content string) bool {
		next := append([]string(nil), trust.SignerPolicy.AllowedSigners...)
		next = append(next, fuzzTrustUniqueString(next, content))
		trust.SignerPolicy.AllowedSigners = next
		return true
	}},
	{"signer_policy.revoked_signers", func(trust contract.RuntimeTrustPolicy) string {
		return fuzzTrustFirst(trust.SignerPolicy.RevokedSigners)
	}, func(trust *contract.RuntimeTrustPolicy, content string) bool {
		next := append([]string(nil), trust.SignerPolicy.RevokedSigners...)
		next = append(next, fuzzTrustUniqueString(next, content))
		trust.SignerPolicy.RevokedSigners = next
		return true
	}},
	{"artifact_policy.revoked_artifacts", func(trust contract.RuntimeTrustPolicy) string {
		return fuzzTrustFirst(trust.ArtifactPolicy.RevokedArtifacts)
	}, func(trust *contract.RuntimeTrustPolicy, content string) bool {
		next := append([]string(nil), trust.ArtifactPolicy.RevokedArtifacts...)
		next = append(next, fuzzTrustUniqueDigest(next, content))
		trust.ArtifactPolicy.RevokedArtifacts = next
		return true
	}},
	{"signer_policy.allowed_signers.first_entry_upper", func(trust contract.RuntimeTrustPolicy) string {
		return fuzzTrustFirst(trust.SignerPolicy.AllowedSigners)
	}, func(trust *contract.RuntimeTrustPolicy, _ string) bool {
		next, changed := fuzzTrustReplaceFirstUpper(trust.SignerPolicy.AllowedSigners)
		trust.SignerPolicy.AllowedSigners = next
		return changed
	}},
	{"signer_policy.revoked_signers.first_entry_upper", func(trust contract.RuntimeTrustPolicy) string {
		return fuzzTrustFirst(trust.SignerPolicy.RevokedSigners)
	}, func(trust *contract.RuntimeTrustPolicy, _ string) bool {
		next, changed := fuzzTrustReplaceFirstUpper(trust.SignerPolicy.RevokedSigners)
		trust.SignerPolicy.RevokedSigners = next
		return changed
	}},
}

type fuzzModelMutation struct {
	name   string
	good   func(contract.NoncedTrustModel) string
	mutate func(*contract.NoncedTrustModel, string) (modelChanged, trustChanged bool)
}

func fuzzTrustModelMutations() []fuzzModelMutation {
	mutations := []fuzzModelMutation{
		{"format", func(model contract.NoncedTrustModel) string {
			return model.Format
		}, func(model *contract.NoncedTrustModel, content string) (bool, bool) {
			before := model.Format
			model.Format = content
			return content != before, false
		}},
		{"nonce", func(model contract.NoncedTrustModel) string {
			return model.Nonce
		}, func(model *contract.NoncedTrustModel, content string) (bool, bool) {
			before := model.Nonce
			next := fuzzTrustNonceFrom(content)
			if next == before {
				next = fuzzTrustNonceFrom(content + "-x")
			}
			model.Nonce = next
			return next != before, false
		}},
	}
	for _, trustMutation := range fuzzTrustFieldMutations {
		trustMutation := trustMutation
		mutations = append(mutations, fuzzModelMutation{
			name: "runtime_trust." + trustMutation.name,
			good: func(model contract.NoncedTrustModel) string {
				return trustMutation.good(model.RuntimeTrust)
			},
			mutate: func(model *contract.NoncedTrustModel, content string) (bool, bool) {
				changed := trustMutation.mutate(&model.RuntimeTrust, content)
				return changed, changed
			},
		})
	}
	return append(mutations, fuzzModelMutation{
		name: "sequence",
		good: func(model contract.NoncedTrustModel) string {
			return strconv.FormatInt(model.Sequence, 10)
		},
		mutate: func(model *contract.NoncedTrustModel, content string) (bool, bool) {
			before := model.Sequence
			next := fuzzTrustSequenceFrom(content, before)
			model.Sequence = next
			return next != before, false
		},
	})
}

func fuzzContractRoundTrip[T any](t *testing.T, raw []byte, label string) (T, bool) {
	t.Helper()
	var first T
	if err := json.Unmarshal(raw, &first); err != nil {
		var zero T
		return zero, false
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("the reader accepted %s %q but marshaling failed: %v", label, raw, err)
	}
	var second T
	if err := json.Unmarshal(encoded, &second); err != nil {
		t.Fatalf("the reader accepted %s %q, written as %q, but could not read it again: %v", label, raw, encoded, err)
	}
	if got, want := second, first; !reflect.DeepEqual(got, want) {
		t.Fatalf("the reader accepted %s %q, written out and read again gave %+v, want %+v", label, raw, got, want)
	}
	return first, true
}

func fuzzTrustAllocatedBytes() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}

func fuzzTrustAllocationLimit(inputLen int) uint64 {
	// A trust model of 100,571 bytes allocates 15,315,592 bytes (152 per byte).
	// The evidence record needs the most, at 165 bytes per input byte.
	return uint64(1<<20) + uint64(inputLen)*256
}

func FuzzTrustModelRecord(f *testing.F) {
	base := fuzzTrustBaseModel()
	if err := base.Validate(); err != nil {
		f.Fatalf("base trust model does not validate: %v", err)
	}
	baseCanonical, err := base.CanonicalBytes()
	if err != nil {
		f.Fatalf("base trust model canonical bytes: %v", err)
	}
	baseJSON, err := json.Marshal(base)
	if err != nil {
		f.Fatalf("marshal base trust model: %v", err)
	}
	var decodedBase contract.NoncedTrustModel
	if err := json.Unmarshal(baseJSON, &decodedBase); err != nil {
		f.Fatalf("read the base trust model: %v", err)
	}
	if got, want := decodedBase, base; !reflect.DeepEqual(got, want) {
		f.Fatalf("the written base trust model read again = %+v, want %+v", got, want)
	}
	for _, seed := range [][]byte{
		baseJSON,
		[]byte{},
		[]byte(`{}`),
		[]byte(`null`),
		[]byte(`[]`),
		[]byte(`"x"`),
		[]byte(`{"version":"v1","update_revision":7}`),
		[]byte(`{"signer_policy":{"allowed_signers":["a"],"revoked_signers":[]},` +
			`"artifact_policy":{"revoked_artifacts":[]}}`),
		[]byte(`{"format":"` + contract.NoncedTrustModelFormat + `","nonce":"!!!",` +
			`"runtime_trust":{"signer_policy":{"allowed_signers":["a","a"]},` +
			`"artifact_policy":{"revoked_artifacts":["bad"]}},"sequence":9007199254740992}`),
		[]byte(" {\n} "),
	} {
		f.Add(seed, uint8(0), "mutated")
	}
	mutations := fuzzTrustModelMutations()
	for i := range mutations {
		mutation := mutations[i]
		good := mutation.good(base)
		f.Add(baseJSON, uint8(i), "mutated-"+mutation.name)
		f.Add(baseJSON, uint8(i), strings.ToUpper(good))
		f.Add(baseJSON, uint8(i), good+"x")
		if mutation.name == "runtime_trust.signer_policy.revoked_signers" {
			f.Add(baseJSON, uint8(i), "zz")
		}
	}
	f.Add(baseJSON, uint8(0), base.Format) // an unchanged signed value
	f.Fuzz(func(t *testing.T, raw []byte, field uint8, content string) {
		before := fuzzTrustAllocatedBytes()
		// Statements 1 and 2: arbitrary JSON through every function and the
		// JSON reader/writer round trip.
		_ = contract.ValidNoncedTrustModelNonce(string(raw))
		for _, sequence := range []int64{0, -1, 1, contract.MaxTrustModelSequence, contract.MaxTrustModelSequence + 1} {
			_ = contract.ValidTrustModelSequence(sequence)
		}
		if len(raw) >= 8 {
			_ = contract.ValidTrustModelSequence(int64(binary.BigEndian.Uint64(raw[:8])))
		}

		if model, ok := fuzzContractRoundTrip[contract.NoncedTrustModel](t, raw, "trust model"); ok {
			_ = model.Validate()
			_ = model.RuntimeTrust.Normalized()
			_ = model.RuntimeTrust.Validate()
			_, _ = model.RuntimeTrust.PayloadDigest()
			_, _ = model.RuntimeTrust.CanonicalBytes()
			_, _ = contract.SequencedTrustBytes(model.RuntimeTrust, model.Sequence)
			_, _ = contract.SequencedTrustDigest(model.RuntimeTrust, model.Sequence)
			if canonical, canonicalErr := model.CanonicalBytes(); canonicalErr == nil {
				again, againErr := model.CanonicalBytes()
				if againErr != nil || !bytes.Equal(canonical, again) {
					t.Fatalf("canonical bytes are not deterministic for %q: %q then %q (%v)", raw, canonical, again, againErr)
				}
			}
		}
		if trust, ok := fuzzContractRoundTrip[contract.RuntimeTrustPolicy](t, raw, "runtime trust"); ok {
			_ = trust.Validate()
			_ = trust.Normalized()
			_, _ = trust.PayloadDigest()
			if canonical, canonicalErr := trust.CanonicalBytes(); canonicalErr == nil {
				again, againErr := trust.CanonicalBytes()
				if againErr != nil || !bytes.Equal(canonical, again) {
					t.Fatalf("runtime trust canonical bytes are not deterministic for %q: %q then %q (%v)", raw, canonical, again, againErr)
				}
			}
			_, _ = contract.SequencedTrustBytes(trust, 1)
			_, _ = contract.SequencedTrustDigest(trust, 1)
		}
		if publication, ok := fuzzContractRoundTrip[contract.PublicationMetadata](t, raw, "publication metadata"); ok {
			_ = publication.Validate()
			_ = publication.Normalized()
		}

		// Statement 3: change one signed field of a valid model to the
		// content the fuzzer chose and check the signed bytes.
		baseTrustCanonical, err := base.RuntimeTrust.CanonicalBytes()
		if err != nil {
			t.Fatalf("base runtime trust canonical bytes: %v", err)
		}
		baseSequenced, err := contract.SequencedTrustBytes(base.RuntimeTrust, base.Sequence)
		if err != nil {
			t.Fatalf("base sequenced trust bytes: %v", err)
		}
		baseSequencedDigest, err := contract.SequencedTrustDigest(base.RuntimeTrust, base.Sequence)
		if err != nil {
			t.Fatalf("base sequenced trust digest: %v", err)
		}

		mutation := mutations[int(field)%len(mutations)]
		mutated := base
		modelChanged, trustChanged := mutation.mutate(&mutated, content)
		mutatedCanonical, canonicalErr := mutated.CanonicalBytes()
		if canonicalErr != nil {
			if modelChanged && mutated.Validate() == nil {
				t.Fatalf("changed signed field %s to %q validated but gave no canonical bytes: %v", mutation.name, content, canonicalErr)
			}
		} else {
			if modelChanged && bytes.Equal(baseCanonical, mutatedCanonical) {
				t.Fatalf("changed signed field %s to %q but the signed bytes stayed %s", mutation.name, content, baseCanonical)
			}
			if !modelChanged && !bytes.Equal(baseCanonical, mutatedCanonical) {
				t.Fatalf("unchanged signed field %s gave other signed bytes %s, want %s", mutation.name, mutatedCanonical, baseCanonical)
			}
			if deterministic, err := mutated.CanonicalBytes(); err != nil || !bytes.Equal(mutatedCanonical, deterministic) {
				t.Fatalf("canonical bytes after changing %s differ between calls: %q then %q (%v)", mutation.name, mutatedCanonical, deterministic, err)
			}
		}

		mutatedTrustCanonical, trustCanonicalErr := mutated.RuntimeTrust.CanonicalBytes()
		if trustCanonicalErr != nil {
			t.Fatalf("changed field %s to %q made the trust lists invalid: %v", mutation.name, content, trustCanonicalErr)
		}
		if trustChanged && bytes.Equal(baseTrustCanonical, mutatedTrustCanonical) {
			t.Fatalf("changed signed trust field %s to %q but the trust signed bytes stayed %s", mutation.name, content, baseTrustCanonical)
		}
		if !trustChanged && !bytes.Equal(baseTrustCanonical, mutatedTrustCanonical) {
			t.Fatalf("unchanged trust field %s gave other trust signed bytes %s, want %s", mutation.name, mutatedTrustCanonical, baseTrustCanonical)
		}

		sequenceChanged := base.Sequence != mutated.Sequence
		mutatedSequenced, err := contract.SequencedTrustBytes(mutated.RuntimeTrust, mutated.Sequence)
		if err != nil {
			t.Fatalf("sequenced trust bytes after changing %s: %v", mutation.name, err)
		}
		mutatedSequencedDigest, err := contract.SequencedTrustDigest(mutated.RuntimeTrust, mutated.Sequence)
		if err != nil {
			t.Fatalf("sequenced trust digest after changing %s: %v", mutation.name, err)
		}
		sequencedChanged := trustChanged || sequenceChanged
		if sequencedChanged && bytes.Equal(baseSequenced, mutatedSequenced) {
			t.Fatalf("changed sequenced trust field %s to %q but the sequenced bytes stayed %s", mutation.name, content, baseSequenced)
		}
		if !sequencedChanged && !bytes.Equal(baseSequenced, mutatedSequenced) {
			t.Fatalf("unchanged sequenced trust field %s gave other sequenced bytes %s, want %s", mutation.name, mutatedSequenced, baseSequenced)
		}
		if sequencedChanged && baseSequencedDigest == mutatedSequencedDigest {
			t.Fatalf("changed sequenced trust field %s to %q gave the same digest %x", mutation.name, content, baseSequencedDigest)
		}
		if !sequencedChanged && baseSequencedDigest != mutatedSequencedDigest {
			t.Fatalf("unchanged sequenced trust field %s gave another digest %x, want %x", mutation.name, mutatedSequencedDigest, baseSequencedDigest)
		}
		allocated := fuzzTrustAllocatedBytes() - before
		if allowed := fuzzTrustAllocationLimit(len(raw) + len(content)); allocated > allowed {
			t.Fatalf("reading a trust input of %d bytes allocated %d bytes, more than %d",
				len(raw), allocated, allowed)
		}
	})
}
