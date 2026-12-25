package runtimeconfig

// FuzzWorkloadZoneVaultConfigReader checks the workload-zone Vault runtime
// configuration against arbitrary stored JSON and arbitrary CA bundle text:
//
//   - no reader, validator, normalizer or certificate bundle parser panics or
//     hangs on any input;
//   - what the JSON reader accepts, written out and read again, is the same
//     value.
//
// This package has no canonical signed bytes or signing/verification function,
// so the statements about signed bytes and changed signed values do not apply
// to it.
//
// To fuzz:
//   go test ./internal/contracts/runtimeconfig/ -run '^$' -fuzz '^FuzzWorkloadZoneVaultConfigReader$' -fuzztime 10m -fuzzminimizetime 1s
//
// A fuzz run minimizes interesting inputs by default; without a short
// -fuzzminimizetime a run can spend most of its time making one input smaller.

import (
	"encoding/json"
	"reflect"
	"runtime"
	"testing"
)

// fuzzVaultCertificatePEM is a small self-signed Ed25519 CA certificate used
// only as a valid PEM certificate fixture.
const fuzzVaultCertificatePEM = `-----BEGIN CERTIFICATE-----
MIIBHjCB0aADAgECAgEBMAUGAytlcDAXMRUwEwYDVQQDEwxmdXp6IHRlc3QgY2Ew
HhcNMjAwMTAxMDAwMDAwWhcNNDAwMTAxMDAwMDAwWjAXMRUwEwYDVQQDEwxmdXp6
IHRlc3QgY2EwKjAFBgMrZXADIQDPTACLuq8AgZZSvI/JpviXo07dH9pHLqowwwnl
EcHHOaNCMEAwDgYDVR0PAQH/BAQDAgIEMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0O
BBYEFBXv084dunTbxaM/Ezbom5M82XT9MAUGAytlcANBAF+15GfxtNesZYOy0bmw
nLaLBkInUHGDsc9WgeRLOlPfykXXQ2+frxsLDYEm/L5n2koAKete2duVkn8uRYWx
Pgo=
-----END CERTIFICATE-----
`

func fuzzRuntimeConfigRoundTrip[T any](t *testing.T, document []byte, label string) (T, bool) {
	t.Helper()
	var first T
	if err := json.Unmarshal(document, &first); err != nil {
		var zero T
		return zero, false
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("the reader accepted %s %q but marshaling failed: %v", label, document, err)
	}
	var second T
	if err := json.Unmarshal(encoded, &second); err != nil {
		t.Fatalf("the reader accepted %s %q, written as %q, but could not read it again: %v", label, document, encoded, err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("the reader accepted %s %q, written out and read again gave another value:\n before %+v\n after  %+v", label, document, first, second)
	}
	return first, true
}

func fuzzVaultAllocatedBytes() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}

func fuzzVaultAllocationLimit(inputLen int) uint64 {
	// Vault settings of 21,554 bytes with one certificate repeated allocate
	// 2,501,784 bytes (116 per byte); the evidence record needs the most, at 165.
	return uint64(1<<20) + uint64(inputLen)*256
}

func FuzzWorkloadZoneVaultConfigReader(f *testing.F) {
	baseBlob := WorkloadZoneVaultConfigBlob{
		VaultConfig: WorkloadZoneVaultConfig{
			Address:     "https://vault.internal:8200",
			AuthMount:   "jwt",
			AuthRole:    "execution",
			JWTAudience: "vault",
			CABundlePEM: fuzzVaultCertificatePEM,
		},
	}
	validBlobJSON, err := json.Marshal(baseBlob)
	if err != nil {
		f.Fatalf("marshal the valid vault config blob seed: %v", err)
	}
	var decodedBase WorkloadZoneVaultConfigBlob
	if err := json.Unmarshal(validBlobJSON, &decodedBase); err != nil {
		f.Fatalf("read the base vault config blob: %v", err)
	}
	if got, want := decodedBase, baseBlob; !reflect.DeepEqual(got, want) {
		f.Fatalf("the written base vault config blob read again = %+v, want %+v", got, want)
	}
	for _, document := range [][]byte{
		validBlobJSON,
		[]byte(`{"vault_config":{"address":" https://vault.internal:8200 ","auth_mount":" jwt ",` +
			`"auth_role":" execution ","jwt_audience":" vault ","ca_bundle_pem":"not pem"}}`),
		[]byte(`{"vault_config":{"address":"https://vault.internal:8200","auth_mount":"jwt","auth_role":"execution","jwt_audience":"vault"},"extra":true}`),
		[]byte(`{"digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`),
		[]byte(`{"address":"https://vault.internal:8200","auth_mount":"jwt","auth_role":"execution","jwt_audience":"vault"}`),
		[]byte(`{"vault_config":{"ADDRESS":"https://vault.internal:8200"},"vault_config":null}`),
		[]byte{},
		[]byte(`{}`),
		[]byte(`null`),
		[]byte(`[]`),
		[]byte(`"x"`),
		[]byte(" {\n} "),
		[]byte(`{"vault_config":`),
	} {
		f.Add(document, []byte(fuzzVaultCertificatePEM))
	}
	for _, bundle := range []string{
		fuzzVaultCertificatePEM,
		fuzzVaultCertificatePEM + fuzzVaultCertificatePEM,
		"  \n" + fuzzVaultCertificatePEM + "\n  ",
		"",
		"not pem",
		"-----BEGIN PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----\n",
		"-----BEGIN CERTIFICATE-----\n!!not base64!!\n-----END CERTIFICATE-----\n",
		"-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n",
		fuzzVaultCertificatePEM + "trailing data",
	} {
		f.Add([]byte(`{}`), []byte(bundle))
	}
	f.Fuzz(func(t *testing.T, document []byte, bundle []byte) {
		before := fuzzVaultAllocatedBytes()
		text := string(bundle)
		_ = validatePEMCertificateBundle(text)
		_ = WorkloadZoneVaultConfig{
			Address:     "https://vault.internal:8200",
			AuthMount:   "jwt",
			AuthRole:    "execution",
			JWTAudience: "vault",
			CABundlePEM: text,
		}.Validate()
		_ = WorkloadZoneVaultConfig{
			Address:     text,
			AuthMount:   text,
			AuthRole:    text,
			JWTAudience: text,
			CABundlePEM: text,
		}.Validate()
		_ = WorkloadZoneVaultConfigRef{Digest: text}.Validate()
		_ = WorkloadZoneVaultConfig{}.Normalized()
		_ = WorkloadZoneVaultConfigBlob{}.Normalized()
		_ = WorkloadZoneVaultConfigRef{}.Normalized()

		if blob, ok := fuzzRuntimeConfigRoundTrip[WorkloadZoneVaultConfigBlob](t, document, "workload-zone vault config blob"); ok {
			_ = blob.Validate()
			_ = blob.Normalized()
			_ = blob.Normalized().Validate()
		}
		if ref, ok := fuzzRuntimeConfigRoundTrip[WorkloadZoneVaultConfigRef](t, document, "workload-zone vault config ref"); ok {
			_ = ref.Validate()
			_ = ref.Normalized()
			_ = ref.Normalized().Validate()
		}
		if config, ok := fuzzRuntimeConfigRoundTrip[WorkloadZoneVaultConfig](t, document, "workload-zone vault config"); ok {
			_ = config.Validate()
			_ = config.Normalized()
			_ = config.Normalized().Validate()
		}
		allocated := fuzzVaultAllocatedBytes() - before
		if allowed := fuzzVaultAllocationLimit(len(document) + len(bundle)); allocated > allowed {
			t.Fatalf("reading a vault input of %d bytes allocated %d bytes, more than %d",
				len(document)+len(bundle), allocated, allowed)
		}
	})
}
