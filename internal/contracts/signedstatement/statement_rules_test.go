package signedstatement

import "testing"

func TestSharedTrustRulesBytesAcceptsOneByteDocument(t *testing.T) {
	got, err := Bytes(TrustModel, []byte("x"))
	if err != nil {
		t.Fatalf("Bytes(TrustModel, %q): %v", "x", err)
	}
	want := `{"schema":{"name":"execution-substrate.signed-statement","version":"v1"},"document":{"kind":"trust-model",` +
		`"digest":"sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"}}`
	if string(got) != want {
		t.Fatalf("Bytes(TrustModel, %q) = %s, want %s", "x", got, want)
	}
	if len(got) >= 256 {
		t.Fatalf("statement of a one-byte document is %d bytes, want less than 256", len(got))
	}
}
