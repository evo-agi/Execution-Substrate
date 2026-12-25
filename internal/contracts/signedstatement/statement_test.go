package signedstatement

import (
	"strings"
	"testing"
)

// The signed bytes are a contract between AGS or EGS and everyone who checks
// their signatures, so they are written out here. The digests are those of
// `{"a":1}` and of a document of 1 MiB, from sha256sum.
func TestBytesArePinned(t *testing.T) {
	small := []byte(`{"a":1}`)
	for _, c := range []struct {
		kind     Kind
		document []byte
		want     string
	}{
		{ArtifactEvidence, small, `{"schema":{"name":"execution-substrate.signed-statement","version":"v1"},"document":{"kind":"artifact-evidence","digest":"sha256:015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"}}`},
		{TrustModel, small, `{"schema":{"name":"execution-substrate.signed-statement","version":"v1"},"document":{"kind":"trust-model","digest":"sha256:015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"}}`},
		{RuntimeTrust, small, `{"schema":{"name":"execution-substrate.signed-statement","version":"v1"},"document":{"kind":"runtime-trust","digest":"sha256:015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"}}`},
		{ArtifactEvidence, []byte(strings.Repeat("a", 1<<20)), `{"schema":{"name":"execution-substrate.signed-statement","version":"v1"},"document":{"kind":"artifact-evidence","digest":"sha256:9bc1b2a288b26af7257a36277ae3816a7d4f16e89c1e7e77d0a5c48bad62b360"}}`},
	} {
		got, err := Bytes(c.kind, c.document)
		if err != nil || string(got) != c.want {
			t.Errorf("Bytes(%s, %d bytes) = %s, %v; want %s", c.kind, len(c.document), got, err, c.want)
		}
	}
}

func TestBytesRefusesAnUnknownKindAndAnEmptyDocument(t *testing.T) {
	for _, kind := range []Kind{"", "evidence", "Trust-Model", "trust-model "} {
		if got, err := Bytes(kind, []byte("{}")); err == nil || got != nil {
			t.Errorf("Bytes(%q) = %s, %v; want an error alone", kind, got, err)
		}
	}
	for _, document := range [][]byte{nil, {}} {
		if got, err := Bytes(TrustModel, document); err == nil || got != nil {
			t.Errorf("Bytes of an empty document = %s, %v; want an error alone", got, err)
		}
	}
}
