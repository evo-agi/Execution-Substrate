package contract_test

import (
	"encoding"
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"execution-substrate/egs/contract"
)

// trustModelFields are the JSON field paths of the trust model EGS signs and
// ES enforces: the v2 model, whose runtime_trust is the v1 signed payload.
// The revocation runbook says what a revocation covers from the two revoked
// lists alone (an artifact digest or a signer, never the payload bytes).
var trustModelFields = []string{
	"format",
	"nonce",
	"runtime_trust.artifact_policy.revoked_artifacts",
	"runtime_trust.signer_policy.allowed_signers",
	"runtime_trust.signer_policy.revoked_signers",
	"sequence",
}

// writesItsOwnJSON reports whether encoding/json gives a value of type t the
// JSON that its own MarshalJSON or MarshalText method writes, as it does for
// time.Time and netip.Prefix, so that the fields of t are not in the JSON.
func writesItsOwnJSON(t reflect.Type) bool {
	for _, method := range []reflect.Type{reflect.TypeFor[json.Marshaler](), reflect.TypeFor[encoding.TextMarshaler]()} {
		if t.Implements(method) || reflect.PointerTo(t).Implements(method) {
			return true
		}
	}
	return false
}

// jsonFieldPaths lists the JSON field paths encoding/json gives the fields of
// t: the tag's name or else the Go name, no field tagged "-" and no unexported
// field, the fields of an embedded struct without a tag at its own level, and
// the fields of a struct reached through a pointer, slice, array or map below
// its field's path ("*" for a map key). A field whose type writes its own JSON,
// or whose struct has no field in the JSON, is one path: its JSON is a value
// the walker cannot see into.
func jsonFieldPaths(prefix string, t reflect.Type) []string {
	var paths []string
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		tag := field.Tag.Get("json")
		if tag == "-" || (!field.IsExported() && !field.Anonymous) {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		inner := field.Type
		for inner.Kind() == reflect.Pointer {
			inner = inner.Elem()
		}
		if field.Anonymous && name == "" && inner.Kind() == reflect.Struct {
			paths = append(paths, jsonFieldPaths(prefix, inner)...)
			continue
		}
		if name == "" {
			name = field.Name
		}
		path := prefix + name
		for !writesItsOwnJSON(inner) {
			switch inner.Kind() {
			case reflect.Pointer, reflect.Slice, reflect.Array:
				inner = inner.Elem()
				continue
			case reflect.Map:
				inner = inner.Elem()
				path += ".*"
				continue
			}
			break
		}
		var below []string
		if inner.Kind() == reflect.Struct && !writesItsOwnJSON(inner) {
			below = jsonFieldPaths(path+".", inner)
		}
		if len(below) == 0 {
			below = []string{path}
		}
		paths = append(paths, below...)
	}
	return paths
}

// TestSignedTrustModelHoldsOnlyTheListsTheRevocationRunbookCovers fails on
// any change to the fields of the signed trust model, whatever the new
// field's name, tag options or file: a new field, such as a list of revoked
// payload digests, changes what a revocation covers, and the revocation
// runbook ("What is it?") must say so before this list is updated.
func TestSignedTrustModelHoldsOnlyTheListsTheRevocationRunbookCovers(t *testing.T) {
	got := jsonFieldPaths("", reflect.TypeOf(contract.NoncedTrustModel{}))
	slices.Sort(got)
	if !slices.Equal(got, trustModelFields) {
		t.Errorf("the signed trust model has the fields\n%s\nwant\n%s\nA new field may change what a revocation covers: say in the revocation runbook (%s, \"What is it?\") what it covers, then update this list.",
			strings.Join(got, "\n"), strings.Join(trustModelFields, "\n"), revocationRunbookPath)
	}
	raw, err := os.ReadFile(revocationRunbookPath)
	if err != nil {
		t.Fatalf("read runbook: %v", err)
	}
	runbook := string(raw)
	for _, sentence := range []string{
		"- `runtime_trust.artifact_policy.revoked_artifacts` names artifacts by their digest",
		"- `runtime_trust.signer_policy.revoked_signers` names AGS signing keys by key ID.",
		"A revocation names one artifact digest, not the payload bytes, and ES has no revocation by payload digest.",
	} {
		if strings.Count(runbook, sentence) != 1 {
			t.Errorf("the revocation runbook does not say once %q", sentence)
		}
	}
}

// ownJSON has a field in its Go type, but encoding/json writes only what its
// MarshalJSON method returns.
type ownJSON struct {
	Inside string `json:"inside"`
}

func (ownJSON) MarshalJSON() ([]byte, error) { return []byte(`"own"`), nil }

// TestJSONFieldPathsFollowsEncodingJSON checks the walker on the shapes a new
// field could take, so that the test above cannot miss one.
func TestJSONFieldPathsFollowsEncodingJSON(t *testing.T) {
	type leaf struct {
		Revoked []string `json:"revoked"`
	}
	type embedded struct {
		Promoted string `json:"promoted"`
	}
	type hidden struct {
		inside string // a struct with no exported field still writes {}
	}
	type shapes struct {
		embedded
		Plain     string               `json:"plain,omitempty"`
		Untagged  int                  ``
		Skipped   string               `json:"-"`
		unexposed string               // an unexported field is not in the JSON
		Nested    leaf                 `json:"nested"`
		Pointer   *leaf                `json:"pointer"`
		List      []leaf               `json:"list"`
		Map       map[string]leaf      `json:"map"`
		Strings   map[string]string    `json:"strings"`
		When      time.Time            `json:"when"`
		Times     map[string]time.Time `json:"times,omitempty"`
		Moments   []*time.Time         `json:"moments"`
		Prefixes  []netip.Prefix       `json:"prefixes"`
		Hidden    hidden               `json:"hidden"`
		Own       ownJSON              `json:"own"`
		Owns      map[string]*ownJSON  `json:"owns"`
	}
	_ = shapes{}.unexposed
	_ = hidden{}.inside
	got := jsonFieldPaths("", reflect.TypeOf(shapes{}))
	want := []string{"promoted", "plain", "Untagged", "nested.revoked", "pointer.revoked", "list.revoked", "map.*.revoked", "strings.*",
		"when", "times.*", "moments", "prefixes", "hidden", "own", "owns.*"}
	if !slices.Equal(got, want) {
		t.Fatalf("jsonFieldPaths = %q, want %q", got, want)
	}
	// Each of those paths is in the JSON that encoding/json writes.
	encoded, err := json.Marshal(shapes{Plain: "x", Map: map[string]leaf{"k": {}}, Strings: map[string]string{"k": ""}, Times: map[string]time.Time{"k": {}}, Owns: map[string]*ownJSON{"k": {}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, top := range []string{"promoted", "plain", "Untagged", "nested", "pointer", "list", "map", "strings", "when", "times", "moments", "prefixes", "hidden", "own", "owns"} {
		if !strings.Contains(string(encoded), `"`+top+`":`) {
			t.Errorf("encoding/json wrote no %q in %s", top, encoded)
		}
	}
}
