package exactkeys

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type Embedded struct {
	Promoted string `json:"promoted"`
	Name     inner  `json:"name"` // hidden by the outer field
	Object   string `json:"object"`
}

type Pointed struct {
	Behind string `json:"behind"`
}

type Tagged struct{}

type Text string

type inner struct {
	Key string `json:"key"`
}

type document struct {
	Name string `json:"name"`
	Embedded
	*Pointed
	Tagged `json:"tagged"`
	Text
	Untagged inner
	Dash     string           `json:"-,"`
	Skipped  inner            `json:"-"`
	Object   *inner           `json:"object"`
	List     []inner          `json:"list"`
	Fixed    [2]inner         `json:"fixed"`
	Map      map[string]inner `json:"map"`
	Bytes    []byte           `json:"bytes"`
	Time     time.Time        `json:"time"`
	Raw      json.RawMessage  `json:"raw"`
	private  string           // not a field of the document
}

func TestCheck(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, document string
		refusal        string // empty when the document is accepted
	}{
		{"every kind of field", `{"promoted":"a","name":"b","Untagged":{"key":"j"},"-":"c","object":{"key":"d"},"list":[{"key":"e"},{"key":"f"}],
			"fixed":[{"key":"g"},{}],"map":{"one":{"key":"h"},"One":{"key":"i"}},"bytes":"aGk=","time":"2026-12-23T00:00:00Z","raw":{"a":1,"a":2}}`, ""},
		{"an empty object", `{}`, ""},
		{"null in place of an object and a list", `{"object":null,"list":null,"map": null }`, ""},
		{"another letter case", `{"Name":"a"}`, `the top level: the key "Name" must be spelled exactly "name"`},
		{"a letter that folds to another", `{"li\u017ft":[]}`, `the top level: the key "liſt" must be spelled exactly "list"`},
		{"an unknown key", `{"other":1}`, `the top level: unknown key "other"`},
		{"a field that encoding/json skips", `{"Skipped":"a"}`, `the top level: unknown key "Skipped"`},
		{"an unexported field", `{"private":"a"}`, `the top level: unknown key "private"`},
		{"a repeated key", `{"name":"a","name":"a"}`, `the top level: the key "name" appears more than once`},
		{"a repeated key with an escape", `{"name":"a","n\u0061me":"a"}`, `the top level: the key "name" appears more than once`},
		{"a repeated key in an object", `{"object":{"key":"a","key":"b"}}`, `object: the key "key" appears more than once`},
		{"another letter case in a list", `{"list":[{"key":"a"},{"KEY":"b"}]}`, `list[1]: the key "KEY" must be spelled exactly "key"`},
		{"another letter case in an array", `{"fixed":[{"Key":"a"}]}`, `fixed[0]: the key "Key" must be spelled exactly "key"`},
		{"a repeated key in a map", `{"map":{"one":{},"one":{}}}`, `map: the key "one" appears more than once`},
		{"another letter case in a map's value", `{"map":{"one":{"Key":"a"}}}`, `map.one: the key "Key" must be spelled exactly "key"`},
		{"another letter case in a map's second value", `{"map":{"one":{},"two":{"Key":"a"}}}`, `map.two: the key "Key" must be spelled exactly "key"`},
		{"a list in place of an object", `{"object":[]}`, `object: not a JSON object`},
		{"a list in place of a map", `{"map":[]}`, `map: not a JSON object`},
		{"an object in place of a list", `{"list":{}}`, `list: `},
		{"a key that is no string", `{1:2}`, `the top level: `},
		{"a value that is no JSON", `{"name":x}`, `the top level: `},
	} {
		err := Check([]byte(test.document), document{})
		switch {
		case test.refusal == "" && err != nil:
			t.Errorf("%s: %v", test.name, err)
		case test.refusal != "" && (err == nil || !strings.HasPrefix(err.Error(), test.refusal)):
			t.Errorf("%s: %v, want %q", test.name, err, test.refusal)
		}
	}
	// A pointer to the decoded value works like the value.
	if err := Check([]byte(`{"Name":"a"}`), &document{}); err == nil {
		t.Error("a pointer to the value hides a key in another letter case")
	}
	if err := CheckPart([]byte(`{"Key":"a"}`), inner{}, "a.b"); err == nil || !strings.HasPrefix(err.Error(), "a.b: ") {
		t.Errorf("a part: %v", err)
	}
}

// Fields names the keys that encoding/json writes.
func TestFields(t *testing.T) {
	t.Parallel()

	written, err := json.Marshal(document{Pointed: &Pointed{}, Raw: json.RawMessage("1")})
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(written, &keys); err != nil {
		t.Fatal(err)
	}
	fields := Fields(reflect.TypeOf(document{}))
	if got, want := slices.Sorted(maps.Keys(fields)), slices.Sorted(maps.Keys(keys)); !slices.Equal(got, want) || len(want) != 14 {
		t.Errorf("fields %q, want %q", got, want)
	}
	for key, want := range map[string]any{"name": "", "-": "", "object": &inner{}, "promoted": "", "Untagged": inner{}} {
		if fields[key] != reflect.TypeOf(want) {
			t.Errorf("%s has the type %v", key, fields[key])
		}
	}
}
