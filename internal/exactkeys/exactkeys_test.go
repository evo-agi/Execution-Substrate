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

type embedded struct {
	Promoted string `json:"promoted"`
	Name     string `json:"name"` // hidden by the outer field
}

type inner struct {
	Key string `json:"key"`
}

type document struct {
	embedded
	Name     string `json:"name"`
	Untagged int
	Skipped  string           `json:"-"`
	Dash     string           `json:"-,"`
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
		{"every kind of field", `{"promoted":"a","name":"b","Untagged":1,"-":"c","object":{"key":"d"},"list":[{"key":"e"},{"key":"f"}],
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
		{"a list in place of an object", `{"object":[]}`, `object: not a JSON object`},
		{"a list in place of a map", `{"map":[]}`, `map: not a JSON object`},
		{"an object in place of a list", `{"list":{}}`, `list: `},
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

func TestFields(t *testing.T) {
	t.Parallel()

	fields := Fields(reflect.TypeOf(document{}))
	names := strings.Join(slices.Sorted(maps.Keys(fields)), " ")
	if want := "- Untagged bytes fixed list map name object promoted raw time"; names != want {
		t.Errorf("fields %q, want %q", names, want)
	}
	if fields["object"] != reflect.TypeOf(&inner{}) || fields["promoted"] == nil {
		t.Errorf("fields %v", fields)
	}
}
