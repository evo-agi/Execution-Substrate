package closedlist

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

var testShape = Object{
	Fields: map[string]Shape{
		"name":  Remembered("name"),
		"limit": Count{Max: 100, RememberAs: "limit"},
		"on":    True{},
		"flag":  Bool{},
		"kind":  OneOf{"a", "b"},
		"text":  Text{},
		"json":  JSONText{},
		"free":  Free{},
		"inner": Object{Fields: map[string]Shape{"x": Text{}}},
		"parts": TextOr{Other: List{Of: Tagged{
			Fields: map[string]Shape{"x": Text{}, "y": Text{}, "z": Free{}},
			Types:  map[string]Variant{"one": {Required: []string{"x"}}, "two": {Required: []string{"y"}, Optional: []string{"z"}}},
		}}},
	},
	Required: []string{"name"},
}

func TestWhatTheListHoldsPasses(t *testing.T) {
	t.Parallel()

	for _, document := range []string{
		`{"name":""}`,
		" {\n\"name\" : \"n\" } ",
		`{"name":"n","limit":1}`,
		`{"name":"n","limit":100}`,
		`{"name":"n","on":true,"flag":false,"kind":"b","text":"\u0000 é 🙂","json":"x"}`,
		`{"name":"n","flag":true,"inner":{}}`,
		`{"name":"n","inner":{"x":"v"}}`,
		`{"name":"n","parts":"text"}`,
		`{"name":"n","parts":[]}`,
		`{"name":"n","parts":[{"type":"one","x":"v"},{"y":"v","type":"two"},{"z":[{"a":1,"A":2}],"type":"two","y":""}]}`,
		`{"name":"n","free":{"a":{"a":[1,-2.5e3,null,true,"s",{"a":1},{"a":1}]},"b":{}}}`,
		`{"name":"n","free":null}`,
	} {
		if _, err := Check([]byte(document), testShape); err != nil {
			t.Errorf("%s: %v", document, err)
		}
	}
}

func TestWhatTheListDoesNotHoldIsRefused(t *testing.T) {
	t.Parallel()

	for document, want := range map[string]string{
		``:                             "not one JSON document",
		`{"name":"n"`:                  "not one JSON document",
		`{"name":"n"} {}`:              "not one JSON document",
		`{"name":"n"}x`:                "not one JSON document",
		`{"name":"n",}`:                "not one JSON document",
		"{\"name\":\"\xff\"}":          "not valid UTF-8",
		"\ufeff{\"name\":\"n\"}":       "not one JSON document",
		`[]`:                           "the body must be an object",
		`"name"`:                       "the body must be an object",
		`null`:                         "the body must be an object",
		`{}`:                           `the body needs the field "name"`,
		`{"Name":"n"}`:                 `not on the closed list: "Name"`,
		`{"name":"n","other":1}`:       `the body has a field that is not on the closed list: "other"`,
		`{"name":"n","":1}`:            `not on the closed list: ""`,
		`{"name":"n","name":"n"}`:      `the body has a field twice: "name"`,
		`{"name":"n","n\u0061me":"n"}`: `the body has a field twice: "name"`,
		`{"name":1}`:                   "the body.name must be a string",
		`{"name":null}`:                "the body.name must be a string",
		`{"name":["n"]}`:               "the body.name must be a string",

		`{"name":"n","limit":0}`:                    "the body.limit must be a whole number from 1 to 100",
		`{"name":"n","limit":101}`:                  "from 1 to 100",
		`{"name":"n","limit":-1}`:                   "from 1 to 100",
		`{"name":"n","limit":1.0}`:                  "from 1 to 100",
		`{"name":"n","limit":1e1}`:                  "from 1 to 100",
		`{"name":"n","limit":"1"}`:                  "from 1 to 100",
		`{"name":"n","limit":null}`:                 "from 1 to 100",
		`{"name":"n","limit":18446744073709551617}`: "from 1 to 100",

		`{"name":"n","on":false}`:   "the body.on must be true",
		`{"name":"n","on":"true"}`:  "the body.on must be true",
		`{"name":"n","flag":1}`:     "the body.flag must be true or false",
		`{"name":"n","flag":null}`:  "the body.flag must be true or false",
		`{"name":"n","kind":"c"}`:   "the body.kind has a value that is not on the closed list",
		`{"name":"n","kind":["a"]}`: "the body.kind has a value that is not on the closed list",
		`{"name":"n","text":{}}`:    "the body.text must be a string",
		`{"name":"n","json":1}`:     "the body.json must be a string",

		`{"name":"n","inner":{"y":1}}`:         `the body.inner has a field that is not on the closed list: "y"`,
		`{"name":"n","inner":{"x":"","x":""}}`: `the body.inner has a field twice: "x"`,
		`{"name":"n","inner":[]}`:              "the body.inner must be an object",

		`{"name":"n","parts":1}`:                                    "the body.parts must be a list",
		`{"name":"n","parts":{}}`:                                   "the body.parts must be a list",
		`{"name":"n","parts":["x"]}`:                                "the body.parts[] must be an object",
		`{"name":"n","parts":[{"x":"v"}]}`:                          `the body.parts[] needs the field "type"`,
		`{"name":"n","parts":[{"type":"three","x":"v"}]}`:           "the body.parts[].type has a value that is not on the closed list",
		`{"name":"n","parts":[{"type":1,"x":"v"}]}`:                 "the body.parts[].type has a value that is not on the closed list",
		`{"name":"n","parts":[{"type":"one"}]}`:                     `the body.parts[] needs the field "x"`,
		`{"name":"n","parts":[{"type":"one","x":"","y":""}]}`:       `the body.parts[] of type "one" has a field that is not on the closed list: "y"`,
		`{"name":"n","parts":[{"y":"","type":"one","x":""}]}`:       `of type "one" has a field that is not on the closed list: "y"`,
		`{"name":"n","parts":[{"type":"one","x":"","w":1}]}`:        `the body.parts[] has a field that is not on the closed list: "w"`,
		`{"name":"n","parts":[{"type":"one","x":"","type":"two"}]}`: `the body.parts[] has a field twice: "type"`,

		`{"name":"n","free":{"secret":1,"secret":2}}`:                          `the body.free has a field twice: "secret"`,
		`{"name":"n","free":[{"a":{"b":1,"b":2}}]}`:                            `the body.free has a field twice: "b"`,
		`{"name":"n","parts":[{"type":"two","y":"","z":{"a":{"b":1,"b":1}}}]}`: `the body.parts[].z has a field twice: "b"`,
	} {
		_, err := Check([]byte(document), testShape)
		if err == nil {
			t.Errorf("%s: accepted", document)
		} else if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %q, want %q", document, err, want)
		}
	}
}

// Every way to write half of a pair is refused, in a value, in a name and in a
// free part, and whole pairs and every other escape pass.
func TestHalfOfAUnicodePairIsRefused(t *testing.T) {
	t.Parallel()

	const high, low = `\ud83d`, `\uDE42`
	for text, half := range map[string]bool{
		high: true, low: true, low + high: true, high + high + low: true, high + low + low: true, high + "x" + low: true,
		high + `\n`: true, high + `xude42`: true, high + `\u0041`: true, `\\` + low: true, high + `\\ude42`: true, `\ud800`: true, `\udbff`: true, `\udc00`: true, `\udfff`: true,
		high + low: false, high + low + high + low: false, `\\ud83d`: false, `\ud7ff\ue000\uffff`: false, `\"\\\/\b\f\n\r\t`: false, "": false,
	} {
		for _, document := range []string{`{"name":"` + text + `"}`, `{"name":"","free":{"` + text + `":0}}`, `{"name":"","free":["a\u0041b` + text + `c",1]}`} {
			if _, err := Check([]byte(document), testShape); (err != nil) != half {
				t.Errorf("%s: %v", document, err)
			} else if half && err.Error() != `the body has half of a Unicode pair, such as \ud800` {
				t.Errorf("%s: %v", document, err)
			}
		}
	}
}

func TestARefusalShowsNoValueAndNoLongName(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("é", 1_000)
	for _, document := range []string{
		`{"name":"n","` + long + `":1}`,
		`{"name":"n","kind":"PRIVATE"}`,
		`{"name":"n","parts":[{"type":"PRIVATE"}]}`,
		`{"name":"n","limit":"PRIVATE"}`,
	} {
		_, err := Check([]byte(document), testShape)
		if err == nil || strings.Contains(err.Error(), "PRIVATE") || len(err.Error()) > 200 || strings.ContainsRune(err.Error(), '\ufffd') {
			t.Errorf("%.40s: %v", document, err)
		}
	}
}

func TestALongNameIsCut(t *testing.T) {
	t.Parallel()

	for name, shown := range map[string]string{
		strings.Repeat("a", 64):       strings.Repeat("a", 64),
		strings.Repeat("a", 65):       strings.Repeat("a", 64) + "...",
		strings.Repeat("a", 63) + "é": strings.Repeat("a", 63) + "...",
	} {
		_, err := Check([]byte(`{"name":"n","`+name+`":1}`), testShape)
		if want := `the body has a field that is not on the closed list: "` + shown + `"`; err == nil || err.Error() != want {
			t.Errorf("%v, want %s", err, want)
		}
	}
}

func TestNestingIsLimited(t *testing.T) {
	t.Parallel()

	nested := func(levels int, open, end string) []byte {
		return []byte(`{"name":"n","free":` + strings.Repeat(open, levels) + "1" + strings.Repeat(end, levels) + `}`)
	}
	for _, part := range []struct{ open, end string }{{"[", "]"}, {`{"a":`, "}"}} {
		// The document itself is the first level.
		if _, err := Check(nested(maxDepth-1, part.open, part.end), testShape); err != nil {
			t.Errorf("%d levels of %s: %v", maxDepth, part.open, err)
		}
		if _, err := Check(nested(maxDepth, part.open, part.end), testShape); err == nil || !strings.Contains(err.Error(), "deeper than 200") {
			t.Errorf("%d levels of %s: %v", maxDepth+1, part.open, err)
		}
	}
	// Siblings are not deeper.
	if _, err := Check([]byte(`{"name":"n","free":[`+strings.Repeat("[],{},", 1_000)+`1]}`), testShape); err != nil {
		t.Error(err)
	}
}

func TestTheFactsOfADocument(t *testing.T) {
	t.Parallel()

	facts, err := Check([]byte(`{"text":"t","name":"n\u0061","limit":42,"inner":{"x":"v"}}`), testShape)
	if err != nil {
		t.Fatal(err)
	}
	if facts.Texts["name"] != "na" || facts.Counts["limit"] != 42 || strings.Join(facts.Fields, " ") != "inner limit name text" {
		t.Fatalf("facts = %+v", facts)
	}
	facts, err = Check([]byte(`{"name":"n"}`), testShape)
	if err != nil {
		t.Fatal(err)
	}
	if limit, ok := facts.Counts["limit"]; ok || limit != 0 {
		t.Fatalf("a missing count is %d, %v", limit, ok)
	}
}

// goLength and pythonLength are how long the JSON writers of Go and Python make
// text with their own settings, quotes included.
func goLength(t *testing.T, text string) int {
	written, err := json.Marshal(text)
	if err != nil {
		t.Fatal(err)
	}
	return len(written)
}

func pythonLength(text string) int {
	length := len(`""`)
	for _, character := range text {
		switch {
		case strings.ContainsRune("\"\\\n\r\t\f\b", character):
			length += 2
		case character >= ' ' && character <= '~':
			length++
		default:
			length += 6 * utf16.RuneLen(character)
		}
	}
	return length
}

func TestNoCharacterCanBeWrittenLongerThanItCounts(t *testing.T) {
	t.Parallel()

	for character := rune(0); character <= utf8.MaxRune; character++ {
		text := string(character)
		// Outside ASCII, characters that NFKC does not change all count the
		// same way, so that a part of them is enough.
		if !utf8.ValidRune(character) || character >= utf8.RuneSelf && norm.NFKC.IsNormalString(text) && character%97 != 0 {
			continue
		}
		longest := 0
		for _, form := range []string{text, norm.NFKC.String(text)} {
			longest = max(longest, goLength(t, form), pythonLength(form))
		}
		// The shortest way to write it, which is what a run would send.
		value := `"` + text + `"`
		if character < ' ' || character == '"' || character == '\\' {
			written, _ := json.Marshal(text)
			value = string(written)
		}
		for _, field := range []string{"json", "free"} {
			facts, err := Check([]byte(`{"name":"n","`+field+`":`+value+`}`), testShape)
			if err != nil {
				t.Fatalf("U+%04X: %v", character, err)
			}
			const separators = 2
			if want := int64(len(`{"name":"n","":}`) + len(field) + longest + separators); facts.TextBytes < want {
				t.Errorf("U+%04X in %q counts %d bytes and can take %d", character, field, facts.TextBytes, want)
			}
		}
	}
}

func TestTextBytesCoverWhatAVendorCanAdd(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		document string
		more     int64
	}{
		{`{"name":"n"}`, 0},
		{`{"name":"n","text":"plain, \u00e9 and é 漢"}`, 0},
		// U+FDFA has 3 bytes and 33 in NFKC.
		{`{"name":"n","text":"` + "\ufdfa" + `"}`, 30},
		{`{"name":"n","text":"a` + "\ufdfa\ufdfa" + `b"}`, 60},
		{`{"name":"` + "\ufdfa" + `"}`, 30},
		{`{"name":"n","text":"\ufdfa"}`, 30},
		// U+2126 has 3 bytes and 2 in NFKC, which is no reason to count less.
		{`{"name":"n","text":"` + "\u2126" + `"}`, 0},
		// Every value and name of a free part can gain two separators.
		{`{"name":"n","free":1}`, 2},
		{`{"free":1,"name":"n"}`, 2},
		{`{"name":"n","free":[1,2]}`, 6},
		{`{"name":"n","free":{"a":1}}`, 6},
		{`{"name":"n","json":"x"}`, 2},
		// Two bytes that JSON may write as six, and four as twelve.
		{`{"name":"n","json":"é"}`, 2 + 4},
		{`{"name":"n","json":"` + "\u007e\u007f\u0080" + `"}`, 2 + 5 + 4},
		// Six bytes too for what only some JSON writers escape, and for what
		// others escape with one letter.
		{`{"name":"n","json":"<b> & 'c' = d + e/f ` + "`g`" + `"}`, 2 + 10*5},
		{`{"name":"n","free":"\"\\\n\u0000\u001f"}`, 2 + 5*5},
		{`{"name":"n","free":{"<":null}}`, 6 + 5},
		{`{"name":"n","json":"🙂"}`, 2 + 8},
		{`{"name":"n","free":"é"}`, 2 + 4},
		{`{"name":"n","free":{"é":null}}`, 6 + 4},
		// Both together: U+FDFA becomes 18 characters, 15 of them of two bytes
		// and all but the spaces between them escaped.
		{`{"name":"n","free":"` + "\ufdfa" + `"}`, 2 + 30 + 15*4},
		{`{"name":"n","free":"\ufdfa"}`, 2 + 30 + 15*4},
		{`{"name":"n","json":"` + "\ufdfa" + `"}`, 2 + 30 + 15*4},
		{`{"name":"n","free":{"` + "\ufdfa" + `":null}}`, 6 + 30 + 15*4},
		// U+1D400 becomes one letter of ASCII, which is no reason to count less.
		{`{"name":"n","free":"` + "\U0001d400" + `"}`, 2 + 8},
		// Up to seventeen digits and an exponent.
		{`{"name":"n","free":1e15}`, 2 + 24},
		{`{"name":"n","free":1E15}`, 2 + 24},
		{`{"name":"n","free":1.5}`, 2},
	} {
		facts, err := Check([]byte(test.document), testShape)
		if err != nil {
			t.Errorf("%s: %v", test.document, err)
			continue
		}
		if got := facts.TextBytes - int64(len(test.document)); got != test.more {
			t.Errorf("%s: %d bytes more, want %d", test.document, got, test.more)
		}
	}
}
