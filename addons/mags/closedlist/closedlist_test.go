package closedlist

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"time"

	"encoding/json"
	"math"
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
		if _, err := Check([]byte(document), testShape, math.MaxInt64); err != nil {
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
		_, err := Check([]byte(document), testShape, math.MaxInt64)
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
			if _, err := Check([]byte(document), testShape, math.MaxInt64); (err != nil) != half {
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
		_, err := Check([]byte(document), testShape, math.MaxInt64)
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
		_, err := Check([]byte(`{"name":"n","`+name+`":1}`), testShape, math.MaxInt64)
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
		if _, err := Check(nested(maxDepth-1, part.open, part.end), testShape, math.MaxInt64); err != nil {
			t.Errorf("%d levels of %s: %v", maxDepth, part.open, err)
		}
		if _, err := Check(nested(maxDepth, part.open, part.end), testShape, math.MaxInt64); err == nil || !strings.Contains(err.Error(), "deeper than 200") {
			t.Errorf("%d levels of %s: %v", maxDepth+1, part.open, err)
		}
	}
	// Siblings are not deeper.
	if _, err := Check([]byte(`{"name":"n","free":[`+strings.Repeat("[],{},", 1_000)+`1]}`), testShape, math.MaxInt64); err != nil {
		t.Error(err)
	}
}

func TestTheFactsOfADocument(t *testing.T) {
	t.Parallel()

	facts, err := Check([]byte(`{"text":"t","name":"n\u0061","limit":42,"inner":{"x":"v"}}`), testShape, math.MaxInt64)
	if err != nil {
		t.Fatal(err)
	}
	if facts.Texts["name"] != "na" || facts.Counts["limit"] != 42 || strings.Join(facts.Fields, " ") != "inner limit name text" {
		t.Fatalf("facts = %+v", facts)
	}
	facts, err = Check([]byte(`{"name":"n"}`), testShape, math.MaxInt64)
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
			facts, err := Check([]byte(`{"name":"n","`+field+`":`+value+`}`), testShape, math.MaxInt64)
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
		facts, err := Check([]byte(test.document), testShape, math.MaxInt64)
		if err != nil {
			t.Errorf("%s: %v", test.document, err)
			continue
		}
		if got := facts.TextBytes - int64(len(test.document)); got != test.more {
			t.Errorf("%s: %d bytes more, want %d", test.document, got, test.more)
		}
	}
}

// growth counts what a vendor could add in the plain way: with the whole text in
// NFKC.
func growth(text string, asJSON bool) int64 {
	normalized := norm.NFKC.String(text)
	more := int64(max(len(normalized)-len(text), 0))
	if !asJSON {
		return more
	}
	escaped := func(text string) (growth int64) {
		for _, character := range text {
			if character < ' ' || character >= utf8.RuneSelf || strings.ContainsRune("\"\\&'+/<=>`\u007f", character) {
				growth += int64(6*utf16.RuneLen(character) - utf8.RuneLen(character))
			}
		}
		return growth
	}
	return more + 2 + max(escaped(text), escaped(normalized))
}

// A text that was read in part leaves nothing for the next one.
func TestATextAfterOneThatWasReadInPart(t *testing.T) {
	t.Parallel()

	var w walk
	for first := range norm.NFKC.String("\ufdfa\u0300") {
		left := first + 1
		w.normalized("\ufdfa\u0300", func([]byte) bool { left--; return left > 0 })
		for _, text := range []string{"", "a", "\u0300", "e\u0301\uff21", strings.Repeat("\u0300", 64), strings.Repeat("\ufdfa", 9)} {
			var got []byte
			w.normalized(text, func(piece []byte) bool { got = append(got, piece...); return true })
			if want := norm.NFKC.String(text); string(got) != want {
				t.Errorf("after %d pieces, %+q becomes %+q, not %+q", first+1, text, got, want)
			}
		}
	}
}

// The count stops at the size that is enough, and is exact below it.
func TestTheSizeThatIsEnough(t *testing.T) {
	t.Parallel()

	random := rand.New(rand.NewPCG(4, 4))
	letters := []string{"a", "e", "é", "\u0301", "\u0323", "\u1161", "\u11a8", "\u1100", "가", "\ufdfa", "\u2126", "漢", "\u3099", "か", "🙂", "\U0001d400", "&", " ", "\u0344", "\u00bd"}
	stopped := 0
	for range 3_000 {
		var text strings.Builder
		for range random.IntN(60) {
			text.WriteString(strings.Repeat(letters[random.IntN(len(letters))], 1+random.IntN(1+random.IntN(40))))
		}
		for _, field := range []string{"text", "json", "free"} {
			document := `{"name":"n","` + field + `":"` + text.String() + `"}`
			exact := int64(len(document)) + growth(text.String(), field != "text")
			facts, err := Check([]byte(document), testShape, math.MaxInt64)
			if err != nil || facts.TextBytes != exact {
				t.Fatalf("%q counts %d and not %d, %v", document, facts.TextBytes, exact, err)
			}
			enough := random.Int64N(2 * exact)
			facts, err = Check([]byte(document), testShape, enough)
			if err != nil || facts.TextBytes > exact || facts.TextBytes < min(exact, enough) {
				t.Fatalf("%q counts %d, with %d as enough and %d as the exact size, %v", document, facts.TextBytes, enough, exact, err)
			}
			// One more character can go over it, with the marks on it.
			if facts.TextBytes > max(enough, int64(len(document)))+1_000 {
				t.Fatalf("%q counts %d, although %d is enough", document, facts.TextBytes, enough)
			}
			if facts.TextBytes < exact {
				stopped++
			}
		}
	}
	if stopped < 1_000 {
		t.Errorf("only %d counts stopped early", stopped)
	}
}

// A run has paid nothing for the check of its body. So a text that NFKC makes
// eleven times longer takes no more memory than any other. Many small parts take
// more in all, and most of it is free again at once.
func TestWhatACheckTakes(t *testing.T) {
	const size = 8 << 20
	fill := func(start, piece, end string) []byte {
		return []byte(start + strings.Repeat(piece, (size-len(start)-len(end))/len(piece)) + end)
	}
	var names strings.Builder
	for i := 0; names.Len() < size-100; i++ {
		fmt.Fprintf(&names, `"%d":0,`, i)
	}
	for name, document := range map[string][]byte{
		"letters":                     fill(`{"name":"n","text":"`, "a", `"}`),
		"a text that grows":           fill(`{"name":"n","text":"`, "\ufdfa", `"}`),
		"a free text that grows":      fill(`{"name":"n","free":"`, "\ufdfa", `"}`),
		"many texts that grow":        fill(`{"name":"n","free":[`, `"`+strings.Repeat("\ufdfa", 1000)+`",`, `0]}`),
		"marks":                       fill(`{"name":"n","free":"`, "a\u0323\u0301", `"}`),
		"escapes":                     fill(`{"name":"n","free":"`, `\u0001`, `"}`),
		"short values":                fill(`{"name":"n","free":[`, `0,`, `0]}`),
		"empty objects":               fill(`{"name":"n","free":[`, `{},`, `0]}`),
		"names":                       []byte(`{"name":"n","free":{` + names.String() + `"x":0}}`),
		"a text of a million letters": []byte(`{"name":"n","free":"` + strings.Repeat("\ufdfa", 330_000) + `"}`),
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		facts, err := Check(document, testShape, 1_000_000)
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		if err != nil || facts.TextBytes < 1_000_000 {
			t.Errorf("%s: %d, %v", name, facts.TextBytes, err)
		}
		allocated := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s: %d MiB in %v", name, allocated>>20, took)
		most := uint64(6 * size)
		if slices.Contains([]string{"short values", "empty objects", "names"}, name) {
			most = 80 * size
		}
		if allocated > most {
			t.Errorf("the check of %s takes %d MiB", name, allocated>>20)
		}
	}
}
