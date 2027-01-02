// Package closedlist checks a JSON document against the closed list of a
// model API: a document passes only when the list holds every one of its
// fields and values, at every depth
// (.docs/system_overview/model_access_governance.md, section 5). It keeps nothing of the
// document but the values that the list asks it to remember.
package closedlist

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// maxDepth is how deep objects and lists may be nested. It keeps a small body
// from using a deep stack.
const maxDepth = 200

// Shape is what may stand at one place of a document.
type Shape interface {
	check(w *walk, at string, token json.Token) error
}

// Object is an object with only these fields.
type Object struct {
	Fields   map[string]Shape
	Required []string
}

// Tagged is an object whose field "type" decides which of Fields it may have.
// A field means the same in every type that has it.
type Tagged struct {
	Fields map[string]Shape
	Types  map[string]Variant
}

// Variant names the fields of one type, besides "type" itself.
type Variant struct {
	Required []string
	Optional []string
}

type (
	// List is a list whose items all have one shape.
	List struct{ Of Shape }
	// Text is any string.
	Text struct{}
	// OneOf is a string of this list.
	OneOf []string
	// Bool is true or false.
	Bool struct{}
	// True is the value true.
	True struct{}
	// Count is a whole number from 1 to Max, written in digits only. The
	// walk remembers it.
	Count struct {
		Max        int64
		RememberAs string
	}
	// Remembered is any string, which the walk remembers.
	Remembered string
	// Free is any value. Only repeated keys are refused in it.
	Free struct{}
	// JSONText is any string that the vendor may write as JSON again, for
	// the model to read.
	JSONText struct{}
	// TextOr is any string, or what the other shape allows.
	TextOr struct{ Other Shape }
)

// Facts are what a check learned about a document that passed.
type Facts struct {
	Texts  map[string]string // the values of Remembered shapes
	Counts map[string]int64  // the values of Count shapes
	Fields []string          // the fields of the document's top level
	// TextBytes bounds the text that a model reads for the document: its
	// bytes, and those that the vendor could add before it counts tokens. It
	// may rewrite text in Unicode normalization form NFKC, which makes some
	// characters up to eleven times longer. And it may write the values of
	// Free and JSONText as JSON in a form of its own, for which indentation is
	// not counted. From the number on that was enough for Check, it can be too
	// low, and is never below that number.
	TextBytes int64
}

type walk struct {
	decoder *json.Decoder
	depth   int
	free    bool // inside a free part, whose names an error leaves out
	facts   Facts
	enough  int64
	texts   norm.Iter
}

// Check returns the facts of a document that shape allows. An error says what
// is not on the list, and never repeats a value of the document. enough is the
// size from which on TextBytes makes no difference to the caller. What the
// vendor could add beyond it is not counted, because that takes long for some
// texts.
func Check(document []byte, shape Shape, enough int64) (Facts, error) {
	if !utf8.Valid(document) {
		return Facts{}, errors.New("the body is not valid UTF-8")
	}
	// Valid also refuses anything after the first value.
	if !json.Valid(document) {
		return Facts{}, errors.New("the body is not one JSON document")
	}
	if hasHalfPair(document) {
		return Facts{}, errors.New("the body has half of a Unicode pair, such as \\ud800")
	}
	w := &walk{
		decoder: json.NewDecoder(bytes.NewReader(document)),
		enough:  enough,
		facts:   Facts{Texts: map[string]string{}, Counts: map[string]int64{}, TextBytes: int64(len(document))},
	}
	w.decoder.UseNumber()
	if err := w.value("the body", shape); err != nil {
		return Facts{}, err
	}
	return w.facts, nil
}

// hasHalfPair reports whether a string of a valid document has one half of a
// surrogate pair without the other. Readers of JSON differ about it: some
// refuse it, and Go puts U+FFFD in its place.
func hasHalfPair(document []byte) bool {
	// A backslash is only ever inside a string, and starts an escape there.
	for at := bytes.IndexByte(document, '\\'); at >= 0; {
		unit, length := escaped(document[at:])
		if utf16.IsSurrogate(unit) {
			next, nextLength := escaped(document[at+length:])
			if utf16.DecodeRune(unit, next) == utf8.RuneError {
				return true
			}
			length += nextLength
		}
		at += length
		more := bytes.IndexByte(document[at:], '\\')
		if more < 0 {
			return false
		}
		at += more
	}
	return false
}

// escaped reads the escape at the start of text. It returns the number after
// \u, or 0 for any other escape and for text that starts with none.
func escaped(text []byte) (unit rune, length int) {
	const long = len(`\u0000`)
	switch {
	case text[0] != '\\':
		return 0, 0
	case text[1] != 'u':
		return 0, 2
	}
	// This cannot fail in a valid document.
	number, _ := strconv.ParseUint(string(text[2:long]), 16, 16)
	return rune(number), long
}

func (w *walk) next() (json.Token, error) {
	token, err := w.decoder.Token()
	if err != nil {
		// Not after Valid, unless the two disagree.
		return nil, errors.New("the body is not one JSON document")
	}
	text, _ := token.(string)
	w.addNormalizedGrowth(text)
	return token, nil
}

// short is by how many bytes TextBytes is below the size that is enough.
func (w *walk) short() int64 { return w.enough - w.facts.TextBytes }

// normalized calls each for the pieces of text in NFKC, until it returns false.
// It does not build the whole text, which can be eleven times longer.
func (w *walk) normalized(text string, each func(piece []byte) bool) {
	for w.texts.InitString(norm.NFKC, text); !w.texts.Done(); {
		if !each(w.texts.Next()) {
			w.texts = norm.Iter{} // or it would mix what is left into the next text
			return
		}
	}
}

// addNormalizedGrowth counts by how many bytes NFKC makes text longer.
func (w *walk) addNormalizedGrowth(text string) {
	if w.short() <= 0 || norm.NFKC.IsNormalString(text) {
		return
	}
	growth := -int64(len(text))
	w.normalized(text, func(piece []byte) bool {
		growth += int64(len(piece))
		return growth < w.short()
	})
	w.facts.TextBytes += max(growth, 0)
}

// addRewrittenGrowth bounds what a value can gain when it is written as JSON
// again, without indentation: a space before and after it, the escaped form of
// every character that a JSON writer may escape, and all digits of a number
// with an exponent. The text can be brought into NFKC first, and then it has
// other characters.
func (w *walk) addRewrittenGrowth(token json.Token) {
	const separators, longestNumber = 2, 24
	growth := int64(separators)
	switch value := token.(type) {
	case string:
		if w.short() <= 0 {
			break
		}
		var plain, normalized int64
		for i := 0; i < len(value) && plain < w.short(); {
			more, length := escapedGrowth(utf8.DecodeRuneInString(value[i:]))
			plain, i = plain+more, i+length
		}
		w.normalized(value, func(piece []byte) bool {
			for len(piece) > 0 {
				more, length := escapedGrowth(utf8.DecodeRune(piece))
				normalized, piece = normalized+more, piece[length:]
			}
			return normalized < w.short()
		})
		growth += max(plain, normalized)
	case json.Number:
		if strings.ContainsAny(string(value), "eE") {
			growth += longestNumber
		}
	}
	w.facts.TextBytes += growth
}

// escapedASCII are the printable characters of ASCII, and DEL, that the usual
// JSON writer of at least one common language escapes.
const escapedASCII = "\"\\&'+/<=>`\u007f"

// escapedGrowth is by how many bytes a character gets longer when it is written
// as \u and four digits, the longest form, if a JSON writer may escape it.
func escapedGrowth(character rune, length int) (int64, int) {
	if character < ' ' || character >= utf8.RuneSelf || strings.ContainsRune(escapedASCII, character) {
		return int64(len(`\u0000`)*utf16.RuneLen(character) - length), length
	}
	return 0, length
}

func (w *walk) value(at string, shape Shape) error {
	token, err := w.next()
	if err != nil {
		return err
	}
	return shape.check(w, at, token)
}

// object walks the fields of an object whose opening brace is token. field
// gives the shape of each field, or nil when the list does not hold it. It
// returns the names of the fields.
func (w *walk) object(at string, token json.Token, field func(name string) Shape) (map[string]bool, error) {
	if token != json.Delim('{') {
		return nil, fmt.Errorf("%s must be an object", at)
	}
	if w.depth++; w.depth > maxDepth {
		return nil, fmt.Errorf("the body is nested deeper than %d levels", maxDepth)
	}
	defer func() { w.depth-- }()
	names := map[string]bool{}
	for w.decoder.More() {
		token, err := w.next()
		if err != nil {
			return nil, err
		}
		name := token.(string)
		shape := field(name)
		if shape == nil {
			return nil, fmt.Errorf("%s has a field that is not on the closed list: %s", at, quoteName(name))
		}
		if names[name] {
			return nil, fmt.Errorf("%s has a field twice: %s", at, quoteName(name))
		}
		names[name] = true
		if w.free {
			w.addRewrittenGrowth(name)
		}
		place := at
		if !w.free {
			place += "." + name
		}
		if err := w.value(place, shape); err != nil {
			return nil, err
		}
	}
	_, err := w.next() // the closing brace
	return names, err
}

func (w *walk) list(at string, of Shape) error {
	if w.depth++; w.depth > maxDepth {
		return fmt.Errorf("the body is nested deeper than %d levels", maxDepth)
	}
	defer func() { w.depth-- }()
	for w.decoder.More() {
		if err := w.value(at, of); err != nil {
			return err
		}
	}
	_, err := w.next() // the closing bracket
	return err
}

// quoteName shows the name of a refused field, cut to a length that fits in
// one line.
func quoteName(name string) string {
	const longest = 64
	if len(name) > longest {
		name = strings.ToValidUTF8(name[:longest], "") + "..."
	}
	return fmt.Sprintf("%q", name)
}

func (o Object) check(w *walk, at string, token json.Token) error {
	names, err := w.object(at, token, func(name string) Shape { return o.Fields[name] })
	if err != nil {
		return err
	}
	if w.depth == 0 {
		for name := range names {
			w.facts.Fields = append(w.facts.Fields, name)
		}
		slices.Sort(w.facts.Fields)
	}
	return required(at, names, o.Required)
}

func required(at string, names map[string]bool, fields []string) error {
	for _, field := range fields {
		if !names[field] {
			return fmt.Errorf("%s needs the field %q", at, field)
		}
	}
	return nil
}

// tag is the shape of the field "type" of a Tagged object.
type tag struct {
	types map[string]Variant
	value *string
}

func (t tag) check(_ *walk, at string, token json.Token) error {
	text, ok := token.(string)
	if _, listed := t.types[text]; !ok || !listed {
		return notListed(at)
	}
	*t.value = text
	return nil
}

func (t Tagged) check(w *walk, at string, token json.Token) error {
	var kind string
	names, err := w.object(at, token, func(name string) Shape {
		if name == "type" {
			return tag{types: t.Types, value: &kind}
		}
		return t.Fields[name]
	})
	if err != nil {
		return err
	}
	if err := required(at, names, []string{"type"}); err != nil {
		return err
	}
	variant := t.Types[kind]
	for name := range names {
		if name != "type" && !slices.Contains(variant.Required, name) && !slices.Contains(variant.Optional, name) {
			return fmt.Errorf("%s of type %q has a field that is not on the closed list: %q", at, kind, name)
		}
	}
	return required(at, names, variant.Required)
}

func notListed(at string) error {
	return fmt.Errorf("%s has a value that is not on the closed list", at)
}

func (l List) check(w *walk, at string, token json.Token) error {
	if token != json.Delim('[') {
		return fmt.Errorf("%s must be a list", at)
	}
	return w.list(at+"[]", l.Of)
}

func (Text) check(_ *walk, at string, token json.Token) error {
	if _, ok := token.(string); !ok {
		return fmt.Errorf("%s must be a string", at)
	}
	return nil
}

func (values OneOf) check(_ *walk, at string, token json.Token) error {
	text, ok := token.(string)
	if !ok || !slices.Contains(values, text) {
		return notListed(at)
	}
	return nil
}

func (Bool) check(_ *walk, at string, token json.Token) error {
	if _, ok := token.(bool); !ok {
		return fmt.Errorf("%s must be true or false", at)
	}
	return nil
}

func (True) check(_ *walk, at string, token json.Token) error {
	if token != true {
		return fmt.Errorf("%s must be true", at)
	}
	return nil
}

func (c Count) check(w *walk, at string, token json.Token) error {
	// Int64 takes no fraction and no exponent.
	number, _ := token.(json.Number)
	value, err := number.Int64()
	if err != nil || value < 1 || value > c.Max {
		return fmt.Errorf("%s must be a whole number from 1 to %d, in digits", at, c.Max)
	}
	w.facts.Counts[c.RememberAs] = value
	return nil
}

func (r Remembered) check(w *walk, at string, token json.Token) error {
	text, ok := token.(string)
	if !ok {
		return fmt.Errorf("%s must be a string", at)
	}
	w.facts.Texts[string(r)] = text
	return nil
}

func (f Free) check(w *walk, at string, token json.Token) error {
	outer := w.free
	w.free = true
	defer func() { w.free = outer }()
	w.addRewrittenGrowth(token)
	switch token {
	case json.Delim('{'):
		_, err := w.object(at, token, func(string) Shape { return f })
		return err
	case json.Delim('['):
		return w.list(at, f)
	default:
		return nil
	}
}

func (JSONText) check(w *walk, at string, token json.Token) error {
	w.addRewrittenGrowth(token)
	return Text{}.check(w, at, token)
}

func (t TextOr) check(w *walk, at string, token json.Token) error {
	if _, ok := token.(string); ok {
		return nil
	}
	return t.Other.check(w, at, token)
}
