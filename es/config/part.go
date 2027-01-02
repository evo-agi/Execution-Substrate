package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"

	"execution-substrate/internal/exactkeys"
)

// DecodePart decodes one part of an ES config document: the value at path,
// named by its keys from the top (for example "verification", "provenance"),
// into T, which must be the type ES's Config gives that part. It applies the
// rules Load applies to the whole document, as far as they concern the part:
// the document is one JSON value with nothing after it; each key on the path
// is spelled exactly as ES spells it and appears once in its object; inside
// the part, every key is spelled exactly, none appears twice, and none is a
// field T does not have. A part that is absent or null decodes to T's zero
// value. Members off the path are not read beyond their JSON syntax, so the
// part of a document written for an ES that knows other keys, or requires
// other fields, decodes as it does here. DecodePart does not validate the
// part: call its own Validate, as Config.Validate does.
//
// A tool that reads part of an ES config, such as the revocation carry-over
// command (scripts/internal/revocationcarryover), uses it so that it reads
// the part exactly as ES does, rather than keeping a copy of these rules.
func DecodePart[T any](document []byte, path ...string) (T, error) {
	var part T
	if err := checkPartPath(reflect.TypeOf(part), path); err != nil {
		return part, err
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return part, fmt.Errorf("decode config: %w", err)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return part, fmt.Errorf("decode config: trailing data after first JSON document")
	}
	at := ""
	for _, key := range path {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return part, nil
		}
		member, err := jsonObjectMember(raw, key, at)
		if err != nil {
			return part, fmt.Errorf("decode config: %w", err)
		}
		if member == nil {
			return part, nil
		}
		raw, at = member, exactkeys.Join(at, key)
	}
	partDecoder := json.NewDecoder(bytes.NewReader(raw))
	partDecoder.DisallowUnknownFields()
	var decoded T
	if err := partDecoder.Decode(&decoded); err != nil {
		return part, fmt.Errorf("decode config: %w", err)
	}
	if err := exactkeys.CheckPart(raw, decoded, at); err != nil {
		return part, fmt.Errorf("decode config: %w", err)
	}
	return decoded, nil
}

// checkPartPath refuses a path that does not name a part of Config, or a
// part whose type in Config is not want.
func checkPartPath(want reflect.Type, path []string) error {
	if len(path) == 0 {
		return fmt.Errorf("decode config: no part named")
	}
	t := reflect.TypeOf(Config{})
	for i, key := range path {
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		var ok bool
		if t.Kind() == reflect.Struct {
			t, ok = exactkeys.Fields(t)[key]
		}
		if !ok {
			return fmt.Errorf("decode config: %s is not a part of ES's config", strings.Join(path[:i+1], "."))
		}
	}
	if t != want {
		return fmt.Errorf("decode config: %s is a %v in ES's config, not a %v", strings.Join(path, "."), t, want)
	}
	return nil
}

// jsonObjectMember returns the raw value of the member key of one JSON
// object, or nil when the object has none. Like jsonObjectMembers for Load,
// it refuses a value that is not an object, the key given twice, and the key
// spelled in another case; the other members are read only as JSON.
func jsonObjectMember(raw json.RawMessage, key string, path string) (json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, fmt.Errorf("%s: not a JSON object", exactkeys.OrTop(path))
	}
	var found json.RawMessage
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", exactkeys.OrTop(path), err)
		}
		name, ok := token.(string)
		if !ok {
			return nil, fmt.Errorf("%s: not a JSON object", exactkeys.OrTop(path))
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, fmt.Errorf("%s: %w", exactkeys.OrTop(path), err)
		}
		switch {
		case name == key && found != nil:
			return nil, fmt.Errorf("%s: the key %q appears more than once", exactkeys.OrTop(path), key)
		case name == key:
			found = value
		case strings.EqualFold(name, key):
			return nil, fmt.Errorf("%s: the key %q must be spelled exactly %q", exactkeys.OrTop(path), name, key)
		}
	}
	return found, nil
}
