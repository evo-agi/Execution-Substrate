package config

// Differential fuzz tests of DecodePart against Load, adopted from red-team D
// of PR #122 (hypothesis 3; 1,431,224 and 3,582,900 inputs ran there with no
// failure). Their seeds run in every go test; to fuzz:
//   go test ./es/config -run '^$' -fuzz 'FuzzDecodePartInsideAValidConfig' -fuzztime 150s
//   go test ./es/config -run '^$' -fuzz 'FuzzDecodePartWholeDocument' -fuzztime 150s
//
// FuzzDecodePartInsideAValidConfig puts any one JSON value where one of the
// two parts stands in a config ES accepts. Then ES's refusal can only come
// from the part (or from a rule that joins it with another part), so both
// ways are checked: Load accepts => DecodePart and the part's Validate accept
// and give the value Load gave; DecodePart and Validate accept => Load does
// not refuse with a decode error or an error that names the part.
//
// FuzzDecodePartWholeDocument takes any bytes as the document. Checked one
// way only (DecodePart reads less than Load by design): when Load's own
// decoding and key rules accept the document, DecodePart accepts and gives
// the same value.

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"execution-substrate/internal/exactkeys"
)

type fuzzPart struct {
	path  []string
	field string
}

var fuzzParts = []fuzzPart{
	{[]string{"verification", "provenance"}, "verification.provenance"},
	{[]string{"dependencies", "execution_governance"}, "dependencies.execution_governance"},
}

// fuzzCompact is the valid test config with sorted keys and no white space.
func fuzzCompact(tb testing.TB) (string, map[string]any) {
	tb.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(validTestConfigJSON()), &doc); err != nil {
		tb.Fatal(err)
	}
	data, err := json.Marshal(doc)
	if err != nil {
		tb.Fatal(err)
	}
	return string(data), doc
}

func fuzzPartText(tb testing.TB, doc map[string]any, part fuzzPart) string {
	tb.Helper()
	value := doc[part.path[0]].(map[string]any)[part.path[1]]
	data, err := json.Marshal(value)
	if err != nil {
		tb.Fatal(err)
	}
	return `"` + part.path[1] + `":` + string(data)
}

func fuzzDecodeBoth(document []byte) (SignerVerifierConfig, error, DependencyConfig, error) {
	provenance, pErr := DecodePart[SignerVerifierConfig](document, fuzzParts[0].path...)
	egs, eErr := DecodePart[DependencyConfig](document, fuzzParts[1].path...)
	return provenance, pErr, egs, eErr
}

func FuzzDecodePartInsideAValidConfig(f *testing.F) {
	compact, doc := fuzzCompact(f)
	texts := []string{fuzzPartText(f, doc, fuzzParts[0]), fuzzPartText(f, doc, fuzzParts[1])}
	for i, text := range texts {
		if strings.Count(compact, text) != 1 {
			f.Fatalf("control: the config does not hold part %d exactly once", i)
		}
	}
	dir := f.TempDir()
	for which, text := range texts {
		value := text[strings.Index(text, ":")+1:]
		inner := strings.TrimSuffix(strings.TrimPrefix(value, "{"), "}")
		firstKey := inner[1 : strings.Index(inner[1:], `"`)+1]
		for _, seed := range []string{
			value,
			`null`, `{}`, `[]`, `"x"`, `7`, `true`, `[` + value + `]`,
			`{` + inner + `,"extra":1}`,
			`{` + inner + `,` + inner + `}`,
			`{` + strings.Replace(inner, firstKey, strings.ToUpper(firstKey), 1) + `}`,
			`{` + inner + `,"` + strings.ToUpper(firstKey) + `":"x"}`,
			`{"` + strings.ToUpper(firstKey) + `":"x",` + inner + `}`,
			`{` + strings.Replace(inner, `"key_id"`, `"\u212aey_id"`, 1) + `}`,
			`{` + strings.Replace(inner, `"server_name"`, `"\u017ferver_name"`, 1) + `}`,
			`{` + strings.Replace(inner, `"timeout_seconds":`, `"timeout_seconds":1e0,"x":`, 1) + `}`,
			`{` + strings.Replace(inner, `"`+firstKey+`"`, `"\u00`+"61"+firstKey[1:]+`"`, 1) + `}`,
			` ` + value + "\n",
		} {
			f.Add(uint8(which), []byte(seed))
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, value []byte) {
		part := fuzzParts[int(which)%2]
		text := texts[int(which)%2]
		var one any
		decoder := json.NewDecoder(bytes.NewReader(value))
		if err := decoder.Decode(&one); err != nil {
			return
		}
		var extra json.RawMessage
		if err := decoder.Decode(&extra); err != io.EOF {
			return // more than one JSON value would reach outside the part
		}
		document := []byte(strings.Replace(compact, text, `"`+part.path[1]+`":`+string(value), 1))
		if !json.Valid(document) {
			return
		}
		path := filepath.Join(dir, "es.json")
		// One file per call: fuzz workers are separate processes with their own dir.
		if err := os.WriteFile(path, document, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, loadErr := Load(path)

		provenance, pErr, egs, eErr := fuzzDecodeBoth(document)
		var decodeErr, validateErr error
		var got, want any
		if int(which)%2 == 0 {
			decodeErr, got, want = pErr, provenance, cfg.Verification.Provenance
			if pErr == nil {
				validateErr = provenance.Validate(part.field)
			}
		} else {
			decodeErr, got, want = eErr, egs, cfg.Dependencies.ExecutionGovernance
			if eErr == nil {
				validateErr = egs.Validate(part.field)
			}
		}
		switch {
		case loadErr == nil && (decodeErr != nil || validateErr != nil):
			t.Fatalf("BROKEN: Load accepts, the part reader refuses (decode %v, validate %v):\n%s", decodeErr, validateErr, value)
		case loadErr == nil && !reflect.DeepEqual(got, want):
			t.Fatalf("BROKEN: Load read %+v, DecodePart read %+v:\n%s", want, got, value)
		case loadErr != nil && decodeErr == nil && validateErr == nil:
			message := loadErr.Error()
			if strings.HasPrefix(message, "decode config") || strings.Contains(message, part.field+".") || strings.Contains(message, part.field+" ") {
				t.Fatalf("BROKEN: ES refuses this part (%v), the part reader accepts it:\n%s", loadErr, value)
			}
			// Otherwise the refusal names something else: a rule that joins
			// this part with another one (for example the 60 s limit on the
			// EGS and Nomad timeouts together), which the part reader cannot see.
		}
	})
}

func FuzzDecodePartWholeDocument(f *testing.F) {
	compact, doc := fuzzCompact(f)
	f.Add([]byte(compact))
	f.Add([]byte(validTestConfigJSON()))
	for _, part := range fuzzParts {
		text := fuzzPartText(f, doc, part)
		parent := `"` + part.path[0] + `":`
		for _, seed := range []string{
			strings.Replace(compact, parent, `"`+strings.ToUpper(part.path[0])+`":`, 1),
			strings.Replace(compact, parent, `"`+part.path[0]+`":null,`+parent, 1),
			strings.Replace(compact, parent, parent+`{},`+parent, 1),
			strings.Replace(compact, text, text+`,`+text, 1),
			strings.Replace(compact, text, strings.Replace(text, part.path[1], strings.ToUpper(part.path[1]), 1), 1),
			strings.Replace(compact, text, `"`+part.path[1]+`":null`, 1),
			strings.Replace(compact, text, `"x":1`, 1),
			compact + "{}",
			"[" + compact + "]",
			strings.Replace(compact, "{", `{"`+part.path[1]+`":{},`, 1),
		} {
			f.Add([]byte(seed))
		}
	}
	f.Add([]byte(`null`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, document []byte) {
		// Load's decoding and key rules, without its file read and Validate.
		var cfg Config
		decoder := json.NewDecoder(bytes.NewReader(document))
		decoder.DisallowUnknownFields()
		loadErr := decoder.Decode(&cfg)
		if loadErr == nil {
			var trailing json.RawMessage
			if err := decoder.Decode(&trailing); err != io.EOF {
				loadErr = io.ErrUnexpectedEOF
			}
		}
		if loadErr == nil {
			loadErr = exactkeys.Check(document, cfg)
		}
		provenance, pErr, egs, eErr := fuzzDecodeBoth(document) // must not panic on any input
		if loadErr != nil {
			return
		}
		if pErr != nil || eErr != nil {
			t.Fatalf("BROKEN: Load's decoding accepts the document, DecodePart refuses (provenance %v, execution_governance %v):\n%s", pErr, eErr, document)
		}
		if !reflect.DeepEqual(provenance, cfg.Verification.Provenance) || !reflect.DeepEqual(egs, cfg.Dependencies.ExecutionGovernance) {
			t.Fatalf("BROKEN: DecodePart read %+v / %+v, Load read %+v / %+v:\n%s", provenance, egs, cfg.Verification.Provenance, cfg.Dependencies.ExecutionGovernance, document)
		}
	})
}
