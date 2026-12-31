package admission

import (
	"archive/tar"
	"encoding/binary"
	"errors"
	"execution-substrate/es/admission/internal/reliablesubmit"
	"strings"
	"testing"
)

// Independent test TLV helpers for stored private replay formats. They do not
// call the production reader or encoder.
type replayRuleFixture struct {
	service    *Service
	delivery   privateReplayDelivery
	resolved   resolvedExecution
	assessment admissionBindingAssessment
	image      privateSyntheticImagePlacement
	keys       privateSyntheticKeyBundle
	payload    []byte
}

func replayRuleNewFixture(t *testing.T) replayRuleFixture {
	t.Helper()
	service, raw, caller, keys, image := privateReplayServiceFixture(t)
	delivery, err := parsePrivateReplayDelivery(raw, caller)
	if err != nil {
		t.Fatal(err)
	}
	resolved, failure := service.resolveExecutionForSubmit(testCallerContext(), delivery.request)
	if failure != nil {
		t.Fatalf("resolve replay fixture: %s", failure.Code)
	}
	f := replayRuleFixture{service: service, delivery: delivery, resolved: resolved, image: image, keys: keys}
	f.assessment = f.replayRuleRebind(t, resolved)
	f.payload = f.replayRuleEncode(t, delivery, resolved, f.assessment)
	if _, err := decodePrivateReplayOriginal(f.payload, keys, 1); err != nil {
		t.Fatalf("decode replay fixture: %v", err)
	}
	return f
}
func (f replayRuleFixture) replayRuleRebind(t *testing.T, resolved resolvedExecution) admissionBindingAssessment {
	t.Helper()
	assessment, err := buildReliableSubmitAdmissionBinding(resolved, f.delivery.family, f.keys.binding)
	if err != nil || assessment.effectReady {
		t.Fatalf("bind replay fixture: %v effectReady=%v", err, assessment.effectReady)
	}
	return assessment
}
func (f replayRuleFixture) replayRuleEncode(t *testing.T, delivery privateReplayDelivery, resolved resolvedExecution,
	assessment admissionBindingAssessment) []byte {
	t.Helper()
	payload, err := encodePrivateReplayPayload(delivery, resolved, assessment, f.image, f.keys.bindingID, f.keys.envelopeID, 1)
	if err != nil {
		t.Fatalf("encode replay fixture: %v", err)
	}
	return payload
}
func (f replayRuleFixture) replayRuleWithDelivery(t *testing.T, edit func(*privateReplayDelivery)) []byte {
	t.Helper()
	delivery := f.delivery
	edit(&delivery)
	return f.replayRuleEncode(t, delivery, f.resolved, f.assessment)
}
func (f replayRuleFixture) replayRuleWithResolved(t *testing.T, edit func(*resolvedExecution)) []byte {
	t.Helper()
	resolved := f.resolved
	edit(&resolved)
	return f.replayRuleEncode(t, f.delivery, resolved, f.replayRuleRebind(t, resolved))
}
func (f replayRuleFixture) replayRuleIntentEdited(t *testing.T, edit func(*privateReplayOriginalIntent)) []byte {
	t.Helper()
	return f.replayRuleWithDelivery(t, func(d *privateReplayDelivery) { edit(&d.originalIntent) })
}
func (f replayRuleFixture) replayRuleResolvedEdited(t *testing.T, edit func(*resolvedExecution)) []byte {
	t.Helper()
	return f.replayRuleWithResolved(t, edit)
}
func (f replayRuleFixture) replayRulePayloadFieldAt(t *testing.T, id int) []byte {
	t.Helper()
	return replayRuleField(t, f.payload[14:], id)
}
func replayRuleNewMountFixture(t *testing.T) replayRuleFixture {
	t.Helper()
	f := replayRuleNewFixture(t)
	archiveBytes := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "config", typeflag: tar.TypeDir, mode: 0o755})
	archive, _, err := validateRuntimeMountArchive(archiveBytes, "/execution/mounts/a", maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
	if err != nil {
		t.Fatal(err)
	}
	digest, target := digestBytes(archiveBytes), "/execution/mounts/config"
	readOnly := replayPresence[bool]{true, true}
	f.delivery.originalIntent.mounts = replayPresence[[]privateReplayOriginalMount]{
		true, []privateReplayOriginalMount{{artifactDigest: digest, targetPath: target, readOnly: readOnly}}}
	f.resolved.plan.mounts = []resolvedMountPlan{{
		artifactDigest: digest, verifiedArtifactDigest: digest, payloadDigest: digest, targetPath: target, readOnly: true}}
	f.resolved.material.mounts = []validatedMountArchive{archive}
	f.assessment = f.replayRuleRebind(t, f.resolved)
	f.payload = f.replayRuleEncode(t, f.delivery, f.resolved, f.assessment)
	if _, err := decodePrivateReplayOriginal(f.payload, f.keys, 1); err != nil {
		t.Fatalf("decode mount replay fixture: %v", err)
	}
	return f
}
func replayRuleTLV(fields ...privateReplayField) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(fields)))
	for i, field := range fields {
		out = binary.BigEndian.AppendUint16(out, uint16(i+1))
		state := byte(0)
		if field.present {
			state = 1
		}
		out = append(out, state)
		out = binary.BigEndian.AppendUint32(out, uint32(len(field.value)))
		out = append(out, field.value...)
	}
	return out
}
func replayRuleObj(values ...[]byte) []byte {
	fields := make([]privateReplayField, len(values))
	for i, value := range values {
		fields[i] = privateReplayField{id: uint16(i + 1), present: true, value: value}
	}
	return replayRuleTLV(fields...)
}
func replayRuleSeq(items ...[]byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(items)))
	for _, item := range items {
		out = binary.BigEndian.AppendUint32(out, uint32(len(item)))
		out = append(out, item...)
	}
	return out
}
func replayRuleRawMap(entries ...string) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(entries)/2))
	for i := 0; i < len(entries); i += 2 {
		out = binary.BigEndian.AppendUint16(out, uint16(len(entries[i])))
		out = append(out, entries[i]...)
		out = binary.BigEndian.AppendUint32(out, uint32(len(entries[i+1])))
		out = append(out, entries[i+1]...)
	}
	return out
}
func replayRuleBigMap(entries, keyLen, valueLen int) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(entries))
	for n := 0; n < entries; n++ {
		key := strings.Repeat("k", keyLen-1) + string(rune('a'+n))
		out = binary.BigEndian.AppendUint16(out, uint16(len(key)))
		out = append(out, key...)
		out = binary.BigEndian.AppendUint32(out, uint32(valueLen))
		out = append(out, strings.Repeat("v", valueLen)...)
	}
	return out
}
func replayRuleFields(t *testing.T, raw []byte) []privateReplayField {
	t.Helper()
	if len(raw) < 2 {
		t.Fatalf("replay rule TLV shorter than count: %d", len(raw))
	}
	count, fields, offset := int(binary.BigEndian.Uint16(raw[:2])), make([]privateReplayField, int(binary.BigEndian.Uint16(raw[:2]))), 2
	for i := 0; i < count; i++ {
		if len(raw)-offset < 7 {
			t.Fatalf("replay rule TLV field %d header truncated", i+1)
		}
		id, state := binary.BigEndian.Uint16(raw[offset:offset+2]), raw[offset+2]
		length := binary.BigEndian.Uint32(raw[offset+3 : offset+7])
		offset += 7
		if int(id) != i+1 || state > 1 || length > uint32(len(raw)-offset) {
			t.Fatalf("replay rule TLV field %d invalid header id=%d state=%d length=%d", i+1, id, state, length)
		}
		fields[i] = privateReplayField{id: id, present: state == 1, value: raw[offset : offset+int(length)]}
		offset += int(length)
	}
	if offset != len(raw) {
		t.Fatalf("replay rule TLV trailing bytes %d", len(raw)-offset)
	}
	return fields
}
func replayRuleSetField(t *testing.T, raw []byte, id int, value []byte, present bool) []byte {
	t.Helper()
	fields := replayRuleFields(t, raw)
	if id < 1 || id > len(fields) {
		t.Fatalf("replay rule replace field %d of %d", id, len(fields))
	}
	fields[id-1] = privateReplayField{id: uint16(id), present: present, value: value}
	return replayRuleTLV(fields...)
}
func replayRuleField(t *testing.T, raw []byte, id int) []byte {
	t.Helper()
	fields := replayRuleFields(t, raw)
	if id < 1 || id > len(fields) || !fields[id-1].present {
		t.Fatalf("replay rule field %d of %d unavailable", id, len(fields))
	}
	return fields[id-1].value
}
func replayRuleSeqItem(t *testing.T, raw []byte, index int) []byte {
	t.Helper()
	if len(raw) < 2 {
		t.Fatalf("replay rule sequence shorter than count: %d", len(raw))
	}
	count, offset := int(binary.BigEndian.Uint16(raw[:2])), 2
	for i := 0; i < count; i++ {
		if len(raw)-offset < 4 {
			t.Fatalf("replay rule sequence item %d header truncated", i+1)
		}
		length := binary.BigEndian.Uint32(raw[offset : offset+4])
		offset += 4
		if length > uint32(len(raw)-offset) {
			t.Fatalf("replay rule sequence item %d length past end", i+1)
		}
		if i == index {
			return raw[offset : offset+int(length)]
		}
		offset += int(length)
	}
	t.Fatalf("replay rule sequence lacks item %d of %d", index, count)
	return nil
}
func replayRuleU32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func replayRuleU64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
func replayRuleBool(v bool) []byte {
	if v {
		return []byte{1}
	}
	return []byte{0}
}
func replayRuleRefuse(t *testing.T, name string, err error, want error) {
	t.Helper()
	if err != nil {
		t.Logf("%s: %v", name, err)
	}
	if !errors.Is(err, want) {
		t.Fatalf("%s: got error %v, want %v", name, err, want)
	}
}
func replayRuleInvalid(t *testing.T, name string, e *privateReplayEncoder, out []byte) {
	t.Helper()
	if e.err != nil {
		t.Logf("%s: %v", name, e.err)
	}
	if out != nil || e.err != errPrivateReplayInvalidDelivery {
		t.Fatalf("%s: out=%d err=%v, want nil and %v", name, len(out), e.err, errPrivateReplayInvalidDelivery)
	}
}
func TestReplayFormatEncoderPrimitiveRefusals(t *testing.T) {
	cases := []struct {
		name             string
		replayRuleEncode func(*privateReplayEncoder) []byte
	}{
		{"object field IDs must ascend from one", func(e *privateReplayEncoder) []byte {
			return e.object(privateReplayField{id: 2, present: true}, privateReplayField{id: 1, present: true})
		}},
		{"object absent field must have empty value", func(e *privateReplayEncoder) []byte {
			return e.object(privateReplayField{id: 1, present: false, value: []byte{1}})
		}},
		{"object total length limit", func(e *privateReplayEncoder) []byte {
			return e.object(privateReplayField{id: 1, present: true, value: make([]byte, 1<<20-8)})
		}},
		{"sequence count limit", func(e *privateReplayEncoder) []byte { return e.sequence([][]byte{{}}, 0) }},
		{"sequence total length limit", func(e *privateReplayEncoder) []byte { return e.sequence([][]byte{make([]byte, 1<<20-5)}, 10) }},
		{"string max limit", func(e *privateReplayEncoder) []byte { return e.string("ab", 1) }},
		{"string invalid UTF-8", func(e *privateReplayEncoder) []byte { return e.string("\xff", 10) }},
		{"bytes max limit", func(e *privateReplayEncoder) []byte { return e.bytes([]byte{1, 2}, 1) }},
		{"string map count limit", func(e *privateReplayEncoder) []byte { return e.stringMap(map[string]string{"a": "1", "b": "2"}, 1) }},
		{"string map key max limit", func(e *privateReplayEncoder) []byte {
			return e.stringMap(map[string]string{strings.Repeat("k", 1025): "v"}, 10)
		}},
		{"string map value max limit", func(e *privateReplayEncoder) []byte {
			return e.stringMap(map[string]string{"k": strings.Repeat("v", 65537)}, 10)
		}},
		{"string map invalid UTF-8 key", func(e *privateReplayEncoder) []byte { return e.stringMap(map[string]string{"\xff": "v"}, 10) }},
		{"string map invalid UTF-8 value", func(e *privateReplayEncoder) []byte { return e.stringMap(map[string]string{"k": "\xff"}, 10) }},
		{"string map total length limit", func(e *privateReplayEncoder) []byte { return e.stringMap(replayRuleLargeMap(), 128) }},
		{"descriptor state limit", func(e *privateReplayEncoder) []byte { return e.descriptor(bindingMaterialDescriptor{state: 3}) }},
		{"descriptor negative length", func(e *privateReplayEncoder) []byte {
			return e.descriptor(bindingMaterialDescriptor{state: 1, length: -1})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := privateReplayEncoder{}
			replayRuleInvalid(t, tc.name, &e, tc.replayRuleEncode(&e))
		})
	}
}
func replayRuleLargeMap() map[string]string {
	out := make(map[string]string, 16)
	for i := 0; i < 15; i++ {
		out["k"+string(rune('a'+i))+"x"] = strings.Repeat("v", 65536)
	}
	out["z"] = strings.Repeat("v", 65393)
	return out
}
func TestReplayFormatEncoderErrorStateAndCanonicalMap(t *testing.T) {
	valid := map[string]func(*privateReplayEncoder) []byte{
		"string":    func(e *privateReplayEncoder) []byte { return e.string("ok", 4) },
		"bytes":     func(e *privateReplayEncoder) []byte { return e.bytes([]byte("ok"), 4) },
		"stringMap": func(e *privateReplayEncoder) []byte { return e.stringMap(map[string]string{"a": "b"}, 4) },
		"object":    func(e *privateReplayEncoder) []byte { return e.object(privateReplayField{id: 1, present: true}) },
		"sequence":  func(e *privateReplayEncoder) []byte { return e.sequence([][]byte{{1}}, 4) },
	}
	invalid := map[string]func(*privateReplayEncoder) []byte{
		"string":    func(e *privateReplayEncoder) []byte { return e.string("\xff", 10) },
		"bytes":     func(e *privateReplayEncoder) []byte { return e.bytes([]byte{1}, 0) },
		"stringMap": func(e *privateReplayEncoder) []byte { return e.stringMap(map[string]string{"a": "b"}, 0) },
		"object":    func(e *privateReplayEncoder) []byte { return e.object(privateReplayField{id: 2, present: true}) },
		"sequence":  func(e *privateReplayEncoder) []byte { return e.sequence([][]byte{{}}, 0) },
	}
	for name, call := range valid {
		e := privateReplayEncoder{err: errPrivateReplayInvalidDelivery}
		if out := call(&e); out != nil {
			t.Fatalf("%s after recorded error returned %d bytes", name, len(out))
		}
	}
	for name, call := range invalid {
		enc := privateReplayEncoder{}
		out := call(&enc)
		if out != nil || enc.err != errPrivateReplayInvalidDelivery {
			t.Fatalf("%s did not record invalid delivery error: out=%d err=%v", name, len(out), enc.err)
		}
	}
}
func TestReplayFormatEncoderOriginalIntentRules(t *testing.T) {
	f := replayRuleNewFixture(t)
	target := "/execution/mounts/m"
	for _, tc := range []struct {
		name     string
		readOnly replayPresence[bool]
		present  bool
		value    byte
	}{
		{"absent", replayPresence[bool]{}, false, 0},
		{"true", replayPresence[bool]{true, true}, true, 1},
	} {
		t.Run("mount readOnly "+tc.name, func(t *testing.T) {
			intent := f.delivery.originalIntent
			intent.mounts = replayPresence[[]privateReplayOriginalMount]{true, []privateReplayOriginalMount{
				{artifactDigest: "d", targetPath: target, readOnly: tc.readOnly}}}
			e := privateReplayEncoder{}
			raw := e.original(intent)
			if e.err != nil {
				t.Fatal(e.err)
			}
			mount := replayRuleSeqItem(t, replayRuleField(t, raw, 13), 0)
			if tc.present {
				if value := replayRuleField(t, mount, 3); len(value) != 1 || value[0] != tc.value {
					t.Fatalf("readOnly value %x", value)
				}
			} else if fields := replayRuleFields(t, mount); fields[2].present {
				t.Fatal("absent mount readOnly was encoded present")
			}
		})
	}
}
func TestReplayFormatEncoderPlanRules(t *testing.T) {
	f := replayRuleNewFixture(t)
	plan := f.resolved.plan
	plan.mounts = []resolvedMountPlan{{artifactDigest: "d", verifiedArtifactDigest: "d", payloadDigest: "d",
		targetPath: "/execution/mounts/m", readOnly: true}}
	e := privateReplayEncoder{}
	raw := e.plan(plan)
	if e.err != nil {
		t.Fatal(e.err)
	}
	mount := replayRuleSeqItem(t, replayRuleField(t, raw, 9), 0)
	if value := replayRuleField(t, mount, 5); len(value) != 1 || value[0] != 1 {
		t.Fatalf("plan mount readOnly value=%x want 01", value)
	}
}
func TestReplayFormatEncoderMaterialRules(t *testing.T) {
	f := replayRuleNewFixture(t)
	material := f.resolved.material
	material.mounts = []validatedMountArchive{{entries: []validatedMountEntry{{
		name: "file", directory: false, mode: 0o644, contents: []byte("hello")}}}}
	e := privateReplayEncoder{}
	raw := e.material(material)
	if e.err != nil {
		t.Fatal(e.err)
	}
	archive := replayRuleSeqItem(t, replayRuleField(t, raw, 3), 0)
	entry := replayRuleSeqItem(t, replayRuleField(t, archive, 2), 0)
	if value := replayRuleField(t, entry, 4); string(value) != "hello" {
		t.Fatalf("entry contents=%q", value)
	}
}
func replayRuleEdit(raw []byte, edit func([]byte)) []byte {
	edit(raw)
	return raw
}
func replayRuleWithNodes(nodes int, run func(*privateReplayReader) error) func(*privateReplayReader) error {
	return func(r *privateReplayReader) error {
		r.nodes = nodes
		return run(r)
	}
}
func replayRuleWithElements(n int, run func(*privateReplayReader) error) func(*privateReplayReader) error {
	return func(r *privateReplayReader) error {
		r.elements = n
		return run(r)
	}
}
func replayRuleTwice(first, second func(*privateReplayReader) error) func(*privateReplayReader) error {
	return func(r *privateReplayReader) error {
		if err := first(r); err != nil {
			return nil
		}
		return second(r)
	}
}
func TestReplayHydrationPrimitiveRefusals(t *testing.T) {
	unavailable := errPrivateReplayUnavailable
	objectErr := func(raw []byte, count, objectDepth, containerDepth int) func(*privateReplayReader) error {
		return func(r *privateReplayReader) error {
			_, err := r.object(raw, count, objectDepth, containerDepth)
			return err
		}
	}
	seqErr := func(raw []byte, max, depth int) func(*privateReplayReader) error {
		return func(r *privateReplayReader) error {
			_, err := r.sequence(raw, max, depth)
			return err
		}
	}
	mapErr := func(raw []byte, max, depth int) func(*privateReplayReader) error {
		return func(r *privateReplayReader) error {
			_, err := r.stringMap(raw, max, depth)
			return err
		}
	}
	stringErr := func(value []byte, max int) func(*privateReplayReader) error {
		return func(r *privateReplayReader) error {
			_, err := r.string([]privateReplayField{{id: 1, present: true, value: value}}, 1, max)
			return err
		}
	}
	optionalErr := func(id, max int) func(*privateReplayReader) error {
		return func(r *privateReplayReader) error {
			fields := []privateReplayField{{id: 1, present: true, value: []byte("x")}}
			_, err := r.optionalString(fields, id, max)
			return err
		}
	}
	uintErr := func(width int, max uint64) func(*privateReplayReader) error {
		return func(r *privateReplayReader) error {
			fields := []privateReplayField{{id: 1, present: true, value: replayRuleU32(11)}}
			_, err := r.uint(fields, 1, width, max)
			return err
		}
	}
	boolErr := func() func(*privateReplayReader) error {
		return func(r *privateReplayReader) error {
			_, err := r.bool([]privateReplayField{{id: 1, present: true, value: []byte{2}}}, 1)
			return err
		}
	}
	stringsErr := func(item []byte) func(*privateReplayReader) error {
		return func(r *privateReplayReader) error {
			_, err := r.strings(replayRuleSeq(item), 1, 4, 1)
			return err
		}
	}
	validObject := replayRuleObj([]byte{1})
	cases := []struct {
		name string
		run  func(*privateReplayReader) error
	}{
		{"object shorter than count", objectErr([]byte{0}, 1, 1, 1)},
		{"object larger than one MiB", objectErr(replayRuleTLV(privateReplayField{id: 1, present: true, value: make([]byte, 1<<20-8)}), 1, 1, 1)},
		{"object depth over five", objectErr(validObject, 1, 6, 1)},
		{"container depth over eight", objectErr(validObject, 1, 1, 9)},
		{"object header count mismatch", objectErr(replayRuleEdit(replayRuleObj([]byte{1}, []byte{2}),
			func(b []byte) { binary.BigEndian.PutUint16(b, 1) }), 2, 1, 1)},
		{"object node budget exhausted", replayRuleWithNodes(32768, objectErr(validObject, 1, 1, 1))},
		{"object field header truncated", objectErr([]byte{0, 1, 0, 0, 0, 0, 0, 0}, 1, 1, 1)},
		{"object field order", objectErr(replayRuleEdit(replayRuleObj([]byte{1}, []byte{2}),
			func(b []byte) { binary.BigEndian.PutUint16(b[10:12], 3) }), 2, 1, 1)},
		{"object state two", objectErr(replayRuleEdit(replayRuleObj([]byte{1}), func(b []byte) { b[4] = 2 }), 1, 1, 1)},
		{"object absent field nonzero length", objectErr(replayRuleTLV(privateReplayField{id: 1, present: false, value: []byte{1}}), 1, 1, 1)},
		{"object trailing bytes", objectErr(append(replayRuleObj([]byte{1}), 0), 1, 1, 1)},
		{"object nodes accumulate", replayRuleWithNodes(32767, replayRuleTwice(objectErr(validObject, 1, 1, 1), objectErr(validObject, 1, 1, 1)))},
		{"sequence shorter than count", seqErr([]byte{0}, 1, 1)},
		{"sequence larger than one MiB", seqErr(replayRuleSeq(make([]byte, 1<<20-5)), 1, 1)},
		{"sequence depth over eight", seqErr(replayRuleSeq([]byte{1}), 1, 9)},
		{"sequence count max", seqErr(replayRuleSeq([]byte{1}, []byte{2}), 1, 1)},
		{"sequence element budget exhausted", replayRuleWithElements(8192, seqErr(replayRuleSeq([]byte{1}), 1, 1))},
		{"sequence elements accumulate", replayRuleWithElements(8191,
			replayRuleTwice(seqErr(replayRuleSeq([]byte{1}), 1, 1), seqErr(replayRuleSeq([]byte{1}), 1, 1)))},
		{"sequence item header truncated", seqErr([]byte{0, 1, 0, 0, 0}, 1, 1)},
		{"sequence trailing bytes", seqErr(append(replayRuleSeq([]byte{1}), 0), 1, 1)},
		{"map shorter than count", mapErr([]byte{0}, 1, 1)},
		{"map larger than one MiB", mapErr(replayRuleBigMap(16, 1, 65536), 128, 1)},
		{"map depth over eight", mapErr(replayRuleRawMap("a", "1"), 1, 9)},
		{"map count max", mapErr(replayRuleRawMap("a", "1", "b", "2"), 1, 1)},
		{"map element budget exhausted", replayRuleWithElements(8192, mapErr(replayRuleRawMap("a", "1"), 1, 1))},
		{"map elements accumulate", replayRuleWithElements(8191,
			replayRuleTwice(mapErr(replayRuleRawMap("a", "1"), 1, 1), mapErr(replayRuleRawMap("a", "1"), 1, 1)))},
		{"map key header truncated", mapErr([]byte{0, 1, 0}, 1, 1)},
		{"map key max", mapErr(replayRuleRawMap(strings.Repeat("k", 1025), "v"), 1, 1)},
		{"map key length past end", mapErr([]byte{0, 1, 0, 1}, 1, 1)},
		{"map invalid UTF-8 key", mapErr(replayRuleRawMap("\xff", "v"), 1, 1)},
		{"map duplicate keys", mapErr(replayRuleRawMap("a", "1", "a", "2"), 2, 1)},
		{"map unordered keys", mapErr(replayRuleRawMap("b", "1", "a", "2"), 2, 1)},
		{"map value max", mapErr(replayRuleRawMap("a", strings.Repeat("v", 65537)), 1, 1)},
		{"map invalid UTF-8 value", mapErr(replayRuleRawMap("a", "\xff"), 1, 1)},
		{"map trailing bytes", mapErr(append(replayRuleRawMap("a", "1"), 0), 1, 1)},
		{"required absent field", func(r *privateReplayReader) error {
			_, err := r.required([]privateReplayField{{id: 1}}, 1)
			return err
		}},
		{"string max", stringErr([]byte("abcde"), 4)},
		{"string invalid UTF-8", stringErr([]byte{0xff}, 4)},
		{"optional string lower ID bound", optionalErr(0, 4)},
		{"optional string upper ID bound", optionalErr(2, 4)},
		{"uint longer than width", func(r *privateReplayReader) error {
			_, err := r.uint([]privateReplayField{{id: 1, present: true, value: []byte{0, 0, 0, 1, 9}}}, 1, 4, 10)
			return err
		}},
		{"uint unsupported width", func(r *privateReplayReader) error {
			_, err := r.uint([]privateReplayField{{id: 1, present: true, value: []byte{0, 0, 1}}}, 1, 3, 10)
			return err
		}},
		{"uint max", uintErr(4, 10)},
		{"bool value above one", boolErr()},
		{"strings max bytes", stringsErr([]byte("abcde"))},
		{"strings invalid UTF-8", stringsErr([]byte{0xff})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := privateReplayReader{}
			replayRuleRefuse(t, tc.name, tc.run(&r), unavailable)
		})
	}
	t.Run("uint width two big endian", func(t *testing.T) {
		r := privateReplayReader{}
		fields := []privateReplayField{{id: 1, present: true, value: []byte{1, 2}}}
		value, err := r.uint(fields, 1, 2, 600)
		if err != nil || value != 0x0102 {
			t.Fatalf("width 2 value=%d err=%v want %d", value, err, 0x0102)
		}
	})
}
func TestReplayHydrationOriginalIntentRules(t *testing.T) {
	f := replayRuleNewFixture(t)
	original := f.replayRulePayloadFieldAt(t, 2)
	set := func(id int, value []byte) []byte { return replayRuleSetField(t, original, id, value, true) }
	resource := func(cpu, memory uint32) []byte { return replayRuleObj(replayRuleU32(cpu), replayRuleU32(memory)) }
	validMount := func(source, target []byte, readOnly []byte) []byte {
		return replayRuleTLV(
			privateReplayField{id: 1, present: true, value: replayRuleObj(source)},
			privateReplayField{id: 2, present: true, value: target},
			privateReplayField{id: 3, present: readOnly != nil, value: readOnly})
	}
	mount := "/execution/mounts/m"
	refuse := []struct {
		name   string
		mutate func() []byte
	}{
		{"outer schema value", func() []byte { return set(1, []byte("other-schema")) }},
		{"contract value", func() []byte { return set(2, []byte("other-contract")) }},
		{"marker zero", func() []byte { return set(3, []byte{0}) }},
		{"invocation schema value", func() []byte { return set(4, []byte("v2")) }},
		{"artifact digest max", func() []byte { return set(5, []byte(strings.Repeat("d", 257))) }},
		{"artifact digest empty", func() []byte { return set(5, nil) }},
		{"derivation digest max", func() []byte { return set(6, []byte(strings.Repeat("d", 257))) }},
		{"derivation digest empty", func() []byte { return set(6, nil) }},
		{"output id max", func() []byte { return set(7, []byte(strings.Repeat("o", 257))) }},
		{"output id empty", func() []byte { return set(7, nil) }},
		{"mode value sync", func() []byte { return set(8, []byte("sync")) }},
		{"timeout max", func() []byte {
			return replayRuleSetField(t, set(8, []byte("async")), 9, replayRuleU32(2147483648), true)
		}},
		{"resources cpu max", func() []byte { return set(10, resource(2147483648, 1)) }},
		{"resources cpu zero", func() []byte { return set(10, resource(0, 1)) }},
		{"resources memory max", func() []byte { return set(10, resource(1, 2147483648)) }},
		{"resources memory zero", func() []byte { return set(10, resource(1, 0)) }},
		{"argv count max", func() []byte {
			items := make([][]byte, 101)
			for i := range items {
				items[i] = []byte("a")
			}
			return set(11, replayRuleSeq(items...))
		}},
		{"argv string max", func() []byte { return set(11, replayRuleSeq([]byte(strings.Repeat("a", 65537)))) }},
		{"env count max", func() []byte { return set(12, replayRuleRawMap(replayRuleMapEntries(129)...)) }},
		{"mounts count max", func() []byte {
			mounts := make([][]byte, 9)
			for i := range mounts {
				mounts[i] = validMount([]byte("d"), []byte(mount), nil)
			}
			return set(13, replayRuleSeq(mounts...))
		}},
		{"mount artifact max", func() []byte {
			return set(13, replayRuleSeq(validMount([]byte(strings.Repeat("d", 257)), []byte(mount), nil)))
		}},
		{"mount artifact empty", func() []byte { return set(13, replayRuleSeq(validMount([]byte{}, []byte(mount), nil))) }},
		{"mount target over the path limit", func() []byte {
			part := strings.Repeat("t", 251)
			long := "/execution/mounts/" + part + "/" + part + "/" + part + "/" + part
			return set(13, replayRuleSeq(validMount([]byte("d"), []byte(long), nil)))
		}},
		{"mount target not normalized", func() []byte {
			return set(13, replayRuleSeq(validMount([]byte("d"), []byte(mount+" "), []byte{1})))
		}},
		{"annotations count max", func() []byte { return set(14, replayRuleRawMap(replayRuleMapEntries(129)...)) }},
		{"profile presence mismatch", func() []byte {
			return replayRuleSetField(t, set(14, replayRuleRawMap(runtimeProfileAnnotationKey, "profile")), 15, nil, false)
		}},
		{"profile value mismatch", func() []byte {
			raw := set(14, replayRuleRawMap(runtimeProfileAnnotationKey, "annotation"))
			return replayRuleSetField(t, raw, 15, []byte("profile"), true)
		}},
	}
	for _, tc := range refuse {
		t.Run(tc.name, func(t *testing.T) {
			reader := privateReplayReader{}
			_, err := reader.original(tc.mutate())
			replayRuleRefuse(t, tc.name, err, errPrivateReplayUnavailable)
		})
	}
	t.Run("mount readOnly presence is retained", func(t *testing.T) {
		object := set(13, replayRuleSeq(validMount([]byte("d"), []byte(mount), []byte{1})))
		reader := privateReplayReader{}
		intent, err := reader.original(object)
		if err != nil || !intent.mounts.present || len(intent.mounts.value) != 1 ||
			!intent.mounts.value[0].readOnly.present || !intent.mounts.value[0].readOnly.value {
			t.Fatalf("mount readOnly presence=%+v err=%v", intent.mounts, err)
		}
	})
}
func TestReplayHydrationScopedPayloadRules(t *testing.T) {
	f := replayRuleNewFixture(t)
	fields := make([]privateReplayField, 10)
	for i := range fields {
		fields[i] = privateReplayField{id: uint16(i + 1), present: true}
	}
	fields[0].value = make([]byte, 1<<20-13-72)
	body := replayRuleTLV(fields...)
	over := binary.BigEndian.AppendUint16(nil, 1)
	over = append([]byte("ESRSPAY1"), over...)
	over = binary.BigEndian.AppendUint32(over, uint32(len(body)))
	over = append(over, body...)
	if len(over) != 1<<20+1 {
		t.Fatalf("payload size fixture=%d", len(over))
	}
	cases := []struct {
		name string
		raw  []byte
	}{
		{"payload over one MiB", over},
		{"payload magic", replayRuleEdit(append([]byte(nil), f.payload...), func(b []byte) { b[0] = 'X' })},
		{"payload header scope", replayRuleEdit(append([]byte(nil), f.payload...),
			func(b []byte) { binary.BigEndian.PutUint16(b[8:10], 2) })},
		{"payload header length", replayRuleEdit(append([]byte(nil), f.payload...),
			func(b []byte) { binary.BigEndian.PutUint32(b[10:14], uint32(len(b)-15)) })},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := privateReplayReader{}
			_, err := reader.scopedPayload(tc.raw, 1)
			replayRuleRefuse(t, tc.name, err, errPrivateReplayUnavailable)
		})
	}
}
func replayRulePlanAuthority(overrides map[int][]byte) []byte {
	values := [][]byte{
		[]byte("profile"), []byte("vault_identity_jwt"), []byte("address"), []byte("auth-mount"),
		[]byte("auth-role"), []byte("audience"), []byte("zone-digest"),
		replayRuleBool(false), replayRuleBool(false),
	}
	for id, value := range overrides {
		values[id-1] = value
	}
	return replayRuleObj(values...)
}
func replayRulePlanJob(overrides map[int][]byte) []byte {
	values := [][]byte{
		[]byte("batch"), []byte("group"), replayRuleU32(1), []byte("task"),
		[]byte("docker"), []byte("user"), replayRuleBool(false), replayRuleSeq(),
		replayRuleU32(0), []byte("fail"), replayRuleU64(0), replayRuleU64(0),
		replayRuleU32(0), replayRuleBool(false), replayRuleU64(0), []byte("constant"),
		replayRuleU64(0),
	}
	for id, value := range overrides {
		values[id-1] = value
	}
	return replayRuleObj(values...)
}
func replayRuleMapEntries(count int) []string {
	entries := make([]string, 0, count*2)
	for n := 0; n < count; n++ {
		key := string(rune('a'+n/26)) + string(rune('a'+n%26))
		entries = append(entries, key, "v")
	}
	return entries
}
func TestReplayHydrationPlanRules(t *testing.T) {
	f := replayRuleNewFixture(t)
	plan := f.replayRulePayloadFieldAt(t, 3)
	replace := func(id int, value []byte) []byte { return replayRuleSetField(t, plan, id, value, true) }
	refuse := []struct {
		name string
		raw  []byte
	}{
		{"plan mode value", replace(2, replayRuleObj([]byte("sync"), replayRuleU32(0)))},
		{"plan cpu zero", replace(3, replayRuleObj(replayRuleU32(0), replayRuleU32(1)))},
		{"plan memory zero", replace(3, replayRuleObj(replayRuleU32(1), replayRuleU32(0)))},
		{"plan mount object count", replace(9, replayRuleSeq(replayRuleObj([]byte("a"), []byte("b"), []byte("c"), []byte("d"), replayRuleBool(true), []byte("x"))))},
		{"job group count zero", replace(14, replayRulePlanJob(map[int][]byte{3: replayRuleU32(0)}))},
		{"job security options count", replace(14, replayRulePlanJob(map[int][]byte{
			8: replayRuleSeq(replayRuleMakeItems(33)...)}))},
	}
	for _, tc := range refuse {
		t.Run(tc.name, func(t *testing.T) {
			reader := privateReplayReader{}
			_, err := reader.plan(tc.raw)
			replayRuleRefuse(t, tc.name, err, errPrivateReplayUnavailable)
		})
	}
}
func replayRuleMakeItems(count int) [][]byte {
	items := make([][]byte, count)
	for i := range items {
		items[i] = []byte("a")
	}
	return items
}
func replayRuleEntry(name string, directory bool, mode uint32, contents []byte, presentContents bool) []byte {
	fields := []privateReplayField{
		{id: 1, present: true, value: []byte(name)},
		{id: 2, present: true, value: replayRuleBool(directory)},
		{id: 3, present: true, value: replayRuleU32(mode)},
		{id: 4, present: presentContents, value: contents},
	}
	return replayRuleTLV(fields...)
}
func replayRuleArchive(compressed, entries []byte) []byte {
	return replayRuleObj(compressed, entries)
}
func TestReplayHydrationMaterialRules(t *testing.T) {
	f := replayRuleNewFixture(t)
	material := f.replayRulePayloadFieldAt(t, 4)
	replace := func(id int, value []byte, present bool) []byte {
		return replayRuleSetField(t, material, id, value, present)
	}
	empty := replayRuleSeq()
	refuse := []struct {
		name string
		raw  []byte
	}{
		{"material archive count", replace(3, replayRuleSeq(replayRuleObj([]byte{}, empty, []byte("x"))), true)},
		{"material archive compressed absent", replace(3, replayRuleSeq(replayRuleTLV(
			privateReplayField{id: 1, present: false},
			privateReplayField{id: 2, present: true, value: empty})), true)},
		{"material entry count", replace(3, replayRuleSeq(replayRuleArchive([]byte{}, replayRuleSeq(replayRuleObj(
			[]byte("e"), replayRuleBool(false), replayRuleU32(0o644), []byte("x"), []byte("y"))))), true)},
		{"material directory contents", replace(3,
			replayRuleSeq(replayRuleArchive([]byte{}, replayRuleSeq(replayRuleEntry("dir", true, 0o755, []byte("x"), true)))), true)},
		{"material file contents absent", replace(3,
			replayRuleSeq(replayRuleArchive([]byte{}, replayRuleSeq(replayRuleEntry("file", false, 0o644, nil, false)))), true)},
	}
	for _, tc := range refuse {
		t.Run(tc.name, func(t *testing.T) {
			reader := privateReplayReader{}
			_, err := reader.material(tc.raw)
			replayRuleRefuse(t, tc.name, err, errPrivateReplayUnavailable)
		})
	}
}
func TestReplayHydrationPlacementImageIdentityRules(t *testing.T) {
	f := replayRuleNewFixture(t)
	placement := f.replayRulePayloadFieldAt(t, 7)
	image := f.replayRulePayloadFieldAt(t, 6)
	identity := f.replayRulePayloadFieldAt(t, 1)
	refuse := []struct {
		name string
		run  func() error
	}{
		{"placement staging max", func() error {
			raw := replayRuleSetField(t, placement, 1, []byte(strings.Repeat("s", 4097)), true)
			_, _, err := (&privateReplayReader{}).placement(raw)
			return err
		}},
		{"image ref mismatch", func() error {
			raw := replayRuleSetField(t, image, 1, []byte("other-image"), true)
			_, err := (&privateReplayReader{}).image(raw, f.resolved.plan, f.resolved.host)
			return err
		}},
		{"image kind zero", func() error {
			raw := replayRuleSetField(t, image, 4, []byte{0}, true)
			_, err := (&privateReplayReader{}).image(raw, f.resolved.plan, f.resolved.host)
			return err
		}},
		{"image topology mismatch", func() error {
			raw := replayRuleSetField(t, image, 5, []byte(f.resolved.host.datacenter+"-other"), true)
			_, err := (&privateReplayReader{}).image(raw, f.resolved.plan, f.resolved.host)
			return err
		}},
		{"identity caller length", func() error {
			raw := replayRuleSetField(t, identity, 1, make([]byte, 33), true)
			_, err := (&privateReplayReader{}).identity(raw)
			return err
		}},
		{"identity submit length", func() error {
			raw := replayRuleSetField(t, identity, 2, make([]byte, 33), true)
			_, err := (&privateReplayReader{}).identity(raw)
			return err
		}},
	}
	for _, tc := range refuse {
		t.Run(tc.name, func(t *testing.T) {
			replayRuleRefuse(t, tc.name, tc.run(), errPrivateReplayUnavailable)
		})
	}
}
func TestReplayHydrationDecodeConsistencyRules(t *testing.T) {
	rep := strings.Repeat
	digest := "sha256:" + rep("0", 64)
	refuse := []struct {
		name  string
		mount bool
		build func(*testing.T, *replayRuleFixture) []byte
	}{
		{"plan request schema version", false, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleResolvedEdited(t, func(r *resolvedExecution) { r.plan.requestSchemaVersion = "v2" })
		}},
		{"plan invocation schema version", false, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleResolvedEdited(t, func(r *resolvedExecution) { r.plan.invocationSchemaVersion = "v2" })
		}},
		{"intent and plan artifact digest", false, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleIntentEdited(t, func(i *privateReplayOriginalIntent) { i.artifactDigest = digest })
		}},
		{"intent and plan derivation digest", false, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleIntentEdited(t, func(i *privateReplayOriginalIntent) { i.derivationDigest = digest })
		}},
		{"intent and plan output id", false, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleIntentEdited(t, func(i *privateReplayOriginalIntent) { i.outputID = "other-output" })
		}},
		{"intent and plan timeout", false, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleIntentEdited(t, func(i *privateReplayOriginalIntent) {
				i.timeout = replayPresence[uint32]{true, uint32(f.resolved.plan.timeoutSeconds + 1)}
			})
		}},
		{"intent and plan resources", false, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleIntentEdited(t, func(i *privateReplayOriginalIntent) {
				res := f.resolved.plan.resources
				i.resources = replayPresence[ExecutionResources]{true, ExecutionResources{CPU: res.cpu + 1, MemoryMB: res.memoryMB}}
			})
		}},
		{"intent and plan profile", false, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleIntentEdited(t, func(i *privateReplayOriginalIntent) {
				other := f.resolved.plan.runtimeProfile.name + "-other"
				i.annotations = replayPresence[map[string]string]{true, map[string]string{runtimeProfileAnnotationKey: other}}
				i.profile = replayPresence[string]{true, other}
			})
		}},
		{"plan runtime argument suffix", false, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleResolvedEdited(t, func(r *resolvedExecution) {
				args := append([]string(nil), r.plan.runtimeCommand.arguments...)
				r.plan.runtimeCommand.arguments = append(args, "extra-argument")
			})
		}},
		{"intent and plan mount count", true, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleIntentEdited(t, func(i *privateReplayOriginalIntent) {
				i.mounts = replayPresence[[]privateReplayOriginalMount]{}
			})
		}},
		{"intent mount readOnly", true, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleIntentEdited(t, func(i *privateReplayOriginalIntent) {
				i.mounts.value[0].readOnly = replayPresence[bool]{true, false}
			})
		}},
		{"intent and plan mount digest", true, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleIntentEdited(t, func(i *privateReplayOriginalIntent) {
				i.mounts.value[0].artifactDigest = "sha256:" + rep("1", 64)
			})
		}},
		{"intent and plan mount target", true, func(t *testing.T, f *replayRuleFixture) []byte {
			return f.replayRuleIntentEdited(t, func(i *privateReplayOriginalIntent) {
				i.mounts.value[0].targetPath = "/execution/mounts/other"
			})
		}},
	}
	for _, tc := range refuse {
		t.Run(tc.name, func(t *testing.T) {
			var f replayRuleFixture
			if tc.mount {
				f = replayRuleNewMountFixture(t)
			} else {
				f = replayRuleNewFixture(t)
			}
			_, err := decodePrivateReplayOriginal(tc.build(t, &f), f.keys, 1)
			replayRuleRefuse(t, tc.name, err, errPrivateReplayUnavailable)
		})
	}
	t.Run("re-encode equality", func(t *testing.T) {
		f := replayRuleNewFixture(t)
		prov := replayRuleSetField(t, f.replayRulePayloadFieldAt(t, 8), 1, []byte("wrong-provenance-variant"), true)
		body := replayRuleSetField(t, f.payload[14:], 8, prov, true)
		raw := binary.BigEndian.AppendUint16(nil, 1)
		raw = append([]byte("ESRSPAY1"), raw...)
		raw = binary.BigEndian.AppendUint32(raw, uint32(len(body)))
		raw = append(raw, body...)
		_, err := decodePrivateReplayOriginal(raw, f.keys, 1)
		replayRuleRefuse(t, "re-encode equality", err, errPrivateReplayUnavailable)
	})
	t.Run("verified claim meta match", func(t *testing.T) {
		f := replayRuleNewFixture(t)
		_, err := verifyPrivateReplayOriginal(reliablesubmit.AuthenticatedClaimMeta{}, f.payload, f.keys)
		replayRuleRefuse(t, "verified claim meta match", err, errPrivateReplayUnavailable)
	})
}

func replayRuleCountMap(count int) map[string]string {
	entries := replayRuleMapEntries(count)
	out := make(map[string]string, count)
	for i := 0; i < len(entries); i += 2 {
		out[entries[i]] = entries[i+1]
	}
	return out
}

func replayRulePlanMount(artifact, target []byte, readOnly bool) []byte {
	return replayRuleObj(artifact, artifact, artifact, target, replayRuleBool(readOnly))
}

func replayRuleCheckLimitEncoder(t *testing.T, name string, limit uint64, build func(uint64) ([]byte, error)) {
	t.Helper()
	out, err := build(limit)
	if err != nil || out == nil {
		t.Fatalf("%s: limit %d not accepted: out=%d err=%v", name, limit, len(out), err)
	}
	out, err = build(limit + 1)
	if err != nil {
		t.Logf("%s: %v", name, err)
	}
	if out != nil || !errors.Is(err, errPrivateReplayInvalidDelivery) {
		t.Fatalf("%s: limit+1 out=%d err=%v, want nil and %v", name, len(out), err, errPrivateReplayInvalidDelivery)
	}
}

func replayRuleCheckLimitReader(t *testing.T, name string, limit uint64, run func(uint64) error) {
	t.Helper()
	if err := run(limit); err != nil {
		t.Fatalf("%s: limit %d not accepted: %v", name, limit, err)
	}
	err := run(limit + 1)
	if err != nil {
		t.Logf("%s: %v", name, err)
	}
	if !errors.Is(err, errPrivateReplayUnavailable) {
		t.Fatalf("%s: limit+1 err=%v, want %v", name, err, errPrivateReplayUnavailable)
	}
}

func TestReplayFormatEncoderOriginalFieldLimits(t *testing.T) {
	f := replayRuleNewFixture(t)
	rep := strings.Repeat
	originalLimit := func(mutate func(*privateReplayOriginalIntent, uint64)) func(uint64) ([]byte, error) {
		return func(n uint64) ([]byte, error) {
			intent := f.delivery.originalIntent
			mutate(&intent, n)
			e := privateReplayEncoder{}
			out := e.original(intent)
			return out, e.err
		}
	}
	target := "/execution/mounts/m"
	cases := []struct {
		name  string
		field string
		limit uint64
		build func(uint64) ([]byte, error)
	}{
		{"original argv item max (direct encoder.original)", "intent.argv[]", 65536,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) {
				i.argv = replayPresence[[]string]{true, []string{rep("a", int(n))}}
			})},
		{"original mount source digest max (direct encoder.original)", "intent.mounts[].artifactDigest", 256,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) {
				i.mounts = replayPresence[[]privateReplayOriginalMount]{true, []privateReplayOriginalMount{
					{artifactDigest: rep("d", int(n)), targetPath: target}}}
			})},
		{"original mount target max (direct encoder.original)", "intent.mounts[].targetPath", 4096,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) {
				i.mounts = replayPresence[[]privateReplayOriginalMount]{true, []privateReplayOriginalMount{
					{artifactDigest: "d", targetPath: rep("t", int(n))}}}
			})},
		{"original profile max (direct encoder.original)", "intent.profile", 65536,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) {
				i.profile = replayPresence[string]{true, rep("p", int(n))}
			})},
		{"original outer schema max (direct encoder.original)", "intent.outerSchema", 64,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) { i.outerSchema = rep("s", int(n)) })},
		{"original contract max (direct encoder.original)", "intent.contract", 64,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) { i.contract = rep("c", int(n)) })},
		{"original invocation schema max (direct encoder.original)", "intent.invocationSchema", 64,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) {
				i.invocationSchema = replayPresence[string]{true, rep("s", int(n))}
			})},
		{"original artifact digest max (direct encoder.original)", "intent.artifactDigest", 256,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) { i.artifactDigest = rep("d", int(n)) })},
		{"original derivation digest max (direct encoder.original)", "intent.derivationDigest", 256,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) { i.derivationDigest = rep("d", int(n)) })},
		{"original output id max (direct encoder.original)", "intent.outputID", 256,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) { i.outputID = rep("o", int(n)) })},
		{"original mode max (direct encoder.original)", "intent.mode", 32,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) {
				i.mode = replayPresence[string]{true, rep("m", int(n))}
			})},
		{"original argv count max (direct encoder.original)", "intent.argv", 100,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) {
				i.argv = replayPresence[[]string]{true, make([]string, int(n))}
			})},
		{"original env count max (direct encoder.original)", "intent.env", 128,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) {
				i.env = replayPresence[map[string]string]{true, replayRuleCountMap(int(n))}
			})},
		{"original mounts count max (direct encoder.original)", "intent.mounts", 8,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) {
				mounts := make([]privateReplayOriginalMount, int(n))
				for idx := range mounts {
					mounts[idx] = privateReplayOriginalMount{artifactDigest: "d", targetPath: target}
				}
				i.mounts = replayPresence[[]privateReplayOriginalMount]{true, mounts}
			})},
		{"original annotations count max (direct encoder.original)", "intent.annotations", 128,
			originalLimit(func(i *privateReplayOriginalIntent, n uint64) {
				i.annotations = replayPresence[map[string]string]{true, replayRuleCountMap(int(n))}
			})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replayRuleCheckLimitEncoder(t, tc.name+" field="+tc.field, tc.limit, tc.build)
		})
	}
}

func TestReplayFormatEncoderPlanFieldLimits(t *testing.T) {
	f := replayRuleNewFixture(t)
	rep := strings.Repeat
	planLimit := func(mutate func(*resolvedExecutionPlan, uint64)) func(uint64) ([]byte, error) {
		return func(n uint64) ([]byte, error) {
			plan := f.resolved.plan
			mutate(&plan, n)
			e := privateReplayEncoder{}
			out := e.plan(plan)
			return out, e.err
		}
	}
	cases := []struct {
		name  string
		field string
		limit uint64
		build func(uint64) ([]byte, error)
	}{
		{"plan argument max (direct encoder.plan)", "plan.runtimeCommand.arguments[]", 65536,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.runtimeCommand.arguments = []string{rep("a", int(n))}
			})},
		{"plan arguments count max (direct encoder.plan)", "plan.runtimeCommand.arguments", 112,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.runtimeCommand.arguments = make([]string, int(n))
			})},
		{"plan mount artifact max (direct encoder.plan)", "plan.mounts[].artifactDigest", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.mounts = []resolvedMountPlan{{artifactDigest: rep("d", int(n))}}
			})},
		{"plan mount verified digest max (direct encoder.plan)", "plan.mounts[].verifiedArtifactDigest", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.mounts = []resolvedMountPlan{{verifiedArtifactDigest: rep("d", int(n))}}
			})},
		{"plan mount payload digest max (direct encoder.plan)", "plan.mounts[].payloadDigest", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.mounts = []resolvedMountPlan{{payloadDigest: rep("d", int(n))}}
			})},
		{"plan mount target max (direct encoder.plan)", "plan.mounts[].targetPath", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.mounts = []resolvedMountPlan{{targetPath: rep("t", int(n))}}
			})},
		{"authority profile name max (direct encoder.plan)", "plan.authority.runtimeProfileName", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.authority.runtimeProfileName = rep("p", int(n)) })},
		{"authority vault mode max (direct encoder.plan)", "plan.authority.workloadVault.mode", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.authority.workloadVault.mode = rep("m", int(n))
			})},
		{"authority vault address max (direct encoder.plan)", "plan.authority.workloadVault.address", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.authority.workloadVault.address = rep("a", int(n)) })},
		{"authority vault auth mount max (direct encoder.plan)", "plan.authority.workloadVault.authMount", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.authority.workloadVault.authMount = rep("m", int(n))
			})},
		{"authority vault auth role max (direct encoder.plan)", "plan.authority.workloadVault.authRole", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.authority.workloadVault.authRole = rep("r", int(n))
			})},
		{"authority vault jwt audience max (direct encoder.plan)", "plan.authority.workloadVault.jwtAudience", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.authority.workloadVault.jwtAudience = rep("a", int(n))
			})},
		{"authority zone vault config digest max (direct encoder.plan)", "plan.authority.workloadZoneVaultConfigDigest", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.authority.workloadZoneVaultConfigDigest = rep("z", int(n))
			})},
		{"job security options count max (direct encoder.plan)", "plan.jobEnvelope.securityOptions", 32,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.jobEnvelope.securityOptions = make([]string, int(n))
			})},
		{"job security option max (direct encoder.plan)", "plan.jobEnvelope.securityOptions[]", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.jobEnvelope.securityOptions = []string{rep("o", int(n))}
			})},
		{"job type max (direct encoder.plan)", "plan.jobEnvelope.jobType", 64,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.jobEnvelope.jobType = rep("j", int(n)) })},
		{"job group name max (direct encoder.plan)", "plan.jobEnvelope.groupName", 64,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.jobEnvelope.groupName = rep("g", int(n)) })},
		{"job task name max (direct encoder.plan)", "plan.jobEnvelope.taskName", 64,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.jobEnvelope.taskName = rep("t", int(n)) })},
		{"job driver max (direct encoder.plan)", "plan.jobEnvelope.driver", 64,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.jobEnvelope.driver = rep("d", int(n)) })},
		{"job user max (direct encoder.plan)", "plan.jobEnvelope.user", 64,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.jobEnvelope.user = rep("u", int(n)) })},
		{"job restart policy mode max (direct encoder.plan)", "plan.jobEnvelope.restartPolicy.mode", 64,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.jobEnvelope.restartPolicy.mode = rep("r", int(n))
			})},
		{"job delay function max (direct encoder.plan)", "plan.jobEnvelope.reschedulePolicy.delayFunction", 64,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.jobEnvelope.reschedulePolicy.delayFunction = rep("f", int(n))
			})},
		{"plan request schema max (direct encoder.plan)", "plan.requestSchemaVersion", 64,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.requestSchemaVersion = rep("s", int(n)) })},
		{"plan invocation schema max (direct encoder.plan)", "plan.invocationSchemaVersion", 64,
			planLimit(func(p *resolvedExecutionPlan, n uint64) {
				p.invocationSchemaVersion = rep("i", int(n))
			})},
		{"plan mode max (direct encoder.plan)", "plan.mode", 32,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.mode = ExecutionMode(rep("m", int(n))) })},
		{"plan profile name max (direct encoder.plan)", "plan.runtimeProfile.name", 1024,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.runtimeProfile.name = rep("p", int(n)) })},
		{"plan profile image max (direct encoder.plan)", "plan.runtimeProfile.image", 1024,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.runtimeProfile.image = rep("i", int(n)) })},
		{"plan artifact digest max (direct encoder.plan)", "plan.artifactDigest", 256,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.artifactDigest = rep("d", int(n)) })},
		{"plan payload digest max (direct encoder.plan)", "plan.payloadDigest", 256,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.payloadDigest = rep("d", int(n)) })},
		{"plan derivation spec digest max (direct encoder.plan)", "plan.derivationSpecDigest", 256,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.derivationSpecDigest = rep("d", int(n)) })},
		{"plan output id max (direct encoder.plan)", "plan.outputID", 256,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.outputID = rep("o", int(n)) })},
		{"plan executable max (direct encoder.plan)", "plan.runtimeCommand.executable", 4096,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.runtimeCommand.executable = rep("e", int(n)) })},
		{"plan semantic env count max (direct encoder.plan)", "plan.semanticEnvironment", 160,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.semanticEnvironment = replayRuleCountMap(int(n)) })},
		{"plan mounts count max (direct encoder.plan)", "plan.mounts", 8,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.mounts = make([]resolvedMountPlan, int(n)) })},
		{"plan support digest max (direct encoder.plan)", "plan.runtimeSupportDigest", 256,
			planLimit(func(p *resolvedExecutionPlan, n uint64) { p.runtimeSupportDigest = rep("d", int(n)) })},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replayRuleCheckLimitEncoder(t, tc.name+" field="+tc.field, tc.limit, tc.build)
		})
	}
}

func TestReplayFormatEncoderMaterialFieldLimits(t *testing.T) {
	f := replayRuleNewFixture(t)
	rep := strings.Repeat
	materialLimit := func(mutate func(*resolvedExecutionMaterial, uint64)) func(uint64) ([]byte, error) {
		return func(n uint64) ([]byte, error) {
			material := f.resolved.material
			mutate(&material, n)
			e := privateReplayEncoder{}
			out := e.material(material)
			return out, e.err
		}
	}
	identitiesLimit := func(mutate func(*bindingMaterialIdentities, uint64)) func(uint64) ([]byte, error) {
		return func(n uint64) ([]byte, error) {
			var identities bindingMaterialIdentities
			mutate(&identities, n)
			e := privateReplayEncoder{}
			out := e.materialIdentities(identities)
			return out, e.err
		}
	}
	cases := []struct {
		name  string
		field string
		limit uint64
		build func(uint64) ([]byte, error)
	}{
		{"material entry name max (direct encoder.material)", "material.mounts[].entries[].name", 4096,
			materialLimit(func(m *resolvedExecutionMaterial, n uint64) {
				m.mounts = []validatedMountArchive{{entries: []validatedMountEntry{{
					name: rep("n", int(n)), directory: true, mode: 0o755}}}}
			})},
		{"material entry contents max (direct encoder.material)", "material.mounts[].entries[].contents", 262144,
			materialLimit(func(m *resolvedExecutionMaterial, n uint64) {
				m.mounts = []validatedMountArchive{{entries: []validatedMountEntry{{
					name: "file", directory: false, mode: 0o644, contents: make([]byte, int(n))}}}}
			})},
		{"material archive compressed max (direct encoder.material)", "material.mounts[].compressedBytes", 262144,
			materialLimit(func(m *resolvedExecutionMaterial, n uint64) {
				m.mounts = []validatedMountArchive{{compressedBytes: make([]byte, int(n))}}
			})},
		{"material entries count max (direct encoder.material)", "material.mounts[].entries", 256,
			materialLimit(func(m *resolvedExecutionMaterial, n uint64) {
				entries := make([]validatedMountEntry, int(n))
				for idx := range entries {
					entries[idx] = validatedMountEntry{name: "e", directory: true, mode: 0o755}
				}
				m.mounts = []validatedMountArchive{{entries: entries}}
			})},
		{"material payload bytes max (direct encoder.material)", "material.payloadBytes", 262144,
			materialLimit(func(m *resolvedExecutionMaterial, n uint64) { m.payloadBytes = make([]byte, int(n)) })},
		{"material support bytes max (direct encoder.material)", "material.runtimeSupportBytes", 262144,
			materialLimit(func(m *resolvedExecutionMaterial, n uint64) { m.runtimeSupportBytes = make([]byte, int(n)) })},
		{"material mounts count max (direct encoder.material)", "material.mounts", 8,
			materialLimit(func(m *resolvedExecutionMaterial, n uint64) {
				m.mounts = make([]validatedMountArchive, int(n))
			})},
		{"material vault CA max (direct encoder.material)", "material.trust.vaultCACertBytes", 262144,
			materialLimit(func(m *resolvedExecutionMaterial, n uint64) {
				m.trust.vaultCACertBytes = make([]byte, int(n))
			})},
		{"material workload TLS max (direct encoder.material)", "material.trust.workloadTLSBundleBytes", 262144,
			materialLimit(func(m *resolvedExecutionMaterial, n uint64) {
				m.trust.workloadTLSBundleBytes = make([]byte, int(n))
			})},
		{"identity entry name max (direct encoder.materialIdentities)", "identities.mounts[].entries[].name", 4096,
			identitiesLimit(func(m *bindingMaterialIdentities, n uint64) {
				m.mounts = []bindingMountMaterialIdentity{{entries: []bindingEntryMaterialIdentity{{
					name: rep("n", int(n))}}}}
			})},
		{"identity requested digest max (direct encoder.materialIdentities)", "identities.mounts[].requestedArtifactDigest", 256,
			identitiesLimit(func(m *bindingMaterialIdentities, n uint64) {
				m.mounts = []bindingMountMaterialIdentity{{requestedArtifactDigest: rep("d", int(n))}}
			})},
		{"identity verified digest max (direct encoder.materialIdentities)", "identities.mounts[].verifiedArtifactDigest", 256,
			identitiesLimit(func(m *bindingMaterialIdentities, n uint64) {
				m.mounts = []bindingMountMaterialIdentity{{verifiedArtifactDigest: rep("d", int(n))}}
			})},
		{"identity payload digest max (direct encoder.materialIdentities)", "identities.mounts[].payloadDigest", 256,
			identitiesLimit(func(m *bindingMaterialIdentities, n uint64) {
				m.mounts = []bindingMountMaterialIdentity{{payloadDigest: rep("d", int(n))}}
			})},
		{"identity entries count max (direct encoder.materialIdentities)", "identities.mounts[].entries", 256,
			identitiesLimit(func(m *bindingMaterialIdentities, n uint64) {
				entries := make([]bindingEntryMaterialIdentity, int(n))
				m.mounts = []bindingMountMaterialIdentity{{entries: entries}}
			})},
		{"identity mounts count max (direct encoder.materialIdentities)", "identities.mounts", 8,
			identitiesLimit(func(m *bindingMaterialIdentities, n uint64) {
				m.mounts = make([]bindingMountMaterialIdentity, int(n))
			})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replayRuleCheckLimitEncoder(t, tc.name+" field="+tc.field, tc.limit, tc.build)
		})
	}
}

func TestReplayFormatEncoderOtherFieldLimits(t *testing.T) {
	f := replayRuleNewFixture(t)
	rep := strings.Repeat
	imageLimit := func(mutate func(*resolvedExecutionPlan, *hostMaterializationContext, *privateSyntheticImagePlacement, uint64)) func(uint64) ([]byte, error) {
		return func(n uint64) ([]byte, error) {
			plan := f.resolved.plan
			host := f.resolved.host
			image := f.image
			mutate(&plan, &host, &image, n)
			e := privateReplayEncoder{}
			out := e.image(plan, host, image)
			return out, e.err
		}
	}
	placementLimit := func(mutate func(*resolvedExecution, uint64)) func(uint64) ([]byte, error) {
		return func(n uint64) ([]byte, error) {
			resolved := f.resolved
			mutate(&resolved, n)
			e := privateReplayEncoder{}
			out := e.placement(resolved)
			return out, e.err
		}
	}
	provenanceLimit := func(mutate func(*resolvedExecution, uint64)) func(uint64) ([]byte, error) {
		return func(n uint64) ([]byte, error) {
			resolved := f.resolved
			mutate(&resolved, n)
			e := privateReplayEncoder{}
			out := e.provenance(resolved, 1)
			return out, e.err
		}
	}
	constructorLimit := func(digestLen, issuerLen func(uint64) uint64) func(uint64) ([]byte, error) {
		return func(n uint64) ([]byte, error) {
			digest, issuer := make([]byte, int(digestLen(n))), rep("i", int(issuerLen(n)))
			if _, err := newPrivateSyntheticImagePlacement(digest, issuer); err != nil {
				return nil, err
			}
			return []byte{1}, nil
		}
	}
	cases := []struct {
		name  string
		field string
		limit uint64
		build func(uint64) ([]byte, error)
	}{
		{"image ref max (direct encoder.image)", "plan.runtimeProfile.image", 1024,
			imageLimit(func(p *resolvedExecutionPlan, _ *hostMaterializationContext, _ *privateSyntheticImagePlacement, n uint64) {
				p.runtimeProfile.image = rep("i", int(n))
			})},
		{"image issuer max (direct encoder.image)", "image.issuer", 1024,
			imageLimit(func(_ *resolvedExecutionPlan, _ *hostMaterializationContext, i *privateSyntheticImagePlacement, n uint64) {
				i.issuer = rep("i", int(n))
			})},
		{"image topology max (direct encoder.image)", "host.datacenter", 4096,
			imageLimit(func(_ *resolvedExecutionPlan, h *hostMaterializationContext, _ *privateSyntheticImagePlacement, n uint64) {
				h.datacenter = rep("c", int(n))
			})},
		{"placement uid max (direct encoder.placement)", "host.owner.UID", 4294967295,
			placementLimit(func(r *resolvedExecution, n uint64) { r.host.owner.UID = int(n) })},
		{"placement gid max (direct encoder.placement)", "host.owner.GID", 4294967295,
			placementLimit(func(r *resolvedExecution, n uint64) { r.host.owner.GID = int(n) })},
		{"placement staging path max (direct encoder.placement)", "custodyPlacement.stagingRootDir", 4096,
			placementLimit(func(r *resolvedExecution, n uint64) { r.custodyPlacement.stagingRootDir = rep("s", int(n)) })},
		{"placement results path max (direct encoder.placement)", "custodyPlacement.resultsRootDir", 4096,
			placementLimit(func(r *resolvedExecution, n uint64) { r.custodyPlacement.resultsRootDir = rep("r", int(n)) })},
		{"placement spire path max (direct encoder.placement)", "host.spireSourceDir", 4096,
			placementLimit(func(r *resolvedExecution, n uint64) { r.host.spireSourceDir = rep("s", int(n)) })},
		{"placement datacenter max (direct encoder.placement)", "host.datacenter", 4096,
			placementLimit(func(r *resolvedExecution, n uint64) { r.host.datacenter = rep("c", int(n)) })},
		{"provenance mount digest max (direct encoder.provenance)", "plan.mounts[].artifactDigest", 256,
			provenanceLimit(func(r *resolvedExecution, n uint64) {
				r.plan.mounts = []resolvedMountPlan{{artifactDigest: rep("d", int(n))}}
			})},
		{"provenance mount verified digest max (direct encoder.provenance)", "plan.mounts[].verifiedArtifactDigest", 256,
			provenanceLimit(func(r *resolvedExecution, n uint64) {
				r.plan.mounts = []resolvedMountPlan{{verifiedArtifactDigest: rep("d", int(n))}}
			})},
		{"provenance mount payload digest max (direct encoder.provenance)", "plan.mounts[].payloadDigest", 256,
			provenanceLimit(func(r *resolvedExecution, n uint64) {
				r.plan.mounts = []resolvedMountPlan{{payloadDigest: rep("d", int(n))}}
			})},
		{"provenance artifact digest max (direct encoder.provenance)", "plan.artifactDigest", 256,
			provenanceLimit(func(r *resolvedExecution, n uint64) { r.plan.artifactDigest = rep("d", int(n)) })},
		{"provenance payload digest max (direct encoder.provenance)", "plan.payloadDigest", 256,
			provenanceLimit(func(r *resolvedExecution, n uint64) { r.plan.payloadDigest = rep("d", int(n)) })},
		{"provenance support digest max (direct encoder.provenance)", "plan.runtimeSupportDigest", 256,
			provenanceLimit(func(r *resolvedExecution, n uint64) { r.plan.runtimeSupportDigest = rep("d", int(n)) })},
		{"provenance mounts count max (direct encoder.provenance)", "plan.mounts", 8,
			provenanceLimit(func(r *resolvedExecution, n uint64) { r.plan.mounts = make([]resolvedMountPlan, int(n)) })},
		{"keys binding ID max (direct encoder.keys)", "bindingID", 64,
			func(n uint64) ([]byte, error) {
				e := privateReplayEncoder{}
				out := e.keys(rep("k", int(n)), "Envelope-A", 1)
				return out, e.err
			}},
		{"keys envelope ID max (direct encoder.keys)", "envelopeID", 64,
			func(n uint64) ([]byte, error) {
				e := privateReplayEncoder{}
				out := e.keys("Binding-A", rep("e", int(n)), 1)
				return out, e.err
			}},
		{"image placement digest length max (direct newPrivateSyntheticImagePlacement)", "contentDigest", 32,
			constructorLimit(func(n uint64) uint64 { return n }, func(uint64) uint64 { return 6 })},
		{"image placement issuer max (direct newPrivateSyntheticImagePlacement)", "issuer", 1024,
			constructorLimit(func(uint64) uint64 { return 32 }, func(n uint64) uint64 { return n })},
		{"frame body max (direct framePrivateReplayPayload)", "body", 1<<20 - 14,
			func(n uint64) ([]byte, error) {
				return framePrivateReplayPayload(make([]byte, int(n)), 1)
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replayRuleCheckLimitEncoder(t, tc.name+" field="+tc.field, tc.limit, tc.build)
		})
	}
	t.Run("image placement issuer rejects empty but accepts one byte", func(t *testing.T) {
		if _, err := newPrivateSyntheticImagePlacement(make([]byte, 32), ""); err == nil {
			t.Fatal("empty issuer accepted")
		} else {
			t.Logf("empty issuer: %v", err)
			if !errors.Is(err, errPrivateReplayInvalidDelivery) {
				t.Fatalf("empty issuer err=%v", err)
			}
		}
		if _, err := newPrivateSyntheticImagePlacement(make([]byte, 32), "i"); err != nil {
			t.Fatalf("one-byte issuer refused: %v", err)
		}
	})
	t.Run("image placement issuer rejects invalid UTF-8", func(t *testing.T) {
		if _, err := newPrivateSyntheticImagePlacement(make([]byte, 32), "\xff"); err == nil {
			t.Fatal("invalid UTF-8 issuer accepted")
		} else {
			t.Logf("invalid UTF-8 issuer: %v", err)
			if !errors.Is(err, errPrivateReplayInvalidDelivery) {
				t.Fatalf("invalid UTF-8 issuer err=%v", err)
			}
		}
		if _, err := newPrivateSyntheticImagePlacement(make([]byte, 32), "issuer"); err != nil {
			t.Fatalf("valid UTF-8 issuer refused: %v", err)
		}
	})
	t.Run("provenance scope1 marker exact", func(t *testing.T) {
		e := privateReplayEncoder{}
		raw := e.provenance(f.resolved, 1)
		if e.err != nil {
			t.Fatal(e.err)
		}
		if got := string(replayRuleField(t, raw, 1)); got != "synthetic_signed_dependencies_v1" {
			t.Fatalf("scope1 provenance marker=%q", got)
		}
		e = privateReplayEncoder{}
		raw = e.provenance(f.resolved, 2)
		if e.err != nil {
			t.Fatal(e.err)
		}
		if got := string(replayRuleField(t, raw, 1)); got != "synthetic_progress_nonoperational_v1" {
			t.Fatalf("scope2 provenance marker=%q", got)
		}
	})
	t.Run("frame body minimum length and unknown scope", func(t *testing.T) {
		if _, err := framePrivateReplayPayload(make([]byte, 2), 1); err != nil {
			t.Fatalf("two-byte frame body refused: %v", err)
		}
		for _, tc := range []struct {
			name  string
			body  []byte
			scope byte
		}{
			{"one-byte frame body", []byte{1}, 1},
			{"unknown frame scope", make([]byte, 2), 0},
		} {
			_, err := framePrivateReplayPayload(tc.body, tc.scope)
			if err != nil {
				t.Logf("%s: %v", tc.name, err)
			}
			if !errors.Is(err, errPrivateReplayInvalidDelivery) {
				t.Fatalf("%s: err=%v, want %v", tc.name, err, errPrivateReplayInvalidDelivery)
			}
		}
	})
}

func TestReplayHydrationPlanFieldLimits(t *testing.T) {
	f := replayRuleNewFixture(t)
	plan := f.replayRulePayloadFieldAt(t, 3)
	rep := strings.Repeat
	replace := func(id int, value []byte) []byte {
		return replayRuleSetField(t, plan, id, value, true)
	}
	mounts := func(count int) []byte {
		items := make([][]byte, count)
		for i := range items {
			items[i] = replayRulePlanMount([]byte("a"), []byte("b"), true)
		}
		return replayRuleSeq(items...)
	}
	cases := []struct {
		name  string
		field string
		limit uint64
		raw   func(uint64) []byte
	}{
		{"plan request schema max (direct reader.plan)", "plan.requestSchemaVersion", 64,
			func(n uint64) []byte {
				return replace(1, replayRuleObj([]byte(rep("s", int(n))), []byte("v1")))
			}},
		{"plan invocation schema max (direct reader.plan)", "plan.invocationSchemaVersion", 64,
			func(n uint64) []byte {
				return replace(1, replayRuleObj([]byte("v1"), []byte(rep("s", int(n)))))
			}},
		{"plan timeout max (direct reader.plan)", "plan.timeoutSeconds", 2147483647,
			func(n uint64) []byte { return replace(2, replayRuleObj([]byte("async"), replayRuleU32(uint32(n)))) }},
		{"plan cpu max (direct reader.plan)", "plan.resources.cpu", 2147483647,
			func(n uint64) []byte { return replace(3, replayRuleObj(replayRuleU32(uint32(n)), replayRuleU32(1))) }},
		{"plan memory max (direct reader.plan)", "plan.resources.memoryMB", 2147483647,
			func(n uint64) []byte { return replace(3, replayRuleObj(replayRuleU32(1), replayRuleU32(uint32(n)))) }},
		{"plan profile name max (direct reader.plan)", "plan.runtimeProfile.name", 1024,
			func(n uint64) []byte { return replace(4, replayRuleObj([]byte(rep("p", int(n))), []byte("img"))) }},
		{"plan profile image max (direct reader.plan)", "plan.runtimeProfile.image", 1024,
			func(n uint64) []byte { return replace(4, replayRuleObj([]byte("profile"), []byte(rep("i", int(n))))) }},
		{"plan artifact digest max (direct reader.plan)", "plan.artifactDigest", 256,
			func(n uint64) []byte { return replace(5, replayRuleObj([]byte(rep("d", int(n))), []byte("p"))) }},
		{"plan payload digest max (direct reader.plan)", "plan.payloadDigest", 256,
			func(n uint64) []byte { return replace(5, replayRuleObj([]byte("a"), []byte(rep("d", int(n))))) }},
		{"plan derivation digest max (direct reader.plan)", "plan.derivationSpecDigest", 256,
			func(n uint64) []byte { return replace(6, replayRuleObj([]byte(rep("d", int(n))), []byte("o"))) }},
		{"plan output id max (direct reader.plan)", "plan.outputID", 256,
			func(n uint64) []byte { return replace(6, replayRuleObj([]byte("d"), []byte(rep("o", int(n))))) }},
		{"plan executable max (direct reader.plan)", "plan.runtimeCommand.executable", 4096,
			func(n uint64) []byte {
				return replace(7, replayRuleObj([]byte(rep("e", int(n))), replayRuleSeq()))
			}},
		{"plan arguments count max (direct reader.plan)", "plan.runtimeCommand.arguments", 112,
			func(n uint64) []byte {
				return replace(7, replayRuleObj([]byte("e"), replayRuleSeq(replayRuleMakeItems(int(n))...)))
			}},
		{"plan argument bytes max (direct reader.plan)", "plan.runtimeCommand.arguments[]", 65536,
			func(n uint64) []byte {
				return replace(7, replayRuleObj([]byte("e"), replayRuleSeq([]byte(rep("a", int(n))))))
			}},
		{"plan semantic env count max (direct reader.plan)", "plan.semanticEnvironment", 160,
			func(n uint64) []byte {
				return replace(8, replayRuleRawMap(replayRuleMapEntries(int(n))...))
			}},
		{"plan mounts count max (direct reader.plan)", "plan.mounts", 8,
			func(n uint64) []byte { return replace(9, mounts(int(n))) }},
		{"plan mount artifact max (direct reader.plan)", "plan.mounts[].artifactDigest", 4096,
			func(n uint64) []byte {
				mount := replayRuleObj([]byte(rep("d", int(n))), []byte("d"), []byte("d"), []byte("t"), replayRuleBool(true))
				return replace(9, replayRuleSeq(mount))
			}},
		{"plan mount verified digest max (direct reader.plan)", "plan.mounts[].verifiedArtifactDigest", 4096,
			func(n uint64) []byte {
				mount := replayRuleObj([]byte("d"), []byte(rep("d", int(n))), []byte("d"), []byte("t"), replayRuleBool(true))
				return replace(9, replayRuleSeq(mount))
			}},
		{"plan mount payload digest max (direct reader.plan)", "plan.mounts[].payloadDigest", 4096,
			func(n uint64) []byte {
				mount := replayRuleObj([]byte("d"), []byte("d"), []byte(rep("d", int(n))), []byte("t"), replayRuleBool(true))
				return replace(9, replayRuleSeq(mount))
			}},
		{"plan mount target max (direct reader.plan)", "plan.mounts[].targetPath", 4096,
			func(n uint64) []byte {
				return replace(9, replayRuleSeq(replayRulePlanMount([]byte("d"), []byte(rep("t", int(n))), true)))
			}},
		{"authority profile name max (direct reader.plan)", "plan.authority.runtimeProfileName", 4096,
			func(n uint64) []byte {
				return replace(11, replayRulePlanAuthority(map[int][]byte{1: []byte(rep("p", int(n)))}))
			}},
		{"authority vault mode max (direct reader.plan)", "plan.authority.workloadVault.mode", 4096,
			func(n uint64) []byte {
				return replace(11, replayRulePlanAuthority(map[int][]byte{2: []byte(rep("m", int(n)))}))
			}},
		{"authority vault address max (direct reader.plan)", "plan.authority.workloadVault.address", 4096,
			func(n uint64) []byte {
				return replace(11, replayRulePlanAuthority(map[int][]byte{3: []byte(rep("a", int(n)))}))
			}},
		{"authority vault auth mount max (direct reader.plan)", "plan.authority.workloadVault.authMount", 4096,
			func(n uint64) []byte {
				return replace(11, replayRulePlanAuthority(map[int][]byte{4: []byte(rep("m", int(n)))}))
			}},
		{"authority vault auth role max (direct reader.plan)", "plan.authority.workloadVault.authRole", 4096,
			func(n uint64) []byte {
				return replace(11, replayRulePlanAuthority(map[int][]byte{5: []byte(rep("r", int(n)))}))
			}},
		{"authority vault jwt audience max (direct reader.plan)", "plan.authority.workloadVault.jwtAudience", 4096,
			func(n uint64) []byte {
				return replace(11, replayRulePlanAuthority(map[int][]byte{6: []byte(rep("a", int(n)))}))
			}},
		{"authority zone vault config digest max (direct reader.plan)", "plan.authority.workloadZoneVaultConfigDigest", 4096,
			func(n uint64) []byte {
				return replace(11, replayRulePlanAuthority(map[int][]byte{7: []byte(rep("z", int(n)))}))
			}},
		{"plan support digest max (direct reader.plan)", "plan.runtimeSupportDigest", 256,
			func(n uint64) []byte { return replace(12, []byte(rep("d", int(n)))) }},
		{"plan tmpfs size max (direct reader.plan)", "plan.runtimeIdentityTmpfsSize", 4294967295,
			func(n uint64) []byte { return replace(13, replayRuleU64(n)) }},
		{"job type max (direct reader.plan)", "plan.jobEnvelope.jobType", 64,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{1: []byte(rep("j", int(n)))}))
			}},
		{"job group name max (direct reader.plan)", "plan.jobEnvelope.groupName", 64,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{2: []byte(rep("g", int(n)))}))
			}},
		{"job group count max (direct reader.plan)", "plan.jobEnvelope.groupCount", 2147483647,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{3: replayRuleU32(uint32(n))}))
			}},
		{"job task name max (direct reader.plan)", "plan.jobEnvelope.taskName", 64,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{4: []byte(rep("t", int(n)))}))
			}},
		{"job driver max (direct reader.plan)", "plan.jobEnvelope.driver", 64,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{5: []byte(rep("d", int(n)))}))
			}},
		{"job user max (direct reader.plan)", "plan.jobEnvelope.user", 64,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{6: []byte(rep("u", int(n)))}))
			}},
		{"job security option bytes max (direct reader.plan)", "plan.jobEnvelope.securityOptions[]", 4096,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{8: replayRuleSeq([]byte(rep("s", int(n))))}))
			}},
		{"job signed int max (direct reader.plan)", "plan.jobEnvelope.restartPolicy.interval", 9223372036854775807,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{11: replayRuleU64(n)}))
			}},
		{"job restart attempts max (direct reader.plan)", "plan.jobEnvelope.restartPolicy.attempts", 2147483647,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{9: replayRuleU32(uint32(n))}))
			}},
		{"job restart policy mode max (direct reader.plan)", "plan.jobEnvelope.restartPolicy.mode", 64,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{10: []byte(rep("r", int(n)))}))
			}},
		{"job reschedule attempts max (direct reader.plan)", "plan.jobEnvelope.reschedulePolicy.attempts", 2147483647,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{13: replayRuleU32(uint32(n))}))
			}},
		{"job delay function max (direct reader.plan)", "plan.jobEnvelope.reschedulePolicy.delayFunction", 64,
			func(n uint64) []byte {
				return replace(14, replayRulePlanJob(map[int][]byte{16: []byte(rep("f", int(n)))}))
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := privateReplayReader{}
			run := func(n uint64) error {
				_, err := reader.plan(tc.raw(n))
				return err
			}
			replayRuleCheckLimitReader(t, tc.name+" field="+tc.field, tc.limit, run)
		})
	}
}

func TestReplayHydrationMaterialFieldLimits(t *testing.T) {
	f := replayRuleNewFixture(t)
	material := f.replayRulePayloadFieldAt(t, 4)
	rep := strings.Repeat
	replace := func(id int, value []byte, present bool) []byte {
		return replayRuleSetField(t, material, id, value, present)
	}
	archiveCount := func(count int) []byte {
		items := make([][]byte, count)
		for i := range items {
			items[i] = replayRuleArchive([]byte{}, replayRuleSeq())
		}
		return replayRuleSeq(items...)
	}
	entries := func(count int) []byte {
		items := make([][]byte, count)
		for i := range items {
			items[i] = replayRuleEntry("entry", true, 0o755, nil, false)
		}
		return replayRuleSeq(items...)
	}
	cases := []struct {
		name  string
		field string
		limit uint64
		raw   func(uint64) []byte
	}{
		{"material payload bytes max (direct reader.material)", "material.payloadBytes", 262144,
			func(n uint64) []byte { return replace(1, make([]byte, int(n)), true) }},
		{"material support bytes max (direct reader.material)", "material.runtimeSupportBytes", 262144,
			func(n uint64) []byte { return replace(2, make([]byte, int(n)), true) }},
		{"material mounts count max (direct reader.material)", "material.mounts", 8,
			func(n uint64) []byte { return replace(3, archiveCount(int(n)), true) }},
		{"material archive compressed max (direct reader.material)", "material.mounts[].compressedBytes", 262144,
			func(n uint64) []byte {
				return replace(3, replayRuleSeq(replayRuleArchive(make([]byte, int(n)), replayRuleSeq())), true)
			}},
		{"material entries count max (direct reader.material)", "material.mounts[].entries", 256,
			func(n uint64) []byte {
				return replace(3, replayRuleSeq(replayRuleArchive([]byte{}, entries(int(n)))), true)
			}},
		{"material entry name max (direct reader.material)", "material.mounts[].entries[].name", 4096,
			func(n uint64) []byte {
				entry := replayRuleEntry(rep("n", int(n)), true, 0o755, nil, false)
				return replace(3, replayRuleSeq(replayRuleArchive([]byte{}, replayRuleSeq(entry))), true)
			}},
		{"material file contents max (direct reader.material)", "material.mounts[].entries[].contents", 262144,
			func(n uint64) []byte {
				entry := replayRuleEntry("file", false, 0o644, make([]byte, int(n)), true)
				return replace(3, replayRuleSeq(replayRuleArchive([]byte{}, replayRuleSeq(entry))), true)
			}},
		{"material vault CA max (direct reader.material)", "material.trust.vaultCACertBytes", 262144,
			func(n uint64) []byte { return replace(4, make([]byte, int(n)), true) }},
		{"material workload TLS max (direct reader.material)", "material.trust.workloadTLSBundleBytes", 262144,
			func(n uint64) []byte { return replace(5, make([]byte, int(n)), true) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := privateReplayReader{}
			run := func(n uint64) error {
				_, err := reader.material(tc.raw(n))
				return err
			}
			replayRuleCheckLimitReader(t, tc.name+" field="+tc.field, tc.limit, run)
		})
	}
}

func TestReplayHydrationPlacementImageFieldLimits(t *testing.T) {
	f := replayRuleNewFixture(t)
	placement := f.replayRulePayloadFieldAt(t, 7)
	image := f.replayRulePayloadFieldAt(t, 6)
	rep := strings.Repeat
	cases := []struct {
		name  string
		field string
		limit uint64
		run   func(uint64) error
	}{
		{"placement results path max (direct reader.placement)", "custodyPlacement.resultsRootDir", 4096,
			func(n uint64) error {
				raw := replayRuleSetField(t, placement, 2, []byte(rep("r", int(n))), true)
				_, _, err := (&privateReplayReader{}).placement(raw)
				return err
			}},
		{"placement spire path max (direct reader.placement)", "host.spireSourceDir", 4096,
			func(n uint64) error {
				raw := replayRuleSetField(t, placement, 3, []byte(rep("s", int(n))), true)
				_, _, err := (&privateReplayReader{}).placement(raw)
				return err
			}},
		{"placement datacenter max (direct reader.placement)", "host.datacenter", 4096,
			func(n uint64) error {
				raw := replayRuleSetField(t, placement, 4, []byte(rep("c", int(n))), true)
				_, _, err := (&privateReplayReader{}).placement(raw)
				return err
			}},
		{"image ref max (direct reader.image)", "plan.runtimeProfile.image", 1024,
			func(n uint64) error {
				raw := replayRuleSetField(t, image, 1, []byte(rep("i", int(n))), true)
				plan := f.resolved.plan
				plan.runtimeProfile.image = rep("i", int(n))
				_, err := (&privateReplayReader{}).image(raw, plan, f.resolved.host)
				return err
			}},
		{"image topology max (direct reader.image)", "host.datacenter", 4096,
			func(n uint64) error {
				raw := replayRuleSetField(t, image, 5, []byte(rep("c", int(n))), true)
				host := f.resolved.host
				host.datacenter = rep("c", int(n))
				_, err := (&privateReplayReader{}).image(raw, f.resolved.plan, host)
				return err
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replayRuleCheckLimitReader(t, tc.name+" field="+tc.field, tc.limit, tc.run)
		})
	}
}

func TestReplayFormatEncoderObjectFieldCountLimit(t *testing.T) {
	fields := make([]privateReplayField, 65536)
	for i := range fields {
		fields[i] = privateReplayField{id: uint16(i + 1), present: true}
	}
	e := privateReplayEncoder{}
	out := e.object(fields...)
	replayRuleInvalid(t, "encoder object field count limit", &e, out)
}

func TestReplayFormatEncoderSequenceItemCountLimit(t *testing.T) {
	items := make([][]byte, 65536)
	e := privateReplayEncoder{}
	out := e.sequence(items, 65536)
	replayRuleInvalid(t, "encoder sequence item count limit", &e, out)
}

func TestReplayHydrationExactCapacityLengthGuards(t *testing.T) {
	cases := []struct {
		name string
		run  func() error
	}{
		{"object field length past end", func() error {
			raw := []byte{0, 1, 0, 1, 1, 0, 0, 0, 1}
			r := privateReplayReader{}
			_, err := r.object(raw, 1, 1, 1)
			return err
		}},
		{"sequence item length past end", func() error {
			raw := []byte{0, 1, 0, 0, 0, 1}
			r := privateReplayReader{}
			_, err := r.sequence(raw, 1, 1)
			return err
		}},
		{"map value header truncated", func() error {
			raw := []byte{0, 1, 0, 0, 0, 0, 0}
			r := privateReplayReader{}
			_, err := r.stringMap(raw, 1, 1)
			return err
		}},
		{"map value length past end", func() error {
			raw := []byte{0, 1, 0, 0, 0, 0, 0, 1}
			r := privateReplayReader{}
			_, err := r.stringMap(raw, 1, 1)
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run()
			if err != nil {
				t.Logf("%s: %v", tc.name, err)
			}
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("%s: err=%v, want %v", tc.name, err, errPrivateReplayUnavailable)
			}
		})
	}
}

func TestReplayHydrationDecodeRuntimeArgumentMinimum(t *testing.T) {
	f := replayRuleNewFixture(t)
	plan := f.replayRulePayloadFieldAt(t, 3)
	group := replayRuleField(t, plan, 7)
	executable := replayRuleField(t, group, 1)
	argsRaw := replayRuleField(t, group, 2)
	args := make([][]byte, 11)
	for i := range args {
		args[i] = replayRuleSeqItem(t, argsRaw, i)
	}
	group = replayRuleObj(executable, replayRuleSeq(args...))
	plan = replayRuleSetField(t, plan, 7, group, true)
	body := replayRuleSetField(t, f.payload[14:], 3, plan, true)
	raw := binary.BigEndian.AppendUint16(nil, 1)
	raw = append([]byte("ESRSPAY1"), raw...)
	raw = binary.BigEndian.AppendUint32(raw, uint32(len(body)))
	raw = append(raw, body...)
	_, err := decodePrivateReplayOriginal(raw, f.keys, 1)
	if err != nil {
		t.Logf("runtime argument minimum: %v", err)
	}
	if !errors.Is(err, errPrivateReplayUnavailable) {
		t.Fatalf("runtime argument minimum: err=%v", err)
	}
}
