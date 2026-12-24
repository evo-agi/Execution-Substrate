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
type ruleFixture struct {
	service    *Service
	delivery   privateReplayDelivery
	resolved   resolvedExecution
	assessment admissionBindingAssessment
	image      privateSyntheticImagePlacement
	keys       privateSyntheticKeyBundle
	payload    []byte
}

func newReplayRuleFixture(t *testing.T) ruleFixture {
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
	f := ruleFixture{service: service, delivery: delivery, resolved: resolved, image: image, keys: keys}
	f.assessment = f.rebind(t, resolved)
	f.payload = f.encode(t, delivery, resolved, f.assessment)
	if _, err := decodePrivateReplayOriginal(f.payload, keys, 1); err != nil {
		t.Fatalf("decode replay fixture: %v", err)
	}
	return f
}
func (f ruleFixture) rebind(t *testing.T, resolved resolvedExecution) admissionBindingAssessment {
	t.Helper()
	assessment, err := buildReliableSubmitAdmissionBinding(resolved, f.delivery.family, f.keys.binding)
	if err != nil || assessment.effectReady {
		t.Fatalf("bind replay fixture: %v effectReady=%v", err, assessment.effectReady)
	}
	return assessment
}
func (f ruleFixture) encode(t *testing.T, delivery privateReplayDelivery, resolved resolvedExecution,
	assessment admissionBindingAssessment) []byte {
	t.Helper()
	payload, err := encodePrivateReplayPayload(delivery, resolved, assessment, f.image, f.keys.bindingID, f.keys.envelopeID, 1)
	if err != nil {
		t.Fatalf("encode replay fixture: %v", err)
	}
	return payload
}
func (f ruleFixture) withDelivery(t *testing.T, edit func(*privateReplayDelivery)) []byte {
	t.Helper()
	delivery := f.delivery
	edit(&delivery)
	return f.encode(t, delivery, f.resolved, f.assessment)
}
func (f ruleFixture) withResolved(t *testing.T, edit func(*resolvedExecution)) []byte {
	t.Helper()
	resolved := f.resolved
	edit(&resolved)
	return f.encode(t, f.delivery, resolved, f.rebind(t, resolved))
}
func (f ruleFixture) intentEdited(t *testing.T, edit func(*privateReplayOriginalIntent)) []byte {
	t.Helper()
	return f.withDelivery(t, func(d *privateReplayDelivery) { edit(&d.originalIntent) })
}
func (f ruleFixture) resolvedEdited(t *testing.T, edit func(*resolvedExecution)) []byte {
	t.Helper()
	return f.withResolved(t, edit)
}
func (f ruleFixture) payloadFieldAt(t *testing.T, id int) []byte {
	t.Helper()
	return ruleField(t, f.payload[14:], id)
}
func newReplayRuleMountFixture(t *testing.T) ruleFixture {
	t.Helper()
	f := newReplayRuleFixture(t)
	archiveBytes := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "config", typeflag: tar.TypeDir, mode: 0o755})
	archive, _, err := validateRuntimeMountArchive(archiveBytes, maxRuntimeMountBytes, maxRuntimeMountTotalBytes)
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
	f.assessment = f.rebind(t, f.resolved)
	f.payload = f.encode(t, f.delivery, f.resolved, f.assessment)
	if _, err := decodePrivateReplayOriginal(f.payload, f.keys, 1); err != nil {
		t.Fatalf("decode mount replay fixture: %v", err)
	}
	return f
}
func ruleTLV(fields ...privateReplayField) []byte {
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
func ruleObj(values ...[]byte) []byte {
	fields := make([]privateReplayField, len(values))
	for i, value := range values {
		fields[i] = privateReplayField{id: uint16(i + 1), present: true, value: value}
	}
	return ruleTLV(fields...)
}
func ruleSeq(items ...[]byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(items)))
	for _, item := range items {
		out = binary.BigEndian.AppendUint32(out, uint32(len(item)))
		out = append(out, item...)
	}
	return out
}
func ruleRawMap(entries ...string) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(entries)/2))
	for i := 0; i < len(entries); i += 2 {
		out = binary.BigEndian.AppendUint16(out, uint16(len(entries[i])))
		out = append(out, entries[i]...)
		out = binary.BigEndian.AppendUint32(out, uint32(len(entries[i+1])))
		out = append(out, entries[i+1]...)
	}
	return out
}
func ruleBigMap(entries, keyLen, valueLen int) []byte {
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
func ruleFields(t *testing.T, raw []byte) []privateReplayField {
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
func ruleSetField(t *testing.T, raw []byte, id int, value []byte, present bool) []byte {
	t.Helper()
	fields := ruleFields(t, raw)
	if id < 1 || id > len(fields) {
		t.Fatalf("replay rule replace field %d of %d", id, len(fields))
	}
	fields[id-1] = privateReplayField{id: uint16(id), present: present, value: value}
	return ruleTLV(fields...)
}
func ruleField(t *testing.T, raw []byte, id int) []byte {
	t.Helper()
	fields := ruleFields(t, raw)
	if id < 1 || id > len(fields) || !fields[id-1].present {
		t.Fatalf("replay rule field %d of %d unavailable", id, len(fields))
	}
	return fields[id-1].value
}
func ruleSeqItem(t *testing.T, raw []byte, index int) []byte {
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
func ruleU32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func ruleU64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
func ruleBool(v bool) []byte {
	if v {
		return []byte{1}
	}
	return []byte{0}
}
func ruleRefuse(t *testing.T, name string, err error, want error) {
	t.Helper()
	if err != nil {
		t.Logf("%s: %v", name, err)
	}
	if !errors.Is(err, want) {
		t.Fatalf("%s: got error %v, want %v", name, err, want)
	}
}
func ruleInvalid(t *testing.T, name string, e *privateReplayEncoder, out []byte) {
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
		name   string
		encode func(*privateReplayEncoder) []byte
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
		{"string map total length limit", func(e *privateReplayEncoder) []byte { return e.stringMap(ruleLargeMap(), 128) }},
		{"descriptor state limit", func(e *privateReplayEncoder) []byte { return e.descriptor(bindingMaterialDescriptor{state: 3}) }},
		{"descriptor negative length", func(e *privateReplayEncoder) []byte {
			return e.descriptor(bindingMaterialDescriptor{state: 1, length: -1})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := privateReplayEncoder{}
			ruleInvalid(t, tc.name, &e, tc.encode(&e))
		})
	}
}
func ruleLargeMap() map[string]string {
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
	f := newReplayRuleFixture(t)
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
			mount := ruleSeqItem(t, ruleField(t, raw, 13), 0)
			if tc.present {
				if value := ruleField(t, mount, 3); len(value) != 1 || value[0] != tc.value {
					t.Fatalf("readOnly value %x", value)
				}
			} else if fields := ruleFields(t, mount); fields[2].present {
				t.Fatal("absent mount readOnly was encoded present")
			}
		})
	}
}
func TestReplayFormatEncoderPlanRules(t *testing.T) {
	f := newReplayRuleFixture(t)
	plan := f.resolved.plan
	plan.mounts = []resolvedMountPlan{{artifactDigest: "d", verifiedArtifactDigest: "d", payloadDigest: "d",
		targetPath: "/execution/mounts/m", readOnly: true}}
	e := privateReplayEncoder{}
	raw := e.plan(plan)
	if e.err != nil {
		t.Fatal(e.err)
	}
	mount := ruleSeqItem(t, ruleField(t, raw, 9), 0)
	if value := ruleField(t, mount, 5); len(value) != 1 || value[0] != 1 {
		t.Fatalf("plan mount readOnly value=%x want 01", value)
	}
}
func TestReplayFormatEncoderMaterialRules(t *testing.T) {
	f := newReplayRuleFixture(t)
	material := f.resolved.material
	material.mounts = []validatedMountArchive{{entries: []validatedMountEntry{{
		name: "file", directory: false, mode: 0o644, contents: []byte("hello")}}}}
	e := privateReplayEncoder{}
	raw := e.material(material)
	if e.err != nil {
		t.Fatal(e.err)
	}
	archive := ruleSeqItem(t, ruleField(t, raw, 3), 0)
	entry := ruleSeqItem(t, ruleField(t, archive, 2), 0)
	if value := ruleField(t, entry, 4); string(value) != "hello" {
		t.Fatalf("entry contents=%q", value)
	}
}
func ruleEdit(raw []byte, edit func([]byte)) []byte {
	edit(raw)
	return raw
}
func ruleWithNodes(nodes int, run func(*privateReplayReader) error) func(*privateReplayReader) error {
	return func(r *privateReplayReader) error {
		r.nodes = nodes
		return run(r)
	}
}
func ruleWithElements(n int, run func(*privateReplayReader) error) func(*privateReplayReader) error {
	return func(r *privateReplayReader) error {
		r.elements = n
		return run(r)
	}
}
func ruleTwice(first, second func(*privateReplayReader) error) func(*privateReplayReader) error {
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
			fields := []privateReplayField{{id: 1, present: true, value: ruleU32(11)}}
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
			_, err := r.strings(ruleSeq(item), 1, 4, 1)
			return err
		}
	}
	validObject := ruleObj([]byte{1})
	cases := []struct {
		name string
		run  func(*privateReplayReader) error
	}{
		{"object shorter than count", objectErr([]byte{0}, 1, 1, 1)},
		{"object larger than one MiB", objectErr(ruleTLV(privateReplayField{id: 1, present: true, value: make([]byte, 1<<20-8)}), 1, 1, 1)},
		{"object depth over five", objectErr(validObject, 1, 6, 1)},
		{"container depth over eight", objectErr(validObject, 1, 1, 9)},
		{"object header count mismatch", objectErr(ruleEdit(ruleObj([]byte{1}, []byte{2}),
			func(b []byte) { binary.BigEndian.PutUint16(b, 1) }), 2, 1, 1)},
		{"object node budget exhausted", ruleWithNodes(32768, objectErr(validObject, 1, 1, 1))},
		{"object field header truncated", objectErr([]byte{0, 1, 0, 0, 0, 0, 0, 0}, 1, 1, 1)},
		{"object field order", objectErr(ruleEdit(ruleObj([]byte{1}, []byte{2}),
			func(b []byte) { binary.BigEndian.PutUint16(b[10:12], 3) }), 2, 1, 1)},
		{"object state two", objectErr(ruleEdit(ruleObj([]byte{1}), func(b []byte) { b[4] = 2 }), 1, 1, 1)},
		{"object absent field nonzero length", objectErr(ruleTLV(privateReplayField{id: 1, present: false, value: []byte{1}}), 1, 1, 1)},
		{"object trailing bytes", objectErr(append(ruleObj([]byte{1}), 0), 1, 1, 1)},
		{"object nodes accumulate", ruleWithNodes(32767, ruleTwice(objectErr(validObject, 1, 1, 1), objectErr(validObject, 1, 1, 1)))},
		{"sequence shorter than count", seqErr([]byte{0}, 1, 1)},
		{"sequence larger than one MiB", seqErr(ruleSeq(make([]byte, 1<<20-5)), 1, 1)},
		{"sequence depth over eight", seqErr(ruleSeq([]byte{1}), 1, 9)},
		{"sequence count max", seqErr(ruleSeq([]byte{1}, []byte{2}), 1, 1)},
		{"sequence element budget exhausted", ruleWithElements(8192, seqErr(ruleSeq([]byte{1}), 1, 1))},
		{"sequence elements accumulate", ruleWithElements(8191, ruleTwice(seqErr(ruleSeq([]byte{1}), 1, 1), seqErr(ruleSeq([]byte{1}), 1, 1)))},
		{"sequence item header truncated", seqErr([]byte{0, 1, 0, 0, 0}, 1, 1)},
		{"sequence trailing bytes", seqErr(append(ruleSeq([]byte{1}), 0), 1, 1)},
		{"map shorter than count", mapErr([]byte{0}, 1, 1)},
		{"map larger than one MiB", mapErr(ruleBigMap(16, 1, 65536), 128, 1)},
		{"map depth over eight", mapErr(ruleRawMap("a", "1"), 1, 9)},
		{"map count max", mapErr(ruleRawMap("a", "1", "b", "2"), 1, 1)},
		{"map element budget exhausted", ruleWithElements(8192, mapErr(ruleRawMap("a", "1"), 1, 1))},
		{"map elements accumulate", ruleWithElements(8191, ruleTwice(mapErr(ruleRawMap("a", "1"), 1, 1), mapErr(ruleRawMap("a", "1"), 1, 1)))},
		{"map key header truncated", mapErr([]byte{0, 1, 0}, 1, 1)},
		{"map key max", mapErr(ruleRawMap(strings.Repeat("k", 1025), "v"), 1, 1)},
		{"map key length past end", mapErr([]byte{0, 1, 0, 1}, 1, 1)},
		{"map invalid UTF-8 key", mapErr(ruleRawMap("\xff", "v"), 1, 1)},
		{"map duplicate keys", mapErr(ruleRawMap("a", "1", "a", "2"), 2, 1)},
		{"map unordered keys", mapErr(ruleRawMap("b", "1", "a", "2"), 2, 1)},
		{"map value max", mapErr(ruleRawMap("a", strings.Repeat("v", 65537)), 1, 1)},
		{"map invalid UTF-8 value", mapErr(ruleRawMap("a", "\xff"), 1, 1)},
		{"map trailing bytes", mapErr(append(ruleRawMap("a", "1"), 0), 1, 1)},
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
			ruleRefuse(t, tc.name, tc.run(&r), unavailable)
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
	f := newReplayRuleFixture(t)
	original := f.payloadFieldAt(t, 2)
	set := func(id int, value []byte) []byte { return ruleSetField(t, original, id, value, true) }
	resource := func(cpu, memory uint32) []byte { return ruleObj(ruleU32(cpu), ruleU32(memory)) }
	validMount := func(source, target []byte, readOnly []byte) []byte {
		return ruleTLV(
			privateReplayField{id: 1, present: true, value: ruleObj(source)},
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
			return ruleSetField(t, set(8, []byte("async")), 9, ruleU32(2147483648), true)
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
			return set(11, ruleSeq(items...))
		}},
		{"argv string max", func() []byte { return set(11, ruleSeq([]byte(strings.Repeat("a", 65537)))) }},
		{"env count max", func() []byte { return set(12, ruleRawMap(ruleMapEntries(129)...)) }},
		{"mounts count max", func() []byte {
			mounts := make([][]byte, 9)
			for i := range mounts {
				mounts[i] = validMount([]byte("d"), []byte(mount), nil)
			}
			return set(13, ruleSeq(mounts...))
		}},
		{"mount artifact max", func() []byte {
			return set(13, ruleSeq(validMount([]byte(strings.Repeat("d", 257)), []byte(mount), nil)))
		}},
		{"mount artifact empty", func() []byte { return set(13, ruleSeq(validMount([]byte{}, []byte(mount), nil))) }},
		{"mount target max", func() []byte {
			long := "/execution/mounts/" + strings.Repeat("t", 4097-len("/execution/mounts/"))
			return set(13, ruleSeq(validMount([]byte("d"), []byte(long), nil)))
		}},
		{"mount target not normalized", func() []byte {
			return set(13, ruleSeq(validMount([]byte("d"), []byte(mount+" "), []byte{1})))
		}},
		{"annotations count max", func() []byte { return set(14, ruleRawMap(ruleMapEntries(129)...)) }},
		{"profile presence mismatch", func() []byte {
			return ruleSetField(t, set(14, ruleRawMap(runtimeProfileAnnotationKey, "profile")), 15, nil, false)
		}},
		{"profile value mismatch", func() []byte {
			raw := set(14, ruleRawMap(runtimeProfileAnnotationKey, "annotation"))
			return ruleSetField(t, raw, 15, []byte("profile"), true)
		}},
	}
	for _, tc := range refuse {
		t.Run(tc.name, func(t *testing.T) {
			reader := privateReplayReader{}
			_, err := reader.original(tc.mutate())
			ruleRefuse(t, tc.name, err, errPrivateReplayUnavailable)
		})
	}
	t.Run("mount readOnly presence is retained", func(t *testing.T) {
		object := set(13, ruleSeq(validMount([]byte("d"), []byte(mount), []byte{1})))
		reader := privateReplayReader{}
		intent, err := reader.original(object)
		if err != nil || !intent.mounts.present || len(intent.mounts.value) != 1 ||
			!intent.mounts.value[0].readOnly.present || !intent.mounts.value[0].readOnly.value {
			t.Fatalf("mount readOnly presence=%+v err=%v", intent.mounts, err)
		}
	})
}
func TestReplayHydrationScopedPayloadRules(t *testing.T) {
	f := newReplayRuleFixture(t)
	fields := make([]privateReplayField, 10)
	for i := range fields {
		fields[i] = privateReplayField{id: uint16(i + 1), present: true}
	}
	fields[0].value = make([]byte, 1<<20-13-72)
	body := ruleTLV(fields...)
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
		{"payload magic", ruleEdit(append([]byte(nil), f.payload...), func(b []byte) { b[0] = 'X' })},
		{"payload header scope", ruleEdit(append([]byte(nil), f.payload...),
			func(b []byte) { binary.BigEndian.PutUint16(b[8:10], 2) })},
		{"payload header length", ruleEdit(append([]byte(nil), f.payload...),
			func(b []byte) { binary.BigEndian.PutUint32(b[10:14], uint32(len(b)-15)) })},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := privateReplayReader{}
			_, err := reader.scopedPayload(tc.raw, 1)
			ruleRefuse(t, tc.name, err, errPrivateReplayUnavailable)
		})
	}
}
func rulePlanAuthority(overrides map[int][]byte) []byte {
	values := [][]byte{
		[]byte("profile"), ruleBool(false), []byte("cli"), []byte("source"),
		[]byte("secret-path"), []byte("secret-field"), []byte("vault_identity_jwt"), []byte("address"),
		[]byte("auth-mount"), []byte("auth-role"), []byte("audience"), []byte("zone-digest"),
		ruleBool(false), ruleBool(false),
	}
	for id, value := range overrides {
		values[id-1] = value
	}
	return ruleObj(values...)
}
func rulePlanJob(overrides map[int][]byte) []byte {
	values := [][]byte{
		[]byte("batch"), []byte("group"), ruleU32(1), []byte("task"),
		[]byte("docker"), []byte("user"), ruleBool(false), ruleSeq(),
		ruleU32(0), []byte("fail"), ruleU64(0), ruleU64(0),
		ruleU32(0), ruleBool(false), ruleU64(0), []byte("constant"),
		ruleU64(0),
	}
	for id, value := range overrides {
		values[id-1] = value
	}
	return ruleObj(values...)
}
func ruleMapEntries(count int) []string {
	entries := make([]string, 0, count*2)
	for n := 0; n < count; n++ {
		key := string(rune('a'+n/26)) + string(rune('a'+n%26))
		entries = append(entries, key, "v")
	}
	return entries
}
func TestReplayHydrationPlanRules(t *testing.T) {
	f := newReplayRuleFixture(t)
	plan := f.payloadFieldAt(t, 3)
	replace := func(id int, value []byte) []byte { return ruleSetField(t, plan, id, value, true) }
	refuse := []struct {
		name string
		raw  []byte
	}{
		{"plan mode value", replace(2, ruleObj([]byte("sync"), ruleU32(0)))},
		{"plan cpu zero", replace(3, ruleObj(ruleU32(0), ruleU32(1)))},
		{"plan memory zero", replace(3, ruleObj(ruleU32(1), ruleU32(0)))},
		{"plan mount object count", replace(9, ruleSeq(ruleObj([]byte("a"), []byte("b"), []byte("c"), []byte("d"), ruleBool(true), []byte("x"))))},
		{"job group count zero", replace(14, rulePlanJob(map[int][]byte{3: ruleU32(0)}))},
		{"job security options count", replace(14, rulePlanJob(map[int][]byte{
			8: ruleSeq(makeItems(33)...)}))},
	}
	for _, tc := range refuse {
		t.Run(tc.name, func(t *testing.T) {
			reader := privateReplayReader{}
			_, err := reader.plan(tc.raw)
			ruleRefuse(t, tc.name, err, errPrivateReplayUnavailable)
		})
	}
}
func makeItems(count int) [][]byte {
	items := make([][]byte, count)
	for i := range items {
		items[i] = []byte("a")
	}
	return items
}
func ruleEntry(name string, directory bool, mode uint32, contents []byte, presentContents bool) []byte {
	fields := []privateReplayField{
		{id: 1, present: true, value: []byte(name)},
		{id: 2, present: true, value: ruleBool(directory)},
		{id: 3, present: true, value: ruleU32(mode)},
		{id: 4, present: presentContents, value: contents},
	}
	return ruleTLV(fields...)
}
func ruleArchive(compressed, entries []byte) []byte {
	return ruleObj(compressed, entries)
}
func TestReplayHydrationMaterialRules(t *testing.T) {
	f := newReplayRuleFixture(t)
	material := f.payloadFieldAt(t, 4)
	replace := func(id int, value []byte, present bool) []byte {
		return ruleSetField(t, material, id, value, present)
	}
	empty := ruleSeq()
	refuse := []struct {
		name string
		raw  []byte
	}{
		{"material archive count", replace(3, ruleSeq(ruleObj([]byte{}, empty, []byte("x"))), true)},
		{"material archive compressed absent", replace(3, ruleSeq(ruleTLV(
			privateReplayField{id: 1, present: false},
			privateReplayField{id: 2, present: true, value: empty})), true)},
		{"material entry count", replace(3, ruleSeq(ruleArchive([]byte{}, ruleSeq(ruleObj(
			[]byte("e"), ruleBool(false), ruleU32(0o644), []byte("x"), []byte("y"))))), true)},
		{"material directory contents", replace(3, ruleSeq(ruleArchive([]byte{}, ruleSeq(ruleEntry("dir", true, 0o755, []byte("x"), true)))), true)},
		{"material file contents absent", replace(3, ruleSeq(ruleArchive([]byte{}, ruleSeq(ruleEntry("file", false, 0o644, nil, false)))), true)},
	}
	for _, tc := range refuse {
		t.Run(tc.name, func(t *testing.T) {
			reader := privateReplayReader{}
			_, err := reader.material(tc.raw)
			ruleRefuse(t, tc.name, err, errPrivateReplayUnavailable)
		})
	}
}
func TestReplayHydrationPlacementImageIdentityRules(t *testing.T) {
	f := newReplayRuleFixture(t)
	placement := f.payloadFieldAt(t, 7)
	image := f.payloadFieldAt(t, 6)
	identity := f.payloadFieldAt(t, 1)
	refuse := []struct {
		name string
		run  func() error
	}{
		{"placement staging max", func() error {
			raw := ruleSetField(t, placement, 1, []byte(strings.Repeat("s", 4097)), true)
			_, _, err := (&privateReplayReader{}).placement(raw)
			return err
		}},
		{"image ref mismatch", func() error {
			raw := ruleSetField(t, image, 1, []byte("other-image"), true)
			_, err := (&privateReplayReader{}).image(raw, f.resolved.plan, f.resolved.host)
			return err
		}},
		{"image kind zero", func() error {
			raw := ruleSetField(t, image, 4, []byte{0}, true)
			_, err := (&privateReplayReader{}).image(raw, f.resolved.plan, f.resolved.host)
			return err
		}},
		{"image topology mismatch", func() error {
			raw := ruleSetField(t, image, 5, []byte(f.resolved.host.datacenter+"-other"), true)
			_, err := (&privateReplayReader{}).image(raw, f.resolved.plan, f.resolved.host)
			return err
		}},
		{"identity caller length", func() error {
			raw := ruleSetField(t, identity, 1, make([]byte, 33), true)
			_, err := (&privateReplayReader{}).identity(raw)
			return err
		}},
		{"identity submit length", func() error {
			raw := ruleSetField(t, identity, 2, make([]byte, 33), true)
			_, err := (&privateReplayReader{}).identity(raw)
			return err
		}},
	}
	for _, tc := range refuse {
		t.Run(tc.name, func(t *testing.T) {
			ruleRefuse(t, tc.name, tc.run(), errPrivateReplayUnavailable)
		})
	}
}
func TestReplayHydrationDecodeConsistencyRules(t *testing.T) {
	rep := strings.Repeat
	digest := "sha256:" + rep("0", 64)
	refuse := []struct {
		name  string
		mount bool
		build func(*testing.T, *ruleFixture) []byte
	}{
		{"plan request schema version", false, func(t *testing.T, f *ruleFixture) []byte {
			return f.resolvedEdited(t, func(r *resolvedExecution) { r.plan.requestSchemaVersion = "v2" })
		}},
		{"plan invocation schema version", false, func(t *testing.T, f *ruleFixture) []byte {
			return f.resolvedEdited(t, func(r *resolvedExecution) { r.plan.invocationSchemaVersion = "v2" })
		}},
		{"intent and plan artifact digest", false, func(t *testing.T, f *ruleFixture) []byte {
			return f.intentEdited(t, func(i *privateReplayOriginalIntent) { i.artifactDigest = digest })
		}},
		{"intent and plan derivation digest", false, func(t *testing.T, f *ruleFixture) []byte {
			return f.intentEdited(t, func(i *privateReplayOriginalIntent) { i.derivationDigest = digest })
		}},
		{"intent and plan output id", false, func(t *testing.T, f *ruleFixture) []byte {
			return f.intentEdited(t, func(i *privateReplayOriginalIntent) { i.outputID = "other-output" })
		}},
		{"intent and plan timeout", false, func(t *testing.T, f *ruleFixture) []byte {
			return f.intentEdited(t, func(i *privateReplayOriginalIntent) {
				i.timeout = replayPresence[uint32]{true, uint32(f.resolved.plan.timeoutSeconds + 1)}
			})
		}},
		{"intent and plan resources", false, func(t *testing.T, f *ruleFixture) []byte {
			return f.intentEdited(t, func(i *privateReplayOriginalIntent) {
				res := f.resolved.plan.resources
				i.resources = replayPresence[ExecutionResources]{true, ExecutionResources{CPU: res.cpu + 1, MemoryMB: res.memoryMB}}
			})
		}},
		{"intent and plan profile", false, func(t *testing.T, f *ruleFixture) []byte {
			return f.intentEdited(t, func(i *privateReplayOriginalIntent) {
				other := f.resolved.plan.runtimeProfile.name + "-other"
				i.annotations = replayPresence[map[string]string]{true, map[string]string{runtimeProfileAnnotationKey: other}}
				i.profile = replayPresence[string]{true, other}
			})
		}},
		{"plan runtime argument suffix", false, func(t *testing.T, f *ruleFixture) []byte {
			return f.resolvedEdited(t, func(r *resolvedExecution) {
				args := append([]string(nil), r.plan.runtimeCommand.arguments...)
				r.plan.runtimeCommand.arguments = append(args, "extra-argument")
			})
		}},
		{"intent and plan mount count", true, func(t *testing.T, f *ruleFixture) []byte {
			return f.intentEdited(t, func(i *privateReplayOriginalIntent) {
				i.mounts = replayPresence[[]privateReplayOriginalMount]{}
			})
		}},
		{"intent mount readOnly", true, func(t *testing.T, f *ruleFixture) []byte {
			return f.intentEdited(t, func(i *privateReplayOriginalIntent) {
				i.mounts.value[0].readOnly = replayPresence[bool]{true, false}
			})
		}},
		{"intent and plan mount digest", true, func(t *testing.T, f *ruleFixture) []byte {
			return f.intentEdited(t, func(i *privateReplayOriginalIntent) {
				i.mounts.value[0].artifactDigest = "sha256:" + rep("1", 64)
			})
		}},
		{"intent and plan mount target", true, func(t *testing.T, f *ruleFixture) []byte {
			return f.intentEdited(t, func(i *privateReplayOriginalIntent) {
				i.mounts.value[0].targetPath = "/execution/mounts/other"
			})
		}},
	}
	for _, tc := range refuse {
		t.Run(tc.name, func(t *testing.T) {
			var f ruleFixture
			if tc.mount {
				f = newReplayRuleMountFixture(t)
			} else {
				f = newReplayRuleFixture(t)
			}
			_, err := decodePrivateReplayOriginal(tc.build(t, &f), f.keys, 1)
			ruleRefuse(t, tc.name, err, errPrivateReplayUnavailable)
		})
	}
	t.Run("re-encode equality", func(t *testing.T) {
		f := newReplayRuleFixture(t)
		prov := ruleSetField(t, f.payloadFieldAt(t, 8), 1, []byte("wrong-provenance-variant"), true)
		body := ruleSetField(t, f.payload[14:], 8, prov, true)
		raw := binary.BigEndian.AppendUint16(nil, 1)
		raw = append([]byte("ESRSPAY1"), raw...)
		raw = binary.BigEndian.AppendUint32(raw, uint32(len(body)))
		raw = append(raw, body...)
		_, err := decodePrivateReplayOriginal(raw, f.keys, 1)
		ruleRefuse(t, "re-encode equality", err, errPrivateReplayUnavailable)
	})
	t.Run("verified claim meta match", func(t *testing.T) {
		f := newReplayRuleFixture(t)
		_, err := verifyPrivateReplayOriginal(reliablesubmit.AuthenticatedClaimMeta{}, f.payload, f.keys)
		ruleRefuse(t, "verified claim meta match", err, errPrivateReplayUnavailable)
	})
}
