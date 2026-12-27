package reliablesubmit

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

func readPublicReplayLiteral(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	value, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestReplayCustodyFormatV1LiteralGolden(t *testing.T) {
	got, err := encodeReplayField(replayField{id: 1, state: 1, value: []byte("abc")})
	if err != nil {
		t.Fatalf("encode field: %v", err)
	}
	want := []byte{0, 1, 1, 0, 0, 0, 3, 'a', 'b', 'c'}
	if !bytes.Equal(got, want) {
		t.Fatalf("field bytes = %x, want %x", got, want)
	}
	absent, err := encodeReplayField(replayField{id: 2, state: 0})
	if err != nil {
		t.Fatalf("encode absent: %v", err)
	}
	if !bytes.Equal(absent, []byte{0, 2, 0, 0, 0, 0, 0}) {
		t.Fatalf("absent bytes = %x", absent)
	}
	if _, err := encodeReplayField(replayField{id: 2, state: 0, value: []byte{1}}); err == nil {
		t.Fatal("absent field accepted a value")
	}
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 17)
	payload := fixtureReplayPayload(t, record, keys)
	if literal := readPublicReplayLiteral(t, "replay_payload_v1.hex"); !bytes.Equal(payload, literal) {
		t.Fatal("full payload differs from independently calculated literal")
	}
	if _, err := parsePrivateReplayPayload(payload); err != nil {
		t.Fatal("literal payload framing failed")
	}
}

func TestReplayCustodyNestedFormatLiteralGolden(t *testing.T) {
	caller := bytes.Repeat([]byte{0x11}, 32)
	key := bytes.Repeat([]byte{0x22}, 32)
	identity, err := encodeReplayObject([]replayField{
		{id: 1, state: 1, value: caller},
		{id: 2, state: 1, value: key},
	})
	if err != nil {
		t.Fatalf("identity object: %v", err)
	}
	if len(identity) != 80 || !bytes.Equal(identity[:9], []byte{0, 2, 0, 1, 1, 0, 0, 0, 32}) {
		t.Fatalf("identity grammar mismatch: len=%d prefix=%x", len(identity), identity[:9])
	}
	if !bytes.Equal(identity[9:41], caller) || !bytes.Equal(identity[48:80], key) {
		t.Fatal("identity byte leaves mismatch")
	}
	if _, err := encodeReplayObject([]replayField{
		{id: 2, state: 1, value: key},
		{id: 1, state: 1, value: caller},
	}); err == nil {
		t.Fatal("out-of-order IDs accepted")
	}
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 17)
	payload := readPublicReplayLiteral(t, "replay_payload_v1.hex")
	frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, payload)
	if err != nil {
		t.Fatal(err)
	}
	var objectID [32]byte
	for i := range objectID {
		objectID[i] = 0x33
	}
	header, err := encodePrivateReplayHeader(record.claim, record.plan, keys, objectID, frozen.intentMAC, frozen.contextMAC, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	if literal := readPublicReplayLiteral(t, "replay_header_v1.hex"); !bytes.Equal(header, literal) {
		t.Fatal("full header differs from independently calculated literal")
	}
	aad := append([]byte("ESRSAAD1"), header...)
	if literal := readPublicReplayLiteral(t, "replay_aad_v1.hex"); !bytes.Equal(aad, literal) {
		t.Fatal("full AAD differs from independently calculated literal")
	}
}

// Every material a stored original describes is present (1) or, for a folder's
// content, inapplicable (2). No material is optional, so 0, once "absent", is
// refused like any other value.
func TestReplayMaterialDescriptorStates(t *testing.T) {
	for state := range 256 {
		descriptor := make([]byte, 41)
		descriptor[0] = byte(state)
		err := (&replayStructure{}).scalar(replayField{id: 1, state: 1, value: descriptor}, 'd', 41, false)
		if accepted := state == 1 || state == 2; (err == nil) != accepted {
			t.Errorf("descriptor state %d: error %v", state, err)
		}
	}
	for _, at := range []int{1, 8, 9, 40} {
		descriptor := make([]byte, 41)
		descriptor[0], descriptor[at] = 2, 1
		if err := (&replayStructure{}).scalar(replayField{id: 1, state: 1, value: descriptor}, 'd', 41, false); err == nil {
			t.Errorf("an inapplicable descriptor with a length or digest (byte %d) is accepted", at)
		}
	}
}

// The command of a run is 13 arguments of ES's own and at most 100 of the
// caller's.
func TestReplayPlanLimitsTheCommandsArguments(t *testing.T) {
	_, record, keys, _, _ := a1ReadCustodyFixture(t)
	fields := progressVectorFields(t, fixtureReplayPayload(t, record, keys)[14:])
	for count, accepted := range map[int]bool{0: true, 113: true, 114: false} {
		plan := progressVectorFields(t, fields[2])
		arguments := binary.BigEndian.AppendUint16(nil, uint16(count))
		for range count {
			arguments = append(arguments, 0, 0, 0, 1, 'a')
		}
		plan[6] = progressVectorObject([]byte("/bin/true"), arguments)
		err := (&replayStructure{}).plan(replayField{id: 3, state: 1, value: progressVectorObject(plan...)})
		if (err == nil) != accepted {
			t.Errorf("%d arguments: error %v", count, err)
		}
	}
}

func TestReplayCustodyMountAuthorityFraming(t *testing.T) {
	mount, err := encodeReplayObject([]replayField{
		{id: 1, state: 1, value: []byte("a")},
		{id: 2, state: 1, value: []byte("b")},
		{id: 3, state: 1, value: []byte("c")},
		{id: 4, state: 1, value: []byte("/m")},
		{id: 5, state: 1, value: []byte{1}},
	})
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	if len(mount) != 43 {
		t.Fatalf("mount len = %d, want 43", len(mount))
	}
	sequence := make([]byte, 6+len(mount))
	binary.BigEndian.PutUint16(sequence[:2], 1)
	binary.BigEndian.PutUint32(sequence[2:6], uint32(len(mount)))
	copy(sequence[6:], mount)
	outer, err := encodeReplayField(replayField{id: 9, state: 1, value: sequence})
	if err != nil {
		t.Fatalf("mount field: %v", err)
	}
	if len(sequence) != 49 || len(outer) != 56 ||
		!bytes.Equal(outer[:7], []byte{0, 9, 1, 0, 0, 0, 49}) {
		t.Fatalf("mount framing len=%d field=%x", len(outer), outer[:7])
	}
	authority, err := encodeReplayObject([]replayField{{id: 1, state: 1, value: []byte("p")}})
	if err != nil {
		t.Fatalf("authority: %v", err)
	}
	if !bytes.Equal(authority, []byte{0, 1, 0, 1, 1, 0, 0, 0, 1, 'p'}) {
		t.Fatalf("authority framing %x", authority)
	}
}

func replayFormatObject(fields ...[]byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(fields)))
	for _, field := range fields {
		out = append(out, field...)
	}
	return out
}
func replayFormatField(id uint16, state byte, value []byte) []byte {
	out := append(binary.BigEndian.AppendUint16(nil, id), state)
	out = binary.BigEndian.AppendUint32(out, uint32(len(value)))
	return append(out, value...)
}
func replayFormatDecode(t *testing.T, raw []byte, count int) []replayField {
	t.Helper()
	fields, err := parseReplayObject(raw, count, &replayDecodeBudget{}, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	return fields
}
func replayFormatEncode(t *testing.T, fields []replayField) []byte {
	t.Helper()
	raw, err := encodeReplayObject(fields)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func replayRequireErr(t *testing.T, err error, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}
func replayRequireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("error = %v", err)
	}
}
func TestReplayCustodyFormatEncodeAndBudgetRules(t *testing.T) {
	leaves := &replayDecodeBudget{}
	replayRequireOK(t, leaves.addLeaf(replayPayloadLimit))
	replayRequireOK(t, (&replayDecodeBudget{}).addLeaf(0))
	if leaves.addLeaf(1) == nil || (&replayDecodeBudget{}).addLeaf(replayPayloadLimit+1) == nil {
		t.Fatal("leaf limit accepted")
	}
	elements := &replayDecodeBudget{}
	replayRequireOK(t, elements.addElements(replayElementLimit))
	if elements.addElements(1) == nil || (&replayDecodeBudget{}).addElements(replayElementLimit+1) == nil {
		t.Fatal("element limit accepted")
	}
	for _, f := range []replayField{{id: 0, state: 1}, {id: 1, state: 2, value: []byte{1}}, {id: 1, state: 0, value: []byte{1}}, {id: 1, state: 1, value: make([]byte, replayPayloadLimit+1)}} {
		_, err := encodeReplayField(f)
		replayRequireErr(t, err, errReplayFormat)
	}
	_, err := encodeReplayField(replayField{id: 1, state: 1, value: make([]byte, replayPayloadLimit)})
	replayRequireOK(t, err)
	tooMany := make([]replayField, 65536)
	for i := range tooMany {
		tooMany[i] = replayField{id: uint16(i + 1), state: 1}
	}
	for _, fields := range [][]replayField{{{id: 0, state: 1}}, {{id: 1, state: 1}, {id: 1, state: 1}}, {{id: 1, state: 2, value: []byte{1}}}, {{id: 1, state: 0, value: []byte{1}}}, {{id: 1, state: 1, value: make([]byte, replayPayloadLimit-8)}}, tooMany} {
		_, err := encodeReplayObject(fields)
		replayRequireErr(t, err, errReplayFormat)
	}
	gotObject, err := encodeReplayObject([]replayField{{id: 1, state: 1, value: make([]byte, replayPayloadLimit-9)}})
	replayRequireOK(t, err)
	if len(gotObject) != replayPayloadLimit {
		t.Fatalf("exact object len = %d", len(gotObject))
	}
}
func TestReplayCustodyObjectParseRules(t *testing.T) {
	valid := replayFormatObject(replayFormatField(1, 1, []byte{1}))
	fields, err := parseReplayObject(valid, 1, &replayDecodeBudget{}, 1, 1)
	if err != nil || len(fields) != 1 {
		t.Fatalf("valid object: %v", err)
	}
	for _, err := range []error{
		func() error { _, e := parseReplayObject(valid, 1, nil, 1, 1); return e }(),
		func() error { _, e := parseReplayObject([]byte{0}, 0, &replayDecodeBudget{}, 1, 1); return e }(),
		func() error {
			_, e := parseReplayObject(replayFormatObject(replayFormatField(1, 1, make([]byte, replayPayloadLimit-8))), 1, &replayDecodeBudget{}, 1, 1)
			return e
		}(),
	} {
		replayRequireErr(t, err, errReplayFormat)
	}
	for _, tc := range []struct {
		o, c    int
		wantErr bool
	}{{5, 8, false}, {6, 8, true}, {5, 9, true}} {
		_, err = parseReplayObject(valid, 1, &replayDecodeBudget{}, tc.o, tc.c)
		if (err != nil) != tc.wantErr {
			t.Fatalf("depth %d/%d error = %v", tc.o, tc.c, err)
		}
	}
	pair := replayFormatObject(replayFormatField(1, 1, nil), replayFormatField(2, 1, nil))
	_, err = parseReplayObject(pair, 2, &replayDecodeBudget{nodes: replayNodeLimit - 2}, 1, 1)
	replayRequireOK(t, err)
	_, err = parseReplayObject(pair, 1, &replayDecodeBudget{}, 1, 1)
	replayRequireErr(t, err, errReplayFormat)
	for _, tc := range []struct {
		raw   []byte
		count int
	}{
		{[]byte{0, 1, 0, 1, 1, 0, 0, 0}, 1}, {[]byte{0, 1, 0, 1, 1, 0, 0, 0, 1}, 1}, {replayFormatObject(replayFormatField(1, 0, nil), replayFormatField(1, 0, nil)), 2},
		{replayFormatObject(replayFormatField(1, 2, nil)), 1}, {replayFormatObject(replayFormatField(1, 0, []byte{'x'})), 1}, {append(append([]byte(nil), valid...), 0), 1},
	} {
		_, err = parseReplayObject(tc.raw, tc.count, &replayDecodeBudget{}, 1, 1)
		replayRequireErr(t, err, errReplayFormat)
	}
	budget := replayDecodeBudget{nodes: replayNodeLimit - 3}
	_, err = parseReplayObject(pair, 2, &budget, 1, 1)
	replayRequireOK(t, err)
	_, err = parseReplayObject(pair, 2, &budget, 1, 1)
	replayRequireErr(t, err, errReplayFormat)
}
func TestReplayCustodyHeaderEncodingAndParseRules(t *testing.T) {
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 17)
	payload := fixtureReplayPayload(t, record, keys)
	frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, payload)
	if err != nil {
		t.Fatal(err)
	}
	var objectID [32]byte
	header, err := encodePrivateReplayHeader(record.claim, record.plan, keys, objectID, frozen.intentMAC, frozen.contextMAC, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	fields, got, err := parsePrivateReplayHeader(header)
	if err != nil || len(fields) != 14 || !bytes.Equal(got, header) {
		t.Fatalf("valid header: %d %v", len(fields), err)
	}
	mutate := func(change func([]byte)) []byte { out := append([]byte(nil), header...); change(out); return out }
	for _, file := range [][]byte{mutate(func(b []byte) { b[0] = 'X' }), mutate(func(b []byte) { b[9] = 2 }), mutate(func(b []byte) { binary.BigEndian.PutUint32(b[10:14], uint32(len(b)+1)) }), append(append([]byte(nil), header...), make([]byte, 2<<20+1-len(header))...)} {
		_, _, err = parsePrivateReplayHeader(file)
		replayRequireErr(t, err, errReplayFormat)
	}
	headerFields := make([][]byte, 14)
	for i := range headerFields {
		headerFields[i] = replayFormatField(uint16(i+1), 1, nil)
	}
	headerFields[0] = replayFormatField(1, 1, make([]byte, 3983))
	badHeader := func(body []byte) []byte {
		out := binary.BigEndian.AppendUint16([]byte("ESRSENV1"), 1)
		out = binary.BigEndian.AppendUint32(out, uint32(14+len(body)))
		return append(out, body...)
	}
	_, _, err = parsePrivateReplayHeader(badHeader(replayFormatObject(headerFields...)))
	replayRequireErr(t, err, errReplayFormat)
	headerFields[0] = replayFormatField(1, 0, nil)
	_, _, err = parsePrivateReplayHeader(badHeader(replayFormatObject(headerFields...)))
	replayRequireErr(t, err, errReplayFormat)
	longKeys := keys
	longKeys.bindingID = strings.Repeat("b", len(keys.bindingID)+4097-len(header))
	_, err = encodePrivateReplayHeader(record.claim, record.plan, longKeys, objectID, frozen.intentMAC, frozen.contextMAC, len(payload))
	replayRequireErr(t, err, errReplayFormat)
}

func TestReplayCustodyPayloadFramingAndAssociationRules(t *testing.T) {
	for _, scope := range []int64{-1, 0, 4} {
		if _, ok := replayFormatForScope(scope); ok {
			t.Fatalf("unknown scope %d accepted", scope)
		}
	}
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 18)
	payload := fixtureReplayPayload(t, record, keys)
	badScope, badLength := append([]byte(nil), payload...), append([]byte(nil), payload...)
	badScope[9] = 2
	binary.BigEndian.PutUint32(badLength[10:14], uint32(len(badLength)-15))
	for _, raw := range [][]byte{badScope, badLength} {
		_, err := parsePrivateReplayPayload(raw)
		replayRequireErr(t, err, errReplayFormat)
	}
	top, err := syntheticReplayFormat.parsePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	replayRequireOK(t, syntheticReplayFormat.checkPayloadAssociations(top, record.claim, record.plan, keys))
	nested := func(index, count int, change func([]replayField)) []replayField {
		out := append([]replayField(nil), top...)
		inner := replayFormatDecode(t, out[index].value, count)
		change(inner)
		out[index].value = replayFormatEncode(t, inner)
		return out
	}
	cases := map[string][]replayField{}
	set := func(name string, fields []replayField) { cases[name] = fields }
	set("caller", nested(0, 2, func(a []replayField) { a[0].value = bytes.Repeat([]byte{0x44}, 32) }))
	set("submit", nested(0, 2, func(a []replayField) { a[1].value = bytes.Repeat([]byte{0x44}, 32) }))
	set("binding_prefix", nested(4, 4, func(a []replayField) { bad := append([]byte(nil), a[0].value...); bad[1] ^= 1; a[0].value = bad }))
	set("binding", nested(4, 4, func(a []replayField) {
		bad := append([]byte(nil), a[0].value...)
		bad[len(bad)-1] ^= 1
		a[0].value = bad
	}))
	set("resolved", nested(4, 4, func(a []replayField) { a[1].value = []byte{0, 0} }))
	set("inapplicable", nested(4, 4, func(a []replayField) { a[2].value = []byte{0, 1} }))
	set("key_1", nested(8, 6, func(k []replayField) { k[0].value = []byte{0, 2} }))
	set("key_4", nested(8, 6, func(k []replayField) { k[3].value = []byte{0, 2} }))
	set("key_6", nested(8, 6, func(k []replayField) { k[5].value = []byte{0, 2} }))
	set("binding_id", nested(8, 6, func(k []replayField) { k[1].value = []byte("Other-Binding") }))
	scope := append([]replayField(nil), top...)
	scope[9].value = []byte{2}
	set("scope_field", scope)
	set("short_binding", nested(4, 4, func(a []replayField) { a[0].value = []byte{0} }))
	set("extra_field", append(append([]replayField(nil), top...), replayField{id: 11, state: 1, value: []byte{0}}))
	for name, fields := range cases {
		if err := syntheticReplayFormat.checkPayloadAssociations(fields, record.claim, record.plan, keys); !errors.Is(err, errReplayFormat) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
}

func TestReplayCustodySequenceParseRules(t *testing.T) {
	noop := func([]byte) error { return nil }
	empty := []byte{0, 0}
	oneZero := append(binary.BigEndian.AppendUint16(nil, 1), 0, 0, 0, 0)
	twoZero := append(binary.BigEndian.AppendUint16(nil, 2), 0, 0, 0, 0, 0, 0, 0, 0)
	replayRequireOK(t, parseReplaySequence(empty, 0, &replayDecodeBudget{}, 8, noop))
	for _, tc := range []struct {
		raw    []byte
		max    int
		depth  int
		budget *replayDecodeBudget
		visit  func([]byte) error
	}{
		{empty, 0, 8, nil, noop}, {empty, 0, 1, &replayDecodeBudget{}, nil}, {[]byte{0}, 0, 1, &replayDecodeBudget{}, noop}, {empty, 0, 9, &replayDecodeBudget{}, noop}, {oneZero, 0, 1, &replayDecodeBudget{}, noop},
		{twoZero, 1, 1, &replayDecodeBudget{}, noop}, {oneZero, 1, 1, &replayDecodeBudget{elements: replayElementLimit}, noop}, {append(binary.BigEndian.AppendUint16(nil, 1), 0, 0, 0, 0, 0x01), 1, 1, &replayDecodeBudget{}, noop},
		{[]byte{0, 1, 0, 0, 0}, 8, 1, &replayDecodeBudget{}, noop}, {[]byte{0, 1, 0, 0, 0, 1}, 8, 1, &replayDecodeBudget{}, noop}, {[]byte{0, 0, 0}, 8, 1, &replayDecodeBudget{}, noop},
	} {
		replayRequireErr(t, parseReplaySequence(tc.raw, tc.max, tc.budget, tc.depth, tc.visit), errReplayFormat)
	}
	oversizeElement := uint32(replayPayloadLimit - 5)
	oversize := binary.BigEndian.AppendUint16(nil, 1)
	oversize = binary.BigEndian.AppendUint32(oversize, oversizeElement)
	oversize = append(oversize, make([]byte, oversizeElement)...)
	replayRequireErr(t, parseReplaySequence(oversize, 8, &replayDecodeBudget{}, 1, noop), errReplayFormat)
	for _, tc := range []struct {
		raw []byte
		max int
	}{{oneZero, 1}, {twoZero, 2}, {append(binary.BigEndian.AppendUint16(nil, 1), 0, 0, 0, 3, 'a', 'b', 'c'), 1}} {
		replayRequireOK(t, parseReplaySequence(tc.raw, tc.max, &replayDecodeBudget{}, 1, noop))
	}
}

func TestReplayCustodyBinaryCustodyEncoders(t *testing.T) {
	record, _ := syntheticReplayRecordFixture(t)
	identity, err := EncodePrivateReplayIdentity(record.claim)
	replayRequireOK(t, err)
	fields, err := parseReplayObject(identity, 2, &replayDecodeBudget{}, 1, 1)
	if err != nil || !bytes.Equal(fields[0].value, record.claim.caller.ref.value) || !bytes.Equal(fields[1].value, record.claim.submitKey.ref.value) {
		t.Fatalf("identity encoder: %v", err)
	}
	shortCaller, _ := NewCallerRef(bytes.Repeat([]byte{1}, 31))
	shortKey, _ := NewSubmitKeyRef(bytes.Repeat([]byte{2}, 31))
	shortClaim, _ := NewClaimID(shortCaller, shortKey)
	for _, claim := range []ClaimID{{}, shortClaim} {
		_, err = EncodePrivateReplayIdentity(claim)
		replayRequireErr(t, err, errReplayFormat)
	}
	material := replayFormatObject(replayFormatField(1, 1, nil), replayFormatField(2, 1, nil), replayFormatField(3, 1, nil))
	assessment, err := EncodePrivateReplayAssessment(record.plan, material)
	replayRequireOK(t, err)
	parts, err := parseReplayObject(assessment, 4, &replayDecodeBudget{}, 1, 1)
	replayRequireOK(t, err)
	resolved, inapplicable, err := sqliteWitnessMasks(record.plan.Witness())
	replayRequireOK(t, err)
	binding := parts[0].value
	if len(binding) != 2+len(record.plan.binding.ref.value) || int(binary.BigEndian.Uint16(binding[:2])) != len(record.plan.binding.ref.value) || !bytes.Equal(binding[2:], record.plan.binding.ref.value) || int64(binary.BigEndian.Uint16(parts[1].value)) != resolved || int64(binary.BigEndian.Uint16(parts[2].value)) != inapplicable || !bytes.Equal(parts[3].value, material) {
		t.Fatal("assessment encoder associations differ")
	}
	_, err = EncodePrivateReplayAssessment(BoundPlan{}, material)
	replayRequireErr(t, err, errReplayFormat)
	for _, raw := range [][]byte{replayFormatObject(replayFormatField(1, 1, nil), replayFormatField(2, 1, nil), replayFormatField(3, 1, nil), replayFormatField(4, 1, nil)), {0}} {
		_, err = EncodePrivateReplayAssessment(record.plan, raw)
		replayRequireErr(t, err, errReplayFormat)
	}
}

func TestReplayCustodyFreezeRules(t *testing.T) {
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 81)
	payload := fixtureReplayPayload(t, record, keys)
	_, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, payload)
	replayRequireOK(t, err)
	badKeys := keys
	badKeys.valid = false
	_, err = freezeReplayOriginal(syntheticReplayFormat, record.claim, record.plan, badKeys, payload)
	replayRequireErr(t, err, errReplayFormat)
}

func TestReplayCustodyFixedLengthAndTruncatedMapRefusals(t *testing.T) {
	fields := []replayField{{id: 1, state: 1, value: []byte{1}}}
	_, err := replayRequirePresent(fields, 1, 2)
	t.Logf("fixed length refusal: %v", err)
	replayRequireErr(t, err, errReplayFormat)
	truncatedKey := []byte{0, 1, 0}
	err = (&replayStructure{}).stringMap(replayField{state: 1, value: truncatedKey}, 1, false)
	t.Logf("truncated key length refusal: %v", err)
	replayRequireErr(t, err, errReplayFormat)
	truncatedValue := []byte{0, 1, 0, 1, 'a', 0, 0, 0}
	err = (&replayStructure{}).stringMap(replayField{state: 1, value: truncatedValue}, 1, false)
	t.Logf("truncated value length refusal: %v", err)
	replayRequireErr(t, err, errReplayFormat)
}
