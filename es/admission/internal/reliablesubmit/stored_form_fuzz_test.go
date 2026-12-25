package reliablesubmit

// Fuzz tests for the stored form of a keyed submission: the private replay
// custody header and payload format, and the operation-input binding digest.
//
// Statements checked here, as far as they apply to each function:
//   - no input makes the tested functions panic, hang, or allocate out of
//     proportion to the input and the format limits;
//   - what the format writers write, the format readers accept and read as the
//     same value;
//   - a format has one form per value: accepted bytes are exactly the bytes
//     the writer makes from the value read. The sealed-file header parser
//     accepts trailing encryption bytes on purpose: the owning document
//     (submit_idempotency_correlation_and_recovery.md, section 6A) says "The
//     file is that header, then nonce, ciphertext and tag." and "Header
//     framing is ESRSENV2 || u16(2) || u32(complete header length) || u16(14)";
//   - changing, removing or adding bytes in a written stored file either is
//     refused by its file reader or reads as the same value. Encryption itself
//     is not tested here; the stored-file fixture is only sealed so that the
//     file reader accepts the written form before it is changed;
//   - encoded and hashed bytes depend on every field that counts, and the same
//     value gives the same bytes each time. Struct fields are walked with
//     reflect; fields that do not count are listed with the reason.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"reflect"
	"runtime"
	"testing"
)

func testStoredFormFuzzFuzzing() bool {
	flagValue := flag.Lookup("test.fuzz")
	return flagValue != nil && flagValue.Value.String() != ""
}

func testStoredFormFuzzAllocatedBytes() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}

func testStoredFormFuzzU16(value uint16) []byte {
	var out [2]byte
	binary.BigEndian.PutUint16(out[:], value)
	return out[:]
}

func testStoredFormFuzzU32(value uint32) []byte {
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], value)
	return out[:]
}

func testStoredFormFuzzU64(value uint64) []byte {
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], value)
	return out[:]
}

func testStoredFormFuzzFields(values ...[]byte) ([]byte, error) {
	fields := make([]replayField, len(values))
	for index, value := range values {
		fields[index] = replayField{id: uint16(index + 1), state: 1, value: value}
	}
	return encodeReplayObject(fields)
}

func testStoredFormFuzzOptionalFields(absent map[int]bool, values ...[]byte) ([]byte, error) {
	fields := make([]replayField, len(values))
	for index, value := range values {
		fields[index] = replayField{id: uint16(index + 1), state: 1, value: value}
		if absent[index+1] {
			fields[index].state = 0
			fields[index].value = nil
		}
	}
	return encodeReplayObject(fields)
}

func testStoredFormFuzzReplayKeys() (PrivateReplayKeys, error) {
	return NewPrivateReplayKeys("Binding-17", bytes.Repeat([]byte{17}, 32),
		"Envelope-17", bytes.Repeat([]byte{81}, 32))
}

func testStoredFormFuzzReplayPlan() (ClaimID, BoundPlan, error) {
	caller, err := NewCallerRef(bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		return ClaimID{}, BoundPlan{}, err
	}
	submitKey, err := NewSubmitKeyRef(bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		return ClaimID{}, BoundPlan{}, err
	}
	claim, err := NewClaimID(caller, submitKey)
	if err != nil {
		return ClaimID{}, BoundPlan{}, err
	}
	binding, err := NewPlanBinding([]byte("private-plan-binding"))
	if err != nil {
		return ClaimID{}, BoundPlan{}, err
	}
	entries := make([]EffectivePlanCategoryCompleteness, 0, len(allEffectivePlanCategories))
	for _, category := range allEffectivePlanCategories {
		entry, err := ResolvedCategory(category)
		if err != nil {
			return ClaimID{}, BoundPlan{}, err
		}
		entries = append(entries, entry)
	}
	witness, err := NewEffectivePlanWitness(entries...)
	if err != nil {
		return ClaimID{}, BoundPlan{}, err
	}
	plan, err := NewBoundPlan(binding, witness)
	if err != nil {
		return ClaimID{}, BoundPlan{}, err
	}
	return claim, plan, nil
}

func testStoredFormFuzzPayload(scope byte, claim ClaimID, plan BoundPlan, keys PrivateReplayKeys) ([]byte, error) {
	emptySequence := []byte{0, 0}
	zeroDescriptor := make([]byte, 41)
	resolved, inapplicable, err := sqliteWitnessMasks(plan.Witness())
	if err != nil {
		return nil, err
	}
	binding := make([]byte, 2+len(plan.binding.ref.value))
	binary.BigEndian.PutUint16(binding[:2], uint16(len(plan.binding.ref.value)))
	copy(binding[2:], plan.binding.ref.value)
	materialIDs, err := testStoredFormFuzzFields(zeroDescriptor, zeroDescriptor, emptySequence, zeroDescriptor, zeroDescriptor)
	if err != nil {
		return nil, err
	}
	assessment, err := testStoredFormFuzzFields(binding, testStoredFormFuzzU16(uint16(resolved)),
		testStoredFormFuzzU16(uint16(inapplicable)), materialIDs)
	if err != nil {
		return nil, err
	}
	identity, err := testStoredFormFuzzFields(claim.caller.ref.value, claim.submitKey.ref.value)
	if err != nil {
		return nil, err
	}
	original, err := testStoredFormFuzzOptionalFields(
		map[int]bool{4: true, 8: true, 9: true, 10: true, 11: true, 12: true, 13: true, 14: true, 15: true},
		[]byte("execution-substrate.reliable-submit-request/v1"), []byte("execution-substrate.reliable-submit/v1"),
		[]byte{1}, nil, []byte("artifact"), []byte("derivation"), []byte("output"),
		nil, nil, nil, nil, nil, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	authorityValues := make([][]byte, 14)
	for index := range authorityValues {
		authorityValues[index] = []byte("x")
	}
	for _, index := range []int{1, 12, 13} {
		authorityValues[index] = []byte{0}
	}
	authority, err := testStoredFormFuzzFields(authorityValues...)
	if err != nil {
		return nil, err
	}
	requestPair, err := testStoredFormFuzzFields([]byte("v1"), []byte("v1"))
	if err != nil {
		return nil, err
	}
	modePair, err := testStoredFormFuzzFields([]byte("async"), testStoredFormFuzzU32(1))
	if err != nil {
		return nil, err
	}
	resourcesPair, err := testStoredFormFuzzFields(testStoredFormFuzzU32(1), testStoredFormFuzzU32(1))
	if err != nil {
		return nil, err
	}
	profilePair, err := testStoredFormFuzzFields([]byte("profile"), []byte("image"))
	if err != nil {
		return nil, err
	}
	identityPair, err := testStoredFormFuzzFields([]byte("artifact"), []byte("payload"))
	if err != nil {
		return nil, err
	}
	derivationPair, err := testStoredFormFuzzFields([]byte("derivation"), []byte("output"))
	if err != nil {
		return nil, err
	}
	commandPair, err := testStoredFormFuzzFields([]byte("/bin/true"), emptySequence)
	if err != nil {
		return nil, err
	}
	jobRecord, err := testStoredFormFuzzFields([]byte("service"), []byte("group"),
		testStoredFormFuzzU32(1), []byte("task"), []byte("driver"), []byte("user"), []byte{0},
		emptySequence, testStoredFormFuzzU32(0), []byte("restart"), make([]byte, 8), make([]byte, 8),
		testStoredFormFuzzU32(0), []byte{0}, make([]byte, 8), []byte("constant"), make([]byte, 8))
	if err != nil {
		return nil, err
	}
	planBody, err := testStoredFormFuzzFields(requestPair, modePair, resourcesPair, profilePair,
		identityPair, derivationPair, commandPair, emptySequence, emptySequence, []byte{0}, authority,
		[]byte("support"), make([]byte, 8), jobRecord)
	if err != nil {
		return nil, err
	}
	material, err := testStoredFormFuzzOptionalFields(map[int]bool{4: true, 5: true},
		[]byte{1}, []byte{2}, emptySequence, nil, nil)
	if err != nil {
		return nil, err
	}
	imageValues := [][]byte{[]byte("image"), bytes.Repeat([]byte{3}, 32), []byte("synthetic issuer"), []byte{1}, []byte("dc")}
	if scope == 3 {
		imageRef := "image@sha256:" + hex.EncodeToString(bytes.Repeat([]byte{3}, 32))
		imageValues = [][]byte{[]byte(imageRef), bytes.Repeat([]byte{3}, 32), []byte("synthetic issuer"), []byte{2}, []byte("dc")}
	}
	image, err := testStoredFormFuzzFields(imageValues...)
	if err != nil {
		return nil, err
	}
	placement, err := testStoredFormFuzzFields([]byte("/staging"), []byte("/results"), []byte("/spire"),
		[]byte("dc"), testStoredFormFuzzU32(1), testStoredFormFuzzU32(1))
	if err != nil {
		return nil, err
	}
	provenanceVariant := "synthetic_signed_dependencies_v1"
	if scope == 2 {
		provenanceVariant = "synthetic_progress_nonoperational_v1"
	}
	if scope == 3 {
		provenanceVariant = "operational_local_v2"
	}
	provenanceBody := emptySequence
	if scope == 3 {
		provenanceBody = []byte("{}")
	}
	flags, err := testStoredFormFuzzFields([]byte{0}, []byte{0})
	if err != nil {
		return nil, err
	}
	provenance, err := testStoredFormFuzzFields([]byte(provenanceVariant), []byte("artifact"),
		[]byte("payload"), []byte("support"), provenanceBody, flags)
	if err != nil {
		return nil, err
	}
	keyGroup, err := testStoredFormFuzzFields(testStoredFormFuzzU16(1), []byte(keys.bindingID),
		[]byte(keys.envelopeID), testStoredFormFuzzU16(uint16(scope)), testStoredFormFuzzU16(uint16(scope)),
		testStoredFormFuzzU16(1))
	if err != nil {
		return nil, err
	}
	values := [][]byte{identity, original, planBody, material, assessment, image, placement, provenance,
		keyGroup, {scope}}
	if scope == 3 {
		deployment, err := testStoredFormFuzzFields(testStoredFormFuzzU16(1), bytes.Repeat([]byte{1}, 32),
			testStoredFormFuzzU64(1), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{4}, 32),
			[]byte("synthetic.example"), testStoredFormFuzzU16(8443), []byte("region"), []byte("dc"),
			[]byte("es-operational-v1"), []byte("/staging"), []byte("/results"), []byte("/spire"),
			bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{6}, 32))
		if err != nil {
			return nil, err
		}
		values = append(values, deployment)
	}
	body, err := testStoredFormFuzzFields(values...)
	if err != nil {
		return nil, err
	}
	format, ok := replayFormatForScope(int64(scope))
	if !ok {
		return nil, errReplayFormat
	}
	if len(body)+14 > replayPayloadLimit {
		return nil, errReplayFormat
	}
	out := make([]byte, 14+len(body))
	copy(out, format.payloadMagic)
	binary.BigEndian.PutUint16(out[8:10], uint16(scope))
	binary.BigEndian.PutUint32(out[10:14], uint32(len(body)))
	copy(out[14:], body)
	return out, nil
}

type testStoredFormFuzzReplayFixture struct {
	scope      byte
	format     replayFormat
	claim      ClaimID
	plan       BoundPlan
	keys       PrivateReplayKeys
	payload    []byte
	frozen     PrivateReplayFrozen
	sealed     []byte
	descriptor replayClaimDescriptor
}

func testStoredFormFuzzReplayFixtureFor(scope byte) (testStoredFormFuzzReplayFixture, error) {
	format, ok := replayFormatForScope(int64(scope))
	if !ok {
		return testStoredFormFuzzReplayFixture{}, errReplayFormat
	}
	claim, plan, err := testStoredFormFuzzReplayPlan()
	if err != nil {
		return testStoredFormFuzzReplayFixture{}, err
	}
	keys, err := testStoredFormFuzzReplayKeys()
	if err != nil {
		return testStoredFormFuzzReplayFixture{}, err
	}
	payload, err := testStoredFormFuzzPayload(scope, claim, plan, keys)
	if err != nil {
		return testStoredFormFuzzReplayFixture{}, err
	}
	frozen, err := freezeReplayOriginal(format, claim, plan, keys, payload)
	if err != nil {
		return testStoredFormFuzzReplayFixture{}, err
	}
	block, err := aes.NewCipher(keys.envelope[:])
	if err != nil {
		return testStoredFormFuzzReplayFixture{}, err
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return testStoredFormFuzzReplayFixture{}, err
	}
	combined := gcm.Seal(nil, nil, frozen.plaintext, frozen.aad)
	sealed := make([]byte, 0, len(frozen.header)+len(combined))
	sealed = append(sealed, frozen.header...)
	sealed = append(sealed, combined...)
	descriptor := replayClaimDescriptor{
		scope:         int64(scope),
		intentFormat:  1,
		wrapperFormat: int64(scope),
		payloadFormat: int64(scope),
		algorithm:     1,
		ref:           replayObjectRef(frozen.objectID),
		size:          int64(len(sealed)),
		fileSHA:       sha256.Sum256(sealed),
		bindingKeyID:  keys.bindingID,
		bindingKeyFP:  keys.bindingFP,
		envelopeKeyID: keys.envelopeID,
		envelopeKeyFP: keys.envelopeFP,
		intentMAC:     frozen.intentMAC,
		contextMAC:    frozen.contextMAC,
	}
	if _, err := verifyReplayFileBytes(sealed, claim, plan, keys, descriptor); err != nil {
		return testStoredFormFuzzReplayFixture{}, err
	}
	return testStoredFormFuzzReplayFixture{scope: scope, format: format, claim: claim, plan: plan,
		keys: keys, payload: payload, frozen: frozen, sealed: sealed, descriptor: descriptor}, nil
}

func testStoredFormFuzzFramePayload(scope byte, fields []replayField) ([]byte, error) {
	format, ok := replayFormatForScope(int64(scope))
	if !ok {
		return nil, errReplayFormat
	}
	body, err := encodeReplayObject(fields)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 14+len(body))
	copy(out, format.payloadMagic)
	binary.BigEndian.PutUint16(out[8:10], uint16(scope))
	binary.BigEndian.PutUint32(out[10:14], uint32(len(body)))
	copy(out[14:], body)
	return out, nil
}

func testStoredFormFuzzFrameHeader(format replayFormat, fields []replayField) ([]byte, error) {
	body, err := encodeReplayObject(fields)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 14+len(body))
	copy(out, format.headerMagic)
	binary.BigEndian.PutUint16(out[8:10], uint16(format.scope))
	binary.BigEndian.PutUint32(out[10:14], uint32(len(out)))
	copy(out[14:], body)
	return out, nil
}

func testStoredFormFuzzFieldsContent(fields []replayField) [][]byte {
	out := make([][]byte, len(fields))
	for index, field := range fields {
		out[index] = append([]byte(nil), field.value...)
	}
	return out
}

func testStoredFormFuzzSameFields(fields []replayField, values [][]byte, states []byte) bool {
	if len(fields) != len(values) {
		return false
	}
	for index, field := range fields {
		if field.id != uint16(index+1) || field.state != states[index] || !bytes.Equal(field.value, values[index]) {
			return false
		}
	}
	return true
}

func testStoredFormFuzzScriptApply(written, script []byte) []byte {
	out := append([]byte(nil), written...)
	if len(script) < 2 {
		return out
	}
	for rest := script[1:]; len(rest) >= 5; rest = rest[5:] {
		start := rest[0]
		offset := (int(rest[1])<<16 | int(rest[2])<<8 | int(rest[3])) % max(len(out), 1)
		value := rest[4]
		switch start % 3 {
		case 0:
			if len(out) > 0 {
				out[offset] = out[offset] ^ value | 1
			}
		case 1:
			if len(out) > 0 {
				end := min(offset+1+int(value%8), len(out))
				out = append(out[:offset], out[end:]...)
			}
		case 2:
			out = append(out[:offset], append([]byte{value}, out[offset:]...)...)
		}
	}
	return out
}

func testStoredFormFuzzHeaderValues(format replayFormat, claim ClaimID, plan BoundPlan, keys PrivateReplayKeys,
	objectID, intentMAC, contextMAC [32]byte, plaintextSize int) [][]byte {
	return [][]byte{
		testStoredFormFuzzU16(1), testStoredFormFuzzU16(uint16(format.scope)), {format.scope}, testStoredFormFuzzU16(1),
		[]byte(keys.bindingID), []byte(keys.envelopeID), objectID[:], claim.caller.ref.value,
		claim.submitKey.ref.value, plan.binding.ref.value, intentMAC[:], contextMAC[:],
		testStoredFormFuzzU32(uint32(plaintextSize)), testStoredFormFuzzU32(uint32(plaintextSize + 28)),
	}
}

func testStoredFormFuzzChunk(raw []byte, offset, size int) []byte {
	out := make([]byte, size)
	if len(raw) == 0 {
		return out
	}
	for index := range out {
		out[index] = raw[(offset+index)%len(raw)]
	}
	return out
}

func testStoredFormFuzzFixedKeyStrings() (string, string) {
	return "Fuzz-Binding", "Fuzz-Envelope"
}

func testStoredFormFuzzDerivedHeaderInputs(raw []byte, format replayFormat) (ClaimID, BoundPlan, PrivateReplayKeys,
	[32]byte, [32]byte, [32]byte, int, error) {
	var objectID, intentMAC, contextMAC [32]byte
	copy(objectID[:], testStoredFormFuzzChunk(raw, 0, 32))
	copy(intentMAC[:], testStoredFormFuzzChunk(raw, 32, 32))
	copy(contextMAC[:], testStoredFormFuzzChunk(raw, 64, 32))
	caller, err := NewCallerRef(testStoredFormFuzzChunk(raw, 96, 32))
	if err != nil {
		return ClaimID{}, BoundPlan{}, PrivateReplayKeys{}, [32]byte{}, [32]byte{}, [32]byte{}, 0, err
	}
	submitKey, err := NewSubmitKeyRef(testStoredFormFuzzChunk(raw, 128, 32))
	if err != nil {
		return ClaimID{}, BoundPlan{}, PrivateReplayKeys{}, [32]byte{}, [32]byte{}, [32]byte{}, 0, err
	}
	claim, err := NewClaimID(caller, submitKey)
	if err != nil {
		return ClaimID{}, BoundPlan{}, PrivateReplayKeys{}, [32]byte{}, [32]byte{}, [32]byte{}, 0, err
	}
	bindingBytes := testStoredFormFuzzChunk(raw, 160, 1+int(binary.BigEndian.Uint16(testStoredFormFuzzChunk(raw, 160, 2)))%256)
	binding, err := NewPlanBinding(bindingBytes)
	if err != nil {
		return ClaimID{}, BoundPlan{}, PrivateReplayKeys{}, [32]byte{}, [32]byte{}, [32]byte{}, 0, err
	}
	var witnessEntries []EffectivePlanCategoryCompleteness
	for _, category := range allEffectivePlanCategories {
		entry, err := ResolvedCategory(category)
		if err != nil {
			return ClaimID{}, BoundPlan{}, PrivateReplayKeys{}, [32]byte{}, [32]byte{}, [32]byte{}, 0, err
		}
		witnessEntries = append(witnessEntries, entry)
	}
	witness, err := NewEffectivePlanWitness(witnessEntries...)
	if err != nil {
		return ClaimID{}, BoundPlan{}, PrivateReplayKeys{}, [32]byte{}, [32]byte{}, [32]byte{}, 0, err
	}
	plan, err := NewBoundPlan(binding, witness)
	if err != nil {
		return ClaimID{}, BoundPlan{}, PrivateReplayKeys{}, [32]byte{}, [32]byte{}, [32]byte{}, 0, err
	}
	bindingID, envelopeID := testStoredFormFuzzFixedKeyStrings()
	bindingKey := testStoredFormFuzzChunk(raw, 192, 32)
	envelopeKey := testStoredFormFuzzChunk(raw, 224, 32)
	if bytes.Equal(bindingKey, envelopeKey) {
		envelopeKey[0] ^= 1
	}
	keys, err := NewPrivateReplayKeys(bindingID, bindingKey, envelopeID, envelopeKey)
	if err != nil {
		return ClaimID{}, BoundPlan{}, PrivateReplayKeys{}, [32]byte{}, [32]byte{}, [32]byte{}, 0, err
	}
	plaintextSize := 14 + int(binary.BigEndian.Uint32(testStoredFormFuzzChunk(raw, 256, 4))%uint32(replayPayloadLimit-13))
	return claim, plan, keys, objectID, intentMAC, contextMAC, plaintextSize, nil
}

func FuzzStoredReplayCustodyFormat(f *testing.F) {
	fixtures := make([]testStoredFormFuzzReplayFixture, 0, 3)
	for _, scope := range []byte{1, 2, 3} {
		fixture, err := testStoredFormFuzzReplayFixtureFor(scope)
		if err != nil {
			f.Fatalf("scope %d fixture: %v", scope, err)
		}
		fixtures = append(fixtures, fixture)
	}
	for _, fixture := range fixtures {
		fields, err := fixture.format.parsePayload(fixture.payload)
		if err != nil {
			f.Fatalf("scope %d payload refused: %v", fixture.scope, err)
		}
		reencoded, err := testStoredFormFuzzFramePayload(fixture.scope, fields)
		if err != nil || !bytes.Equal(reencoded, fixture.payload) {
			f.Fatalf("scope %d written payload is not one canonical form: %v", fixture.scope, err)
		}
		headerFields, header, err := fixture.format.parseHeader(fixture.sealed)
		if err != nil {
			f.Fatalf("scope %d sealed header refused: %v", fixture.scope, err)
		}
		if !bytes.Equal(header, fixture.frozen.header) {
			f.Fatalf("scope %d parsed header differs from the written header", fixture.scope)
		}
		reencodedHeader, err := testStoredFormFuzzFrameHeader(fixture.format, headerFields)
		if err != nil || !bytes.Equal(reencodedHeader, header) {
			f.Fatalf("scope %d written header is not one canonical form: %v", fixture.scope, err)
		}
		expectedHeaderValues := testStoredFormFuzzHeaderValues(fixture.format, fixture.claim, fixture.plan,
			fixture.keys, fixture.frozen.objectID, fixture.frozen.intentMAC, fixture.frozen.contextMAC,
			len(fixture.payload))
		headerValues := testStoredFormFuzzFieldsContent(headerFields)
		states := make([]byte, len(headerFields))
		for index := range states {
			states[index] = 1
		}
		if !testStoredFormFuzzSameFields(headerFields, expectedHeaderValues, states) {
			f.Fatalf("scope %d parsed header values differ from the written values", fixture.scope)
		}
		headerValues2 := testStoredFormFuzzFieldsContent(headerFields)
		if !reflect.DeepEqual(headerValues, headerValues2) {
			f.Fatalf("scope %d header parse is not deterministic", fixture.scope)
		}
	}
	validObject, err := encodeReplayObject([]replayField{{id: 1, state: 1, value: []byte("x")}})
	if err != nil {
		f.Fatalf("object seed: %v", err)
	}
	seedCount := 0
	accepted := 0
	ranFirstInputs := 0
	addSeed := func(raw, script []byte) {
		seedCount++
		f.Add(raw, script)
	}
	for _, fixture := range fixtures {
		addSeed(fixture.payload, nil)
		addSeed(fixture.frozen.header, nil)
		addSeed(fixture.sealed, nil)
		addSeed(append(append([]byte(nil), fixture.payload...), 0), nil)
	}
	addSeed(nil, nil)
	addSeed([]byte("ESRSPAY1"), []byte{0, 0, 0, 0, 0, 1})
	addSeed(fixtures[0].payload, []byte{0, 0, 0, 0, 0, 1})
	addSeed(fixtures[0].sealed, []byte{1, 0, 0, 0, 0, 1})
	addSeed(fixtures[0].sealed, []byte{2, 0, 0, 0, 0, 1})
	addSeed(fixtures[0].frozen.header, []byte{0, 0, 0, 0, 0, 1})
	addSeed(append(append([]byte(nil), validObject...), 0), nil)
	f.Cleanup(func() {
		if f.Failed() || testStoredFormFuzzFuzzing() || ranFirstInputs != seedCount {
			return
		}
		f.Logf("first inputs: %d, accepted: %d", seedCount, accepted)
		if accepted == 0 {
			f.Errorf("no first input was accepted")
		}
	})
	f.Fuzz(func(t *testing.T, raw, script []byte) {
		ranFirstInputs++
		before := testStoredFormFuzzAllocatedBytes()
		acceptedHere := false
		for _, format := range []replayFormat{syntheticReplayFormat, progressReplayFormat, operationalReplayFormat} {
			fields, err := format.parsePayload(raw)
			if err == nil {
				acceptedHere = true
				reencoded, encodeErr := testStoredFormFuzzFramePayload(format.scope, fields)
				if encodeErr != nil || !bytes.Equal(reencoded, raw) {
					t.Fatalf("parsePayload accepted bytes the writer does not reproduce: %v: %q", encodeErr, raw)
				}
			}
			headerFields, header, headerErr := format.parseHeader(raw)
			if headerErr == nil {
				acceptedHere = true
				if !bytes.Equal(header, raw[:len(header)]) {
					t.Fatalf("parseHeader returned bytes outside its input")
				}
				reencoded, encodeErr := testStoredFormFuzzFrameHeader(format, headerFields)
				if encodeErr != nil || !bytes.Equal(reencoded, header) {
					t.Fatalf("parseHeader accepted bytes the writer does not reproduce: %v: %q", encodeErr, header)
				}
			}
		}
		if fields, err := parsePrivateReplayPayload(raw); err == nil {
			acceptedHere = true
			reencoded, encodeErr := testStoredFormFuzzFramePayload(1, fields)
			if encodeErr != nil || !bytes.Equal(reencoded, raw) {
				t.Fatalf("parsePrivateReplayPayload accepted bytes the writer does not reproduce: %v", encodeErr)
			}
		}
		if fields, header, err := parsePrivateReplayHeader(raw); err == nil {
			acceptedHere = true
			reencoded, encodeErr := testStoredFormFuzzFrameHeader(syntheticReplayFormat, fields)
			if encodeErr != nil || !bytes.Equal(reencoded, header) {
				t.Fatalf("parsePrivateReplayHeader accepted bytes the writer does not reproduce: %v", encodeErr)
			}
		}
		if len(raw) >= 2 {
			expectedCount := int(binary.BigEndian.Uint16(raw[:2]))
			fields, err := parseReplayObject(raw, expectedCount, &replayDecodeBudget{}, 1, 1)
			if err == nil {
				acceptedHere = true
				reencoded, encodeErr := encodeReplayObject(fields)
				if encodeErr != nil || !bytes.Equal(reencoded, raw) {
					t.Fatalf("parseReplayObject accepted bytes the writer does not reproduce: %v", encodeErr)
				}
			}
		}
		items := make([][]byte, 0)
		maxCount := 0
		if len(raw) > 0 {
			maxCount = int(raw[0])%256 + 1
		}
		seqErr := parseReplaySequence(raw, maxCount, &replayDecodeBudget{}, 1, func(item []byte) error {
			if len(item) > replayPayloadLimit {
				return errReplayFormat
			}
			items = append(items, item)
			return nil
		})
		if seqErr == nil {
			reencoded := testStoredFormFuzzU16(uint16(len(items)))
			for _, item := range items {
				reencoded = append(reencoded, testStoredFormFuzzU32(uint32(len(item)))...)
				reencoded = append(reencoded, item...)
			}
			if !bytes.Equal(reencoded, raw) {
				t.Fatalf("parseReplaySequence accepted bytes the writer does not reproduce: %q", raw)
			}
		}
		if len(raw) > 0 {
			for _, format := range []replayFormat{syntheticReplayFormat, progressReplayFormat, operationalReplayFormat} {
				claim, plan, keys, objectID, intentMAC, contextMAC, plaintextSize, deriveErr :=
					testStoredFormFuzzDerivedHeaderInputs(raw, format)
				if deriveErr != nil {
					t.Fatalf("derived header inputs: %v", deriveErr)
				}
				header, encodeErr := format.encodeHeader(claim, plan, keys, objectID, intentMAC, contextMAC, plaintextSize)
				if encodeErr != nil {
					t.Fatalf("encodeHeader refused derived inputs: %v", encodeErr)
				}
				acceptedHere = true
				parsed, parsedHeader, parseErr := format.parseHeader(header)
				if parseErr != nil || !bytes.Equal(parsedHeader, header) {
					t.Fatalf("written header was not accepted: %v", parseErr)
				}
				expected := testStoredFormFuzzHeaderValues(format, claim, plan, keys, objectID, intentMAC,
					contextMAC, plaintextSize)
				states := make([]byte, len(parsed))
				for index := range states {
					states[index] = 1
				}
				if !testStoredFormFuzzSameFields(parsed, expected, states) {
					t.Fatalf("written header read back a different value")
				}
			}
			caller, err := NewCallerRef(testStoredFormFuzzChunk(raw, 0, 32))
			if err != nil {
				t.Fatalf("identity caller: %v", err)
			}
			submitKey, err := NewSubmitKeyRef(testStoredFormFuzzChunk(raw, 32, 32))
			if err != nil {
				t.Fatalf("identity submit key: %v", err)
			}
			claim, err := NewClaimID(caller, submitKey)
			if err != nil {
				t.Fatalf("identity claim: %v", err)
			}
			identity, err := EncodePrivateReplayIdentity(claim)
			if err != nil {
				t.Fatalf("encode identity: %v", err)
			}
			identityFields, err := parseReplayObject(identity, 2, &replayDecodeBudget{}, 1, 1)
			if err != nil {
				t.Fatalf("parse identity: %v", err)
			}
			if len(identityFields) != 2 || !bytes.Equal(identityFields[0].value, claim.caller.ref.value) ||
				!bytes.Equal(identityFields[1].value, claim.submitKey.ref.value) {
				t.Fatalf("identity round trip changed value")
			}
			reencodedIdentity, err := encodeReplayObject(identityFields)
			if err != nil || !bytes.Equal(reencodedIdentity, identity) {
				t.Fatalf("identity writer is not canonical: %v", err)
			}
			assessment, err := EncodePrivateReplayAssessment(fixtures[0].plan, raw)
			if err == nil {
				acceptedHere = true
				assessmentFields, parseErr := parseReplayObject(assessment, 4, &replayDecodeBudget{}, 1, 1)
				if parseErr != nil {
					t.Fatalf("assessment reader refused writer bytes: %v", parseErr)
				}
				reencodedAssessment, encodeErr := encodeReplayObject(assessmentFields)
				if encodeErr != nil || !bytes.Equal(reencodedAssessment, assessment) {
					t.Fatalf("assessment writer is not canonical: %v", encodeErr)
				}
				again, againErr := EncodePrivateReplayAssessment(fixtures[0].plan, raw)
				if againErr != nil || !bytes.Equal(again, assessment) {
					t.Fatalf("assessment writer is not deterministic: %v", againErr)
				}
			}
		}
		scopeIndex := 0
		if len(script) > 0 {
			scopeIndex = int(script[0]) % len(fixtures)
		}
		fixture := fixtures[scopeIndex]
		mutatedSealed := testStoredFormFuzzScriptApply(fixture.sealed, script)
		mutatedDescriptor := fixture.descriptor
		mutatedDescriptor.size = int64(len(mutatedSealed))
		mutatedDescriptor.fileSHA = sha256.Sum256(mutatedSealed)
		plaintext, verifyErr := verifyReplayFileBytes(mutatedSealed, fixture.claim, fixture.plan, fixture.keys, mutatedDescriptor)
		if verifyErr == nil && !bytes.Equal(plaintext, fixture.payload) {
			t.Fatalf("stored file accepted changed bytes as another value: script %x", script)
		}
		mutatedPayload := testStoredFormFuzzScriptApply(fixture.payload, script)
		fields, parseErr := fixture.format.parsePayload(mutatedPayload)
		if parseErr == nil {
			reencoded, encodeErr := testStoredFormFuzzFramePayload(fixture.scope, fields)
			if encodeErr != nil || !bytes.Equal(reencoded, mutatedPayload) {
				t.Fatalf("mutated payload accepted without canonical bytes: %v", encodeErr)
			}
		}
		allocated := testStoredFormFuzzAllocatedBytes() - before
		allowed := uint64(32<<20) + 32*(uint64(len(raw))+uint64(len(script)))
		if allocated > allowed {
			t.Fatalf("parsing %d bytes allocated %d bytes, more than %d", len(raw), allocated, allowed)
		}
		if acceptedHere {
			accepted++
		}
	})
}

// The replayField writer fields: progressNode is a view capture pointer and
// privateReplayRedacted is only the formatter marker; neither is stored.
// Every other field must affect the encoded bytes.
func TestStoredReplayCustodyFormatFieldCoverage(t *testing.T) {
	type fieldCoverage struct {
		reason  string
		checked bool
	}
	coverage := map[string]fieldCoverage{}
	typ := reflect.TypeOf(replayField{})
	for index := 0; index < typ.NumField(); index++ {
		field := typ.Field(index)
		switch field.Name {
		case "progressNode":
			coverage[field.Name] = fieldCoverage{reason: "progress view capture pointer, never stored"}
		case "privateReplayRedacted":
			coverage[field.Name] = fieldCoverage{reason: "embedded formatter marker, carries no data"}
		case "id", "state", "value":
			coverage[field.Name] = fieldCoverage{checked: true}
		default:
			t.Fatalf("replayField gained unclassified field %s", field.Name)
		}
	}
	if len(coverage) != typ.NumField() {
		t.Fatalf("replayField field classification is incomplete")
	}
	first, err := encodeReplayField(replayField{id: 7, state: 1, value: []byte("value")})
	if err != nil {
		t.Fatalf("encode field: %v", err)
	}
	again, err := encodeReplayField(replayField{id: 7, state: 1, value: []byte("value")})
	if err != nil || !bytes.Equal(first, again) {
		t.Fatalf("same field gave different bytes: %v", err)
	}
	idChanged, err := encodeReplayField(replayField{id: 8, state: 1, value: []byte("value")})
	if err != nil || bytes.Equal(first, idChanged) {
		t.Fatalf("id field did not affect encoded bytes: %v", err)
	}
	stateChanged, err := encodeReplayField(replayField{id: 7, state: 0, value: nil})
	if err != nil || bytes.Equal(first, stateChanged) {
		t.Fatalf("state field did not affect encoded bytes: %v", err)
	}
	valueChanged, err := encodeReplayField(replayField{id: 7, state: 1, value: []byte("valuF")})
	if err != nil || bytes.Equal(first, valueChanged) {
		t.Fatalf("value field did not affect encoded bytes: %v", err)
	}
	object, err := encodeReplayObject([]replayField{{id: 1, state: 1, value: []byte("value")}})
	if err != nil {
		t.Fatalf("encode object: %v", err)
	}
	fields, err := parseReplayObject(object, 1, &replayDecodeBudget{}, 1, 1)
	if err != nil || len(fields) != 1 || fields[0].id != 1 || fields[0].state != 1 ||
		!bytes.Equal(fields[0].value, []byte("value")) {
		t.Fatalf("field writer/reader round trip changed value: %v", err)
	}
	if _, err := encodeReplayField(replayField{id: 7, state: 2, value: []byte("value")}); !errors.Is(err, errReplayFormat) {
		t.Fatalf("invalid state refusal = %v, want %v", err, errReplayFormat)
	}
	// progressNode and privateReplayRedacted do not affect bytes.
	node := &progressOriginalNode{kind: 's', text: "ignored"}
	withNode, err := encodeReplayField(replayField{id: 7, state: 1, value: []byte("value"), progressNode: node})
	if err != nil || !bytes.Equal(first, withNode) {
		t.Fatalf("progressNode affected stored bytes: %v", err)
	}
}

// The replayFormat struct fields select the framing, domains and scope. Each
// field must affect the written bytes or their validation; a new field that
// nobody added is caught by the reflect walk.
func TestStoredReplayCustodyFormatSpecCoverage(t *testing.T) {
	fields := map[string]func(*replayFormat){
		"scope":         func(format *replayFormat) { format.scope = 9 },
		"payloadMagic":  func(format *replayFormat) { format.payloadMagic = "XSRSPAY1" },
		"headerMagic":   func(format *replayFormat) { format.headerMagic = "XRSENV1" },
		"aadDomain":     func(format *replayFormat) { format.aadDomain = "XSRSAAD1" },
		"intentDomain":  func(format *replayFormat) { format.intentDomain = "XRSINT1" },
		"contextDomain": func(format *replayFormat) { format.contextDomain = "XRSCTX1" },
		"frozenDomain":  func(format *replayFormat) { format.frozenDomain = "XRSFRZ1" },
	}
	typ := reflect.TypeOf(replayFormat{})
	for index := 0; index < typ.NumField(); index++ {
		name := typ.Field(index).Name
		if _, ok := fields[name]; !ok {
			t.Fatalf("replayFormat gained unclassified field %s", name)
		}
	}
	if len(fields) != typ.NumField() {
		t.Fatalf("replayFormat field classification is incomplete")
	}
	fixture, err := testStoredFormFuzzReplayFixtureFor(1)
	if err != nil {
		t.Fatalf("replay fixture: %v", err)
	}
	baselineIntent := fixture.frozen.intentMAC
	baselineContext := fixture.frozen.contextMAC
	baselineDigest := fixture.format.frozenDigest(fixture.keys, fixture.frozen.header, fixture.frozen.plaintext)
	for name, mutate := range fields {
		format := fixture.format
		mutate(&format)
		frozen, freezeErr := freezeReplayOriginal(format, fixture.claim, fixture.plan, fixture.keys, fixture.payload)
		differs := false
		switch name {
		case "scope", "payloadMagic":
			differs = freezeErr != nil
		case "headerMagic":
			differs = freezeErr == nil && bytes.HasPrefix(frozen.header, []byte(format.headerMagic)) &&
				!bytes.HasPrefix(frozen.header, []byte(fixture.format.headerMagic))
		case "aadDomain":
			differs = freezeErr == nil && bytes.HasPrefix(frozen.aad, []byte(format.aadDomain)) &&
				!bytes.HasPrefix(frozen.aad, []byte(fixture.format.aadDomain))
		case "intentDomain":
			differs = freezeErr == nil && frozen.intentMAC != baselineIntent
		case "contextDomain":
			differs = freezeErr == nil && frozen.contextMAC != baselineContext
		case "frozenDomain":
			digest := format.frozenDigest(fixture.keys, fixture.frozen.header, fixture.frozen.plaintext)
			differs = digest != baselineDigest
		}
		if !differs {
			t.Fatalf("replayFormat field %s did not affect format bytes or validation: %v", name, freezeErr)
		}
	}
}

// The PrivateReplayKeys struct fields: both key IDs are in the header, both
// raw keys and both fingerprints determine the header commitments, permit
// digest or envelope opening, and valid is the constructor guard.
func TestStoredReplayCustodyKeysFieldCoverage(t *testing.T) {
	type fieldCoverage struct {
		reason string
	}
	coverage := map[string]fieldCoverage{
		"bindingID":  {},
		"envelopeID": {},
		"binding":    {},
		"envelope":   {},
		"bindingFP":  {},
		"envelopeFP": {},
		"valid":      {},
	}
	typ := reflect.TypeOf(PrivateReplayKeys{})
	for index := 0; index < typ.NumField(); index++ {
		field := typ.Field(index)
		if field.Name == "privateReplayRedacted" {
			continue
		}
		if _, ok := coverage[field.Name]; !ok {
			t.Fatalf("PrivateReplayKeys gained unclassified field %s", field.Name)
		}
	}
	if len(coverage) != typ.NumField()-1 {
		t.Fatalf("PrivateReplayKeys field classification is incomplete")
	}
	fixture, err := testStoredFormFuzzReplayFixtureFor(1)
	if err != nil {
		t.Fatalf("replay fixture: %v", err)
	}
	baseIntent := fixture.frozen.intentMAC
	baseContext := fixture.frozen.contextMAC
	baseDigest := fixture.format.frozenDigest(fixture.keys, fixture.frozen.header, fixture.frozen.plaintext)
	for name := range coverage {
		keys := fixture.keys
		if name == "valid" {
			keys.valid = false
		} else if name == "binding" {
			keys.binding[0] ^= 1
		} else if name == "envelope" {
			keys.envelope[0] ^= 1
		} else if name == "bindingFP" {
			keys.bindingFP[0] ^= 1
		} else if name == "envelopeFP" {
			keys.envelopeFP[0] ^= 1
		} else if name == "bindingID" {
			keys.bindingID += "x"
		} else if name == "envelopeID" {
			keys.envelopeID += "x"
		}
		differs := false
		switch name {
		case "valid":
			_, freezeErr := freezeReplayOriginal(fixture.format, fixture.claim, fixture.plan, keys, fixture.payload)
			differs = freezeErr != nil
		case "binding":
			frozen, freezeErr := freezeReplayOriginal(fixture.format, fixture.claim, fixture.plan, keys, fixture.payload)
			differs = freezeErr != nil || frozen.intentMAC != baseIntent || frozen.contextMAC != baseContext
		case "bindingFP", "envelopeFP":
			digest := fixture.format.frozenDigest(keys, fixture.frozen.header, fixture.frozen.plaintext)
			differs = digest != baseDigest
		case "envelope":
			_, verifyErr := verifyReplayFileBytes(fixture.sealed, fixture.claim, fixture.plan, keys, fixture.descriptor)
			differs = verifyErr != nil
		case "bindingID", "envelopeID":
			header, encodeErr := fixture.format.encodeHeader(fixture.claim, fixture.plan, keys, fixture.frozen.objectID,
				fixture.frozen.intentMAC, fixture.frozen.contextMAC, len(fixture.payload))
			if encodeErr != nil {
				t.Fatalf("encode header for %s: %v", name, encodeErr)
			}
			parsed, _, parseErr := fixture.format.parseHeader(header)
			if parseErr != nil {
				t.Fatalf("parse header for %s: %v", name, parseErr)
			}
			differs = bytes.Equal(parsed[4].value, []byte(keys.bindingID)) &&
				bytes.Equal(parsed[5].value, []byte(keys.envelopeID)) &&
				(!bytes.Equal(parsed[4].value, []byte(fixture.keys.bindingID)) ||
					!bytes.Equal(parsed[5].value, []byte(fixture.keys.envelopeID)))
		}
		if !differs {
			t.Fatalf("PrivateReplayKeys field %s did not affect stored form bytes or validity", name)
		}
	}
}

// FuzzDurableOperationInput checks the operation-input binding digest and its
// descriptor comparison. mutation is intentionally absent from the hashed
// operation-input bytes: it is the random commit reference, compared in the
// descriptor, not an input to operation meaning (persistence ADR section 9A).
func FuzzDurableOperationInput(f *testing.F) {
	mutation, err := newDurableMutationRef([]byte("synthetic-mutation"))
	if err != nil {
		f.Fatalf("mutation fixture: %v", err)
	}
	valid := func(kind durableOperationKind, predecessor claimRevision, parts ...durableOperationInputPart) bool {
		if !kind.valid() {
			return false
		}
		if kind == durableOperationEstablishClaim {
			return predecessor == 0
		}
		return predecessor >= initialClaimRevision
	}
	accepted := 0
	ranFirstInputs := 0
	seedCount := 0
	otherMutation, otherMutationErr := newDurableMutationRef([]byte("synthetic-mutation-other"))
	if otherMutationErr != nil {
		f.Fatalf("other mutation fixture: %v", otherMutationErr)
	}
	addSeed := func(kind byte, predecessor int64, tag, otherTag uint16, value, otherValue []byte) {
		seedCount++
		f.Add(kind, predecessor, tag, otherTag, value, otherValue)
	}
	addSeed(uint8(durableOperationEstablishClaim), 0, durableOperationPartInitialPhase, 0,
		testStoredFormFuzzU16(uint16(durablePhasePendingBeforeAssignment)), nil)
	addSeed(uint8(durableOperationAssignRun), int64(initialClaimRevision), durableOperationPartRunRef,
		durableOperationPartFactRef, []byte("run"), []byte("fact"))
	addSeed(uint8(durableOperationRecordProviderEffectIntent), int64(initialClaimRevision), durableOperationPartFactRef,
		0, []byte("intent"), nil)
	addSeed(0, 0, 0, 0, nil, nil)
	addSeed(uint8(durableOperationTombstoneOrExpire)+1, -1, 1, 1, []byte("x"), []byte("y"))
	addSeed(uint8(durableOperationEstablishClaim), 1, 1, 1, []byte("x"), []byte("y"))
	addSeed(uint8(durableOperationAssignRun), 0, 1, 1, []byte("x"), []byte("y"))
	addSeed(uint8(durableOperationTombstoneOrExpire), int64(initialClaimRevision)+1, durableOperationPartRetentionState,
		durableOperationPartRetentionReason, testStoredFormFuzzU16(3), []byte("retention"))
	f.Cleanup(func() {
		if f.Failed() || testStoredFormFuzzFuzzing() || ranFirstInputs != seedCount {
			return
		}
		f.Logf("first inputs: %d, accepted: %d", seedCount, accepted)
		if accepted == 0 {
			f.Errorf("no first input produced a valid descriptor")
		}
	})
	f.Fuzz(func(t *testing.T, kindByte byte, predecessor int64, tag, otherTag uint16, value, otherValue []byte) {
		ranFirstInputs++
		before := testStoredFormFuzzAllocatedBytes()
		parts := []durableOperationInputPart{
			operationPartBytes(tag, value),
			operationPartBytes(otherTag, otherValue),
		}
		kind := durableOperationKind(kindByte)
		first := digestDurableOperationInput(kind, claimRevision(predecessor), parts...)
		second := digestDurableOperationInput(kind, claimRevision(predecessor), parts...)
		if !first.equal(second) {
			t.Fatalf("same operation inputs gave different bytes")
		}
		if len(first.bytes()) != durableOperationInputBindingLength || !first.valid {
			t.Fatalf("digest bytes length = %d, valid = %t", len(first.bytes()), first.valid)
		}
		roundTrip, roundErr := newDurableOperationInputBinding(first.bytes())
		if roundErr != nil || !roundTrip.equal(first) || !bytes.Equal(roundTrip.bytes(), first.bytes()) {
			t.Fatalf("written digest bytes were not accepted back: %v", roundErr)
		}
		if mutatedBytes := first.bytes(); len(mutatedBytes) > 0 {
			mutatedBytes[0] ^= 1
			changed, changeErr := newDurableOperationInputBinding(mutatedBytes)
			if changeErr != nil || changed.equal(first) || bytes.Equal(changed.bytes(), first.bytes()) {
				t.Fatalf("changed binding bytes read as the same value: %v", changeErr)
			}
		}
		for _, badLength := range []int{0, 1, 31, 33} {
			if _, err := newDurableOperationInputBinding(make([]byte, badLength)); !errors.Is(err, errInvalidDurableOperationInputBinding) {
				t.Fatalf("binding length %d refusal = %v, want %v", badLength, err, errInvalidDurableOperationInputBinding)
			}
		}
		if valid(kind, claimRevision(predecessor)) {
			descriptor, deriveErr := deriveDurableOperationDescriptor(mutation, kind,
				claimRevision(predecessor), parts...)
			if deriveErr != nil {
				t.Fatalf("valid operation descriptor refused: %v", deriveErr)
			}
			accepted++
			if !descriptor.complete() || descriptor.kind != kind || !descriptor.binding.equal(first) {
				t.Fatalf("descriptor does not carry the operation binding")
			}
			repeated, repeatErr := deriveDurableOperationDescriptor(mutation, kind,
				claimRevision(predecessor), parts...)
			if repeatErr != nil || !descriptor.equal(repeated) {
				t.Fatalf("same operation descriptor changed between calls: %v", repeatErr)
			}
			other, otherDeriveErr := deriveDurableOperationDescriptor(otherMutation, kind,
				claimRevision(predecessor), parts...)
			if otherDeriveErr != nil || !other.binding.equal(descriptor.binding) {
				t.Fatalf("mutation reference affected operation-input digest: %v", otherDeriveErr)
			}
			if compareDurableLatestOperation(descriptor, descriptor.clone()) != durableOperationReplayExact {
				t.Fatalf("same descriptor did not compare exact")
			}
			if compareDurableLatestOperation(descriptor, other) != durableOperationReplayDifferentMutation {
				t.Fatalf("different mutation did not compare different-mutation")
			}
			var changedBinding durableLatestOperationDescriptor = descriptor.clone()
			changedBinding.binding.value[0] ^= 1
			if changedBinding.binding.equal(descriptor.binding) ||
				compareDurableLatestOperation(descriptor, changedBinding) != durableOperationReplayConflict {
				t.Fatalf("changed binding did not compare as conflict")
			}
			var changedKind durableLatestOperationDescriptor = descriptor.clone()
			changedKind.kind = durableOperationRecordProviderCallObservation
			if changedKind.kind != descriptor.kind &&
				compareDurableLatestOperation(descriptor, changedKind) != durableOperationReplayConflict {
				t.Fatalf("changed kind did not compare as conflict")
			}
		} else {
			_, deriveErr := deriveDurableOperationDescriptor(mutation, kind,
				claimRevision(predecessor), parts...)
			if !errors.Is(deriveErr, errInvalidDurableOperationKind) &&
				!errors.Is(deriveErr, errInvalidDurableOperationInputBinding) {
				t.Fatalf("invalid operation descriptor refusal = %v", deriveErr)
			}
		}
		allocated := testStoredFormFuzzAllocatedBytes() - before
		allowed := uint64(16<<20) + 64*(uint64(len(value))+uint64(len(otherValue)))
		if allocated > allowed {
			t.Fatalf("hashing %d bytes allocated %d bytes, more than %d", len(value)+len(otherValue), allocated, allowed)
		}
	})
}

// The durable operation structs: the part's tag and value are hashed; the
// mutation reference is compared in the descriptor but not hashed as operation
// input; valid marks a constructed binding and changes its bytes/equality.
func TestDurableOperationFieldCoverage(t *testing.T) {
	type fieldCoverage struct {
		reason  string
		checked bool
	}
	classify := func(value any, rule func(name string) (string, bool, bool)) map[string]fieldCoverage {
		out := map[string]fieldCoverage{}
		typ := reflect.TypeOf(value)
		for index := 0; index < typ.NumField(); index++ {
			field := typ.Field(index)
			reason, checked, ok := rule(field.Name)
			if !ok {
				t.Fatalf("%s gained unclassified field %s", typ.Name(), field.Name)
			}
			out[field.Name] = fieldCoverage{reason: reason, checked: checked}
		}
		if len(out) != typ.NumField() {
			t.Fatalf("%s field classification is incomplete", typ.Name())
		}
		return out
	}
	partRule := func(name string) (string, bool, bool) {
		switch name {
		case "tag", "value":
			return "", true, true
		}
		return "", false, false
	}
	descriptorRule := func(name string) (string, bool, bool) {
		switch name {
		case "mutation":
			return "commit mutation reference; compared in descriptor equality, not operation-input meaning", false, true
		case "kind", "binding":
			return "", true, true
		}
		return "", false, false
	}
	bindingRule := func(name string) (string, bool, bool) {
		switch name {
		case "value", "valid":
			return "", true, true
		}
		return "", false, false
	}
	classify(durableOperationInputPart{}, partRule)
	classify(durableLatestOperationDescriptor{}, descriptorRule)
	classify(durableOperationInputBinding{}, bindingRule)
	mutation, err := newDurableMutationRef([]byte("synthetic-mutation"))
	if err != nil {
		t.Fatalf("mutation fixture: %v", err)
	}
	basePart := operationPartBytes(durableOperationPartRunRef, []byte("run-a"))
	base := digestDurableOperationInput(durableOperationAssignRun, initialClaimRevision, basePart)
	changedTag := digestDurableOperationInput(durableOperationAssignRun, initialClaimRevision,
		operationPartBytes(durableOperationPartFactRef, []byte("run-a")))
	if base.equal(changedTag) {
		t.Fatalf("part tag did not affect hashed bytes")
	}
	changedValue := digestDurableOperationInput(durableOperationAssignRun, initialClaimRevision,
		operationPartBytes(durableOperationPartRunRef, []byte("run-b")))
	if base.equal(changedValue) {
		t.Fatalf("part value did not affect hashed bytes")
	}
	if !bytes.Equal(base.bytes(), base.bytes()) {
		t.Fatalf("same operation bytes differ")
	}
	baseDescriptor, err := deriveDurableOperationDescriptor(mutation, durableOperationAssignRun, initialClaimRevision, basePart)
	if err != nil {
		t.Fatalf("base descriptor: %v", err)
	}
	changedKindDescriptor, err := deriveDurableOperationDescriptor(mutation, durableOperationEstablishClaim, 0, basePart)
	if err != nil {
		t.Fatalf("establish descriptor: %v", err)
	}
	if baseDescriptor.binding.equal(changedKindDescriptor.binding) {
		t.Fatalf("descriptor kind did not affect binding bytes")
	}
	changedBinding := baseDescriptor.clone()
	changedBinding.binding.value[0] ^= 1
	if baseDescriptor.binding.equal(changedBinding.binding) {
		t.Fatalf("binding value did not affect equality")
	}
	if compareDurableLatestOperation(baseDescriptor, changedBinding) != durableOperationReplayConflict {
		t.Fatalf("changed binding did not compare as conflict")
	}
	invalidBinding := baseDescriptor.clone()
	invalidBinding.binding.valid = false
	if invalidBinding.complete() || invalidBinding.binding.bytes() != nil || invalidBinding.binding.equal(baseDescriptor.binding) {
		t.Fatalf("invalid binding was not distinct")
	}
	legacy, err := newLegacyDurableLatestOperationDescriptor(mutation)
	if err != nil {
		t.Fatalf("legacy descriptor: %v", err)
	}
	if compareDurableLatestOperation(legacy, baseDescriptor) != durableOperationReplayUnavailable {
		t.Fatalf("legacy descriptor did not stay unavailable")
	}
	otherMutation, err := newDurableMutationRef([]byte("synthetic-mutation-other"))
	if err != nil {
		t.Fatalf("other mutation fixture: %v", err)
	}
	predecessorChanged := digestDurableOperationInput(durableOperationAssignRun, initialClaimRevision+1, basePart)
	if base.equal(predecessorChanged) {
		t.Fatalf("predecessor did not affect hashed bytes")
	}
	secondPart := operationPartBytes(durableOperationPartFactRef, []byte("fact"))
	ordered := digestDurableOperationInput(durableOperationAssignRun, initialClaimRevision, basePart, secondPart)
	reversed := digestDurableOperationInput(durableOperationAssignRun, initialClaimRevision, secondPart, basePart)
	if ordered.equal(reversed) {
		t.Fatalf("part order did not affect hashed bytes")
	}
	emptyPart := operationPartBytes(durableOperationPartFactRef, nil)
	withEmpty := digestDurableOperationInput(durableOperationAssignRun, initialClaimRevision, basePart, emptyPart)
	withoutEmpty := digestDurableOperationInput(durableOperationAssignRun, initialClaimRevision, basePart)
	if withEmpty.equal(withoutEmpty) {
		t.Fatalf("empty-valued part did not affect hashed bytes")
	}
	nilValue := operationPartBytes(durableOperationPartFactRef, nil)
	emptyValue := operationPartBytes(durableOperationPartFactRef, []byte{})
	if !digestDurableOperationInput(durableOperationAssignRun, initialClaimRevision, nilValue).equal(
		digestDurableOperationInput(durableOperationAssignRun, initialClaimRevision, emptyValue)) {
		t.Fatalf("nil and empty part value encoded differently")
	}
	otherDescriptor, err := deriveDurableOperationDescriptor(otherMutation, durableOperationAssignRun, initialClaimRevision, basePart)
	if err != nil {
		t.Fatalf("other descriptor: %v", err)
	}
	if !baseDescriptor.binding.equal(otherDescriptor.binding) {
		t.Fatalf("mutation reference was hashed into operation-input binding")
	}
	if compareDurableLatestOperation(baseDescriptor, otherDescriptor) != durableOperationReplayDifferentMutation {
		t.Fatalf("mutation reference did not affect descriptor comparison")
	}
}
