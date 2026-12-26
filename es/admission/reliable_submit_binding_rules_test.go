package admission

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func requireReliableBindingErrorKind(t *testing.T, err error, want func() error, label string) {
	t.Helper()
	if err == nil || err.Error() != want().Error() {
		t.Fatalf("%s: got error %v, want error kind %q", label, err, want().Error())
	}
}
func requireReliableBindingRefusalKind(t *testing.T, resolved resolvedExecution, family reliableBindingFamily, key privateBindingKey,
	want func() error, label string) {
	t.Helper()
	assessment, err := buildReliableSubmitAdmissionBinding(resolved, family, key)
	if assessment.boundPlan.Valid() || assessment.effectReady {
		t.Fatalf("%s: refusal returned a usable assessment", label)
	}
	requireReliableBindingErrorKind(t, err, want, label)
}

type reliableBindingFailWriter struct {
	calls     int
	fail      int
	short     bool
	fullError bool
	err       error
}

func (writer *reliableBindingFailWriter) Write(content []byte) (int, error) {
	writer.calls++
	if writer.calls == writer.fail {
		if writer.short {
			if len(content) == 0 {
				return 0, nil
			}
			return len(content) - 1, nil
		}
		if writer.fullError {
			return len(content), writer.err
		}
		return 0, writer.err
	}
	return len(content), nil
}

type reliableBindingMutateWriter struct {
	bytes.Buffer
	mutate func()
}

func (writer *reliableBindingMutateWriter) Write(content []byte) (int, error) {
	if writer.mutate != nil {
		writer.mutate()
		writer.mutate = nil
	}
	return writer.Buffer.Write(content)
}
func reliableBindingField(t *testing.T, content []byte, id uint16) []byte {
	t.Helper()
	for offset := 0; offset < len(content); {
		if len(content)-offset < 11 {
			t.Fatalf("truncated TLV header at %d of %d", offset, len(content))
		}
		gotID := binary.BigEndian.Uint16(content[offset : offset+2])
		length := binary.BigEndian.Uint64(content[offset+3 : offset+11])
		offset += 11
		if length > uint64(len(content)-offset) {
			t.Fatalf("TLV field %d length %d exceeds remaining %d", gotID, length, len(content)-offset)
		}
		end := offset + int(length)
		if gotID == id {
			return content[offset:end]
		}
		offset = end
	}
	t.Fatalf("TLV field %d is missing", id)
	return nil
}
func reliableBindingEmitRecordFields(t *testing.T, id uint16, kind bindingRecordKind, resolved resolvedExecution, family reliableBindingFamily) []byte {
	t.Helper()
	var buffer bytes.Buffer
	if err := bindingEmitRecord(&bindingEncoder{writer: &buffer}, id, kind, resolved, family, 0, 0); err != nil {
		t.Fatal(err)
	}
	return reliableBindingField(t, buffer.Bytes(), id)
}
func reliableBindingU64(value int64) []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(value))
}

func reliableBindingSequence(t *testing.T, payload []byte) [][]byte {
	t.Helper()
	if len(payload) < 8 {
		t.Fatalf("truncated sequence payload: %d bytes", len(payload))
	}
	count := binary.BigEndian.Uint64(payload[:8])
	offset := 8
	elements := make([][]byte, 0, count)
	for index := uint64(0); index < count; index++ {
		if len(payload)-offset < 8 {
			t.Fatalf("truncated sequence element length at %d", offset)
		}
		length := binary.BigEndian.Uint64(payload[offset : offset+8])
		offset += 8
		if length > uint64(len(payload)-offset) {
			t.Fatalf("sequence element %d length %d exceeds remaining %d", index, length, len(payload)-offset)
		}
		end := offset + int(length)
		elements = append(elements, payload[offset:end])
		offset = end
	}
	return elements
}
func reliableBindingControlPlane(base resolvedExecution) resolvedExecution {
	control := base
	control.plan.runtimeProfile.name = runtimeProfileControlPlaneNormalShell
	control.plan.authority.runtimeProfileName = runtimeProfileControlPlaneNormalShell
	control.plan.networkAccess = true
	control.plan.authority.codexCredential = resolvedCodexCredentialLocation{
		applicable:       true,
		cliPath:          "/opt/rules-codex",
		credentialSource: codexCredentialSourceWorkloadVault,
		vaultSecretPath:  "secret/data/rules-codex",
		vaultSecretField: "rules_key",
	}
	control.plan.semanticEnvironment[codexCLIPathEnvKey] = "/opt/rules-codex"
	control.plan.semanticEnvironment[codexCredentialSourceEnvKey] = codexCredentialSourceWorkloadVault
	control.plan.semanticEnvironment[codexCredentialVaultSecretPathEnvKey] = "secret/data/rules-codex"
	control.plan.semanticEnvironment[codexCredentialVaultSecretFieldEnvKey] = "rules_key"
	return control
}
func reliableBindingWithTrust(base resolvedExecution) resolvedExecution {
	withTrust := base
	withTrust.material.trust.vaultCACertBytes = []byte("rules-vault-ca")
	withTrust.material.trust.workloadTLSBundleBytes = []byte("rules-tls-bundle")
	withTrust.plan.authority.trustMaterial.vaultCACert = true
	withTrust.plan.authority.trustMaterial.workloadTLSBundle = true
	withTrust.plan.semanticEnvironment["VAULT_CACERT"] = executionRuntimePlatformDir + "/" + executionWorkloadVaultCAName
	withTrust.plan.semanticEnvironment["SSL_CERT_FILE"] = executionRuntimePlatformDir + "/" + executionWorkloadTLSBundleName
	return withTrust
}
func TestReliableSubmitBindingRulesCanonicalLimit(t *testing.T) {
	const limit int64 = 64 << 20
	exact := bindingEncoder{writer: &bytes.Buffer{}, used: limit - 12}
	if err := bindingEmitString(&exact, 1, "A"); err != nil || exact.used != limit {
		t.Fatalf("string field exactly at 64 MiB: used=%d err=%v", exact.used, err)
	}
	over := bindingEncoder{writer: &bytes.Buffer{}, used: limit - 11}
	requireReliableBindingErrorKind(t, bindingEmitString(&over, 1, string([]byte{0xff})), bindingInputTooLarge,
		"string field one byte over 64 MiB")
	sequence := bindingEncoder{writer: &bytes.Buffer{}, used: limit - 19}
	if err := bindingEmitStringSequence(&sequence, 2, nil); err != nil || sequence.used != limit {
		t.Fatalf("empty sequence exactly at 64 MiB: used=%d err=%v", sequence.used, err)
	}
	mapEncoder := bindingEncoder{writer: &bytes.Buffer{}, used: limit - 37}
	if err := bindingEmitMap(&mapEncoder, 11, map[string]string{"a": "b"}); err != nil || mapEncoder.used != limit {
		t.Fatalf("map field exactly at 64 MiB: used=%d err=%v", mapEncoder.used, err)
	}
}
func TestReliableSubmitBindingRulesMalformedCanonicalInputs(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	tooLarge := reliableBindingCloneResolved(base)
	tooLarge.plan.semanticEnvironment["RULES_OVERSIZE"] = strings.Repeat("x", 64<<20)
	requireReliableBindingRefusalKind(t, tooLarge, family, key, bindingInputTooLarge, "over-limit canonical message")
	invalidUTF8 := reliableBindingCloneResolved(base)
	invalidUTF8.plan.outputID = string([]byte{0xff})
	wantFacts := bindingInvalidFacts().Error()
	if _, err := bindingMeasureCanonical(invalidUTF8, family); err == nil || err.Error() != wantFacts {
		t.Fatalf("measure canonical with invalid UTF-8: err=%v", err)
	}
	mismatched := reliableBindingCloneResolved(base)
	mismatched.material.mounts = append(mismatched.material.mounts, validatedMountArchive{})
	if _, err := bindingMeasureCanonical(mismatched, family); err == nil || err.Error() != wantFacts {
		t.Fatalf("measure canonical with extra material mount: err=%v", err)
	}
}
func TestReliableSubmitBindingRulesEncodingRejectsInvalidInputs(t *testing.T) {
	var buffer bytes.Buffer
	encoder := bindingEncoder{writer: &buffer}
	wantTooLarge := bindingInputTooLarge().Error()
	if active, err := encoder.fieldHeader(0, bindingTagString, 1); active || err == nil || err.Error() != wantTooLarge {
		t.Fatalf("zero field id: active=%t err=%v", active, err)
	}
	if active, err := encoder.fieldHeader(1, bindingTagString, -1); active || err == nil || err.Error() != wantTooLarge {
		t.Fatalf("negative field length: active=%t err=%v", active, err)
	}
	requireReliableBindingErrorKind(t, bindingEmitState(&encoder, 1, 3), bindingInvalidFacts, "unknown state byte")
	var descriptorBuffer bytes.Buffer
	descriptorEncoder := bindingEncoder{writer: &descriptorBuffer}
	requireReliableBindingErrorKind(t, bindingEmitMaterialDescriptor(&descriptorEncoder, 1, 3, nil), bindingInvalidFacts,
		"unknown descriptor state byte")
	if descriptorBuffer.Len() != 0 {
		t.Fatalf("unknown descriptor state wrote %d bytes before refusal", descriptorBuffer.Len())
	}
	requireReliableBindingErrorKind(t, bindingRecordFields(&encoder, 0, resolvedExecution{}, reliableBindingFamily{}, 0, 0),
		bindingInvalidFacts, "unknown record kind")
	if got, ok := bindingCheckedAdd(7, 0, 7); !ok || got != 7 {
		t.Fatalf("checked add at exact limit with zero addition: got=%d ok=%t", got, ok)
	}
	if _, ok := bindingCheckedAdd(7, 1, 7); ok {
		t.Fatal("checked add one over limit was accepted")
	}
}
func TestReliableSubmitBindingRulesWriterFailures(t *testing.T) {
	writeErr := errors.New("synthetic write failure")
	for _, short := range []bool{false, true} {
		writer := &reliableBindingFailWriter{fail: 1, short: short, err: writeErr}
		encoder := bindingEncoder{writer: writer}
		requireReliableBindingErrorKind(t, bindingEmitString(&encoder, 1, "payload"), bindingInvalidFacts,
			"header write failure")
		writer = &reliableBindingFailWriter{fail: 2, short: short, err: writeErr}
		encoder = bindingEncoder{writer: writer}
		requireReliableBindingErrorKind(t, bindingEmitString(&encoder, 1, "payload"), bindingInvalidFacts,
			"payload write failure")
	}
	fullErrorWriter := &reliableBindingFailWriter{fail: 2, fullError: true, err: writeErr}
	fullErrorEncoder := bindingEncoder{writer: fullErrorWriter}
	requireReliableBindingErrorKind(t, bindingEmitString(&fullErrorEncoder, 1, "payload"), bindingInvalidFacts,
		"payload write returning full count with error")
	chunkWriter := &reliableBindingFailWriter{fail: 2, err: writeErr}
	chunkEncoder := bindingEncoder{writer: chunkWriter}
	requireReliableBindingErrorKind(t, bindingEmitString(&chunkEncoder, 1, strings.Repeat("x", 40*1024)),
		bindingInvalidFacts, "chunked string write failure")
	for _, emit := range []struct {
		name string
		call func(*bindingEncoder) error
	}{
		{"i64", func(e *bindingEncoder) error { return bindingEmitI64(e, 1, 7) }},
		{"bool", func(e *bindingEncoder) error { return bindingEmitBool(e, 1, true) }},
		{"state", func(e *bindingEncoder) error { return bindingEmitState(e, 1, bindingStatePresent) }},
		{"digest", func(e *bindingEncoder) error { return bindingEmitDigestOfBytes(e, 1, []byte("x")) }},
		{"map", func(e *bindingEncoder) error { return bindingEmitMap(e, 1, map[string]string{"a": "b"}) }},
	} {
		writer := &reliableBindingFailWriter{fail: 1, err: writeErr}
		encoder := bindingEncoder{writer: writer}
		requireReliableBindingErrorKind(t, emit.call(&encoder), bindingInvalidFacts, emit.name+" write failure")
	}
}
func TestReliableSubmitBindingRulesLengthChecksSeeWriterMutation(t *testing.T) {
	sequence := []string{"a", "b"}
	sequenceWriter := &reliableBindingMutateWriter{mutate: func() { sequence[1] = strings.Repeat("x", 64) }}
	sequenceErr := bindingEmitStringSequence(&bindingEncoder{writer: sequenceWriter}, 2, sequence)
	requireReliableBindingErrorKind(t, sequenceErr, bindingInvalidFacts, "sequence changed while writing")
	values := map[string]string{"a": "b"}
	mapWriter := &reliableBindingMutateWriter{mutate: func() { values["a"] = strings.Repeat("x", 64) }}
	mapErr := bindingEmitMap(&bindingEncoder{writer: mapWriter}, 11, values)
	requireReliableBindingErrorKind(t, mapErr, bindingInvalidFacts, "map changed while writing")
	base, family, _, _, _ := reliableBindingResolvedFixture(t)
	record := reliableBindingCloneResolved(base)
	arguments := record.plan.runtimeCommand.arguments
	recordWriter := &reliableBindingMutateWriter{mutate: func() { arguments[1] = strings.Repeat("x", 64) }}
	recordErr := bindingEmitRecord(&bindingEncoder{writer: recordWriter}, 10, bindingCommandRecord, record, family, 0, 0)
	requireReliableBindingErrorKind(t, recordErr, bindingInvalidFacts, "record changed while writing")
}
func TestReliableSubmitBindingRulesKeyGrammarAndConstructors(t *testing.T) {
	secret := bytes.Repeat([]byte{0x2a}, 32)
	for _, id := range []string{"", "a", "A", "0", "Z", "z", "9", "a.b_c-d", strings.Repeat("a", 64)} {
		key, err := newPrivateBindingKey(id, secret)
		if id == "" {
			requireReliableBindingErrorKind(t, err, bindingInvalidKey, "empty key id")
			continue
		}
		if err != nil || key.id != id || !key.validated {
			t.Fatalf("valid key id %q: id=%q validated=%t err=%v", id, key.id, key.validated, err)
		}
	}
	for _, id := range []string{"-a", ".a", "_a", "a b", "a/b", "a:b", strings.Repeat("a", 65), "é"} {
		_, err := newPrivateBindingKey(id, secret)
		requireReliableBindingErrorKind(t, err, bindingInvalidKey, "invalid key id "+id)
	}
	for _, size := range []int{0, 31, 33, 64} {
		_, err := newPrivateBindingKey("valid-id", bytes.Repeat([]byte{1}, size))
		requireReliableBindingErrorKind(t, err, bindingInvalidKey, "invalid key length")
	}
	for first := 0; first < 256; first++ {
		id := string([]byte{byte(first)})
		key, err := newPrivateBindingKey(id, secret)
		allowed := first >= 'A' && first <= 'Z' || first >= 'a' && first <= 'z' || first >= '0' && first <= '9'
		if allowed {
			if err != nil || key.id != id {
				t.Fatalf("valid first key byte 0x%02x was refused: %v", first, err)
			}
			continue
		}
		requireReliableBindingErrorKind(t, err, bindingInvalidKey, "invalid first key byte")
	}
	for after := 0; after < 256; after++ {
		id := "a" + string([]byte{byte(after)})
		key, err := newPrivateBindingKey(id, secret)
		allowed := after >= 'A' && after <= 'Z' || after >= 'a' && after <= 'z' || after >= '0' && after <= '9'
		allowed = allowed || after == '.' || after == '_' || after == '-'
		if allowed {
			if err != nil || key.id != id {
				t.Fatalf("valid later key byte 0x%02x was refused: %v", after, err)
			}
			continue
		}
		requireReliableBindingErrorKind(t, err, bindingInvalidKey, "invalid later key byte")
	}
	for _, familyCall := range []struct {
		schema, contract string
	}{
		{"", reliableSubmitContract},
		{"other-schema", reliableSubmitContract},
		{reliableSubmitRequestSchema, ""},
		{reliableSubmitRequestSchema, "other-contract"},
	} {
		_, err := newReliableBindingFamily(familyCall.schema, familyCall.contract)
		requireReliableBindingErrorKind(t, err, bindingInvalidFamily, "invalid family constructor")
	}
	family, err := newReliableBindingFamily(reliableSubmitRequestSchema, reliableSubmitContract)
	if err != nil || !family.validated {
		t.Fatalf("valid family constructor: family=%+v err=%v", family, err)
	}
}
func TestReliableSubmitBindingRulesForgedFamilyAndKeyRefusals(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	unvalidatedKey := key
	unvalidatedKey.validated = false
	requireReliableBindingRefusalKind(t, base, family, unvalidatedKey, bindingInvalidKey, "unvalidated key")
	badIDKey := key
	badIDKey.id = "bad key"
	requireReliableBindingRefusalKind(t, base, family, badIDKey, bindingInvalidKey, "forged invalid key id")
	unvalidatedFamily := family
	unvalidatedFamily.validated = false
	requireReliableBindingRefusalKind(t, base, unvalidatedFamily, key, bindingInvalidFamily, "unvalidated family")
	wrongSchema := family
	wrongSchema.schemaVersion = "other-schema"
	requireReliableBindingRefusalKind(t, base, wrongSchema, key, bindingInvalidFamily, "wrong family schema")
	wrongContract := family
	wrongContract.contract = "other-contract"
	requireReliableBindingRefusalKind(t, base, wrongContract, key, bindingInvalidFamily, "wrong family contract")
}
func TestReliableSubmitBindingRulesMaterialBudget(t *testing.T) {
	const primaryLimit int64 = 32 << 20
	const vaultLimit int64 = 256 << 10
	const tlsLimit int64 = (256 << 10) + (256 << 10) + 1
	check := func(name string, want bool, facts resolvedMaterialFacts) {
		t.Helper()
		material := resolvedExecutionMaterial{
			payloadBytes: facts.payloadBytes, runtimeSupportBytes: facts.runtimeSupportBytes,
			mounts: facts.mounts, trust: facts.trust,
		}
		if got := bindingMaterialBudgetValid(resolvedExecution{material: material}); got != want {
			t.Fatalf("%s: material budget valid=%t want %t", name, got, want)
		}
	}
	payload := make([]byte, primaryLimit+1)
	check("payload at limit", true, resolvedMaterialFacts{payloadBytes: payload[:primaryLimit]})
	check("payload over limit", false, resolvedMaterialFacts{payloadBytes: payload})
	check("support over limit", false, resolvedMaterialFacts{runtimeSupportBytes: make([]byte, primaryLimit+1)})
	check("vault CA over limit", false, resolvedMaterialFacts{trust: resolvedTrustMaterial{vaultCACertBytes: make([]byte, vaultLimit+1)}})
	check("TLS bundle at limit", true, resolvedMaterialFacts{trust: resolvedTrustMaterial{workloadTLSBundleBytes: make([]byte, tlsLimit)}})
	check("TLS bundle over limit", false, resolvedMaterialFacts{trust: resolvedTrustMaterial{workloadTLSBundleBytes: make([]byte, tlsLimit+1)}})
	shared := make([]byte, 1<<20)
	entries := make([]validatedMountEntry, 0, 170)
	for range 170 {
		entries = append(entries, validatedMountEntry{name: "x", contents: shared})
	}
	check("aggregate over limit", false, resolvedMaterialFacts{mounts: []validatedMountArchive{{entries: entries}}})
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	over := reliableBindingWithTrust(reliableBindingCloneResolved(base))
	over.material.trust.vaultCACertBytes = make([]byte, vaultLimit+1)
	requireReliableBindingRefusalKind(t, over, family, key, bindingInvalidFacts, "build over material budget")
}
func TestReliableSubmitBindingRulesSourceFacts(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	for _, test := range []struct {
		name   string
		change func(*resolvedExecution)
	}{
		{"blank request schema", func(v *resolvedExecution) { v.plan.requestSchemaVersion = "" }},
		{"whitespace request schema", func(v *resolvedExecution) { v.plan.requestSchemaVersion = "   " }},
		{"blank invocation schema", func(v *resolvedExecution) { v.plan.invocationSchemaVersion = "" }},
		{"whitespace invocation schema", func(v *resolvedExecution) { v.plan.invocationSchemaVersion = "   " }},
		{"zero memory", func(v *resolvedExecution) { v.plan.resources.memoryMB = 0 }},
		{"empty profile image", func(v *resolvedExecution) { v.plan.runtimeProfile.image = "" }},
		{"padded profile image", func(v *resolvedExecution) { v.plan.runtimeProfile.image = " example:tag " }},
		{"unknown profile", func(v *resolvedExecution) {
			v.plan.runtimeProfile.name = "unknown/profile"
			v.plan.authority.runtimeProfileName = "unknown/profile"
		}},
		{"invalid derivation digest", func(v *resolvedExecution) { v.plan.derivationSpecDigest = "not-a-digest" }},
		{"whitespace output id", func(v *resolvedExecution) { v.plan.outputID = "   " }},
		{"invalid artifact digest", func(v *resolvedExecution) {
			v.plan.artifactDigest = "not-a-digest"
			v.plan.semanticEnvironment["EXEC_ARTIFACT_DIGEST"] = v.plan.artifactDigest
		}},
		{"nil primary payload", func(v *resolvedExecution) {
			v.material.payloadBytes = nil
			v.plan.payloadDigest = digestBytes(nil)
		}},
	} {
		changed := reliableBindingCloneResolved(base)
		test.change(&changed)
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, test.name)
	}
	cpuOne := reliableBindingCloneResolved(base)
	cpuOne.plan.resources.cpu = 1
	reliableBindingMustBuild(t, cpuOne, family, key)
	memoryOne := reliableBindingCloneResolved(base)
	memoryOne.plan.resources.memoryMB = 1
	reliableBindingMustBuild(t, memoryOne, family, key)
	invocation := reliableBindingCloneResolved(base)
	invocation.plan.invocationSchemaVersion = "v2-invocation"
	original := reliableBindingMustBuild(t, base, family, key)
	changed := reliableBindingMustBuild(t, invocation, family, key)
	if original.boundPlan.EqualBinding(changed.boundPlan.Binding()) {
		t.Fatal("invocation schema version did not affect the binding")
	}
}
func TestReliableSubmitBindingRulesCommandValidation(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	for _, test := range []struct {
		name   string
		change func(*resolvedExecution)
	}{
		{"foreign executable", func(v *resolvedExecution) { v.plan.runtimeCommand.executable = "/other/bin" }},
		{"short arguments", func(v *resolvedExecution) { v.plan.runtimeCommand.arguments = v.plan.runtimeCommand.arguments[:11] }},
		{"last prefix argument differs", func(v *resolvedExecution) { v.plan.runtimeCommand.arguments[11] = "not--" }},
		{"101 extra arguments", func(v *resolvedExecution) {
			for range 101 {
				v.plan.runtimeCommand.arguments = append(v.plan.runtimeCommand.arguments, "x")
			}
		}},
	} {
		changed := reliableBindingCloneResolved(base)
		test.change(&changed)
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, test.name)
	}
	invalidUTF8 := reliableBindingCloneResolved(base)
	invalidUTF8.plan.runtimeCommand.arguments = append(invalidUTF8.plan.runtimeCommand.arguments, string([]byte{0xff}))
	requireReliableBindingRefusalKind(t, invalidUTF8, family, key, bindingInputTooLarge, "invalid UTF-8 argument")
	boundary := reliableBindingCloneResolved(base)
	for range 100 {
		boundary.plan.runtimeCommand.arguments = append(boundary.plan.runtimeCommand.arguments, "x")
	}
	reliableBindingMustBuild(t, boundary, family, key)
}
func TestReliableSubmitBindingRulesEnvironmentCoherence(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	required := []string{
		"EXEC_ARTIFACT_DIGEST", "EXEC_WORK_DIR", "SERVICE_ID", "VAULT_ADDR",
		"EXEC_WORKLOAD_VAULT_AUTH_MODE", "EXEC_WORKLOAD_VAULT_AUTH_MOUNT",
		"EXEC_WORKLOAD_VAULT_AUTH_ROLE", "EXEC_WORKLOAD_VAULT_JWT_AUDIENCE",
	}
	for _, name := range required {
		changed := reliableBindingCloneResolved(base)
		changed.plan.semanticEnvironment[name] = "wrong-value"
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, "wrong "+name)
	}
	for _, name := range []string{"VAULT_CACERT", "SSL_CERT_FILE"} {
		changed := reliableBindingCloneResolved(base)
		changed.plan.semanticEnvironment[name] = "/unexpected"
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, "unexpected "+name)
	}
	withTrust := reliableBindingWithTrust(reliableBindingCloneResolved(base))
	reliableBindingMustBuild(t, withTrust, family, key)
	for _, test := range []struct {
		name   string
		change func(*resolvedExecution)
	}{
		{"wrong vault CA path", func(v *resolvedExecution) { v.plan.semanticEnvironment["VAULT_CACERT"] = "/wrong/vault-ca" }},
		{"wrong TLS bundle path", func(v *resolvedExecution) { v.plan.semanticEnvironment["SSL_CERT_FILE"] = "/wrong/tls-bundle" }},
		{"missing vault CA key", func(v *resolvedExecution) { delete(v.plan.semanticEnvironment, "VAULT_CACERT") }},
		{"missing TLS bundle key", func(v *resolvedExecution) { delete(v.plan.semanticEnvironment, "SSL_CERT_FILE") }},
	} {
		changed := reliableBindingCloneResolved(withTrust)
		test.change(&changed)
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, test.name)
	}
	control := reliableBindingControlPlane(reliableBindingCloneResolved(base))
	reliableBindingMustBuild(t, control, family, key)
	codexKeys := []string{codexCLIPathEnvKey, codexCredentialSourceEnvKey, codexCredentialVaultSecretPathEnvKey, codexCredentialVaultSecretFieldEnvKey}
	for _, name := range codexKeys {
		changed := reliableBindingCloneResolved(control)
		delete(changed.plan.semanticEnvironment, name)
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, "missing "+name)
		changed = reliableBindingCloneResolved(base)
		changed.plan.semanticEnvironment[name] = "forbidden"
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, "forbidden "+name)
	}
}
func TestReliableSubmitBindingRulesAuthorityCoherence(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	vaultFields := []struct {
		name string
		env  string
		set  func(*resolvedExecution, string)
	}{
		{"address", "VAULT_ADDR", func(v *resolvedExecution, value string) { v.plan.authority.workloadVault.address = value }},
		{"auth mount", "EXEC_WORKLOAD_VAULT_AUTH_MOUNT", func(v *resolvedExecution, value string) { v.plan.authority.workloadVault.authMount = value }},
		{"auth role", "EXEC_WORKLOAD_VAULT_AUTH_ROLE", func(v *resolvedExecution, value string) { v.plan.authority.workloadVault.authRole = value }},
		{"JWT audience", "EXEC_WORKLOAD_VAULT_JWT_AUDIENCE", func(v *resolvedExecution, value string) { v.plan.authority.workloadVault.jwtAudience = value }},
	}
	for _, field := range vaultFields {
		for _, value := range []string{"", " padded "} {
			changed := reliableBindingCloneResolved(base)
			field.set(&changed, value)
			changed.plan.semanticEnvironment[field.env] = value
			requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, field.name)
		}
	}
	wrongMode := reliableBindingCloneResolved(base)
	wrongMode.plan.authority.workloadVault.mode = "other_mode"
	wrongMode.plan.semanticEnvironment["EXEC_WORKLOAD_VAULT_AUTH_MODE"] = "other_mode"
	requireReliableBindingRefusalKind(t, wrongMode, family, key, bindingInvalidFacts, "wrong vault mode")
	badZone := reliableBindingCloneResolved(base)
	badZone.plan.authority.workloadZoneVaultConfigDigest = "not-a-digest"
	requireReliableBindingRefusalKind(t, badZone, family, key, bindingInvalidFacts, "invalid zone vault digest")
	for _, field := range []struct {
		name string
		env  string
		set  func(*resolvedCodexCredentialLocation, string)
	}{
		{"CLI path", codexCLIPathEnvKey, func(loc *resolvedCodexCredentialLocation, value string) { loc.cliPath = value }},
		{"vault secret path", codexCredentialVaultSecretPathEnvKey, func(loc *resolvedCodexCredentialLocation, value string) { loc.vaultSecretPath = value }},
		{"vault secret field", codexCredentialVaultSecretFieldEnvKey, func(loc *resolvedCodexCredentialLocation, value string) { loc.vaultSecretField = value }},
	} {
		for _, value := range []string{"", " padded "} {
			changed := reliableBindingControlPlane(reliableBindingCloneResolved(base))
			field.set(&changed.plan.authority.codexCredential, value)
			changed.plan.semanticEnvironment[field.env] = value
			requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, field.name)
		}
	}
	badSource := reliableBindingControlPlane(reliableBindingCloneResolved(base))
	badSource.plan.authority.codexCredential.credentialSource = "unreviewed_source"
	badSource.plan.semanticEnvironment[codexCredentialSourceEnvKey] = "unreviewed_source"
	requireReliableBindingRefusalKind(t, badSource, family, key, bindingInvalidFacts, "unreviewed codex source")
	inapplicable := reliableBindingCloneResolved(base)
	for _, field := range []struct {
		name string
		set  func(*resolvedCodexCredentialLocation)
	}{
		{"CLI path", func(loc *resolvedCodexCredentialLocation) { loc.cliPath = "/private/cli" }},
		{"credential source", func(loc *resolvedCodexCredentialLocation) { loc.credentialSource = "workload_vault" }},
		{"vault secret path", func(loc *resolvedCodexCredentialLocation) { loc.vaultSecretPath = "secret/data/x" }},
		{"vault secret field", func(loc *resolvedCodexCredentialLocation) { loc.vaultSecretField = "x" }},
	} {
		changed := reliableBindingCloneResolved(inapplicable)
		field.set(&changed.plan.authority.codexCredential)
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, field.name)
	}
	controlNoCodex := reliableBindingControlPlane(reliableBindingCloneResolved(base))
	controlNoCodex.plan.authority.codexCredential = resolvedCodexCredentialLocation{}
	for _, name := range []string{codexCLIPathEnvKey, codexCredentialSourceEnvKey, codexCredentialVaultSecretPathEnvKey, codexCredentialVaultSecretFieldEnvKey} {
		delete(controlNoCodex.plan.semanticEnvironment, name)
	}
	requireReliableBindingRefusalKind(t, controlNoCodex, family, key, bindingInvalidFacts, "control-plane profile without applicable codex")
	applicableDefault := reliableBindingControlPlane(reliableBindingCloneResolved(base))
	applicableDefault.plan.runtimeProfile.name = runtimeProfileDefaultStaticScript
	applicableDefault.plan.authority.runtimeProfileName = runtimeProfileDefaultStaticScript
	requireReliableBindingRefusalKind(t, applicableDefault, family, key, bindingInvalidFacts, "applicable codex on default profile")
	controlNetwork := reliableBindingControlPlane(reliableBindingCloneResolved(base))
	controlNetwork.plan.networkAccess = false
	requireReliableBindingRefusalKind(t, controlNetwork, family, key, bindingInvalidFacts, "control-plane profile without network")
}
func TestReliableSubmitBindingRulesJobEnvelope(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	for _, test := range []struct {
		name   string
		change func(*resolvedJobEnvelope)
	}{
		{"job type", func(job *resolvedJobEnvelope) { job.jobType = "other-type" }},
		{"group name", func(job *resolvedJobEnvelope) { job.groupName = "other-group" }},
		{"group count", func(job *resolvedJobEnvelope) { job.groupCount++ }},
		{"task name", func(job *resolvedJobEnvelope) { job.taskName = "other-task" }},
		{"driver", func(job *resolvedJobEnvelope) { job.driver = "exec" }},
		{"user", func(job *resolvedJobEnvelope) { job.user = "1:1" }},
		{"privileged", func(job *resolvedJobEnvelope) { job.privileged = !job.privileged }},
		{"restart attempts", func(job *resolvedJobEnvelope) { job.restartPolicy.attempts++ }},
		{"restart mode", func(job *resolvedJobEnvelope) { job.restartPolicy.mode = "other" }},
		{"restart interval", func(job *resolvedJobEnvelope) { job.restartPolicy.interval++ }},
		{"restart delay", func(job *resolvedJobEnvelope) { job.restartPolicy.delay++ }},
		{"reschedule attempts", func(job *resolvedJobEnvelope) { job.reschedulePolicy.attempts++ }},
		{"reschedule unlimited", func(job *resolvedJobEnvelope) { job.reschedulePolicy.unlimited = !job.reschedulePolicy.unlimited }},
		{"reschedule delay", func(job *resolvedJobEnvelope) { job.reschedulePolicy.delay++ }},
		{"reschedule delay function", func(job *resolvedJobEnvelope) { job.reschedulePolicy.delayFunction = "linear" }},
		{"reschedule max delay", func(job *resolvedJobEnvelope) { job.reschedulePolicy.maxDelay++ }},
	} {
		changed := reliableBindingCloneResolved(base)
		test.change(&changed.plan.jobEnvelope)
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, test.name)
	}
}
func TestReliableSubmitBindingRulesSupportAndTmpfs(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	noSupport := reliableBindingCloneResolved(base)
	noSupport.material.runtimeSupportBytes = nil
	noSupport.plan.runtimeSupportDigest = digestBytes(nil)
	requireReliableBindingRefusalKind(t, noSupport, family, key, bindingInvalidFacts, "nil runtime support bytes")
	for _, size := range []int64{0, -1} {
		changed := reliableBindingCloneResolved(base)
		changed.plan.runtimeIdentityTmpfsSize = size
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, "nonpositive tmpfs size")
	}
	one := reliableBindingCloneResolved(base)
	one.plan.runtimeIdentityTmpfsSize = 1
	reliableBindingMustBuild(t, one, family, key)
}
func TestReliableSubmitBindingRulesTrustCoherence(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	withTrust := reliableBindingWithTrust(reliableBindingCloneResolved(base))
	reliableBindingMustBuild(t, withTrust, family, key)
	for _, test := range []struct {
		name   string
		change func(*resolvedExecution)
	}{
		{"vault CA flag without bytes", func(v *resolvedExecution) { v.material.trust.vaultCACertBytes = nil }},
		{"TLS flag without bytes", func(v *resolvedExecution) { v.material.trust.workloadTLSBundleBytes = nil }},
		{"flags differ from each other", func(v *resolvedExecution) {
			v.plan.authority.trustMaterial.vaultCACert = false
			v.material.trust.vaultCACertBytes = nil
			delete(v.plan.semanticEnvironment, "VAULT_CACERT")
		}},
	} {
		changed := reliableBindingCloneResolved(withTrust)
		test.change(&changed)
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, test.name)
	}
}
func TestReliableSubmitBindingRulesPlacementAndCapture(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	captured := reliableBindingCloneResolved(base)
	captured.host.stagingRootDir = "/tmp/rules-staging"
	captured.custodyPlacement.stagingRootDir = "/tmp/rules-staging"
	captured.custodyPlacement.resultsRootDir = "/tmp/rules-results"
	captured.host.owner.UID = 1234
	captured.host.owner.GID = 5678
	captured.host.spireSourceDir = "/tmp/rules-spire"
	captured.host.datacenter = "rules-datacenter"
	assessment := reliableBindingMustBuild(t, captured, family, key)
	placement := assessment.placement
	if placement.stagingRootDir != "/tmp/rules-staging" || placement.resultsRootDir != "/tmp/rules-results" ||
		placement.owner.UID != 1234 || placement.owner.GID != 5678 || placement.spireSourceDir != "/tmp/rules-spire" ||
		placement.datacenter != "rules-datacenter" {
		t.Fatalf("captured placement mismatch: %+v", assessment.placement)
	}
	if assessment.material.primary != bindingPresentMaterial(captured.material.payloadBytes) {
		t.Fatalf("captured primary material mismatch: %+v", assessment.material.primary)
	}
	if assessment.material.support != bindingPresentMaterial(captured.material.runtimeSupportBytes) {
		t.Fatalf("captured support material mismatch: %+v", assessment.material.support)
	}
	seen := map[string]bool{}
	for _, prerequisite := range assessment.missingPrerequisites {
		if prerequisite == "" || seen[prerequisite] {
			t.Fatalf("missing prerequisites are empty or duplicated: %q", assessment.missingPrerequisites)
		}
		seen[prerequisite] = true
	}
	archive := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "file", body: []byte("mount"), typeflag: '0', mode: 0o644})
	withMount := reliableBindingCloneResolved(base)
	reliableBindingAttachMount(t, &withMount, archive, "/execution/mounts/rules", withMount.plan.artifactDigest)
	mountAssessment := reliableBindingMustBuild(t, withMount, family, key)
	if len(mountAssessment.material.mounts) != 1 {
		t.Fatalf("captured mount identities: %d", len(mountAssessment.material.mounts))
	}
	mountIdentity := mountAssessment.material.mounts[0]
	planMount := withMount.plan.mounts[0]
	if mountIdentity.requestedArtifactDigest != planMount.artifactDigest ||
		mountIdentity.verifiedArtifactDigest != planMount.verifiedArtifactDigest ||
		mountIdentity.payloadDigest != planMount.payloadDigest ||
		mountIdentity.compressed.state != bindingStatePresent ||
		mountIdentity.compressed.length != int64(len(archive)) ||
		mountIdentity.compressed.digest != sha256.Sum256(archive) {
		t.Fatalf("captured mount identity mismatch: %+v", mountIdentity)
	}
	for _, test := range []struct {
		name   string
		change func(*resolvedExecution)
	}{
		{"mismatched staging roots", func(v *resolvedExecution) { v.custodyPlacement.stagingRootDir = v.host.stagingRootDir + "-other" }},
		{"negative owner UID", func(v *resolvedExecution) { v.host.owner.UID = -1 }},
		{"negative owner GID", func(v *resolvedExecution) { v.host.owner.GID = -1 }},
		{"empty datacenter", func(v *resolvedExecution) { v.host.datacenter = "" }},
		{"padded datacenter", func(v *resolvedExecution) { v.host.datacenter = "dc " }},
		{"empty staging path", func(v *resolvedExecution) {
			v.host.stagingRootDir = ""
			v.custodyPlacement.stagingRootDir = ""
		}},
		{"empty results path", func(v *resolvedExecution) { v.custodyPlacement.resultsRootDir = "" }},
		{"empty spire path", func(v *resolvedExecution) { v.host.spireSourceDir = "" }},
		{"noncanonical results path", func(v *resolvedExecution) { v.custodyPlacement.resultsRootDir = "/tmp/rules-results/../other" }},
	} {
		changed := reliableBindingCloneResolved(captured)
		test.change(&changed)
		requireReliableBindingRefusalKind(t, changed, family, key, bindingInvalidFacts, test.name)
	}
}
func TestReliableSubmitBindingRulesMountsValidation(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	archive := mustRuntimeMountArchiveBytes(t,
		runtimeMountArchiveEntry{name: "dir", typeflag: '5', mode: 0o755},
		runtimeMountArchiveEntry{name: "empty", typeflag: '0', mode: 0o644},
		runtimeMountArchiveEntry{name: "file", body: []byte("content"), typeflag: '0', mode: 0o644},
	)
	mountBase := reliableBindingCloneResolved(base)
	reliableBindingAttachMount(t, &mountBase, archive, "/execution/mounts/rules", mountBase.plan.artifactDigest)
	reliableBindingMustBuild(t, mountBase, family, key)
	readOnly := reliableBindingCloneResolved(mountBase)
	readOnly.plan.mounts[0].readOnly = false
	requireReliableBindingRefusalKind(t, readOnly, family, key, bindingInvalidFacts, "writable mount")
	invalidDigest := reliableBindingCloneResolved(mountBase)
	invalidDigest.plan.mounts[0].artifactDigest = "not-a-digest"
	invalidDigest.plan.mounts[0].verifiedArtifactDigest = "not-a-digest"
	requireReliableBindingRefusalKind(t, invalidDigest, family, key, bindingInvalidFacts, "invalid mount digest")
	emptyTarget := reliableBindingCloneResolved(mountBase)
	emptyTarget.plan.mounts[0].targetPath = ""
	requireReliableBindingRefusalKind(t, emptyTarget, family, key, bindingInvalidFacts, "empty mount target")
	extraEntry := reliableBindingCloneResolved(mountBase)
	extraEntry.material.mounts[0].entries = append(extraEntry.material.mounts[0].entries, validatedMountEntry{name: "extra"})
	requireReliableBindingRefusalKind(t, extraEntry, family, key, bindingInvalidFacts, "extra captured mount entry")
	dirContents := reliableBindingCloneResolved(mountBase)
	dirContents.material.mounts[0].entries[0].contents = []byte{}
	requireReliableBindingRefusalKind(t, dirContents, family, key, bindingInvalidFacts, "directory with captured contents")
	nilRegular := reliableBindingCloneResolved(mountBase)
	nilRegular.material.mounts[0].entries[1].contents = nil
	requireReliableBindingRefusalKind(t, nilRegular, family, key, bindingInvalidFacts, "nil regular file contents")
	materialExtra := reliableBindingCloneResolved(mountBase)
	materialExtra.material.mounts = append(materialExtra.material.mounts, validatedMountArchive{})
	if bindingMountsValid(materialExtra) {
		t.Fatal("bindingMountsValid accepted more material mounts than plan mounts")
	}
	full := reliableBindingCloneResolved(base)
	for index := range 8 {
		target := "/execution/mounts/rules-" + string(rune('a'+index))
		reliableBindingAttachMount(t, &full, archive, target, full.plan.artifactDigest)
	}
	reliableBindingMustBuild(t, full, family, key)
	tooMany := reliableBindingCloneResolved(full)
	reliableBindingAttachMount(t, &tooMany, archive, "/execution/mounts/rules-over", tooMany.plan.artifactDigest)
	requireReliableBindingRefusalKind(t, tooMany, family, key, bindingInvalidFacts, "nine mounts")
}
func TestReliableSubmitBindingRulesMountBudgetSharing(t *testing.T) {
	base, family, key, _, _ := reliableBindingResolvedFixture(t)
	body := make([]byte, 8<<20)
	archive := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "blob", body: body, typeflag: '0', mode: 0o644})
	parsed, _, _, err := validateRuntimeMountArchiveWithinBudgets(archive, maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
		maxRuntimeMountStreamBytes, maxRuntimeMountTotalStreamBytes, maxRuntimeMountEntries, nil)
	if err != nil {
		t.Fatalf("parse 8 MiB mount archive: %v", err)
	}
	newMount := func(payloadDigest string, target string) resolvedMountPlan {
		return resolvedMountPlan{artifactDigest: base.plan.artifactDigest, verifiedArtifactDigest: base.plan.artifactDigest,
			payloadDigest: payloadDigest, targetPath: target, readOnly: true}
	}
	shared := reliableBindingCloneResolved(base)
	for index := range 4 {
		shared.plan.mounts = append(shared.plan.mounts, newMount(digestBytes(archive), "/execution/mounts/budget-"+string(rune('a'+index))))
		shared.material.mounts = append(shared.material.mounts, parsed)
	}
	if !bindingMountsValid(shared) {
		t.Fatal("four 8 MiB mounts within the shared body budget were refused")
	}
	five := reliableBindingCloneResolved(shared)
	five.plan.mounts = append(five.plan.mounts, newMount(digestBytes(archive), "/execution/mounts/budget-e"))
	five.material.mounts = append(five.material.mounts, parsed)
	if bindingMountsValid(five) {
		t.Fatal("five 8 MiB mounts over the shared body budget were accepted")
	}
	overArchive := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "blob", body: make([]byte, (8<<20)+1), typeflag: '0', mode: 0o644})
	overParsed, _, _, err := validateRuntimeMountArchiveWithinBudgets(overArchive, maxRuntimeMountBytes+1,
		maxRuntimeMountTotalBytes, maxRuntimeMountStreamBytes, maxRuntimeMountTotalStreamBytes, maxRuntimeMountEntries, nil)
	if err != nil {
		t.Fatalf("parse over-limit mount archive fixture: %v", err)
	}
	over := reliableBindingCloneResolved(base)
	over.plan.mounts = append(over.plan.mounts, newMount(digestBytes(overArchive), "/execution/mounts/over"))
	over.material.mounts = append(over.material.mounts, overParsed)
	if bindingMountsValid(over) {
		t.Fatal("mount body one byte over the per-mount budget was accepted")
	}
	reliableBindingMustBuild(t, shared, family, key)
}

func TestReliableSubmitBindingRulesMountCompressedLimits(t *testing.T) {
	incompressible := func(size int) []byte {
		body := make([]byte, size)
		var input [8]byte
		for offset, counter := 0, uint64(0); offset < size; counter++ {
			binary.BigEndian.PutUint64(input[:], counter)
			sum := sha256.Sum256(input[:])
			offset += copy(body[offset:], sum[:])
		}
		return body
	}
	archiveFor := func(t *testing.T, bodySize int) ([]byte, validatedMountArchive) {
		t.Helper()
		archiveBytes := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{
			name: "blob", body: incompressible(bodySize), typeflag: '0', mode: 0o644,
		})
		parsed, extractedBytes, _, err := validateRuntimeMountArchiveWithinBudgets(
			archiveBytes, maxRuntimeMountBytes, maxRuntimeMountTotalBytes,
			maxRuntimeMountStreamBytes, maxRuntimeMountTotalStreamBytes, maxRuntimeMountEntries, nil,
		)
		if err != nil {
			t.Fatalf("parse compressed-limit mount archive: %v", err)
		}
		if extractedBytes != int64(bodySize) {
			t.Fatalf("parsed mount body = %d, want %d", extractedBytes, bodySize)
		}
		return archiveBytes, parsed
	}
	attach := func(t *testing.T, resolved *resolvedExecution, archiveBytes []byte,
		parsed validatedMountArchive, target string) {
		t.Helper()
		resolved.plan.mounts = append(resolved.plan.mounts, resolvedMountPlan{
			artifactDigest: resolved.plan.artifactDigest, verifiedArtifactDigest: resolved.plan.artifactDigest,
			payloadDigest: digestBytes(archiveBytes), targetPath: target, readOnly: true,
		})
		resolved.material.mounts = append(resolved.material.mounts, parsed)
	}
	t.Run("per-mount compressed bytes", func(t *testing.T) {
		base, _, _, _, _ := reliableBindingResolvedFixture(t)
		archiveBytes, parsed := archiveFor(t, int(maxRuntimeMountBytes))
		if int64(len(archiveBytes)) <= maxRuntimeMountBytes {
			t.Fatalf("incompressible archive of %d bytes does not exceed the per-mount limit %d",
				len(archiveBytes), maxRuntimeMountBytes)
		}
		over := reliableBindingCloneResolved(base)
		attach(t, &over, archiveBytes, parsed, "/execution/mounts/compressed-over")
		if bindingMountsValid(over) {
			t.Fatal("mount compressed bytes over the per-mount limit were accepted")
		}
		underBytes, underParsed := archiveFor(t, int(maxRuntimeMountBytes)-4096)
		if int64(len(underBytes)) > maxRuntimeMountBytes {
			t.Fatalf("fixture archive of %d bytes exceeds the per-mount limit %d",
				len(underBytes), maxRuntimeMountBytes)
		}
		under := reliableBindingCloneResolved(base)
		attach(t, &under, underBytes, underParsed, "/execution/mounts/compressed-under")
		if !bindingMountsValid(under) {
			t.Fatal("mount compressed bytes under the per-mount limit were refused")
		}
	})
	t.Run("total compressed bytes", func(t *testing.T) {
		base, _, _, _, _ := reliableBindingResolvedFixture(t)
		bodySize := int(maxRuntimeMountTotalBytes / 8)
		archiveBytes, parsed := archiveFor(t, bodySize)
		if int64(len(archiveBytes)) > maxRuntimeMountBytes {
			t.Fatalf("fixture archive of %d bytes exceeds the per-mount limit %d",
				len(archiveBytes), maxRuntimeMountBytes)
		}
		total := int64(len(archiveBytes)) * 8
		if total <= maxRuntimeMountTotalBytes {
			t.Fatalf("fixture total compressed bytes %d does not exceed the total limit %d",
				total, maxRuntimeMountTotalBytes)
		}
		build := func(count int) resolvedExecution {
			resolved := reliableBindingCloneResolved(base)
			for index := 0; index < count; index++ {
				target := "/execution/mounts/compressed-" + string(rune('a'+index))
				attach(t, &resolved, archiveBytes, parsed, target)
			}
			return resolved
		}
		if !bindingMountsValid(build(7)) {
			t.Fatal("seven mounts under the total compressed limit were refused")
		}
		if bindingMountsValid(build(8)) {
			t.Fatal("eight mounts over the total compressed limit were accepted")
		}
	})
}

func TestReliableSubmitBindingRulesDistinctEncodingSlots(t *testing.T) {
	base, family, _, _, _ := reliableBindingResolvedFixture(t)
	archive := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "file", body: []byte("x"), typeflag: '0', mode: 0o644})
	mountResolved := reliableBindingCloneResolved(base)
	reliableBindingAttachMount(t, &mountResolved, archive, "/execution/mounts/slot", mountResolved.plan.artifactDigest)
	mountResolved.plan.mounts[0].verifiedArtifactDigest = labeledDigest("dd")
	mountRecord := reliableBindingEmitRecordFields(t, 12, bindingMountRecord, mountResolved, family)
	requested := string(reliableBindingField(t, mountRecord, 1))
	verified := string(reliableBindingField(t, mountRecord, 2))
	if requested != mountResolved.plan.mounts[0].artifactDigest || verified != labeledDigest("dd") {
		t.Fatalf("mount requested/verified slots: requested=%q verified=%q", requested, verified)
	}
	trustResolved := reliableBindingCloneResolved(base)
	trustResolved.plan.authority.trustMaterial.vaultCACert = true
	trustResolved.plan.authority.trustMaterial.workloadTLSBundle = false
	trustRecord := reliableBindingEmitRecordFields(t, 18, bindingTrustFlagsRecord, trustResolved, family)
	vaultFlag := reliableBindingField(t, trustRecord, 1)
	tlsFlag := reliableBindingField(t, trustRecord, 2)
	if len(vaultFlag) != 1 || vaultFlag[0] != 1 || len(tlsFlag) != 1 || tlsFlag[0] != 0 {
		t.Fatalf("trust flag slots: vault=%v tls=%v", vaultFlag, tlsFlag)
	}
	jobResolved := reliableBindingCloneResolved(base)
	jobResolved.plan.jobEnvelope.restartPolicy = resolvedRestartPolicy{attempts: 11, mode: "restart-mode", interval: 22, delay: 33}
	jobResolved.plan.jobEnvelope.reschedulePolicy = resolvedReschedulePolicy{
		attempts: 44, unlimited: true, delay: 55, delayFunction: "reschedule-mode", maxDelay: 66,
	}
	restartRecord := reliableBindingEmitRecordFields(t, 9, bindingRestartRecord, jobResolved, family)
	if !bytes.Equal(reliableBindingField(t, restartRecord, 1), reliableBindingU64(11)) ||
		string(reliableBindingField(t, restartRecord, 2)) != "restart-mode" ||
		!bytes.Equal(reliableBindingField(t, restartRecord, 3), reliableBindingU64(22)) ||
		!bytes.Equal(reliableBindingField(t, restartRecord, 4), reliableBindingU64(33)) {
		t.Fatal("restart policy slots do not match their fields")
	}
	rescheduleRecord := reliableBindingEmitRecordFields(t, 10, bindingRescheduleRecord, jobResolved, family)
	if !bytes.Equal(reliableBindingField(t, rescheduleRecord, 1), reliableBindingU64(44)) ||
		!bytes.Equal(reliableBindingField(t, rescheduleRecord, 2), []byte{1}) ||
		!bytes.Equal(reliableBindingField(t, rescheduleRecord, 3), reliableBindingU64(55)) ||
		string(reliableBindingField(t, rescheduleRecord, 4)) != "reschedule-mode" ||
		!bytes.Equal(reliableBindingField(t, rescheduleRecord, 5), reliableBindingU64(66)) {
		t.Fatal("reschedule policy slots do not match their fields")
	}
	encoded := reliableBindingCloneResolved(base)
	var first bytes.Buffer
	if err := bindingEncodeCanonical(&bindingEncoder{writer: &first}, encoded, family); err != nil {
		t.Fatal(err)
	}
	encoded.plan.jobEnvelope.reschedulePolicy.attempts = 99
	var second bytes.Buffer
	if err := bindingEncodeCanonical(&bindingEncoder{writer: &second}, encoded, family); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatal("reschedule attempts did not affect canonical bytes")
	}
}
func TestReliableSubmitBindingRulesOrderedMountsAndEntries(t *testing.T) {
	base, family, _, _, _ := reliableBindingResolvedFixture(t)
	resolved := reliableBindingCloneResolved(base)
	archiveA := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "a", body: []byte("A"), typeflag: '0', mode: 0o644})
	archiveB := mustRuntimeMountArchiveBytes(t,
		runtimeMountArchiveEntry{name: "b-longer", body: []byte("BBBB"), typeflag: '0', mode: 0o600},
		runtimeMountArchiveEntry{name: "c", body: []byte("C"), typeflag: '0', mode: 0o644},
	)
	reliableBindingAttachMount(t, &resolved, archiveA, "/execution/mounts/idx-a", resolved.plan.artifactDigest)
	reliableBindingAttachMount(t, &resolved, archiveB, "/execution/mounts/idx-b", resolved.plan.artifactDigest)
	if len(resolved.plan.mounts) != 2 || len(resolved.material.mounts) != 2 {
		t.Fatal("two-mount fixture setup failed")
	}
	var encoded bytes.Buffer
	if err := bindingEmitMountSequence(&bindingEncoder{writer: &encoded}, 12, resolved, family); err != nil {
		t.Fatalf("encode two-mount sequence: %v", err)
	}
	elements := reliableBindingSequence(t, reliableBindingField(t, encoded.Bytes(), 12))
	if len(elements) != 2 {
		t.Fatalf("mount sequence elements: %d", len(elements))
	}
	second := elements[1]
	if got := string(reliableBindingField(t, second, 4)); got != "/execution/mounts/idx-b" {
		t.Fatalf("second mount target: %q", got)
	}
	entrySequence := reliableBindingSequence(t, reliableBindingField(t, second, 7))
	if len(entrySequence) != 2 {
		t.Fatalf("second mount entry records: %d", len(entrySequence))
	}
	if got := string(reliableBindingField(t, entrySequence[0], 1)); got != "b-longer" {
		t.Fatalf("second mount first entry name: %q", got)
	}
	if got := string(reliableBindingField(t, entrySequence[1], 1)); got != "c" {
		t.Fatalf("second mount second entry name: %q", got)
	}
}
func TestReliableSubmitBindingRulesMapKeysSorted(t *testing.T) {
	values := map[string]string{"z": "1", "a": "2", "m": "3", "b": "4", "y": "5", "c": "6", "x": "7", "d": "8"}
	var first []byte
	for attempt := range 32 {
		var encoded bytes.Buffer
		if err := bindingEmitMap(&bindingEncoder{writer: &encoded}, 11, values); err != nil {
			t.Fatalf("encode map attempt %d: %v", attempt, err)
		}
		if attempt == 0 {
			first = bytes.Clone(encoded.Bytes())
			continue
		}
		if !bytes.Equal(first, encoded.Bytes()) {
			t.Fatalf("map key order changed between calls on attempt %d", attempt)
		}
	}
}
