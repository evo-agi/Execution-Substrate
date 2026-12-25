package outsideobserverprotocol

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const (
	fuzzHashedMaxI64                  = int64(9_223_372_036_854_775_807)
	fuzzHashedMinI64                  = int64(-9_223_372_036_854_775_808)
	fuzzHashedMaxPID                  = int64(4_294_967_295)
	fuzzHashedMaxSeq                  = int64(16_384)
	fuzzHashedMaxEvidencePayloadBytes = int64(2_097_152)
	fuzzHashedMaxEvidenceFrameBytes   = int64(2_162_688)
	fuzzHashedMaxJournalFrameChars    = 2_883_584
)

const (
	fuzzHashedContentText = iota
	fuzzHashedContentNumber
	fuzzHashedContentOmit
	fuzzHashedContentModeCount
)

const (
	fuzzHashedEncodingCanonical = iota
	fuzzHashedEncodingStandard
	fuzzHashedEncodingRawStandard
	fuzzHashedEncodingURLPadded
	fuzzHashedEncodingLineBreak
	fuzzHashedEncodingTrailingBits
	fuzzHashedEncodingCount
)

func fuzzHashedStructural(field string) string {
	return structuralError(field).Error()
}

type hashedFieldSpec struct {
	key            string
	payloadKind    string
	specialPayload bool
	goodText       func(text string, base any) bool
	goodNumber     func(number int64, base any) bool
	goodBuilt      func(top map[string]any) bool
	goodValue      func(tb testing.TB, base any) (any, bool)
	badValue       func(tb testing.TB, base any) any
	extras         []string
}

type hashedFormatSpec struct {
	name   string
	shape  protocolFuzzShape
	base   func(tb testing.TB) map[string]any
	fields []hashedFieldSpec
	hashes []string
}

type hashedMutation struct {
	mode         uint8
	text         string
	number       int64
	explicit     bool
	value        any
	payloadBytes []byte
	encoding     uint8
}

type hashedBuilt struct {
	raw              []byte
	top              map[string]any
	good             bool
	omitted          bool
	specialPayload   bool
	payloadCanonical bool
}

func fuzzHashedFormats() []hashedFormatSpec {
	return []hashedFormatSpec{
		{
			name: "EvidenceFrame",
			base: func(tb testing.TB) map[string]any {
				return testFrame(tb, "SupervisorStarted")
			},
			fields: fuzzHashedEvidenceFields(),
			hashes: []string{"payload_sha256", "record_hash"},
		},
		{
			name:   "JournalHeader",
			base:   testHeader,
			fields: fuzzHashedHeaderFields(),
			hashes: []string{"session_binding_sha256", "journal_identity_sha256"},
		},
		{
			name:   "JournalFrame",
			base:   testJournalFrame,
			fields: fuzzHashedJournalFrameFields(),
			hashes: []string{"frame_sha256"},
		},
		{
			name:   "JournalCommit",
			base:   testCommit,
			fields: fuzzHashedCommitFields(),
			hashes: []string{"commit_hash", "commit_id"},
		},
	}
}

func fuzzField(key, payloadKind string, spec hashedFieldSpec) hashedFieldSpec {
	spec.key = key
	spec.payloadKind = payloadKind
	return spec
}

func fuzzSameText(text string, base any) bool {
	current, ok := base.(string)
	return ok && text == current
}

func fuzzSameNumber(number int64, base any) bool {
	current, ok := fuzzHashedNumber(base)
	return ok && number == current
}

func fuzzAnyNumber(int64, any) bool {
	return true
}

func fuzzGoodNumberRange(low, high int64) func(int64, any) bool {
	return func(number int64, _ any) bool {
		return number >= low && number <= high
	}
}

func fuzzGoodASCII(maxLength int, printable bool) func(string, any) bool {
	return func(text string, _ any) bool {
		if len(text) < 1 || len(text) > maxLength {
			return false
		}
		for i := 0; i < len(text); i++ {
			if text[i] > 0x7f {
				return false
			}
			if printable && (text[i] < 0x20 || text[i] > 0x7e) {
				return false
			}
		}
		return true
	}
}

func fuzzGoodASCIIID(text string, _ any) bool {
	if len(text) < 1 || len(text) > 128 {
		return false
	}
	first := text[0]
	if !((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')) {
		return false
	}
	for i := 1; i < len(text); i++ {
		ch := text[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			continue
		}
		return false
	}
	return true
}

func fuzzGoodHex(length int) func(string, any) bool {
	return func(text string, _ any) bool {
		if len(text) != length {
			return false
		}
		for i := 0; i < len(text); i++ {
			ch := text[i]
			if (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') {
				continue
			}
			return false
		}
		return true
	}
}

func fuzzGoodEnum(values ...string) func(string, any) bool {
	return func(text string, _ any) bool {
		for _, value := range values {
			if text == value {
				return true
			}
		}
		return false
	}
}

func fuzzHashedNumber(value any) (int64, bool) {
	switch number := value.(type) {
	case int:
		return int64(number), true
	case int64:
		return number, true
	default:
		return 0, false
	}
}

func fuzzNoAlternative(testing.TB, any) (any, bool) {
	return nil, false
}

func fuzzAlternative(value any) func(testing.TB, any) (any, bool) {
	return func(testing.TB, any) (any, bool) {
		return value, true
	}
}

func fuzzOtherHashAlternative(tb testing.TB, base any) (any, bool) {
	tb.Helper()
	current, ok := base.(string)
	if !ok {
		tb.Fatalf("hash baseline is %T, want string", base)
	}
	if current == testZeroHash {
		return testOneHash, true
	}
	return testZeroHash, true
}

func fuzzBoundedAlternative(low, high int64) func(testing.TB, any) (any, bool) {
	return func(tb testing.TB, base any) (any, bool) {
		tb.Helper()
		current, ok := fuzzHashedNumber(base)
		if !ok {
			tb.Fatalf("number baseline is %T, want integer", base)
		}
		if current < high {
			return current + 1, true
		}
		if current > low {
			return current - 1, true
		}
		return nil, false
	}
}

func fuzzBadConst(value any) func(testing.TB, any) any {
	return func(testing.TB, any) any {
		return value
	}
}

func fuzzBadBelow(low int64) func(testing.TB, any) any {
	return func(testing.TB, any) any {
		return low - 1
	}
}

func fuzzBadOtherHash(tb testing.TB, base any) any {
	tb.Helper()
	current, ok := base.(string)
	if !ok {
		tb.Fatalf("hash baseline is %T, want string", base)
	}
	if current == testZeroHash {
		return testOneHash
	}
	return testZeroHash
}

func fuzzBadToggleBool(tb testing.TB, base any) any {
	tb.Helper()
	current, ok := base.(bool)
	if !ok {
		tb.Fatalf("boolean baseline is %T, want bool", base)
	}
	return !current
}

func fuzzBadAppendEquals(tb testing.TB, base any) any {
	tb.Helper()
	current, ok := base.(string)
	if !ok {
		tb.Fatalf("base64 baseline is %T, want string", base)
	}
	return current + "="
}

func fuzzHashedGetString(obj map[string]any, key string) (string, bool) {
	value, ok := obj[key].(string)
	return value, ok
}

func fuzzHashedGetInt(obj map[string]any, key string) (int64, bool) {
	return fuzzHashedNumber(obj[key])
}

func fuzzHashedGetBool(obj map[string]any, key string) (bool, bool) {
	value, ok := obj[key].(bool)
	return value, ok
}

func fuzzHashedExactKeys(obj map[string]any, keys ...string) bool {
	if len(obj) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := obj[key]; !ok {
			return false
		}
	}
	return true
}

func fuzzHashedHexField(obj map[string]any, key string, length int) bool {
	text, ok := fuzzHashedGetString(obj, key)
	return ok && fuzzGoodHex(length)(text, nil)
}

func fuzzHashedASCIIIDField(obj map[string]any, key string) bool {
	text, ok := fuzzHashedGetString(obj, key)
	return ok && fuzzGoodASCIIID(text, nil)
}

func fuzzHashedASCIIField(obj map[string]any, key string, maxLength int, printable bool) bool {
	text, ok := fuzzHashedGetString(obj, key)
	return ok && fuzzGoodASCII(maxLength, printable)(text, nil)
}

func fuzzHashedConvertValue(value any) (any, bool) {
	switch x := value.(type) {
	case canonicalInteger:
		number, err := strconv.ParseInt(string(x), 10, 64)
		if err != nil {
			return nil, false
		}
		return number, true
	case string, bool, nil:
		return x, true
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			converted, ok := fuzzHashedConvertValue(item)
			if !ok {
				return nil, false
			}
			out[i] = converted
		}
		return out, true
	case map[string]any:
		out := make(map[string]any, len(x))
		for key, item := range x {
			converted, ok := fuzzHashedConvertValue(item)
			if !ok {
				return nil, false
			}
			out[key] = converted
		}
		return out, true
	default:
		return nil, false
	}
}

func fuzzHashedCanonicalObject(raw []byte) (map[string]any, bool) {
	value, err := parseCanonicalV2(raw)
	if err != nil {
		return nil, false
	}
	converted, ok := fuzzHashedConvertValue(value)
	if !ok {
		return nil, false
	}
	obj, ok := converted.(map[string]any)
	return obj, ok
}

func fuzzHashedValidPayload(kind string, obj map[string]any, previousHash string) bool {
	schema, ok := fuzzHashedGetString(obj, "schema")
	if !ok || schema != kind {
		return false
	}
	switch kind {
	case "SupervisorStarted":
		if !fuzzHashedExactKeys(obj, "schema", "parent_pid", "pid", "process_group_id",
			"proc_start_token", "pid_namespace_device", "pid_namespace_inode",
			"mount_namespace_device", "mount_namespace_inode", "executable_sha256",
			"pidfd_bound", "execution_authority_digest") {
			return false
		}
		parentPID, ok := fuzzHashedGetInt(obj, "parent_pid")
		if !ok || parentPID != 1 {
			return false
		}
		pid, ok := fuzzHashedGetInt(obj, "pid")
		if !ok || pid < 2 || pid > fuzzHashedMaxPID {
			return false
		}
		group, ok := fuzzHashedGetInt(obj, "process_group_id")
		if !ok || group != pid {
			return false
		}
		if !fuzzHashedASCIIField(obj, "proc_start_token", 256, false) {
			return false
		}
		for _, key := range []string{
			"pid_namespace_device", "pid_namespace_inode",
			"mount_namespace_device", "mount_namespace_inode",
		} {
			value, ok := fuzzHashedGetInt(obj, key)
			if !ok || value < 0 || value > fuzzHashedMaxI64 {
				return false
			}
		}
		if !fuzzHashedHexField(obj, "executable_sha256", 64) {
			return false
		}
		bound, ok := fuzzHashedGetBool(obj, "pidfd_bound")
		if !ok || !bound {
			return false
		}
		return fuzzHashedHexField(obj, "execution_authority_digest", 64)
	case "SupervisorExitObserved":
		if !fuzzHashedExactKeys(obj, "schema", "pid", "proc_start_token",
			"wait_code_kind", "exit_code", "signal", "core_dumped",
			"observed_by_pid", "identity_match") {
			return false
		}
		pid, ok := fuzzHashedGetInt(obj, "pid")
		if !ok || pid < 2 || pid > fuzzHashedMaxPID {
			return false
		}
		if !fuzzHashedASCIIField(obj, "proc_start_token", 256, true) {
			return false
		}
		waitKind, ok := fuzzHashedGetString(obj, "wait_code_kind")
		if !ok || (waitKind != "exited" && waitKind != "signaled") {
			return false
		}
		if waitKind == "exited" {
			exitCode, ok := fuzzHashedGetInt(obj, "exit_code")
			if !ok || exitCode < 0 || exitCode > 255 {
				return false
			}
			if obj["signal"] != nil {
				return false
			}
			coreDumped, ok := fuzzHashedGetBool(obj, "core_dumped")
			if !ok || coreDumped {
				return false
			}
		} else {
			if obj["exit_code"] != nil {
				return false
			}
			signal, ok := fuzzHashedGetInt(obj, "signal")
			if !ok || signal < 1 || signal > 64 {
				return false
			}
			if _, ok := fuzzHashedGetBool(obj, "core_dumped"); !ok {
				return false
			}
		}
		observedBy, ok := fuzzHashedGetInt(obj, "observed_by_pid")
		if !ok || observedBy != 1 {
			return false
		}
		identityMatch, ok := fuzzHashedGetBool(obj, "identity_match")
		return ok && identityMatch
	case "SupervisorReaped":
		if !fuzzHashedExactKeys(obj, "schema", "pid", "proc_start_token",
			"pidfd_bound", "reap_count", "wait_owner_pid", "terminal_status_sha256") {
			return false
		}
		pid, ok := fuzzHashedGetInt(obj, "pid")
		if !ok || pid < 2 || pid > fuzzHashedMaxPID {
			return false
		}
		if !fuzzHashedASCIIField(obj, "proc_start_token", 256, true) {
			return false
		}
		bound, ok := fuzzHashedGetBool(obj, "pidfd_bound")
		if !ok || !bound {
			return false
		}
		reapCount, ok := fuzzHashedGetInt(obj, "reap_count")
		if !ok || reapCount != 1 {
			return false
		}
		waitOwner, ok := fuzzHashedGetInt(obj, "wait_owner_pid")
		if !ok || waitOwner != 1 {
			return false
		}
		return fuzzHashedHexField(obj, "terminal_status_sha256", 64)
	case "NamespaceDrained":
		if !fuzzHashedExactKeys(obj, "schema", "supervisor_pid", "term_signal_count",
			"kill_signal_count", "reaped_descendant_count", "remaining_pids",
			"waitid_all_result") {
			return false
		}
		supervisor, ok := fuzzHashedGetInt(obj, "supervisor_pid")
		if !ok || supervisor < 2 || supervisor > fuzzHashedMaxPID {
			return false
		}
		for _, key := range []string{
			"term_signal_count", "kill_signal_count", "reaped_descendant_count",
		} {
			value, ok := fuzzHashedGetInt(obj, key)
			if !ok || value < 0 || value > fuzzHashedMaxI64 {
				return false
			}
		}
		remaining, ok := obj["remaining_pids"].([]any)
		if !ok || len(remaining) != 0 {
			return false
		}
		waitResult, ok := fuzzHashedGetString(obj, "waitid_all_result")
		return ok && waitResult == "ECHILD"
	case "SourceComplete":
		if !fuzzHashedExactKeys(obj, "schema", "result_kind",
			"supervisor_terminal_status_sha256", "supervisor_reaped_once",
			"namespace_drained", "last_nonfinal_record_hash", "evidence_failure",
			"terminal_reason") {
			return false
		}
		resultKind, ok := fuzzHashedGetString(obj, "result_kind")
		if !ok || !fuzzGoodEnum("success", "supervisor_failure", "observer_failure")(resultKind, nil) {
			return false
		}
		if !fuzzHashedHexField(obj, "supervisor_terminal_status_sha256", 64) {
			return false
		}
		reapedOnce, ok := fuzzHashedGetBool(obj, "supervisor_reaped_once")
		if !ok || !reapedOnce {
			return false
		}
		drained, ok := fuzzHashedGetBool(obj, "namespace_drained")
		if !ok || !drained {
			return false
		}
		lastHash, ok := fuzzHashedGetString(obj, "last_nonfinal_record_hash")
		if !ok || !fuzzGoodHex(64)(lastHash, nil) || lastHash != previousHash {
			return false
		}
		failure, ok := fuzzHashedGetBool(obj, "evidence_failure")
		if !ok {
			return false
		}
		if resultKind == "success" && failure {
			return false
		}
		return fuzzHashedASCIIField(obj, "terminal_reason", 256, true)
	default:
		return false
	}
}

func fuzzHashedValidEmbeddedFrame(raw []byte) (string, int64, string, string, bool) {
	obj, ok := fuzzHashedCanonicalObject(raw)
	if !ok {
		return "", 0, "", "", false
	}
	if !fuzzHashedExactKeys(obj, "schema", "version", "run_id", "entry_digest",
		"permit_digest", "source_instance_id", "epoch", "sequence", "producer_role",
		"qualified_clock_ref", "observed_time", "previous_record_hash", "payload_type",
		"payload_length", "payload_sha256", "payload", "record_hash") {
		return "", 0, "", "", false
	}
	schema, ok := fuzzHashedGetString(obj, "schema")
	if !ok || schema != "EvidenceFrame" {
		return "", 0, "", "", false
	}
	version, ok := fuzzHashedGetInt(obj, "version")
	if !ok || version != 1 {
		return "", 0, "", "", false
	}
	if !fuzzHashedASCIIIDField(obj, "run_id") || !fuzzHashedASCIIIDField(obj, "source_instance_id") ||
		!fuzzHashedASCIIIDField(obj, "qualified_clock_ref") {
		return "", 0, "", "", false
	}
	if !fuzzHashedHexField(obj, "entry_digest", 64) || !fuzzHashedHexField(obj, "permit_digest", 64) {
		return "", 0, "", "", false
	}
	epoch, ok := fuzzHashedGetInt(obj, "epoch")
	if !ok || epoch < 1 || epoch > fuzzHashedMaxI64 {
		return "", 0, "", "", false
	}
	sequence, ok := fuzzHashedGetInt(obj, "sequence")
	if !ok || sequence < 1 || sequence > fuzzHashedMaxSeq {
		return "", 0, "", "", false
	}
	producer, ok := fuzzHashedGetString(obj, "producer_role")
	if !ok || producer != "es/outsideobserver" {
		return "", 0, "", "", false
	}
	if _, ok := fuzzHashedGetInt(obj, "observed_time"); !ok {
		return "", 0, "", "", false
	}
	previous, ok := fuzzHashedGetString(obj, "previous_record_hash")
	if !ok || !fuzzGoodHex(64)(previous, nil) {
		return "", 0, "", "", false
	}
	if sequence == 1 && previous != testZeroHash {
		return "", 0, "", "", false
	}
	payloadType, ok := fuzzHashedGetString(obj, "payload_type")
	if !ok || !fuzzGoodEnum("SupervisorStarted", "SupervisorExitObserved", "SupervisorReaped",
		"NamespaceDrained", "SourceComplete")(payloadType, nil) {
		return "", 0, "", "", false
	}
	payloadLength, ok := fuzzHashedGetInt(obj, "payload_length")
	if !ok || payloadLength < 0 || payloadLength > fuzzHashedMaxEvidencePayloadBytes {
		return "", 0, "", "", false
	}
	payloadHash, ok := fuzzHashedGetString(obj, "payload_sha256")
	if !ok || !fuzzGoodHex(64)(payloadHash, nil) {
		return "", 0, "", "", false
	}
	recordHash, ok := fuzzHashedGetString(obj, "record_hash")
	if !ok || !fuzzGoodHex(64)(recordHash, nil) {
		return "", 0, "", "", false
	}
	payloadText, ok := fuzzHashedGetString(obj, "payload")
	if !ok {
		return "", 0, "", "", false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadText)
	if err != nil || base64.RawURLEncoding.EncodeToString(payloadBytes) != payloadText {
		return "", 0, "", "", false
	}
	if int64(len(payloadBytes)) != payloadLength {
		return "", 0, "", "", false
	}
	payloadObj, ok := fuzzHashedCanonicalObject(payloadBytes)
	if !ok || !fuzzHashedValidPayload(payloadType, payloadObj, previous) {
		return "", 0, "", "", false
	}
	if payloadHash != testDomain("R6J-OBS-PAYLOAD/v1", payloadBytes) {
		return "", 0, "", "", false
	}
	core := make(map[string]any, len(obj)-1)
	for key, value := range obj {
		if key != "record_hash" {
			core[key] = value
		}
	}
	coreBytes, err := encodeCanonicalV2(core)
	if err != nil || recordHash != testDomain("R6J-OBS-RECORD/v1", coreBytes) {
		return "", 0, "", "", false
	}
	kind := "EVIDENCE"
	if payloadType == "SourceComplete" {
		failure, ok := fuzzHashedGetBool(payloadObj, "evidence_failure")
		if !ok {
			return "", 0, "", "", false
		}
		if failure {
			kind = "ABORT"
		} else {
			kind = "COMPLETE"
		}
	}
	return payloadType, sequence, kind, recordHash, true
}

func fuzzHashedJournalFrameAccepted(top map[string]any) bool {
	schema, ok := fuzzHashedGetString(top, "schema")
	if !ok || schema != "JournalFrame" {
		return false
	}
	version, ok := fuzzHashedGetInt(top, "version")
	if !ok || version != 2 {
		return false
	}
	text, ok := fuzzHashedGetString(top, "exact_frame_bytes_b64url")
	if !ok || len(text) > fuzzHashedMaxJournalFrameChars {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != text {
		return false
	}
	if len(decoded) < 1 || int64(len(decoded)) > fuzzHashedMaxEvidenceFrameBytes {
		return false
	}
	payloadType, sequence, kind, recordHash, ok := fuzzHashedValidEmbeddedFrame(decoded)
	if !ok {
		return false
	}
	evidenceHash, ok := fuzzHashedGetString(top, "evidence_record_hash")
	if !ok || evidenceHash != recordHash {
		return false
	}
	outerPayload, ok := fuzzHashedGetString(top, "payload_type")
	if !ok || outerPayload != payloadType {
		return false
	}
	sourceSequence, ok := fuzzHashedGetInt(top, "source_sequence")
	if !ok || sourceSequence != sequence {
		return false
	}
	transactionSequence, ok := fuzzHashedGetInt(top, "transaction_sequence")
	if !ok || transactionSequence != sequence {
		return false
	}
	transactionKind, ok := fuzzHashedGetString(top, "transaction_kind")
	if !ok || transactionKind != kind {
		return false
	}
	frameLength, ok := fuzzHashedGetInt(top, "frame_length")
	if !ok || frameLength != int64(len(decoded)) {
		return false
	}
	frameHash, ok := fuzzHashedGetString(top, "frame_sha256")
	if !ok || frameHash != testDomain("R6J-JOURNAL-FRAME/v2", decoded) {
		return false
	}
	return true
}

func fuzzHashedOtherEmbeddedFrame(tb testing.TB, base any) (any, bool) {
	tb.Helper()
	frame := testFrame(tb, "SupervisorStarted")
	frame["run_id"] = "stage-b"
	closeoutRefreshRecordHash(tb, frame)
	return base64.RawURLEncoding.EncodeToString(testJSON(tb, frame)), true
}

func fuzzHashedEvidenceFields() []hashedFieldSpec {
	fields := []hashedFieldSpec{
		fuzzField("schema", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("version", "", hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadConst(int64(2)),
		}),
		fuzzField("run_id", "", hashedFieldSpec{
			goodText: fuzzGoodASCIIID, goodValue: fuzzAlternative("stage-b"), badValue: fuzzBadConst("Bad Value!"),
		}),
		fuzzField("entry_digest", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("permit_digest", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("source_instance_id", "", hashedFieldSpec{
			goodText: fuzzGoodASCIIID, goodValue: fuzzAlternative("source-2"), badValue: fuzzBadConst("Bad Value!"),
		}),
		fuzzField("epoch", "", hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(1, fuzzHashedMaxI64),
			goodValue:  fuzzBoundedAlternative(1, fuzzHashedMaxI64),
			badValue:   fuzzBadConst(int64(0)),
		}),
		fuzzField("sequence", "", hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(1, fuzzHashedMaxSeq),
			goodValue:  fuzzBoundedAlternative(1, fuzzHashedMaxSeq),
			badValue:   fuzzBadConst(int64(0)),
		}),
		fuzzField("producer_role", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("qualified_clock_ref", "", hashedFieldSpec{
			goodText: fuzzGoodASCIIID, goodValue: fuzzAlternative("clock-2"), badValue: fuzzBadConst("Bad Value!"),
		}),
		fuzzField("observed_time", "", hashedFieldSpec{
			goodNumber: fuzzAnyNumber,
			goodValue:  fuzzBoundedAlternative(fuzzHashedMinI64, fuzzHashedMaxI64),
			badValue:   fuzzBadConst("x"),
		}),
		fuzzField("previous_record_hash", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("x"),
			extras: []string{fuzzHashedStructural("initial previous_record_hash")},
		}),
		fuzzField("payload_type", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
			extras: []string{fuzzHashedStructural("field set"), fuzzHashedStructural("schema")},
		}),
		fuzzField("payload_length", "", hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadConst(int64(-1)),
		}),
		fuzzField("payload_sha256", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadOtherHash,
		}),
		fuzzField("payload", "", hashedFieldSpec{
			specialPayload: true, goodValue: fuzzNoAlternative, badValue: fuzzBadConst(nil),
		}),
		fuzzField("record_hash", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadOtherHash,
		}),
	}
	fields = append(fields, fuzzSupervisorStartedFields()...)
	fields = append(fields, fuzzSupervisorExitFields()...)
	fields = append(fields, fuzzSupervisorReapedFields()...)
	fields = append(fields, fuzzNamespaceDrainedFields()...)
	fields = append(fields, fuzzSourceCompleteFields()...)
	return fields
}

func fuzzSupervisorStartedFields() []hashedFieldSpec {
	const kind = "SupervisorStarted"
	return []hashedFieldSpec{
		fuzzField("schema", kind, hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("parent_pid", kind, hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadBelow(1),
		}),
		fuzzField("pid", kind, hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadBelow(2),
			extras: []string{fuzzHashedStructural("process_group_id")},
		}),
		fuzzField("process_group_id", kind, hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadBelow(2),
		}),
		fuzzField("proc_start_token", kind, hashedFieldSpec{
			goodText: fuzzGoodASCII(256, false), goodValue: fuzzAlternative("43"), badValue: fuzzBadConst("é"),
		}),
		fuzzField("pid_namespace_device", kind, hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(0, fuzzHashedMaxI64),
			goodValue:  fuzzBoundedAlternative(0, fuzzHashedMaxI64),
			badValue:   fuzzBadConst(int64(-1)),
		}),
		fuzzField("pid_namespace_inode", kind, hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(0, fuzzHashedMaxI64),
			goodValue:  fuzzBoundedAlternative(0, fuzzHashedMaxI64),
			badValue:   fuzzBadConst(int64(-1)),
		}),
		fuzzField("mount_namespace_device", kind, hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(0, fuzzHashedMaxI64),
			goodValue:  fuzzBoundedAlternative(0, fuzzHashedMaxI64),
			badValue:   fuzzBadConst(int64(-1)),
		}),
		fuzzField("mount_namespace_inode", kind, hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(0, fuzzHashedMaxI64),
			goodValue:  fuzzBoundedAlternative(0, fuzzHashedMaxI64),
			badValue:   fuzzBadConst(int64(-1)),
		}),
		fuzzField("executable_sha256", kind, hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("pidfd_bound", kind, hashedFieldSpec{
			goodValue: fuzzNoAlternative, badValue: fuzzBadToggleBool,
		}),
		fuzzField("execution_authority_digest", kind, hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
	}
}

func fuzzSupervisorExitFields() []hashedFieldSpec {
	const kind = "SupervisorExitObserved"
	return []hashedFieldSpec{
		fuzzField("schema", kind, hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("pid", kind, hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(2, fuzzHashedMaxPID),
			goodValue:  fuzzBoundedAlternative(2, fuzzHashedMaxPID),
			badValue:   fuzzBadConst(int64(1)),
		}),
		fuzzField("proc_start_token", kind, hashedFieldSpec{
			goodText: fuzzGoodASCII(256, true), goodValue: fuzzAlternative("43"),
			badValue: fuzzBadConst("\x01"),
		}),
		fuzzField("wait_code_kind", kind, hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
			extras: []string{fuzzHashedStructural("exit_code")},
		}),
		fuzzField("exit_code", kind, hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(0, 255),
			goodValue:  fuzzBoundedAlternative(0, 255),
			badValue:   fuzzBadBelow(0),
		}),
		fuzzField("signal", kind, hashedFieldSpec{
			goodValue: fuzzNoAlternative, badValue: fuzzBadConst(int64(1)),
		}),
		fuzzField("core_dumped", kind, hashedFieldSpec{
			goodValue: fuzzNoAlternative, badValue: fuzzBadToggleBool,
		}),
		fuzzField("observed_by_pid", kind, hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadBelow(1),
		}),
		fuzzField("identity_match", kind, hashedFieldSpec{
			goodValue: fuzzNoAlternative, badValue: fuzzBadToggleBool,
		}),
	}
}

func fuzzSupervisorReapedFields() []hashedFieldSpec {
	const kind = "SupervisorReaped"
	return []hashedFieldSpec{
		fuzzField("schema", kind, hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("pid", kind, hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(2, fuzzHashedMaxPID),
			goodValue:  fuzzBoundedAlternative(2, fuzzHashedMaxPID),
			badValue:   fuzzBadConst(int64(1)),
		}),
		fuzzField("proc_start_token", kind, hashedFieldSpec{
			goodText: fuzzGoodASCII(256, true), goodValue: fuzzAlternative("43"),
			badValue: fuzzBadConst("\x01"),
		}),
		fuzzField("pidfd_bound", kind, hashedFieldSpec{
			goodValue: fuzzNoAlternative, badValue: fuzzBadToggleBool,
		}),
		fuzzField("reap_count", kind, hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadBelow(1),
		}),
		fuzzField("wait_owner_pid", kind, hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadBelow(1),
		}),
		fuzzField("terminal_status_sha256", kind, hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
	}
}

func fuzzNamespaceDrainedFields() []hashedFieldSpec {
	const kind = "NamespaceDrained"
	return []hashedFieldSpec{
		fuzzField("schema", kind, hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("supervisor_pid", kind, hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(2, fuzzHashedMaxPID),
			goodValue:  fuzzBoundedAlternative(2, fuzzHashedMaxPID),
			badValue:   fuzzBadConst(int64(1)),
		}),
		fuzzField("term_signal_count", kind, hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(0, fuzzHashedMaxI64),
			goodValue:  fuzzBoundedAlternative(0, fuzzHashedMaxI64),
			badValue:   fuzzBadConst(int64(-1)),
		}),
		fuzzField("kill_signal_count", kind, hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(0, fuzzHashedMaxI64),
			goodValue:  fuzzBoundedAlternative(0, fuzzHashedMaxI64),
			badValue:   fuzzBadConst(int64(-1)),
		}),
		fuzzField("reaped_descendant_count", kind, hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(0, fuzzHashedMaxI64),
			goodValue:  fuzzBoundedAlternative(0, fuzzHashedMaxI64),
			badValue:   fuzzBadConst(int64(-1)),
		}),
		fuzzField("remaining_pids", kind, hashedFieldSpec{
			goodValue: fuzzNoAlternative, badValue: fuzzBadConst([]any{int64(1)}),
		}),
		fuzzField("waitid_all_result", kind, hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
	}
}

func fuzzSourceCompleteFields() []hashedFieldSpec {
	const kind = "SourceComplete"
	return []hashedFieldSpec{
		fuzzField("schema", kind, hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("result_kind", kind, hashedFieldSpec{
			goodText:  fuzzGoodEnum("success", "supervisor_failure", "observer_failure"),
			goodValue: fuzzAlternative("supervisor_failure"), badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("supervisor_terminal_status_sha256", kind, hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("supervisor_reaped_once", kind, hashedFieldSpec{
			goodValue: fuzzNoAlternative, badValue: fuzzBadToggleBool,
		}),
		fuzzField("namespace_drained", kind, hashedFieldSpec{
			goodValue: fuzzNoAlternative, badValue: fuzzBadToggleBool,
		}),
		fuzzField("last_nonfinal_record_hash", kind, hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst(testOneHash),
		}),
		fuzzField("evidence_failure", kind, hashedFieldSpec{
			goodValue: fuzzNoAlternative, badValue: fuzzBadToggleBool,
		}),
		fuzzField("terminal_reason", kind, hashedFieldSpec{
			goodText: fuzzGoodASCII(256, true), goodValue: fuzzAlternative("finished"),
			badValue: fuzzBadConst("\x01"),
		}),
	}
}

func fuzzHashedHeaderFields() []hashedFieldSpec {
	return []hashedFieldSpec{
		fuzzField("schema", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("version", "", hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadConst(int64(1)),
		}),
		fuzzField("run_id", "", hashedFieldSpec{
			goodText: fuzzGoodASCIIID, goodValue: fuzzAlternative("stage-b"), badValue: fuzzBadConst("Bad Value!"),
		}),
		fuzzField("source_instance_id", "", hashedFieldSpec{
			goodText: fuzzGoodASCIIID, goodValue: fuzzAlternative("source-2"), badValue: fuzzBadConst("Bad Value!"),
		}),
		fuzzField("entry_digest", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("permit_digest", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("permit_consumption_receipt_sha256", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("epoch", "", hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(1, fuzzHashedMaxI64),
			goodValue:  fuzzBoundedAlternative(1, fuzzHashedMaxI64),
			badValue:   fuzzBadConst(int64(0)),
		}),
		fuzzField("endpoint_nonce", "", hashedFieldSpec{
			goodText: fuzzGoodHex(32), goodValue: fuzzAlternative(testOneHash[:32]), badValue: fuzzBadConst("x"),
		}),
		fuzzField("observer_session_nonce", "", hashedFieldSpec{
			goodText: fuzzGoodHex(32), goodValue: fuzzAlternative(testOneHash[:32]), badValue: fuzzBadConst("x"),
		}),
		fuzzField("receiver_session_nonce", "", hashedFieldSpec{
			goodText: fuzzGoodHex(32), goodValue: fuzzAlternative(testOneHash[:32]), badValue: fuzzBadConst("x"),
		}),
		fuzzField("journal_nonce", "", hashedFieldSpec{
			goodText: fuzzGoodHex(32), goodValue: fuzzAlternative(testOneHash[:32]), badValue: fuzzBadConst("x"),
		}),
		fuzzField("observer_spiffe_id", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("receiver_spiffe_id", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("session_binding_sha256", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadOtherHash,
		}),
		fuzzField("journal_identity_sha256", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadOtherHash,
		}),
	}
}

func fuzzHashedJournalFrameFields() []hashedFieldSpec {
	return []hashedFieldSpec{
		fuzzField("schema", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("version", "", hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadConst(int64(1)),
		}),
		fuzzField("evidence_record_hash", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("x"),
			extras: []string{fuzzHashedStructural("embedded frame binding")},
		}),
		fuzzField("exact_frame_bytes_b64url", "", hashedFieldSpec{
			goodBuilt: fuzzHashedJournalFrameAccepted,
			goodValue: fuzzHashedOtherEmbeddedFrame,
			badValue:  fuzzBadAppendEquals,
		}),
		fuzzField("frame_length", "", hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadBelow(1),
		}),
		fuzzField("frame_sha256", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadOtherHash,
		}),
		fuzzField("journal_identity_sha256", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("payload_type", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
			extras: []string{fuzzHashedStructural("embedded frame binding")},
		}),
		fuzzField("session_binding_sha256", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("source_sequence", "", hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadBelow(1),
			extras: []string{fuzzHashedStructural("journal frame sequences")},
		}),
		fuzzField("transaction_kind", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("transaction_sequence", "", hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadBelow(1),
			extras: []string{fuzzHashedStructural("journal frame sequences")},
		}),
	}
}

func fuzzHashedCommitFields() []hashedFieldSpec {
	return []hashedFieldSpec{
		fuzzField("schema", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("version", "", hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadConst(int64(1)),
		}),
		fuzzField("commit_hash", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadOtherHash,
		}),
		fuzzField("commit_id", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadOtherHash,
		}),
		fuzzField("durable_offset_after_commit", "", hashedFieldSpec{
			goodNumber: fuzzGoodNumberRange(1, fuzzHashedMaxI64),
			goodValue:  fuzzBoundedAlternative(1, fuzzHashedMaxI64),
			badValue:   fuzzBadConst(int64(0)),
		}),
		fuzzField("evidence_record_hash", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("frame_record_sha256", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("journal_identity_sha256", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("next_source_state", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
		}),
		fuzzField("previous_commit_hash", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("session_binding_sha256", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("source_sequence", "", hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadBelow(1),
			extras: []string{fuzzHashedStructural("journal commit sequences")},
		}),
		fuzzField("transaction_kind", "", hashedFieldSpec{
			goodText: fuzzSameText, goodValue: fuzzNoAlternative, badValue: fuzzBadConst("__bad__"),
			extras: []string{fuzzHashedStructural("next_source_state")},
		}),
		fuzzField("transaction_payload_sha256", "", hashedFieldSpec{
			goodText: fuzzGoodHex(64), goodValue: fuzzOtherHashAlternative, badValue: fuzzBadConst("x"),
		}),
		fuzzField("transaction_sequence", "", hashedFieldSpec{
			goodNumber: fuzzSameNumber, goodValue: fuzzNoAlternative, badValue: fuzzBadBelow(1),
			extras: []string{fuzzHashedStructural("journal commit sequences")},
		}),
	}
}

func fuzzHashedText(content string) string {
	cleaned := strings.ToValidUTF8(content, "?")
	return strings.Map(func(r rune) rune {
		switch r {
		case '<', '>', '&', '\u2028', '\u2029':
			return '?'
		default:
			return r
		}
	}, cleaned)
}

func fuzzHashedEncodePayload(raw []byte, encoding uint8) string {
	switch encoding % fuzzHashedEncodingCount {
	case fuzzHashedEncodingStandard:
		return base64.StdEncoding.EncodeToString(raw)
	case fuzzHashedEncodingRawStandard:
		return base64.RawStdEncoding.EncodeToString(raw)
	case fuzzHashedEncodingURLPadded:
		return base64.URLEncoding.EncodeToString(raw)
	case fuzzHashedEncodingLineBreak:
		canonical := base64.RawURLEncoding.EncodeToString(raw)
		if len(canonical) > 1 {
			return canonical[:1] + "\n" + canonical[1:]
		}
		return canonical + "\n"
	case fuzzHashedEncodingTrailingBits:
		canonical := base64.RawURLEncoding.EncodeToString(raw)
		if len(canonical)%4 == 0 || len(canonical) == 0 {
			return canonical
		}
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		last := strings.IndexByte(alphabet, canonical[len(canonical)-1])
		if last < 0 || last == len(alphabet)-1 {
			return canonical
		}
		return canonical[:len(canonical)-1] + string(alphabet[last+1])
	default:
		return base64.RawURLEncoding.EncodeToString(raw)
	}
}

func fuzzHashedGoodPayloadBytes(tb testing.TB) []byte {
	tb.Helper()
	payload := testPayload("SupervisorStarted")
	payload["proc_start_token"] = "43"
	raw := testJSON(tb, payload)
	for len(raw)%3 == 0 {
		token, ok := payload["proc_start_token"].(string)
		if !ok {
			tb.Fatalf("proc_start_token is %T, want string", payload["proc_start_token"])
		}
		payload["proc_start_token"] = token + "x"
		raw = testJSON(tb, payload)
	}
	return raw
}

func fuzzHashedApply(tb testing.TB, format hashedFormatSpec, field hashedFieldSpec, m hashedMutation) hashedBuilt {
	tb.Helper()
	top := format.base(tb)
	if field.specialPayload {
		return fuzzHashedApplyPayload(tb, top, field, m)
	}
	var payload map[string]any
	var baseValue any
	if field.payloadKind != "" {
		top = testFrame(tb, field.payloadKind)
		payload = testPayload(field.payloadKind)
		baseValue = payload[field.key]
	} else {
		baseValue = top[field.key]
	}
	value := m.value
	omit := false
	if m.explicit {
		// The explicit value is used as supplied.
	} else {
		switch m.mode % fuzzHashedContentModeCount {
		case fuzzHashedContentText:
			value = fuzzHashedText(m.text)
		case fuzzHashedContentNumber:
			value = m.number
		default:
			omit = true
		}
	}
	if omit {
		if field.payloadKind != "" {
			delete(payload, field.key)
		} else {
			delete(top, field.key)
		}
	} else if field.payloadKind != "" {
		payload[field.key] = value
	} else {
		top[field.key] = value
	}
	if field.payloadKind != "" {
		setTestFramePayload(tb, top, payload)
	} else {
		fuzzHashedRefreshTop(tb, format.name, top, field.key)
	}
	built := hashedBuilt{raw: testJSON(tb, top), top: top, omitted: omit}
	if m.explicit || omit {
		built.good = false
	} else if m.mode%fuzzHashedContentModeCount == fuzzHashedContentText {
		if field.goodBuilt != nil {
			built.good = field.goodBuilt(top)
		} else if field.goodText != nil {
			built.good = field.goodText(fuzzHashedText(m.text), baseValue)
		}
	} else if m.mode%fuzzHashedContentModeCount == fuzzHashedContentNumber {
		if field.goodNumber != nil {
			built.good = field.goodNumber(m.number, baseValue)
		}
	}
	return built
}

func fuzzHashedApplyPayload(tb testing.TB, top map[string]any, field hashedFieldSpec, m hashedMutation) hashedBuilt {
	tb.Helper()
	if m.explicit {
		encoded := fuzzHashedEncodePayload(m.payloadBytes, m.encoding)
		return fuzzHashedSetPayload(tb, top, m.payloadBytes, encoded)
	}
	switch m.mode % fuzzHashedContentModeCount {
	case fuzzHashedContentOmit:
		delete(top, "payload")
		closeoutRefreshRecordHash(tb, top)
		return hashedBuilt{raw: testJSON(tb, top), top: top, omitted: true, specialPayload: true}
	case fuzzHashedContentNumber:
		top["payload"] = m.number
		closeoutRefreshRecordHash(tb, top)
		return hashedBuilt{raw: testJSON(tb, top), top: top, specialPayload: true}
	default:
		baselineText, ok := top["payload"].(string)
		if !ok {
			tb.Fatalf("baseline payload is %T, want string", top["payload"])
		}
		baselineBytes, err := base64.RawURLEncoding.DecodeString(baselineText)
		if err != nil {
			tb.Fatalf("decode baseline payload: %v", err)
		}
		encoded := fuzzHashedEncodePayload(m.payloadBytes, m.encoding)
		built := fuzzHashedSetPayload(tb, top, m.payloadBytes, encoded)
		built.good = built.payloadCanonical && bytes.Equal(m.payloadBytes, baselineBytes)
		return built
	}
}

func fuzzHashedSetPayload(tb testing.TB, top map[string]any, raw []byte, encoded string) hashedBuilt {
	tb.Helper()
	top["payload"] = encoded
	top["payload_length"] = int64(len(raw))
	top["payload_sha256"] = testDomain("R6J-OBS-PAYLOAD/v1", raw)
	closeoutRefreshRecordHash(tb, top)
	canonical := base64.RawURLEncoding.EncodeToString(raw)
	return hashedBuilt{
		raw:              testJSON(tb, top),
		top:              top,
		specialPayload:   true,
		payloadCanonical: encoded == canonical,
	}
}

func fuzzHashedRefreshTop(tb testing.TB, formatName string, top map[string]any, changedKey string) {
	tb.Helper()
	switch formatName {
	case "EvidenceFrame":
		if changedKey != "record_hash" {
			closeoutRefreshRecordHash(tb, top)
		}
	case "JournalHeader":
		if changedKey == "session_binding_sha256" {
			fuzzHashedRefreshHeaderIdentity(tb, top)
		} else if changedKey != "journal_identity_sha256" {
			closeoutRefreshHeaderHashes(tb, top)
		}
	case "JournalFrame":
		if changedKey == "exact_frame_bytes_b64url" {
			fuzzHashedRefreshJournalFrameBytes(tb, top)
		}
	case "JournalCommit":
		if changedKey == "commit_hash" {
			fuzzHashedRefreshCommitID(tb, top)
		} else if changedKey != "commit_id" {
			closeoutRefreshCommitHashes(tb, top)
		}
	}
}

func fuzzHashedRefreshHeaderIdentity(tb testing.TB, header map[string]any) {
	tb.Helper()
	wider := map[string]any{
		"journal_nonce":          header["journal_nonce"],
		"session_binding_sha256": header["session_binding_sha256"],
	}
	header["journal_identity_sha256"] = testDomain("R6J-JOURNAL-IDENTITY/v2", testJSON(tb, wider))
}

func fuzzHashedRefreshCommitID(tb testing.TB, commit map[string]any) {
	tb.Helper()
	hash, ok := commit["commit_hash"].(string)
	if !ok {
		return
	}
	decoded, err := hex.DecodeString(hash)
	if err != nil || len(decoded) != 32 {
		return
	}
	commit["commit_id"] = testDomain("R6J-JOURNAL-COMMIT-ID/v2", decoded)
}

func fuzzHashedRefreshJournalFrameBytes(tb testing.TB, frame map[string]any) {
	tb.Helper()
	text, ok := frame["exact_frame_bytes_b64url"].(string)
	if !ok {
		return
	}
	original, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return
	}
	decoded := original
	if value, parseErr := parseCanonicalV2(decoded); parseErr == nil {
		if obj, isObject := value.(map[string]any); isObject {
			if payloadText, hasPayload := obj["payload"].(string); hasPayload {
				if payloadBytes, payloadErr := base64.RawURLEncoding.DecodeString(payloadText); payloadErr == nil {
					obj["payload_sha256"] = testDomain("R6J-OBS-PAYLOAD/v1", payloadBytes)
				}
			}
			core := make(map[string]any, len(obj))
			for key, value := range obj {
				if key != "record_hash" {
					core[key] = value
				}
			}
			if coreBytes, encodeErr := encodeCanonicalV2(core); encodeErr == nil {
				obj["record_hash"] = testDomain("R6J-OBS-RECORD/v1", coreBytes)
			}
			if encoded, encodeErr := encodeCanonicalV2(obj); encodeErr == nil {
				decoded = encoded
				if recordHash, hasHash := obj["record_hash"].(string); hasHash {
					frame["evidence_record_hash"] = recordHash
				}
			}
		}
	}
	if !bytes.Equal(decoded, original) {
		frame["exact_frame_bytes_b64url"] = base64.RawURLEncoding.EncodeToString(decoded)
	}
	frame["frame_length"] = int64(len(decoded))
	frame["frame_sha256"] = testDomain("R6J-JOURNAL-FRAME/v2", decoded)
}

func fuzzHashedBaseline(tb testing.TB, format hashedFormatSpec) hashedBuilt {
	tb.Helper()
	top := format.base(tb)
	return hashedBuilt{raw: testJSON(tb, top), top: top}
}

func fuzzHashedParse(tb testing.TB, format hashedFormatSpec, raw []byte) (any, error) {
	tb.Helper()
	before := fuzzAllocatedBytes()
	parsed, err := format.shape.parse(raw)
	allocated := fuzzAllocatedBytes() - before
	if allowed := fuzzProtocolAllocationLimit(len(raw)); allocated > allowed {
		tb.Fatalf("%s parsing %d bytes allocated %d bytes, more than %d: input %s",
			format.name, len(raw), allocated, allowed, fuzzBytesSummary(raw))
	}
	return parsed, err
}

func fuzzHashedCorrupt(tb testing.TB, format hashedFormatSpec, top map[string]any, hashField string) []byte {
	tb.Helper()
	current, ok := top[hashField].(string)
	if !ok || len(current) != 64 {
		tb.Fatalf("%s baseline %s is %v, want 64 hexadecimal characters", format.name, hashField, top[hashField])
	}
	replacement := "0"
	if current[0] == '0' {
		replacement = "1"
	}
	top[hashField] = replacement + current[1:]
	switch format.name {
	case "EvidenceFrame":
		if hashField == "payload_sha256" {
			closeoutRefreshRecordHash(tb, top)
		}
	case "JournalHeader":
		if hashField == "session_binding_sha256" {
			fuzzHashedRefreshHeaderIdentity(tb, top)
		}
	case "JournalCommit":
		if hashField == "commit_hash" {
			fuzzHashedRefreshCommitID(tb, top)
		}
	}
	return testJSON(tb, top)
}

func fuzzHashedCloneMap(source map[string]any) map[string]any {
	clone := make(map[string]any, len(source))
	for key, value := range source {
		clone[key] = value
	}
	return clone
}

func fuzzHashedRefusalAllowed(field hashedFieldSpec, built hashedBuilt, err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	if built.omitted {
		return message == fuzzHashedStructural("field set")
	}
	if field.key == "exact_frame_bytes_b64url" {
		switch message {
		case fuzzHashedStructural("payload_sha256"),
			fuzzHashedStructural("record_hash"),
			fuzzHashedStructural("frame_sha256"):
			return false
		default:
			return true
		}
	}
	if message == fuzzHashedStructural(field.key) {
		return true
	}
	for _, extra := range field.extras {
		if message == extra {
			return true
		}
	}
	return false
}

func fuzzHashedPayloadRefusalAllowed(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	if message == canonicalMalformed().Error() {
		return true
	}
	const prefix = "outside observer structural refusal: "
	if !strings.HasPrefix(message, prefix) {
		return false
	}
	field := strings.TrimPrefix(message, prefix)
	switch field {
	case "field set", "schema", "payload", "payload_length", "byte bound":
		return true
	}
	for _, kind := range []string{
		"SupervisorStarted", "SupervisorExitObserved", "SupervisorReaped",
		"NamespaceDrained", "SourceComplete",
	} {
		if _, ok := testPayload(kind)[field]; ok {
			return true
		}
	}
	return false
}

func fuzzHashedCheckPayload(
	t testing.TB,
	format hashedFormatSpec,
	built hashedBuilt,
	mode uint8,
	err error,
) {
	t.Helper()
	switch mode % fuzzHashedContentModeCount {
	case fuzzHashedContentOmit:
		if err == nil || err.Error() != fuzzHashedStructural("field set") {
			t.Fatalf("%s omitted payload: err = %v, want %q; input %s",
				format.name, err, fuzzHashedStructural("field set"), fuzzBytesSummary(built.raw))
		}
	case fuzzHashedContentNumber:
		if err == nil || err.Error() != fuzzHashedStructural("payload") {
			t.Fatalf("%s numeric payload: err = %v, want %q; input %s",
				format.name, err, fuzzHashedStructural("payload"), fuzzBytesSummary(built.raw))
		}
	default:
		if !built.payloadCanonical {
			if err == nil || err.Error() != fuzzHashedStructural("payload") {
				t.Fatalf("%s noncanonical payload base64: err = %v, want %q; input %s",
					format.name, err, fuzzHashedStructural("payload"), fuzzBytesSummary(built.raw))
			}
			return
		}
		if err == nil {
			return
		}
		if built.good {
			t.Fatalf("%s refused the good payload bytes: %v; input %s",
				format.name, err, fuzzBytesSummary(built.raw))
		}
		if !fuzzHashedPayloadRefusalAllowed(err) {
			t.Fatalf("%s refused payload bytes with %v; input %s",
				format.name, err, fuzzBytesSummary(built.raw))
		}
	}
}

func fuzzHashedHashes(tb testing.TB, formatName string, parsed any) []string {
	tb.Helper()
	switch formatName {
	case "EvidenceFrame":
		value, ok := parsed.(EvidenceFrame)
		if !ok {
			tb.Fatalf("EvidenceFrame parser returned %T", parsed)
		}
		return []string{value.PayloadSHA256, value.RecordHash}
	case "JournalHeader":
		value, ok := parsed.(JournalHeader)
		if !ok {
			tb.Fatalf("JournalHeader parser returned %T", parsed)
		}
		return []string{value.SessionBindingSHA256, value.JournalIdentitySHA256}
	case "JournalFrame":
		value, ok := parsed.(JournalFrame)
		if !ok {
			tb.Fatalf("JournalFrame parser returned %T", parsed)
		}
		return []string{
			value.EvidenceRecordHash, value.FrameSHA256,
			value.JournalIdentitySHA256, value.SessionBindingSHA256,
		}
	case "JournalCommit":
		value, ok := parsed.(JournalCommit)
		if !ok {
			tb.Fatalf("JournalCommit parser returned %T", parsed)
		}
		return []string{
			value.CommitHash, value.CommitID, value.EvidenceRecordHash,
			value.FrameRecordSHA256, value.JournalIdentitySHA256,
			value.PreviousCommitHash, value.SessionBindingSHA256,
			value.TransactionPayloadSHA256,
		}
	default:
		tb.Fatalf("unknown hashed format %q", formatName)
		return nil
	}
}

func fuzzHashedSameHashes(left, right []string) bool {
	return reflect.DeepEqual(left, right)
}

func fuzzHashedFuzzing() bool {
	flagValue := flag.Lookup("test.fuzz")
	return flagValue != nil && flagValue.Value.String() != ""
}

func FuzzProtocolHashedMessages(f *testing.F) {
	formats := fuzzHashedFormats()
	for i := range formats {
		formats[i].shape = fuzzProtocolShape(f, formats[i].name)
	}
	acceptedChanged := make([]int, len(formats))
	seedCount := 0
	ranFirstInputs := 0
	addSeed := func(
		formatIndex uint8,
		fieldIndex uint8,
		mode uint8,
		text string,
		number int64,
		payloadBytes []byte,
		encoding uint8,
		hashChoice uint8,
	) {
		seedCount++
		f.Add(formatIndex, fieldIndex, mode, text, number, payloadBytes, encoding, hashChoice)
	}
	goodPayloadBytes := fuzzHashedGoodPayloadBytes(f)
	textSeeds := []string{"COMPLETE", "SupervisorReaped", "stage-b", testZeroHash, testOneHash}
	numberSeeds := []int64{0, 2, 16385, 2_097_153, 2_162_689, 4_294_967_296}
	addFieldSeeds := func(formatIndex, fieldIndex int, field hashedFieldSpec) {
		addSeed(uint8(formatIndex), uint8(fieldIndex), uint8(fuzzHashedContentOmit),
			"", int64(0), []byte(nil), uint8(fuzzHashedEncodingCanonical), uint8(0))
		for _, text := range textSeeds {
			addSeed(uint8(formatIndex), uint8(fieldIndex), uint8(fuzzHashedContentText),
				text, int64(0), []byte(nil), uint8(fuzzHashedEncodingCanonical), uint8(0))
		}
		for _, number := range numberSeeds {
			addSeed(uint8(formatIndex), uint8(fieldIndex), uint8(fuzzHashedContentNumber),
				"", number, []byte(nil), uint8(fuzzHashedEncodingCanonical), uint8(0))
		}
		if field.specialPayload {
			for encoding := uint8(1); encoding < uint8(fuzzHashedEncodingCount); encoding++ {
				addSeed(uint8(formatIndex), uint8(fieldIndex), uint8(fuzzHashedContentText),
					"", int64(0), goodPayloadBytes, encoding, uint8(0))
			}
		}
	}
	f.Cleanup(func() {
		if f.Failed() || fuzzHashedFuzzing() || ranFirstInputs != seedCount {
			return
		}
		for i := range formats {
			if acceptedChanged[i] == 0 {
				f.Errorf("no changed %s message was accepted in the ordinary run", formats[i].name)
			}
		}
	})
	for formatIndex := range formats {
		format := formats[formatIndex]
		baseline := fuzzHashedBaseline(f, format)
		baselineParsed, baselineErr := fuzzHashedParse(f, format, baseline.raw)
		if baselineErr != nil {
			f.Fatalf("%s baseline refused: %v: input %s", format.name, baselineErr, fuzzBytesSummary(baseline.raw))
		}
		baselineWritten, baselineWriteErr := format.shape.write(baselineParsed)
		if baselineWriteErr != nil || !bytes.Equal(baselineWritten, baseline.raw) {
			f.Fatalf("%s baseline writer does not reproduce bytes (%v): input %s",
				format.name, baselineWriteErr, fuzzBytesSummary(baseline.raw))
		}
		for fieldIndex := range format.fields {
			field := format.fields[fieldIndex]
			display := field.key
			if field.payloadKind != "" {
				display = field.payloadKind + "." + field.key
			}
			if field.specialPayload {
				good := fuzzHashedApply(f, format, field, hashedMutation{
					explicit: true, payloadBytes: goodPayloadBytes,
					encoding: fuzzHashedEncodingCanonical,
				})
				goodParsed, goodErr := fuzzHashedParse(f, format, good.raw)
				if goodErr != nil {
					f.Fatalf("%s %s good change refused: %v: input %s",
						format.name, display, goodErr, fuzzBytesSummary(good.raw))
				}
				goodWritten, goodWriteErr := format.shape.write(goodParsed)
				if goodWriteErr != nil || !bytes.Equal(goodWritten, good.raw) {
					f.Fatalf("%s %s good change writer mismatch (%v): input %s",
						format.name, display, goodWriteErr, fuzzBytesSummary(good.raw))
				}
				addSeed(uint8(formatIndex), uint8(fieldIndex), uint8(fuzzHashedContentText),
					"", int64(0), goodPayloadBytes, uint8(fuzzHashedEncodingCanonical), uint8(0))
				bad := fuzzHashedApply(f, format, field, hashedMutation{
					explicit: true, payloadBytes: goodPayloadBytes,
					encoding: fuzzHashedEncodingTrailingBits,
				})
				_, badErr := fuzzHashedParse(f, format, bad.raw)
				if badErr == nil || badErr.Error() != fuzzHashedStructural("payload") {
					f.Fatalf("%s %s bad change: err = %v, want %q: input %s",
						format.name, display, badErr, fuzzHashedStructural("payload"), fuzzBytesSummary(bad.raw))
				}
				f.Logf("refusal %s %s: %v", format.name, display, badErr)
				addFieldSeeds(formatIndex, fieldIndex, field)
				continue
			}
			var baseValue any
			if field.payloadKind != "" {
				baseValue = testPayload(field.payloadKind)[field.key]
			} else {
				baseValue = baseline.top[field.key]
			}
			if goodValue, ok := field.goodValue(f, baseValue); ok {
				good := fuzzHashedApply(f, format, field, hashedMutation{explicit: true, value: goodValue})
				goodParsed, goodErr := fuzzHashedParse(f, format, good.raw)
				if goodErr != nil {
					f.Fatalf("%s %s good change %v refused: %v: input %s",
						format.name, display, goodValue, goodErr, fuzzBytesSummary(good.raw))
				}
				goodWritten, goodWriteErr := format.shape.write(goodParsed)
				if goodWriteErr != nil || !bytes.Equal(goodWritten, good.raw) {
					f.Fatalf("%s %s good change writer mismatch (%v): input %s",
						format.name, display, goodWriteErr, fuzzBytesSummary(good.raw))
				}
				mode := uint8(fuzzHashedContentText)
				text := ""
				number := int64(0)
				switch typed := goodValue.(type) {
				case string:
					text = typed
				case int:
					mode = uint8(fuzzHashedContentNumber)
					number = int64(typed)
				case int64:
					mode = uint8(fuzzHashedContentNumber)
					number = typed
				default:
					f.Fatalf("%s %s good value has unsupported type %T", format.name, display, goodValue)
				}
				addSeed(uint8(formatIndex), uint8(fieldIndex), mode,
					text, number, []byte(nil), uint8(fuzzHashedEncodingCanonical), uint8(0))
			} else {
				f.Logf("only one good value: %s %s", format.name, display)
			}
			badValue := field.badValue(f, baseValue)
			bad := fuzzHashedApply(f, format, field, hashedMutation{explicit: true, value: badValue})
			_, badErr := fuzzHashedParse(f, format, bad.raw)
			if badErr == nil || badErr.Error() != fuzzHashedStructural(field.key) {
				f.Fatalf("%s %s bad change %v: err = %v, want %q: input %s",
					format.name, display, badValue, badErr, fuzzHashedStructural(field.key),
					fuzzBytesSummary(bad.raw))
			}
			f.Logf("refusal %s %s: %v", format.name, display, badErr)
			addFieldSeeds(formatIndex, fieldIndex, field)
		}
		for _, hashField := range format.hashes {
			corrupted := fuzzHashedCorrupt(f, format, fuzzHashedCloneMap(baseline.top), hashField)
			_, corruptErr := fuzzHashedParse(f, format, corrupted)
			if corruptErr == nil || corruptErr.Error() != fuzzHashedStructural(hashField) {
				f.Fatalf("%s corrupted %s: err = %v, want %q: input %s",
					format.name, hashField, corruptErr, fuzzHashedStructural(hashField),
					fuzzBytesSummary(corrupted))
			}
			f.Logf("refusal %s hash %s: %v", format.name, hashField, corruptErr)
		}
	}
	f.Fuzz(func(
		t *testing.T,
		formatIndex uint8,
		fieldIndex uint8,
		mode uint8,
		text string,
		number int64,
		payloadBytes []byte,
		encoding uint8,
		hashChoice uint8,
	) {
		ranFirstInputs++
		format := formats[int(formatIndex)%len(formats)]
		field := format.fields[int(fieldIndex)%len(format.fields)]
		mutation := hashedMutation{
			mode: mode, text: text, number: number,
			payloadBytes: payloadBytes, encoding: encoding,
		}
		built := fuzzHashedApply(t, format, field, mutation)
		baseline := fuzzHashedBaseline(t, format)
		parsed, err := fuzzHashedParse(t, format, built.raw)
		if field.specialPayload {
			fuzzHashedCheckPayload(t, format, built, mode, err)
		} else if built.good {
			if err != nil {
				t.Fatalf("%s %s refused good content: %v: input %s",
					format.name, field.key, err, fuzzBytesSummary(built.raw))
			}
		} else if err == nil {
			t.Fatalf("%s %s accepted refused content: input %s",
				format.name, field.key, fuzzBytesSummary(built.raw))
		} else if !fuzzHashedRefusalAllowed(field, built, err) {
			t.Fatalf("%s %s refused with %v: input %s",
				format.name, field.key, err, fuzzBytesSummary(built.raw))
		}
		if err == nil {
			written, writeErr := format.shape.write(parsed)
			if writeErr != nil || !bytes.Equal(written, built.raw) {
				t.Fatalf("%s parser accepted bytes its writer does not reproduce (%v): input %s",
					format.name, writeErr, fuzzBytesSummary(built.raw))
			}
			if !bytes.Equal(built.raw, baseline.raw) {
				if format.name != "JournalFrame" {
					acceptedChanged[int(formatIndex)%len(formats)]++
				} else if built.top["exact_frame_bytes_b64url"] != baseline.top["exact_frame_bytes_b64url"] {
					acceptedChanged[int(formatIndex)%len(formats)]++
				}
				baselineParsed, baselineErr := fuzzHashedParse(t, format, baseline.raw)
				if baselineErr != nil {
					t.Fatalf("%s baseline refused: %v: input %s",
						format.name, baselineErr, fuzzBytesSummary(baseline.raw))
				}
				baselineHashes := fuzzHashedHashes(t, format.name, baselineParsed)
				changedHashes := fuzzHashedHashes(t, format.name, parsed)
				if fuzzHashedSameHashes(baselineHashes, changedHashes) {
					t.Fatalf("%s accepted changed content with the same hashes: input %s",
						format.name, fuzzBytesSummary(built.raw))
				}
			}
		}
		validMap := built.top
		if err != nil {
			validMap = baseline.top
		}
		hashField := format.hashes[int(hashChoice)%len(format.hashes)]
		corrupted := fuzzHashedCorrupt(t, format, validMap, hashField)
		_, corruptErr := fuzzHashedParse(t, format, corrupted)
		if corruptErr == nil || corruptErr.Error() != fuzzHashedStructural(hashField) {
			t.Fatalf("%s corrupted %s: err = %v, want %q: input %s",
				format.name, hashField, corruptErr, fuzzHashedStructural(hashField),
				fuzzBytesSummary(corrupted))
		}
	})
}
