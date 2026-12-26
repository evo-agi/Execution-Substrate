package outsideobserverprotocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const testZeroHash = "0000000000000000000000000000000000000000000000000000000000000000"
const testOneHash = "1111111111111111111111111111111111111111111111111111111111111111"
const testNonce = "00000000000000000000000000000000"

func testJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v) // Independent standard-library fixture encoder; values are ASCII.
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testDomain(domain string, raw []byte) string {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

func testPayload(kind string) map[string]any {
	switch kind {
	case "SupervisorStarted":
		return map[string]any{"schema": kind, "parent_pid": 1, "pid": 2, "process_group_id": 2,
			"proc_start_token": "42", "pid_namespace_device": 1, "pid_namespace_inode": 2,
			"mount_namespace_device": 3, "mount_namespace_inode": 4,
			"executable_sha256": testOneHash, "pidfd_bound": true,
			"execution_authority_digest": testOneHash}
	case "SupervisorExitObserved":
		return map[string]any{"schema": kind, "pid": 2, "proc_start_token": "42",
			"wait_code_kind": "exited", "exit_code": 0, "signal": nil, "core_dumped": false,
			"observed_by_pid": 1, "identity_match": true}
	case "SupervisorReaped":
		return map[string]any{"schema": kind, "pid": 2, "proc_start_token": "42",
			"pidfd_bound": true, "reap_count": 1, "wait_owner_pid": 1,
			"terminal_status_sha256": testOneHash}
	case "NamespaceDrained":
		return map[string]any{"schema": kind, "supervisor_pid": 2, "term_signal_count": 0,
			"kill_signal_count": 0, "reaped_descendant_count": 0,
			"remaining_pids": []any{}, "waitid_all_result": "ECHILD"}
	case "SourceComplete":
		return map[string]any{"schema": kind, "result_kind": "success",
			"supervisor_terminal_status_sha256": testOneHash, "supervisor_reaped_once": true,
			"namespace_drained": true, "last_nonfinal_record_hash": testZeroHash,
			"evidence_failure": false, "terminal_reason": "done"}
	}
	panic("unknown test payload")
}

func testFrame(t testing.TB, kind string) map[string]any {
	t.Helper()
	payload := testJSON(t, testPayload(kind))
	f := map[string]any{"schema": "EvidenceFrame", "version": 1, "run_id": "stage-a",
		"entry_digest": testOneHash, "permit_digest": testOneHash,
		"source_instance_id": "source-1", "epoch": 1, "sequence": 1,
		"producer_role": "es/outsideobserver", "qualified_clock_ref": "clock-1",
		"observed_time": 0, "previous_record_hash": testZeroHash,
		"payload_type": kind, "payload_length": len(payload),
		"payload_sha256": testDomain("R6J-OBS-PAYLOAD/v1", payload),
		"payload":        base64.RawURLEncoding.EncodeToString(payload)}
	f["record_hash"] = testDomain("R6J-OBS-RECORD/v1", testJSON(t, f))
	return f
}

func testAck() map[string]any {
	return map[string]any{"schema": "Ack", "version": 1, "run_id": "stage-a",
		"source_instance_id": "source-1", "epoch": 1, "sequence": 1,
		"record_hash": testOneHash, "journal_segment_id": testOneHash,
		"durable_offset": 1, "source_state": "OPEN", "commit_id": testOneHash}
}

func testHeader(t testing.TB) map[string]any {
	t.Helper()
	core := map[string]any{"endpoint_nonce": testNonce, "entry_digest": testOneHash,
		"epoch": 1, "observer_session_nonce": testNonce,
		"observer_spiffe_id":                observerSPIFFEID,
		"permit_consumption_receipt_sha256": testOneHash, "permit_digest": testOneHash,
		"receiver_session_nonce": testNonce, "receiver_spiffe_id": receiverSPIFFEID,
		"run_id": "stage-a", "source_instance_id": "source-1"}
	session := testDomain("R6J-SESSION-BINDING/v2", testJSON(t, core))
	wider := testDomain("R6J-JOURNAL-IDENTITY/v2", testJSON(t,
		map[string]any{"journal_nonce": testNonce, "session_binding_sha256": session}))
	core["journal_nonce"] = testNonce
	core["session_binding_sha256"] = session
	core["journal_identity_sha256"] = wider
	core["schema"] = "JournalHeader"
	core["version"] = 2
	return core
}

func testJournalFrame(t testing.TB) map[string]any {
	t.Helper()
	f := testFrame(t, "SupervisorStarted")
	raw := testJSON(t, f)
	return map[string]any{"schema": "JournalFrame", "version": 2,
		"evidence_record_hash": f["record_hash"], "exact_frame_bytes_b64url": base64.RawURLEncoding.EncodeToString(raw),
		"frame_length": len(raw), "frame_sha256": testDomain("R6J-JOURNAL-FRAME/v2", raw),
		"journal_identity_sha256": testOneHash, "payload_type": f["payload_type"],
		"session_binding_sha256": testOneHash, "source_sequence": 1,
		"transaction_kind": "EVIDENCE", "transaction_sequence": 1}
}

func testCommit(t testing.TB) map[string]any {
	t.Helper()
	c := map[string]any{"schema": "JournalCommit", "version": 2,
		"durable_offset_after_commit": 100, "evidence_record_hash": testOneHash,
		"frame_record_sha256": testOneHash, "journal_identity_sha256": testOneHash,
		"next_source_state": "OPEN", "previous_commit_hash": testZeroHash,
		"session_binding_sha256": testOneHash, "source_sequence": 1,
		"transaction_kind": "EVIDENCE", "transaction_payload_sha256": testOneHash,
		"transaction_sequence": 1}
	hash := testDomain("R6J-JOURNAL-COMMIT-HASH/v2", testJSON(t, c))
	decoded, _ := hex.DecodeString(hash)
	c["commit_hash"] = hash
	c["commit_id"] = testDomain("R6J-JOURNAL-COMMIT-ID/v2", decoded)
	return c
}

func testLimits() map[string]any {
	return map[string]any{"evidence_frame_max_bytes": 2162688,
		"evidence_payload_max_bytes": 2097152, "max_frames_per_session": 65536,
		"max_frames_per_source": 16384, "max_sources": 64,
		"per_source_aggregate_max_bytes": 16777216, "session_aggregate_max_bytes": 67108864}
}

func testObserverHello() map[string]any {
	return map[string]any{"schema": "ObserverHello", "version": 1,
		"run_id": "stage-a", "entry_digest": testOneHash, "permit_digest": testOneHash,
		"permit_nonce": testNonce, "source_instance_id": "source-1", "epoch": 1,
		"observer_session_nonce": testNonce, "endpoint_nonce": testNonce,
		"observer_spiffe_id": observerSPIFFEID, "expected_receiver_spiffe_id": receiverSPIFFEID,
		"requested_limits": testLimits()}
}

func testReceiverHello() map[string]any {
	return map[string]any{"schema": "ReceiverHello", "version": 1,
		"run_id": "stage-a", "entry_digest": testOneHash,
		"receiver_session_nonce": testNonce, "endpoint_nonce": testNonce,
		"receiver_spiffe_id": receiverSPIFFEID, "expected_observer_spiffe_id": observerSPIFFEID,
		"accepted_limits": testLimits()}
}

func TestEvidenceFrameSeventeenFieldsAndHashPreimage(t *testing.T) {
	f := testFrame(t, "SupervisorStarted")
	if len(f) != 17 {
		t.Fatalf("complete field count=%d", len(f))
	}
	got, err := ParseEvidenceFrame(testJSON(t, f))
	if err != nil || got.RecordHash != f["record_hash"] {
		t.Fatalf("complete frame refused: %v", err)
	}
	core := make(map[string]any, len(f)-1)
	for k, v := range f {
		if k != "record_hash" {
			core[k] = v
		}
	}
	if len(core) != 16 {
		t.Fatal("preimage not 16 fields")
	}
	if f["record_hash"] != testDomain("R6J-OBS-RECORD/v1", testJSON(t, core)) {
		t.Fatal("independent preimage mismatch")
	}
	if f["record_hash"] == testDomain("R6J-OBS-RECORD/v1", testJSON(t, f)) {
		t.Fatal("full frame used as preimage")
	}
	for key := range f {
		broken := make(map[string]any, len(f))
		for k, v := range f {
			if k != key {
				broken[k] = v
			}
		}
		if _, err := ParseEvidenceFrame(testJSON(t, broken)); err == nil {
			t.Fatalf("missing %s accepted", key)
		}
		typed := testFrame(t, "SupervisorStarted")
		typed[key] = []any{}
		_, err := ParseEvidenceFrame(testJSON(t, typed))
		closeoutExpectField(t, err, key)
	}
	f["unknown"] = true
	if _, err := ParseEvidenceFrame(testJSON(t, f)); err == nil {
		t.Fatal("extra field accepted")
	}
}

func TestEverySelectedShapeClosedAndTyped(t *testing.T) {
	shapes := []struct {
		name   string
		object func(testing.TB) map[string]any
		parse  func([]byte) error
		ints   []string
	}{
		{"Ack", func(testing.TB) map[string]any { return testAck() }, func(b []byte) error { _, e := ParseAck(b); return e }, []string{"version", "epoch", "sequence", "durable_offset"}},
		{"JournalHeader", testHeader, func(b []byte) error { _, e := ParseJournalHeader(b); return e }, []string{"version", "epoch"}},
		{"JournalFrame", testJournalFrame, func(b []byte) error { _, e := ParseJournalFrame(b); return e }, []string{"version", "frame_length", "source_sequence", "transaction_sequence"}},
		{"JournalCommit", testCommit, func(b []byte) error { _, e := ParseJournalCommit(b); return e }, []string{"version", "durable_offset_after_commit", "source_sequence", "transaction_sequence"}},
		{"ObserverHello", func(testing.TB) map[string]any { return testObserverHello() }, func(b []byte) error { _, e := ParseObserverHello(b); return e }, []string{"version", "epoch"}},
		{"ReceiverHello", func(testing.TB) map[string]any { return testReceiverHello() }, func(b []byte) error { _, e := ParseReceiverHello(b); return e }, []string{"version"}},
	}
	for _, s := range shapes {
		t.Run(s.name, func(t *testing.T) {
			obj := s.object(t)
			if err := s.parse(testJSON(t, obj)); err != nil {
				t.Fatalf("valid object refused: %v", err)
			}
			for key := range obj {
				copy := make(map[string]any, len(obj))
				for k, v := range obj {
					if k != key {
						copy[k] = v
					}
				}
				if err := s.parse(testJSON(t, copy)); err == nil {
					t.Errorf("missing %s accepted", key)
				}
				original := obj[key]
				obj[key] = []any{}
				wantField := key
				if key == "requested_limits" || key == "accepted_limits" {
					wantField = "nested field set"
				}
				closeoutExpectField(t, s.parse(testJSON(t, obj)), wantField)
				obj[key] = original
			}
			obj["unknown_field"] = "x"
			if err := s.parse(testJSON(t, obj)); err == nil {
				t.Error("extra field accepted")
			}
			delete(obj, "unknown_field")
			for _, key := range s.ints {
				orig := obj[key]
				obj[key] = true
				if err := s.parse(testJSON(t, obj)); err == nil {
					t.Errorf("boolean %s accepted", key)
				}
				obj[key] = orig
			}
		})
	}
}

func TestFiveEvidencePayloadsAndLocalRefusals(t *testing.T) {
	for _, kind := range []string{"SupervisorStarted", "SupervisorExitObserved", "SupervisorReaped", "NamespaceDrained", "SourceComplete"} {
		t.Run(kind, func(t *testing.T) {
			f := testFrame(t, kind)
			if _, err := ParseEvidenceFrame(testJSON(t, f)); err != nil {
				t.Fatalf("valid payload refused: %v", err)
			}
			payload := testPayload(kind)
			for key := range payload {
				broken := make(map[string]any, len(payload))
				for k, v := range payload {
					if k != key {
						broken[k] = v
					}
				}
				setTestFramePayload(t, f, broken)
				if _, err := ParseEvidenceFrame(testJSON(t, f)); err == nil {
					t.Errorf("missing nested %s accepted", key)
				}
				typed := testPayload(kind)
				typed[key] = map[string]any{}
				setTestFramePayload(t, f, typed)
				_, err := ParseEvidenceFrame(testJSON(t, f))
				closeoutExpectField(t, err, key)
			}
			payload["unknown"] = true
			setTestFramePayload(t, f, payload)
			if _, err := ParseEvidenceFrame(testJSON(t, f)); err == nil {
				t.Error("extra nested accepted")
			}
		})
	}
	wrongDispatch := testFrame(t, "SupervisorStarted")
	wrongDispatch["payload_type"] = "SupervisorReaped"
	delete(wrongDispatch, "record_hash")
	wrongDispatch["record_hash"] = testDomain("R6J-OBS-RECORD/v1", testJSON(t, wrongDispatch))
	if _, err := ParseEvidenceFrame(testJSON(t, wrongDispatch)); err == nil {
		t.Error("wrong selected payload dispatch accepted")
	}
	for _, tc := range []struct {
		kind, key string
		bad       any
	}{
		{"SupervisorStarted", "parent_pid", true}, {"SupervisorStarted", "pid", json.Number("4294967296")},
		{"SupervisorStarted", "process_group_id", 3}, {"SupervisorStarted", "pidfd_bound", false},
		{"SupervisorExitObserved", "signal", 2}, {"SupervisorExitObserved", "core_dumped", true},
		{"SupervisorExitObserved", "proc_start_token", "\x7f"},
		{"SupervisorReaped", "reap_count", true}, {"NamespaceDrained", "remaining_pids", []int{2}},
		{"NamespaceDrained", "term_signal_count", json.Number("9223372036854775808")},
		{"SourceComplete", "evidence_failure", true}, {"SourceComplete", "last_nonfinal_record_hash", testOneHash},
		{"SourceComplete", "terminal_reason", "\x7f"},
	} {
		t.Run(tc.kind+"/"+tc.key, func(t *testing.T) {
			f := testFrame(t, tc.kind)
			p := testPayload(tc.kind)
			p[tc.key] = tc.bad
			setTestFramePayload(t, f, p)
			if _, err := ParseEvidenceFrame(testJSON(t, f)); err == nil {
				t.Fatal("contradictory payload accepted")
			}
		})
	}
}

func setTestFramePayload(t testing.TB, frame map[string]any, payload map[string]any) {
	t.Helper()
	raw := testJSON(t, payload)
	frame["payload"] = base64.RawURLEncoding.EncodeToString(raw)
	frame["payload_length"] = len(raw)
	frame["payload_sha256"] = testDomain("R6J-OBS-PAYLOAD/v1", raw)
	delete(frame, "record_hash")
	frame["record_hash"] = testDomain("R6J-OBS-RECORD/v1", testJSON(t, frame))
}

func TestLocalHashesBoundsAndBase64(t *testing.T) {
	f := testFrame(t, "SupervisorStarted")
	for _, key := range []string{"epoch", "sequence", "observed_time", "payload_length"} {
		orig := f[key]
		f[key] = true
		if _, err := ParseEvidenceFrame(testJSON(t, f)); err == nil {
			t.Errorf("boolean %s accepted", key)
		}
		f[key] = orig
	}
	for _, tc := range []struct {
		key string
		bad any
	}{
		{"epoch", json.Number("9223372036854775808")}, {"sequence", 16385},
		{"observed_time", json.Number("-9223372036854775809")}, {"payload_length", 2097153},
		{"payload", "Zh"}, {"payload", f["payload"].(string) + "="},
		{"payload_sha256", testZeroHash}, {"record_hash", testZeroHash},
	} {
		orig := f[tc.key]
		f[tc.key] = tc.bad
		if _, err := ParseEvidenceFrame(testJSON(t, f)); err == nil {
			t.Errorf("bad %s accepted", tc.key)
		}
		f[tc.key] = orig
	}
	f["epoch"] = json.Number("9007199254740993")
	delete(f, "record_hash")
	f["record_hash"] = testDomain("R6J-OBS-RECORD/v1", testJSON(t, f))
	if _, err := ParseEvidenceFrame(testJSON(t, f)); err != nil {
		t.Fatalf("exact >2^53 token refused: %v", err)
	}
	a := testAck()
	for _, key := range []string{"epoch", "sequence", "durable_offset"} {
		orig := a[key]
		a[key] = json.Number("9223372036854775808")
		if _, err := ParseAck(testJSON(t, a)); err == nil {
			t.Errorf("overflow %s accepted", key)
		}
		a[key] = orig
	}
	a["sequence"] = 16385
	if _, err := ParseAck(testJSON(t, a)); err == nil {
		t.Error("Ack sequence overflow accepted")
	}
	h := testObserverHello()
	limits := h["requested_limits"].(map[string]any)
	limits["max_sources"] = true
	if _, err := ParseObserverHello(testJSON(t, h)); err == nil {
		t.Error("boolean nested fixed limit accepted")
	}
	limits["max_sources"] = 64
	limits["unknown"] = 1
	if _, err := ParseObserverHello(testJSON(t, h)); err == nil {
		t.Error("extra nested limit accepted")
	}
	if _, err := ParseEvidenceFrame([]byte(strings.Repeat("x", maxEvidenceFrameBytes+1))); err == nil {
		t.Error("oversize frame accepted")
	}
}

func TestJournalLocalSelfConsistencyDoesNotNeedHistory(t *testing.T) {
	h := testHeader(t)
	h["session_binding_sha256"] = testZeroHash
	if _, err := ParseJournalHeader(testJSON(t, h)); err == nil {
		t.Error("wrong local session hash accepted")
	}
	j := testJournalFrame(t)
	j["frame_sha256"] = testZeroHash
	if _, err := ParseJournalFrame(testJSON(t, j)); err == nil {
		t.Error("wrong embedded frame hash accepted")
	}
	j = testJournalFrame(t)
	j["transaction_kind"] = "COMPLETE"
	closeoutExpectField(t, closeoutParseShape("JournalFrame", testJSON(t, j)), "transaction_kind")
	c := testCommit(t)
	c["commit_id"] = testZeroHash
	if _, err := ParseJournalCommit(testJSON(t, c)); err == nil {
		t.Error("wrong split commit ID accepted")
	}
	c = testCommit(t)
	c["next_source_state"] = "COMPLETE"
	closeoutRefreshCommitHashes(t, c)
	closeoutExpectField(t, closeoutParseShape("JournalCommit", testJSON(t, c)), "next_source_state")
	for _, tc := range []struct {
		kind  string
		wrong []string
	}{
		{"COMPLETE", []string{"OPEN", "ABORTED"}},
		{"ABORT", []string{"OPEN", "COMPLETE"}},
	} {
		for _, state := range tc.wrong {
			c := testCommit(t)
			setFixture(c, "transaction_kind", tc.kind, "next_source_state", state)
			closeoutRefreshCommitHashes(t, c)
			closeoutExpectField(t, closeoutParseShape("JournalCommit", testJSON(t, c)), "next_source_state")
		}
	}
	for _, tc := range []struct {
		failure bool
		kind    string
	}{{false, "COMPLETE"}, {true, "ABORT"}} {
		frame := testFrame(t, "SourceComplete")
		payload := testPayload("SourceComplete")
		payload["result_kind"] = "supervisor_failure"
		payload["evidence_failure"] = tc.failure
		setTestFramePayload(t, frame, payload)
		raw := testJSON(t, frame)
		wrapper := testJournalFrame(t)
		wrapper["exact_frame_bytes_b64url"] = base64.RawURLEncoding.EncodeToString(raw)
		wrapper["frame_length"] = len(raw)
		wrapper["frame_sha256"] = testDomain("R6J-JOURNAL-FRAME/v2", raw)
		wrapper["evidence_record_hash"] = frame["record_hash"]
		wrapper["payload_type"] = "SourceComplete"
		wrapper["transaction_kind"] = tc.kind
		if _, err := ParseJournalFrame(testJSON(t, wrapper)); err != nil {
			t.Errorf("non-success completion with evidence_failure=%t refused: %v", tc.failure, err)
		}
	}
}

const closeoutMaxI64 = int64(9_223_372_036_854_775_807)
const closeoutMinI64 = int64(-9_223_372_036_854_775_808)

func closeoutNumber(n int64) json.Number { return json.Number(strconv.FormatInt(n, 10)) }

func closeoutExpectField(t *testing.T, err error, field string) {
	t.Helper()
	want := "outside observer structural refusal: " + field
	if err == nil || err.Error() != want {
		t.Fatalf("want isolated %q refusal, got %v", field, err)
	}
}

// These fixture hashes use only encoding/json and crypto/sha256. They never
// call the production canonical encoder or hash-domain helper.
func closeoutRefreshRecordHash(t testing.TB, frame map[string]any) {
	t.Helper()
	core := make(map[string]any, len(frame)-1)
	for key, value := range frame {
		if key != "record_hash" {
			core[key] = value
		}
	}
	frame["record_hash"] = testDomain("R6J-OBS-RECORD/v1", testJSON(t, core))
}

func closeoutRefreshHeaderHashes(t testing.TB, header map[string]any) {
	t.Helper()
	core := map[string]any{}
	for _, key := range []string{"endpoint_nonce", "entry_digest", "epoch", "observer_session_nonce", "observer_spiffe_id", "permit_consumption_receipt_sha256", "permit_digest", "receiver_session_nonce", "receiver_spiffe_id", "run_id", "source_instance_id"} {
		core[key] = header[key]
	}
	session := testDomain("R6J-SESSION-BINDING/v2", testJSON(t, core))
	header["session_binding_sha256"] = session
	header["journal_identity_sha256"] = testDomain("R6J-JOURNAL-IDENTITY/v2", testJSON(t,
		map[string]any{"journal_nonce": header["journal_nonce"], "session_binding_sha256": session}))
}

func closeoutRefreshCommitHashes(t testing.TB, commit map[string]any) {
	t.Helper()
	core := make(map[string]any, len(commit)-2)
	for key, value := range commit {
		if key != "commit_hash" && key != "commit_id" {
			core[key] = value
		}
	}
	hash := testDomain("R6J-JOURNAL-COMMIT-HASH/v2", testJSON(t, core))
	decoded, err := hex.DecodeString(hash)
	if err != nil {
		t.Fatal(err)
	}
	commit["commit_hash"] = hash
	commit["commit_id"] = testDomain("R6J-JOURNAL-COMMIT-ID/v2", decoded)
}

func closeoutShapeFixture(t *testing.T, shape string) map[string]any {
	t.Helper()
	switch shape {
	case "EvidenceFrame":
		return testFrame(t, "SupervisorStarted")
	case "Ack":
		return testAck()
	case "JournalHeader":
		return testHeader(t)
	case "JournalFrame":
		return testJournalFrame(t)
	case "JournalCommit":
		return testCommit(t)
	case "ObserverHello":
		return testObserverHello()
	case "ReceiverHello":
		return testReceiverHello()
	default:
		t.Fatalf("unknown closeout shape %q", shape)
		return nil
	}
}

func closeoutParseShape(shape string, raw []byte) error {
	switch shape {
	case "EvidenceFrame":
		_, err := ParseEvidenceFrame(raw)
		return err
	case "Ack":
		_, err := ParseAck(raw)
		return err
	case "JournalHeader":
		_, err := ParseJournalHeader(raw)
		return err
	case "JournalFrame":
		_, err := ParseJournalFrame(raw)
		return err
	case "JournalCommit":
		_, err := ParseJournalCommit(raw)
		return err
	case "ObserverHello":
		_, err := ParseObserverHello(raw)
		return err
	case "ReceiverHello":
		_, err := ParseReceiverHello(raw)
		return err
	default:
		return structuralError("unknown test shape")
	}
}

func closeoutRefreshShapeHashes(t *testing.T, shape string, obj map[string]any) {
	t.Helper()
	switch shape {
	case "EvidenceFrame":
		closeoutRefreshRecordHash(t, obj)
	case "JournalHeader":
		closeoutRefreshHeaderHashes(t, obj)
	case "JournalCommit":
		closeoutRefreshCommitHashes(t, obj)
	}
}

func closeoutSetJournalFrameSequence(t *testing.T, wrapper map[string]any, n int64) {
	t.Helper()
	frame := testFrame(t, "SupervisorStarted")
	frame["sequence"] = closeoutNumber(n)
	closeoutRefreshRecordHash(t, frame)
	raw := testJSON(t, frame)
	wrapper["source_sequence"] = closeoutNumber(n)
	wrapper["transaction_sequence"] = closeoutNumber(n)
	wrapper["exact_frame_bytes_b64url"] = base64.RawURLEncoding.EncodeToString(raw)
	wrapper["frame_length"] = len(raw)
	wrapper["frame_sha256"] = testDomain("R6J-JOURNAL-FRAME/v2", raw)
	wrapper["evidence_record_hash"] = frame["record_hash"]
}

func TestCloseoutSelectedTopLevelNumericKindAndBounds(t *testing.T) {
	// Independent selected-contract matrix: inclusive numeric ranges and fixed
	// numeric literals for all seven top-level schemas. Lengths have separate
	// decoded-byte relationships; their pure range neighbors are below.
	cases := []struct {
		shape, field  string
		min, max      int64
		lengthCoupled bool
	}{
		{"EvidenceFrame", "version", 1, 1, false},
		{"EvidenceFrame", "epoch", 1, closeoutMaxI64, false},
		{"EvidenceFrame", "sequence", 1, 16_384, false},
		{"EvidenceFrame", "observed_time", closeoutMinI64, closeoutMaxI64, false},
		{"EvidenceFrame", "payload_length", 0, 2_097_152, true},
		{"Ack", "version", 1, 1, false},
		{"Ack", "epoch", 1, closeoutMaxI64, false},
		{"Ack", "sequence", 1, 16_384, false},
		{"Ack", "durable_offset", 1, closeoutMaxI64, false},
		{"JournalHeader", "version", 2, 2, false},
		{"JournalHeader", "epoch", 1, closeoutMaxI64, false},
		{"JournalFrame", "version", 2, 2, false},
		{"JournalFrame", "frame_length", 1, 2_162_688, true},
		{"JournalFrame", "source_sequence", 1, 16_384, false},
		{"JournalFrame", "transaction_sequence", 1, 16_384, false},
		{"JournalCommit", "version", 2, 2, false},
		{"JournalCommit", "durable_offset_after_commit", 1, closeoutMaxI64, false},
		{"JournalCommit", "source_sequence", 1, 16_384, false},
		{"JournalCommit", "transaction_sequence", 1, 16_384, false},
		{"ObserverHello", "version", 1, 1, false},
		{"ObserverHello", "epoch", 1, closeoutMaxI64, false},
		{"ReceiverHello", "version", 1, 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.shape+"/"+tc.field, func(t *testing.T) {
			base := closeoutShapeFixture(t, tc.shape)
			if err := closeoutParseShape(tc.shape, testJSON(t, base)); err != nil {
				t.Fatalf("valid baseline refused: %v", err)
			}
			refuse := func(label string, value any) {
				t.Run(label, func(t *testing.T) {
					obj := closeoutShapeFixture(t, tc.shape)
					obj[tc.field] = value
					closeoutRefreshShapeHashes(t, tc.shape, obj)
					closeoutExpectField(t, closeoutParseShape(tc.shape, testJSON(t, obj)), tc.field)
				})
			}
			refuse("boolean-true", true)
			refuse("boolean-false", false)
			if tc.min == closeoutMinI64 {
				refuse("below-min", json.Number("-9223372036854775809"))
			} else {
				refuse("below-min", closeoutNumber(tc.min-1))
			}
			if tc.max == closeoutMaxI64 {
				refuse("above-max", json.Number("9223372036854775808"))
			} else {
				refuse("above-max", closeoutNumber(tc.max+1))
			}
			if tc.lengthCoupled {
				return
			}
			for _, edge := range []struct {
				name  string
				value int64
			}{{"at-min", tc.min}, {"at-max", tc.max}} {
				t.Run(edge.name, func(t *testing.T) {
					obj := closeoutShapeFixture(t, tc.shape)
					if tc.shape == "JournalFrame" && (tc.field == "source_sequence" || tc.field == "transaction_sequence") {
						closeoutSetJournalFrameSequence(t, obj, edge.value)
					} else if tc.shape == "JournalCommit" && (tc.field == "source_sequence" || tc.field == "transaction_sequence") {
						obj["source_sequence"] = closeoutNumber(edge.value)
						obj["transaction_sequence"] = closeoutNumber(edge.value)
					} else {
						obj[tc.field] = closeoutNumber(edge.value)
					}
					closeoutRefreshShapeHashes(t, tc.shape, obj)
					if err := closeoutParseShape(tc.shape, testJSON(t, obj)); err != nil {
						t.Fatalf("valid boundary %d refused: %v", edge.value, err)
					}
				})
			}
		})
	}
}

func TestCloseoutBothHelloLimitsObjects(t *testing.T) {
	// The seven literal values are copied from the selected wire contract, not
	// from parseLimits or the production ProtocolLimits type.
	limits := []struct {
		field string
		want  int64
	}{
		{"evidence_frame_max_bytes", 2_162_688},
		{"evidence_payload_max_bytes", 2_097_152},
		{"max_frames_per_session", 65_536},
		{"max_frames_per_source", 16_384},
		{"max_sources", 64},
		{"per_source_aggregate_max_bytes", 16_777_216},
		{"session_aggregate_max_bytes", 67_108_864},
	}
	for _, shape := range []struct{ name, nested string }{
		{"ObserverHello", "requested_limits"},
		{"ReceiverHello", "accepted_limits"},
	} {
		t.Run(shape.name, func(t *testing.T) {
			if err := closeoutParseShape(shape.name, testJSON(t, closeoutShapeFixture(t, shape.name))); err != nil {
				t.Fatalf("valid limits refused: %v", err)
			}
			for _, item := range limits {
				t.Run(item.field, func(t *testing.T) {
					for _, mutation := range []struct {
						name  string
						value any
					}{
						{"boolean-true", true}, {"boolean-false", false},
						{"below", closeoutNumber(item.want - 1)},
						{"above", closeoutNumber(item.want + 1)},
						{"int64-overflow", json.Number("9223372036854775808")},
					} {
						t.Run(mutation.name, func(t *testing.T) {
							obj := closeoutShapeFixture(t, shape.name)
							obj[shape.nested].(map[string]any)[item.field] = mutation.value
							closeoutExpectField(t, closeoutParseShape(shape.name, testJSON(t, obj)), item.field)
						})
					}
					obj := closeoutShapeFixture(t, shape.name)
					obj[shape.nested].(map[string]any)[item.field] = closeoutNumber(item.want)
					if err := closeoutParseShape(shape.name, testJSON(t, obj)); err != nil {
						t.Fatalf("exact selected limit refused: %v", err)
					}
				})
			}
			for _, mutation := range []struct {
				name   string
				change func(map[string]any)
			}{
				{"missing", func(m map[string]any) { delete(m, "max_sources") }},
				{"unknown", func(m map[string]any) { m["other"] = 1 }},
			} {
				t.Run(mutation.name, func(t *testing.T) {
					obj := closeoutShapeFixture(t, shape.name)
					mutation.change(obj[shape.nested].(map[string]any))
					closeoutExpectField(t, closeoutParseShape(shape.name, testJSON(t, obj)), "nested field set")
				})
			}
		})
	}
}

func closeoutPayloadFixture(kind, branch string) map[string]any {
	payload := testPayload(kind)
	if kind == "SupervisorExitObserved" && branch == "signaled" {
		payload["wait_code_kind"] = "signaled"
		payload["exit_code"] = nil
		payload["signal"] = 1
	}
	if kind == "SourceComplete" && branch == "failure" {
		payload["result_kind"] = "supervisor_failure"
	}
	return payload
}

func closeoutParsePayload(t *testing.T, kind string, payload map[string]any) error {
	t.Helper()
	frame := testFrame(t, kind)
	setTestFramePayload(t, frame, payload) // Rehash payload bytes, length, and frame record independently.
	_, err := ParseEvidenceFrame(testJSON(t, frame))
	return err
}

func TestCloseoutFivePayloadNumericKindAndBounds(t *testing.T) {
	// Every selected payload integer position appears once; SourceComplete
	// has no integer position. Exit has a separate row for each branch number.
	cases := []struct {
		kind, branch, field string
		min, max            int64
	}{
		{"SupervisorStarted", "", "parent_pid", 1, 1},
		{"SupervisorStarted", "", "pid", 2, 4_294_967_295},
		{"SupervisorStarted", "", "process_group_id", 2, 4_294_967_295},
		{"SupervisorStarted", "", "pid_namespace_device", 0, closeoutMaxI64},
		{"SupervisorStarted", "", "pid_namespace_inode", 0, closeoutMaxI64},
		{"SupervisorStarted", "", "mount_namespace_device", 0, closeoutMaxI64},
		{"SupervisorStarted", "", "mount_namespace_inode", 0, closeoutMaxI64},
		{"SupervisorExitObserved", "exited", "pid", 2, 4_294_967_295},
		{"SupervisorExitObserved", "exited", "exit_code", 0, 255},
		{"SupervisorExitObserved", "signaled", "signal", 1, 64},
		{"SupervisorExitObserved", "exited", "observed_by_pid", 1, 1},
		{"SupervisorReaped", "", "pid", 2, 4_294_967_295},
		{"SupervisorReaped", "", "reap_count", 1, 1},
		{"SupervisorReaped", "", "wait_owner_pid", 1, 1},
		{"NamespaceDrained", "", "supervisor_pid", 2, 4_294_967_295},
		{"NamespaceDrained", "", "term_signal_count", 0, closeoutMaxI64},
		{"NamespaceDrained", "", "kill_signal_count", 0, closeoutMaxI64},
		{"NamespaceDrained", "", "reaped_descendant_count", 0, closeoutMaxI64},
	}
	for _, tc := range cases {
		t.Run(tc.kind+"/"+tc.branch+"/"+tc.field, func(t *testing.T) {
			if err := closeoutParsePayload(t, tc.kind, closeoutPayloadFixture(tc.kind, tc.branch)); err != nil {
				t.Fatalf("valid payload refused: %v", err)
			}
			mutations := []struct {
				name  string
				value any
			}{
				{"boolean-true", true}, {"boolean-false", false},
				{"below", closeoutNumber(tc.min - 1)},
			}
			if tc.max == closeoutMaxI64 {
				mutations = append(mutations, struct {
					name  string
					value any
				}{"above", json.Number("9223372036854775808")})
			} else {
				mutations = append(mutations, struct {
					name  string
					value any
				}{"above", closeoutNumber(tc.max + 1)})
			}
			for _, mutation := range mutations {
				t.Run(mutation.name, func(t *testing.T) {
					payload := closeoutPayloadFixture(tc.kind, tc.branch)
					payload[tc.field] = mutation.value
					closeoutExpectField(t, closeoutParsePayload(t, tc.kind, payload), tc.field)
				})
			}
			for _, edge := range []struct {
				name  string
				value int64
			}{{"at-min", tc.min}, {"at-max", tc.max}} {
				t.Run(edge.name, func(t *testing.T) {
					payload := closeoutPayloadFixture(tc.kind, tc.branch)
					payload[tc.field] = closeoutNumber(edge.value)
					if tc.kind == "SupervisorStarted" && (tc.field == "pid" || tc.field == "process_group_id") {
						payload["pid"] = closeoutNumber(edge.value)
						payload["process_group_id"] = closeoutNumber(edge.value)
					}
					if err := closeoutParsePayload(t, tc.kind, payload); err != nil {
						t.Fatalf("valid boundary %d refused: %v", edge.value, err)
					}
				})
			}
		})
	}
}

func TestCloseoutPayloadBooleanAndNullablePositions(t *testing.T) {
	booleans := []struct {
		kind, branch, field   string
		allowTrue, allowFalse bool
	}{
		{"SupervisorStarted", "", "pidfd_bound", true, false},
		{"SupervisorExitObserved", "exited", "core_dumped", false, true},
		{"SupervisorExitObserved", "signaled", "core_dumped", true, true},
		{"SupervisorExitObserved", "exited", "identity_match", true, false},
		{"SupervisorExitObserved", "signaled", "identity_match", true, false},
		{"SupervisorReaped", "", "pidfd_bound", true, false},
		{"SourceComplete", "", "supervisor_reaped_once", true, false},
		{"SourceComplete", "", "namespace_drained", true, false},
		{"SourceComplete", "", "evidence_failure", false, true},
		{"SourceComplete", "failure", "evidence_failure", true, true},
	}
	for _, tc := range booleans {
		t.Run(tc.kind+"/"+tc.branch+"/"+tc.field, func(t *testing.T) {
			for _, mutation := range []struct {
				name     string
				value    any
				accepted bool
			}{
				{"integer-zero", closeoutNumber(0), false},
				{"integer-one", closeoutNumber(1), false},
				{"boolean-true", true, tc.allowTrue},
				{"boolean-false", false, tc.allowFalse},
			} {
				t.Run(mutation.name, func(t *testing.T) {
					payload := closeoutPayloadFixture(tc.kind, tc.branch)
					payload[tc.field] = mutation.value
					err := closeoutParsePayload(t, tc.kind, payload)
					if mutation.accepted && err != nil {
						t.Fatalf("valid boolean refused: %v", err)
					}
					if !mutation.accepted {
						closeoutExpectField(t, err, tc.field)
					}
				})
			}
		})
	}
	for _, tc := range []struct {
		branch, field string
		value         any
		accepted      bool
	}{
		{"exited", "exit_code", closeoutNumber(0), true},
		{"exited", "exit_code", closeoutNumber(255), true},
		{"exited", "exit_code", nil, false},
		{"exited", "signal", nil, true},
		{"exited", "signal", closeoutNumber(1), false},
		{"signaled", "exit_code", nil, true},
		{"signaled", "exit_code", closeoutNumber(0), false},
		{"signaled", "signal", closeoutNumber(1), true},
		{"signaled", "signal", closeoutNumber(64), true},
		{"signaled", "signal", nil, false},
	} {
		t.Run("SupervisorExitObserved/"+tc.branch+"/"+tc.field+"/"+strconv.FormatBool(tc.accepted)+"/"+string(testJSON(t, tc.value)), func(t *testing.T) {
			payload := closeoutPayloadFixture("SupervisorExitObserved", tc.branch)
			payload[tc.field] = tc.value
			err := closeoutParsePayload(t, "SupervisorExitObserved", payload)
			if tc.accepted && err != nil {
				t.Fatalf("valid conditional value refused: %v", err)
			}
			if !tc.accepted {
				closeoutExpectField(t, err, tc.field)
			}
		})
	}
}

func TestCloseoutSharedRangeSizeAndBase64Guards(t *testing.T) {
	for _, tc := range []struct {
		name     string
		min, max int64
	}{
		{"payload_length", 0, 2_097_152},
		{"frame_length", 1, 2_162_688},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, edge := range []struct {
				name, raw string
				accepted  bool
			}{
				{"below", strconv.FormatInt(tc.min-1, 10), false},
				{"at-min", strconv.FormatInt(tc.min, 10), true},
				{"at-max", strconv.FormatInt(tc.max, 10), true},
				{"above", strconv.FormatInt(tc.max+1, 10), false},
				{"int64-overflow", "9223372036854775808", false},
			} {
				t.Run(edge.name, func(t *testing.T) {
					_, err := intField(map[string]any{tc.name: canonicalInteger(edge.raw)}, tc.name, tc.min, tc.max)
					if edge.accepted && err != nil {
						t.Fatalf("valid boundary refused: %v", err)
					}
					if !edge.accepted {
						closeoutExpectField(t, err, tc.name)
					}
				})
			}
		})
	}
	for _, tc := range []struct {
		name, raw string
		max       int
		field     string
		accepted  bool
	}{
		{"at-byte-limit", `{"a":0}`, 7, "", true},
		{"just-over-byte-limit", `{"a":0}`, 6, "byte bound", false},
		{"missing-field", `{}`, 7, "field set", false},
		{"unknown-field", `{"a":0,"b":0}`, 13, "field set", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := exactObject([]byte(tc.raw), tc.max, "a")
			if tc.accepted && err != nil {
				t.Fatalf("valid canonical object refused: %v", err)
			}
			if !tc.accepted {
				closeoutExpectField(t, err, tc.field)
			}
		})
	}
	for _, tc := range []struct {
		name, value          string
		maxDecoded, maxChars int
		accepted             bool
	}{
		{"empty", "", 1, 2, true},
		{"exact-decoded-and-chars", "Zg", 1, 2, true},
		{"url-alphabet", "-_8", 2, 3, true},
		{"noncanonical-trailing-bits", "Zh", 1, 2, false},
		{"padding", "Zg=", 1, 4, false},
		{"invalid-character", "Zg+", 1, 4, false},
		{"decoded-overflow", "Zm8", 1, 3, false},
		{"character-overflow", "Zg", 1, 1, false},
	} {
		t.Run("base64/"+tc.name, func(t *testing.T) {
			decoded, err := base64Field(map[string]any{"payload": tc.value}, "payload", tc.maxDecoded, tc.maxChars)
			if tc.accepted {
				if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != tc.value {
					t.Fatalf("valid unpadded base64url refused or changed: %v", err)
				}
			} else {
				closeoutExpectField(t, err, "payload")
			}
		})
	}
	frame := testFrame(t, "SupervisorStarted")
	if err := closeoutParseShape("EvidenceFrame", testJSON(t, frame)); err != nil {
		t.Fatalf("exact payload length baseline refused: %v", err)
	}
	frame["payload_length"] = closeoutNumber(int64(frame["payload_length"].(int) + 1))
	closeoutRefreshRecordHash(t, frame)
	closeoutExpectField(t, closeoutParseShape("EvidenceFrame", testJSON(t, frame)), "payload_length")
	wrapper := testJournalFrame(t)
	wrapper["frame_length"] = closeoutNumber(int64(wrapper["frame_length"].(int) + 1))
	closeoutExpectField(t, closeoutParseShape("JournalFrame", testJSON(t, wrapper)), "frame_length")
}

func TestCloseoutIndependentHashesAndLocalBindings(t *testing.T) {
	frame := testFrame(t, "SupervisorStarted")
	frame["epoch"] = closeoutNumber(9_007_199_254_740_993)
	closeoutRefreshRecordHash(t, frame)
	if err := closeoutParseShape("EvidenceFrame", testJSON(t, frame)); err != nil {
		t.Fatalf("rehash with exact >2^53 epoch refused: %v", err)
	}
	frame["payload_sha256"] = testZeroHash
	closeoutRefreshRecordHash(t, frame)
	closeoutExpectField(t, closeoutParseShape("EvidenceFrame", testJSON(t, frame)), "payload_sha256")
	frame = testFrame(t, "SupervisorStarted")
	frame["record_hash"] = testZeroHash
	closeoutExpectField(t, closeoutParseShape("EvidenceFrame", testJSON(t, frame)), "record_hash")

	header := testHeader(t)
	header["epoch"] = closeoutNumber(9_007_199_254_740_993)
	closeoutExpectField(t, closeoutParseShape("JournalHeader", testJSON(t, header)), "session_binding_sha256")
	closeoutRefreshHeaderHashes(t, header)
	if err := closeoutParseShape("JournalHeader", testJSON(t, header)); err != nil {
		t.Fatalf("rehash with exact >2^53 epoch refused: %v", err)
	}
	header["journal_identity_sha256"] = testZeroHash
	closeoutExpectField(t, closeoutParseShape("JournalHeader", testJSON(t, header)), "journal_identity_sha256")

	wrapper := testJournalFrame(t)
	wrapper["frame_sha256"] = testZeroHash
	closeoutExpectField(t, closeoutParseShape("JournalFrame", testJSON(t, wrapper)), "frame_sha256")
	wrapper = testJournalFrame(t)
	wrapper["source_sequence"] = closeoutNumber(2)
	wrapper["transaction_sequence"] = closeoutNumber(2)
	closeoutExpectField(t, closeoutParseShape("JournalFrame", testJSON(t, wrapper)), "embedded frame binding")

	commit := testCommit(t)
	commit["source_sequence"] = closeoutNumber(2)
	commit["transaction_sequence"] = closeoutNumber(2)
	closeoutExpectField(t, closeoutParseShape("JournalCommit", testJSON(t, commit)), "commit_hash")
	closeoutRefreshCommitHashes(t, commit)
	if err := closeoutParseShape("JournalCommit", testJSON(t, commit)); err != nil {
		t.Fatalf("rehashed commit sequences refused: %v", err)
	}
	commit["commit_id"] = testZeroHash
	closeoutExpectField(t, closeoutParseShape("JournalCommit", testJSON(t, commit)), "commit_id")

	complete := closeoutPayloadFixture("SourceComplete", "")
	complete["last_nonfinal_record_hash"] = testOneHash
	closeoutExpectField(t, closeoutParsePayload(t, "SourceComplete", complete), "last_nonfinal_record_hash")
	started := closeoutPayloadFixture("SupervisorStarted", "")
	started["process_group_id"] = closeoutNumber(3)
	closeoutExpectField(t, closeoutParsePayload(t, "SupervisorStarted", started), "process_group_id")
}

func TestJournalFrameWrapperBindings(t *testing.T) {
	checkFixture := func(t *testing.T, baseline, wrapper map[string]any, changed string) EvidenceFrame {
		t.Helper()
		if len(wrapper) != 12 || len(baseline) != 12 {
			t.Fatal("JournalFrame fixture must have exactly 12 fields")
		}
		for key, want := range baseline {
			if key == changed {
				if reflect.DeepEqual(wrapper[key], want) {
					t.Fatalf("targeted outer field %s did not change", key)
				}
				continue
			}
			if !reflect.DeepEqual(wrapper[key], want) {
				t.Fatalf("unrelated outer field %s changed", key)
			}
		}
		encoded := wrapper["exact_frame_bytes_b64url"].(string)
		raw, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || base64.RawURLEncoding.EncodeToString(raw) != encoded {
			t.Fatalf("embedded bytes are not canonical base64url: %v", err)
		}
		if len(raw) != wrapper["frame_length"].(int) || wrapper["frame_sha256"] != testDomain("R6J-JOURNAL-FRAME/v2", raw) {
			t.Fatal("embedded frame length or independent digest changed")
		}
		embedded, err := ParseEvidenceFrame(raw)
		if err != nil {
			t.Fatalf("embedded frame is not independently valid: %v", err)
		}
		if embedded.RecordHash != baseline["evidence_record_hash"] || embedded.PayloadType != baseline["payload_type"] || embedded.Sequence != int64(baseline["source_sequence"].(int)) {
			t.Fatal("baseline wrapper does not match valid embedded frame")
		}
		return embedded
	}

	t.Run("matching-positive", func(t *testing.T) {
		baseline, wrapper := testJournalFrame(t), testJournalFrame(t)
		embedded := checkFixture(t, baseline, wrapper, "")
		parsed, err := ParseJournalFrame(testJSON(t, wrapper))
		if err != nil {
			t.Fatalf("matching wrapper refused: %v", err)
		}
		if parsed.EvidenceRecordHash != embedded.RecordHash || parsed.PayloadType != embedded.PayloadType || parsed.SourceSequence != embedded.Sequence || parsed.EmbeddedFrame.RecordHash != embedded.RecordHash || parsed.EmbeddedFrame.PayloadType != embedded.PayloadType || parsed.EmbeddedFrame.Sequence != embedded.Sequence {
			t.Fatal("parsed wrapper and embedded fields do not match fixture")
		}
	})
	t.Run("record-hash-mismatch", func(t *testing.T) {
		baseline, wrapper := testJournalFrame(t), testJournalFrame(t)
		wrapper["evidence_record_hash"] = testOneHash
		embedded := checkFixture(t, baseline, wrapper, "evidence_record_hash")
		if len(testOneHash) != 64 || wrapper["evidence_record_hash"] == embedded.RecordHash {
			t.Fatal("outer record hash is not a distinct valid hex64 value")
		}
		closeoutExpectField(t, closeoutParseShape("JournalFrame", testJSON(t, wrapper)), "embedded frame binding")
	})
	t.Run("payload-type-mismatch", func(t *testing.T) {
		baseline, wrapper := testJournalFrame(t), testJournalFrame(t)
		wrapper["payload_type"] = "SupervisorReaped"
		embedded := checkFixture(t, baseline, wrapper, "payload_type")
		if embedded.PayloadType != "SupervisorStarted" || wrapper["transaction_kind"] != "EVIDENCE" {
			t.Fatal("payload mismatch fixture lost its valid local kind")
		}
		closeoutExpectField(t, closeoutParseShape("JournalFrame", testJSON(t, wrapper)), "embedded frame binding")
	})
}

func TestEvidenceFrameInitialPreviousRecordHash(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sequence int
		previous string
		refuse   bool
	}{
		{"sequence-one-zero-positive", 1, testZeroHash, false},
		{"sequence-one-nonzero-refusal", 1, testOneHash, true},
		{"sequence-two-nonzero-positive", 2, testOneHash, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseline, frame := testFrame(t, "SupervisorStarted"), testFrame(t, "SupervisorStarted")
			frame["sequence"] = tc.sequence
			frame["previous_record_hash"] = tc.previous
			originalRecordHash := frame["record_hash"]
			closeoutRefreshRecordHash(t, frame)
			if len(frame) != 17 || len(tc.previous) != 64 || tc.previous != strings.Repeat(string(tc.previous[0]), 64) {
				t.Fatal("frame or previous-record-hash fixture has wrong shape")
			}
			core := make(map[string]any, 16)
			for key, value := range frame {
				if key != "record_hash" {
					core[key] = value
				}
			}
			if len(core) != 16 || frame["record_hash"] != testDomain("R6J-OBS-RECORD/v1", testJSON(t, core)) {
				t.Fatal("independent 16-field record hash was not installed")
			}
			for key, want := range baseline {
				if key != "sequence" && key != "previous_record_hash" && key != "record_hash" && !reflect.DeepEqual(frame[key], want) {
					t.Fatalf("unrelated frame field %s changed", key)
				}
			}
			payload, err := base64.RawURLEncoding.DecodeString(frame["payload"].(string))
			if err != nil || len(payload) != frame["payload_length"].(int) || frame["payload_sha256"] != testDomain("R6J-OBS-PAYLOAD/v1", payload) {
				t.Fatalf("otherwise valid payload bytes/length/hash changed: %v", err)
			}
			if tc.refuse {
				if tc.sequence != 1 || tc.previous == testZeroHash || frame["record_hash"] == originalRecordHash {
					t.Fatal("sequence-one nonzero specimen did not refresh its record hash")
				}
				closeoutExpectField(t, closeoutParseShape("EvidenceFrame", testJSON(t, frame)), "initial previous_record_hash")
				return
			}
			parsed, err := ParseEvidenceFrame(testJSON(t, frame))
			if err != nil {
				t.Fatalf("structurally valid frame refused: %v", err)
			}
			if parsed.Sequence != int64(tc.sequence) || parsed.PreviousRecordHash != tc.previous || parsed.RecordHash != frame["record_hash"] {
				t.Fatal("parsed local fields differ from independently hashed fixture")
			}
		})
	}
}

func TestCloseoutPayloadTokenRules(t *testing.T) {
	// The selected Started token permits ASCII control bytes; later token
	// fields require printable ASCII. The JSON fixture encodes the control
	// byte canonically, so the field rule is the only differing guard.
	started := closeoutPayloadFixture("SupervisorStarted", "")
	started["proc_start_token"] = "\x01"
	if err := closeoutParsePayload(t, "SupervisorStarted", started); err != nil {
		t.Fatalf("Started ASCII control token refused: %v", err)
	}
	for _, kind := range []string{"SupervisorExitObserved", "SupervisorReaped"} {
		payload := closeoutPayloadFixture(kind, "")
		payload["proc_start_token"] = "\x01"
		closeoutExpectField(t, closeoutParsePayload(t, kind, payload), "proc_start_token")
	}
	for _, kind := range []string{"SupervisorStarted", "SupervisorExitObserved", "SupervisorReaped"} {
		for _, tc := range []struct {
			name, token string
			accepted    bool
		}{
			{"at-limit", strings.Repeat("a", 256), true},
			{"over-limit", strings.Repeat("a", 257), false},
			{"non-ascii", "é", false},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				payload := closeoutPayloadFixture(kind, "")
				payload["proc_start_token"] = tc.token
				err := closeoutParsePayload(t, kind, payload)
				if tc.accepted && err != nil {
					t.Fatalf("valid token refused: %v", err)
				}
				if !tc.accepted {
					closeoutExpectField(t, err, "proc_start_token")
				}
			})
		}
	}
}

func TestLabelsCarryNoVersionAndRefuseOthers(t *testing.T) {
	// ES's labels carry no version (David 2026-12-08). Each shape parser
	// refuses its label with V1 or V2 after it (one is the owner's label),
	// every other shape's label, and its label in lower or upper case. Each
	// payload refuses the same forms of its kind as its schema, and every
	// other kind. The frame's payload_type refuses <kind>V1 and the kind in
	// lower or upper case; the journal wrapper's payload_type refuses every
	// <kind>V1 and its frame's kind in lower or upper case.
	shapes := []string{"EvidenceFrame", "Ack", "JournalHeader", "JournalFrame", "JournalCommit", "ObserverHello", "ReceiverHello"}
	for _, shape := range shapes {
		labels := []string{shape + "V1", shape + "V2", strings.ToLower(shape), strings.ToUpper(shape)}
		for _, other := range shapes {
			if other != shape {
				labels = append(labels, other)
			}
		}
		for _, label := range labels {
			t.Run(shape+"/schema/"+label, func(t *testing.T) {
				obj := closeoutShapeFixture(t, shape)
				obj["schema"] = label
				closeoutRefreshShapeHashes(t, shape, obj)
				closeoutExpectField(t, closeoutParseShape(shape, testJSON(t, obj)), "schema")
			})
		}
	}
	kinds := []string{"SupervisorStarted", "SupervisorExitObserved", "SupervisorReaped", "NamespaceDrained", "SourceComplete"}
	for _, kind := range kinds {
		labels := []string{kind + "V1", kind + "V2", strings.ToLower(kind), strings.ToUpper(kind)}
		for _, other := range kinds {
			if other != kind {
				labels = append(labels, other)
			}
		}
		for _, label := range labels {
			t.Run(kind+"/payload_schema/"+label, func(t *testing.T) {
				payload := testPayload(kind)
				payload["schema"] = label
				closeoutExpectField(t, closeoutParsePayload(t, kind, payload), "schema")
			})
		}
		for _, label := range []string{kind + "V1", strings.ToLower(kind), strings.ToUpper(kind)} {
			t.Run(kind+"/payload_type/"+label, func(t *testing.T) {
				frame := testFrame(t, kind)
				frame["payload_type"] = label
				closeoutRefreshRecordHash(t, frame)
				_, err := ParseEvidenceFrame(testJSON(t, frame))
				closeoutExpectField(t, err, "payload_type")
			})
		}
	}
	wrapperLabels := []string{"supervisorstarted", "SUPERVISORSTARTED"}
	for _, kind := range kinds {
		wrapperLabels = append(wrapperLabels, kind+"V1")
	}
	for _, label := range wrapperLabels {
		t.Run("JournalFrame/payload_type/"+label, func(t *testing.T) {
			wrapper := testJournalFrame(t)
			wrapper["payload_type"] = label
			closeoutExpectField(t, closeoutParseShape("JournalFrame", testJSON(t, wrapper)), "payload_type")
		})
	}
}

func TestFixedRoleIdentityAndWaitValuesRefuseOthers(t *testing.T) {
	// Besides its labels, the parser holds eight fields to one fixed value:
	// the frame's producer_role, the two SPIFFE IDs of each of JournalHeader,
	// ObserverHello and ReceiverHello, and NamespaceDrained's
	// waitid_all_result. Each accepts its value and refuses, alone and with
	// every hash recomputed, the value in another case, with one character
	// more or one less, the empty string, the value with a space before or
	// after it and, for a SPIFFE ID, the other side's ID.
	const observer = "spiffe://governed-execution.local/es/r6j/outsideobserver"
	const receiver = "spiffe://governed-execution.local/es/r6j/receiver"
	otherSide := map[string]string{observer: receiver, receiver: observer}
	wrongValues := func(want string) [][2]string {
		otherCase := strings.ToUpper(want)
		if otherCase == want {
			otherCase = strings.ToLower(want)
		}
		values := [][2]string{{"other-case", otherCase}, {"one-more", want + "x"}, {"one-less", want[:len(want)-1]}, {"empty", ""}, {"leading-space", " " + want}, {"trailing-space", want + " "}}
		if other, ok := otherSide[want]; ok {
			values = append(values, [2]string{"other-side", other})
		}
		return values
	}
	for _, site := range []struct{ shape, field, want string }{
		{"EvidenceFrame", "producer_role", "es/outsideobserver"},
		{"JournalHeader", "observer_spiffe_id", observer},
		{"JournalHeader", "receiver_spiffe_id", receiver},
		{"ObserverHello", "observer_spiffe_id", observer},
		{"ObserverHello", "expected_receiver_spiffe_id", receiver},
		{"ReceiverHello", "receiver_spiffe_id", receiver},
		{"ReceiverHello", "expected_observer_spiffe_id", observer},
	} {
		t.Run(site.shape+"/"+site.field+"/fixed", func(t *testing.T) {
			obj := closeoutShapeFixture(t, site.shape)
			if obj[site.field] != site.want {
				t.Fatalf("fixture %s = %v, want %q", site.field, obj[site.field], site.want)
			}
			if err := closeoutParseShape(site.shape, testJSON(t, obj)); err != nil {
				t.Fatalf("fixed value refused: %v", err)
			}
		})
		for _, wrong := range wrongValues(site.want) {
			t.Run(site.shape+"/"+site.field+"/"+wrong[0], func(t *testing.T) {
				obj := closeoutShapeFixture(t, site.shape)
				obj[site.field] = wrong[1]
				closeoutRefreshShapeHashes(t, site.shape, obj)
				closeoutExpectField(t, closeoutParseShape(site.shape, testJSON(t, obj)), site.field)
			})
		}
	}
	t.Run("NamespaceDrained/waitid_all_result/fixed", func(t *testing.T) {
		payload := testPayload("NamespaceDrained")
		if payload["waitid_all_result"] != "ECHILD" {
			t.Fatalf("fixture waitid_all_result = %v, want ECHILD", payload["waitid_all_result"])
		}
		if err := closeoutParsePayload(t, "NamespaceDrained", payload); err != nil {
			t.Fatalf("fixed value refused: %v", err)
		}
	})
	for _, wrong := range wrongValues("ECHILD") {
		t.Run("NamespaceDrained/waitid_all_result/"+wrong[0], func(t *testing.T) {
			payload := testPayload("NamespaceDrained")
			payload["waitid_all_result"] = wrong[1]
			closeoutExpectField(t, closeoutParsePayload(t, "NamespaceDrained", payload), "waitid_all_result")
		})
	}
}

func setFixture(obj map[string]any, pairs ...any) {
	for i := 0; i < len(pairs); i += 2 {
		obj[pairs[i].(string)] = pairs[i+1]
	}
}

func normalizeTestValue(value any) any {
	switch item := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, raw := range item {
			key = strings.ToLower(strings.ReplaceAll(key, "_", ""))
			if key == "exactframebytesb64url" {
				key = "exactframebytes"
			}
			if key == "exactframebytes" || key == "payload" {
				if s, ok := raw.(string); ok {
					if decoded, err := base64.RawURLEncoding.DecodeString(s); err == nil {
						raw = base64.StdEncoding.EncodeToString(decoded)
					}
				}
			}
			out[key] = normalizeTestValue(raw)
		}
		return out
	case []any:
		out := make([]any, len(item))
		for i, raw := range item {
			out[i] = normalizeTestValue(raw)
		}
		return out
	default:
		return value
	}
}

func assertParsedFixture(t *testing.T, got any, fixture map[string]any, skip ...string) {
	t.Helper()
	rawGot, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("parsed value cannot be encoded: %v", err)
	}
	rawWant, err := json.Marshal(fixture)
	if err != nil {
		t.Fatalf("fixture cannot be encoded: %v", err)
	}
	var decoded, want any
	if err := json.Unmarshal(rawGot, &decoded); err != nil {
		t.Fatalf("parsed value decode: %v", err)
	}
	if err := json.Unmarshal(rawWant, &want); err != nil {
		t.Fatalf("fixture decode: %v", err)
	}
	actual, expected := normalizeTestValue(decoded).(map[string]any), normalizeTestValue(want).(map[string]any)
	for _, name := range skip {
		delete(actual, strings.ToLower(name))
		delete(expected, strings.ToLower(name))
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("parsed %T = %+v, want %+v", got, actual, expected)
	}
}

func TestParsedShapesCarryEverySelectedField(t *testing.T) {
	hex64 := func(c byte) string { return strings.Repeat(string(c), 64) }
	hex32 := func(c byte) string { return strings.Repeat(string(c), 32) }
	tests := []struct {
		name    string
		fixture func(*testing.T) (map[string]any, []string)
		parse   func([]byte) (any, error)
	}{
		{"EvidenceFrame", func(t *testing.T) (map[string]any, []string) {
			f := testFrame(t, "SupervisorStarted")
			setFixture(f, "run_id", "run-a", "source_instance_id", "source-b", "qualified_clock_ref", "clock-c", "entry_digest", hex64('a'), "permit_digest", hex64('b'), "previous_record_hash", hex64('c'), "epoch", 3, "sequence", 2, "observed_time", -7)
			closeoutRefreshRecordHash(t, f)
			return f, []string{"PayloadValue"}
		}, func(b []byte) (any, error) { return ParseEvidenceFrame(b) }},
		{"Ack", func(t *testing.T) (map[string]any, []string) {
			a := testAck()
			setFixture(a, "run_id", "run-a", "source_instance_id", "source-b", "source_state", "COMPLETE", "epoch", 4, "sequence", 5, "durable_offset", 9, "record_hash", hex64('a'), "journal_segment_id", hex64('b'), "commit_id", hex64('c'))
			return a, nil
		}, func(b []byte) (any, error) { return ParseAck(b) }},
		{"JournalHeader", func(t *testing.T) (map[string]any, []string) {
			h := testHeader(t)
			setFixture(h, "run_id", "run-a", "source_instance_id", "source-b", "epoch", 4, "entry_digest", hex64('a'), "permit_digest", hex64('b'), "permit_consumption_receipt_sha256", hex64('c'), "endpoint_nonce", hex32('1'), "observer_session_nonce", hex32('2'), "receiver_session_nonce", hex32('3'), "journal_nonce", hex32('4'))
			closeoutRefreshHeaderHashes(t, h)
			return h, nil
		}, func(b []byte) (any, error) { return ParseJournalHeader(b) }},
		{"JournalFrame", func(t *testing.T) (map[string]any, []string) {
			w := testJournalFrame(t)
			closeoutSetJournalFrameSequence(t, w, 2)
			setFixture(w, "journal_identity_sha256", hex64('e'), "session_binding_sha256", hex64('f'))
			return w, []string{"EmbeddedFrame"}
		}, func(b []byte) (any, error) { return ParseJournalFrame(b) }},
		{"JournalCommit", func(t *testing.T) (map[string]any, []string) {
			c := testCommit(t)
			setFixture(c, "transaction_kind", "COMPLETE", "next_source_state", "COMPLETE", "durable_offset_after_commit", 12, "source_sequence", 5, "transaction_sequence", 5, "evidence_record_hash", hex64('a'), "frame_record_sha256", hex64('b'), "journal_identity_sha256", hex64('c'), "previous_commit_hash", hex64('d'), "session_binding_sha256", hex64('e'), "transaction_payload_sha256", hex64('f'))
			closeoutRefreshCommitHashes(t, c)
			return c, nil
		}, func(b []byte) (any, error) { return ParseJournalCommit(b) }},
		{"ObserverHello", func(t *testing.T) (map[string]any, []string) {
			o := testObserverHello()
			setFixture(o, "run_id", "run-a", "source_instance_id", "source-b", "epoch", 4, "entry_digest", hex64('a'), "permit_digest", hex64('b'), "permit_nonce", hex32('1'), "observer_session_nonce", hex32('2'), "endpoint_nonce", hex32('3'))
			return o, nil
		}, func(b []byte) (any, error) { return ParseObserverHello(b) }},
		{"ReceiverHello", func(t *testing.T) (map[string]any, []string) {
			r := testReceiverHello()
			setFixture(r, "run_id", "run-a", "entry_digest", hex64('a'), "receiver_session_nonce", hex32('4'), "endpoint_nonce", hex32('5'))
			return r, nil
		}, func(b []byte) (any, error) { return ParseReceiverHello(b) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture, skip := tc.fixture(t)
			got, err := tc.parse(testJSON(t, fixture))
			if err != nil {
				t.Fatalf("valid fixture refused: %v", err)
			}
			assertParsedFixture(t, got, fixture, skip...)
		})
	}
}

func TestParsedPayloadsCarryEverySelectedField(t *testing.T) {
	hex64 := func(c byte) string { return strings.Repeat(string(c), 64) }
	tests := []struct {
		name, kind, branch, result string
		failure                    bool
	}{
		{"SupervisorStarted", "SupervisorStarted", "", "", false},
		{"SupervisorExitObserved/exited", "SupervisorExitObserved", "exited", "", false},
		{"SupervisorExitObserved/signaled", "SupervisorExitObserved", "signaled", "", false},
		{"SupervisorReaped", "SupervisorReaped", "", "", false},
		{"NamespaceDrained", "NamespaceDrained", "", "", false},
		{"SourceComplete/success", "SourceComplete", "", "success", false},
		{"SourceComplete/supervisor_failure", "SourceComplete", "", "supervisor_failure", false},
		{"SourceComplete/observer_failure", "SourceComplete", "", "observer_failure", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := testPayload(tc.kind)
			switch tc.kind {
			case "SupervisorStarted":
				setFixture(payload, "executable_sha256", hex64('a'), "execution_authority_digest", hex64('b'))
			case "SupervisorExitObserved":
				if tc.branch == "signaled" {
					setFixture(payload, "wait_code_kind", "signaled", "exit_code", nil, "signal", 9, "core_dumped", true)
				}
			case "NamespaceDrained":
				setFixture(payload, "term_signal_count", 3, "kill_signal_count", 5, "reaped_descendant_count", 7)
			case "SourceComplete":
				setFixture(payload, "result_kind", tc.result, "evidence_failure", tc.failure, "terminal_reason", "observed")
			}
			got, err := parseEvidencePayload(tc.kind, testJSON(t, payload))
			if err != nil {
				t.Fatalf("valid payload refused: %v", err)
			}
			assertParsedFixture(t, got, payload, "Schema")
		})
	}
}

func TestASCIIIDAndHexFieldRules(t *testing.T) {
	for _, tc := range []struct {
		value    string
		accepted bool
	}{{"", false}, {strings.Repeat("a", 128), true}, {strings.Repeat("a", 129), false}} {
		_, err := asciiIDField(map[string]any{"id": tc.value}, "id")
		if tc.accepted && err != nil {
			t.Fatalf("valid id length %d refused: %v", len(tc.value), err)
		}
		if !tc.accepted {
			closeoutExpectField(t, err, "id")
		}
	}
	for b := 0; b < 256; b++ {
		ch := string([]byte{byte(b)})
		first := (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
		if got := validASCIIID(ch); got != first {
			t.Fatalf("validASCIIID(first %q) = %t, want %t", ch, got, first)
		}
		rest := first || ch == "." || ch == "_" || ch == "-"
		if got := validASCIIID("a" + ch); got != rest {
			t.Fatalf("validASCIIID(rest %q) = %t, want %t", ch, got, rest)
		}
	}
	for _, tc := range []struct {
		value    string
		accepted bool
	}{{strings.Repeat("a", 31), false}, {strings.Repeat("a", 32), true}, {strings.Repeat("a", 33), false}} {
		_, err := hexField(map[string]any{"h": tc.value}, "h", 32)
		if tc.accepted && err != nil {
			t.Fatalf("valid hex length %d refused: %v", len(tc.value), err)
		}
		if !tc.accepted {
			closeoutExpectField(t, err, "h")
		}
	}
	for b := 0; b < 256; b++ {
		ch := string([]byte{byte(b)})
		_, err := hexField(map[string]any{"h": ch}, "h", 1)
		if want := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f'); want {
			if err != nil {
				t.Fatalf("valid hex character %q refused: %v", ch, err)
			}
		} else {
			closeoutExpectField(t, err, "h")
		}
	}
}

func TestJournalFrameRefusesRefusedEmbeddedFrame(t *testing.T) {
	frame := testFrame(t, "SupervisorStarted")
	frame["record_hash"] = testZeroHash
	raw := testJSON(t, frame)
	wrapper := testJournalFrame(t)
	wrapper["evidence_record_hash"] = frame["record_hash"]
	wrapper["exact_frame_bytes_b64url"] = base64.RawURLEncoding.EncodeToString(raw)
	wrapper["frame_length"] = len(raw)
	wrapper["frame_sha256"] = testDomain("R6J-JOURNAL-FRAME/v2", raw)
	closeoutExpectField(t, closeoutParseShape("JournalFrame", testJSON(t, wrapper)), "record_hash")
}

func TestJournalFrameWrapsEveryPayloadType(t *testing.T) {
	for _, kind := range []string{"SupervisorStarted", "SupervisorExitObserved", "SupervisorReaped", "NamespaceDrained", "SourceComplete"} {
		frame := testFrame(t, kind)
		raw := testJSON(t, frame)
		wrapper := testJournalFrame(t)
		wrapper["evidence_record_hash"] = frame["record_hash"]
		wrapper["exact_frame_bytes_b64url"] = base64.RawURLEncoding.EncodeToString(raw)
		wrapper["frame_length"] = len(raw)
		wrapper["frame_sha256"] = testDomain("R6J-JOURNAL-FRAME/v2", raw)
		wrapper["payload_type"] = kind
		if kind == "SourceComplete" {
			wrapper["transaction_kind"] = "COMPLETE"
		}
		if _, err := ParseJournalFrame(testJSON(t, wrapper)); err != nil {
			t.Fatalf("valid JournalFrame around %s refused: %v", kind, err)
		}
	}
}

func TestSelectedJournalEnums(t *testing.T) {
	a := testAck()
	a["source_state"] = "ABORTED"
	if got, err := ParseAck(testJSON(t, a)); err != nil || got.SourceState != "ABORTED" {
		t.Fatalf("Ack ABORTED source_state: got %q, %v", got.SourceState, err)
	}
	c := testCommit(t)
	setFixture(c, "transaction_kind", "ABORT", "next_source_state", "ABORTED")
	closeoutRefreshCommitHashes(t, c)
	if got, err := ParseJournalCommit(testJSON(t, c)); err != nil || got.TransactionKind != "ABORT" || got.NextSourceState != "ABORTED" {
		t.Fatalf("JournalCommit ABORT/ABORTED: got %s/%s, %v", got.TransactionKind, got.NextSourceState, err)
	}
}
func TestSelectedJournalPayloadAndBase64Rules(t *testing.T) {
	t.Run("JournalFrame sequence pair", func(t *testing.T) {
		wrapper := testJournalFrame(t)
		setFixture(wrapper, "source_sequence", 1, "transaction_sequence", 2)
		closeoutExpectField(t, closeoutParseShape("JournalFrame", testJSON(t, wrapper)), "journal frame sequences")
	})
	t.Run("JournalFrame zero length", func(t *testing.T) {
		wrapper := testJournalFrame(t)
		setFixture(wrapper, "exact_frame_bytes_b64url", "", "frame_length", 0, "frame_sha256", testDomain("R6J-JOURNAL-FRAME/v2", nil))
		closeoutExpectField(t, closeoutParseShape("JournalFrame", testJSON(t, wrapper)), "frame_length")
	})
	t.Run("JournalCommit sequence pair", func(t *testing.T) {
		commit := testCommit(t)
		setFixture(commit, "source_sequence", 1, "transaction_sequence", 2)
		closeoutRefreshCommitHashes(t, commit)
		closeoutExpectField(t, closeoutParseShape("JournalCommit", testJSON(t, commit)), "journal commit sequences")
	})
	t.Run("NamespaceDrained remaining pids", func(t *testing.T) {
		payload := closeoutPayloadFixture("NamespaceDrained", "")
		payload["remaining_pids"] = nil
		closeoutExpectField(t, closeoutParsePayload(t, "NamespaceDrained", payload), "remaining_pids")
	})
	t.Run("SourceComplete terminal reason", func(t *testing.T) {
		for _, tc := range []struct {
			name, value string
			accepted    bool
		}{
			{"empty", "", false}, {"one", "a", true}, {"max", strings.Repeat("a", 256), true}, {"over", strings.Repeat("a", 257), false},
			{"control", "\x01", false}, {"del", "\x7f", false}, {"space", " ", true}, {"tilde", "~", true},
		} {
			payload := testPayload("SourceComplete")
			payload["terminal_reason"] = tc.value
			err := closeoutParsePayload(t, "SourceComplete", payload)
			if tc.accepted && err != nil {
				t.Fatalf("%s: valid reason refused: %v", tc.name, err)
			}
			if !tc.accepted {
				closeoutExpectField(t, err, "terminal_reason")
			}
		}
		started := testPayload("SupervisorStarted")
		started["proc_start_token"] = "\x7f"
		if err := closeoutParsePayload(t, "SupervisorStarted", started); err != nil {
			t.Fatalf("Started ASCII DEL token refused: %v", err)
		}
	})
	t.Run("base64 character limits", func(t *testing.T) {
		for _, tc := range []struct{ maxBytes, want int }{
			{1, 2}, {2, 3}, {3, 4}, {2_097_152, 2_796_203}, {2_162_688, 2_883_584},
		} {
			if got := b64Chars(tc.maxBytes); got != tc.want {
				t.Fatalf("b64Chars(%d) = %d, want %d", tc.maxBytes, got, tc.want)
			}
		}
	})
}

func TestSelectedDocumentByteLimits(t *testing.T) {
	pad := func(t *testing.T, fixture map[string]any, field string, length int) []byte {
		t.Helper()
		fixture[field] = ""
		n := length - len(testJSON(t, fixture))
		if n < 0 {
			t.Fatalf("fixture with empty %s is longer than %d bytes", field, length)
		}
		fixture[field] = strings.Repeat("a", n)
		if raw := testJSON(t, fixture); len(raw) != length {
			t.Fatalf("padded fixture has %d bytes, want %d", len(raw), length)
		}
		return testJSON(t, fixture)
	}
	for _, tc := range []struct {
		shape, field string
		limit        int
		fixture      func(*testing.T) map[string]any
	}{
		{"Ack", "run_id", 16_384, func(*testing.T) map[string]any { return testAck() }},
		{"ObserverHello", "run_id", 65_536, func(t *testing.T) map[string]any { return testObserverHello() }},
		{"ReceiverHello", "run_id", 65_536, func(t *testing.T) map[string]any { return testReceiverHello() }},
		{"JournalFrame", "exact_frame_bytes_b64url", 2_884_158, func(t *testing.T) map[string]any { return testJournalFrame(t) }},
	} {
		t.Run(tc.shape, func(t *testing.T) {
			at := pad(t, tc.fixture(t), tc.field, tc.limit)
			closeoutExpectField(t, closeoutParseShape(tc.shape, at), tc.field)
			over := pad(t, tc.fixture(t), tc.field, tc.limit+1)
			closeoutExpectField(t, closeoutParseShape(tc.shape, over), "byte bound")
		})
	}
	t.Run("EvidenceFrame raw bytes", func(t *testing.T) {
		at := bytes.Repeat([]byte("x"), 2_162_688)
		if err := closeoutParseShape("EvidenceFrame", at); err == nil || !strings.HasPrefix(err.Error(), "CANONICAL_JSON::") {
			t.Fatalf("EvidenceFrame at 2162688 bytes returned %v, want canonical malformed after its byte bound", err)
		}
		closeoutExpectField(t, closeoutParseShape("EvidenceFrame", bytes.Repeat([]byte("x"), 2_162_689)), "byte bound")
	})
	t.Run("selected payload and base64 bounds", func(t *testing.T) {
		if _, err := intField(map[string]any{"payload_length": canonicalInteger("2097152")}, "payload_length", 0, maxEvidencePayloadBytes); err != nil {
			t.Fatalf("payload length at 2097152 refused: %v", err)
		}
		_, err := intField(map[string]any{"payload_length": canonicalInteger("2097153")}, "payload_length", 0, maxEvidencePayloadBytes)
		closeoutExpectField(t, err, "payload_length")
		if _, err := base64Field(map[string]any{"f": strings.Repeat("A", 2_883_584)}, "f", 2_162_688, maxJournalFrameBase64Chars); err != nil {
			t.Fatalf("base64 text at 2883584 characters refused: %v", err)
		}
	})
}
