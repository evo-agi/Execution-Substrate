package outsideobserverprotocol

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"testing"
	"unicode/utf8"
)

// The selected wire formats have one canonical spelling each: canonical JSON
// v2 has sorted keys, no white space, one escaping per string value, exact
// decimal integers, lowercase hex and unpadded base64url. The parser writes no
// alternative spelling, so an accepted frame must equal the bytes written from
// its parsed value byte for byte. The writers below are independent of
// encodeCanonicalV2; they render the parsed value back into that one spelling.
type protocolFuzzShape struct {
	name  string
	parse func([]byte) (any, error)
	write func(any) ([]byte, error)
}

var protocolFuzzShapes = []protocolFuzzShape{
	{
		"EvidenceFrame",
		func(raw []byte) (any, error) { return ParseEvidenceFrame(raw) },
		func(v any) ([]byte, error) { return fuzzWriteEvidenceFrame(v.(EvidenceFrame)) },
	},
	{
		"Ack",
		func(raw []byte) (any, error) { return ParseAck(raw) },
		func(v any) ([]byte, error) { return fuzzWriteAck(v.(Ack)) },
	},
	{
		"JournalHeader",
		func(raw []byte) (any, error) { return ParseJournalHeader(raw) },
		func(v any) ([]byte, error) { return fuzzWriteJournalHeader(v.(JournalHeader)) },
	},
	{
		"JournalFrame",
		func(raw []byte) (any, error) { return ParseJournalFrame(raw) },
		func(v any) ([]byte, error) { return fuzzWriteJournalFrame(v.(JournalFrame)) },
	},
	{
		"JournalCommit",
		func(raw []byte) (any, error) { return ParseJournalCommit(raw) },
		func(v any) ([]byte, error) { return fuzzWriteJournalCommit(v.(JournalCommit)) },
	},
	{
		"ObserverHello",
		func(raw []byte) (any, error) { return ParseObserverHello(raw) },
		func(v any) ([]byte, error) { return fuzzWriteObserverHello(v.(ObserverHello)) },
	},
	{
		"ReceiverHello",
		func(raw []byte) (any, error) { return ParseReceiverHello(raw) },
		func(v any) ([]byte, error) { return fuzzWriteReceiverHello(v.(ReceiverHello)) },
	},
}

// FuzzProtocolMessages checks that the seven selected parsers never panic,
// hang or allocate out of proportion to their input; that every accepted
// message is exactly the canonical bytes its parsed value writes; and that a
// message with one byte changed is refused or has a different parsed value.
func FuzzProtocolMessages(f *testing.F) {
	addSeeds := func(shape protocolFuzzShape, raw []byte, needles ...string) {
		fuzzRequireFirstInput(f, shape, raw)
		f.Add(raw, uint64(0))
		seen := map[uint64]bool{0: true}
		addEdit := func(edit uint64) {
			if !seen[edit] {
				seen[edit] = true
				f.Add(raw, edit)
			}
		}
		for _, needle := range needles {
			idx := bytes.Index(raw, []byte(needle))
			if idx < 0 {
				continue
			}
			pos := idx + len(needle)
			if pos >= len(raw) {
				continue
			}
			replacement := byte('a')
			if raw[pos] == replacement {
				replacement = 'b'
			}
			if edit, ok := fuzzMutationEdit(raw, pos, replacement); ok {
				addEdit(edit)
			}
		}
		for _, pos := range []int{0, len(raw) / 2, len(raw) - 1} {
			if pos < 0 || pos >= len(raw) {
				continue
			}
			replacement := byte('0')
			if raw[pos] == replacement {
				replacement = '1'
			}
			if edit, ok := fuzzMutationEdit(raw, pos, replacement); ok {
				addEdit(edit)
			}
		}
	}

	frameShape := fuzzProtocolShape(f, "EvidenceFrame")
	for _, kind := range []string{"SupervisorStarted", "SupervisorExitObserved", "SupervisorReaped", "NamespaceDrained", "SourceComplete"} {
		frame := testFrame(f, kind)
		addSeeds(frameShape, testJSON(f, frame), `"qualified_clock_ref":"`)
	}
	signaled := testFrame(f, "SupervisorExitObserved")
	signaledPayload := testPayload("SupervisorExitObserved")
	signaledPayload["wait_code_kind"] = "signaled"
	signaledPayload["exit_code"] = nil
	signaledPayload["signal"] = 1
	signaledPayload["core_dumped"] = true
	setTestFramePayload(f, signaled, signaledPayload)
	addSeeds(frameShape, testJSON(f, signaled), `"qualified_clock_ref":"`)

	addSeeds(fuzzProtocolShape(f, "Ack"), testJSON(f, testAck()), `"commit_id":"`)
	addSeeds(fuzzProtocolShape(f, "JournalHeader"), testJSON(f, testHeader(f)), `"run_id":"`)
	addSeeds(fuzzProtocolShape(f, "JournalFrame"), testJSON(f, testJournalFrame(f)), `"journal_identity_sha256":"`)
	addSeeds(fuzzProtocolShape(f, "JournalCommit"), testJSON(f, testCommit(f)), `"previous_commit_hash":"`)
	addSeeds(fuzzProtocolShape(f, "ObserverHello"), testJSON(f, testObserverHello()), `"run_id":"`)
	addSeeds(fuzzProtocolShape(f, "ReceiverHello"), testJSON(f, testReceiverHello()), `"entry_digest":"`)

	for _, raw := range [][]byte{
		{}, []byte("null"), []byte("{}"), []byte("[]"), []byte("0"),
		[]byte(`{"a": 1}`), []byte("[1, 2]"), {0xff}, []byte(`{"schema":"Ack"}`),
	} {
		f.Add(raw, uint64(0))
	}

	f.Fuzz(func(t *testing.T, raw []byte, edit uint64) {
		before := fuzzAllocatedBytes()
		if value, err := parseCanonicalV2(raw); err == nil {
			encoded, encodeErr := encodeCanonicalV2(value)
			if encodeErr != nil || !bytes.Equal(encoded, raw) {
				t.Fatalf("canonical parser accepted bytes its writer does not reproduce (%v): input %s", encodeErr, fuzzBytesSummary(raw))
			}
		}
		for _, shape := range protocolFuzzShapes {
			parsed, err := shape.parse(raw)
			if err != nil {
				continue
			}
			written, writeErr := shape.write(parsed)
			if writeErr != nil || !bytes.Equal(written, raw) {
				t.Fatalf("%s parser accepted bytes its writer does not reproduce (%v): input %s", shape.name, writeErr, fuzzBytesSummary(raw))
			}
			if mutated := fuzzMutateOneByte(raw, edit); mutated != nil {
				again, mutatedErr := shape.parse(mutated)
				if mutatedErr == nil && reflect.DeepEqual(parsed, again) {
					t.Fatalf("%s accepted a one-byte-changed frame as the same value: original %s, changed %s", shape.name, fuzzBytesSummary(raw), fuzzBytesSummary(mutated))
				}
			}
		}
		allocated := fuzzAllocatedBytes() - before
		if allowed := fuzzProtocolAllocationLimit(len(raw)); allocated > allowed {
			t.Fatalf("parsing %d bytes allocated %d bytes, more than %d: input %s", len(raw), allocated, allowed, fuzzBytesSummary(raw))
		}
	})
}

func fuzzProtocolShape(tb testing.TB, name string) protocolFuzzShape {
	for _, shape := range protocolFuzzShapes {
		if shape.name == name {
			return shape
		}
	}
	tb.Fatalf("unknown protocol shape %q", name)
	return protocolFuzzShape{}
}

func fuzzRequireFirstInput(tb testing.TB, shape protocolFuzzShape, raw []byte) {
	parsed, err := shape.parse(raw)
	if err != nil {
		tb.Fatalf("%s first input refused: %v: input %s", shape.name, err, fuzzBytesSummary(raw))
	}
	written, writeErr := shape.write(parsed)
	if writeErr != nil || !bytes.Equal(written, raw) {
		tb.Fatalf("%s first input writer does not reproduce bytes (%v): input %s", shape.name, writeErr, fuzzBytesSummary(raw))
	}
	for pos := 0; pos < len(raw); pos++ {
		for _, replacement := range fuzzByteReplacements(raw[pos]) {
			mutated := append([]byte(nil), raw...)
			mutated[pos] = replacement
			changed, parseErr := shape.parse(mutated)
			if parseErr != nil || !reflect.DeepEqual(parsed, changed) {
				continue
			}
			tb.Fatalf("%s accepted one-byte change at %d to %02x as the same value: input %s",
				shape.name, pos, replacement, fuzzBytesSummary(raw))
		}
		spaced, escaped := fuzzAlternateSpellings(raw, pos)
		fuzzRequireSpellingRefusedOrExact(tb, shape, raw, spaced, "space before byte")
		fuzzRequireSpellingRefusedOrExact(tb, shape, raw, escaped, "escape")
	}
}

func fuzzByteReplacements(original byte) []byte {
	candidates := []byte{'0', '2', original + 1}
	replacements := make([]byte, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate == original {
			continue
		}
		duplicate := false
		for _, existing := range replacements {
			if existing == candidate {
				duplicate = true
				break
			}
		}
		if !duplicate {
			replacements = append(replacements, candidate)
		}
	}
	return replacements
}

func fuzzAlternateSpellings(raw []byte, pos int) (spaced, escaped []byte) {
	spaced = make([]byte, len(raw)+1)
	copy(spaced, raw[:pos])
	spaced[pos] = ' '
	copy(spaced[pos+1:], raw[pos:])
	const digits = "0123456789abcdef"
	escaped = make([]byte, 0, len(raw)+5)
	escaped = append(escaped, raw[:pos]...)
	escaped = append(escaped, '\\', 'u', '0', '0', digits[raw[pos]>>4], digits[raw[pos]&15])
	escaped = append(escaped, raw[pos+1:]...)
	return spaced, escaped
}

func fuzzRequireSpellingRefusedOrExact(tb testing.TB, shape protocolFuzzShape, original, altered []byte, spelling string) {
	parsed, err := shape.parse(altered)
	if err != nil {
		return
	}
	written, writeErr := shape.write(parsed)
	if writeErr == nil && bytes.Equal(written, altered) {
		return
	}
	tb.Fatalf("%s accepted %s spelling but writes other bytes (%v): original %s, altered %s",
		shape.name, spelling, writeErr, fuzzBytesSummary(original), fuzzBytesSummary(altered))
}

func fuzzAllocatedBytes() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}

func fuzzProtocolAllocationLimit(inputLen int) uint64 {
	return uint64(4<<20) + uint64(inputLen)*64
}

func fuzzBytesSummary(raw []byte) string {
	if len(raw) <= 256 {
		return fmt.Sprintf("%q", raw)
	}
	return fmt.Sprintf("len=%d prefix=%q", len(raw), raw[:256])
}

func fuzzMutationEdit(raw []byte, pos int, replacement byte) (uint64, bool) {
	if pos < 0 || pos >= len(raw) || raw[pos] == replacement {
		return 0, false
	}
	index := int(replacement)
	if replacement > raw[pos] {
		index--
	}
	return uint64(pos) + uint64(index)*uint64(len(raw)), true
}

func fuzzMutateOneByte(raw []byte, edit uint64) []byte {
	if len(raw) == 0 {
		return nil
	}
	length := uint64(len(raw))
	pos := edit % length
	replacement := byte((edit / length) % 255)
	if replacement >= raw[pos] {
		replacement++
	}
	mutated := append([]byte(nil), raw...)
	mutated[pos] = replacement
	return mutated
}

func fuzzWriteCanonicalObject(obj map[string]any) ([]byte, error) {
	var out bytes.Buffer
	if err := fuzzWriteCanonicalValue(&out, obj); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func fuzzWriteCanonicalValue(out *bytes.Buffer, value any) error {
	switch x := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		if x {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case int64:
		out.WriteString(strconv.FormatInt(x, 10))
	case string:
		if !utf8.ValidString(x) {
			return fmt.Errorf("invalid UTF-8 string")
		}
		fuzzWriteCanonicalString(out, x)
	case []any:
		out.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := fuzzWriteCanonicalValue(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for key := range x {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			fuzzWriteCanonicalString(out, key)
			out.WriteByte(':')
			if err := fuzzWriteCanonicalValue(out, x[key]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("unsupported canonical value %T", value)
	}
	return nil
}

func fuzzWriteCanonicalString(out *bytes.Buffer, s string) {
	const digits = "0123456789abcdef"
	out.WriteByte('"')
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch ch {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\t':
			out.WriteString(`\t`)
		case '\n':
			out.WriteString(`\n`)
		case '\f':
			out.WriteString(`\f`)
		case '\r':
			out.WriteString(`\r`)
		default:
			if ch < 0x20 {
				out.WriteString(`\u00`)
				out.WriteByte(digits[ch>>4])
				out.WriteByte(digits[ch&15])
			} else {
				out.WriteByte(ch)
			}
		}
	}
	out.WriteByte('"')
}

func fuzzLimitsObject(limits ProtocolLimits) map[string]any {
	return map[string]any{
		"evidence_frame_max_bytes":       limits.EvidenceFrameMaxBytes,
		"evidence_payload_max_bytes":     limits.EvidencePayloadMaxBytes,
		"max_frames_per_session":         limits.MaxFramesPerSession,
		"max_frames_per_source":          limits.MaxFramesPerSource,
		"max_sources":                    limits.MaxSources,
		"per_source_aggregate_max_bytes": limits.PerSourceAggregateMaxBytes,
		"session_aggregate_max_bytes":    limits.SessionAggregateMaxBytes,
	}
}

func fuzzWriteEvidencePayload(kind string, value any) ([]byte, error) {
	switch kind {
	case "SupervisorStarted":
		p, ok := value.(SupervisorStarted)
		if !ok {
			return nil, fmt.Errorf("payload type mismatch: %T", value)
		}
		return fuzzWriteCanonicalObject(map[string]any{
			"schema":                     kind,
			"parent_pid":                 p.ParentPID,
			"pid":                        p.PID,
			"process_group_id":           p.ProcessGroupID,
			"proc_start_token":           p.ProcStartToken,
			"pid_namespace_device":       p.PIDNamespaceDevice,
			"pid_namespace_inode":        p.PIDNamespaceInode,
			"mount_namespace_device":     p.MountNamespaceDevice,
			"mount_namespace_inode":      p.MountNamespaceInode,
			"executable_sha256":          p.ExecutableSHA256,
			"pidfd_bound":                p.PIDFDBound,
			"execution_authority_digest": p.ExecutionAuthorityDigest,
		})
	case "SupervisorExitObserved":
		p, ok := value.(SupervisorExitObserved)
		if !ok {
			return nil, fmt.Errorf("payload type mismatch: %T", value)
		}
		var exitCode any
		if p.ExitCode != nil {
			exitCode = *p.ExitCode
		}
		var signal any
		if p.Signal != nil {
			signal = *p.Signal
		}
		return fuzzWriteCanonicalObject(map[string]any{
			"schema":           kind,
			"pid":              p.PID,
			"proc_start_token": p.ProcStartToken,
			"wait_code_kind":   p.WaitCodeKind,
			"exit_code":        exitCode,
			"signal":           signal,
			"core_dumped":      p.CoreDumped,
			"observed_by_pid":  p.ObservedByPID,
			"identity_match":   p.IdentityMatch,
		})
	case "SupervisorReaped":
		p, ok := value.(SupervisorReaped)
		if !ok {
			return nil, fmt.Errorf("payload type mismatch: %T", value)
		}
		return fuzzWriteCanonicalObject(map[string]any{
			"schema":                 kind,
			"pid":                    p.PID,
			"proc_start_token":       p.ProcStartToken,
			"pidfd_bound":            p.PIDFDBound,
			"reap_count":             p.ReapCount,
			"wait_owner_pid":         p.WaitOwnerPID,
			"terminal_status_sha256": p.TerminalStatusSHA256,
		})
	case "NamespaceDrained":
		p, ok := value.(NamespaceDrained)
		if !ok {
			return nil, fmt.Errorf("payload type mismatch: %T", value)
		}
		remaining := make([]any, len(p.RemainingPIDs))
		for i, pid := range p.RemainingPIDs {
			remaining[i] = pid
		}
		return fuzzWriteCanonicalObject(map[string]any{
			"schema":                  kind,
			"supervisor_pid":          p.SupervisorPID,
			"term_signal_count":       p.TermSignalCount,
			"kill_signal_count":       p.KillSignalCount,
			"reaped_descendant_count": p.ReapedDescendantCount,
			"remaining_pids":          remaining,
			"waitid_all_result":       p.WaitIDAllResult,
		})
	case "SourceComplete":
		p, ok := value.(SourceComplete)
		if !ok {
			return nil, fmt.Errorf("payload type mismatch: %T", value)
		}
		return fuzzWriteCanonicalObject(map[string]any{
			"schema":                            kind,
			"result_kind":                       p.ResultKind,
			"supervisor_terminal_status_sha256": p.SupervisorTerminalStatusSHA256,
			"supervisor_reaped_once":            p.SupervisorReapedOnce,
			"namespace_drained":                 p.NamespaceDrained,
			"last_nonfinal_record_hash":         p.LastNonfinalRecordHash,
			"evidence_failure":                  p.EvidenceFailure,
			"terminal_reason":                   p.TerminalReason,
		})
	default:
		return nil, fmt.Errorf("unknown payload type %q", kind)
	}
}

func fuzzWriteEvidenceFrame(frame EvidenceFrame) ([]byte, error) {
	payload, err := fuzzWriteEvidencePayload(frame.PayloadType, frame.PayloadValue)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(payload, frame.Payload) {
		return nil, fmt.Errorf("payload value writes %q, accepted payload is %q", payload, frame.Payload)
	}
	return fuzzWriteCanonicalObject(map[string]any{
		"schema":               frame.Schema,
		"version":              frame.Version,
		"run_id":               frame.RunID,
		"entry_digest":         frame.EntryDigest,
		"permit_digest":        frame.PermitDigest,
		"source_instance_id":   frame.SourceInstanceID,
		"epoch":                frame.Epoch,
		"sequence":             frame.Sequence,
		"producer_role":        frame.ProducerRole,
		"qualified_clock_ref":  frame.QualifiedClockRef,
		"observed_time":        frame.ObservedTime,
		"previous_record_hash": frame.PreviousRecordHash,
		"payload_type":         frame.PayloadType,
		"payload_length":       frame.PayloadLength,
		"payload_sha256":       frame.PayloadSHA256,
		"payload":              base64.RawURLEncoding.EncodeToString(frame.Payload),
		"record_hash":          frame.RecordHash,
	})
}

func fuzzWriteAck(ack Ack) ([]byte, error) {
	return fuzzWriteCanonicalObject(map[string]any{
		"schema":             ack.Schema,
		"version":            ack.Version,
		"run_id":             ack.RunID,
		"source_instance_id": ack.SourceInstanceID,
		"epoch":              ack.Epoch,
		"sequence":           ack.Sequence,
		"record_hash":        ack.RecordHash,
		"journal_segment_id": ack.JournalSegmentID,
		"durable_offset":     ack.DurableOffset,
		"source_state":       ack.SourceState,
		"commit_id":          ack.CommitID,
	})
}

func fuzzWriteJournalHeader(header JournalHeader) ([]byte, error) {
	return fuzzWriteCanonicalObject(map[string]any{
		"schema":                            header.Schema,
		"version":                           header.Version,
		"run_id":                            header.RunID,
		"source_instance_id":                header.SourceInstanceID,
		"entry_digest":                      header.EntryDigest,
		"permit_digest":                     header.PermitDigest,
		"epoch":                             header.Epoch,
		"endpoint_nonce":                    header.EndpointNonce,
		"observer_session_nonce":            header.ObserverSessionNonce,
		"receiver_session_nonce":            header.ReceiverSessionNonce,
		"journal_nonce":                     header.JournalNonce,
		"observer_spiffe_id":                header.ObserverSPIFFEID,
		"receiver_spiffe_id":                header.ReceiverSPIFFEID,
		"permit_consumption_receipt_sha256": header.PermitConsumptionReceiptSHA256,
		"session_binding_sha256":            header.SessionBindingSHA256,
		"journal_identity_sha256":           header.JournalIdentitySHA256,
	})
}

func fuzzWriteJournalFrame(frame JournalFrame) ([]byte, error) {
	embedded, err := fuzzWriteEvidenceFrame(frame.EmbeddedFrame)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(embedded, frame.ExactFrameBytes) {
		return nil, fmt.Errorf("embedded frame writer does not reproduce the acknowledged frame bytes")
	}
	return fuzzWriteCanonicalObject(map[string]any{
		"schema":                   frame.Schema,
		"version":                  frame.Version,
		"evidence_record_hash":     frame.EvidenceRecordHash,
		"exact_frame_bytes_b64url": base64.RawURLEncoding.EncodeToString(frame.ExactFrameBytes),
		"frame_length":             frame.FrameLength,
		"frame_sha256":             frame.FrameSHA256,
		"journal_identity_sha256":  frame.JournalIdentitySHA256,
		"payload_type":             frame.PayloadType,
		"session_binding_sha256":   frame.SessionBindingSHA256,
		"source_sequence":          frame.SourceSequence,
		"transaction_kind":         frame.TransactionKind,
		"transaction_sequence":     frame.TransactionSequence,
	})
}

func fuzzWriteJournalCommit(commit JournalCommit) ([]byte, error) {
	return fuzzWriteCanonicalObject(map[string]any{
		"schema":                      commit.Schema,
		"version":                     commit.Version,
		"commit_hash":                 commit.CommitHash,
		"commit_id":                   commit.CommitID,
		"durable_offset_after_commit": commit.DurableOffsetAfterCommit,
		"evidence_record_hash":        commit.EvidenceRecordHash,
		"frame_record_sha256":         commit.FrameRecordSHA256,
		"journal_identity_sha256":     commit.JournalIdentitySHA256,
		"next_source_state":           commit.NextSourceState,
		"previous_commit_hash":        commit.PreviousCommitHash,
		"session_binding_sha256":      commit.SessionBindingSHA256,
		"source_sequence":             commit.SourceSequence,
		"transaction_kind":            commit.TransactionKind,
		"transaction_payload_sha256":  commit.TransactionPayloadSHA256,
		"transaction_sequence":        commit.TransactionSequence,
	})
}

func fuzzWriteObserverHello(hello ObserverHello) ([]byte, error) {
	return fuzzWriteCanonicalObject(map[string]any{
		"schema":                      hello.Schema,
		"version":                     hello.Version,
		"run_id":                      hello.RunID,
		"entry_digest":                hello.EntryDigest,
		"permit_digest":               hello.PermitDigest,
		"permit_nonce":                hello.PermitNonce,
		"source_instance_id":          hello.SourceInstanceID,
		"epoch":                       hello.Epoch,
		"observer_session_nonce":      hello.ObserverSessionNonce,
		"endpoint_nonce":              hello.EndpointNonce,
		"observer_spiffe_id":          hello.ObserverSPIFFEID,
		"expected_receiver_spiffe_id": hello.ExpectedReceiverSPIFFEID,
		"requested_limits":            fuzzLimitsObject(hello.RequestedLimits),
	})
}

func fuzzWriteReceiverHello(hello ReceiverHello) ([]byte, error) {
	return fuzzWriteCanonicalObject(map[string]any{
		"schema":                      hello.Schema,
		"version":                     hello.Version,
		"run_id":                      hello.RunID,
		"entry_digest":                hello.EntryDigest,
		"receiver_session_nonce":      hello.ReceiverSessionNonce,
		"endpoint_nonce":              hello.EndpointNonce,
		"receiver_spiffe_id":          hello.ReceiverSPIFFEID,
		"expected_observer_spiffe_id": hello.ExpectedObserverSPIFFEID,
		"accepted_limits":             fuzzLimitsObject(hello.AcceptedLimits),
	})
}
