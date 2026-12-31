package reliablesubmit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The job, locator and request a refusal binds in these tests. The locator is
// the one the fixture intent binds (operationalStoreProgress).
var (
	operationalTestProject = [32]byte{32}
	operationalTestLocator = [32]byte{31}
	operationalTestRequest = [32]byte{33}
)

func operationalTestRefusal(t *testing.T, a *OperationalAccess, p OperationalProjection, status int) *OperationalRefusalRecord {
	t.Helper()
	record, err := a.BindOperationalRefusal(p, operationalTestProject, operationalTestLocator, operationalTestRequest, status)
	if err != nil || record == nil {
		t.Fatalf("bind refusal %d: %v", status, err)
	}
	return record
}

func operationalTestAcceptance(t *testing.T, a *OperationalAccess, marked OperationalProjection) *OperationalPositiveProof {
	t.Helper()
	preimage := binary.BigEndian.AppendUint64(a.evidenceInput(marked, operationalTestProject, operationalTestLocator), 74)
	eval := [16]byte{75}
	preimage = append(preimage, eval[:]...)
	proof, err := a.BindVerifiedOperationalObservation(marked, operationalTestProject, operationalTestLocator, preimage,
		replayHMAC(a.keys.binding, "ESOHEVD1", preimage))
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

// operationalTestClaim is the fixture claim with another submit key.
func operationalTestClaim(t *testing.T, f *operationalStoreFixture, key byte) durableClaimRecord {
	t.Helper()
	base := f.base
	base.claim = mustPrivateClaimID(t, f.base.claim.caller, mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{key}, 32)))
	return base
}

// row reads every column of a claim row by name.
func (f *operationalStoreFixture) row(base durableClaimRecord) map[string]any {
	f.t.Helper()
	rows, err := f.c.base.sqliteStore().db.Query(`SELECT * FROM reliable_submit_claims WHERE caller_ref=? AND submit_key_ref=?`,
		base.claim.caller.ref.value, base.claim.submitKey.ref.value)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		f.t.Fatal(err)
	}
	if !rows.Next() {
		f.t.Fatal("claim row missing")
	}
	values := make([]any, len(names))
	ptrs := make([]any, len(names))
	for i := range values {
		ptrs[i] = &values[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		f.t.Fatal(err)
	}
	out := make(map[string]any, len(names))
	for i, name := range names {
		out[name] = values[i]
	}
	return out
}

// expiryCheck is the store fixture's terminal verifier: it names the fixture
// claim whose original the view holds, by the original's identity field, and
// checks a receipt or refusal record with the test job, locator and request.
func (f *operationalStoreFixture) expiryCheck() OperationalTerminalVerifier {
	return func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
		fields, err := view.Fields()
		if err != nil || len(fields) != 11 || len(fields[0].Children()) != 2 {
			return OperationalOriginalMatch{}, nil, errClaimStoreUnavailable
		}
		key, err := NewSubmitKeyRef(fields[0].Children()[1].Bytes())
		if err != nil {
			return OperationalOriginalMatch{}, nil, err
		}
		base := f.base
		base.claim = mustPrivateClaimID(f.t, f.base.claim.caller, key)
		match, err := MatchOperationalOriginal(base.claim, base.plan, operationalFixturePayload(f.t, base, f.keys, f.root))
		return match, func(a *OperationalAccess, p OperationalProjection) bool {
			if p.Refused() {
				return a.VerifyOperationalRefusal(p, operationalTestProject, operationalTestLocator, operationalTestRequest)
			}
			return a.VerifyOperationalReceipt(p, operationalTestProject, operationalTestLocator)
		}, err
	}
}

// read is a retained read of an expired claim: it must answer from the row
// and never open the original or lend access.
func (f *operationalStoreFixture) read(c *OperationalCustody, base durableClaimRecord, read OperationalOriginalRead, otherBody bool) OperationalCheck {
	f.t.Helper()
	raw := operationalFixturePayload(f.t, base, f.keys, f.root)
	intent := bytes.Clone(progressVectorFields(f.t, raw[14:])[1])
	if otherBody {
		intent[len(intent)-1] ^= 1
	}
	return c.WithOperationalOriginal(context.Background(), base.claim, f.keys, intent, read,
		func(*OperationalOriginalView) (OperationalOriginalMatch, error) {
			f.t.Error("an expired claim opened its original")
			return MatchOperationalOriginal(base.claim, base.plan, raw)
		}, func(*OperationalAccess, OperationalProjection) {
			f.t.Error("an expired claim lent access")
		})
}

// driveOperational brings an established claim to a revision, and from the
// marker to acceptance or the refusal record.
func (f *operationalStoreFixture) driveOperational(base durableClaimRecord, revision int64, terminal string) {
	f.t.Helper()
	t := f.t
	if f.borrow(f.c, base, func(a *OperationalAccess, p OperationalProjection) {
		p = operationalDriveTo(t, a, p, revision, f.token)
		var cmd OperationalCommand
		switch terminal {
		case "":
			return
		case "accept":
			cmd = operationalTestAcceptance(t, a, p)
		case "refuse":
			cmd = operationalTestRefusal(t, a, p, 403)
		}
		if status, _ := a.Apply(context.Background(), p, operationalTestMutation(t), cmd, nil); status != OperationalApplied {
			t.Fatalf("%s: %d", terminal, status)
		}
	}) != OperationalCurrent {
		t.Fatal("drive borrow")
	}
}

func TestOperationalRefusalRecord(t *testing.T) {
	ctx := context.Background()
	project, locator, request := operationalTestProject, operationalTestLocator, operationalTestRequest
	for _, status := range []int{401, 403} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			var refused OperationalProjection
			if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
				staged := operationalDriveTo(t, a, p, 4, f.token)
				if record, err := a.BindOperationalRefusal(staged, project, locator, request, status); err == nil || record != nil {
					t.Fatal("a claim without a dispatch marker took a refusal record")
				}
				marked := operationalDriveTo(t, a, staged, 5, f.token)
				for _, wrong := range []int{0, 200, 400, 402, 404, 409, 422, 500, 502, 503} {
					if record, err := a.BindOperationalRefusal(marked, project, locator, request, wrong); err == nil || record != nil {
						t.Fatalf("HTTP %d bound a refusal record", wrong)
					}
				}
				for name, operands := range map[string][3][32]byte{
					"zero job": {{}, locator, request}, "zero locator": {project, {}, request},
					"zero request": {project, locator, {}}, "another locator": {project, {99}, request},
				} {
					if record, err := a.BindOperationalRefusal(marked, operands[0], operands[1], operands[2], status); err == nil || record != nil {
						t.Fatalf("%s bound a refusal record", name)
					}
				}
				if record, err := a.BindOperationalRefusal(staged, project, locator, request, status); err == nil || record != nil {
					t.Fatal("a stale projection bound a refusal record")
				}
				acceptance := operationalTestAcceptance(t, a, marked)
				m := operationalTestMutation(t)
				record := operationalTestRefusal(t, a, marked, status)
				// The reference binds the status: the same marker refused
				// with the other status records another reference, and the
				// same status binds the same one.
				if other := operationalTestRefusal(t, a, marked, 401+403-status); other.observation.equal(record.observation) {
					t.Fatal("the refusal reference does not bind the HTTP status")
				}
				if same := operationalTestRefusal(t, a, marked, status); !same.observation.equal(record.observation) {
					t.Fatal("control: one status bound twice gave two references")
				}
				var disposition OperationalDisposition
				disposition, refused = a.Apply(ctx, marked, m, record, nil)
				if disposition != OperationalApplied || refused.Revision() != 6 || !refused.Refused() || refused.Receipt().Valid() ||
					refused.ExpiredClass() != OperationalNotExpired {
					t.Fatalf("refusal record: disposition=%d revision=%d refused=%t", disposition, refused.Revision(), refused.Refused())
				}
				if marked.Refused() {
					t.Fatal("a marked projection reports a refusal")
				}
				if !a.VerifyOperationalRefusal(refused, project, locator, request) {
					t.Fatal("the stored refusal record does not verify")
				}
				for name, operands := range map[string][3][32]byte{
					"another request": {project, locator, {34}}, "another job": {{35}, locator, request},
					"another locator": {project, {36}, request},
				} {
					if a.VerifyOperationalRefusal(refused, operands[0], operands[1], operands[2]) {
						t.Fatalf("the refusal record verified for %s", name)
					}
				}
				if a.VerifyOperationalRefusal(marked, project, locator, request) {
					t.Fatal("a projection without the record verified")
				}
				row := f.row(f.base)
				for column, want := range map[string]any{"phase_tag": int64(7), "revision": int64(6), "provider_observation_kind": int64(4),
					"latest_operation_kind": int64(9), "receipt_ref": nil, "retention_state": int64(1)} {
					if !reflect.DeepEqual(row[column], want) {
						t.Fatalf("stored %s = %v, want %v", column, row[column], want)
					}
				}
				if row["provider_observation_at_unix_ns"] != row["updated_at_unix_ns"] {
					t.Fatal("the refusal time is not the row's update time")
				}
				again, replay := a.Apply(ctx, marked, m, record, nil)
				if again != OperationalExactReplay || !operationalProjectionEqual(replay, refused) {
					t.Fatalf("the same refusal again: %d", again)
				}
				late, _ := a.Apply(ctx, marked, operationalTestMutation(t), acceptance, nil)
				if late != OperationalStale || f.row(f.base)["phase_tag"] != int64(7) {
					t.Fatalf("acceptance after the refusal record: %d", late)
				}
			}) != OperationalCurrent {
				t.Fatal("borrow")
			}
			if err := f.c.Close(); err != nil {
				t.Fatal(err)
			}
			c, err := OpenProvisionedOperationalCustody(ctx, f.root)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if f.borrow(c, f.base, func(a *OperationalAccess, p OperationalProjection) {
				if !operationalProjectionEqual(p, refused) || !a.VerifyOperationalRefusal(p, project, locator, request) {
					t.Fatal("the reopened store lost the refusal record")
				}
			}) != OperationalCurrent {
				t.Fatal("reopened borrow")
			}
		})
	}
}

// The refusal record answers a POST already sent: like acceptance it is not
// an admission cut, and a retired key still records it.
// Neither the refusal record nor expiry sends anything, so both apply with
// the domain withdrawn or its keys retired.
func TestOperationalRefusalRecordAndExpiryAreNotAdmissionCuts(t *testing.T) {
	ctx := context.Background()
	for _, state := range []string{"Withdrawn", "RetiredKeys"} {
		t.Run(state, func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			other := f.second()
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
				marked := operationalDriveTo(t, a, p, 5, f.token)
				if state == "Withdrawn" {
					if err := other.WithdrawOperationalAdmission(ctx, f.token); err != nil {
						t.Fatal(err)
					}
				} else {
					for _, id := range []string{f.keys.bindingID, f.keys.envelopeID} {
						if err := f.c.base.store.transitionReplayKeyState(ctx, id, replayKeyStateRetired); err != nil {
							t.Fatal(err)
						}
					}
				}
				status, refused := a.Apply(ctx, marked, operationalTestMutation(t), operationalTestRefusal(t, a, marked, 403), nil)
				if status != OperationalApplied || !refused.Refused() || f.revision() != 6 {
					t.Fatalf("refusal record with the domain %s: disposition=%d revision=%d", state, status, f.revision())
				}
			}) != OperationalCurrent {
				t.Fatal("borrow")
			}
			if count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck()); count != 1 ||
				check.Disposition() != OperationalApplied || f.revision() != 7 {
				t.Fatalf("expiry with the domain %s: count=%d disposition=%d reason=%d", state, count, check.Disposition(), check.Reason())
			}
		})
	}
}

func TestOperationalRefusalRecordCommitFault(t *testing.T) {
	ctx := context.Background()
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprintf("ReplyLost-%t", lost), func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			var err error
			if lost {
				err = f.c.ConfigureOperationalCommitFaultForProof(OperationalRefuse, false, func() {})
			} else {
				err = f.c.ConfigureOperationalCommitFaultForProof(OperationalRefuse, true)
			}
			if err != nil {
				t.Fatal(err)
			}
			if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
				marked := operationalDriveTo(t, a, p, 5, f.token)
				status, next := a.Apply(ctx, marked, operationalTestMutation(t), operationalTestRefusal(t, a, marked, 403), nil)
				if lost {
					if status != OperationalOwnCommitConfirmed || !next.Refused() || f.revision() != 6 {
						t.Fatalf("lost reply: disposition=%d revision=%d", status, f.revision())
					}
					return
				}
				if status != OperationalDefinitelyNotApplied || next.Refused() || next.Revision() != 5 || f.revision() != 5 ||
					f.row(f.base)["phase_tag"] != int64(3) {
					t.Fatalf("rolled back refusal: disposition=%d revision=%d", status, f.revision())
				}
			}) != OperationalCurrent {
				t.Fatal("borrow")
			}
		})
	}
}

// documentedExpiryDigest computes, from the stored columns of an expired
// row, the input digest of its operation 10 descriptor as the handoff
// document gives it (§5, Preimages, X): SHA-256 over the durable-operation
// input label, a zero byte, u16 kind 10, u64 predecessor revision, then the
// parts as u16 tag, u32 length and bytes: tag 8 the u16 retention state 3,
// tag 9 the reason "retention", tag 11 X, the HMAC-SHA-256 under the binding
// key over ESOHEXP1 and the row's columns in the documented order.
func documentedExpiryDigest(t *testing.T, binding [32]byte, row map[string]any) []byte {
	t.Helper()
	raw := func(column string) []byte {
		switch v := row[column].(type) {
		case nil:
			return nil
		case []byte:
			return v
		case string:
			return []byte(v)
		default:
			t.Fatalf("column %s holds %T", column, v)
			return nil
		}
	}
	integer := func(column string) int64 {
		v, ok := row[column].(int64)
		if !ok {
			t.Fatalf("column %s holds %T", column, row[column])
		}
		return v
	}
	u16 := func(b []byte, column string) []byte { return binary.BigEndian.AppendUint16(b, uint16(integer(column))) }
	u64 := func(b []byte, v int64) []byte { return binary.BigEndian.AppendUint64(b, uint64(v)) }
	frame := func(b, v []byte) []byte { return append(binary.BigEndian.AppendUint32(b, uint32(len(v))), v...) }
	at := func(b []byte, column string) []byte {
		if row[column] == nil {
			return append(b, 0)
		}
		return u64(append(b, 1), integer(column))
	}
	b := u64(nil, integer("claim_rowid"))
	b = append(b, raw("caller_ref")...)
	b = append(b, raw("submit_key_ref")...)
	b = frame(b, raw("plan_binding"))
	b = u16(b, "witness_resolved_mask")
	b = u16(b, "witness_inapplicable_mask")
	b = u64(b, integer("created_at_unix_ns"))
	b = at(b, "assigned_at_unix_ns")
	b = u64(b, integer("revision")-1)
	b = u64(b, integer("updated_at_unix_ns"))
	b = u16(b, "phase_tag")
	b = frame(b, raw("run_ref"))
	b = frame(b, raw("receipt_ref"))
	for _, fact := range []string{"effect_intent", "staging", "dispatch"} {
		b = frame(b, raw(fact+"_ref"))
		b = at(b, fact+"_at_unix_ns")
	}
	b = u16(b, "provider_observation_kind")
	b = frame(b, raw("provider_observation_ref"))
	b = at(b, "provider_observation_at_unix_ns")
	b = u16(b, "reconciliation_kind")
	b = frame(b, raw("reconciliation_ref"))
	b = at(b, "reconciliation_at_unix_ns")
	b = frame(b, raw("envelope_ref"))
	b = u64(b, integer("envelope_size"))
	b = append(b, raw("envelope_sha256")...)
	b = frame(b, raw("binding_key_id"))
	b = append(b, raw("binding_key_fingerprint")...)
	b = frame(b, raw("envelope_key_id"))
	b = append(b, raw("envelope_key_fingerprint")...)
	b = append(b, raw("intent_commitment")...)
	b = append(b, raw("context_commitment")...)
	mac := hmac.New(sha256.New, binding[:])
	mac.Write([]byte("ESOHEXP1"))
	mac.Write(b)
	x := mac.Sum(nil)

	d := append([]byte("es/reliable-submit/durable-operation-input/v1"), 0)
	d = binary.BigEndian.AppendUint16(d, 10)
	d = u64(d, integer("revision")-1)
	for _, part := range []struct {
		tag   uint16
		value []byte
	}{{8, []byte{0, 3}}, {9, []byte("retention")}, {11, x}} {
		d = binary.BigEndian.AppendUint16(d, part.tag)
		d = frame(d, part.value)
	}
	sum := sha256.Sum256(d)
	return sum[:]
}

// Expiry from every revision keeps every column but the five it writes,
// queues the custody object and answers the class the row records.
func TestOperationalExpiryAtEveryRevision(t *testing.T) {
	ctx := context.Background()
	written := map[string]bool{"revision": true, "updated_at_unix_ns": true, "retention_state": true, "unavailable_at_unix_ns": true,
		"unavailable_reason": true, "last_mutation_ref": true, "latest_operation_kind": true, "latest_operation_input_digest": true}
	for _, tc := range []struct {
		name     string
		revision int64
		terminal string
		class    OperationalExpiredClass
	}{
		{"Established", 1, "", OperationalExpiredUnknown},
		{"Assigned", 2, "", OperationalExpiredUnknown},
		{"IntentRecorded", 3, "", OperationalExpiredUnknown},
		{"Staged", 4, "", OperationalExpiredUnknown},
		{"Marked", 5, "", OperationalExpiredUnknown},
		{"Accepted", 5, "accept", OperationalExpiredAccepted},
		{"Refused", 5, "refuse", OperationalExpiredNotAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			f.driveOperational(f.base, tc.revision, tc.terminal)
			before := f.row(f.base)
			count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
			if count != 1 || check.Disposition() != OperationalApplied || check.Reason() != OperationalReasonNone {
				t.Fatalf("expiry: count=%d disposition=%d reason=%d", count, check.Disposition(), check.Reason())
			}
			after := f.row(f.base)
			for column, value := range before {
				if !written[column] && !reflect.DeepEqual(after[column], value) {
					t.Fatalf("expiry changed %s", column)
				}
			}
			if after["revision"] != before["revision"].(int64)+1 || after["retention_state"] != int64(3) ||
				after["unavailable_reason"] != "retention" || after["latest_operation_kind"] != int64(10) ||
				after["unavailable_at_unix_ns"] != after["updated_at_unix_ns"] ||
				after["updated_at_unix_ns"].(int64) < before["updated_at_unix_ns"].(int64) ||
				bytes.Equal(after["last_mutation_ref"].([]byte), before["last_mutation_ref"].([]byte)) {
				t.Fatalf("expired row: %v", after)
			}
			// The stored descriptor is operation 10 after the predecessor
			// revision, binding retention state 3, the reason "retention" and
			// X, each computed from the stored columns as the handoff document
			// gives them.
			if want := documentedExpiryDigest(t, f.keys.binding, after); !bytes.Equal(want, after["latest_operation_input_digest"].([]byte)) {
				t.Fatal("the stored operation 10 descriptor is not the documented one")
			}
			var object string
			var queued int64
			if err := f.c.base.sqliteStore().db.QueryRow(`SELECT object_ref, queued_at_unix_ns FROM reliable_submit_custody_disposal WHERE claim_rowid=?`,
				after["claim_rowid"]).Scan(&object, &queued); err != nil || object != after["envelope_ref"] || queued != after["updated_at_unix_ns"] {
				t.Fatalf("custody disposal: %q %d %v", object, queued, err)
			}
			if check := f.read(f.c, f.base, OperationalRetainedRead, false); check.Disposition() != OperationalExpired || check.ExpiredClass() != tc.class {
				t.Fatalf("expired read: disposition=%d class=%d", check.Disposition(), check.ExpiredClass())
			}
			if check := f.read(f.c, f.base, OperationalRetainedRead, true); check.Disposition() != OperationalConflict ||
				check.Reason() != OperationalIntentConflict || check.ExpiredClass() != OperationalNotExpired {
				t.Fatalf("another body under the expired key: disposition=%d", check.Disposition())
			}
			if check := f.read(f.c, f.base, OperationalEstablishmentRead, false); check.Disposition() != OperationalRefused {
				t.Fatalf("establishment read of an expired claim: %d", check.Disposition())
			}
			if count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck()); count != 0 || check.Disposition() != OperationalNoChange {
				t.Fatalf("second expiry: count=%d disposition=%d", count, check.Disposition())
			}
			if f.establish(f.base) != OperationalOccupied {
				t.Fatal("an expired key was established again")
			}
			if err := f.c.Close(); err != nil {
				t.Fatal(err)
			}
			c, err := OpenProvisionedOperationalCustody(ctx, f.root)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if check := f.read(c, f.base, OperationalRetainedRead, false); check.Disposition() != OperationalExpired || check.ExpiredClass() != tc.class {
				t.Fatalf("expired read after reopen: disposition=%d class=%d", check.Disposition(), check.ExpiredClass())
			}
		})
	}
}

// A borrow taken before expiry cannot write the expired row.
func TestOperationalExpiryFencesALiveBorrow(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
		marked := operationalDriveTo(t, a, p, 5, f.token)
		record := operationalTestRefusal(t, a, marked, 403)
		count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
		if count != 1 || check.Disposition() != OperationalApplied {
			t.Fatalf("expiry under a borrow: count=%d disposition=%d", count, check.Disposition())
		}
		status, next := a.Apply(ctx, marked, operationalTestMutation(t), record, nil)
		if status == OperationalApplied || next.Refused() || f.row(f.base)["latest_operation_kind"] != int64(10) {
			t.Fatalf("a write after expiry: disposition=%d", status)
		}
		if status == OperationalStale && next.ExpiredClass() != OperationalExpiredUnknown {
			t.Fatalf("stale projection of the expired row: class=%d", next.ExpiredClass())
		}
	}) != OperationalCurrent {
		t.Fatal("borrow")
	}
}

// A claim alone in its store, accepted or refused, whose binding or envelope
// key is revoked is counted without being checked: it never expires, stays
// unchanged and queues nothing. Adapted from the check 02 candidate test,
// which pinned the refusal the old whole-batch rule gave.
func TestOperationalExpiryCountsEvidenceUnderARevokedKey(t *testing.T) {
	ctx := context.Background()
	for _, terminal := range []string{"accept", "refuse"} {
		for _, key := range []string{"binding", "envelope"} {
			t.Run(terminal+"/"+key, func(t *testing.T) {
				f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
				if f.establish(f.base) != OperationalApplied {
					t.Fatal("establish")
				}
				f.driveOperational(f.base, 5, terminal)
				id := f.keys.bindingID
				if key == "envelope" {
					id = f.keys.envelopeID
				}
				if err := f.c.base.store.transitionReplayKeyState(ctx, id, replayKeyStateRevoked); err != nil {
					t.Fatal(err)
				}
				before := f.row(f.base)
				for call := 0; call < 2; call++ {
					count, skips, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
					if count != 0 || check.Disposition() != OperationalNoChange || check.Reason() != OperationalReasonNone ||
						len(skips.Claims()) != 0 || skips.Unverifiable() != 1 || skips.Total() != 1 ||
						!reflect.DeepEqual(f.row(f.base), before) || f.count("SELECT count(*) FROM reliable_submit_custody_disposal") != 0 {
						t.Fatalf("call %d: expiry of a %s row under a revoked %s key: count=%d disposition=%d reason=%d skips=%+v",
							call, terminal, key, count, check.Disposition(), check.Reason(), skips)
					}
				}
			})
		}
	}
}

// The unverifiable count counts only active claims older than the cutoff:
// a terminal claim that expired before its key was revoked and a terminal
// claim younger than the cutoff are not counted. Adopted from the check 03
// candidate test.
func TestOperationalExpiryUnverifiableCountsOnlyActiveClaimsOlderThanTheCutoff(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	a, b, c := f.base, operationalTestClaim(t, f, 212), operationalTestClaim(t, f, 213)
	for _, base := range []durableClaimRecord{a, b, c} {
		if f.establish(base) != OperationalApplied {
			t.Fatal("establish")
		}
	}
	f.driveOperational(a, 5, "accept")
	time.Sleep(2 * time.Millisecond)
	afterA := time.Now()
	time.Sleep(2 * time.Millisecond)
	f.driveOperational(b, 5, "refuse")
	time.Sleep(2 * time.Millisecond)
	afterB := time.Now()
	time.Sleep(2 * time.Millisecond)
	f.driveOperational(c, 5, "accept")
	if count, skips, check := f.c.ExpireOperational(ctx, afterA, 8, f.keys, f.expiryCheck()); count != 1 ||
		check.Disposition() != OperationalApplied || skips.Total() != 0 || f.row(a)["retention_state"] != int64(3) {
		t.Fatalf("control: expiry of the oldest claim: count=%d disposition=%d skips=%+v", count, check.Disposition(), skips)
	}
	if err := f.c.base.store.transitionReplayKeyState(ctx, f.keys.bindingID, replayKeyStateRevoked); err != nil {
		t.Fatal(err)
	}
	count, skips, check := f.c.ExpireOperational(ctx, afterB, 8, f.keys, f.expiryCheck())
	if count != 0 || check.Disposition() != OperationalNoChange || len(skips.Claims()) != 0 || skips.Unverifiable() != 1 {
		t.Fatalf("a claim younger than the cutoff counted: count=%d disposition=%d claims=%d unverifiable=%d",
			count, check.Disposition(), len(skips.Claims()), skips.Unverifiable())
	}
	// With the cutoff after every write, including the expiry of the first
	// claim, the two active claims are counted and the expired one is not.
	count, skips, check = f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
	if count != 0 || check.Disposition() != OperationalNoChange || len(skips.Claims()) != 0 || skips.Unverifiable() != 2 {
		t.Fatalf("an expired claim under the revoked key counted: count=%d disposition=%d claims=%d unverifiable=%d",
			count, check.Disposition(), len(skips.Claims()), skips.Unverifiable())
	}
}

// A failure to read the key registry is a failure of the store: the call
// refuses, expires nothing and reports nothing, and never reports claims
// under active keys as held under keys it cannot use. The first case is the
// check 03 candidate test (the read before selection fails); the second
// fails the read inside a claim's own check, after selection.
func TestOperationalExpiryRegistryReadFailureRefusesTheCall(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	for _, tc := range []struct {
		name string
		fail int
		// Also fail the second look at the registry that tells a refused
		// key from a failed read.
		classify bool
	}{{"BeforeSelection", 1, false}, {"InAClaimCheck", 2, false}, {"BeforeSelectionAndItsSecondLook", 1, true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			bases := []durableClaimRecord{f.base, operationalTestClaim(t, f, 212), operationalTestClaim(t, f, 213)}
			for _, base := range bases {
				if f.establish(base) != OperationalApplied {
					t.Fatal("establish")
				}
			}
			for i := range bases {
				f.driveOperational(bases[i], 5, []string{"accept", "refuse", ""}[i])
				time.Sleep(2 * time.Millisecond)
			}
			before := []map[string]any{f.row(bases[0]), f.row(bases[1]), f.row(bases[2])}
			reads := 0
			f.c.base.sqliteStore().a1ReadBeginAttempt = func(ctx context.Context, conn *sql.Conn) error {
				reads++
				if reads == tc.fail {
					return errors.New("injected registry read failure")
				}
				return beginRead(ctx, conn)
			}
			classified := 0
			if tc.classify {
				f.c.base.sqliteStore().expiryKeysReadTest = func() error {
					classified++
					return errors.New("injected registry read failure")
				}
			}
			count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
			f.c.base.sqliteStore().a1ReadBeginAttempt = nil
			f.c.base.sqliteStore().expiryKeysReadTest = nil
			if tc.classify && classified != 1 {
				t.Fatalf("control: the second look ran %d times", classified)
			}
			if reads < tc.fail {
				t.Fatalf("control: the registry was read %d times", reads)
			}
			if count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalUnavailable || skips.Total() != 0 {
				t.Fatalf("registry read failure: count=%d disposition=%d reason=%d claims=%d unverifiable=%d",
					count, check.Disposition(), check.Reason(), len(skips.Claims()), skips.Unverifiable())
			}
			for i := range bases {
				if !reflect.DeepEqual(f.row(bases[i]), before[i]) {
					t.Fatalf("claim %d changed", i)
				}
			}
			// The next call reads the registry and expires all three.
			if count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck()); count != 3 ||
				check.Disposition() != OperationalApplied || skips.Total() != 0 {
				t.Fatalf("next call: count=%d disposition=%d skips=%+v", count, check.Disposition(), skips)
			}
		})
	}
}

// Keys the registry refuses are unusable, not a read failure: every claim is
// counted, the claim without evidence too, since expiry binds its HMAC X
// under the row's binding key, nothing expires, and the read registers
// nothing. Under its own keys each claim then expires. That covers keys the
// registry has never seen, and a registered key id given with other material
// (another fingerprint).
func TestOperationalExpiryCountsClaimsUnderKeysTheRegistryRefuses(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"Unregistered", "OtherBindingMaterial", "OtherEnvelopeMaterial"} {
		t.Run(mode, func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			bases := []durableClaimRecord{f.base, operationalTestClaim(t, f, 212), operationalTestClaim(t, f, 213)}
			for i, base := range bases {
				if f.establish(base) != OperationalApplied {
					t.Fatal("establish")
				}
				f.driveOperational(base, 5, []string{"accept", "refuse", ""}[i])
			}
			other := fixtureReplayKeys(t, 233)
			keys := other
			var err error
			switch mode {
			case "OtherBindingMaterial":
				keys, err = NewPrivateReplayKeys(f.keys.bindingID, other.binding[:], f.keys.envelopeID, f.keys.envelope[:])
			case "OtherEnvelopeMaterial":
				keys, err = NewPrivateReplayKeys(f.keys.bindingID, f.keys.binding[:], f.keys.envelopeID, other.envelope[:])
			}
			if err != nil {
				t.Fatal(err)
			}
			registered := f.count("SELECT count(*) FROM reliable_submit_key_registry")
			count, skips, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, keys, f.expiryCheck())
			if count != 0 || check.Disposition() != OperationalNoChange || len(skips.Claims()) != 0 || skips.Unverifiable() != 3 ||
				f.row(bases[2])["retention_state"] != int64(1) || f.count("SELECT count(*) FROM reliable_submit_key_registry") != registered {
				t.Fatalf("%s: count=%d disposition=%d reason=%d skips=%+v", mode, count, check.Disposition(), check.Reason(), skips)
			}
			if count, skips, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck()); count != 3 ||
				check.Disposition() != OperationalApplied || skips.Total() != 0 {
				t.Fatalf("%s, then under the claims' keys: count=%d disposition=%d skips=%+v", mode, count, check.Disposition(), skips)
			}
		})
	}
}

// A staged claim that expires under a live borrow never takes its marker, so
// its registration is never sent (audit 01 of PR #112, O1).
func TestOperationalExpiryFencesTheMarkerCut(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
		staged := operationalDriveTo(t, a, p, 4, f.token)
		if count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck()); count != 1 ||
			check.Disposition() != OperationalApplied {
			t.Fatalf("expiry under a borrow: count=%d disposition=%d", count, check.Disposition())
		}
		mark := operationalCuts[len(operationalCuts)-1]
		if mark.op != OperationalMark || mark.revision != 4 {
			t.Fatal("control: the last cut is not the marker")
		}
		unused := 0
		status, next := mark.attempt(t, a, staged, testOperationalQualificationWith(a, f.token), &unused)
		row := f.row(f.base)
		if status == OperationalApplied || status == OperationalMarkerDirect || row["dispatch_ref"] != nil ||
			row["latest_operation_kind"] != int64(10) || row["revision"] != int64(5) {
			t.Fatalf("a marker after expiry: disposition=%d row revision=%v kind=%v", status, row["revision"], row["latest_operation_kind"])
		}
		if status == OperationalStale && next.ExpiredClass() != OperationalExpiredUnknown {
			t.Fatalf("stale projection of the expired staged row: class=%d", next.ExpiredClass())
		}
	}) != OperationalCurrent {
		t.Fatal("borrow")
	}
}

// A write that finds its row expired answers the class that row records only
// when the row's X verifies (red-team C, RT112-1). An expiry written by a
// database writer without the binding key, with any digest, passes the
// store's own check, which holds no key, and the marker cut under the borrow
// finds the row stale; its projection is then refused, not answered as an
// expired class. ES's own expiry, the control, projects its class: unknown,
// since the staged row holds neither a receipt nor a refusal record.
func TestOperationalForgedExpiryUnderABorrowProjectsNothing(t *testing.T) {
	ctx := context.Background()
	for _, forged := range []bool{false, true} {
		t.Run(map[bool]string{false: "ESsOwnExpiry", true: "ForgedExpiry"}[forged], func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
				staged := operationalDriveTo(t, a, p, 4, f.token)
				if forged {
					if _, err := f.c.base.sqliteStore().db.ExecContext(ctx, `UPDATE reliable_submit_claims SET revision=revision+1,
updated_at_unix_ns=updated_at_unix_ns+1, retention_state=3, unavailable_at_unix_ns=updated_at_unix_ns+1, unavailable_reason='retention',
last_mutation_ref=randomblob(32), latest_operation_kind=10, latest_operation_input_digest=randomblob(32) WHERE codec_version=5`); err != nil {
						t.Fatalf("forged expiry: %v", err)
					}
				} else if count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck()); count != 1 ||
					check.Disposition() != OperationalApplied {
					t.Fatalf("expiry under a borrow: count=%d disposition=%d", count, check.Disposition())
				}
				if r, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: f.base.claim}); err != nil ||
					r.retention.state != durableRetentionTombstoned || operationalExpiryAuthentic(f.keys, r) == forged {
					t.Fatalf("control: the expired row passes the keyless check and X verifies %t: %v", !forged, err)
				}
				mark := operationalCuts[len(operationalCuts)-1]
				unused := 0
				status, next := mark.attempt(t, a, staged, testOperationalQualificationWith(a, f.token), &unused)
				if status != OperationalStale {
					t.Fatalf("a marker after expiry: disposition=%d", status)
				}
				want := OperationalExpiredUnknown
				if forged {
					want = OperationalNotExpired
				}
				if next.ExpiredClass() != want || (next.Revision() == 0) != forged {
					t.Fatalf("stale projection of the expired row: class=%d revision=%d", next.ExpiredClass(), next.Revision())
				}
			}) != OperationalCurrent {
				t.Fatal("borrow")
			}
		})
	}
}

// Expiry verifies the receipt or refusal record of each candidate first, and
// a claim whose evidence does not verify is never turned into an accepted or
// rejected tombstone: the call expires nothing and answers an integrity
// failure (audit 01 of PR #112, F1).
func TestOperationalExpiryVerifiesTerminalEvidenceFirst(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	// setup stores an accepted, a refused and a marked claim, written in the
	// order given, so expiry reads them oldest first in that order.
	setup := func(t *testing.T, order ...int) (*operationalStoreFixture, []durableClaimRecord) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		bases := []durableClaimRecord{f.base, operationalTestClaim(t, f, 212), operationalTestClaim(t, f, 213)}
		for _, base := range bases {
			if f.establish(base) != OperationalApplied {
				t.Fatal("establish")
			}
		}
		if len(order) == 0 {
			order = []int{0, 1, 2}
		}
		for _, i := range order {
			f.driveOperational(bases[i], 5, []string{"accept", "refuse", ""}[i])
			time.Sleep(2 * time.Millisecond)
		}
		return f, bases
	}
	unchanged := func(t *testing.T, f *operationalStoreFixture, bases []durableClaimRecord, before []map[string]any) {
		t.Helper()
		for i, base := range bases {
			if !reflect.DeepEqual(f.row(base), before[i]) {
				t.Fatalf("claim %d changed", i)
			}
		}
		if n := f.count("SELECT count(*) FROM reliable_submit_custody_disposal"); n != 0 {
			t.Fatalf("%d custody files queued", n)
		}
	}
	snapshot := func(f *operationalStoreFixture, bases []durableClaimRecord) []map[string]any {
		out := make([]map[string]any, len(bases))
		for i, base := range bases {
			out[i] = f.row(base)
		}
		return out
	}
	// skippedOnly asserts that the claims at skipped were reported, in age
	// order, and left exactly as they were, and that every other claim
	// expired with its custody file queued.
	skippedOnly := func(t *testing.T, f *operationalStoreFixture, bases []durableClaimRecord, before []map[string]any,
		skips OperationalExpirySkips, skipped ...int) {
		t.Helper()
		claims := skips.Claims()
		if len(claims) != len(skipped) || skips.Unverifiable() != 0 || skips.Total() != len(skipped) {
			t.Fatalf("skipped %d claims (%d unverifiable), want %d", len(claims), skips.Unverifiable(), len(skipped))
		}
		for i, index := range skipped {
			row := f.row(bases[index])
			if claims[i].Rowid() != row["claim_rowid"].(int64) || claims[i].Run() != string(row["run_ref"].([]byte)) {
				t.Fatalf("skipped claim %d is rowid %d run %q, want claim %d", i, claims[i].Rowid(), claims[i].Run(), index)
			}
		}
		for i, base := range bases {
			kept := false
			for _, index := range skipped {
				kept = kept || index == i
			}
			switch row := f.row(base); {
			case kept && !reflect.DeepEqual(row, before[i]):
				t.Fatalf("skipped claim %d changed", i)
			case !kept && row["retention_state"] != int64(3):
				t.Fatalf("claim %d did not expire", i)
			}
		}
		if n := f.count("SELECT count(*) FROM reliable_submit_custody_disposal"); n != len(bases)-len(skipped) {
			t.Fatalf("%d custody files queued, want %d", n, len(bases)-len(skipped))
		}
	}
	t.Run("VerifierAnswers", func(t *testing.T) {
		// Each way the check can fail skips the claims it fails for, and
		// the claims behind them still expire.
		calls := 0
		wrap := func(f *operationalStoreFixture, answer func(OperationalProjection) bool, matchErr error) OperationalTerminalVerifier {
			return func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
				match, check, err := f.expiryCheck()(view)
				if matchErr != nil {
					return match, check, matchErr
				}
				return match, func(a *OperationalAccess, p OperationalProjection) bool {
					calls++
					return check(a, p) && answer(p)
				}, err
			}
		}
		for _, tc := range []struct {
			name    string
			verify  func(*operationalStoreFixture) OperationalTerminalVerifier
			skipped []int
		}{
			{"the receipt does not verify", func(f *operationalStoreFixture) OperationalTerminalVerifier {
				return wrap(f, func(p OperationalProjection) bool { return !p.Receipt().Valid() }, nil)
			}, []int{0}},
			{"the refusal record does not verify", func(f *operationalStoreFixture) OperationalTerminalVerifier {
				return wrap(f, func(p OperationalProjection) bool { return !p.Refused() }, nil)
			}, []int{1}},
			{"the original does not match", func(f *operationalStoreFixture) OperationalTerminalVerifier {
				return func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
					_, check, err := f.expiryCheck()(view)
					other := operationalTestClaim(t, f, 214)
					match, _ := MatchOperationalOriginal(other.claim, other.plan, operationalFixturePayload(t, other, f.keys, f.root))
					return match, check, err
				}
			}, []int{0, 1}},
			{"the verifier fails", func(f *operationalStoreFixture) OperationalTerminalVerifier {
				return wrap(f, func(OperationalProjection) bool { return true }, errClaimStoreUnavailable)
			}, []int{0, 1}},
			{"no check", func(f *operationalStoreFixture) OperationalTerminalVerifier {
				return func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
					match, _, err := f.expiryCheck()(view)
					return match, nil, err
				}
			}, []int{0, 1}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f, bases := setup(t)
				before := snapshot(f, bases)
				count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, tc.verify(f))
				if count != len(bases)-len(tc.skipped) || check.Disposition() != OperationalApplied {
					t.Fatalf("count=%d disposition=%d reason=%d", count, check.Disposition(), check.Reason())
				}
				skippedOnly(t, f, bases, before, skips, tc.skipped...)
			})
		}
		// The check runs only for claims that hold evidence: the marked claim
		// with neither is expired without one.
		f, bases := setup(t)
		calls = 0
		count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, wrap(f, func(OperationalProjection) bool { return true }, nil))
		if count != 3 || check.Disposition() != OperationalApplied || calls != 2 || skips.Total() != 0 {
			t.Fatalf("verified expiry: count=%d disposition=%d checks=%d skipped=%d", count, check.Disposition(), calls, skips.Total())
		}
		skippedOnly(t, f, bases, nil, skips)
	})
	for _, forged := range []struct {
		name, column string
		target       int
	}{{"ForgedReceipt", "receipt_ref", 0}, {"ForgedRefusalRecord", "provider_observation_ref", 1}} {
		t.Run(forged.name, func(t *testing.T) {
			f, bases := setup(t)
			forgeStoreClaimColumn(t, f.c.base.sqliteStore().db, f.row(bases[forged.target])["claim_rowid"].(int64), forged.column)
			before := snapshot(f, bases)
			for call := 1; call <= 2; call++ {
				count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
				want, disposition := 2, OperationalApplied
				if call == 2 {
					want, disposition = 0, OperationalNoChange
				}
				if count != want || check.Disposition() != disposition {
					t.Fatalf("call %d with forged evidence: count=%d disposition=%d reason=%d", call, count, check.Disposition(), check.Reason())
				}
				skippedOnly(t, f, bases, before, skips, forged.target)
			}
		})
	}
	t.Run("FailingClaimNeverStallsExpiry", func(t *testing.T) {
		// The oldest claim holds a forged refusal record and heads every
		// batch. Batches of one still reach every claim behind it, one per
		// call, and the forged claim is never expired.
		f, bases := setup(t, 1, 2, 0)
		forgeStoreClaimColumn(t, f.c.base.sqliteStore().db, f.row(bases[1])["claim_rowid"].(int64), "provider_observation_ref")
		before := snapshot(f, bases)
		for call, want := range []struct {
			count       int
			disposition OperationalDisposition
			expired     int
		}{{1, OperationalApplied, 2}, {1, OperationalApplied, 0}, {0, OperationalNoChange, -1}, {0, OperationalNoChange, -1}} {
			count, skips, check := f.c.ExpireOperational(ctx, future, 1, f.keys, f.expiryCheck())
			claims := skips.Claims()
			if count != want.count || check.Disposition() != want.disposition || len(claims) != 1 ||
				claims[0].Rowid() != f.row(bases[1])["claim_rowid"].(int64) || skips.Unverifiable() != 0 {
				t.Fatalf("call %d: count=%d disposition=%d skipped=%d", call+1, count, check.Disposition(), len(claims))
			}
			// The report is a copy: changing it changes nothing it reports.
			claims[0] = OperationalSkippedClaim{}
			if skips.Claims()[0].Rowid() != f.row(bases[1])["claim_rowid"].(int64) {
				t.Fatalf("call %d: the skipped claims share their slice", call+1)
			}
			if want.expired >= 0 && f.row(bases[want.expired])["retention_state"] != int64(3) {
				t.Fatalf("call %d did not expire claim %d", call+1, want.expired)
			}
			if !reflect.DeepEqual(f.row(bases[1]), before[1]) {
				t.Fatalf("call %d changed the forged claim", call+1)
			}
		}
	})
	t.Run("LimitHoldsPastASkippedClaim", func(t *testing.T) {
		// The scan pages past a skipped claim but never selects more than the
		// limit: with the forged claim oldest and three claims behind it, a
		// batch of two expires the next two by age and leaves the youngest.
		f, bases := setup(t, 1, 2, 0)
		youngest := operationalTestClaim(t, f, 214)
		if f.establish(youngest) != OperationalApplied {
			t.Fatal("establish")
		}
		f.driveOperational(youngest, 5, "")
		forgeStoreClaimColumn(t, f.c.base.sqliteStore().db, f.row(bases[1])["claim_rowid"].(int64), "provider_observation_ref")
		before := f.row(bases[1])
		youngBefore := f.row(youngest)
		count, skips, check := f.c.ExpireOperational(ctx, future, 2, f.keys, f.expiryCheck())
		if count != 2 || check.Disposition() != OperationalApplied || len(skips.Claims()) != 1 ||
			f.row(bases[2])["retention_state"] != int64(3) || f.row(bases[0])["retention_state"] != int64(3) ||
			!reflect.DeepEqual(f.row(youngest), youngBefore) || !reflect.DeepEqual(f.row(bases[1]), before) {
			t.Fatalf("count=%d disposition=%d skipped=%d", count, check.Disposition(), len(skips.Claims()))
		}
	})
	t.Run("CancelDuringTheCheckSkipsNothing", func(t *testing.T) {
		// A call canceled while it checks a claim's evidence refuses and
		// reports no skipped claim: an interrupted check is not evidence that
		// fails, so the operator is not told it does not verify.
		f, bases := setup(t, 0, 1, 2)
		before := snapshot(f, bases)
		canceled, cancel := context.WithCancel(ctx)
		defer cancel()
		verify := f.expiryCheck()
		count, skips, check := f.c.ExpireOperational(canceled, future, 8, f.keys,
			func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
				cancel()
				return verify(view)
			})
		if count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalCanceled || skips.Total() != 0 {
			t.Fatalf("count=%d disposition=%d reason=%d skips=%+v", count, check.Disposition(), check.Reason(), skips)
		}
		unchanged(t, f, bases, before)
	})
	t.Run("RefusedCallReportsWhatItSkipped", func(t *testing.T) {
		// A call that refuses after it skipped a claim still reports that
		// claim: here the forged oldest claim is skipped, and the call is
		// canceled during the check of the next one.
		f, bases := setup(t, 1, 0, 2)
		forged := f.row(bases[1])["claim_rowid"].(int64)
		forgeStoreClaimColumn(t, f.c.base.sqliteStore().db, forged, "provider_observation_ref")
		before := snapshot(f, bases)
		canceled, cancel := context.WithCancel(ctx)
		defer cancel()
		verify := f.expiryCheck()
		checks := 0
		count, skips, check := f.c.ExpireOperational(canceled, future, 8, f.keys,
			func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
				if checks++; checks == 2 {
					cancel()
				}
				return verify(view)
			})
		claims := skips.Claims()
		if checks != 2 || count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalCanceled ||
			len(claims) != 1 || claims[0].Rowid() != forged || skips.Unverifiable() != 0 {
			t.Fatalf("checks=%d count=%d disposition=%d reason=%d skips=%+v", checks, count, check.Disposition(), check.Reason(), claims)
		}
		unchanged(t, f, bases, before)
	})
	t.Run("UnreadableClaimAloneAnswersNoChange", func(t *testing.T) {
		// When the row the store cannot read is the only candidate, no turn
		// runs: the call answers that nothing changed and reports the row.
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if f.establish(f.base) != OperationalApplied {
			t.Fatal("establish")
		}
		f.driveOperational(f.base, 5, "")
		rowid := f.row(f.base)["claim_rowid"].(int64)
		forgeStoreClaimValue(t, f.c.base.sqliteStore().db, rowid, "run_ref", bytes.Repeat([]byte{0x5a}, 32), true)
		forged := f.row(f.base)
		count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
		claims := skips.Claims()
		if count != 0 || check.Disposition() != OperationalNoChange || len(claims) != 1 || claims[0].Rowid() != rowid ||
			claims[0].Run() != "" || !reflect.DeepEqual(f.row(f.base), forged) {
			t.Fatalf("count=%d disposition=%d reason=%d skips=%+v", count, check.Disposition(), check.Reason(), claims)
		}
	})
	t.Run("UnreadableClaimIsReportedAndTheStoreFailsClosed", func(t *testing.T) {
		// A claim whose row cannot be read (its run reference has the wrong
		// length, written past the table's CHECK) is skipped and reported by
		// its row, never refused on by the scan. The row also fails the
		// store's own check, so the turn writes nothing: the store fails
		// closed for every write until the row is repaired.
		f, bases := setup(t, 2, 0, 1)
		before := snapshot(f, bases)
		rowid := f.row(bases[2])["claim_rowid"].(int64)
		forgeStoreClaimValue(t, f.c.base.sqliteStore().db, rowid, "run_ref", bytes.Repeat([]byte{0x5a}, 32), true)
		if _, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: bases[2].claim}); !errors.Is(err, errClaimStoreCorrupt) {
			t.Fatalf("control: the forged claim reads: %v", err)
		}
		forged := f.row(bases[2])
		count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
		claims := skips.Claims()
		if count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalUnavailable ||
			len(claims) != 1 || claims[0].Rowid() != rowid || claims[0].Run() != "" || skips.Unverifiable() != 0 || skips.Total() != 1 {
			t.Fatalf("count=%d disposition=%d reason=%d skipped=%+v", count, check.Disposition(), check.Reason(), claims)
		}
		for i := 0; i < 2; i++ {
			if got := f.row(bases[i]); !reflect.DeepEqual(got, before[i]) {
				t.Fatalf("claim %d changed: %v", i, got)
			}
		}
		if got := f.row(bases[2]); !reflect.DeepEqual(got, forged) {
			t.Fatalf("forged claim changed: %v", got)
		}
	})
	t.Run("KeysItCannotUse", func(t *testing.T) {
		// Claims under keys the call cannot use (a revoked binding or
		// envelope key, or another key pair) are counted and never expired,
		// the marked claim, which holds no evidence, too: expiry binds its
		// HMAC X under the row's binding key. Retired keys are still usable.
		for _, mode := range []string{"RevokedBindingKey", "RevokedEnvelopeKey", "OtherKeyPair", "RetiredKeys"} {
			t.Run(mode, func(t *testing.T) {
				f, bases := setup(t)
				before := snapshot(f, bases)
				keys := f.keys
				switch mode {
				case "RevokedBindingKey":
					if err := f.c.base.store.transitionReplayKeyState(ctx, f.keys.bindingID, replayKeyStateRevoked); err != nil {
						t.Fatal(err)
					}
				case "RevokedEnvelopeKey":
					if err := f.c.base.store.transitionReplayKeyState(ctx, f.keys.envelopeID, replayKeyStateRevoked); err != nil {
						t.Fatal(err)
					}
				case "OtherKeyPair":
					keys = fixtureReplayKeys(t, 232)
					for _, k := range []struct {
						id      string
						purpose int
						fp      [32]byte
					}{{keys.bindingID, 1, keys.bindingFP}, {keys.envelopeID, 2, keys.envelopeFP}} {
						if _, err := f.c.base.sqliteStore().db.Exec("INSERT INTO reliable_submit_key_registry VALUES (?,?,?,1)", k.id, k.purpose, k.fp[:]); err != nil {
							t.Fatal(err)
						}
					}
				case "RetiredKeys":
					for _, id := range []string{f.keys.bindingID, f.keys.envelopeID} {
						if err := f.c.base.store.transitionReplayKeyState(ctx, id, replayKeyStateRetired); err != nil {
							t.Fatal(err)
						}
					}
				}
				count, skips, check := f.c.ExpireOperational(ctx, future, 8, keys, f.expiryCheck())
				if mode == "RetiredKeys" {
					if count != 3 || check.Disposition() != OperationalApplied || skips.Total() != 0 {
						t.Fatalf("count=%d disposition=%d skipped=%d", count, check.Disposition(), skips.Total())
					}
					return
				}
				if count != 0 || check.Disposition() != OperationalNoChange || len(skips.Claims()) != 0 || skips.Unverifiable() != 3 ||
					skips.Total() != 3 {
					t.Fatalf("count=%d disposition=%d skipped=%d unverifiable=%d", count, check.Disposition(), len(skips.Claims()), skips.Unverifiable())
				}
				unchanged(t, f, bases, before)
				if count, skips, check := f.c.ExpireOperational(ctx, future, 8, keys, f.expiryCheck()); count != 0 ||
					check.Disposition() != OperationalNoChange || skips.Unverifiable() != 3 {
					t.Fatalf("second call: count=%d disposition=%d unverifiable=%d", count, check.Disposition(), skips.Unverifiable())
				}
			})
		}
	})
	t.Run("KeyRevokedDuringTheCheck", func(t *testing.T) {
		// The binding key is revoked while the receipt is checked. The
		// receipt verified before that and expires; the refusal record,
		// checked after, is refused as a resend would refuse it.
		f, bases := setup(t)
		before := snapshot(f, bases)
		revoked := false
		verify := func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
			match, check, err := f.expiryCheck()(view)
			return match, func(a *OperationalAccess, p OperationalProjection) bool {
				ok := check(a, p)
				if !revoked {
					revoked = true
					if err := f.c.base.store.transitionReplayKeyState(ctx, f.keys.bindingID, replayKeyStateRevoked); err != nil {
						t.Error(err)
					}
				}
				return ok
			}, err
		}
		count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, verify)
		if count != 2 || check.Disposition() != OperationalApplied {
			t.Fatalf("count=%d disposition=%d reason=%d", count, check.Disposition(), check.Reason())
		}
		skippedOnly(t, f, bases, before, skips, 1)
	})
	t.Run("DisqualifiedStore", func(t *testing.T) {
		// A store that no longer qualifies is refused before any custody
		// object is opened for the check.
		f, bases := setup(t)
		before := snapshot(f, bases)
		opened := 0
		counting := func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
			opened++
			return f.expiryCheck()(view)
		}
		if err := os.Chmod(f.path, 0o640); err != nil {
			t.Fatal(err)
		}
		count, _, check := f.c.ExpireOperational(ctx, future, 8, f.keys, counting)
		if err := chmodSQLiteStoreFiles(f.path); err != nil {
			t.Fatal(err)
		}
		if count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalIntegrity || opened != 0 {
			t.Fatalf("expiry of a disqualified store: count=%d disposition=%d reason=%d opened=%d", count, check.Disposition(), check.Reason(), opened)
		}
		unchanged(t, f, bases, before)
		if count, _, check := f.c.ExpireOperational(ctx, future, 8, f.keys, counting); count != 3 || check.Disposition() != OperationalApplied || opened != 2 {
			t.Fatalf("expiry once the store qualifies again: count=%d disposition=%d opened=%d", count, check.Disposition(), opened)
		}
	})
	t.Run("EvidenceWrittenAfterTheCheck", func(t *testing.T) {
		// A claim that takes its refusal record after it was read for the
		// check is left for a later turn; the others still expire. The marked
		// claim is the oldest, so it is read before the receipt is checked.
		f, bases := setup(t, 2, 0, 1)
		verify := func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
			match, check, err := f.expiryCheck()(view)
			return match, func(a *OperationalAccess, p OperationalProjection) bool {
				if p.Receipt().Valid() && f.row(bases[2])["phase_tag"] == int64(3) {
					// The read lock is shared and no writer waits in this
					// test, so the nested borrow does not deadlock.
					if f.borrow(f.c, bases[2], func(other *OperationalAccess, marked OperationalProjection) {
						if status, _ := other.Apply(ctx, marked, operationalTestMutation(t), operationalTestRefusal(t, other, marked, 403), nil); status != OperationalApplied {
							t.Fatalf("refusal record during the check: %d", status)
						}
					}) != OperationalCurrent {
						t.Fatal("nested borrow")
					}
				}
				return check(a, p)
			}, err
		}
		if count, _, check := f.c.ExpireOperational(ctx, future, 8, f.keys, verify); count != 2 || check.Disposition() != OperationalApplied ||
			f.row(bases[2])["retention_state"] != int64(1) || f.row(bases[2])["phase_tag"] != int64(7) {
			t.Fatalf("first turn: count=%d disposition=%d", count, check.Disposition())
		}
		if count, _, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck()); count != 1 || check.Disposition() != OperationalApplied ||
			f.row(bases[2])["retention_state"] != int64(3) {
			t.Fatalf("second turn: count=%d disposition=%d", count, check.Disposition())
		}
	})
	t.Run("RowRewrittenAfterTheCheckAtTheSameRevision", func(t *testing.T) {
		// Check 02 of PR #149 (C02-F1): between a claim's check and the
		// turn, a writer of the database file who holds no key rewrites the
		// claim at the same revision, past the store's triggers, in a shape
		// the store's keyless checks accept, and keeps the claim's own
		// mutation. A turn that compared only the revision sealed the
		// rewritten row; one that compared only part of it sealed the
		// rewrites outside that part. The turn seals only the row it
		// checked, so the claim stays active, and the next expiry checks it
		// again: it skips evidence that does not verify for the claim and
		// expires the claim whose evidence still verifies.
		for _, tc := range []struct {
			name string
			// refused: the claim rewritten is the refused one, else the
			// accepted one.
			refused bool
			// columns and values give the rewrite; from names the claim
			// whose columns are copied (-1: the values are computed).
			columns []string
			from    int
			shift   int64
			// flip: each value is the claim's own with its last byte
			// changed (check 03 of PR #149).
			flip bool
			// verifiesAfter: the rewritten claim's evidence still verifies,
			// so the next expiry expires it.
			verifiesAfter bool
		}{
			// The accepted claim takes the refused claim's refusal record
			// and operation: a turn that compared only the revision or
			// the mutation sealed it as rejected.
			{name: "ClassSwapped", columns: []string{"phase_tag", "receipt_ref", "provider_observation_kind", "provider_observation_ref",
				"latest_operation_kind", "latest_operation_input_digest"}, from: 1},
			// The refused claim takes another refused claim's refusal
			// record and operation, and keeps its phase.
			{name: "RefusalRecordReplaced", refused: true, columns: []string{"provider_observation_ref", "latest_operation_input_digest"}, from: 3},
			// The accepted claim's assignment moves one nanosecond earlier:
			// no evidence, effect, operation or phase changes.
			{name: "AssignmentTimeChanged", columns: []string{"assigned_at_unix_ns"}, from: -1, shift: -1, verifiesAfter: true},
			// Check 03 of PR #149: one row for each other part of the row
			// the turn compares, so that a turn that compares all of the
			// row but that part fails.
			{name: "RowIDChanged", columns: []string{"claim_rowid"}, from: -1, shift: 1000},
			{name: "PlanBindingChanged", columns: []string{"plan_binding"}, from: -1, flip: true},
			{name: "ReceiptChanged", columns: []string{"receipt_ref"}, from: -1, flip: true},
			{name: "OperationDigestChanged", columns: []string{"latest_operation_input_digest"}, from: -1, flip: true, verifiesAfter: true},
			{name: "CustodyDigestChanged", columns: []string{"envelope_sha256"}, from: -1, flip: true},
			{name: "EffectIntentTimeChanged", columns: []string{"effect_intent_at_unix_ns"}, from: -1, shift: -1, verifiesAfter: true},
			{name: "CreationTimeChanged", columns: []string{"created_at_unix_ns"}, from: -1, shift: -1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f, bases := setup(t, 0, 1)
				extra := operationalTestClaim(t, f, 214)
				if f.establish(extra) != OperationalApplied {
					t.Fatal("establish")
				}
				f.driveOperational(extra, 5, "refuse")
				bases = append(bases, extra)
				target := f.row(bases[0])
				if tc.refused {
					target = f.row(bases[1])
				}
				values := make([]any, len(tc.columns))
				for i, column := range tc.columns {
					if tc.flip {
						v := bytes.Clone(target[column].([]byte))
						v[len(v)-1] ^= 0x01
						values[i] = v
					} else if tc.from < 0 {
						values[i] = target[column].(int64) + tc.shift
					} else {
						values[i] = f.row(bases[tc.from])[column]
					}
				}
				rewritten := false
				verify := func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
					match, check, err := f.expiryCheck()(view)
					return match, func(a *OperationalAccess, p OperationalProjection) bool {
						verified := check(a, p)
						// Claims are checked oldest first, so the first
						// refused claim checked is bases[1].
						if verified && !rewritten && (tc.refused && p.Refused() || !tc.refused && p.Receipt().Valid()) {
							rewritten = true
							forgeStoreClaimValues(t, f.c.base.sqliteStore().db, target["claim_rowid"].(int64), tc.columns, values, false)
						}
						return verified
					}, err
				}
				count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, verify)
				after := f.row(bases[0])
				if tc.refused {
					after = f.row(bases[1])
				}
				if !rewritten || count != len(bases)-1 || check.Disposition() != OperationalApplied || skips.Total() != 0 ||
					after["retention_state"] != int64(1) || after["revision"] != target["revision"] || reflect.DeepEqual(after, target) {
					t.Fatalf("the turn after the rewrite: rewritten=%t count=%d disposition=%d skipped=%d state=%v",
						rewritten, count, check.Disposition(), skips.Total(), after["retention_state"])
				}
				count, skips, check = f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
				state := f.row(bases[0])["retention_state"]
				if tc.refused {
					state = f.row(bases[1])["retention_state"]
				}
				switch {
				case tc.verifiesAfter && (count != 1 || check.Disposition() != OperationalApplied || skips.Total() != 0 || state != int64(3)):
					t.Fatalf("the next expiry: count=%d disposition=%d skipped=%d state=%v", count, check.Disposition(), skips.Total(), state)
				case !tc.verifiesAfter && (count != 0 || check.Disposition() != OperationalNoChange || len(skips.Claims()) != 1 ||
					skips.Claims()[0].Rowid() != after["claim_rowid"].(int64) || state != int64(1)):
					t.Fatalf("the next expiry: count=%d disposition=%d skipped=%d state=%v", count, check.Disposition(), len(skips.Claims()), state)
				}
			})
		}
	})
}

// forgeStoreClaimColumn rewrites one column of a claim row past the store's
// guards (the claims' update triggers are dropped and created again from their
// own text in one transaction), as a corrupted row or a write outside ES would.
func forgeStoreClaimColumn(t *testing.T, db *sql.DB, rowid int64, column string) {
	t.Helper()
	forgeStoreClaimValue(t, db, rowid, column, bytes.Repeat([]byte{0x5a}, 32), false)
}

// forgeStoreClaimValue is forgeStoreClaimColumn with a chosen value. With
// ignoreChecks the table's CHECK constraints are suspended for the write, as
// a write by another SQLite client could, so the row breaks a rule that only
// the reader then enforces.
func forgeStoreClaimValue(t *testing.T, db *sql.DB, rowid int64, column string, value any, ignoreChecks bool) {
	t.Helper()
	forgeStoreClaimValues(t, db, rowid, []string{column}, []any{value}, ignoreChecks)
}

// forgeStoreClaimValues is forgeStoreClaimValue for several columns of one
// row, written in one UPDATE.
func forgeStoreClaimValues(t *testing.T, db *sql.DB, rowid int64, columns []string, values []any, ignoreChecks bool) {
	t.Helper()
	if len(columns) == 0 || len(columns) != len(values) {
		t.Fatalf("control: %d columns, %d values", len(columns), len(values))
	}
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if ignoreChecks {
		if _, err := conn.ExecContext(ctx, `PRAGMA ignore_check_constraints=ON`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := conn.ExecContext(ctx, `PRAGMA ignore_check_constraints=OFF`); err != nil {
				t.Error(err)
			}
		}()
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.Query(`SELECT name, sql FROM sqlite_master WHERE type='trigger' AND tbl_name='reliable_submit_claims' AND sql LIKE '%UPDATE ON reliable_submit_claims%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var triggers [][2]string
	for rows.Next() {
		var name, text string
		if err := rows.Scan(&name, &text); err != nil {
			t.Fatal(err)
		}
		triggers = append(triggers, [2]string{name, text})
	}
	if err := rows.Close(); err != nil || len(triggers) == 0 {
		t.Fatalf("control: the claims' update triggers: %d %v", len(triggers), err)
	}
	for _, trigger := range triggers {
		if _, err := tx.Exec(`DROP TRIGGER ` + trigger[0]); err != nil {
			t.Fatal(err)
		}
	}
	if result, err := tx.Exec(`UPDATE reliable_submit_claims SET `+strings.Join(columns, `=?, `)+`=? WHERE claim_rowid=?`, append(slices.Clone(values), rowid)...); err != nil {
		t.Fatal(err)
	} else if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("control: forged rows %d %v", n, err)
	}
	for _, trigger := range triggers {
		if _, err := tx.Exec(trigger[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// A refusal record is authority for the access that bound it and its exact
// marker projection only: a copy, another access to the same claim and the
// access after its borrow ends are all refused (audit 01 of PR #112, F4).
func TestOperationalRefusalRecordAuthorityIsScoped(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	var kept *OperationalRefusalRecord
	var keptAccess *OperationalAccess
	var keptMarked OperationalProjection
	if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
		marked := operationalDriveTo(t, a, p, 5, f.token)
		record := operationalTestRefusal(t, a, marked, 403)
		copied := *record
		if status, _ := a.Apply(ctx, marked, operationalTestMutation(t), &copied, nil); status != OperationalRefused || f.revision() != 5 {
			t.Fatalf("a copied refusal record: disposition=%d revision=%d", status, f.revision())
		}
		if f.borrow(f.c, f.base, func(other *OperationalAccess, otherMarked OperationalProjection) {
			if status, _ := other.Apply(ctx, otherMarked, operationalTestMutation(t), record, nil); status != OperationalRefused || f.revision() != 5 {
				t.Fatalf("another access applied the refusal record: disposition=%d revision=%d", status, f.revision())
			}
		}) != OperationalCurrent {
			t.Fatal("foreign access fixture failed")
		}
		kept, keptAccess, keptMarked = record, a, marked
	}) != OperationalCurrent {
		t.Fatal("borrow")
	}
	if status, _ := keptAccess.Apply(ctx, keptMarked, operationalTestMutation(t), kept, nil); status != OperationalRefused || f.revision() != 5 {
		t.Fatalf("a refusal record after its borrow ended: disposition=%d revision=%d", status, f.revision())
	}
	// Control: the same claim still takes a record bound in a live borrow.
	f.driveOperational(f.base, 5, "refuse")
	if f.revision() != 6 || f.row(f.base)["phase_tag"] != int64(7) {
		t.Fatal("control: the refusal record")
	}
}

func TestOperationalExpiryCutoffLimitAndOrder(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	bases := []durableClaimRecord{f.base, operationalTestClaim(t, f, 201), operationalTestClaim(t, f, 202)}
	times := make([]int64, len(bases))
	for i, base := range bases {
		if f.establish(base) != OperationalApplied {
			t.Fatal("establish")
		}
		times[i] = f.row(base)["updated_at_unix_ns"].(int64)
		time.Sleep(2 * time.Millisecond)
	}
	expired := func() []bool {
		out := make([]bool, len(bases))
		for i, base := range bases {
			out[i] = f.row(base)["retention_state"] == int64(3)
		}
		return out
	}
	future := time.Now().Add(time.Hour)
	for name, args := range map[string]struct {
		cutoff time.Time
		limit  int
	}{
		"zero cutoff": {time.Unix(0, 0), 1}, "zero limit": {future, 0}, "negative limit": {future, -1},
		"limit above the batch": {future, maxOperationalExpiryBatch + 1},
	} {
		if count, _, check := f.c.ExpireOperational(ctx, args.cutoff, args.limit, f.keys, f.expiryCheck()); count != 0 || check.Disposition() != OperationalRefused ||
			check.Reason() != OperationalIntegrity || !reflect.DeepEqual(expired(), []bool{false, false, false}) {
			t.Fatalf("%s: count=%d disposition=%d reason=%d", name, count, check.Disposition(), check.Reason())
		}
	}
	for name, call := range map[string]func() (int, OperationalExpirySkips, OperationalCheck){
		"no keys": func() (int, OperationalExpirySkips, OperationalCheck) {
			return f.c.ExpireOperational(ctx, future, 8, PrivateReplayKeys{}, f.expiryCheck())
		},
		"no verifier": func() (int, OperationalExpirySkips, OperationalCheck) {
			return f.c.ExpireOperational(ctx, future, 8, f.keys, nil)
		},
	} {
		if count, _, check := call(); count != 0 || check.Disposition() != OperationalRefused ||
			check.Reason() != OperationalIntegrity || !reflect.DeepEqual(expired(), []bool{false, false, false}) {
			t.Fatalf("%s: count=%d disposition=%d reason=%d", name, count, check.Disposition(), check.Reason())
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if count, _, check := f.c.ExpireOperational(canceled, future, 8, f.keys, f.expiryCheck()); count != 0 || check.Disposition() != OperationalRefused ||
		check.Reason() != OperationalCanceled {
		t.Fatalf("canceled expiry: count=%d disposition=%d reason=%d", count, check.Disposition(), check.Reason())
	}
	if count, _, check := f.c.ExpireOperational(ctx, time.Unix(0, times[0]), 8, f.keys, f.expiryCheck()); count != 0 || check.Disposition() != OperationalNoChange {
		t.Fatalf("a cutoff equal to the oldest write: count=%d disposition=%d", count, check.Disposition())
	}
	if count, _, check := f.c.ExpireOperational(ctx, future, 1, f.keys, f.expiryCheck()); count != 1 || check.Disposition() != OperationalApplied ||
		!reflect.DeepEqual(expired(), []bool{true, false, false}) {
		t.Fatalf("limit 1: count=%d disposition=%d expired=%v", count, check.Disposition(), expired())
	}
	if count, _, check := f.c.ExpireOperational(ctx, time.Unix(0, times[2]), 8, f.keys, f.expiryCheck()); count != 1 || check.Disposition() != OperationalApplied ||
		!reflect.DeepEqual(expired(), []bool{true, true, false}) {
		t.Fatalf("cutoff before the newest: count=%d disposition=%d expired=%v", count, check.Disposition(), expired())
	}
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	if count, _, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck()); count != 0 || check.Disposition() != OperationalRefused ||
		check.Reason() != OperationalClosed {
		t.Fatalf("closed custody: count=%d disposition=%d reason=%d", count, check.Disposition(), check.Reason())
	}
}

func TestOperationalExpiryCommitFault(t *testing.T) {
	ctx := context.Background()
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprintf("ReplyLost-%t", lost), func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			bases := []durableClaimRecord{f.base, operationalTestClaim(t, f, 203)}
			for _, base := range bases {
				if f.establish(base) != OperationalApplied {
					t.Fatal("establish")
				}
			}
			var err error
			if lost {
				err = f.c.ConfigureOperationalCommitFaultForProof(OperationalExpire, false, func() {})
			} else {
				err = f.c.ConfigureOperationalCommitFaultForProof(OperationalExpire, true)
			}
			if err != nil {
				t.Fatal(err)
			}
			count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
			queued := f.count("SELECT count(*) FROM reliable_submit_custody_disposal")
			states := f.count("SELECT count(*) FROM reliable_submit_claims WHERE codec_version=5 AND retention_state=3")
			if lost {
				if count != 2 || check.Disposition() != OperationalOwnCommitConfirmed || queued != 2 || states != 2 {
					t.Fatalf("lost reply: count=%d disposition=%d queued=%d expired=%d", count, check.Disposition(), queued, states)
				}
				return
			}
			if count != 0 || check.Disposition() != OperationalDefinitelyNotApplied || queued != 0 || states != 0 {
				t.Fatalf("rolled back expiry: count=%d disposition=%d queued=%d expired=%d", count, check.Disposition(), queued, states)
			}
		})
	}
}

// The validation in Go refuses every expired or refused row the table could
// not hold either, so a row read with its constraints set aside is refused.
func TestOperationalRetentionRecordValidation(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	marked, accepted, refused := f.base, operationalTestClaim(t, f, 204), operationalTestClaim(t, f, 205)
	for _, base := range []durableClaimRecord{marked, accepted, refused} {
		if f.establish(base) != OperationalApplied {
			t.Fatal("establish")
		}
	}
	f.driveOperational(marked, 5, "")
	f.driveOperational(accepted, 5, "accept")
	f.driveOperational(refused, 5, "refuse")
	load := func(base durableClaimRecord) durableClaimRecord {
		t.Helper()
		r, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: base.claim})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	refusedRecord := load(refused)
	if refusedRecord.validate() != nil {
		t.Fatal("the stored refusal record is invalid")
	}
	for name, mutate := range map[string]func(*durableClaimRecord){
		"a receipt":             func(r *durableClaimRecord) { r.phase.receipt = load(accepted).phase.receipt },
		"accepted observation":  func(r *durableClaimRecord) { r.effects.provider.kind = durableProviderObservationAccepted },
		"assigned phase":        func(r *durableClaimRecord) { r.phase.tag = durablePhaseEffectCapableAssigned },
		"revision 5":            func(r *durableClaimRecord) { r.revision = 5 },
		"acceptance kind":       func(r *durableClaimRecord) { r.latestOperation.kind = durableOperationAcceptWithReceipt },
		"no observation":        func(r *durableClaimRecord) { r.effects.provider = durableProviderObservation{} },
		"observation before it": func(r *durableClaimRecord) { r.effects.provider.fact.at = r.effects.dispatch.at },
	} {
		r := refusedRecord.clone()
		mutate(&r)
		if r.validate() == nil {
			t.Fatalf("a refusal record with %s validated", name)
		}
	}
	now := time.Now()
	other := fixtureReplayKeys(t, 90)
	for _, base := range []durableClaimRecord{marked, accepted, refused} {
		if _, err := expiredOperationalRecord(load(base), now, other); err == nil {
			t.Fatal("a record expired under keys other than its own")
		}
		expired, err := expiredOperationalRecord(load(base), now, f.keys)
		if err != nil || expired.validate() != nil || !operationalExpiryAuthentic(f.keys, expired) {
			t.Fatalf("expired record: %v", err)
		}
		if operationalExpiryAuthentic(other, expired) {
			t.Fatal("an expired record is authentic under other keys")
		}
		sameBinding, err := NewPrivateReplayKeys(f.keys.bindingID, f.keys.binding[:], other.envelopeID, other.envelope[:])
		if err != nil || operationalExpiryAuthentic(sameBinding, expired) {
			t.Fatalf("an expired record is authentic under its binding key with another envelope key: %v", err)
		}
		if _, err := expiredOperationalRecord(expired, now, f.keys); err == nil {
			t.Fatal("an expired record expired again")
		}
		// The store's own check holds no key: a descriptor that binds other
		// inputs passes it, and only the keyed check refuses it.
		for name, mutate := range map[string]func(*durableClaimRecord){
			"a descriptor without X": func(r *durableClaimRecord) {
				d, err := deriveDurableOperationDescriptor(r.lastMutation, durableOperationTombstoneOrExpire, r.revision-1,
					operationPartUint16(durableOperationPartRetentionState, 3), operationPartString(durableOperationPartRetentionReason, "retention"))
				if err != nil {
					t.Fatal(err)
				}
				r.latestOperation = d
			},
			"a descriptor with another reason": func(r *durableClaimRecord) {
				x, err := operationalExpiryAuthenticator(f.keys, *r)
				d, derr := deriveDurableOperationDescriptor(r.lastMutation, durableOperationTombstoneOrExpire, r.revision-1,
					operationPartUint16(durableOperationPartRetentionState, 3), operationPartString(durableOperationPartRetentionReason, "operator"),
					operationPartBytes(durableOperationPartExpiryAuthenticator, x[:]))
				if err != nil || derr != nil {
					t.Fatal(err, derr)
				}
				r.latestOperation = d
			},
			"a descriptor after another revision": func(r *durableClaimRecord) {
				x, err := operationalExpiryAuthenticator(f.keys, *r)
				if err != nil {
					t.Fatal(err)
				}
				d, err := operationalExpiryDescriptor(r.lastMutation, r.revision, x)
				if err != nil {
					t.Fatal(err)
				}
				r.latestOperation = d
			},
			"X under the envelope key": func(r *durableClaimRecord) {
				swapped := f.keys
				swapped.binding = f.keys.envelope
				x, err := operationalExpiryAuthenticator(swapped, *r)
				if err != nil {
					t.Fatal(err)
				}
				d, err := operationalExpiryDescriptor(r.lastMutation, r.revision-1, x)
				if err != nil {
					t.Fatal(err)
				}
				r.latestOperation = d
			},
			"a column changed after expiry": func(r *durableClaimRecord) {
				r.effects.dispatch = durableEffectRefTime{}
			},
		} {
			r := expired.clone()
			mutate(&r)
			if operationalExpiryAuthentic(f.keys, r) {
				t.Fatalf("an expired record with %s is authentic", name)
			}
		}
		for name, mutate := range map[string]func(*durableClaimRecord){
			"another reason":      func(r *durableClaimRecord) { r.retention.reason = "operator" },
			"the expired state":   func(r *durableClaimRecord) { r.retention.state = durableRetentionExpired },
			"no unavailable time": func(r *durableClaimRecord) { r.retention.unavailableAt = noClaimTime() },
			"another time": func(r *durableClaimRecord) {
				r.retention.unavailableAt = someClaimTime(r.updatedAt.Add(time.Nanosecond))
			},
			"another kind":       func(r *durableClaimRecord) { r.latestOperation.kind = durableOperationRecordProviderDispatchAttempt },
			"a skipped revision": func(r *durableClaimRecord) { r.revision++ },
			"no revision step":   func(r *durableClaimRecord) { r.revision-- },
			"a time before a fact": func(r *durableClaimRecord) {
				r.updatedAt = r.createdAt
				r.retention.unavailableAt = someClaimTime(r.createdAt)
			},
			"an expiry time":  func(r *durableClaimRecord) { r.expiresAt = someClaimTime(r.updatedAt) },
			"a changed phase": func(r *durableClaimRecord) { r.phase.tag = durablePhasePendingBeforeAssignment },
			"a descriptor of another mutation": func(r *durableClaimRecord) {
				m, err := randomOperationalMutation()
				if err != nil {
					t.Fatal(err)
				}
				r.lastMutation = m
			},
		} {
			r := expired.clone()
			mutate(&r)
			if r.validate() == nil {
				t.Fatalf("an expired record with %s validated", name)
			}
		}
	}
}

// The store's triggers and constraints refuse every refusal or expiry write
// the Go code would not make, without the Go checks in front of them.
func TestOperationalRetentionGuardsByRawSQL(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	marked, accepted, expired, staged := f.base, operationalTestClaim(t, f, 206), operationalTestClaim(t, f, 207), operationalTestClaim(t, f, 208)
	for _, base := range []durableClaimRecord{marked, accepted, expired, staged} {
		if f.establish(base) != OperationalApplied {
			t.Fatal("establish")
		}
	}
	f.driveOperational(marked, 5, "")
	f.driveOperational(accepted, 5, "accept")
	f.driveOperational(staged, 4, "")
	if count, _, check := f.c.ExpireOperational(ctx, time.Unix(0, f.row(expired)["updated_at_unix_ns"].(int64)+1), 8, f.keys, f.expiryCheck()); count != 1 ||
		check.Disposition() != OperationalApplied || f.row(expired)["retention_state"] != int64(3) {
		t.Fatalf("expire the fixture row: count=%d disposition=%d", count, check.Disposition())
	}
	rowid := func(base durableClaimRecord) int64 { return f.row(base)["claim_rowid"].(int64) }
	const step = `revision=revision+1, updated_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32),
latest_operation_input_digest=randomblob(32)`
	const expiry = step + `, retention_state=3, unavailable_at_unix_ns=updated_at_unix_ns+1, unavailable_reason='retention', latest_operation_kind=10`
	const refusal = step + `, phase_tag=7, provider_observation_kind=4, provider_observation_ref=randomblob(32),
provider_observation_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=9`
	db := f.c.base.sqliteStore().db
	for _, tc := range []struct {
		name, statement, refusal string
		base                     durableClaimRecord
	}{
		{"expiry under another kind", "UPDATE reliable_submit_claims SET " + strings.Replace(expiry, "latest_operation_kind=10", "latest_operation_kind=5", 1) + " WHERE claim_rowid=?", "invalid operational expiry", marked},
		{"kind 10 without the expired state", "UPDATE reliable_submit_claims SET " + step + ", latest_operation_kind=10 WHERE claim_rowid=?", "invalid operational expiry", marked},
		{"expiry that changes the phase", "UPDATE reliable_submit_claims SET " + expiry + ", phase_tag=7, provider_observation_kind=4, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1 WHERE claim_rowid=?", "invalid operational expiry", marked},
		{"expiry that changes the marker", "UPDATE reliable_submit_claims SET " + expiry + ", dispatch_ref=randomblob(32) WHERE claim_rowid=?", "invalid operational expiry", marked},
		{"expiry that changes the receipt", "UPDATE reliable_submit_claims SET " + expiry + ", receipt_ref=randomblob(32) WHERE claim_rowid=?", "invalid operational expiry", accepted},
		{"expiry under another reason", "UPDATE reliable_submit_claims SET " + strings.Replace(expiry, "'retention'", "'operator'", 1) + " WHERE claim_rowid=?", "CHECK constraint failed", marked},
		{"expiry under another time", "UPDATE reliable_submit_claims SET " + strings.Replace(expiry, "unavailable_at_unix_ns=updated_at_unix_ns+1", "unavailable_at_unix_ns=updated_at_unix_ns", 1) + " WHERE claim_rowid=?", "CHECK constraint failed", marked},
		{"expiry into the expired state", "UPDATE reliable_submit_claims SET " + strings.Replace(expiry, "retention_state=3", "retention_state=2", 1) + " WHERE claim_rowid=?", "invalid operational expiry", marked},
		{"refusal record without a marker", "UPDATE reliable_submit_claims SET " + refusal + " WHERE claim_rowid=?", "CHECK constraint failed", staged},
		{"refusal record with a receipt", "UPDATE reliable_submit_claims SET " + refusal + ", receipt_ref=randomblob(32) WHERE claim_rowid=?", "CHECK constraint failed", marked},
		{"refusal record on an accepted row", "UPDATE reliable_submit_claims SET " + refusal + ", receipt_ref=NULL WHERE claim_rowid=?", "invalid operational progress", accepted},
		{"refusal record that changes the marker", "UPDATE reliable_submit_claims SET " + refusal + ", dispatch_ref=randomblob(32) WHERE claim_rowid=?", "immutable operational progress", marked},
		{"refusal record at another time", "UPDATE reliable_submit_claims SET " + strings.Replace(refusal, "provider_observation_at_unix_ns=updated_at_unix_ns+1", "provider_observation_at_unix_ns=updated_at_unix_ns", 1) + " WHERE claim_rowid=?", "CHECK constraint failed", marked},
		{"a step on an expired row", "UPDATE reliable_submit_claims SET " + expiry + " WHERE claim_rowid=?", "expired operational claim is immutable", expired},
		{"an empty write to an expired row", "UPDATE reliable_submit_claims SET unavailable_reason=unavailable_reason WHERE claim_rowid=?", "expired operational claim is immutable", expired},
		{"a disposal for an active row", "INSERT INTO reliable_submit_custody_disposal SELECT envelope_ref, claim_rowid, updated_at_unix_ns FROM reliable_submit_claims WHERE claim_rowid=?", "custody disposal names no expired claim", marked},
		{"a second disposal for an expired row", "INSERT INTO reliable_submit_custody_disposal SELECT 'objects/v1/' || hex(randomblob(32)), claim_rowid, updated_at_unix_ns FROM reliable_submit_claims WHERE claim_rowid=?", "custody disposal names no expired claim", expired},
		{"a disposal with another time", "INSERT INTO reliable_submit_custody_disposal SELECT envelope_ref, claim_rowid, updated_at_unix_ns+1 FROM reliable_submit_claims WHERE claim_rowid=?", "custody disposal names no expired claim", expired},
		{"a disposal change", "UPDATE reliable_submit_custody_disposal SET queued_at_unix_ns=queued_at_unix_ns+1 WHERE claim_rowid=?", "custody disposal is immutable", expired},
		{"a disposal deletion", "DELETE FROM reliable_submit_custody_disposal WHERE claim_rowid=?", "custody disposal deletion is forbidden", expired},
		{"a claim deletion", "DELETE FROM reliable_submit_claims WHERE claim_rowid=?", "reliable submit claim deletion is forbidden", expired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.row(tc.base)
			queued := f.count("SELECT count(*) FROM reliable_submit_custody_disposal")
			_, err := db.ExecContext(ctx, tc.statement, rowid(tc.base))
			if err == nil || !strings.Contains(err.Error(), tc.refusal) {
				t.Fatalf("raw write: %v", err)
			}
			if !reflect.DeepEqual(before, f.row(tc.base)) || queued != f.count("SELECT count(*) FROM reliable_submit_custody_disposal") {
				t.Fatal("a refused write changed the store")
			}
		})
	}
	// An expiry changes no column but its own. Each other column the expiry
	// rule names, changed alone in an otherwise valid expiry, is refused by
	// that rule before any other rule of the table answers. Where the table's
	// shape allows a change of that column alone (an accepted row's receipt,
	// observation reference and observation time), the expiry rule is the
	// only rule that refuses it.
	// The store holds at most four claims, so the row that has only been
	// established lives in a second store.
	other := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if other.establish(other.base) != OperationalApplied {
		t.Fatal("establish")
	}
	fresh := other.base
	for _, tc := range []struct {
		column, value string
		store         *operationalStoreFixture
		base          durableClaimRecord
	}{
		{"phase_tag", "4", f, marked},
		{"run_ref", "randomblob(32)", other, fresh},
		{"receipt_ref", "randomblob(32)", f, accepted},
		{"assigned_at_unix_ns", "updated_at_unix_ns+1", other, fresh},
		{"effect_intent_ref", "randomblob(32)", other, fresh},
		{"effect_intent_at_unix_ns", "updated_at_unix_ns+1", other, fresh},
		{"staging_ref", "randomblob(32)", other, fresh},
		{"staging_at_unix_ns", "updated_at_unix_ns+1", other, fresh},
		{"dispatch_ref", "randomblob(32)", f, staged},
		{"dispatch_at_unix_ns", "updated_at_unix_ns+1", f, staged},
		{"provider_observation_kind", "3", f, marked},
		{"provider_observation_ref", "randomblob(32)", f, accepted},
		{"provider_observation_at_unix_ns", "provider_observation_at_unix_ns+1", f, accepted},
	} {
		t.Run("expiry that changes "+tc.column, func(t *testing.T) {
			s := tc.store
			before := s.row(tc.base)
			queued := s.count("SELECT count(*) FROM reliable_submit_custody_disposal")
			_, err := s.c.base.sqliteStore().db.ExecContext(ctx, "UPDATE reliable_submit_claims SET "+expiry+", "+tc.column+"="+tc.value+
				" WHERE claim_rowid=?", s.row(tc.base)["claim_rowid"].(int64))
			if err == nil || !strings.Contains(err.Error(), "invalid operational expiry") {
				t.Fatalf("raw write: %v", err)
			}
			if !reflect.DeepEqual(before, s.row(tc.base)) || queued != s.count("SELECT count(*) FROM reliable_submit_custody_disposal") {
				t.Fatal("a refused write changed the store")
			}
		})
	}
	// Control: the same expiry without the extra column applies there.
	if _, err := other.c.base.sqliteStore().db.ExecContext(ctx, "UPDATE reliable_submit_claims SET "+expiry+" WHERE claim_rowid=?",
		other.row(fresh)["claim_rowid"].(int64)); err != nil || other.row(fresh)["retention_state"] != int64(3) {
		t.Fatalf("raw expiry of the established row: %v", err)
	}
	// Controls: with the domain withdrawn and both keys retired, the store
	// still takes a refusal record and an expiry, which send nothing.
	if err := f.c.WithdrawOperationalAdmission(ctx, f.token); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{f.keys.bindingID, f.keys.envelopeID} {
		if err := f.c.base.store.transitionReplayKeyState(ctx, id, replayKeyStateRetired); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, "UPDATE reliable_submit_claims SET "+refusal+" WHERE claim_rowid=?", rowid(marked)); err != nil ||
		f.row(marked)["phase_tag"] != int64(7) {
		t.Fatalf("raw refusal record on a withdrawn domain with retired keys: %v", err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE reliable_submit_claims SET "+expiry+" WHERE claim_rowid=?", rowid(staged)); err != nil ||
		f.row(staged)["retention_state"] != int64(3) || f.count("SELECT count(*) FROM reliable_submit_custody_disposal") != 2 {
		t.Fatalf("raw expiry on a withdrawn domain with retired keys: %v", err)
	}
	// A first-effect step is still refused there.
	if _, err := db.ExecContext(ctx, "UPDATE reliable_submit_claims SET "+step+`, dispatch_ref=randomblob(32),
dispatch_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=5 WHERE claim_rowid=?`, rowid(accepted)); err == nil {
		t.Fatal("a marker step on an accepted row in a withdrawn domain")
	}
	// A revoked key takes no refusal record: first the envelope key alone,
	// then the binding key, each on its own marked row of a third store.
	revoked := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	first, second := revoked.base, operationalTestClaim(t, revoked, 212)
	for _, base := range []durableClaimRecord{first, second} {
		if revoked.establish(base) != OperationalApplied {
			t.Fatal("establish")
		}
		revoked.driveOperational(base, 5, "")
	}
	for _, tc := range []struct {
		key, refusal string
		base         durableClaimRecord
	}{
		{revoked.keys.envelopeID, "operational envelope key unavailable", first},
		{revoked.keys.bindingID, "operational binding key unavailable", second},
	} {
		if err := revoked.c.base.store.transitionReplayKeyState(ctx, tc.key, replayKeyStateRevoked); err != nil {
			t.Fatal(err)
		}
		before := revoked.row(tc.base)
		_, err := revoked.c.base.sqliteStore().db.ExecContext(ctx, "UPDATE reliable_submit_claims SET "+refusal+" WHERE claim_rowid=?",
			before["claim_rowid"].(int64))
		if err == nil || !strings.Contains(err.Error(), tc.refusal) || !reflect.DeepEqual(before, revoked.row(tc.base)) {
			t.Fatalf("raw refusal record under a revoked key: %v", err)
		}
	}
}

func TestOperationalRetentionOperationalSQLShapeGuards(t *testing.T) {
	ctx := context.Background()
	validRun := []byte("esoh-" + strings.Repeat("b", 64))
	advance := func(fields string) string {
		return `UPDATE reliable_submit_claims SET revision=revision+1,
updated_at_unix_ns=updated_at_unix_ns+1, latest_operation_input_digest=randomblob(32), ` + fields + ` WHERE claim_rowid=?`
	}
	for _, tc := range []struct {
		name      string
		revision  int64
		statement string
		args      []any
		retire    string
	}{
		{"run reference length 70", 1, advance(`phase_tag=3, latest_operation_kind=2, run_ref=?, assigned_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), []any{[]byte("esoh-" + strings.Repeat("a", 65))}, ""},
		{"wrong run prefix", 1, advance(`phase_tag=3, latest_operation_kind=2, run_ref=?, assigned_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), []any{[]byte("esohX" + strings.Repeat("a", 64))}, ""},
		{"uppercase run hex", 1, advance(`phase_tag=3, latest_operation_kind=2, run_ref=?, assigned_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), []any{[]byte("esoh-" + strings.Repeat("A", 64))}, ""},
		{"zero run suffix", 1, advance(`phase_tag=3, latest_operation_kind=2, run_ref=?, assigned_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), []any{[]byte("esoh-" + strings.Repeat("0", 64))}, ""},
		{"zero mutation reference", 1, advance(`phase_tag=3, latest_operation_kind=2, run_ref=?, assigned_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=zeroblob(32)`), []any{validRun}, ""},
		{"repeated mutation reference", 1, advance(`phase_tag=3, latest_operation_kind=2, run_ref=?, assigned_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=last_mutation_ref`), []any{validRun}, ""},
		{"phase 6 without receipt", 5, advance(`phase_tag=6, latest_operation_kind=8, receipt_ref=NULL, provider_observation_kind=3, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), nil, ""},
		{"zero effect intent reference", 2, advance(`phase_tag=3, latest_operation_kind=3, effect_intent_ref=zeroblob(32), effect_intent_at_unix_ns=updated_at_unix_ns+1, staging_ref=NULL, last_mutation_ref=randomblob(32)`), nil, ""},
		{"zero staging reference", 3, advance(`phase_tag=3, latest_operation_kind=4, staging_ref=zeroblob(32), staging_at_unix_ns=updated_at_unix_ns+1, dispatch_ref=NULL, last_mutation_ref=randomblob(32)`), nil, ""},
		{"zero dispatch reference", 4, advance(`phase_tag=3, latest_operation_kind=5, dispatch_ref=zeroblob(32), dispatch_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), nil, ""},
		{"zero receipt reference", 5, advance(`phase_tag=6, latest_operation_kind=8, receipt_ref=zeroblob(32), provider_observation_kind=3, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), nil, ""},
		{"zero provider observation reference", 5, advance(`phase_tag=7, latest_operation_kind=9, receipt_ref=NULL, provider_observation_kind=4, provider_observation_ref=zeroblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), nil, ""},
		{"reconciliation kind on codec 5", 2, advance(`phase_tag=3, latest_operation_kind=3, effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=updated_at_unix_ns+1, staging_ref=NULL, reconciliation_kind=1, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), nil, ""},
		{"retired binding key write", 1, advance(`phase_tag=3, latest_operation_kind=2, run_ref=?, assigned_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), []any{validRun}, "binding"},
		{"retired envelope key write", 1, advance(`phase_tag=3, latest_operation_kind=2, run_ref=?, assigned_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), []any{validRun}, "envelope"},
		{"immutable run reference", 2, advance(`phase_tag=3, latest_operation_kind=3, effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=updated_at_unix_ns+1, staging_ref=NULL, run_ref=?, last_mutation_ref=randomblob(32)`), []any{[]byte("esoh-" + strings.Repeat("c", 64))}, ""},
		{"immutable effect intent reference", 3, advance(`phase_tag=3, latest_operation_kind=4, staging_ref=randomblob(32), staging_at_unix_ns=updated_at_unix_ns+1, dispatch_ref=NULL, effect_intent_ref=randomblob(32), last_mutation_ref=randomblob(32)`), nil, ""},
		{"immutable staging reference", 4, advance(`phase_tag=3, latest_operation_kind=5, dispatch_ref=randomblob(32), dispatch_at_unix_ns=updated_at_unix_ns+1, staging_ref=randomblob(32), last_mutation_ref=randomblob(32)`), nil, ""},
		{"claim rowid update", 1, advance(`claim_rowid=claim_rowid+1, phase_tag=3, latest_operation_kind=2, run_ref=?, assigned_at_unix_ns=updated_at_unix_ns+1, last_mutation_ref=randomblob(32)`), []any{validRun}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			if tc.revision > 1 {
				f.driveOperational(f.base, tc.revision, "")
			}
			if tc.retire != "" {
				id := f.keys.bindingID
				if tc.retire == "envelope" {
					id = f.keys.envelopeID
				}
				if err := f.c.base.store.transitionReplayKeyState(ctx, id, replayKeyStateRetired); err != nil {
					t.Fatal(err)
				}
			}
			args := append(append([]any(nil), tc.args...), f.row(f.base)["claim_rowid"].(int64))
			_, err := f.c.base.sqliteStore().db.ExecContext(ctx, tc.statement, args...)
			if err == nil {
				t.Fatal("invalid operational claim write accepted")
			}
			if strings.Contains(strings.ToLower(err.Error()), "syntax error") {
				t.Fatalf("statement syntax: %v", err)
			}
		})
	}
}

// Migration 7 carries codec-5 rows of every active revision from schema 6
// column for column, and the migrated store records a refusal and expires.
func TestOperationalMigration7CarriesSchema6Rows(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	bases := []durableClaimRecord{f.base, operationalTestClaim(t, f, 209), operationalTestClaim(t, f, 210), operationalTestClaim(t, f, 211)}
	for _, base := range bases {
		if f.establish(base) != OperationalApplied {
			t.Fatal("establish")
		}
	}
	f.driveOperational(bases[1], 3, "")
	f.driveOperational(bases[2], 5, "")
	f.driveOperational(bases[3], 5, "accept")
	projections := make([]OperationalProjection, len(bases))
	for i, base := range bases {
		if f.borrow(f.c, base, func(_ *OperationalAccess, p OperationalProjection) { projections[i] = p }) != OperationalCurrent {
			t.Fatal("borrow")
		}
	}
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	// Rebuild the same store at schema 6: the migrations up to 6, then every
	// row of every table that schema 6 has, copied with its rowid.
	source := f.path + ".schema7"
	for _, suffix := range []string{"", "-journal"} {
		if err := os.Rename(f.path+suffix, source+suffix); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	fixtureSchemaVersion(t, f.path, 6)
	db, err := sql.Open("sqlite", sqliteClaimStoreDSN(f.path, sqliteDefaultBusyTimeoutMS))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The copied tables' triggers refuse rows that did not arrive by their
	// writers; they are dropped for the copy and created again from their
	// exact text, which keeps the schema digest.
	copied := []string{"reliable_submit_key_registry", "reliable_submit_seal_use", "reliable_submit_operational_admission", "reliable_submit_claims"}
	var names, triggers []string
	rows, err := conn.QueryContext(ctx, `SELECT name, sql FROM sqlite_schema WHERE type='trigger' AND tbl_name IN (?,?,?,?) ORDER BY name`,
		copied[0], copied[1], copied[2], copied[3])
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name, text string
		if err := rows.Scan(&name, &text); err != nil {
			t.Fatal(err)
		}
		names, triggers = append(names, name), append(triggers, text)
	}
	if err := rows.Close(); err != nil || len(triggers) == 0 {
		t.Fatalf("schema-6 triggers: %d %v", len(triggers), err)
	}
	statements := []string{"ATTACH DATABASE '" + source + "' AS source"}
	for _, name := range names {
		statements = append(statements, "DROP TRIGGER "+name)
	}
	statements = append(statements, "DELETE FROM main.reliable_submit_claims",
		"INSERT INTO main.reliable_submit_key_registry SELECT * FROM source.reliable_submit_key_registry",
		"INSERT INTO main.reliable_submit_seal_use SELECT * FROM source.reliable_submit_seal_use",
		"INSERT INTO main.reliable_submit_operational_admission SELECT * FROM source.reliable_submit_operational_admission",
		"INSERT INTO main.reliable_submit_claims SELECT * FROM source.reliable_submit_claims")
	statements = append(statements, triggers...)
	statements = append(statements, "DETACH DATABASE source")
	for _, statement := range statements {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	var sourceRows int
	if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM reliable_submit_claims WHERE codec_version=5").Scan(&sourceRows); err != nil || sourceRows != 4 {
		t.Fatalf("copied rows: %d %v", sourceRows, err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := chmodSQLiteStoreFiles(f.path); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-journal"} {
		if err := os.Remove(source + suffix); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	before := replayLogicalWitness(t, f.path, 0)
	if before.version != 6 || before.digest != sqliteSchema6SHA256 || len(before.claims) != 4 {
		t.Fatalf("schema-6 fixture: version=%d digest=%s claims=%d", before.version, before.digest, len(before.claims))
	}
	admissionRow := func() string {
		t.Helper()
		raw, err := sql.Open("sqlite", sqliteClaimStoreDSN(f.path, sqliteDefaultBusyTimeoutMS))
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		values := make([]any, 9)
		ptrs := make([]any, len(values))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := raw.QueryRow(`SELECT singleton, installation, epoch, generation, admission_digest, state, updated_at_unix_ns,
trust_sequence, trust_digest FROM reliable_submit_operational_admission`).Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", values)
	}
	admissionBefore := admissionRow()
	migrating, err := OpenPrivateReplayCustody(ctx, f.root)
	if err != nil {
		t.Fatalf("migrating opener: %v", err)
	}
	if err := migrating.Close(); err != nil {
		t.Fatal(err)
	}
	after := replayLogicalWitness(t, f.path, 0)
	if after.version != 7 || after.digest != sqliteSchema7SHA256 || !reflect.DeepEqual(before.claims, after.claims) ||
		!reflect.DeepEqual(before.keys, after.keys) || !reflect.DeepEqual(before.grants, after.grants) ||
		len(after.ledger) != 7 || !reflect.DeepEqual(before.ledger, after.ledger[:6]) {
		t.Fatalf("migration 7: version=%d digest=%s", after.version, after.digest)
	}
	if got := admissionRow(); got != admissionBefore {
		t.Fatalf("admission row\n got %s\nwant %s", got, admissionBefore)
	}
	c, err := OpenProvisionedOperationalCustody(ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	f.c = c
	for i, base := range bases {
		if f.borrow(c, base, func(a *OperationalAccess, p OperationalProjection) {
			if !operationalProjectionEqual(p, projections[i]) {
				t.Fatalf("claim %d projection changed", i)
			}
			if i == 2 {
				status, refused := a.Apply(ctx, p, operationalTestMutation(t), operationalTestRefusal(t, a, p, 403), nil)
				if status != OperationalApplied || !refused.Refused() {
					t.Fatalf("refusal record after migration: %d", status)
				}
			}
		}) != OperationalCurrent {
			t.Fatalf("claim %d borrow after migration", i)
		}
	}
	if count, _, check := c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck()); count != 4 || check.Disposition() != OperationalApplied {
		t.Fatalf("expiry after migration: count=%d disposition=%d", count, check.Disposition())
	}
	entries, err := os.ReadDir(filepath.Join(f.root, "objects", "v1"))
	if err != nil || len(entries) != 4 {
		t.Fatalf("custody objects: %d %v", len(entries), err)
	}
}

// Below: expiry under store and custody failures: a refused call still reports what it
// skipped, a failed registry read refuses with retired keys too, keys the
// registry refuses are counted, and a claim whose custody object is missing or
// altered is skipped, never a stall. Adopted from the check 04 candidate tests
// of PR #112.

// expiryFailureSetup stores an accepted (0), a refused (1) and a marked (2)
// claim, written in the order given, as TestOperationalExpiryVerifiesTerminalEvidenceFirst does.
func expiryFailureSetup(t *testing.T, order ...int) (*operationalStoreFixture, []durableClaimRecord) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	bases := []durableClaimRecord{f.base, operationalTestClaim(t, f, 212), operationalTestClaim(t, f, 213)}
	for _, base := range bases {
		if f.establish(base) != OperationalApplied {
			t.Fatal("establish")
		}
	}
	if len(order) == 0 {
		order = []int{0, 1, 2}
	}
	for _, i := range order {
		f.driveOperational(bases[i], 5, []string{"accept", "refuse", ""}[i])
		time.Sleep(2 * time.Millisecond)
	}
	return f, bases
}

func expiryFailureSnapshot(f *operationalStoreFixture, bases []durableClaimRecord) []map[string]any {
	out := make([]map[string]any, len(bases))
	for i, base := range bases {
		out[i] = f.row(base)
	}
	return out
}

func expiryFailureUnchanged(t *testing.T, f *operationalStoreFixture, bases []durableClaimRecord, before []map[string]any) {
	t.Helper()
	for i, base := range bases {
		if !reflect.DeepEqual(f.row(base), before[i]) {
			t.Fatalf("claim %d changed", i)
		}
	}
	if n := f.count("SELECT count(*) FROM reliable_submit_custody_disposal"); n != 0 {
		t.Fatalf("%d custody files queued", n)
	}
}

// The forged oldest claim is skipped, then
// the registry read inside the next claim's check fails. The call refuses,
// changes nothing, and still reports the skipped claim.
func TestOperationalExpiryRegistryReadFailureAfterASkipReportsTheSkip(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	f, bases := expiryFailureSetup(t, 1, 0, 2)
	forged := f.row(bases[1])["claim_rowid"].(int64)
	forgeStoreClaimColumn(t, f.c.base.sqliteStore().db, forged, "provider_observation_ref")
	before := expiryFailureSnapshot(f, bases)
	reads := 0
	f.c.base.sqliteStore().a1ReadBeginAttempt = func(ctx context.Context, conn *sql.Conn) error {
		reads++
		if reads == 3 {
			return errors.New("injected registry read failure")
		}
		return beginRead(ctx, conn)
	}
	count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
	f.c.base.sqliteStore().a1ReadBeginAttempt = nil
	claims := skips.Claims()
	if reads < 3 || count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalUnavailable ||
		len(claims) != 1 || claims[0].Rowid() != forged || skips.Unverifiable() != 0 {
		t.Fatalf("registry read failure after a skip: reads=%d count=%d disposition=%d reason=%d claims=%+v unverifiable=%d",
			reads, count, check.Disposition(), check.Reason(), claims, skips.Unverifiable())
	}
	expiryFailureUnchanged(t, f, bases, before)
	count, skips, check = f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
	if count != 2 || check.Disposition() != OperationalApplied || len(skips.Claims()) != 1 || skips.Claims()[0].Rowid() != forged {
		t.Fatalf("next call: count=%d disposition=%d skips=%+v", count, check.Disposition(), skips.Claims())
	}
}

// The forged oldest claim is skipped, then reading the next row fails.
func TestOperationalExpiryRowReadFailureAfterASkipReportsTheSkip(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	f, bases := expiryFailureSetup(t, 1, 0, 2)
	forged := f.row(bases[1])["claim_rowid"].(int64)
	forgeStoreClaimColumn(t, f.c.base.sqliteStore().db, forged, "provider_observation_ref")
	before := expiryFailureSnapshot(f, bases)
	loads := 0
	f.c.base.sqliteStore().pooledReadTest = &sqlitePooledReadTestHooks{begin: func(ctx context.Context, conn *sql.Conn) error {
		loads++
		if loads == 2 {
			return errors.New("injected row read failure")
		}
		return beginRead(ctx, conn)
	}}
	count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
	f.c.base.sqliteStore().pooledReadTest = nil
	claims := skips.Claims()
	if loads < 2 || count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalUnavailable ||
		len(claims) != 1 || claims[0].Rowid() != forged {
		t.Fatalf("row read failure after a skip: loads=%d count=%d disposition=%d reason=%d claims=%+v", loads, count, check.Disposition(), check.Reason(), claims)
	}
	expiryFailureUnchanged(t, f, bases, before)
}

// Retired keys (still usable) and a failed first look. The second look
// must find them usable, so the call refuses instead of counting them.
func TestOperationalExpiryRetiredKeysAndAFailedFirstLookRefuse(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	for _, which := range []string{"Both", "Binding", "Envelope"} {
		t.Run(which, func(t *testing.T) {
			f, bases := expiryFailureSetup(t)
			ids := map[string][]string{"Both": {f.keys.bindingID, f.keys.envelopeID}, "Binding": {f.keys.bindingID}, "Envelope": {f.keys.envelopeID}}[which]
			for _, id := range ids {
				if err := f.c.base.store.transitionReplayKeyState(ctx, id, replayKeyStateRetired); err != nil {
					t.Fatal(err)
				}
			}
			before := expiryFailureSnapshot(f, bases)
			reads := 0
			f.c.base.sqliteStore().a1ReadBeginAttempt = func(ctx context.Context, conn *sql.Conn) error {
				reads++
				if reads == 1 {
					return errors.New("injected registry read failure")
				}
				return beginRead(ctx, conn)
			}
			count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
			f.c.base.sqliteStore().a1ReadBeginAttempt = nil
			if count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalUnavailable || skips.Total() != 0 {
				t.Fatalf("retired keys, failed first look: count=%d disposition=%d reason=%d claims=%d unverifiable=%d",
					count, check.Disposition(), check.Reason(), len(skips.Claims()), skips.Unverifiable())
			}
			expiryFailureUnchanged(t, f, bases, before)
			if count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck()); count != 3 || check.Disposition() != OperationalApplied || skips.Total() != 0 {
				t.Fatalf("next call: count=%d disposition=%d skips=%+v", count, check.Disposition(), skips)
			}
		})
	}
}

// A registered key given in the slot of the other purpose is a key the
// registry refuses: every claim is counted, not refused, and none expires.
func TestOperationalExpiryKeyInTheWrongPurposeSlotIsCounted(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	for _, slot := range []string{"EnvelopeKeyAsBinding", "BindingKeyAsEnvelope"} {
		t.Run(slot, func(t *testing.T) {
			f, bases := expiryFailureSetup(t)
			other := fixtureReplayKeys(t, 240)
			var keys PrivateReplayKeys
			var err error
			switch slot {
			case "EnvelopeKeyAsBinding":
				if _, err := f.c.base.sqliteStore().db.Exec("INSERT INTO reliable_submit_key_registry VALUES (?,?,?,1)", other.envelopeID, 2, other.envelopeFP[:]); err != nil {
					t.Fatal(err)
				}
				keys, err = NewPrivateReplayKeys(other.envelopeID, other.envelope[:], f.keys.envelopeID, f.keys.envelope[:])
			case "BindingKeyAsEnvelope":
				if _, err := f.c.base.sqliteStore().db.Exec("INSERT INTO reliable_submit_key_registry VALUES (?,?,?,1)", other.bindingID, 1, other.bindingFP[:]); err != nil {
					t.Fatal(err)
				}
				keys, err = NewPrivateReplayKeys(f.keys.bindingID, f.keys.binding[:], other.bindingID, other.binding[:])
			}
			if err != nil {
				t.Fatal(err)
			}
			count, skips, check := f.c.ExpireOperational(ctx, future, 8, keys, f.expiryCheck())
			if count != 0 || check.Disposition() != OperationalNoChange || len(skips.Claims()) != 0 || skips.Unverifiable() != 3 ||
				f.row(bases[2])["retention_state"] != int64(1) {
				t.Fatalf("%s: count=%d disposition=%d reason=%d claims=%d unverifiable=%d", slot, count, check.Disposition(), check.Reason(), len(skips.Claims()), skips.Unverifiable())
			}
		})
	}
}

// The first look reads the binding key, then
// fails before the envelope key. The call refuses and changes nothing.
func TestOperationalExpiryPartialRegistryReadRefuses(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	for _, at := range []int{1, 2} {
		t.Run([]string{"", "FirstLook", "InAClaimCheck"}[at], func(t *testing.T) {
			f, bases := expiryFailureSetup(t)
			before := expiryFailureSnapshot(f, bases)
			n := 0
			f.c.base.sqliteStore().a1ReadAfterFirstKey = func(*sql.Conn) error {
				n++
				if n == at {
					return errors.New("injected failure after the first key")
				}
				return nil
			}
			count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
			f.c.base.sqliteStore().a1ReadAfterFirstKey = nil
			if n < at || count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalUnavailable || skips.Total() != 0 {
				t.Fatalf("partial read at %d: n=%d count=%d disposition=%d reason=%d skips=%+v", at, n, count, check.Disposition(), check.Reason(), skips)
			}
			expiryFailureUnchanged(t, f, bases, before)
		})
	}
}

// The binding key is usable, the envelope key revoked, and the first look
// fails on its read. The second look reads the registry and refuses the keys,
// so every claim is counted (correct: the envelope key really is revoked).
func TestOperationalExpiryFailedFirstLookOverAReallyRevokedKeyCounts(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	f, bases := expiryFailureSetup(t)
	if err := f.c.base.store.transitionReplayKeyState(ctx, f.keys.envelopeID, replayKeyStateRevoked); err != nil {
		t.Fatal(err)
	}
	reads := 0
	f.c.base.sqliteStore().a1ReadBeginAttempt = func(ctx context.Context, conn *sql.Conn) error {
		reads++
		if reads == 1 {
			return errors.New("injected registry read failure")
		}
		return beginRead(ctx, conn)
	}
	count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
	f.c.base.sqliteStore().a1ReadBeginAttempt = nil
	if count != 0 || check.Disposition() != OperationalNoChange || skips.Unverifiable() != 3 || f.row(bases[2])["retention_state"] != int64(1) {
		t.Fatalf("count=%d disposition=%d reason=%d skips=%+v", count, check.Disposition(), check.Reason(), skips)
	}
}

// An accepted claim whose custody object is gone can never verify. It is
// skipped, and the claims behind it still expire (the O1 rule: never stall).
func TestOperationalExpiryMissingCustodyObjectIsSkippedNotAStall(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	f, bases := expiryFailureSetup(t, 0, 1, 2)
	rec, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: bases[0].claim})
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Unlinkat(f.c.base.parentFD, rec.replay.ref[11:], 0); err != nil {
		t.Fatal(err)
	}
	rowid := f.row(bases[0])["claim_rowid"].(int64)
	for call := 1; call <= 2; call++ {
		count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
		claims := skips.Claims()
		want := map[int]int{1: 2, 2: 0}[call]
		wantDisp := map[int]OperationalDisposition{1: OperationalApplied, 2: OperationalNoChange}[call]
		if count != want || check.Disposition() != wantDisp || len(claims) != 1 || claims[0].Rowid() != rowid {
			t.Fatalf("call %d: count=%d disposition=%d reason=%d claims=%+v", call, count, check.Disposition(), check.Reason(), claims)
		}
	}
}

// An accepted claim whose custody object was altered (one byte flipped,
// same file) fails authentication. It is skipped, and the claims behind it
// still expire.
func TestOperationalExpiryAlteredCustodyObjectIsSkippedNotAStall(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	f, bases := expiryFailureSetup(t, 0, 1, 2)
	rec, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: bases[0].claim})
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Openat(f.c.base.parentFD, rec.replay.ref[11:], unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1)
	off := int64(rec.replay.size / 2)
	if _, err := unix.Pread(fd, b, off); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0x01
	if _, err := unix.Pwrite(fd, b, off); err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	rowid := f.row(bases[0])["claim_rowid"].(int64)
	count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck())
	claims := skips.Claims()
	if count != 2 || check.Disposition() != OperationalApplied || len(claims) != 1 || claims[0].Rowid() != rowid {
		t.Fatalf("count=%d disposition=%d reason=%d claims=%+v", count, check.Disposition(), check.Reason(), claims)
	}
}

// A forged expiry of a marked, an accepted or a refused row, written while a
// borrow holds the row, projects no class to the stale write that finds it;
// ES's own expiry, the control, projects the class the row records. The
// staged row of TestOperationalForgedExpiryUnderABorrowProjectsNothing covers
// only one class (check 01 of PR #149, C01-F2: X checked for one class only
// survived it). Adopted from the checker's candidate test.
func TestOperationalForgedExpiryOfEveryClassUnderABorrowProjectsNothing(t *testing.T) {
	ctx := context.Background()
	for _, terminal := range []string{"", "accept", "refuse"} {
		for _, forged := range []bool{false, true} {
			name := map[string]string{"": "Marked", "accept": "Accepted", "refuse": "Refused"}[terminal] +
				map[bool]string{false: "ESsOwnExpiry", true: "ForgedExpiry"}[forged]
			t.Run(name, func(t *testing.T) {
				f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
				if f.establish(f.base) != OperationalApplied {
					t.Fatal("establish")
				}
				if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
					marked := operationalDriveTo(t, a, p, 5, f.token)
					// The stale write is bound while the row is still marked.
					late := operationalTestAcceptance(t, a, marked)
					want := OperationalExpiredUnknown
					switch terminal {
					case "accept":
						if status, _ := a.Apply(ctx, marked, operationalTestMutation(t), operationalTestAcceptance(t, a, marked), nil); status != OperationalApplied {
							t.Fatalf("accept: %d", status)
						}
						want = OperationalExpiredAccepted
					case "refuse":
						if status, _ := a.Apply(ctx, marked, operationalTestMutation(t), operationalTestRefusal(t, a, marked, 403), nil); status != OperationalApplied {
							t.Fatalf("refuse: %d", status)
						}
						want = OperationalExpiredNotAccepted
					}
					if forged {
						if _, err := f.c.base.sqliteStore().db.ExecContext(ctx, `UPDATE reliable_submit_claims SET revision=revision+1,
updated_at_unix_ns=updated_at_unix_ns+1, retention_state=3, unavailable_at_unix_ns=updated_at_unix_ns+1, unavailable_reason='retention',
last_mutation_ref=randomblob(32), latest_operation_kind=10, latest_operation_input_digest=randomblob(32) WHERE codec_version=5`); err != nil {
							t.Fatalf("forged expiry: %v", err)
						}
						want = OperationalNotExpired
					} else if count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck()); count != 1 ||
						check.Disposition() != OperationalApplied {
						t.Fatalf("expiry under a borrow: count=%d disposition=%d", count, check.Disposition())
					}
					// An acceptance bound from the marked projection finds the row
					// moved on: the write is stale and carries the row's projection.
					status, next := a.Apply(ctx, marked, operationalTestMutation(t), late, nil)
					if status != OperationalStale {
						t.Fatalf("a write after expiry: disposition=%d", status)
					}
					if next.ExpiredClass() != want || (next.Revision() == 0) != forged {
						t.Fatalf("stale projection of the expired row: class=%d revision=%d, want class %d", next.ExpiredClass(), next.Revision(), want)
					}
				}) != OperationalCurrent {
					t.Fatal("borrow")
				}
			})
		}
	}
}

// Expiry under a registered key pair whose binding or envelope key is not the
// claims' own expires nothing and counts the claims as unverifiable; it does
// not refuse the turn. The other key rows use keys the registry check already
// refuses, so neither half of the expiry's key clause was pinned (check 01 of
// PR #149, C01-F3). Adopted from the checker's candidate test.
func TestOperationalExpiryUnderAnotherRegisteredKeyCountsTheClaims(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	for _, which := range []string{"OtherRegisteredEnvelopeKey", "OtherRegisteredBindingKey"} {
		t.Run(which, func(t *testing.T) {
			f, bases := expiryFailureSetup(t)
			other := fixtureReplayKeys(t, 241)
			var keys PrivateReplayKeys
			var err error
			switch which {
			case "OtherRegisteredEnvelopeKey":
				if _, err := f.c.base.sqliteStore().db.Exec("INSERT INTO reliable_submit_key_registry VALUES (?,?,?,1)", other.envelopeID, 2, other.envelopeFP[:]); err != nil {
					t.Fatal(err)
				}
				keys, err = NewPrivateReplayKeys(f.keys.bindingID, f.keys.binding[:], other.envelopeID, other.envelope[:])
			case "OtherRegisteredBindingKey":
				if _, err := f.c.base.sqliteStore().db.Exec("INSERT INTO reliable_submit_key_registry VALUES (?,?,?,1)", other.bindingID, 1, other.bindingFP[:]); err != nil {
					t.Fatal(err)
				}
				keys, err = NewPrivateReplayKeys(other.bindingID, other.binding[:], f.keys.envelopeID, f.keys.envelope[:])
			}
			if err != nil {
				t.Fatal(err)
			}
			before := expiryFailureSnapshot(f, bases)
			count, skips, check := f.c.ExpireOperational(ctx, future, 8, keys, f.expiryCheck())
			if count != 0 || check.Disposition() != OperationalNoChange || len(skips.Claims()) != 0 || skips.Unverifiable() != 3 {
				t.Fatalf("%s: count=%d disposition=%d reason=%d claims=%d unverifiable=%d", which, count, check.Disposition(), check.Reason(), len(skips.Claims()), skips.Unverifiable())
			}
			expiryFailureUnchanged(t, f, bases, before)
			if count, skips, check := f.c.ExpireOperational(ctx, future, 8, f.keys, f.expiryCheck()); count != 3 ||
				check.Disposition() != OperationalApplied || skips.Total() != 0 {
				t.Fatalf("%s, then under the claims' keys: count=%d disposition=%d skips=%+v", which, count, check.Disposition(), skips)
			}
		})
	}
}
