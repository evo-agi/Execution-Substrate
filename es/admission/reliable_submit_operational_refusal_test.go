package admission

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"execution-substrate/es/admission/internal/reliablesubmit"
)

// operationalClaimState reads the columns the refusal record and expiry
// write on the fixture's one codec-5 claim.
type operationalClaimState struct {
	phase, revision, observation, latest, retention int64
}

func (f *operationalFixture) claimState() operationalClaimState {
	f.t.Helper()
	var s operationalClaimState
	if err := f.db.QueryRow(`SELECT phase_tag, revision, provider_observation_kind, latest_operation_kind, retention_state
FROM reliable_submit_claims WHERE codec_version=5`).Scan(&s.phase, &s.revision, &s.observation, &s.latest, &s.retention); err != nil {
		f.t.Fatal(err)
	}
	return s
}

// countExchanges counts the provider's POST and GET entries from now on.
func (f *operationalFixture) countExchanges() (posts, gets *atomic.Int32) {
	posts, gets = new(atomic.Int32), new(atomic.Int32)
	f.domain.provider.exchangeEntry = func(method string) {
		switch method {
		case http.MethodPost:
			posts.Add(1)
		case http.MethodGet:
			gets.Add(1)
		}
	}
	f.t.Cleanup(func() { f.domain.provider.exchangeEntry = nil })
	return posts, gets
}

// otherBody is the fixture request under the same key with another argv.
func (f *operationalFixture) otherBody() []byte {
	f.t.Helper()
	var request map[string]any
	if err := json.Unmarshal(f.raw, &request); err != nil {
		f.t.Fatal(err)
	}
	request["invocation"].(map[string]any)["argv"] = []any{"another"}
	raw, err := json.Marshal(request)
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

// Nomad's 401 or 403 to the one registration of a marker is recorded as the
// refusal record and answered as not accepted; every other answer keeps the
// marker's ambiguity. Nothing is ever sent again.
func TestOperationalHandoffNomadRegistrationRefusal(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		status  int
		refused bool
	}{
		{401, true}, {403, true}, {400, false}, {404, false}, {409, false}, {422, false}, {500, false}, {502, false}, {503, false},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			f := makeOperationalFixture(t, fmt.Sprintf("post-status-%d", tc.status))
			posts, gets := f.countExchanges()
			first := f.submit()
			state := f.claimState()
			if !tc.refused {
				if first.kind != operationalAmbiguous || first.reason != reliablesubmit.OperationalHTTPRefusal || first.run == "" ||
					first.operation != reliablesubmit.OperationalMark || state != (operationalClaimState{3, 5, 0, 5, 1}) || posts.Load() != 1 {
					t.Fatalf("HTTP %d: kind=%d reason=%d operation=%d state=%+v posts=%d", tc.status, first.kind, first.reason,
						first.operation, state, posts.Load())
				}
				again := f.submit()
				if again.kind != operationalAmbiguous || again.run != first.run || f.claimState() != state || posts.Load() != 1 {
					t.Fatalf("HTTP %d resend: kind=%d posts=%d", tc.status, again.kind, posts.Load())
				}
				return
			}
			if first.kind != operationalNotAccepted || first.reason != reliablesubmit.OperationalRegistrationRefused ||
				first.operation != reliablesubmit.OperationalRefuse || first.write != reliablesubmit.OperationalApplied ||
				first.run != "" || first.receipt.Valid() || posts.Load() != 1 || gets.Load() != 0 {
				t.Fatalf("HTTP %d: kind=%d reason=%d operation=%d write=%d posts=%d gets=%d", tc.status, first.kind, first.reason,
					first.operation, first.write, posts.Load(), gets.Load())
			}
			if state != (operationalClaimState{7, 6, 4, 9, 1}) {
				t.Fatalf("stored refusal record: %+v", state)
			}
			for name, resend := range map[string]func() operationalHandoffResult{
				"resend": f.submit,
				"recovery": func() operationalHandoffResult {
					return f.service.recoverOperational(ctx, f.domain, f.domain.caller, f.raw)
				},
				"another process": func() operationalHandoffResult {
					d := f.reopen()
					return f.service.handoffOperational(ctx, d, d.caller, f.raw)
				},
			} {
				got := resend()
				if got.kind != operationalNotAccepted || got.operation != 0 || got.run != "" || got.receipt.Valid() ||
					posts.Load() != 1 || gets.Load() != 0 || f.claimState() != state {
					t.Fatalf("%s: kind=%d operation=%d posts=%d gets=%d", name, got.kind, got.operation, posts.Load(), gets.Load())
				}
			}
			if posts, gets, _ := f.receiver.counts(); posts != 1 || gets != 0 {
				t.Fatalf("Nomad saw posts=%d gets=%d", posts, gets)
			}
		})
	}
}

// The refusal record's reference, computed here from its written preimage:
// HMAC-SHA-256 under the binding key over ESOHREF1, O, F(run), S, D, P, L, the
// SHA-256 of the exact body Nomad received, and the HTTP status as u16
// big-endian. The controls show that the vector tells apart the domain, the
// key, the field order and the byte order of the status.
func TestOperationalRefusalRecordIndependentVector(t *testing.T) {
	for _, status := range []int{401, 403} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			f := makeOperationalFixture(t, fmt.Sprintf("post-status-%d", status))
			var binding operationalDispatchBinding
			var prepared []byte
			f.domain.proof = &operationalHandoffProofHooks{beforeConsume: func(s *liveSender, _ *handoffOwner) {
				binding, prepared = s.binding, bytes.Clone(s.prepared)
			}}
			if out := f.submit(); out.kind != operationalNotAccepted || out.operation != reliablesubmit.OperationalRefuse {
				t.Fatalf("HTTP %d: kind=%d operation=%d", status, out.kind, out.operation)
			}
			var body []byte
			for _, request := range f.receiver.received() {
				if request.method == http.MethodPost && request.path == "/v1/jobs" {
					if body != nil {
						t.Fatal("more than one registration reached Nomad")
					}
					body = request.body
				}
			}
			digest := sha256.Sum256(body)
			if len(body) == 0 || !bytes.Equal(body, prepared) || digest != binding.request {
				t.Fatal("the request digest is not the SHA-256 of the body Nomad received")
			}
			mac := func(key byte, domain string, data []byte) [32]byte {
				h := hmac.New(sha256.New, bytes.Repeat([]byte{key}, 32))
				_, _ = h.Write([]byte(domain))
				_, _ = h.Write(data)
				var sum [32]byte
				copy(sum[:], h.Sum(nil))
				return sum
			}
			evidence := binary.BigEndian.AppendUint32(bytes.Clone(binding.original[:]), uint32(len(binding.run)))
			evidence = append(evidence, binding.run...)
			for _, value := range [][32]byte{binding.stamp, binding.marker, binding.project, binding.locator} {
				evidence = append(evidence, value[:]...)
			}
			preimage := binary.BigEndian.AppendUint16(append(bytes.Clone(evidence), digest[:]...), uint16(status))
			want := mac(181, "ESOHREF1", preimage)
			var got []byte
			if err := f.db.QueryRow(`SELECT provider_observation_ref FROM reliable_submit_claims
WHERE codec_version=5 AND phase_tag=7 AND provider_observation_kind=4`).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want[:]) {
				t.Fatalf("HTTP %d: stored refusal reference %x, independent vector %x", status, got, want)
			}
			for name, control := range map[string][32]byte{
				"receipt domain":       mac(181, "ESOHREC1", preimage),
				"envelope key":         mac(182, "ESOHREF1", preimage),
				"little-endian status": mac(181, "ESOHREF1", binary.LittleEndian.AppendUint16(append(bytes.Clone(evidence), digest[:]...), uint16(status))),
				"request digest first": mac(181, "ESOHREF1", binary.BigEndian.AppendUint16(append(digest[:], evidence...), uint16(status))),
				"other status":         mac(181, "ESOHREF1", binary.BigEndian.AppendUint16(append(bytes.Clone(evidence), digest[:]...), uint16(401+403-status))),
			} {
				if bytes.Equal(got, control[:]) {
					t.Fatalf("HTTP %d: the stored reference matches the %s control", status, name)
				}
			}
		})
	}
}

// A refusal record that does not commit leaves the marker ambiguous for good:
// ES never infers the refusal later from what it observes.
func TestOperationalHandoffRefusalRecordCommitFault(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprintf("ReplyLost-%t", lost), func(t *testing.T) {
			f := makeOperationalFixture(t, "post-status-403")
			var err error
			if lost {
				err = f.domain.custody.ConfigureOperationalCommitFaultForProof(reliablesubmit.OperationalRefuse, false, func() {})
			} else {
				err = f.domain.custody.ConfigureOperationalCommitFaultForProof(reliablesubmit.OperationalRefuse, true)
			}
			if err != nil {
				t.Fatal(err)
			}
			posts, gets := f.countExchanges()
			first := f.submit()
			if lost {
				if first.kind != operationalNotAccepted || first.write != reliablesubmit.OperationalOwnCommitConfirmed ||
					f.claimState() != (operationalClaimState{7, 6, 4, 9, 1}) {
					t.Fatalf("lost reply: kind=%d write=%d state=%+v", first.kind, first.write, f.claimState())
				}
				return
			}
			if first.kind != operationalAmbiguous || first.operation != reliablesubmit.OperationalRefuse ||
				first.write != reliablesubmit.OperationalDefinitelyNotApplied || first.run == "" ||
				f.claimState() != (operationalClaimState{3, 5, 0, 5, 1}) || posts.Load() != 1 || gets.Load() != 0 {
				t.Fatalf("rolled back refusal record: kind=%d operation=%d write=%d state=%+v", first.kind, first.operation, first.write, f.claimState())
			}
			again := f.submit()
			if again.kind != operationalAmbiguous || again.run != first.run || f.claimState().revision != 5 || posts.Load() != 1 || gets.Load() == 0 {
				t.Fatalf("resend after the lost record: kind=%d posts=%d gets=%d", again.kind, posts.Load(), gets.Load())
			}
		})
	}
}

// forgeOperationalClaimColumn rewrites one column of the fixture's codec-5
// claim past the store's guards: the claims' update triggers are dropped,
// the column is rewritten and the triggers are created again from their own
// text, in one transaction. It models a row corrupted or written outside ES.
func (f *operationalFixture) forgeOperationalClaimColumn(column string) {
	f.t.Helper()
	t := f.t
	tx, err := f.db.Begin()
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
	forged := bytes.Repeat([]byte{0x5a}, 32)
	if result, err := tx.Exec(`UPDATE reliable_submit_claims SET `+column+`=? WHERE codec_version=5`, forged); err != nil {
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

// A refusal record or a receipt that does not verify for the claim's stored
// original discloses nothing: every later delivery answers an integrity
// failure, sends nothing and reads nothing, and expiry, which verifies the
// evidence first, refuses to turn the claim into an accepted or rejected
// tombstone, so the claim keeps answering an integrity failure (audit 01 of
// PR #112, F1).
func TestOperationalHandoffEvidenceThatDoesNotVerifyDisclosesNothing(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, mode, column string
		answer             operationalResultKind
		state              operationalClaimState
	}{
		{"RefusalRecord", "post-status-403", "provider_observation_ref", operationalNotAccepted, operationalClaimState{7, 6, 4, 9, 1}},
		{"Receipt", "", "receipt_ref", operationalAccepted, operationalClaimState{6, 6, 3, 8, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makeOperationalFixture(t, tc.mode)
			if first := f.submit(); first.kind != tc.answer || f.claimState() != tc.state {
				t.Fatalf("control: the terminal answer: %s state=%+v", operationalResultText(first), f.claimState())
			}
			f.forgeOperationalClaimColumn(tc.column)
			state := f.claimState()
			posts, gets := f.countExchanges()
			deliveries := map[string]func() operationalHandoffResult{
				"resend": f.submit,
				"recovery": func() operationalHandoffResult {
					return f.service.recoverOperational(ctx, f.domain, f.domain.caller, f.raw)
				},
				"another process": func() operationalHandoffResult {
					d := f.reopen()
					return f.service.handoffOperational(ctx, d, d.caller, f.raw)
				},
			}
			discloseNothing := func(when string) {
				t.Helper()
				for name, resend := range deliveries {
					got := resend()
					if got.kind != operationalUnavailable || got.reason != reliablesubmit.OperationalIntegrity || got.run != "" ||
						got.receipt.Valid() || got.expired != reliablesubmit.OperationalNotExpired || got.operation != 0 ||
						posts.Load() != 0 || gets.Load() != 0 || f.claimState() != state {
						t.Fatalf("%s, %s: %s posts=%d gets=%d state=%+v", when, name, operationalResultText(got), posts.Load(), gets.Load(), f.claimState())
					}
				}
			}
			discloseNothing("before expiry")
			var rowid int64
			var run []byte
			if err := f.db.QueryRow(`SELECT claim_rowid, run_ref FROM reliable_submit_claims WHERE codec_version=5`).Scan(&rowid, &run); err != nil {
				t.Fatal(err)
			}
			logs := captureOperationalLog(t)
			// The claim is skipped on every call: never expired, nothing
			// queued, one log line for it and one for the count.
			for call := 1; call <= 2; call++ {
				logs.Reset()
				count, skips, check := f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8)
				skipped := skips.Claims()
				if count != 0 || check.Disposition() != reliablesubmit.OperationalNoChange || check.Reason() != reliablesubmit.OperationalReasonNone ||
					len(skipped) != 1 || skipped[0].Rowid() != rowid || skipped[0].Run() != string(run) || skips.Unverifiable() != 0 ||
					skips.Total() != 1 || f.claimState() != state || posts.Load() != 0 || gets.Load() != 0 {
					t.Fatalf("expiry %d of evidence that does not verify: count=%d disposition=%d reason=%d skipped=%d state=%+v",
						call, count, check.Disposition(), check.Reason(), len(skipped), f.claimState())
				}
				want := fmt.Sprintf("es reliable submit expiry skipped claim_rowid=%d run_id=%s: its record could not be verified; the claim stays active\n"+
					"es reliable submit expiry left 1 claims active that it cannot verify (0 under keys it cannot use)\n", rowid, run)
				if logs.String() != want {
					t.Fatalf("expiry %d logged %q, want %q", call, logs.String(), want)
				}
			}
			var queued int
			if err := f.db.QueryRow(`SELECT count(*) FROM reliable_submit_custody_disposal`).Scan(&queued); err != nil || queued != 0 {
				t.Fatalf("expiry queued a custody file: %d %v", queued, err)
			}
			discloseNothing("after the skipped expiry")
		})
	}
}

// A terminal claim whose binding key is revoked is counted, not checked: the
// domain expiry leaves it active, queues nothing and logs only the count line,
// naming it among the claims held under keys it cannot use.
func TestOperationalHandoffExpiryCountsEvidenceUnderARevokedKey(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, mode string
		answer     operationalResultKind
	}{
		{"RefusalRecord", "post-status-403", operationalNotAccepted},
		{"Receipt", "", operationalAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makeOperationalFixture(t, tc.mode)
			if first := f.submit(); first.kind != tc.answer {
				t.Fatalf("control: the terminal answer: %s", operationalResultText(first))
			}
			if _, err := f.db.Exec("UPDATE reliable_submit_key_registry SET state=3 WHERE purpose=1"); err != nil {
				t.Fatal(err)
			}
			state := f.claimState()
			posts, gets := f.countExchanges()
			logs := captureOperationalLog(t)
			for call := 1; call <= 2; call++ {
				logs.Reset()
				count, skips, check := f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8)
				if count != 0 || check.Disposition() != reliablesubmit.OperationalNoChange || check.Reason() != reliablesubmit.OperationalReasonNone ||
					len(skips.Claims()) != 0 || skips.Unverifiable() != 1 || skips.Total() != 1 ||
					f.claimState() != state || posts.Load() != 0 || gets.Load() != 0 {
					t.Fatalf("expiry %d under a revoked key: count=%d disposition=%d reason=%d skips=%+v state=%+v",
						call, count, check.Disposition(), check.Reason(), skips, f.claimState())
				}
				want := "es reliable submit expiry left 1 claims active that it cannot verify (1 under keys it cannot use)\n"
				if logs.String() != want {
					t.Fatalf("expiry %d logged %q, want %q", call, logs.String(), want)
				}
			}
			var queued int
			if err := f.db.QueryRow(`SELECT count(*) FROM reliable_submit_custody_disposal`).Scan(&queued); err != nil || queued != 0 {
				t.Fatalf("expiry queued a custody file: %d %v", queued, err)
			}
		})
	}
}

// A delivery that finds no claim, and then loses establishment to another
// process whose claim completes and expires before the winner is read,
// answers the winner's expired class.
func TestOperationalHandoffOccupiedByAnExpiredWinner(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	var winner operationalHandoffResult
	expired := 0
	f.domain.proof = &operationalHandoffProofHooks{beforeEstablish: func() {
		d := f.reopen()
		winner = f.service.handoffOperational(ctx, d, d.caller, f.raw)
		expired, _, _ = d.expireOperational(ctx, time.Now().Add(time.Hour), 8)
	}}
	got := f.submit()
	f.domain.proof = nil
	if winner.kind != operationalAccepted || expired != 1 {
		t.Fatalf("control: the other process: %s, expired %d", operationalResultText(winner), expired)
	}
	if got.kind != operationalExpired || got.expired != reliablesubmit.OperationalExpiredAccepted ||
		got.operation != reliablesubmit.OperationalEstablish || got.write != reliablesubmit.OperationalOccupied {
		t.Fatalf("the delivery that lost establishment: %s class=%d", operationalResultText(got), got.expired)
	}
}

// An expired claim answers the class its row records from the row alone, with
// no exchange, on every path; another body under its key is a conflict.
func TestOperationalHandoffExpiredClaimAnswersItsClass(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, mode string
		class      reliablesubmit.OperationalExpiredClass
		// The claim's phase and revision before it expires.
		phase, revision int64
	}{
		{"Accepted", "", reliablesubmit.OperationalExpiredAccepted, 6, 6},
		{"Refused", "post-status-403", reliablesubmit.OperationalExpiredNotAccepted, 7, 6},
		{"Unknown", "inconclusive", reliablesubmit.OperationalExpiredUnknown, 3, 5},
		// A claim stopped before its marker never sent its registration, but
		// holds no evidence of that which expiry could verify, so it
		// expires unknown (check 01 of PR #149).
		{"NeverSent", "", reliablesubmit.OperationalExpiredUnknown, 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makeOperationalFixture(t, tc.mode)
			if tc.name == "NeverSent" {
				stopped, stop := context.WithCancel(ctx)
				f.domain.proof = &operationalHandoffProofHooks{beforePrestage: stop}
				f.service.handoffOperational(stopped, f.domain, f.domain.caller, f.raw)
				f.domain.proof = nil
				if posts, _, _ := f.receiver.counts(); posts != 0 || f.claimState().revision != 3 {
					t.Fatalf("the stopped claim: posts=%d state=%+v", posts, f.claimState())
				}
			} else {
				f.submit()
			}
			if state := f.claimState(); state.phase != tc.phase || state.revision != tc.revision || state.retention != 1 {
				t.Fatalf("control: the claim before expiry: %+v", state)
			}
			count, _, check := f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8)
			if count != 1 || check.Disposition() != reliablesubmit.OperationalApplied || f.claimState().retention != 3 {
				t.Fatalf("expiry: count=%d disposition=%d", count, check.Disposition())
			}
			posts, gets := f.countExchanges()
			for name, resend := range map[string]func() operationalHandoffResult{
				"resend": f.submit,
				"recovery": func() operationalHandoffResult {
					return f.service.recoverOperational(ctx, f.domain, f.domain.caller, f.raw)
				},
				"another process": func() operationalHandoffResult {
					d := f.reopen()
					return f.service.handoffOperational(ctx, d, d.caller, f.raw)
				},
			} {
				got := resend()
				if got.kind != operationalExpired || got.expired != tc.class || got.run != "" || got.receipt.Valid() ||
					got.operation != 0 || posts.Load() != 0 || gets.Load() != 0 {
					t.Fatalf("%s: kind=%d class=%d operation=%d posts=%d gets=%d", name, got.kind, got.expired, got.operation, posts.Load(), gets.Load())
				}
			}
			other := f.service.handoffOperational(ctx, f.domain, f.domain.caller, f.otherBody())
			if other.kind != operationalConflict || other.reason != reliablesubmit.OperationalIntentConflict ||
				other.expired != reliablesubmit.OperationalNotExpired || posts.Load() != 0 || gets.Load() != 0 {
				t.Fatalf("another body under the expired key: kind=%d reason=%d", other.kind, other.reason)
			}
		})
	}
}

// borrowOperationalClaim borrows the fixture's claim as a delivery of its body
// does: the domain verifies the stored original, and fn gets the access, the
// projection and the job that original projects. It may run beside a
// delivery's own borrow, as a second delivery would.
func (f *operationalFixture) borrowOperationalClaim(ctx context.Context,
	fn func(*reliablesubmit.OperationalAccess, reliablesubmit.OperationalProjection, operationalJob)) (reliablesubmit.OperationalCheck, error) {
	caller, err := newSyntheticCallerFact(f.domain.caller.String())
	if err != nil {
		return reliablesubmit.OperationalCheck{}, err
	}
	delivery, err := parsePrivateReplayDelivery(f.raw, caller)
	if err != nil {
		return reliablesubmit.OperationalCheck{}, err
	}
	canonical, err := privateIncomingIntent(delivery)
	if err != nil {
		return reliablesubmit.OperationalCheck{}, err
	}
	var original verifiedOperationalOriginal
	var projected error
	check := f.domain.custody.WithOperationalOriginal(withDeliveryCaller(ctx, caller), delivery.refs.claimID, f.domain.keys.storage,
		canonical, reliablesubmit.OperationalRetainedRead,
		func(view *reliablesubmit.OperationalOriginalView) (reliablesubmit.OperationalOriginalMatch, error) {
			var match reliablesubmit.OperationalOriginalMatch
			var err error
			original, match, err = f.domain.verifyStoredOperationalOriginal(view)
			return match, err
		}, func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection) {
			job, ok := f.domain.operationalJobOf(original, p)
			if !ok {
				projected = fmt.Errorf("the stored original projects no job")
				return
			}
			fn(a, p, job)
		})
	return check, projected
}

// holdRegistration makes the fake Nomad hold the next registration until the
// returned release runs, and starts a delivery of the fixture body. It returns
// once the registration has reached Nomad, with the channel the delivery's
// answer arrives on.
func (f *operationalFixture) holdRegistration(ctx context.Context) (<-chan operationalHandoffResult, func()) {
	f.t.Helper()
	f.receiver.entered = make(chan struct{}, 1)
	f.receiver.release = make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(f.receiver.release) }) }
	f.t.Cleanup(release)
	done := make(chan operationalHandoffResult, 1)
	go func() { done <- f.service.handoffOperational(ctx, f.domain, f.domain.caller, f.raw) }()
	select {
	case <-f.receiver.entered:
	case out := <-done:
		f.t.Fatalf("the delivery ended before its registration reached Nomad: kind=%d reason=%d", out.kind, out.reason)
	case <-time.After(30 * time.Second):
		f.t.Fatal("the registration did not reach Nomad")
	}
	return done, release
}

func awaitOperationalDelivery(t *testing.T, done <-chan operationalHandoffResult) operationalHandoffResult {
	t.Helper()
	select {
	case out := <-done:
		return out
	case <-time.After(30 * time.Second):
		t.Fatal("the delivery did not answer")
		return operationalHandoffResult{}
	}
}

// The refusal record's write races other writers of the same claim. Each race
// ends in an answer read from the row the write found, never in a disclosure
// of an unverified record and never in a second registration.
func TestOperationalHandoffRefusalRaces(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	t.Run("ExpiryBeforeTheRefusalWrite", func(t *testing.T) {
		// Expiry lands while Nomad holds the registration, so the 403 arrives
		// for a claim that already expired as unknown. The refusal write finds
		// the expired row and answers its class.
		f := makeOperationalFixture(t, "post-status-403")
		posts, gets := f.countExchanges()
		done, release := f.holdRegistration(ctx)
		if count, _, check := f.domain.expireOperational(ctx, future, 8); count != 1 || check.Disposition() != reliablesubmit.OperationalApplied {
			t.Fatalf("expiry during the registration: count=%d disposition=%d reason=%d", count, check.Disposition(), check.Reason())
		}
		release()
		out := awaitOperationalDelivery(t, done)
		if out.kind != operationalExpired || out.expired != reliablesubmit.OperationalExpiredUnknown || out.reason != reliablesubmit.OperationalReasonNone ||
			out.run != "" || out.receipt.Valid() || out.operation != reliablesubmit.OperationalRefuse || out.write != reliablesubmit.OperationalStale {
			t.Fatalf("refusal after expiry: kind=%d class=%d reason=%d operation=%d write=%d", out.kind, out.expired, out.reason,
				out.operation, out.write)
		}
		if state := f.claimState(); state != (operationalClaimState{3, 6, 0, 10, 3}) {
			t.Fatalf("stored claim: %+v", state)
		}
		again := f.submit()
		if again.kind != operationalExpired || again.expired != reliablesubmit.OperationalExpiredUnknown || posts.Load() != 1 || gets.Load() != 0 {
			t.Fatalf("resend: kind=%d class=%d posts=%d gets=%d", again.kind, again.expired, posts.Load(), gets.Load())
		}
	})
	t.Run("AnotherRefusalRecordFirst", func(t *testing.T) {
		// Another delivery's refusal record for the same marker commits while
		// Nomad holds this delivery's registration. This delivery's write is
		// then stale; it reads the stored record, verifies it, and answers it.
		f := makeOperationalFixture(t, "post-status-403")
		var binding operationalDispatchBinding
		f.domain.proof = &operationalHandoffProofHooks{beforeConsume: func(s *liveSender, _ *handoffOwner) { binding = s.binding }}
		posts, gets := f.countExchanges()
		done, release := f.holdRegistration(ctx)
		var first operationalHandoffResult
		check, err := f.borrowOperationalClaim(ctx, func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, job operationalJob) {
			first = f.domain.recordOperationalRefusal(ctx, a, p, job, operationalAck{nomadRefusal: 403, request: binding.request})
		})
		if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || first.kind != operationalNotAccepted ||
			first.write != reliablesubmit.OperationalApplied {
			t.Fatalf("first refusal record: err=%v disposition=%d kind=%d write=%d", err, check.Disposition(), first.kind, first.write)
		}
		release()
		out := awaitOperationalDelivery(t, done)
		if out.kind != operationalNotAccepted || out.reason != reliablesubmit.OperationalRegistrationRefused || out.run != "" ||
			out.receipt.Valid() || out.operation != reliablesubmit.OperationalRefuse || out.write != reliablesubmit.OperationalStale {
			t.Fatalf("second refusal record: kind=%d reason=%d operation=%d write=%d", out.kind, out.reason, out.operation, out.write)
		}
		if state := f.claimState(); state != (operationalClaimState{7, 6, 4, 9, 1}) || posts.Load() != 1 || gets.Load() != 0 {
			t.Fatalf("stored claim: %+v posts=%d gets=%d", state, posts.Load(), gets.Load())
		}
	})
	t.Run("MarkerAfterExpiry", func(t *testing.T) {
		// A staged claim expires before its marker is written. The marker
		// write finds the expired row, nothing is sent, and the delivery
		// answers the class that row records: unknown, as for every row
		// without a receipt or a refusal record (check 01 of PR #149).
		f := makeOperationalFixture(t, "")
		posts, gets := f.countExchanges()
		expired, expiry := 0, reliablesubmit.OperationalCheck{}
		f.domain.proof = &operationalHandoffProofHooks{beforeMarker: func() {
			// Another goroutine, as running expiry would be: the delivery
			// holds its borrow meanwhile.
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				expired, _, expiry = f.domain.expireOperational(ctx, future, 8)
			}()
			<-finished
		}}
		out := f.submit()
		if expired != 1 || expiry.Disposition() != reliablesubmit.OperationalApplied {
			t.Fatalf("expiry before the marker: count=%d disposition=%d reason=%d", expired, expiry.Disposition(), expiry.Reason())
		}
		if out.kind != operationalExpired || out.expired != reliablesubmit.OperationalExpiredUnknown || out.run != "" ||
			out.operation != reliablesubmit.OperationalMark || out.write != reliablesubmit.OperationalStale || posts.Load() != 0 || gets.Load() != 0 {
			t.Fatalf("marker after expiry: kind=%d class=%d operation=%d write=%d posts=%d", out.kind, out.expired, out.operation, out.write, posts.Load())
		}
		var marker []byte
		if err := f.db.QueryRow(`SELECT dispatch_ref FROM reliable_submit_claims WHERE codec_version=5`).Scan(&marker); err != nil || marker != nil {
			t.Fatalf("expired claim holds a marker: %x %v", marker, err)
		}
		if state := f.claimState(); state != (operationalClaimState{3, 5, 0, 10, 3}) {
			t.Fatalf("stored claim: %+v", state)
		}
		f.domain.proof = nil
		if again := f.submit(); again.kind != operationalExpired || again.expired != reliablesubmit.OperationalExpiredUnknown || posts.Load() != 0 {
			t.Fatalf("resend: kind=%d class=%d posts=%d", again.kind, again.expired, posts.Load())
		}
		if posts, _, _ := f.receiver.counts(); posts != 0 {
			t.Fatalf("Nomad saw %d registrations", posts)
		}
	})
	t.Run("StaleWriteAgainstARefusedRow", func(t *testing.T) {
		// A write that finds a refused row reads it without verifying its
		// record, so it discloses nothing: no run, no receipt, no class.
		f := makeOperationalFixture(t, "post-status-403")
		if out := f.submit(); out.kind != operationalNotAccepted {
			t.Fatalf("refusal: kind=%d", out.kind)
		}
		var refused reliablesubmit.OperationalProjection
		if check, err := f.borrowOperationalClaim(ctx, func(_ *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, _ operationalJob) {
			refused = p
		}); err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || !refused.Refused() {
			t.Fatalf("borrow of the refused claim: err=%v disposition=%d", err, check.Disposition())
		}
		if out := operationalReadProjection(refused); out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalIntegrity ||
			out.run != "" || out.receipt.Valid() || out.expired != reliablesubmit.OperationalNotExpired {
			t.Fatalf("read projection of a refused row: kind=%d reason=%d run=%q", out.kind, out.reason, out.run)
		}
		for _, op := range []reliablesubmit.OperationalOperation{reliablesubmit.OperationalAssign, reliablesubmit.OperationalIntent,
			reliablesubmit.OperationalStamp, reliablesubmit.OperationalMark, reliablesubmit.OperationalAccept, reliablesubmit.OperationalRefuse} {
			out := stoppedOperational(ctx, op, reliablesubmit.OperationalStale, refused)
			if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalStaleReason || out.run != "" || out.receipt.Valid() ||
				out.operation != op || out.write != reliablesubmit.OperationalStale {
				t.Fatalf("stale %d against a refused row: kind=%d reason=%d run=%q", op, out.kind, out.reason, out.run)
			}
		}
	})
}

// captureOperationalLog sends the standard logger to a buffer, without flags
// or prefix, until the test ends.
func captureOperationalLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var captured bytes.Buffer
	previousWriter, previousFlags, previousPrefix := log.Writer(), log.Flags(), log.Prefix()
	log.SetOutput(&captured)
	log.SetFlags(0)
	log.SetPrefix("")
	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
		log.SetPrefix(previousPrefix)
	})
	return &captured
}

// reopenAs opens the fixture's custody again under a domain bound to caller.
func (f *operationalFixture) reopenAs(caller spiffeid.ID) (*operationalDomain, error) {
	f.t.Helper()
	c, err := reliablesubmit.OpenProvisionedOperationalCustody(context.Background(), f.root)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = c.Close() })
	d, err := newOperationalDomain(c, f.domain.provider, f.domain.keys, caller)
	if err == nil {
		f.t.Cleanup(func() { _ = d.close() })
	}
	return d, err
}

// A terminal claim that one caller delivered is never expired by a domain
// bound to another caller: expiry projects the job with the domain's caller
// as run submitter, so the claim's receipt or refusal record does not verify
// and the claim stays active, counted as skipped. The claim's own caller's
// domain expires it (check 01 of PR #140, Sonnet S140-2).
func TestOperationalHandoffExpiryLeavesAnotherCallersClaimActive(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, mode string
		answer     operationalResultKind
	}{
		{"RefusalRecord", "post-status-403", operationalNotAccepted},
		{"Receipt", "", operationalAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makeOperationalFixture(t, tc.mode)
			if first := f.submit(); first.kind != tc.answer {
				t.Fatalf("control: the terminal answer: %s", operationalResultText(first))
			}
			state := f.claimState()
			other := "spiffe://execution.internal/operator/other"
			d, err := f.reopenAs(spiffeid.RequireFromString(other))
			if err != nil {
				t.Fatalf("a domain bound to %s: %v", other, err)
			}
			count, skips, check := d.expireOperational(ctx, time.Now().Add(time.Hour), 8)
			if count != 0 || skips.Total() != 1 || len(skips.Claims()) != 1 || skips.Unverifiable() != 0 ||
				check.Disposition() != reliablesubmit.OperationalNoChange || f.claimState() != state {
				t.Fatalf("a domain bound to %s: count=%d skips=%d disposition=%d state=%+v, want the claim left active and counted as skipped",
					other, count, skips.Total(), check.Disposition(), f.claimState())
			}
			own := f.reopen()
			if count, skips, _ := own.expireOperational(ctx, time.Now().Add(time.Hour), 8); count != 1 || skips.Total() != 0 {
				t.Fatalf("control: the claim's own caller's domain: count=%d skips=%d", count, skips.Total())
			}
		})
	}
}

// A domain is not built for a caller that callerauth would not accept, so it
// has no grant caller: one of another trust domain, the trust domain's own ID
// with no path, or a workload identity in any letter case (check 01 of PR
// #140, Sonnet S140-3). It gets errOperationalDomainCaller, an error of its
// own that names the caller and the kind of identity it needs, and not
// errPrivateReplayUnavailable. A domain is built for every caller class
// callerauth accepts and the docs name: the fixture's own operator caller, a
// user caller and a service caller (Control Plane's ID), and for a first
// segment "workloads", which callerauth accepts on purpose as a different
// word from "workload" (checks 02 and 03 of PR #140, C02-N1, C03-N1).
func TestOperationalDomainRefusesACallerWithoutAGrantCaller(t *testing.T) {
	f := makeOperationalFixture(t, "")
	for _, caller := range []string{
		"spiffe://synthetic.test/ns/other",
		"spiffe://execution.internal",
		"spiffe://execution.internal/workload/other",
		"spiffe://execution.internal/Workload/other",
	} {
		d, err := f.reopenAs(spiffeid.RequireFromString(caller))
		if d != nil {
			_ = d.close()
		}
		if err == nil {
			t.Fatalf("a domain bound to %s was built", caller)
		}
		t.Logf("a domain bound to %s refused: %v", caller, err)
		if !errors.Is(err, errOperationalDomainCaller) || errors.Is(err, errPrivateReplayUnavailable) || d != nil {
			t.Fatalf("a domain bound to %s: domain=%v err=%v, want %v", caller, d, err, errOperationalDomainCaller)
		}
	}
	for _, caller := range []spiffeid.ID{
		f.domain.caller,
		spiffeid.RequireFromString("spiffe://execution.internal/user/alice"),
		spiffeid.RequireFromString("spiffe://execution.internal/workloads/other"),
		spiffeid.RequireFromString("spiffe://execution.internal/service/release-bot"),
	} {
		if _, err := f.reopenAs(caller); err != nil {
			t.Fatalf("control: a domain bound to %s: %v", caller, err)
		}
	}
}
