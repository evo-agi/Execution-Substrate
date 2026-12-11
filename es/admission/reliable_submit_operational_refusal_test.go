package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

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

// A refusal record that does not verify for the request this marker sends
// discloses nothing: every later delivery answers an integrity failure, sends
// nothing and reads nothing. The record is replaced with raw SQL, with the
// claims' update triggers dropped and created again from their own text.
func TestOperationalHandoffRefusalRecordThatDoesNotVerifyDisclosesNothing(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "post-status-403")
	if first := f.submit(); first.kind != operationalNotAccepted || f.claimState() != (operationalClaimState{7, 6, 4, 9, 1}) {
		t.Fatalf("control: the refusal record: %s state=%+v", operationalResultText(first), f.claimState())
	}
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
	if result, err := tx.Exec(`UPDATE reliable_submit_claims SET provider_observation_ref=? WHERE codec_version=5`, forged); err != nil {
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
	state := f.claimState()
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
		if got.kind != operationalUnavailable || got.reason != reliablesubmit.OperationalIntegrity || got.run != "" ||
			got.receipt.Valid() || got.operation != 0 || posts.Load() != 0 || gets.Load() != 0 || f.claimState() != state {
			t.Fatalf("%s: %s posts=%d gets=%d", name, operationalResultText(got), posts.Load(), gets.Load())
		}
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
		expired, _ = d.custody.ExpireOperational(ctx, time.Now().Add(time.Hour), 8)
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
		{"NeverSent", "", reliablesubmit.OperationalExpiredNotAccepted, 3, 3},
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
			count, check := f.domain.custody.ExpireOperational(ctx, time.Now().Add(time.Hour), 8)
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
