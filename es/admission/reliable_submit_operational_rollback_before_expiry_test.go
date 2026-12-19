package admission

// Check 01 of PR #149 (C01-F1, Medium): a writer of ES's reliable-submit
// database who holds no key can roll a live claim back to its staged shape
// (revision 4, no dispatch marker) before it expires, with the store's UPDATE
// triggers dropped and recreated from their stored text in the same
// transaction. ES's own expiry then seals that shape with a valid X. Before
// the repair a row without a marker expired as "rejected", so a job Nomad
// holds, or one whose caller already holds a receipt, answered "expired,
// rejected" for good. Now only a receipt or a refusal record that expiry
// verified under the row's keys gives a definite class, and every such row
// expires "unknown". The rollbacks are the checker's probes
// (zz_check01_probe_test.go, A1), turned round, plus a replay of the very
// staged row ES wrote, which a keyed operation descriptor would not stop
// either.

import (
	"context"
	"strings"
	"testing"
	"time"

	"execution-substrate/es/admission/internal/reliablesubmit"
)

// rewriteClaimWithTriggersRecreated drops every UPDATE trigger of the claims
// table, runs stmt, and recreates the triggers from their stored text, in one
// transaction, as a writer of the file who holds no key can.
func rewriteClaimWithTriggersRecreated(t *testing.T, f *operationalFixture, stmt string, args ...any) {
	t.Helper()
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
		t.Fatalf("control: update triggers %d %v", len(triggers), err)
	}
	for _, trigger := range triggers {
		if _, err := tx.Exec(`DROP TRIGGER ` + trigger[0]); err != nil {
			t.Fatal(err)
		}
	}
	result, err := tx.Exec(stmt, args...)
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("rewrite: rows %d %v", n, err)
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

// claimRow is every column of the fixture's codec-5 claim row, in order.
type claimRow struct {
	columns []string
	values  []any
}

func (f *operationalFixture) claimRow(t *testing.T) claimRow {
	t.Helper()
	rows, err := f.db.Query(`SELECT * FROM reliable_submit_claims WHERE codec_version=5`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	if !rows.Next() {
		t.Fatal("no codec-5 claim row")
	}
	values := make([]any, len(columns))
	pointers := make([]any, len(columns))
	for i := range values {
		pointers[i] = &values[i]
	}
	if err := rows.Scan(pointers...); err != nil {
		t.Fatal(err)
	}
	if rows.Next() {
		t.Fatal("more than one codec-5 claim row")
	}
	return claimRow{columns: columns, values: values}
}

func (r claimRow) value(t *testing.T, column string) any {
	t.Helper()
	for i, name := range r.columns {
		if name == column {
			return r.values[i]
		}
	}
	t.Fatalf("no column %s", column)
	return nil
}

// writeBack writes every column of r over the claim row, triggers dropped
// and recreated.
func (r claimRow) writeBack(t *testing.T, f *operationalFixture) {
	t.Helper()
	set := make([]string, len(r.columns))
	for i, name := range r.columns {
		set[i] = name + "=?"
	}
	rewriteClaimWithTriggersRecreated(t, f, `UPDATE reliable_submit_claims SET `+strings.Join(set, ", ")+` WHERE codec_version=5`, r.values...)
}

func TestOperationalRowRolledBackBeforeExpiryExpiresUnknown(t *testing.T) {
	ctx := context.Background()
	for _, claim := range []struct {
		name, mode string
		first      operationalResultKind
		// The claim's state after its first delivery.
		state operationalClaimState
	}{
		// The registration reached Nomad, which holds the job, but its answer
		// was lost: the claim is marked and ambiguous.
		{"MarkedWithARegisteredJob", "lost-post-before-observation", operationalAmbiguous, operationalClaimState{3, 5, 0, 5, 1}},
		// Nomad accepted the registration and the caller holds a receipt.
		{"Accepted", "", operationalAccepted, operationalClaimState{6, 6, 3, 8, 1}},
	} {
		for _, rollback := range []string{"ReplayOfTheStagedRowESWrote", "StagedShapeWithARecomputedDescriptor"} {
			t.Run(claim.name+"/"+rollback, func(t *testing.T) {
				f := makeOperationalFixture(t, claim.mode)
				var staged claimRow
				f.domain.proof = &operationalHandoffProofHooks{beforeMarker: func() { staged = f.claimRow(t) }}
				first := f.submit()
				f.domain.proof = nil
				if first.kind != claim.first || f.claimState() != claim.state || !f.receiver.holdsJob() ||
					staged.value(t, "revision") != int64(4) || staged.value(t, "dispatch_ref") != nil {
					t.Fatalf("control: %s state=%+v job=%t staged revision=%v", operationalResultText(first), f.claimState(), f.receiver.holdsJob(), staged.value(t, "revision"))
				}
				triggers := storeTriggers(t, f)
				switch rollback {
				case "ReplayOfTheStagedRowESWrote":
					staged.writeBack(t, f)
				case "StagedShapeWithARecomputedDescriptor":
					staging := staged.value(t, "staging_ref").([]byte)
					rewriteClaimWithTriggersRecreated(t, f, `UPDATE reliable_submit_claims SET revision=4, phase_tag=3, receipt_ref=NULL,
provider_observation_kind=0, provider_observation_ref=NULL, provider_observation_at_unix_ns=NULL, dispatch_ref=NULL, dispatch_at_unix_ns=NULL,
updated_at_unix_ns=staging_at_unix_ns, last_mutation_ref=?, latest_operation_kind=4, latest_operation_input_digest=? WHERE codec_version=5`,
						forgedRandom32(t), keylessOperationDigest(4, 3, [2]any{uint16(4), staging}))
				}
				if storeTriggers(t, f) != triggers {
					t.Fatal("the triggers differ after the rollback")
				}
				if state := f.claimState(); state != (operationalClaimState{3, 4, 0, 4, 1}) {
					t.Fatalf("the rolled-back row: %+v", state)
				}
				// Another process opens the store: its schema check passes.
				_ = f.reopen()
				count, _, check := f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8)
				if count != 1 || check.Disposition() != reliablesubmit.OperationalApplied || f.claimState().retention != 3 {
					t.Fatalf("ES's own expiry of the rolled-back row: count=%d disposition=%d reason=%d", count, check.Disposition(), check.Reason())
				}
				f.receiver.setMode("")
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
					if got.kind != operationalExpired || got.expired != reliablesubmit.OperationalExpiredUnknown || got.run != "" || got.receipt.Valid() {
						t.Fatalf("%s: %s class=%d, want expired, unknown", name, operationalResultText(got), got.expired)
					}
				}
				if posts.Load() != 0 || gets.Load() != 0 || !f.receiver.holdsJob() {
					t.Fatalf("posts=%d gets=%d; Nomad holds the job: %t", posts.Load(), gets.Load(), f.receiver.holdsJob())
				}
			})
		}
	}
}
