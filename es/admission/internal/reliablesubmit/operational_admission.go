package reliablesubmit

import (
	"context"
	"errors"
	"math"
)

// OperationalAdmissionToken names the admission row a process presents at a
// first-effect cut: installation, epoch, admission generation and admission
// digest. The zero value means none. Only this package builds a nonzero
// token, and only from a row it has just read or written.
type OperationalAdmissionToken struct {
	privateReplayRedacted
	installation [32]byte
	epoch        uint64
	generation   uint64
	digest       [32]byte
}

// Valid reports whether the token names an admission row at all. It says
// nothing about whether that row is still the stored one.
func (t OperationalAdmissionToken) Valid() bool {
	return t.installation != [32]byte{} && t.epoch != 0 && t.generation != 0 && t.digest != [32]byte{}
}

// Names reports whether the token names exactly this installation, epoch and
// admission digest. The generation stays opaque to the caller.
func (t OperationalAdmissionToken) Names(installation [32]byte, epoch uint64, digest [32]byte) bool {
	return t.Valid() && t.installation == installation && t.epoch == epoch && t.digest == digest
}

func (t OperationalAdmissionToken) storable() bool {
	return t.Valid() && t.epoch <= math.MaxInt64 && t.generation <= math.MaxInt64
}

// MaxOperationalTrustSequence is the largest trust sequence the admission
// row holds: the largest sequence an EGS v2 trust model may carry.
const MaxOperationalTrustSequence int64 = 1<<53 - 1

// OperationalTrustFloor is the trust an admission row was written under: the
// sequence of the EGS v2 trust model and the SHA-256 of its sequenced trust
// bytes. The store refuses a later commission or advance under trust the
// floor does not allow. The zero value is the floor of a row that migration 6
// carried over; no write can store it.
type OperationalTrustFloor struct {
	Sequence int64
	Digest   [32]byte
}

// Valid reports whether the floor can be written: a sequence from 1 to
// MaxOperationalTrustSequence and a nonzero digest.
func (f OperationalTrustFloor) Valid() bool {
	return f.Sequence >= 1 && f.Sequence <= MaxOperationalTrustSequence && f.Digest != [32]byte{}
}

// covers reports whether trust under floor f may replace trust under the
// stored floor: a higher sequence, or the same sequence with the same digest,
// which is the same trust. Equal trust can come with other admission content,
// a changed verifier or policy entry, so an advance may keep the floor.
func (f OperationalTrustFloor) covers(stored OperationalTrustFloor) bool {
	return f.Sequence > stored.Sequence || (f.Sequence == stored.Sequence && f.Digest == stored.Digest)
}

const (
	operationalAdmissionEnabled   int64 = 1
	operationalAdmissionWithdrawn int64 = 2
)

var (
	errOperationalAdmissionRefused    = errors.New("operational handoff: admission refused")
	errOperationalAdmissionBelowFloor = errors.New("operational handoff: admission trust is older than the stored floor")
)

type operationalAdmissionRow struct {
	present   bool
	token     OperationalAdmissionToken
	floor     OperationalTrustFloor
	state     int64
	updatedAt int64
}

// enabled is the token a first-effect cut must present. An uncommissioned or
// withdrawn domain has none.
func (r operationalAdmissionRow) enabled() OperationalAdmissionToken {
	if !r.present || r.state != operationalAdmissionEnabled {
		return OperationalAdmissionToken{}
	}
	return r.token
}

// AdmissionHint reads the enabled admission token outside a writer turn, so a
// caller that has been fenced can refuse before it asks for one. It decides
// nothing: only the comparison inside a writer turn does.
func (a *OperationalAccess) AdmissionHint(ctx context.Context) (OperationalAdmissionToken, bool) {
	if a == nil || a.self != a || !a.life.live() || ctx.Err() != nil || a.issuer.qualify() != nil {
		return OperationalAdmissionToken{}, false
	}
	return a.issuer.base.store.operationalAdmissionHint(ctx)
}

// operationalAdmissionWrite owns the one writer transaction of commission,
// advance and withdrawal. The step decides from the row read under the writer
// lock and either writes once or reports that the wanted row already exists.
// An unknown COMMIT outcome is an error: the caller stays closed and calls
// again, which is safe because each operation is idempotent by content.
// It holds the custody lock in read mode, which is not reentrant: it must not
// be reached from a callback of a borrow on the same handle.
func (c *OperationalCustody) operationalAdmissionWrite(ctx context.Context,
	step func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error)) (operationalAdmissionRow, error) {
	if c == nil || c.self != c {
		return operationalAdmissionRow{}, errClaimStoreUnavailable
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.base == nil || ctx.Err() != nil || c.qualify() != nil {
		return operationalAdmissionRow{}, errClaimStoreUnavailable
	}
	return c.base.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
		qualify: c.qualify, step: step, commitAttempt: c.admissionCommit,
	})
}

// CommissionOperationalAdmission creates generation 1 on an empty domain, or
// adopts the stored generation when the enabled row already carries the same
// installation, epoch, digest and trust floor. Anything else is refused. It
// has no production caller.
func (c *OperationalCustody) CommissionOperationalAdmission(ctx context.Context, installation [32]byte, epoch uint64,
	digest [32]byte, floor OperationalTrustFloor) (OperationalAdmissionToken, error) {
	first := OperationalAdmissionToken{installation: installation, epoch: epoch, generation: 1, digest: digest}
	if !first.storable() || !floor.Valid() {
		return OperationalAdmissionToken{}, errOperationalAdmissionRefused
	}
	row, err := c.operationalAdmissionWrite(ctx, operationalAdmissionCommissionStep(ctx, installation, epoch, digest, floor, first))
	if err != nil {
		return OperationalAdmissionToken{}, err
	}
	return row.enabled(), nil
}

func operationalAdmissionCommissionStep(ctx context.Context, installation [32]byte, epoch uint64, digest [32]byte, floor OperationalTrustFloor,
	first OperationalAdmissionToken) func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error) {
	return func(writer operationalAdmissionWriter, row operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
		if row.present {
			if row.state != operationalAdmissionEnabled || row.token.installation != installation ||
				row.token.epoch != epoch || row.token.digest != digest || row.floor != floor {
				return operationalAdmissionRow{}, false, errOperationalAdmissionRefused
			}
			return row, false, nil
		}
		if err := writer.insertOperationalAdmission(ctx, installation, epoch, digest, floor, now); err != nil {
			return operationalAdmissionRow{}, false, err
		}
		return operationalAdmissionRow{present: true, token: first, floor: floor, state: operationalAdmissionEnabled, updatedAt: now}, true, nil
	}
}

// AdvanceOperationalAdmission replaces the domain's admission content. The
// row must be at the expected generation with a different digest, enabled or
// withdrawn, and the new trust floor must cover the stored one; the row
// becomes the next generation, enabled, under the new floor. A row already at
// the next generation with this digest and floor and enabled is success.
// Trust older than the stored floor is refused with its own error, and
// anything else is refused. It has no production caller.
func (c *OperationalCustody) AdvanceOperationalAdmission(ctx context.Context, installation [32]byte, epoch uint64,
	digest [32]byte, floor OperationalTrustFloor, expectedGeneration uint64) (OperationalAdmissionToken, error) {
	if expectedGeneration == 0 || expectedGeneration >= math.MaxInt64 || !floor.Valid() {
		return OperationalAdmissionToken{}, errOperationalAdmissionRefused
	}
	next := OperationalAdmissionToken{installation: installation, epoch: epoch, generation: expectedGeneration + 1, digest: digest}
	if !next.storable() {
		return OperationalAdmissionToken{}, errOperationalAdmissionRefused
	}
	row, err := c.operationalAdmissionWrite(ctx, operationalAdmissionAdvanceStep(ctx, installation, epoch, digest, floor, expectedGeneration, next))
	if err != nil {
		return OperationalAdmissionToken{}, err
	}
	return row.enabled(), nil
}

func operationalAdmissionAdvanceStep(ctx context.Context, installation [32]byte, epoch uint64, digest [32]byte,
	floor OperationalTrustFloor, expectedGeneration uint64, next OperationalAdmissionToken) func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error) {
	return func(writer operationalAdmissionWriter, row operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
		if !row.present || row.token.installation != installation || row.token.epoch != epoch {
			return operationalAdmissionRow{}, false, errOperationalAdmissionRefused
		}
		if row.token == next && row.floor == floor && row.state == operationalAdmissionEnabled {
			return row, false, nil
		}
		if row.token.generation != expectedGeneration || row.token.digest == digest {
			return operationalAdmissionRow{}, false, errOperationalAdmissionRefused
		}
		if !floor.covers(row.floor) {
			return operationalAdmissionRow{}, false, errOperationalAdmissionBelowFloor
		}
		if err := writer.advanceOperationalAdmission(ctx, next.generation, digest, floor, now, expectedGeneration); err != nil {
			return operationalAdmissionRow{}, false, err
		}
		return operationalAdmissionRow{present: true, token: next, floor: floor, state: operationalAdmissionEnabled, updatedAt: now}, true, nil
	}
}

// WithdrawOperationalAdmission disables first effects for the whole domain.
// The presented token must name the stored installation and epoch; its
// generation need not match, so a process that has been fenced can still stop
// the domain. An already withdrawn row is success. It has no production
// caller.
func (c *OperationalCustody) WithdrawOperationalAdmission(ctx context.Context, token OperationalAdmissionToken) error {
	if !token.Valid() {
		return errOperationalAdmissionRefused
	}
	_, err := c.operationalAdmissionWrite(ctx, operationalAdmissionWithdrawStep(ctx, token))
	return err
}

func operationalAdmissionWithdrawStep(ctx context.Context, token OperationalAdmissionToken) func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error) {
	return func(writer operationalAdmissionWriter, row operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
		if !row.present || row.token.installation != token.installation || row.token.epoch != token.epoch {
			return operationalAdmissionRow{}, false, errOperationalAdmissionRefused
		}
		if row.state == operationalAdmissionWithdrawn {
			return row, false, nil
		}
		if err := writer.withdrawOperationalAdmission(ctx, now); err != nil {
			return operationalAdmissionRow{}, false, err
		}
		row.state, row.updatedAt = operationalAdmissionWithdrawn, now
		return row, true, nil
	}
}

// ConfigureOperationalReleaseProofForProof installs a nil-default observer
// that runs after a directly acknowledged COMMIT and before the release
// re-read. It receives only the operation and returns nothing, so it can order
// a test's collaborators but cannot grant, refuse or change anything.
func (c *OperationalCustody) ConfigureOperationalReleaseProofForProof(observe func(OperationalOperation)) error {
	if c == nil || c.self != c {
		return errClaimStoreUnavailable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.base == nil {
		return errClaimStoreUnavailable
	}
	c.releaseProof = observe
	return nil
}
