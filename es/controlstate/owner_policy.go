package controlstate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"

	"execution-substrate/es/ownerpolicy"
)

// The owner's policy (.docs/execution_lifecycle/contracts.md, section 5D)
// lives in the installation database, one row for each revision, as the exact
// bytes the owner signed and their signatures. The database keeps the
// revisions in order. Package ownerpolicy judges each one, before it is added
// and again each time ES starts.

// OwnerPolicyRevision is one stored revision of the owner's policy.
type OwnerPolicyRevision struct {
	Revision int64
	// Document is what the owner signed.
	Document []byte
	// Signatures is ownerpolicy.EncodeSignatures of the signatures.
	Signatures []byte
}

// OwnerPolicies is the port to the revisions of the owner's policy. They are
// only ever added, each after the newest one.
type OwnerPolicies interface {
	// AddOwnerPolicy stores the revision after the newest one and raises the
	// floor FloorOwnerPolicy to it, with digest, in one transaction. It leaves
	// a higher floor as it is, which is what a restore leaves to be reached
	// again. The first revision brings a database of an older format to the
	// current one in the same transaction, and an older ES then refuses it.
	// The caller has checked the revision's signatures.
	// ErrCommitUnknown says that the revision may be stored all the same, and
	// ErrStoredUnconfirmed that it was stored, and that what is at the path of
	// the database may lack it.
	AddOwnerPolicy(ctx context.Context, next OwnerPolicyRevision, digest [32]byte) error
	// OwnerPolicyRevisions calls visit for each revision, oldest first.
	OwnerPolicyRevisions(ctx context.Context, visit func(OwnerPolicyRevision) error) error
}

// OwnerPolicyChain checks every stored revision again, each signature
// included, and returns the chain they make. A file that was edited outside
// ES is found here, whatever the database's own rules say.
func OwnerPolicyChain(ctx context.Context, database Database) (*ownerpolicy.Chain, error) {
	installation, err := database.Installation(ctx)
	if err != nil {
		return nil, err
	}
	chain := ownerpolicy.NewChain(installation.ID)
	if err := database.OwnerPolicyRevisions(ctx, func(stored OwnerPolicyRevision) error {
		signatures, err := ownerpolicy.DecodeSignatures(stored.Signatures)
		if err == nil {
			err = chain.Add(stored.Document, signatures)
		}
		if err != nil {
			return fmt.Errorf("%w: revision %d of the owner policy: %w", ErrCorrupt, stored.Revision, err)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return chain, nil
}

// OwnerPolicyToStart returns the policy that ES starts under: the newest
// revision of chain, with the rules that this ES takes. The error says why ES
// does not start under it. floor is the floor FloorOwnerPolicy, and stateDir
// the folder of the database, for the error. A start of ES and `es policy show`
// both ask here, so they judge a policy alike. A start then also writes the floor
// again, which show does not.
func OwnerPolicyToStart(chain *ownerpolicy.Chain, floor Floor, stateDir string) (ownerpolicy.Policy, error) {
	newest, document, ok := chain.Current()
	if !ok {
		return ownerpolicy.Policy{}, fmt.Errorf("state.dir %s has no owner policy, and ES runs nothing that the owner's rules do not permit: install revision 1 with es policy install (.docs/system_overview/configuration.md, \"The owner policy\")", stateDir)
	}
	if newest.Revision < floor.Value {
		return ownerpolicy.Policy{}, fmt.Errorf("the newest owner policy in state.dir %s is revision %d, and this installation has had revision %d: install the revisions after %d again with es policy install", stateDir, newest.Revision, floor.Value, newest.Revision)
	}
	policy, err := ownerpolicy.Load(document)
	if err != nil {
		return ownerpolicy.Policy{}, fmt.Errorf("the owner policy in state.dir %s: %w: install a revision that this ES takes with es policy install", stateDir, err)
	}
	if newest.Revision > floor.Value || floor.Digest != policy.Digest {
		return ownerpolicy.Policy{}, fmt.Errorf("%w: the owner policy in state.dir %s is revision %d with the digest %s, and its floor names revision %d with the digest %s",
			ErrCorrupt, stateDir, newest.Revision, DigestText(policy.Digest), floor.Value, DigestText(floor.Digest))
	}
	return policy, nil
}

const (
	addOwnerPolicySQL    = `INSERT INTO es_owner_policy (revision, document, signatures) VALUES (?, ?, ?)`
	listOwnerPolicySQL   = `SELECT revision, document, signatures FROM es_owner_policy ORDER BY revision`
	newestOwnerPolicySQL = listOwnerPolicySQL + ` DESC LIMIT 1`
	raiseOwnerPolicySQL  = `UPDATE es_floor SET value = ?, digest = ?, revision = revision + 1,
    epoch = (SELECT epoch FROM es_installation) WHERE name = 'owner_policy_revision' AND value < ?`
	ownerPolicyDocumentSQL = `SELECT document FROM es_owner_policy WHERE revision = ?`
)

func (s *sqliteStore) AddOwnerPolicy(ctx context.Context, next OwnerPolicyRevision, digest [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	_, err := s.commandWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := raiseFormat(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, addOwnerPolicySQL, next.Revision, next.Document, next.Signatures); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, raiseOwnerPolicySQL, next.Revision, digest[:], next.Revision)
		return err
	})
	return err
}

// loadNewestOwnerPolicy returns the number of the newest revision and a digest of
// its document and signatures, and zeros when there is none.
func loadNewestOwnerPolicy(ctx context.Context, q queryer) (int64, [32]byte, error) {
	if format, err := loadFormat(ctx, q); err != nil || format < ownerPolicyFormat {
		return 0, [32]byte{}, err
	}
	var stored OwnerPolicyRevision
	switch err := q.QueryRowContext(ctx, newestOwnerPolicySQL).Scan(&stored.Revision, &stored.Document, &stored.Signatures); {
	case errors.Is(err, sql.ErrNoRows):
		return 0, [32]byte{}, nil
	case err != nil:
		return 0, [32]byte{}, mapError(err)
	}
	document, signatures := sha256.Sum256(stored.Document), sha256.Sum256(stored.Signatures)
	return stored.Revision, sha256.Sum256(append(document[:], signatures[:]...)), nil
}

func (s *sqliteStore) OwnerPolicyRevisions(ctx context.Context, visit func(OwnerPolicyRevision) error) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if format, err := loadFormat(ctx, s.conn); err != nil || format < ownerPolicyFormat {
		return err
	}
	rows, err := s.conn.QueryContext(ctx, listOwnerPolicySQL)
	if err != nil {
		return mapError(err)
	}
	defer func() {
		if closeErr := rows.Close(); err == nil {
			err = mapError(closeErr)
		}
	}()
	for expected := int64(1); rows.Next(); expected++ {
		var stored OwnerPolicyRevision
		if err := rows.Scan(&stored.Revision, &stored.Document, &stored.Signatures); err != nil {
			return mapError(err)
		}
		if stored.Revision != expected {
			return fmt.Errorf("%w: revision %d of the owner policy is missing", ErrCorrupt, expected)
		}
		if err := visit(stored); err != nil {
			return err
		}
	}
	return mapError(rows.Err())
}

// checkOwnerPolicyDigest refuses digest for a revision that the database knows
// by another one: by its floor, or by the stored document. It takes any digest
// for a revision that the database does not have, and it has none under the
// floor 0.
func (s *sqliteStore) checkOwnerPolicyDigest(ctx context.Context, floor Floor, revision int64, digest [32]byte) error {
	if floor.Value == 0 {
		return nil
	}
	known := floor.Digest
	if revision != floor.Value {
		var document []byte
		err := s.conn.QueryRowContext(ctx, ownerPolicyDocumentSQL, revision).Scan(&document)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return mapError(err)
		}
		known = ownerpolicy.Digest(document)
	}
	if digest != known {
		return fmt.Errorf("its revision %d of the owner policy has the digest %s, not the given %s", revision, DigestText(known), DigestText(digest))
	}
	return nil
}
