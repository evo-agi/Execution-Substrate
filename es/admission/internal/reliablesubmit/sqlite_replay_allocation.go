package reliablesubmit

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// replayAllocatorTestHooks are the finite test seams of replay object
// allocation. Nil production paths execute the pinned transaction and
// exact-connection discard below.
type replayAllocatorTestHooks struct {
	begin, rollback  func(context.Context, *sql.Conn) error
	firstDiscard     func(*sql.Conn) error
	rescueResponse   func(error) error
	beforePoolReturn func()
}

// claimDatabaseName is the database file in the root of a custody. Only SQLite
// may open that file in a process that uses the store. Its locks on the file
// are POSIX record locks: when a process closes any descriptor of a file, the
// kernel takes away every lock that this process has on it, also the lock of
// another custody in the middle of a write. SQLite allows for that among its
// own descriptors only. Another process could then write at the same time, and
// one submit key could send two jobs. So the store looks at the file by name.
const claimDatabaseName = "reliable-submit.sqlite3"

func openReplayClaimStore(ctx context.Context, root string, operational bool) (claimStore, error) {
	dbPath := filepath.Join(root, claimDatabaseName)
	// The shared opener may initialize modes for files it creates. Existing
	// fixture files must already qualify; the private path never repairs them.
	if err := checkReplayDBFiles(dbPath); err != nil {
		return nil, err
	}
	if operational {
		return openProvisionedOperationalSQLite(ctx, dbPath)
	}
	return openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: dbPath})
}

func (s *sqliteClaimStore) checkFixtureBudget() error {
	return checkReplayDBFiles(s.path)
}

func checkReplayDBFiles(path string) error {
	var total int64
	for _, candidate := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		info, err := os.Lstat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return errClaimStoreUnavailable
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Mode&0o7777 != 0o600 || st.Nlink != 1 || st.Uid != uint32(os.Getuid()) || st.Gid != uint32(os.Getgid()) {
			return errClaimStoreUnavailable
		}
		if info.Size() < 0 || info.Size() > 16<<20-total {
			return errClaimStoreUnavailable
		}
		total += info.Size()
	}
	return nil
}

func (s *sqliteClaimStore) injectClaimCommitFaultForTesting(fault PrivateReplayClaimCommitFault) error {
	if s.claimCommit != nil {
		return errClaimStoreUnsupported
	}
	s.claimCommit = func(ctx context.Context, conn *sql.Conn) error {
		if fault == PrivateReplayClaimCommitResponseLost {
			if err := commit(ctx, conn); err != nil {
				return err
			}
		}
		// The caller discards the still-held driver connection before any
		// classifier can read. This pre-COMMIT fault never reaches COMMIT.
		return errClaimStoreCommitUnknown
	}
	return nil
}

func (s *sqliteClaimStore) runReplayObjectAllocation(ctx context.Context, allocate func() error) error {
	hooks := s.allocatorTest
	conn, err := s.checkedConn(ctx)
	if err != nil {
		return errClaimStoreUnavailable
	}
	closeConn := func() error {
		if hooks != nil && hooks.beforePoolReturn != nil {
			hooks.beforePoolReturn()
		}
		return conn.Close()
	}
	discard := func() {
		first := discardUncertainSQLiteConn
		if hooks != nil && hooks.firstDiscard != nil {
			first = hooks.firstDiscard
		}
		err := first(conn)
		if err != nil {
			err = discardUncertainSQLiteConn(conn)
			if hooks != nil && hooks.rescueResponse != nil {
				err = hooks.rescueResponse(err)
			}
		}
		if err == nil {
			_ = closeConn()
		}
	}
	if ctx.Err() != nil {
		_ = closeConn()
		return errClaimStoreUnavailable
	}
	begin := startWrite
	rollback := func(ctx context.Context, conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, "ROLLBACK")
		return err
	}
	if hooks != nil {
		if hooks.begin != nil {
			begin = hooks.begin
		}
		if hooks.rollback != nil {
			rollback = hooks.rollback
		}
	}
	if err := begin(ctx, conn); err != nil {
		discard()
		return errClaimStoreUnavailable
	}
	created := allocate()
	clean, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	rollbackErr := rollback(clean, conn)
	cleanupErr := clean.Err()
	cancel()
	if rollbackErr != nil || cleanupErr != nil {
		discard()
		return errClaimStoreUnavailable
	}
	if closeConn() != nil || ctx.Err() != nil {
		return errClaimStoreUnavailable
	}
	if created != nil {
		return created
	}
	return nil
}
