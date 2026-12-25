package reliablesubmit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/cryptotest"
	"time"

	"golang.org/x/sys/unix"
)

func fixtureReplayObject(t *testing.T, values ...[]byte) []byte {
	t.Helper()
	fields := make([]replayField, len(values))
	for i, value := range values {
		fields[i] = replayField{id: uint16(i + 1), state: 1, value: value}
	}
	out, err := encodeReplayObject(fields)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// This is a source-order assertion. The dynamic publication case below proves
// the retained file is empty, but does not hook or observe cipher.GCM.Seal.
func a1ReadAssertPreSealSource(t *testing.T) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "replay_custody_file.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var publish *ast.FuncDecl
	wrappers := map[string]int{"PublishSealedSynthetic": 0, "PublishProgressOriginal": 0}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if fn.Name.Name == "publishReplayOriginal" {
			publish = fn
		}
		if _, isWrapper := wrappers[fn.Name.Name]; !isWrapper {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				if target, ok := call.Fun.(*ast.SelectorExpr); ok && target.Sel.Name == "publishReplayOriginal" {
					wrappers[fn.Name.Name]++
				}
			}
			return true
		})
	}
	if publish == nil || wrappers["PublishSealedSynthetic"] != 1 || wrappers["PublishProgressOriginal"] != 1 {
		t.Fatal("publication source function missing")
	}
	var checkPos, sealPos token.Pos
	ast.Inspect(publish.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		var rendered bytes.Buffer
		if err := format.Node(&rendered, fset, call.Fun); err != nil {
			t.Fatal(err)
		}
		switch rendered.String() {
		case "c.store.consumeReplaySealPermit":
			checkPos = call.Pos()
		case "gcm.Seal":
			sealPos = call.Pos()
		}
		return true
	})
	if checkPos == token.NoPos || sealPos == token.NoPos || checkPos >= sealPos {
		t.Fatal("key-use check does not precede Seal in publication source")
	}
	guardedReturn := false
	for _, stmt := range publish.Body.List {
		if branch, ok := stmt.(*ast.IfStmt); ok && branch.Init != nil && branch.Pos() <= checkPos && checkPos < branch.End() {
			if len(branch.Body.List) != 1 {
				t.Fatal("pre-Seal key-check error has no direct refusal return")
			}
			_, guardedReturn = branch.Body.List[0].(*ast.ReturnStmt)
			if !guardedReturn {
				t.Fatal("pre-Seal key-check error has no direct refusal return")
			}
			break
		}
	}
	if !guardedReturn {
		t.Fatal("pre-Seal key-check refusal guard missing")
	}
}

func a1ReadCustodyFixture(t *testing.T) (*PrivateReplayCustody, durableClaimRecord, PrivateReplayKeys, PrivateReplayFrozen, string) {
	t.Helper()
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 74)
	root := fixtureReplayRoot(t)
	ctx, cancel := a1ReadContext(t)
	defer cancel()
	custody, err := OpenPrivateReplayCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = custody.Close() })
	t.Cleanup(func() { a1ReadClearHooks(custody.sqliteStore()) })
	frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
	if err != nil {
		t.Fatal(err)
	}
	return custody, record, keys, frozen, root
}

func TestReplayOriginalKeyReadCallerRefusal(t *testing.T) {
	t.Run("publication_pre_seal_retains_inert_file_and_burns_permit", func(t *testing.T) {
		a1ReadAssertPreSealSource(t)
		custody, record, keys, frozen, root := a1ReadCustodyFixture(t)
		ctx, cancel := a1ReadContext(t)
		grant, err := custody.ReserveSealUse(ctx, frozen)
		cancel()
		if err != nil || grant.permit == nil {
			t.Fatalf("setup grant: %v", err)
		}
		before := a1ReadSnapshot(t, custody.sqliteStore(), keys)
		requestCtx, stop := context.WithCancel(context.Background())
		defer stop()
		reached := false
		custody.sqliteStore().a1ReadAfterBegin = func(*sql.Conn) error {
			reached = true
			stop()
			return nil
		}
		publication, err := custody.PublishSealedSynthetic(requestCtx, frozen, grant)
		a1ReadClearHooks(custody.sqliteStore())
		if !reached || !errors.Is(err, errClaimStoreUnavailable) || publication.descriptor.valid() {
			t.Errorf("pre-Seal refusal: reached=%t valid=%t error=%v", reached, publication.descriptor.valid(), err)
		}
		if !grant.permit.used || grant.permit.consume(custody.sqliteStore(), keys.envelopeID, keys.envelopeFP, frozen.digest) {
			t.Error("failed publication restored consumed permit")
		}
		path := filepath.Join(root, "objects", "v1", fmt.Sprintf("%x", frozen.objectID))
		empty, err := os.ReadFile(path)
		if err != nil || len(empty) != 0 {
			t.Errorf("inert candidate file not retained empty: size=%d error=%v", len(empty), err)
		}
		if after := a1ReadSnapshot(t, custody.sqliteStore(), keys); after != before {
			t.Errorf("failed publication changed durable facts: before=%+v after=%+v", before, after)
		}
		fresh, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
		if err != nil || fresh.objectID == frozen.objectID {
			t.Fatalf("new object identity unavailable: %v", err)
		}
		ctx, cancel = a1ReadContext(t)
		newGrant, err := custody.ReserveSealUse(ctx, fresh)
		if err != nil || newGrant.permit == nil {
			t.Errorf("fresh legitimate grant unavailable: %v", err)
		} else {
			next, publishErr := custody.PublishSealedSynthetic(ctx, fresh, newGrant)
			if publishErr != nil || !next.descriptor.valid() {
				t.Errorf("new publication failed: valid=%t error=%v", next.descriptor.valid(), publishErr)
			}
		}
		cancel()
	})

	t.Run("establish_preclaim_refuses_and_retains_published_bytes", func(t *testing.T) {
		custody, _, keys, frozen, root := a1ReadCustodyFixture(t)
		ctx, cancel := a1ReadContext(t)
		grant, err := custody.ReserveSealUse(ctx, frozen)
		if err != nil {
			t.Fatal(err)
		}
		publication, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
		cancel()
		if err != nil || !publication.descriptor.valid() {
			t.Fatalf("setup publication: %v", err)
		}
		path := filepath.Join(root, filepath.FromSlash(publication.descriptor.ref))
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		before := a1ReadSnapshot(t, custody.sqliteStore(), keys)
		requestCtx, stop := context.WithCancel(context.Background())
		defer stop()
		reached := false
		custody.sqliteStore().a1ReadAfterBegin = func(*sql.Conn) error {
			reached = true
			stop()
			return nil
		}
		_, created, err := custody.EstablishSyntheticClaim(requestCtx, frozen, publication)
		a1ReadClearHooks(custody.sqliteStore())
		if !reached || created || !errors.Is(err, errClaimStoreUnavailable) {
			t.Errorf("preclaim refusal: reached=%t created=%t error=%v", reached, created, err)
		}
		if after := a1ReadSnapshot(t, custody.sqliteStore(), keys); after != before {
			t.Errorf("failed preclaim changed durable facts: before=%+v after=%+v", before, after)
		}
		current, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(current, original) {
			t.Errorf("preclaim changed published bytes: error=%v", err)
		}
		ctx, cancel = a1ReadContext(t)
		_, created, err = custody.EstablishSyntheticClaim(ctx, frozen, publication)
		cancel()
		if err != nil || !created {
			t.Errorf("fresh same-store establishment failed: created=%t error=%v", created, err)
		}
	})

	t.Run("authenticated_existing_claim_refuses_zero_callback_then_recovers", func(t *testing.T) {
		custody, record, keys, frozen, root := a1ReadCustodyFixture(t)
		ctx, cancel := a1ReadContext(t)
		grant, err := custody.ReserveSealUse(ctx, frozen)
		if err != nil {
			t.Fatal(err)
		}
		publication, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
		if err != nil {
			t.Fatal(err)
		}
		_, created, err := custody.EstablishSyntheticClaim(ctx, frozen, publication)
		cancel()
		if err != nil || !created {
			t.Fatalf("setup claim: created=%t error=%v", created, err)
		}
		path := filepath.Join(root, filepath.FromSlash(publication.descriptor.ref))
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		before := a1ReadSnapshot(t, custody.sqliteStore(), keys)
		requestCtx, stop := context.WithCancel(context.Background())
		defer stop()
		reached, callbacks := false, 0
		custody.sqliteStore().a1ReadAfterBegin = func(*sql.Conn) error {
			reached = true
			stop()
			return nil
		}
		err = custody.WithAuthenticatedClaim(requestCtx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error {
			callbacks++
			return nil
		})
		a1ReadClearHooks(custody.sqliteStore())
		if !reached || !errors.Is(err, errClaimStoreUnavailable) || callbacks != 0 {
			t.Errorf("authenticated read refusal: reached=%t callbacks=%d error=%v", reached, callbacks, err)
		}
		if after := a1ReadSnapshot(t, custody.sqliteStore(), keys); after != before {
			t.Errorf("failed authenticated read changed durable facts: before=%+v after=%+v", before, after)
		}
		current, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(current, original) {
			t.Errorf("failed authenticated read changed sealed bytes: error=%v", err)
		}
		ctx, cancel = a1ReadContext(t)
		err = custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error {
			callbacks++
			return nil
		})
		cancel()
		if err != nil || callbacks != 1 {
			t.Errorf("fresh same-store authenticated read failed: callbacks=%d error=%v", callbacks, err)
		}
	})
}

func fixtureReplayObjectAbsent(t *testing.T, absent map[int]bool, values ...[]byte) []byte {
	t.Helper()
	fields := make([]replayField, len(values))
	for i, value := range values {
		fields[i] = replayField{id: uint16(i + 1), state: 1, value: value}
		if absent[i+1] {
			fields[i].state = 0
			fields[i].value = nil
		}
	}
	out, err := encodeReplayObject(fields)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func fixtureReplayPayload(t *testing.T, record durableClaimRecord, keys PrivateReplayKeys) []byte {
	t.Helper()
	emptySequence := []byte{0, 0}
	zeroDescriptor := make([]byte, 41)
	resolved, inapplicable, err := sqliteWitnessMasks(record.plan.Witness())
	if err != nil {
		t.Fatal(err)
	}
	binding := make([]byte, 2+len(record.plan.binding.ref.value))
	binary.BigEndian.PutUint16(binding[:2], uint16(len(record.plan.binding.ref.value)))
	copy(binding[2:], record.plan.binding.ref.value)
	materialIDs := fixtureReplayObject(t, zeroDescriptor, zeroDescriptor, emptySequence, zeroDescriptor, zeroDescriptor)
	assessment := fixtureReplayObject(t, binding, replayU16(uint16(resolved)), replayU16(uint16(inapplicable)), materialIDs)
	identity := fixtureReplayObject(t, record.claim.caller.ref.value, record.claim.submitKey.ref.value)
	keyGroup := fixtureReplayObject(t, replayU16(1), []byte(keys.bindingID), []byte(keys.envelopeID), replayU16(1), replayU16(1), replayU16(1))
	original := fixtureReplayObjectAbsent(t, map[int]bool{4: true, 8: true, 9: true, 10: true, 11: true, 12: true, 13: true, 14: true, 15: true},
		[]byte("execution-substrate.reliable-submit-request/v1"), []byte("execution-substrate.reliable-submit/v1"), []byte{1}, nil,
		[]byte("artifact"), []byte("derivation"), []byte("output"), nil, nil, nil, nil, nil, nil, nil, nil)
	authorityValues := make([][]byte, 14)
	for i := range authorityValues {
		authorityValues[i] = []byte("x")
	}
	for _, i := range []int{1, 12, 13} {
		authorityValues[i] = []byte{0}
	}
	plan := fixtureReplayObject(t,
		fixtureReplayObject(t, []byte("v1"), []byte("v1")),
		fixtureReplayObject(t, []byte("async"), replayU32(1)),
		fixtureReplayObject(t, replayU32(1), replayU32(1)),
		fixtureReplayObject(t, []byte("profile"), []byte("image")),
		fixtureReplayObject(t, []byte("artifact"), []byte("payload")),
		fixtureReplayObject(t, []byte("derivation"), []byte("output")),
		fixtureReplayObject(t, []byte("/bin/true"), emptySequence),
		emptySequence, emptySequence, []byte{0}, fixtureReplayObject(t, authorityValues...),
		[]byte("support"), make([]byte, 8),
		fixtureReplayObject(t, []byte("service"), []byte("group"), replayU32(1), []byte("task"), []byte("driver"), []byte("user"), []byte{0}, emptySequence, replayU32(0), []byte("restart"), make([]byte, 8), make([]byte, 8), replayU32(0), []byte{0}, make([]byte, 8), []byte("constant"), make([]byte, 8)),
	)
	material := fixtureReplayObjectAbsent(t, map[int]bool{4: true, 5: true}, []byte{1}, []byte{2}, emptySequence, nil, nil)
	image := fixtureReplayObject(t, []byte("image"), bytes.Repeat([]byte{3}, 32), []byte("synthetic issuer"), []byte{1}, []byte("dc"))
	placement := fixtureReplayObject(t, []byte("/staging"), []byte("/results"), []byte("/spire"), []byte("dc"), replayU32(1), replayU32(1))
	provenance := fixtureReplayObject(t, []byte("synthetic_signed_dependencies_v1"), []byte("artifact"), []byte("payload"), []byte("support"), emptySequence, fixtureReplayObject(t, []byte{0}, []byte{0}))
	values := [][]byte{
		identity, original, plan, material, assessment, image,
		placement, provenance, keyGroup, {1},
	}
	object := fixtureReplayObject(t, values...)
	payload := make([]byte, 14+len(object))
	copy(payload, "ESRSPAY1")
	binary.BigEndian.PutUint16(payload[8:10], 1)
	binary.BigEndian.PutUint32(payload[10:14], uint32(len(object)))
	copy(payload[14:], object)
	return payload
}

func unclaimedReplaySealedFixture(t *testing.T, record durableClaimRecord, keys PrivateReplayKeys) (PrivateReplayFrozen, []byte, replayClaimDescriptor) {
	t.Helper()
	frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(keys.envelope[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	combined := gcm.Seal(nil, nil, frozen.plaintext, frozen.aad)
	sealed := append(append([]byte(nil), frozen.header...), combined...)
	descriptor := replayClaimDescriptor{
		scope: 1, intentFormat: 1, wrapperFormat: 1, payloadFormat: 1, algorithm: 1,
		ref: replayObjectRef(frozen.objectID), size: int64(len(sealed)), fileSHA: sha256.Sum256(sealed),
		bindingKeyID: keys.bindingID, bindingKeyFP: keys.bindingFP,
		envelopeKeyID: keys.envelopeID, envelopeKeyFP: keys.envelopeFP,
		intentMAC: frozen.intentMAC, contextMAC: frozen.contextMAC,
	}
	if !descriptor.valid() {
		t.Fatal("unclaimed synthetic descriptor invalid")
	}
	return frozen, sealed, descriptor
}

func fixtureReplayRoot(t *testing.T) string {
	t.Helper()
	parent := t.TempDir()
	parentFD, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkdirat(parentFD, "synthetic", 0o700); err != nil {
		t.Fatal(err)
	}
	rootFD, err := unix.Openat(parentFD, "synthetic", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkdirat(rootFD, "objects", 0o700); err != nil {
		t.Fatal(err)
	}
	objectsFD, err := unix.Openat(rootFD, "objects", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkdirat(objectsFD, "v1", 0o700); err != nil {
		t.Fatal(err)
	}
	v1FD, err := unix.Openat(objectsFD, "v1", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	markerFD, err := unix.Openat(rootFD, "synthetic-replay-v1.marker", unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte("synthetic_nonoperational_v1\n")
	if n, err := unix.Write(markerFD, marker); err != nil || n != len(marker) {
		t.Fatal("write synthetic marker")
	}
	if err := unix.Fsync(markerFD); err != nil {
		t.Fatal(err)
	}
	if err := unix.Close(markerFD); err != nil {
		t.Fatal(err)
	}
	for _, fd := range []int{v1FD, objectsFD, rootFD, parentFD} {
		if err := unix.Fsync(fd); err != nil {
			t.Fatal(err)
		}
	}
	visibleObjects, err := unix.Openat(rootFD, "objects", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	visible, err := unix.Openat(visibleObjects, "v1", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var heldStat, visibleStat unix.Stat_t
	if unix.Fstat(v1FD, &heldStat) != nil || unix.Fstat(visible, &visibleStat) != nil || heldStat.Dev != visibleStat.Dev || heldStat.Ino != visibleStat.Ino {
		t.Fatal("synthetic directory identity changed")
	}
	if err := unix.Close(visible); err != nil {
		t.Fatal(err)
	}
	if err := unix.Close(visibleObjects); err != nil {
		t.Fatal(err)
	}
	for _, fd := range []int{v1FD, objectsFD, rootFD, parentFD} {
		if err := unix.Close(fd); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(parent, "synthetic")
}

// This handle has its own database/sql pool and verifies the existing schema
// without invoking the migrating store opener.
func c1IndependentSQLiteConn(t *testing.T, path string) (*sql.DB, *sql.Conn) {
	t.Helper()
	ctx := context.Background()
	db, err := sql.Open("sqlite", sqliteClaimStoreDSN(path, 100))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := applyAndVerifySQLiteConnectionPragmas(ctx, conn); err != nil {
		_ = conn.Close()
		_ = db.Close()
		t.Fatalf("independent connection pragmas: %v", err)
	}
	if err := verifySQLiteStoreCurrent(ctx, conn); err != nil {
		_ = conn.Close()
		_ = db.Close()
		t.Fatalf("independent nonmigrating verification: %v", err)
	}
	return db, conn
}

func TestReplayClaimC1UncertainConnectionQuarantine(t *testing.T) {
	ctx := context.Background()
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 31)
	root := fixtureReplayRoot(t)
	custody, err := OpenPrivateReplayCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	custody.sqliteStore().db.SetMaxOpenConns(1)
	custody.sqliteStore().db.SetMaxIdleConns(1)
	frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
	if err != nil {
		t.Fatal(err)
	}
	grant, err := custody.ReserveSealUse(ctx, frozen)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
	if err != nil {
		t.Fatal(err)
	}
	unclaimedPath := filepath.Join(root, filepath.FromSlash(publication.descriptor.ref))
	unclaimedBytes, err := os.ReadFile(unclaimedPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.InjectClaimCommitFaultForTesting(PrivateReplayClaimConnectionClosedBeforeCommit); err != nil {
		t.Fatal(err)
	}
	attempt, created, err := custody.EstablishSyntheticClaim(ctx, frozen, publication)
	if !errors.Is(err, errClaimStoreCommitUnknown) || created || attempt.expected.validate() != nil {
		t.Fatalf("pre-COMMIT failure was reported as successful: created=%t error=%v", created, err)
	}
	independentDB, independentConn := c1IndependentSQLiteConn(t, custody.sqliteStore().path)
	defer independentDB.Close()
	defer independentConn.Close()
	var committed int
	if err := independentConn.QueryRowContext(ctx, `SELECT COUNT(*) FROM reliable_submit_claims WHERE caller_ref=? AND submit_key_ref=?`,
		opaqueRefBytes(record.claim.caller.ref), opaqueRefBytes(record.claim.submitKey.ref)).Scan(&committed); err != nil || committed != 0 {
		t.Fatalf("pre-COMMIT attempt became durable: count=%d error=%v", committed, err)
	}
	if _, err := independentConn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("pre-COMMIT connection retained SQLite writer lock: %v", err)
	}
	if _, err := independentConn.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if stats := custody.sqliteStore().db.Stats(); stats.Idle != 0 || stats.OpenConnections != 0 {
		t.Fatalf("uncertain claim connection remained in the usable pool: idle=%d open=%d", stats.Idle, stats.OpenConnections)
	}
	held, err := custody.sqliteStore().db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	lookup, err := custody.LoadSyntheticClaim(readCtx, record.claim)
	if err != nil || lookup.Found() {
		t.Fatalf("fresh classification of absent pre-COMMIT claim: found=%t error=%v", lookup.Found(), err)
	}
	called := false
	if err := custody.WithAuthenticatedClaim(readCtx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error {
		called = true
		return nil
	}); !errors.Is(err, errClaimStoreNotFound) || called {
		t.Fatalf("unclaimed file gained read authority: called=%t error=%v", called, err)
	}
	cancel()
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if visible, err := os.ReadFile(unclaimedPath); err != nil || !bytes.Equal(visible, unclaimedBytes) {
		t.Fatalf("unclaimed file was changed or removed: %v", err)
	}
	custody.sqliteStore().claimCommit = nil
	later, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
	if err != nil {
		t.Fatal(err)
	}
	laterGrant, err := custody.ReserveSealUse(ctx, later)
	if err != nil || laterGrant.permit == nil {
		t.Fatalf("later valid grant failed: %v", err)
	}
	laterPublication, err := custody.PublishSealedSynthetic(ctx, later, laterGrant)
	if err != nil || laterPublication.descriptor.ref == publication.descriptor.ref {
		t.Fatalf("later publication failed or adopted unclaimed file: %v", err)
	}
	_, laterCreated, err := custody.EstablishSyntheticClaim(ctx, later, laterPublication)
	if err != nil || !laterCreated {
		t.Fatalf("later valid claim failed: created=%t error=%v", laterCreated, err)
	}
	if visible, err := os.ReadFile(unclaimedPath); err != nil || !bytes.Equal(visible, unclaimedBytes) {
		t.Fatalf("earlier unclaimed file changed after later claim: %v", err)
	}
}

func TestReplayClaimC1CommittedResponseLossUsesFreshConnection(t *testing.T) {
	ctx := context.Background()
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 33)
	root := fixtureReplayRoot(t)
	custody, err := OpenPrivateReplayCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	custody.sqliteStore().db.SetMaxOpenConns(1)
	custody.sqliteStore().db.SetMaxIdleConns(1)
	frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
	if err != nil {
		t.Fatal(err)
	}
	grant, err := custody.ReserveSealUse(ctx, frozen)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.InjectClaimCommitFaultForTesting(PrivateReplayClaimCommitResponseLost); err != nil {
		t.Fatal(err)
	}
	attempt, created, err := custody.EstablishSyntheticClaim(ctx, frozen, publication)
	if !errors.Is(err, errClaimStoreCommitUnknown) || created {
		t.Fatalf("lost COMMIT response reported known success: created=%t error=%v", created, err)
	}
	if stats := custody.sqliteStore().db.Stats(); stats.Idle != 0 || stats.OpenConnections != 0 {
		t.Fatalf("completed uncertain connection remained pooled: idle=%d open=%d", stats.Idle, stats.OpenConnections)
	}
	independentDB, independentConn := c1IndependentSQLiteConn(t, custody.sqliteStore().path)
	defer independentDB.Close()
	defer independentConn.Close()
	var committed int
	if err := independentConn.QueryRowContext(ctx, `SELECT COUNT(*) FROM reliable_submit_claims WHERE caller_ref=? AND submit_key_ref=?`,
		opaqueRefBytes(record.claim.caller.ref), opaqueRefBytes(record.claim.submitKey.ref)).Scan(&committed); err != nil || committed != 1 {
		t.Fatalf("completed claim not durable: count=%d error=%v", committed, err)
	}
	held, err := custody.sqliteStore().db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	lookup, err := custody.LoadSyntheticClaim(readCtx, record.claim)
	cancel()
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if err != nil || !lookup.Found() {
		t.Fatalf("completed claim was not classified through fresh connection: found=%t error=%v", lookup.Found(), err)
	}
	called := false
	if err := custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(meta AuthenticatedClaimMeta, plain []byte) error {
		called = true
		if !meta.MatchesAttempt(attempt) || !bytes.Equal(plain, frozen.plaintext) {
			t.Fatal("completed claim lost original attempt association")
		}
		return nil
	}); err != nil || !called {
		t.Fatalf("completed claim was not authenticated: called=%t error=%v", called, err)
	}
}

func TestReplayClaimD1BeginResponseLossQuarantine(t *testing.T) {
	ctx := context.Background()
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 43)
	root := fixtureReplayRoot(t)
	custody, err := OpenPrivateReplayCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	custody.sqliteStore().db.SetMaxOpenConns(1)
	custody.sqliteStore().db.SetMaxIdleConns(1)
	frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
	if err != nil {
		t.Fatal(err)
	}
	grant, err := custody.ReserveSealUse(ctx, frozen)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
	if err != nil {
		t.Fatal(err)
	}
	unclaimedPath := filepath.Join(root, filepath.FromSlash(publication.descriptor.ref))
	unclaimedBytes, err := os.ReadFile(unclaimedPath)
	if err != nil {
		t.Fatal(err)
	}
	var executed bool
	var original uintptr
	custody.sqliteStore().beginImmediateAttempt = d1LostBeginHook(t, &executed, &original)
	attempt, created, err := custody.EstablishSyntheticClaim(ctx, frozen, publication)
	if !executed || original == 0 || err == nil || created || attempt.expected.validate() != nil {
		t.Fatalf("BEGIN response loss was not exercised or authorized a claim: executed=%t created=%t error=%v", executed, created, err)
	}
	independentDB, independentConn := c1IndependentSQLiteConn(t, custody.sqliteStore().path)
	defer independentDB.Close()
	defer independentConn.Close()
	var durable int
	if err := independentConn.QueryRowContext(ctx, `SELECT COUNT(*) FROM reliable_submit_claims WHERE caller_ref=? AND submit_key_ref=?`,
		opaqueRefBytes(record.claim.caller.ref), opaqueRefBytes(record.claim.submitKey.ref)).Scan(&durable); err != nil || durable != 0 {
		t.Fatalf("failed BEGIN changed durable claim: count=%d error=%v", durable, err)
	}
	if _, err := independentConn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("D1 claim writer lock retained after errored BEGIN: %v", err)
	}
	if _, err := independentConn.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("BEGIN uncertainty did not fail unavailable: %v", err)
	}
	if stats := custody.sqliteStore().db.Stats(); stats.Idle != 0 || stats.OpenConnections != 0 {
		t.Fatalf("D1 claim connection remained pooled: idle=%d open=%d", stats.Idle, stats.OpenConnections)
	}
	custody.sqliteStore().beginImmediateAttempt = nil
	conn, err := custody.sqliteStore().checkedConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if nextIdentity := d1DriverConnIdentity(t, conn); nextIdentity == original {
		t.Fatal("errored BEGIN driver connection was reused")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	called := false
	if err := custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error {
		called = true
		return nil
	}); !errors.Is(err, errClaimStoreNotFound) || called {
		t.Fatalf("unclaimed file gained read authority: called=%t error=%v", called, err)
	}
	if visible, err := os.ReadFile(unclaimedPath); err != nil || !bytes.Equal(visible, unclaimedBytes) {
		t.Fatalf("unclaimed file changed: %v", err)
	}
	later, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
	if err != nil {
		t.Fatal(err)
	}
	laterGrant, err := custody.ReserveSealUse(ctx, later)
	if err != nil || laterGrant.permit == nil {
		t.Fatalf("later grant failed: %v", err)
	}
	laterPublication, err := custody.PublishSealedSynthetic(ctx, later, laterGrant)
	if err != nil || laterPublication.descriptor.ref == publication.descriptor.ref {
		t.Fatalf("later publication failed or adopted unclaimed file: %v", err)
	}
	_, laterCreated, err := custody.EstablishSyntheticClaim(ctx, later, laterPublication)
	if err != nil || !laterCreated {
		t.Fatalf("later valid claim failed: created=%t error=%v", laterCreated, err)
	}
	if visible, err := os.ReadFile(unclaimedPath); err != nil || !bytes.Equal(visible, unclaimedBytes) {
		t.Fatalf("unclaimed file changed after later claim: %v", err)
	}
}

func TestReplayPublicationFaultAndIdentity(t *testing.T) {
	ctx := context.Background()
	t.Run("successful_publication_and_checked_read", func(t *testing.T) {
		record, _ := syntheticReplayRecordFixture(t)
		keys := fixtureReplayKeys(t, 17)
		root := fixtureReplayRoot(t)
		custody, err := OpenPrivateReplayCustody(ctx, root)
		if err != nil {
			t.Fatal(err)
		}
		defer custody.Close()
		frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
		if err != nil {
			t.Fatal(err)
		}
		grant, err := custody.ReserveSealUse(ctx, frozen)
		if err != nil {
			t.Fatal(err)
		}
		publication, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
		if err != nil {
			t.Fatal(err)
		}
		if !publication.descriptor.valid() {
			t.Fatal("invalid published descriptor")
		}
		attempt, created, err := custody.EstablishSyntheticClaim(ctx, frozen, publication)
		if err != nil || !created {
			t.Fatalf("establish created=%v error=%v", created, err)
		}
		called := false
		if err := custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(meta AuthenticatedClaimMeta, plaintext []byte) error {
			called = true
			if !meta.MatchesAttempt(attempt) || !bytes.Equal(plaintext, frozen.plaintext) {
				t.Fatal("checked reader mismatch")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !called {
			t.Fatal("admission callback not called")
		}
		object := filepath.Join(root, filepath.FromSlash(publication.descriptor.ref))
		original, err := os.ReadFile(object)
		if err != nil {
			t.Fatal(err)
		}
		_, header, err := parsePrivateReplayHeader(original)
		if err != nil {
			t.Fatal(err)
		}
		const gcmRandomNonceBytes = 12
		nonceStart := len(header)
		nonceEnd := nonceStart + gcmRandomNonceBytes
		if nonceStart != len(frozen.header) || nonceEnd > len(original) {
			t.Fatal("published object nonce bounds invalid")
		}
		originalCopy := append([]byte(nil), original...)
		tampered := append([]byte(nil), original...)
		tampered[nonceStart] ^= 0x01
		if tampered[nonceStart] == original[nonceStart] || len(tampered) != len(original) || !bytes.Equal(original, originalCopy) {
			t.Fatal("nonce mutation did not preserve original object")
		}
		changedAt, changedCount := -1, 0
		for i := range original {
			if original[i] != tampered[i] {
				changedAt = i
				changedCount++
			}
		}
		if changedCount != 1 || changedAt != nonceStart || changedAt >= nonceEnd {
			t.Fatal("nonce mutation changed unexpected bytes")
		}
		file, err := os.OpenFile(object, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := file.WriteAt(tampered[nonceStart:nonceStart+1], int64(nonceStart)); err != nil || n != 1 {
			t.Fatalf("nonce mutation write failed: %v", err)
		}
		if err := file.Sync(); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		onDisk, err := os.ReadFile(object)
		if err != nil {
			t.Fatal(err)
		}
		if len(onDisk) != len(original) || !bytes.Equal(onDisk, tampered) || !bytes.Equal(original, originalCopy) {
			t.Fatal("published object mutation did not match one-byte nonce flip")
		}
		called = false
		if err := custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error { called = true; return nil }); !errors.Is(err, errReplayFormat) {
			if err == nil {
				t.Fatal("tampered object verified")
			}
			t.Fatalf("tampered object refusal category: %v", err)
		}
		if called {
			t.Fatal("callback saw unauthenticated bytes")
		}
	})
	t.Run("issuing_store_same_store_positive", func(t *testing.T) {
		record, _ := syntheticReplayRecordFixture(t)
		keys := fixtureReplayKeys(t, 24)
		root := fixtureReplayRoot(t)
		custody, err := OpenPrivateReplayCustody(ctx, root)
		if err != nil {
			t.Fatal(err)
		}
		defer custody.Close()
		frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
		if err != nil {
			t.Fatal(err)
		}
		grant, err := custody.ReserveSealUse(ctx, frozen)
		if err != nil || grant.permit == nil {
			t.Fatalf("same-store reservation: %v", err)
		}
		publication, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
		if err != nil || !publication.descriptor.valid() {
			t.Fatalf("same-store publication: %v", err)
		}
		_, created, err := custody.EstablishSyntheticClaim(ctx, frozen, publication)
		if err != nil || !created {
			t.Fatalf("same-store claim created=%v error=%v", created, err)
		}
		called := false
		if err := custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(_ AuthenticatedClaimMeta, plaintext []byte) error {
			called = true
			if !bytes.Equal(plaintext, frozen.plaintext) {
				t.Fatal("same-store plaintext changed")
			}
			return nil
		}); err != nil || !called {
			t.Fatalf("same-store checked read called=%v error=%v", called, err)
		}
		var count int64
		if err := custody.sqliteStore().db.QueryRowContext(ctx, `SELECT granted_count FROM reliable_submit_seal_use WHERE envelope_key_id=?`, keys.envelopeID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("same-store grant count=%d error=%v", count, err)
		}
	})
	t.Run("foreign_issuing_store_refused_and_burned", func(t *testing.T) {
		record, _ := syntheticReplayRecordFixture(t)
		keys := fixtureReplayKeys(t, 25)
		frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
		if err != nil {
			t.Fatal(err)
		}
		rootA, rootB := fixtureReplayRoot(t), fixtureReplayRoot(t)
		if rootA == rootB {
			t.Fatal("synthetic state roots were not independent")
		}
		custodyA, err := OpenPrivateReplayCustody(ctx, rootA)
		if err != nil {
			t.Fatal(err)
		}
		defer custodyA.Close()
		custodyB, err := OpenPrivateReplayCustody(ctx, rootB)
		if err != nil {
			t.Fatal(err)
		}
		defer custodyB.Close()
		if custodyA.store == custodyB.store {
			t.Fatal("synthetic SQLite stores were not independent")
		}
		for i := 0; i < 32; i++ {
			grant, err := custodyB.ReserveSealUse(ctx, frozen)
			if err != nil || grant.permit == nil {
				t.Fatalf("B reservation %d: %v", i+1, err)
			}
			grant.permit.burn() // Capacity is durable and is not refunded.
		}
		assertCount := func(custody *PrivateReplayCustody, want int64) {
			t.Helper()
			var count int64
			if err := custody.sqliteStore().db.QueryRowContext(ctx, `SELECT granted_count FROM reliable_submit_seal_use WHERE envelope_key_id=?`, keys.envelopeID).Scan(&count); err != nil || count != want {
				t.Fatalf("grant count=%d want=%d error=%v", count, want, err)
			}
			var claims int
			if err := custody.sqliteStore().db.QueryRowContext(ctx, `SELECT COUNT(*) FROM reliable_submit_claims WHERE codec_version=3`).Scan(&claims); err != nil || claims != 0 {
				t.Fatalf("codec-3 claims=%d error=%v", claims, err)
			}
		}
		assertCount(custodyB, 32)
		grantA, err := custodyA.ReserveSealUse(ctx, frozen)
		if err != nil || grantA.permit == nil {
			t.Fatalf("A reservation: %v", err)
		}
		assertCount(custodyA, 1)
		publication, err := custodyB.PublishSealedSynthetic(ctx, frozen, grantA)
		if !errors.Is(err, errClaimStoreUnavailable) || publication.descriptor.valid() {
			t.Fatalf("foreign permit yielded B publication: %v", err)
		}
		assertCount(custodyB, 32)
		assertCount(custodyA, 1)
		objectDir := filepath.Join(rootB, "objects", "v1")
		entries, err := os.ReadDir(objectDir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("foreign issuer was supposed to refuse before allocation: names=%d error=%v", len(entries), err)
		}
		lookup, err := custodyB.LoadSyntheticClaim(ctx, record.claim)
		if err != nil || lookup.Found() {
			t.Fatalf("foreign permit associated a B claim: %v", err)
		}
		called := false
		if err := custodyB.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error {
			called = true
			return nil
		}); err == nil || called {
			t.Fatal("foreign permit reached authenticated callback")
		}
		publication, err = custodyA.PublishSealedSynthetic(ctx, frozen, grantA)
		if !errors.Is(err, errClaimStoreUnavailable) || publication.descriptor.valid() {
			t.Fatalf("foreign attempt did not burn A's permit: %v", err)
		}
		if nextB, err := custodyB.ReserveSealUse(ctx, frozen); nextB.permit != nil || !errors.Is(err, errClaimStoreUnsupported) {
			t.Fatalf("B exhausted budget issued a fresh permit: %v", err)
		}
		assertCount(custodyB, 32)
		assertCount(custodyA, 1)
	})
	for _, scenario := range []struct {
		name       string
		fault      replayPublicationFault
		wantSize   int64
		wantReopen int
	}{
		{"short_write_then_failure", replayPublicationWriteShortThenFail, 1, 0},
		{"failed_write", replayPublicationWriteFail, 0, 0},
		{"readback_mismatch", replayPublicationReadbackMismatch, -1, 0},
		{"readback_failure", replayPublicationReadbackFail, -1, 0},
		{"file_fsync_failure", replayPublicationFileSyncFail, -1, 0},
		{"parent_fsync_failure", replayPublicationParentSyncFail, -1, 0},
		{"final_close_failure_once", replayPublicationFinalCloseFail, -1, 0},
		{"reopen_failure", replayPublicationReopenFail, -1, 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			record, _ := syntheticReplayRecordFixture(t)
			keys := fixtureReplayKeys(t, 21)
			root := fixtureReplayRoot(t)
			custody, err := OpenPrivateReplayCustody(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			defer custody.Close()
			frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
			if err != nil {
				t.Fatal(err)
			}
			grant, err := custody.ReserveSealUse(ctx, frozen)
			if err != nil {
				t.Fatal(err)
			}
			custody.testPublicationFault = scenario.fault
			publication, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
			if !errors.Is(err, errClaimStoreUnavailable) || publication.descriptor.valid() {
				t.Fatalf("fault yielded publication: %v", err)
			}
			if custody.testPublicationCloseAttempts != 1 || custody.testPublicationReopenAttempts != scenario.wantReopen {
				t.Fatalf("close/reopen attempts=%d/%d", custody.testPublicationCloseAttempts, custody.testPublicationReopenAttempts)
			}
			if scenario.wantSize >= 0 {
				info, err := os.Stat(filepath.Join(root, filepath.FromSlash(replayObjectRef(frozen.objectID))))
				if err != nil || info.Size() != scenario.wantSize {
					t.Fatalf("partial publication size: %v", err)
				}
			}
			lookup, err := custody.LoadSyntheticClaim(ctx, record.claim)
			if err != nil || lookup.Found() {
				t.Fatalf("fault associated a claim: %v", err)
			}
			var claims int
			if err := custody.sqliteStore().db.QueryRowContext(ctx, `SELECT COUNT(*) FROM reliable_submit_claims WHERE codec_version=3`).Scan(&claims); err != nil || claims != 0 {
				t.Fatalf("fault claim count=%d error=%v", claims, err)
			}
			called := false
			if err := custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error { called = true; return nil }); err == nil || called {
				t.Fatal("fault reached authenticated callback")
			}
		})
	}
}

func TestReplayCustodyAEADAndSwapRefusal(t *testing.T) {
	ctx := context.Background()
	t.Run("committed_positive_and_visible_replacement_refusal", func(t *testing.T) {
		record, _ := syntheticReplayRecordFixture(t)
		keys := fixtureReplayKeys(t, 18)
		root := fixtureReplayRoot(t)
		custody, err := OpenPrivateReplayCustody(ctx, root)
		if err != nil {
			t.Fatal(err)
		}
		defer custody.Close()
		frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
		if err != nil {
			t.Fatal(err)
		}
		grant, err := custody.ReserveSealUse(ctx, frozen)
		if err != nil {
			t.Fatal(err)
		}
		publication, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
		if err != nil {
			t.Fatal(err)
		}
		_, created, err := custody.EstablishSyntheticClaim(ctx, frozen, publication)
		if err != nil || !created {
			t.Fatalf("establish: %v", err)
		}
		if _, err := custody.PublishSealedSynthetic(ctx, frozen, grant); !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("reused permit: %v", err)
		}
		object := filepath.Join(root, filepath.FromSlash(publication.descriptor.ref))
		replacement := filepath.Join(root, "objects", "v1", "replacement")
		if err := os.Rename(object, replacement); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(object, []byte("forged"), 0o600); err != nil {
			t.Fatal(err)
		}
		called := false
		if err := custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error { called = true; return nil }); err == nil || called {
			t.Fatal("replacement reached authenticated callback")
		}
	})
	// These prospective bytes have no file or claim. Adjusting only the outer
	// SHA after a mutation proves the AEAD or association check itself refuses.
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 22)
	frozen, sealed, descriptor := unclaimedReplaySealedFixture(t, record, keys)
	t.Run("unclaimed_exact_positive_control", func(t *testing.T) {
		plain, err := verifyReplayFileBytes(sealed, record.claim, record.plan, keys, descriptor)
		if err != nil || !bytes.Equal(plain, frozen.plaintext) {
			t.Fatalf("prospective authenticated bytes refused: %v", err)
		}
	})
	for _, scenario := range []struct {
		name   string
		offset int
	}{
		{"nonce_mutation", len(frozen.header)},
		{"ciphertext_mutation", len(frozen.header) + 12},
		{"tag_mutation", len(sealed) - 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			changed := append([]byte(nil), sealed...)
			changed[scenario.offset] ^= 0x80
			modified := descriptor
			modified.fileSHA = sha256.Sum256(changed)
			if _, err := verifyReplayFileBytes(changed, record.claim, record.plan, keys, modified); !errors.Is(err, errClaimStoreUnavailable) {
				t.Fatalf("mutated AEAD component did not reach authenticated refusal: %v", err)
			}
		})
	}
	t.Run("authenticated_header_aad_mutation", func(t *testing.T) {
		changed := append([]byte(nil), sealed...)
		fields, _, err := parsePrivateReplayHeader(changed)
		if err != nil {
			t.Fatal(err)
		}
		fields[10].value[0] ^= 0x80 // field 11 is the intent commitment in AAD
		modified := descriptor
		copy(modified.intentMAC[:], fields[10].value)
		modified.fileSHA = sha256.Sum256(changed)
		if _, err := verifyReplayFileBytes(changed, record.claim, record.plan, keys, modified); !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("changed AAD was refused before AEAD: %v", err)
		}
	})
	t.Run("wrong_envelope_key", func(t *testing.T) {
		wrong, err := NewPrivateReplayKeys(keys.bindingID, keys.binding[:], keys.envelopeID, bytes.Repeat([]byte{0xd7}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifyReplayFileBytes(sealed, record.claim, record.plan, wrong, descriptor); !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("wrong envelope key reached plaintext: %v", err)
		}
	})
	t.Run("wrong_caller_claim_association", func(t *testing.T) {
		caller, err := NewCallerRef(bytes.Repeat([]byte{0x66}, 32))
		if err != nil {
			t.Fatal(err)
		}
		other, err := NewClaimID(caller, record.claim.submitKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifyReplayFileBytes(sealed, other, record.plan, keys, descriptor); !errors.Is(err, errReplayFormat) {
			t.Fatalf("wrong caller claim reached plaintext: %v", err)
		}
	})
}

func TestReplayCustodyAssociationCopies(t *testing.T) {
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 19)
	plain := fixtureReplayPayload(t, record, keys)
	frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, plain)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte(nil), frozen.plaintext...)
	plain[15] ^= 0xff
	if !bytes.Equal(frozen.plaintext, want) || !frozen.valid() {
		t.Fatal("frozen payload borrowed caller storage")
	}
	changed := frozen
	changed.header = append([]byte(nil), frozen.header...)
	changed.header[len(changed.header)-1] ^= 1
	if changed.valid() {
		t.Fatal("changed header retained association")
	}
	changed = frozen
	changed.plaintext = append([]byte(nil), frozen.plaintext...)
	changed.plaintext[len(changed.plaintext)-1] ^= 1
	if changed.valid() {
		t.Fatal("changed plaintext retained association")
	}
}

func TestReplayVisibleParentReplacementRefused(t *testing.T) {
	ctx := context.Background()
	root := fixtureReplayRoot(t)
	custody, err := OpenPrivateReplayCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	parent := filepath.Join(root, "objects", "v1")
	if err := os.Rename(parent, parent+"-detached"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 20)
	frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := custody.ReserveSealUse(ctx, frozen); err == nil {
		t.Fatal("detached parent received grant")
	}
	if _, err := custody.LoadSyntheticClaim(ctx, record.claim); err == nil {
		t.Fatal("detached parent allowed lookup")
	}
}

func TestReplayExistingStateModeNotRepaired(t *testing.T) {
	for _, special := range []uint16{0o1000, 0o2000, 0o4000} {
		dir := unix.Stat_t{Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}
		dir.Mode = probeMode(dir.Mode, uint32(unix.S_IFDIR)|0o700|uint32(special))
		if replayDirectoryQualified(dir) {
			t.Fatal("special directory mode accepted")
		}
		file := unix.Stat_t{Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid()), Nlink: 1}
		file.Mode = probeMode(file.Mode, uint32(unix.S_IFREG)|0o600|uint32(special))
		if replayFileQualified(file) {
			t.Fatal("special file mode accepted")
		}
	}
	root := fixtureReplayRoot(t)
	path := filepath.Join(root, "reliable-submit.sqlite3")
	if err := os.WriteFile(path, []byte("synthetic wrong-mode state"), 0o640); err != nil {
		t.Fatal(err)
	}
	if custody, err := OpenPrivateReplayCustody(context.Background(), root); err == nil {
		_ = custody.Close()
		t.Fatal("wrong-mode state adopted")
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatal("existing state mode was repaired")
	}
}

// Each case runs in a child test process because the original blocking open
// cannot be interrupted by canceling a Go context. The parent owns the bound.
func TestReplayObjectFIFORefusal(t *testing.T) {
	const childScenario = "ES_TEST_REPLAY_FIFO_CHILD_SCENARIO"
	if scenario := os.Getenv(childScenario); scenario != "" {
		runReplayObjectFIFOChild(t, scenario)
		return
	}
	for _, scenario := range []string{"marker", "preclaim", "claimed"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReplayObjectFIFORefusal$", "-test.v")
			cmd.Env = append(os.Environ(), childScenario+"="+scenario)
			output, err := cmd.CombinedOutput()
			ready := []byte("REPLAY_FIFO_READY " + scenario + "\n")
			done := []byte("REPLAY_FIFO_DONE " + scenario + "\n")
			if !bytes.Contains(output, ready) {
				t.Fatalf("FIFO helper did not reach the guarded open: error=%v output_sha256=%x", err, sha256.Sum256(output))
			}
			if ctx.Err() != nil {
				t.Fatalf("FIFO helper blocked after readiness: scenario=%s deadline=%v", scenario, ctx.Err())
			}
			if err != nil || !bytes.Contains(output, done) {
				t.Fatalf("FIFO helper failed after readiness: error=%v output_sha256=%x", err, sha256.Sum256(output))
			}
		})
	}
}

func runReplayObjectFIFOChild(t *testing.T, scenario string) {
	t.Helper()
	ctx := context.Background()
	if scenario == "marker" {
		root := fixtureReplayRoot(t)
		marker := filepath.Join(root, "synthetic-replay-v1.marker")
		if err := os.Remove(marker); err != nil {
			t.Fatal(err)
		}
		makeReplayFIFO(t, marker)
		fmt.Printf("REPLAY_FIFO_READY %s\n", scenario)
		custody, err := OpenPrivateReplayCustody(ctx, root)
		if custody != nil {
			_ = custody.Close()
			t.Fatal("FIFO marker returned custody")
		}
		if !errors.Is(err, errClaimStoreUnsupported) {
			t.Fatalf("FIFO marker refusal category: %v", err)
		}
		fmt.Printf("REPLAY_FIFO_DONE %s\n", scenario)
		return
	}
	if scenario != "preclaim" && scenario != "claimed" {
		t.Fatalf("unknown FIFO scenario %q", scenario)
	}
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 29)
	root := fixtureReplayRoot(t)
	custody, err := OpenPrivateReplayCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
	if err != nil {
		t.Fatal(err)
	}
	grant, err := custody.ReserveSealUse(ctx, frozen)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
	if err != nil || !publication.descriptor.valid() {
		t.Fatalf("valid publication failed: %v", err)
	}
	if scenario == "claimed" {
		_, created, err := custody.EstablishSyntheticClaim(ctx, frozen, publication)
		if err != nil || !created {
			t.Fatalf("valid claim created=%v error=%v", created, err)
		}
		called := false
		if err := custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error {
			called = true
			return nil
		}); err != nil || !called {
			t.Fatalf("valid pre-replacement read called=%v error=%v", called, err)
		}
	}
	object := filepath.Join(root, filepath.FromSlash(publication.descriptor.ref))
	if err := os.Rename(object, object+".original"); err != nil {
		t.Fatal(err)
	}
	makeReplayFIFO(t, object)
	fmt.Printf("REPLAY_FIFO_READY %s\n", scenario)
	if scenario == "preclaim" {
		_, created, err := custody.EstablishSyntheticClaim(ctx, frozen, publication)
		if created || !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("FIFO preclaim created=%v error=%v", created, err)
		}
		var count int64
		if err := custody.sqliteStore().db.QueryRowContext(ctx, `SELECT COUNT(*) FROM reliable_submit_claims WHERE codec_version=3`).Scan(&count); err != nil || count != 0 {
			t.Fatalf("FIFO preclaim row count=%d error=%v", count, err)
		}
		called := false
		if err := custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error {
			called = true
			return nil
		}); !errors.Is(err, errClaimStoreNotFound) || called {
			t.Fatalf("FIFO preclaim callback=%v error=%v", called, err)
		}
	} else {
		called := false
		if err := custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error {
			called = true
			return nil
		}); !errors.Is(err, errClaimStoreUnavailable) || called {
			t.Fatalf("FIFO claimed callback=%v error=%v", called, err)
		}
		var count int64
		if err := custody.sqliteStore().db.QueryRowContext(ctx, `SELECT COUNT(*) FROM reliable_submit_claims WHERE codec_version=3`).Scan(&count); err != nil || count != 1 {
			t.Fatalf("FIFO claimed row count=%d error=%v", count, err)
		}
	}
	fmt.Printf("REPLAY_FIFO_DONE %s\n", scenario)
}

func makeReplayFIFO(t *testing.T, path string) {
	t.Helper()
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("FIFO fixture did not qualify: %v", err)
	}
}

func TestReplayReadOnlyCandidateOpenContract(t *testing.T) {
	const directChild = "ES_TEST_REPLAY_FIFO_DIRECT_CHILD"
	if os.Getenv(directChild) == "1" {
		root := t.TempDir()
		makeReplayFIFO(t, filepath.Join(root, "fifo"))
		rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(rootFD)
		fmt.Println("REPLAY_DIRECT_READY")
		fd, err := openReplayReadOnlyCandidate(rootFD, "fifo")
		if err != nil {
			t.Fatalf("nonblocking FIFO open failed: %v", err)
		}
		var held unix.Stat_t
		statErr := unix.Fstat(fd, &held)
		closeErr := unix.Close(fd)
		if statErr != nil || closeErr != nil || replayFileQualified(held) {
			t.Fatalf("FIFO descriptor was accepted or not closed: stat=%v close=%v", statErr, closeErr)
		}
		fmt.Println("REPLAY_DIRECT_DONE")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReplayReadOnlyCandidateOpenContract$", "-test.v")
	cmd.Env = append(os.Environ(), directChild+"=1")
	output, err := cmd.CombinedOutput()
	if !bytes.Contains(output, []byte("REPLAY_DIRECT_READY\n")) {
		t.Fatalf("direct FIFO helper did not reach open: error=%v output_sha256=%x", err, sha256.Sum256(output))
	}
	if ctx.Err() != nil {
		t.Fatalf("direct FIFO helper blocked after readiness: %v", ctx.Err())
	}
	if err != nil || !bytes.Contains(output, []byte("REPLAY_DIRECT_DONE\n")) {
		t.Fatalf("direct FIFO helper failed: error=%v output_sha256=%x", err, sha256.Sum256(output))
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "replay_custody_file.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	functions := make(map[string]*ast.FuncDecl)
	for _, declaration := range file.Decls {
		if fn, ok := declaration.(*ast.FuncDecl); ok {
			functions[fn.Name.Name] = fn
		}
	}
	nodeText := func(node ast.Node) string {
		var rendered bytes.Buffer
		if err := format.Node(&rendered, fset, node); err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(rendered.String()), "")
	}
	helper := functions["openReplayReadOnlyCandidate"]
	if helper == nil || nodeText(helper) != strings.Join(strings.Fields(`
		func openReplayReadOnlyCandidate(dirFD int, name string) (int, error) {
			return unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}`), "") {
		t.Fatal("read-only candidate helper flags or body changed")
	}
	expected := []struct {
		name   string
		helper []string
		direct []string
	}{
		{"OpenPrivateReplayCustody", nil, nil},
		{"openReplayCustody", []string{`openReplayReadOnlyCandidate(rootFD,"synthetic-replay-v1.marker")`}, []string{
			`unix.Openat(rootFD,"objects",unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0)`,
			`unix.Openat(objectsFD,"v1",unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0)`,
		}},
		{"PublishSealedSynthetic", nil, nil},
		{"PublishProgressOriginal", nil, nil},
		{"publishReplayOriginal", []string{`openReplayReadOnlyCandidate(c.parentFD,visibleName)`}, nil},
		{"allocateReplayObject", nil, []string{
			`unix.Openat(c.parentFD,name,unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC,0o600)`,
		}},
		{"checkPublishedRef", []string{
			`openReplayReadOnlyCandidate(c.parentFD,basename)`,
			`openReplayReadOnlyCandidate(c.parentFD,basename)`,
		}, nil},
	}
	for _, want := range expected {
		fn := functions[want.name]
		if fn == nil {
			t.Fatalf("missing custody function %s", want.name)
		}
		var helperCalls, directCalls []string
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch nodeText(call.Fun) {
			case "openReplayReadOnlyCandidate":
				helperCalls = append(helperCalls, nodeText(call))
			case "unix.Openat":
				directCalls = append(directCalls, nodeText(call))
			}
			return true
		})
		if !slices.Equal(helperCalls, want.helper) || !slices.Equal(directCalls, want.direct) {
			t.Fatalf("custody open inventory changed in %s: helper=%v direct=%v", want.name, helperCalls, directCalls)
		}
	}
}

func allocatorFrozenFixture(t *testing.T, scope byte) PrivateReplayFrozen {
	t.Helper()
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 17)
	format, _ := replayFormatForScope(int64(scope))
	raw := fixtureReplayPayload(t, record, keys)
	if scope == 2 {
		raw = progressFixturePayload(t, record, keys)
	}
	frozen, err := freezeReplayOriginal(format, record.claim, record.plan, keys, raw)
	if err != nil {
		t.Fatal(err)
	}
	return frozen
}

func allocatorPublisher(t *testing.T, ctx context.Context, c *PrivateReplayCustody, scope byte) func() error {
	t.Helper()
	frozen := allocatorFrozenFixture(t, scope)
	var publish func() (PrivateReplayPublication, error)
	if scope == 1 {
		permit, err := c.ReserveSealUse(ctx, frozen)
		if err != nil {
			t.Fatal(err)
		}
		publish = func() (PrivateReplayPublication, error) { return c.PublishSealedSynthetic(ctx, frozen, permit) }
	} else {
		progress := &PrivateReplayProgressCustody{custody: c}
		progress.self = progress
		l, err := progress.LookupProgressOriginal(ctx, frozen.claim)
		if err != nil || !l.Absent() {
			t.Fatalf("scope-2 allocator fixture lookup: %v", err)
		}
		input, err := NewProgressOriginalInput(frozen.plaintext)
		if err != nil {
			t.Fatal(err)
		}
		f, err := progress.FreezeProgressOriginal(ctx, l, FixturePendingBeforeAssignment, frozen.plan, frozen.keys, input)
		if err != nil {
			t.Fatal(err)
		}
		frozen = f.frozen
		permit, err := progress.ReserveProgressSealUse(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		publish = func() (PrivateReplayPublication, error) {
			p, err := progress.PublishProgressOriginal(ctx, f, permit)
			return p.sealed, err
		}
	}
	return func() error {
		p, err := publish()
		if err == nil {
			if _, err := c.checkPublishedRef(ctx, frozen.claim, frozen.plan, frozen.keys, p.descriptor); err != nil {
				return fmt.Errorf("publication verification: %w", err)
			}
			if p.descriptor.scope != int64(scope) {
				t.Error("publication scope differs from selected wire")
			}
		}
		return err
	}
}

func TestPrivateReplaySharedObjectAllocation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		process bool
	}{
		{"CrossSelectorFinalSlotTwoHandles", false},
		{"CrossSelectorFinalSlotHelperProcess", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
			defer stop()
			root := fixtureReplayRoot(t)
			for i := 0; i < 31; i++ {
				path := filepath.Join(root, "objects", "v1", fmt.Sprintf("inert-%d", i))
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			a, err := OpenPrivateReplayCustody(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			first := allocatorPublisher(t, ctx, a, 1)
			outcomes := make(chan error, 2)
			if tc.process {
				program, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.CommandContext(ctx, program, "-test.run=^TestPrivateReplayObjectAllocatorHelperProcess$", "-test.v")
				cmd.Env = append(os.Environ(), "ES_SHARED_ALLOCATOR_FIXTURE="+root)
				childIn, err := cmd.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				childOut, err := cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				scanner := bufio.NewScanner(childOut)
				ready := false
				for scanner.Scan() {
					if scanner.Text() == "SHARED_ALLOCATOR_READY" {
						ready = true
						break
					}
				}
				if !ready {
					_ = childIn.Close()
					_ = cmd.Wait()
					t.Fatal("independent publisher did not reach the contention barrier")
				}
				go func() { outcomes <- first() }()
				_, writeErr := fmt.Fprintln(childIn, "go")
				_ = childIn.Close()
				found := ""
				for scanner.Scan() {
					switch scanner.Text() {
					case "SHARED_ALLOCATOR_WON", "SHARED_ALLOCATOR_FULL":
						found = scanner.Text()
					}
				}
				if err := cmd.Wait(); err != nil || writeErr != nil || scanner.Err() != nil || found == "" {
					t.Fatalf("independent allocator result: witness=%q process=%v barrier=%v", found, err, writeErr)
				}
				t.Log("independent process reached SHARED_ALLOCATOR_READY and " + found)
				if found == "SHARED_ALLOCATOR_FULL" {
					outcomes <- errClaimStoreUnsupported
				} else {
					outcomes <- nil
				}
			} else {
				b, err := OpenPrivateReplayCustody(ctx, root)
				if err != nil {
					t.Fatal(err)
				}
				defer b.Close()
				second := allocatorPublisher(t, ctx, b, 2)
				gate := make(chan struct{})
				for _, publish := range []func() error{first, second} {
					go func() { <-gate; outcomes <- publish() }()
				}
				close(gate)
			}
			var won, full int
			for i := 0; i < 2; i++ {
				err := <-outcomes
				switch {
				case err == nil:
					won++
				case errors.Is(err, errClaimStoreUnsupported):
					full++
				default:
					t.Errorf("shared publication: %v", err)
				}
			}
			files, err := os.ReadDir(filepath.Join(root, "objects", "v1"))
			if err != nil || won != 1 || full != 1 || len(files) != 32 {
				t.Fatalf("shared bound won=%d refused=%d names=%d: %v", won, full, len(files), err)
			}
			var reserved, claims int
			if err := a.sqliteStore().db.QueryRow("SELECT sum(granted_count) FROM reliable_submit_seal_use").Scan(&reserved); err != nil || reserved != 2 {
				t.Fatalf("durable reservations changed: %d, %v", reserved, err)
			}
			if err := a.sqliteStore().db.QueryRow("SELECT count(*) FROM reliable_submit_claims").Scan(&claims); err != nil || claims != 0 {
				t.Fatalf("publication made a claim: %d, %v", claims, err)
			}
		})
	}
	for _, fault := range []string{"CancelAfterExclusiveCreate", "AmbiguousBegin", "AmbiguousRollbackAfterExclusiveCreate", "ExpiredRollbackNilResponse", "DiscardRescue", "DoubleDiscardWithholds"} {
		t.Run(fault, func(t *testing.T) {
			ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
			defer stop()
			root := fixtureReplayRoot(t)
			c, err := OpenPrivateReplayCustody(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			frozen := allocatorFrozenFixture(t, 1)
			grant, err := c.ReserveSealUse(ctx, frozen)
			if err != nil {
				t.Fatal(err)
			}
			injected := errors.New("modeled allocator response failure")
			createFD := -1
			var original uintptr
			var calls, rescue, release int
			expired := false
			c.sqliteStore().allocatorTest = &replayAllocatorTestHooks{
				begin: func(ctx context.Context, conn *sql.Conn) error {
					original = d1DriverConnIdentity(t, conn)
					if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
						return err
					}
					if fault == "AmbiguousBegin" {
						return injected
					}
					return nil
				},
				rollback: func(ctx context.Context, conn *sql.Conn) error {
					if ctx.Err() != nil {
						t.Error("rollback inherited cancellation")
					}
					if fault == "AmbiguousRollbackAfterExclusiveCreate" || fault == "DiscardRescue" || fault == "DoubleDiscardWithholds" {
						return injected
					}
					if fault == "ExpiredRollbackNilResponse" {
						<-ctx.Done()
						expired = errors.Is(ctx.Err(), context.DeadlineExceeded)
						ctx = context.Background()
					}
					_, err := conn.ExecContext(ctx, "ROLLBACK")
					return err
				},
				firstDiscard: func(conn *sql.Conn) error {
					calls++
					if d1DriverConnIdentity(t, conn) != original {
						t.Error("discard driver mismatch")
					}
					if fault == "DiscardRescue" || fault == "DoubleDiscardWithholds" {
						return injected
					}
					return discardUncertainSQLiteConn(conn)
				},
				rescueResponse: func(err error) error {
					rescue++
					if err != nil {
						t.Error(err)
					}
					if fault == "DoubleDiscardWithholds" {
						return injected
					}
					return err
				},
				beforePoolReturn: func() { release++ },
			}
			c.allocatorAfterCreate = func(fd int) {
				createFD = fd
				if fault == "CancelAfterExclusiveCreate" {
					stop()
				}
			}
			p, err := c.PublishSealedSynthetic(ctx, frozen, grant)
			c.sqliteStore().allocatorTest = nil
			c.allocatorAfterCreate = nil
			if !errors.Is(err, errClaimStoreUnavailable) || p.descriptor.ref != "" || !grant.permit.used {
				t.Fatalf("failed allocation returned authority: %v", err)
			}
			name := filepath.Join(root, replayObjectRef(frozen.objectID))
			info, err := os.Lstat(name)
			if fault == "AmbiguousBegin" {
				if !errors.Is(err, os.ErrNotExist) || createFD != -1 {
					t.Error("uncertain BEGIN reached create")
				}
			} else {
				if err != nil || info.Size() != 0 || info.Mode().Perm() != 0o600 {
					t.Fatalf("expected retained empty object: %v", err)
				}
				var closed unix.Stat_t
				if !errors.Is(unix.Fstat(createFD, &closed), unix.EBADF) {
					t.Error("owned allocation descriptor was not closed")
				}
			}
			if fault == "ExpiredRollbackNilResponse" && !expired {
				t.Error("did not observe real deadline")
			}
			wantDiscard := 1
			if fault == "CancelAfterExclusiveCreate" {
				wantDiscard = 0
			}
			wantRescue := 0
			if fault == "DiscardRescue" || fault == "DoubleDiscardWithholds" {
				wantRescue = 1
			}
			wantRelease := 1
			if fault == "DoubleDiscardWithholds" {
				wantRelease = 0
			}
			if calls != wantDiscard || rescue != wantRescue || release != wantRelease {
				t.Errorf("discard/rescue/release %d/%d/%d", calls, rescue, release)
			}
			if fault != "DoubleDiscardWithholds" {
				assertLegacyCASIndependentWriter(t, c.sqliteStore().path)
				var reserved, claims int
				err := c.sqliteStore().db.QueryRow("SELECT sum(granted_count), (SELECT count(*) FROM reliable_submit_claims) FROM reliable_submit_seal_use").Scan(&reserved, &claims)
				if err != nil || reserved != 1 || claims != 0 {
					t.Fatalf("failed allocation durable state %d/%d: %v", reserved, claims, err)
				}
			}
		})
	}
	t.Run("NormalPublishersVerify", func(t *testing.T) {
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		c, err := OpenPrivateReplayCustody(ctx, fixtureReplayRoot(t))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for _, scope := range []byte{1, 2} {
			if err := allocatorPublisher(t, ctx, c, scope)(); err != nil {
				t.Fatalf("scope %d: %v", scope, err)
			}
		}
	})
}

func TestPrivateReplayObjectAllocatorHelperProcess(t *testing.T) {
	root := os.Getenv("ES_SHARED_ALLOCATOR_FIXTURE")
	if root == "" {
		t.Skip("allocator helper control, executed by TestPrivateReplaySharedObjectAllocation")
	}
	ctx, stop := context.WithTimeout(context.Background(), 12*time.Second)
	defer stop()
	c, err := OpenPrivateReplayCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	publish := allocatorPublisher(t, ctx, c, 2)
	fmt.Println("SHARED_ALLOCATOR_READY")
	if line, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil || line != "go\n" {
		t.Fatal("missing parent barrier")
	}
	switch err := publish(); {
	case err == nil:
		fmt.Println("SHARED_ALLOCATOR_WON")
	case errors.Is(err, errClaimStoreUnsupported):
		fmt.Println("SHARED_ALLOCATOR_FULL")
	default:
		t.Fatal(err)
	}
}

func TestPrivateReplayScope1PublicationPreflight(t *testing.T) {
	for _, path := range []string{"ClosedCustody", "InvalidFrozen", "NoPermit", "WrongScope", "QualifiedForeignIssuer", "AllocationCollision"} {
		t.Run(path, func(t *testing.T) {
			ctx := context.Background()
			record, _ := syntheticReplayRecordFixture(t)
			keys := fixtureReplayKeys(t, 25)
			frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
			if err != nil {
				t.Fatal(err)
			}
			root := fixtureReplayRoot(t)
			issuer, err := OpenPrivateReplayCustody(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			defer issuer.Close()
			grant, err := issuer.ReserveSealUse(ctx, frozen)
			if err != nil {
				t.Fatal(err)
			}
			caller, supplied, permit := issuer, frozen, grant
			callerRoot := root
			var orphan string
			switch path {
			case "ClosedCustody", "QualifiedForeignIssuer":
				callerRoot = fixtureReplayRoot(t)
				caller, err = OpenPrivateReplayCustody(ctx, callerRoot)
				if err != nil {
					t.Fatal(err)
				}
				defer caller.Close()
				if path == "ClosedCustody" {
					if err := caller.Close(); err != nil {
						t.Fatal(err)
					}
				}
			case "InvalidFrozen":
				supplied.digest[0] ^= 1
			case "NoPermit":
				permit = PrivateReplaySealPermit{}
			case "WrongScope":
				supplied.format = progressReplayFormat
			case "AllocationCollision":
				orphan = filepath.Join(root, replayObjectRef(frozen.objectID))
				if err := os.WriteFile(orphan, []byte("retained"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			rejected, err := caller.PublishSealedSynthetic(ctx, supplied, permit)
			if err == nil || rejected.descriptor.valid() {
				t.Fatal("ineligible publication reached Seal or returned a descriptor")
			}
			names, err := os.ReadDir(filepath.Join(callerRoot, "objects", "v1"))
			wantNames := 0
			if orphan != "" {
				wantNames = 1
				if contents, err := os.ReadFile(orphan); err != nil || string(contents) != "retained" {
					t.Fatal("allocation collision adopted or rewrote an existing object")
				}
			}
			if err != nil || len(names) != wantNames {
				t.Fatalf("refused publication allocated a name: %d %v", len(names), err)
			}
			burned := path == "QualifiedForeignIssuer" || path == "AllocationCollision"
			if grant.permit.used != burned {
				t.Errorf("refusal permit burn=%t want %t", grant.permit.used, burned)
			}
			publication, err := issuer.PublishSealedSynthetic(ctx, frozen, grant)
			if burned {
				if err == nil || publication.descriptor.valid() {
					t.Fatal("qualified failure refunded its permit")
				}
			} else if err != nil || !publication.descriptor.valid() {
				t.Errorf("issuer lost its eligible first publication: %v", err)
			} else if again, err := issuer.PublishSealedSynthetic(ctx, frozen, grant); err == nil || again.descriptor.valid() {
				t.Fatal("a consumed permit published twice")
			}
			var reserved int
			if err := issuer.sqliteStore().db.QueryRow("SELECT sum(granted_count) FROM reliable_submit_seal_use").Scan(&reserved); err != nil || reserved != 1 {
				t.Fatalf("permit trial altered durable reservations: %d %v", reserved, err)
			}
		})
	}
}

func probeMode[T ~uint16 | ~uint32](_ T, v uint32) T { return T(v) }

func TestReplayCustodyOpenRootRules(t *testing.T) {
	ctx := context.Background()
	marker := "synthetic-replay-v1.marker"
	for _, tc := range []struct {
		name    string
		mutate  func(t *testing.T, root string) string
		wantErr error
	}{
		{"relative", func(t *testing.T, root string) string { return "synthetic" }, errClaimStoreUnsupported}, {"unclean", func(t *testing.T, root string) string { return root + "/." }, errClaimStoreUnsupported},
		{"symlink", func(t *testing.T, root string) string {
			link := filepath.Join(filepath.Dir(root), "link")
			replayRequireOK(t, os.Symlink(root, link))
			return link
		}, errClaimStoreUnsupported}, {"missing", func(t *testing.T, root string) string { return root + "-missing" }, errClaimStoreUnavailable},
		{"root_mode", func(t *testing.T, root string) string { replayRequireOK(t, os.Chmod(root, 0o755)); return root }, errClaimStoreUnsupported}, {"marker_missing", func(t *testing.T, root string) string {
			replayRequireOK(t, os.Remove(filepath.Join(root, marker)))
			return root
		}, errClaimStoreUnsupported},
		{"marker_content", func(t *testing.T, root string) string {
			replayRequireOK(t, os.WriteFile(filepath.Join(root, marker), []byte("wrong\n"), 0o600))
			return root
		}, errClaimStoreUnsupported}, {"marker_mode", func(t *testing.T, root string) string {
			replayRequireOK(t, os.Chmod(filepath.Join(root, marker), 0o644))
			return root
		}, errClaimStoreUnsupported},
		{"marker_hardlink", func(t *testing.T, root string) string {
			replayRequireOK(t, os.Link(filepath.Join(root, marker), filepath.Join(root, "link")))
			return root
		}, errClaimStoreUnsupported}, {"objects_mode", func(t *testing.T, root string) string {
			replayRequireOK(t, os.Chmod(filepath.Join(root, "objects"), 0o755))
			return root
		}, errClaimStoreUnsupported},
		{"v1_mode", func(t *testing.T, root string) string {
			replayRequireOK(t, os.Chmod(filepath.Join(root, "objects", "v1"), 0o755))
			return root
		}, errClaimStoreUnsupported}, {"db_mode", func(t *testing.T, root string) string {
			replayRequireOK(t, os.WriteFile(filepath.Join(root, "reliable-submit.sqlite3"), []byte("x"), 0o640))
			return root
		}, errClaimStoreUnavailable},
		{"db_hardlink", func(t *testing.T, root string) string {
			db := filepath.Join(root, "reliable-submit.sqlite3")
			replayRequireOK(t, os.WriteFile(db, []byte("x"), 0o600))
			replayRequireOK(t, os.Link(db, filepath.Join(root, "db-link")))
			return root
		}, errClaimStoreUnavailable},
		{"db_oversize", func(t *testing.T, root string) string {
			db := filepath.Join(root, "reliable-submit.sqlite3")
			replayRequireOK(t, os.WriteFile(db, nil, 0o600))
			replayRequireOK(t, os.Truncate(db, 16<<20+1))
			return root
		}, errClaimStoreUnavailable},
		{"db_journal", func(t *testing.T, root string) string {
			replayRequireOK(t, os.WriteFile(filepath.Join(root, "reliable-submit.sqlite3-journal"), []byte("x"), 0o640))
			return root
		}, errClaimStoreUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			custody, err := OpenPrivateReplayCustody(ctx, tc.mutate(t, fixtureReplayRoot(t)))
			if custody != nil {
				_ = custody.Close()
			}
			if custody != nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("open error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
func TestReplayCustodyHeaderFieldRefusals(t *testing.T) {
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 22)
	frozen, sealed, descriptor := unclaimedReplaySealedFixture(t, record, keys)
	fields, header, err := parsePrivateReplayHeader(sealed)
	replayRequireOK(t, err)
	check := func(index int, value []byte) {
		copied := append([]replayField(nil), fields...)
		copied[index].value = value
		body, err := encodeReplayObject(copied)
		replayRequireOK(t, err)
		newHeader := binary.BigEndian.AppendUint16([]byte("ESRSENV1"), 1)
		newHeader = binary.BigEndian.AppendUint32(newHeader, uint32(14+len(body)))
		changed := append(append(newHeader, body...), sealed[len(header):]...)
		desc := descriptor
		desc.size, desc.fileSHA = int64(len(changed)), sha256.Sum256(changed)
		_, err = verifyReplayFileBytes(changed, record.claim, record.plan, keys, desc)
		replayRequireErr(t, err, errReplayFormat)
	}
	check(0, []byte{0, 2})
	check(1, []byte{0, 2})
	check(2, []byte{2})
	check(3, []byte{0, 2})
	check(4, []byte("Other-Binding"))
	check(5, []byte("Other-Envelope"))
	check(6, bytes.Repeat([]byte{0x77}, 32))
	check(7, bytes.Repeat([]byte{0x77}, 32))
	check(8, bytes.Repeat([]byte{0x77}, 32))
	check(9, []byte("other-binding"))
	check(10, make([]byte, 32))
	check(11, make([]byte, 32))
	check(12, []byte{0, 0, 0, 0})
	check(13, []byte{0, 0, 0, 1})
	for _, tc := range []struct {
		name     string
		old, new []byte
	}{
		{"payload_intent", []byte("execution-substrate.reliable-submit-request/v1"), []byte("fxecution-substrate.reliable-submit-request/v1")}, {"payload_context", []byte("synthetic_signed_dependencies_v1"), []byte("synthetic_signed_dependencies_v2")},
	} {
		plain := append([]byte(nil), frozen.plaintext...)
		at := bytes.Index(plain, tc.old)
		if at < 0 || len(tc.old) != len(tc.new) {
			t.Fatal("payload mutation fixture missing")
		}
		copy(plain[at:], tc.new)
		block, err := aes.NewCipher(keys.envelope[:])
		replayRequireOK(t, err)
		gcm, err := cipher.NewGCMWithRandomNonce(block)
		replayRequireOK(t, err)
		changed := append(append([]byte(nil), frozen.header...), gcm.Seal(nil, nil, plain, frozen.aad)...)
		desc := descriptor
		desc.size, desc.fileSHA = int64(len(changed)), sha256.Sum256(changed)
		_, err = verifyReplayFileBytes(changed, record.claim, record.plan, keys, desc)
		replayRequireErr(t, err, errReplayFormat)
	}
	desc := descriptor
	desc.size++
	_, err = verifyReplayFileBytes(sealed, record.claim, record.plan, keys, desc)
	replayRequireErr(t, err, errReplayFormat)
}
func TestReplayCustodyReplacedRootObjectChainRefused(t *testing.T) {
	ctx := context.Background()
	for _, target := range []string{"root", "objects"} {
		t.Run(target, func(t *testing.T) {
			root := fixtureReplayRoot(t)
			custody, err := OpenPrivateReplayCustody(ctx, root)
			replayRequireOK(t, err)
			defer func() { _ = custody.Close() }()
			record, _ := syntheticReplayRecordFixture(t)
			keys := fixtureReplayKeys(t, 23)
			frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
			replayRequireOK(t, err)
			path := root
			if target == "objects" {
				path = filepath.Join(root, "objects")
			}
			replayRequireOK(t, os.Rename(path, path+"-detached"))
			replayRequireOK(t, os.Mkdir(path, 0o700))
			inner := "objects"
			if target == "objects" {
				inner = "v1"
			}
			replayRequireOK(t, os.Rename(filepath.Join(path+"-detached", inner), filepath.Join(path, inner)))
			_, err = custody.ReserveSealUse(ctx, frozen)
			replayRequireErr(t, err, errClaimStoreUnavailable)
			_, err = custody.LoadSyntheticClaim(ctx, record.claim)
			replayRequireErr(t, err, errClaimStoreUnavailable)
		})
	}
}

func TestReplayCustodyCheckPublishedRefRules(t *testing.T) {
	setup := func(t *testing.T) (*PrivateReplayCustody, durableClaimRecord, PrivateReplayKeys, PrivateReplayFrozen, replayClaimDescriptor, string) {
		custody, record, keys, frozen, root := a1ReadCustodyFixture(t)
		ctx := context.Background()
		grant, err := custody.ReserveSealUse(ctx, frozen)
		replayRequireOK(t, err)
		pub, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
		replayRequireOK(t, err)
		return custody, record, keys, frozen, pub.descriptor, root
	}
	t.Run("missing_object", func(t *testing.T) {
		custody, record, keys, _, d, root := setup(t)
		replayRequireOK(t, os.Remove(filepath.Join(root, filepath.FromSlash(d.ref))))
		_, err := custody.checkPublishedRef(context.Background(), record.claim, record.plan, keys, d)
		replayRequireErr(t, err, errClaimStoreUnavailable)
	})
	t.Run("loose_object_mode", func(t *testing.T) {
		custody, record, keys, _, d, root := setup(t)
		replayRequireOK(t, os.Chmod(filepath.Join(root, filepath.FromSlash(d.ref)), 0o644))
		_, err := custody.checkPublishedRef(context.Background(), record.claim, record.plan, keys, d)
		replayRequireErr(t, err, errClaimStoreUnavailable)
	})
	t.Run("altered_bytes", func(t *testing.T) {
		custody, record, keys, _, d, root := setup(t)
		object := filepath.Join(root, filepath.FromSlash(d.ref))
		original, err := os.ReadFile(object)
		replayRequireOK(t, err)
		changed := append([]byte(nil), original...)
		changed[len(changed)-1] ^= 0x80
		file, err := os.OpenFile(object, os.O_RDWR, 0)
		replayRequireOK(t, err)
		_, err = file.WriteAt(changed[len(changed)-1:], int64(len(changed)-1))
		replayRequireOK(t, err)
		replayRequireOK(t, file.Close())
		_, err = custody.checkPublishedRef(context.Background(), record.claim, record.plan, keys, d)
		replayRequireErr(t, err, errReplayFormat)
	})
	t.Run("canceled_context", func(t *testing.T) {
		custody, record, keys, _, d, _ := setup(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		plain, err := custody.checkPublishedRef(ctx, record.claim, record.plan, keys, d)
		replayRequireErr(t, err, errClaimStoreUnavailable)
		if plain != nil {
			t.Fatal("canceled check returned plaintext")
		}
	})
	t.Run("bad_descriptor_scope", func(t *testing.T) {
		custody, record, keys, _, d, _ := setup(t)
		d.scope = 2
		plain, err := custody.checkPublishedRef(context.Background(), record.claim, record.plan, keys, d)
		replayRequireErr(t, err, errClaimStoreUnavailable)
		if plain != nil {
			t.Fatal("invalid descriptor returned plaintext")
		}
	})
}

func TestReplayCustodyCheckParentsRules(t *testing.T) {
	var nilCustody *PrivateReplayCustody
	replayRequireErr(t, nilCustody.checkParents(), errClaimStoreUnavailable)
	custody, _, _, _, _ := a1ReadCustodyFixture(t)
	replayRequireOK(t, custody.checkParents())
	other := t.TempDir()
	replayRequireOK(t, os.Chmod(other, 0o700))
	otherFD, err := unix.Open(other, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	replayRequireOK(t, err)
	defer unix.Close(otherFD)
	for _, swap := range []struct {
		name  string
		field *int
	}{
		{"root", &custody.rootFD}, {"objects", &custody.objectsFD}, {"parent", &custody.parentFD},
	} {
		t.Run(swap.name, func(t *testing.T) {
			saved := *swap.field
			*swap.field = otherFD
			err := custody.checkParents()
			*swap.field = saved
			replayRequireErr(t, err, errClaimStoreUnavailable)
		})
	}
}
func TestReplayCustodyDBRules(t *testing.T) {
	dbCases := []struct {
		name    string
		prepare func(dir, path string)
		wantErr error
	}{
		{"db_absent", func(string, string) {}, nil}, {"db_zero", func(_, p string) { replayRequireOK(t, os.WriteFile(p, nil, 0o600)) }, nil},
		{"db_exact_cap", func(_, p string) {
			replayRequireOK(t, os.WriteFile(p, nil, 0o600))
			replayRequireOK(t, os.Truncate(p, 16<<20))
		}, nil},
		{"db_over_cap", func(_, p string) {
			replayRequireOK(t, os.WriteFile(p, nil, 0o600))
			replayRequireOK(t, os.Truncate(p, 16<<20+1))
		}, errClaimStoreUnavailable},
		{"db_total_over_cap", func(_, p string) {
			replayRequireOK(t, os.WriteFile(p, nil, 0o600))
			replayRequireOK(t, os.Truncate(p, 9<<20))
			replayRequireOK(t, os.WriteFile(p+"-wal", nil, 0o600))
			replayRequireOK(t, os.Truncate(p+"-wal", 8<<20))
		}, errClaimStoreUnavailable},
		{"db_mode", func(_, p string) {
			replayRequireOK(t, os.WriteFile(p, nil, 0o600))
			replayRequireOK(t, os.Chmod(p, 0o644))
		}, errClaimStoreUnavailable},
		{"db_hardlink", func(_, p string) {
			replayRequireOK(t, os.WriteFile(p, nil, 0o600))
			replayRequireOK(t, os.Link(p, p+"-link"))
		}, errClaimStoreUnavailable},
		{"db_directory", func(_, p string) { replayRequireOK(t, os.Mkdir(p, 0o600)) }, errClaimStoreUnavailable},
		{"db_journal", func(_, p string) { replayRequireOK(t, os.WriteFile(p+"-journal", []byte("x"), 0o640)) }, errClaimStoreUnavailable},
		{"db_shm", func(_, p string) { replayRequireOK(t, os.WriteFile(p+"-shm", []byte("x"), 0o640)) }, errClaimStoreUnavailable},
		{"db_fifo", func(_, p string) { replayRequireOK(t, unix.Mkfifo(p, 0o600)) }, errClaimStoreUnavailable},
	}
	for _, tc := range dbCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "reliable-submit.sqlite3")
			tc.prepare(dir, path)
			err := checkReplayDBFiles(path)
			if tc.wantErr == nil {
				replayRequireOK(t, err)
			} else {
				t.Logf("%s refusal: %v", tc.name, err)
				replayRequireErr(t, err, tc.wantErr)
			}
		})
	}
	t.Run("db_gid", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "reliable-submit.sqlite3")
		replayRequireOK(t, os.WriteFile(path, nil, 0o600))
		alt := -1
		if os.Geteuid() == 0 {
			alt = os.Getgid() + 1
		} else if groups, err := os.Getgroups(); err == nil {
			for _, gid := range groups {
				if gid != os.Getgid() {
					alt = gid
					break
				}
			}
		}
		if alt < 0 {
			t.Skip("no alternate group available")
		}
		replayRequireOK(t, os.Lchown(path, -1, alt))
		replayRequireErr(t, checkReplayDBFiles(path), errClaimStoreUnavailable)
	})
}

func TestReplayCustodyReadFDRules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "object")
	replayRequireOK(t, os.WriteFile(path, []byte("abc"), 0o600))
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	replayRequireOK(t, err)
	defer unix.Close(fd)
	data, err := readReplayFD(fd, 3)
	replayRequireOK(t, err)
	if string(data) != "abc" {
		t.Fatalf("data = %q", data)
	}
	_, err = readReplayFD(fd, 2)
	replayRequireErr(t, err, errClaimStoreUnavailable)
	_, err = unix.Seek(fd, 0, 0)
	replayRequireOK(t, err)
	_, err = readReplayFD(fd, 4)
	replayRequireErr(t, err, errClaimStoreUnavailable)
	_, err = readReplayFD(fd, -1)
	replayRequireErr(t, err, errReplayFormat)
	closedFD, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	replayRequireOK(t, err)
	replayRequireOK(t, unix.Close(closedFD))
	_, err = readReplayFD(closedFD, 0)
	replayRequireErr(t, err, errClaimStoreUnavailable)

}

func TestReplayCustodyCheckObjectBudgetRules(t *testing.T) {
	newCustody := func(t *testing.T) (*PrivateReplayCustody, string) {
		t.Helper()
		root := fixtureReplayRoot(t)
		custody, err := OpenPrivateReplayCustody(context.Background(), root)
		replayRequireOK(t, err)
		t.Cleanup(func() { _ = custody.Close() })
		return custody, filepath.Join(root, "objects", "v1")
	}
	validName := func(i int) string { return fmt.Sprintf("%064x", i+1) }
	t.Run("name_count_bound", func(t *testing.T) {
		custody, dir := newCustody(t)
		for i := 0; i < 31; i++ {
			replayRequireOK(t, os.WriteFile(filepath.Join(dir, validName(i)), nil, 0o600))
		}
		replayRequireOK(t, custody.checkObjectBudget(false))
		replayRequireOK(t, custody.checkObjectBudget(true))
		replayRequireOK(t, os.WriteFile(filepath.Join(dir, validName(31)), nil, 0o600))
		replayRequireErr(t, custody.checkObjectBudget(false), errClaimStoreUnsupported)
	})
	t.Run("strict_names", func(t *testing.T) {
		custody, dir := newCustody(t)
		inert := filepath.Join(dir, "inert")
		replayRequireOK(t, os.WriteFile(inert, nil, 0o600))
		replayRequireOK(t, custody.checkObjectBudget(false))
		replayRequireErr(t, custody.checkObjectBudget(true), errClaimStoreUnsupported)
		replayRequireOK(t, os.Remove(inert))
		large := filepath.Join(dir, validName(0))
		replayRequireOK(t, os.WriteFile(large, nil, 0o600))
		replayRequireOK(t, os.Truncate(large, 2<<20))
		replayRequireOK(t, custody.checkObjectBudget(true))
		replayRequireOK(t, os.Truncate(large, 2<<20+1))
		replayRequireErr(t, custody.checkObjectBudget(true), errClaimStoreUnsupported)
		replayRequireOK(t, os.Truncate(large, 0))
		replayRequireOK(t, os.Chmod(large, 0o644))
		replayRequireErr(t, custody.checkObjectBudget(true), errClaimStoreUnsupported)
		replayRequireOK(t, os.Chmod(large, 0o600))
		savedDev := custody.rootStat.Dev
		custody.rootStat.Dev++
		replayRequireErr(t, custody.checkObjectBudget(true), errClaimStoreUnsupported)
		custody.rootStat.Dev = savedDev
	})

}

func TestReplayCustodyAllocateObjectRules(t *testing.T) {
	ctx := context.Background()
	newCustody := func(t *testing.T) (*PrivateReplayCustody, string) {
		t.Helper()
		root := fixtureReplayRoot(t)
		custody, err := OpenPrivateReplayCustody(ctx, root)
		replayRequireOK(t, err)
		t.Cleanup(func() { _ = custody.Close() })
		return custody, root
	}
	name := strings.Repeat("a", 64)
	t.Run("existing_empty_object", func(t *testing.T) {
		custody, root := newCustody(t)
		object := filepath.Join(root, "objects", "v1", name)
		replayRequireOK(t, os.WriteFile(object, nil, 0o600))
		_, _, err := custody.allocateReplayObject(ctx, name, false)
		replayRequireErr(t, err, errClaimStoreUnavailable)
		info, err := os.Stat(object)
		if err != nil || info.Size() != 0 {
			t.Fatalf("existing object changed: %v", err)
		}
	})
	t.Run("post_create_cancel", func(t *testing.T) {
		custody, root := newCustody(t)
		requestCtx, cancel := context.WithCancel(ctx)
		created := -1
		custody.allocatorAfterCreate = func(fd int) { created = fd; cancel() }
		_, _, err := custody.allocateReplayObject(requestCtx, name, false)
		custody.allocatorAfterCreate = nil
		replayRequireErr(t, err, errClaimStoreUnavailable)
		if created >= 0 {
			if err := unix.Fstat(created, new(unix.Stat_t)); !errors.Is(err, unix.EBADF) {
				t.Fatalf("created descriptor not closed: %v", err)
			}
		}
		info, err := os.Lstat(filepath.Join(root, "objects", "v1", name))
		if err != nil || info.Size() != 0 {
			t.Fatalf("canceled allocation object: %v", err)
		}
	})
	t.Run("replaced_after_qualification", func(t *testing.T) {
		custody, root := newCustody(t)
		dir := filepath.Join(root, "objects", "v1")
		target := filepath.Join(dir, name)
		created := -1
		custody.allocatorAfterCreate = func(fd int) { created = fd }
		custody.sqliteStore().allocatorTest = &replayAllocatorTestHooks{
			rollback: func(context.Context, *sql.Conn) error {
				if created < 0 {
					t.Fatal("allocation hook was not called")
				}
				replacement := filepath.Join(dir, "replacement")
				fd, err := unix.Open(replacement, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
				replayRequireOK(t, err)
				replayRequireOK(t, unix.Fchmod(fd, 0o600))
				replayRequireOK(t, unix.Dup2(fd, created))
				replayRequireOK(t, unix.Close(fd))
				replayRequireOK(t, os.Rename(replacement, target))
				return nil
			},
		}
		_, _, err := custody.allocateReplayObject(ctx, name, false)
		custody.allocatorAfterCreate = nil
		custody.sqliteStore().allocatorTest = nil
		t.Logf("replaced allocation refusal: %v", err)
		replayRequireErr(t, err, errClaimStoreUnavailable)
	})
}

func allocatorFixtureCustody(t *testing.T) (*PrivateReplayCustody, string) {
	t.Helper()
	root := fixtureReplayRoot(t)
	custody, err := OpenPrivateReplayCustody(context.Background(), root)
	replayRequireOK(t, err)
	t.Cleanup(func() { _ = custody.Close() })
	return custody, root
}

func TestReplayCustodyPublishRules(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t.Run("failed_publish_not_accepted_after_restart", func(t *testing.T) {
		for _, fault := range []replayPublicationFault{
			replayPublicationWriteShortThenFail, replayPublicationWriteFail, replayPublicationReadbackMismatch,
			replayPublicationReadbackFail, replayPublicationFileSyncFail, replayPublicationParentSyncFail,
			replayPublicationFinalCloseFail, replayPublicationReopenFail,
		} {
			custody, record, keys, frozen, root := a1ReadCustodyFixture(t)
			grant, err := custody.ReserveSealUse(ctx, frozen)
			replayRequireOK(t, err)
			custody.testPublicationFault = fault
			pub, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
			if !errors.Is(err, errClaimStoreUnavailable) || pub.descriptor.valid() {
				t.Fatalf("fault %d: publication=%t error=%v", fault, pub.descriptor.valid(), err)
			}
			fresh, err := OpenPrivateReplayCustody(ctx, root)
			replayRequireOK(t, err)
			lookup, err := fresh.LoadSyntheticClaim(ctx, record.claim)
			replayRequireOK(t, err)
			if lookup.Found() {
				t.Fatal("faulted publication left an accepted claim")
			}
			called := false
			err = fresh.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error { called = true; return nil })
			replayRequireErr(t, err, errClaimStoreNotFound)
			if called {
				t.Fatal("fresh start accepted faulted object")
			}
			replayRequireOK(t, fresh.Close())
		}
	})
}

func TestReplayCustodyAuthenticatedClaimRules(t *testing.T) {
	ctx := context.Background()
	t.Run("guards_and_callback", func(t *testing.T) {
		custody, record, keys, frozen, _ := a1ReadCustodyFixture(t)
		grant, err := custody.ReserveSealUse(ctx, frozen)
		replayRequireOK(t, err)
		pub, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
		replayRequireOK(t, err)
		_, created, err := custody.EstablishSyntheticClaim(ctx, frozen, pub)
		if err != nil || !created {
			t.Fatalf("establish: %t %v", created, err)
		}
		called := false
		callback := func(AuthenticatedClaimMeta, []byte) error { called = true; return nil }
		replayRequireErr(t, custody.WithAuthenticatedClaim(ctx, record.claim, keys, nil), errClaimStoreUnavailable)
		replayRequireErr(t, custody.WithAuthenticatedClaim(ctx, ClaimID{}, keys, callback), errClaimStoreUnavailable)
		replayRequireErr(t, custody.WithAuthenticatedClaim(ctx, record.claim, PrivateReplayKeys{}, callback), errClaimStoreUnavailable)
		if called {
			t.Fatal("invalid caller reached callback")
		}
		err = custody.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error { return errors.New("callback failure") })
		replayRequireErr(t, err, errClaimStoreUnavailable)
	})
	t.Run("progress_codec_refused_by_synthetic_reader", func(t *testing.T) {
		f := progressFixture(t)
		f.establish(FixturePendingBeforeAssignment)
		legacy, err := OpenPrivateReplayCustody(ctx, f.root)
		replayRequireOK(t, err)
		defer legacy.Close()
		called := false
		err = legacy.WithAuthenticatedClaim(ctx, f.base.claim, f.keys, func(AuthenticatedClaimMeta, []byte) error { called = true; return nil })
		replayRequireErr(t, err, errClaimStoreUnsupported)
		if called {
			t.Fatal("progress claim reached synthetic callback")
		}
	})
}

func TestReplayCustodyEstablishClaimAssociationRules(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		mutate func(d *replayClaimDescriptor)
	}{
		{"scope", func(d *replayClaimDescriptor) { d.scope = 2 }}, {"ref", func(d *replayClaimDescriptor) { d.ref = replayObjectRef([32]byte{9}) }}, {"binding_id", func(d *replayClaimDescriptor) { d.bindingKeyID = "Other-Binding" }},
		{"envelope_id", func(d *replayClaimDescriptor) { d.envelopeKeyID = "Other-Envelope" }}, {"intent_mac", func(d *replayClaimDescriptor) { d.intentMAC[0] ^= 1 }}, {"context_mac", func(d *replayClaimDescriptor) { d.contextMAC[0] ^= 1 }},
		{"binding_fp", func(d *replayClaimDescriptor) { d.bindingKeyFP[0] ^= 1 }}, {"envelope_fp", func(d *replayClaimDescriptor) { d.envelopeKeyFP[0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			custody, record, keys, frozen, _ := a1ReadCustodyFixture(t)
			grant, err := custody.ReserveSealUse(ctx, frozen)
			replayRequireOK(t, err)
			pub, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
			replayRequireOK(t, err)
			bad := pub
			if tc.name == "ref" {
				other, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, frozen.plaintext)
				replayRequireOK(t, err)
				grant2, err := custody.ReserveSealUse(ctx, other)
				replayRequireOK(t, err)
				pub2, err := custody.PublishSealedSynthetic(ctx, other, grant2)
				replayRequireOK(t, err)
				bad = pub2
			} else {
				tc.mutate(&bad.descriptor)
			}
			_, created, err := custody.EstablishSyntheticClaim(ctx, frozen, bad)
			replayRequireErr(t, err, errClaimStoreUnavailable)
			if created {
				t.Fatal("mismatched publication was stored")
			}
			lookup, err := custody.LoadSyntheticClaim(ctx, record.claim)
			if err != nil || lookup.Found() {
				t.Fatalf("mismatched publication stored claim: found=%t error=%v", lookup.Found(), err)
			}
		})
	}
}

func TestReplayCustodyCloseRules(t *testing.T) {
	var nilCustody *PrivateReplayCustody
	replayRequireOK(t, nilCustody.Close())
	root := fixtureReplayRoot(t)
	custody, err := OpenPrivateReplayCustody(context.Background(), root)
	replayRequireOK(t, err)
	replayRequireOK(t, custody.Close())
	replayRequireOK(t, custody.Close())
	_, err = custody.LoadSyntheticClaim(context.Background(), ClaimID{})
	replayRequireErr(t, err, errClaimStoreUnavailable)
	for _, field := range []string{"parent", "objects", "root"} {
		root := fixtureReplayRoot(t)
		custody, err := OpenPrivateReplayCustody(context.Background(), root)
		replayRequireOK(t, err)
		switch field {
		case "parent":
			custody.parentFD = -1
		case "objects":
			custody.objectsFD = -1
		case "root":
			custody.rootFD = -1
		}
		replayRequireErr(t, custody.Close(), errClaimStoreUnavailable)
	}
}

func TestReplayCustodyVerifyPayloadAndLengthRules(t *testing.T) {
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 85)
	frozen, sealed, descriptor := unclaimedReplaySealedFixture(t, record, keys)
	plain := append([]byte(nil), frozen.plaintext...)
	at := bytes.Index(plain, record.claim.caller.ref.value)
	if at < 0 {
		t.Fatal("caller bytes missing")
	}
	copy(plain[at:], bytes.Repeat([]byte{0x44}, 32))
	block, err := aes.NewCipher(keys.envelope[:])
	replayRequireOK(t, err)
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	replayRequireOK(t, err)
	changed := append(append([]byte(nil), frozen.header...), gcm.Seal(nil, nil, plain, frozen.aad)...)
	desc := descriptor
	desc.size, desc.fileSHA = int64(len(changed)), sha256.Sum256(changed)
	_, err = verifyReplayFileBytes(changed, record.claim, record.plan, keys, desc)
	replayRequireErr(t, err, errReplayFormat)
	fields, _, err := parsePrivateReplayHeader(sealed)
	replayRequireOK(t, err)
	build := func(pl, cl uint32, pad int) []byte {
		copied := append([]replayField(nil), fields...)
		copied[12].value = replayU32(pl)
		copied[13].value = replayU32(cl)
		body, err := encodeReplayObject(copied)
		replayRequireOK(t, err)
		header := binary.BigEndian.AppendUint16([]byte("ESRSENV1"), 1)
		header = binary.BigEndian.AppendUint32(header, uint32(14+len(body)))
		file := append(append(header, body...), make([]byte, pad)...)
		d := descriptor
		d.size, d.fileSHA = int64(len(file)), sha256.Sum256(file)
		_, err = verifyReplayFileBytes(file, record.claim, record.plan, keys, d)
		replayRequireErr(t, err, errReplayFormat)
		return file
	}
	pl := uint32(replayPayloadLimit + 1)
	build(pl, pl+28, int(pl+28))
	build(0, 28, 28)
}

func TestReplayCustodyAllocatorHookRules(t *testing.T) {
	ctx := context.Background()
	newCustody := func(t *testing.T) (*PrivateReplayCustody, string) {
		t.Helper()
		root := fixtureReplayRoot(t)
		custody, err := OpenPrivateReplayCustody(ctx, root)
		replayRequireOK(t, err)
		t.Cleanup(func() { _ = custody.Close() })
		return custody, root
	}
	objectCount := func(t *testing.T, root string) int {
		t.Helper()
		entries, err := os.ReadDir(filepath.Join(root, "objects", "v1"))
		replayRequireOK(t, err)
		return len(entries)
	}
	name := strings.Repeat("b", 64)
	t.Run("guard_failures", func(t *testing.T) {
		t.Run("invalid_name", func(t *testing.T) {
			custody, root := newCustody(t)
			_, _, err := custody.allocateReplayObject(ctx, "bad", false)
			replayRequireErr(t, err, errClaimStoreUnavailable)
			if objectCount(t, root) != 0 {
				t.Fatal("invalid name created object")
			}
		})
		t.Run("canceled_context", func(t *testing.T) {
			custody, root := newCustody(t)
			requestCtx, cancel := context.WithCancel(ctx)
			cancel()
			_, _, err := custody.allocateReplayObject(requestCtx, name, false)
			replayRequireErr(t, err, errClaimStoreUnavailable)
			if objectCount(t, root) != 0 {
				t.Fatal("canceled allocate created object")
			}
		})
		t.Run("closed_store", func(t *testing.T) {
			custody, root := newCustody(t)
			replayRequireOK(t, custody.sqliteStore().db.Close())
			_, _, err := custody.allocateReplayObject(ctx, name, false)
			replayRequireErr(t, err, errClaimStoreUnavailable)
			if objectCount(t, root) != 0 {
				t.Fatal("closed store created object")
			}
		})
		t.Run("closed_custody", func(t *testing.T) {
			custody, root := newCustody(t)
			replayRequireOK(t, custody.Close())
			_, _, err := custody.allocateReplayObject(ctx, name, false)
			replayRequireErr(t, err, errClaimStoreUnavailable)
			if objectCount(t, root) != 0 {
				t.Fatal("closed custody created object")
			}
		})
	})
	t.Run("begin_failure", func(t *testing.T) {
		custody, root := newCustody(t)
		released := 0
		custody.sqliteStore().allocatorTest = &replayAllocatorTestHooks{
			begin:            func(context.Context, *sql.Conn) error { return errors.New("begin failure") },
			beforePoolReturn: func() { released++ },
		}
		_, _, err := custody.allocateReplayObject(ctx, name, false)
		custody.sqliteStore().allocatorTest = nil
		replayRequireErr(t, err, errClaimStoreUnavailable)
		if released != 1 {
			t.Fatalf("released=%d", released)
		}
		if objectCount(t, root) != 0 {
			t.Fatal("begin failure created object")
		}
	})
	t.Run("rollback_failure", func(t *testing.T) {
		custody, root := newCustody(t)
		created := -1
		custody.allocatorAfterCreate = func(fd int) { created = fd }
		custody.sqliteStore().allocatorTest = &replayAllocatorTestHooks{
			rollback: func(context.Context, *sql.Conn) error { return errors.New("rollback failure") },
		}
		_, _, err := custody.allocateReplayObject(ctx, name, false)
		custody.allocatorAfterCreate = nil
		custody.sqliteStore().allocatorTest = nil
		replayRequireErr(t, err, errClaimStoreUnavailable)
		info, err := os.Lstat(filepath.Join(root, "objects", "v1", name))
		if err != nil || info.Size() != 0 {
			t.Fatalf("rollback object: size=%d err=%v", info.Size(), err)
		}
		if created < 0 {
			t.Fatal("allocation hook was not called")
		}
		if err := unix.Fstat(created, new(unix.Stat_t)); !errors.Is(err, unix.EBADF) {
			t.Fatalf("rollback descriptor not closed: %v", err)
		}
	})
	t.Run("after_create_write", func(t *testing.T) {
		custody, root := newCustody(t)
		created := -1
		custody.allocatorAfterCreate = func(fd int) { created = fd; _, _ = unix.Write(fd, []byte("x")) }
		_, _, err := custody.allocateReplayObject(ctx, name, false)
		custody.allocatorAfterCreate = nil
		replayRequireErr(t, err, errClaimStoreUnavailable)
		info, err := os.Lstat(filepath.Join(root, "objects", "v1", name))
		if err != nil || info.Size() != 1 {
			t.Fatalf("written object: size=%d err=%v", info.Size(), err)
		}
		if created < 0 {
			t.Fatal("allocation hook was not called")
		}
		if err := unix.Fstat(created, new(unix.Stat_t)); !errors.Is(err, unix.EBADF) {
			t.Fatalf("written descriptor not closed: %v", err)
		}
	})
}

func TestReplayCustodyPublishAndClaimRefusalRules(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	t.Run("allocation_failure_not_stored", func(t *testing.T) {
		custody, record, keys, frozen, root := a1ReadCustodyFixture(t)
		grant, err := custody.ReserveSealUse(ctx, frozen)
		replayRequireOK(t, err)
		custody.sqliteStore().allocatorTest = &replayAllocatorTestHooks{
			begin: func(context.Context, *sql.Conn) error { return errors.New("begin failure") },
		}
		pub, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
		custody.sqliteStore().allocatorTest = nil
		if !errors.Is(err, errClaimStoreUnavailable) || pub.descriptor.valid() {
			t.Fatalf("failure publication valid=%t error=%v", pub.descriptor.valid(), err)
		}
		if !grant.permit.used {
			t.Fatal("failed publish did not burn permit")
		}
		entries, err := os.ReadDir(filepath.Join(root, "objects", "v1"))
		replayRequireOK(t, err)
		if len(entries) != 0 {
			t.Fatalf("failed allocation left %d objects", len(entries))
		}
		fresh, err := OpenPrivateReplayCustody(ctx, root)
		replayRequireOK(t, err)
		defer fresh.Close()
		lookup, err := fresh.LoadSyntheticClaim(ctx, record.claim)
		replayRequireOK(t, err)
		if lookup.Found() {
			t.Fatal("failed publish stored a claim")
		}
		called := false
		err = fresh.WithAuthenticatedClaim(ctx, record.claim, keys, func(AuthenticatedClaimMeta, []byte) error { called = true; return nil })
		replayRequireErr(t, err, errClaimStoreNotFound)
		if called {
			t.Fatal("failed publish accepted callback")
		}
	})
	t.Run("synthetic_ignores_inert_names", func(t *testing.T) {
		custody, _, _, frozen, root := a1ReadCustodyFixture(t)
		replayRequireOK(t, os.WriteFile(filepath.Join(root, "objects", "v1", "inert"), nil, 0o600))
		grant, err := custody.ReserveSealUse(ctx, frozen)
		replayRequireOK(t, err)
		pub, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
		replayRequireOK(t, err)
		if !pub.descriptor.valid() {
			t.Fatal("synthetic publish did not succeed")
		}
	})
	t.Run("progress_invalid_frozen_refused", func(t *testing.T) {
		progressCtx, stop := context.WithCancel(context.Background())
		defer stop()
		f := progressFixture(t)
		lookup, err := f.custody.LookupProgressOriginal(progressCtx, f.base.claim)
		replayRequireOK(t, err)
		input, err := NewProgressOriginalInput(f.payload)
		replayRequireOK(t, err)
		frozen, err := f.custody.FreezeProgressOriginal(progressCtx, lookup, FixturePendingBeforeAssignment, f.base.plan, f.keys, input)
		replayRequireOK(t, err)
		permit, err := f.custody.ReserveProgressSealUse(progressCtx, frozen)
		replayRequireOK(t, err)
		bad := frozen
		bad.frozen.keys.valid = false
		_, err = f.custody.PublishProgressOriginal(progressCtx, bad, permit)
		replayRequireErr(t, err, errClaimStoreUnavailable)
		if !permit.permit.permit.used {
			t.Fatal("invalid progress publish did not burn permit")
		}
		entries, err := os.ReadDir(filepath.Join(f.root, "objects", "v1"))
		if err != nil || len(entries) != 0 {
			t.Fatalf("invalid publish left %d objects: %v", len(entries), err)
		}
	})
	t.Run("establish_bad_object_not_stored", func(t *testing.T) {
		custody, record, _, frozen, root := a1ReadCustodyFixture(t)
		grant, err := custody.ReserveSealUse(ctx, frozen)
		replayRequireOK(t, err)
		pub, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
		replayRequireOK(t, err)
		replayRequireOK(t, os.Remove(filepath.Join(root, filepath.FromSlash(pub.descriptor.ref))))
		_, created, err := custody.EstablishSyntheticClaim(ctx, frozen, pub)
		replayRequireErr(t, err, errClaimStoreUnavailable)
		if created {
			t.Fatal("establish with missing object stored claim")
		}
		lookup, err := custody.LoadSyntheticClaim(ctx, record.claim)
		replayRequireOK(t, err)
		if lookup.Found() {
			t.Fatal("establish with missing object left claim")
		}
	})
	t.Run("authenticated_claim_wrong_keys", func(t *testing.T) {
		custody, record, keys, frozen, _ := a1ReadCustodyFixture(t)
		grant, err := custody.ReserveSealUse(ctx, frozen)
		replayRequireOK(t, err)
		pub, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
		replayRequireOK(t, err)
		_, created, err := custody.EstablishSyntheticClaim(ctx, frozen, pub)
		replayRequireOK(t, err)
		if !created {
			t.Fatal("claim not established")
		}
		wrong, err := NewPrivateReplayKeys("Other-Binding", bytes.Repeat([]byte{0x33}, 32), "Other-Envelope", bytes.Repeat([]byte{0x44}, 32))
		replayRequireOK(t, err)
		otherFrozen, err := NewPrivateReplayFrozen(record.claim, record.plan, wrong, fixtureReplayPayload(t, record, wrong))
		replayRequireOK(t, err)
		_, err = custody.ReserveSealUse(ctx, otherFrozen)
		replayRequireOK(t, err)
		called := false
		err = custody.WithAuthenticatedClaim(ctx, record.claim, wrong, func(AuthenticatedClaimMeta, []byte) error {
			called = true
			return nil
		})
		replayRequireErr(t, err, errClaimStoreUnavailable)
		if called {
			t.Fatal("wrong keys ran callback")
		}
		invalid := keys
		invalid.valid = false
		err = custody.WithAuthenticatedClaim(ctx, record.claim, invalid, func(AuthenticatedClaimMeta, []byte) error {
			called = true
			return nil
		})
		replayRequireErr(t, err, errClaimStoreUnavailable)
		if called {
			t.Fatal("invalid keys ran callback")
		}
	})
	t.Run("open_corrupt_db_and_visible_parent", func(t *testing.T) {
		ctx := context.Background()
		root := fixtureReplayRoot(t)
		replayRequireOK(t, os.WriteFile(filepath.Join(root, "reliable-submit.sqlite3"), []byte("not sqlite"), 0o600))
		custody, err := OpenPrivateReplayCustody(ctx, root)
		replayRequireErr(t, err, errClaimStoreCorrupt)
		if custody != nil {
			t.Fatal("corrupt DB opened custody")
		}
		custody, _, _, _, _ = a1ReadCustodyFixture(t)
		parent := filepath.Join(filepath.Dir(custody.rootPath), "synthetic", "objects", "v1")
		replayRequireOK(t, os.Rename(parent, parent+"-old"))
		replayRequireOK(t, os.Mkdir(parent, 0o700))
		replayRequireErr(t, custody.checkParents(), errClaimStoreUnavailable)
	})
}

type replayRootReplaceContext struct {
	context.Context
	once    sync.Once
	mu      sync.Mutex
	step    func() error
	ran     bool
	stepErr error
}

func (c *replayRootReplaceContext) runStep() {
	c.once.Do(func() {
		err := c.step()
		c.mu.Lock()
		c.ran, c.stepErr = true, err
		c.mu.Unlock()
	})
}

func (c *replayRootReplaceContext) Err() error {
	c.runStep()
	return c.Context.Err()
}

func (c *replayRootReplaceContext) Done() <-chan struct{} {
	c.runStep()
	return c.Context.Done()
}

func (c *replayRootReplaceContext) result() (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ran, c.stepErr
}

func TestReplayCustodyOpenRefusesReplacedRoot(t *testing.T) {
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := fixtureReplayRoot(t)
	detached := root + "-detached"
	ctx := &replayRootReplaceContext{Context: base}
	ctx.step = func() error {
		if err := os.Rename(root, detached); err != nil {
			return err
		}
		return os.Mkdir(root, 0o700)
	}
	custody, err := OpenPrivateReplayCustody(ctx, root)
	t.Logf("replaced root refusal: %v", err)
	if custody != nil {
		_ = custody.Close()
		t.Fatal("replaced root returned custody")
	}
	replayRequireErr(t, err, errClaimStoreUnavailable)
	ran, stepErr := ctx.result()
	if !ran || stepErr != nil {
		t.Fatalf("root replacement step: ran=%t error=%v", ran, stepErr)
	}
}

type replayPublishStepStore struct {
	claimStore
	t    *testing.T
	seed uint64
	step func()
}

func (s *replayPublishStepStore) reserveReplaySealUse(ctx context.Context, keys PrivateReplayKeys,
	frozenDigest [32]byte, isolatedLifetimeProfile bool) (*privateSealPermit, error) {
	permit, err := s.claimStore.reserveReplaySealUse(ctx, keys, frozenDigest, isolatedLifetimeProfile)
	if permit != nil {
		permit.issuer = s
	}
	return permit, err
}

func (s *replayPublishStepStore) reserveReplaySealUseWithScope(ctx context.Context, keys PrivateReplayKeys,
	frozenDigest [32]byte, isolatedLifetimeProfile bool, operational *PrivateReplayFrozen) (*privateSealPermit, error) {
	permit, err := s.claimStore.reserveReplaySealUseWithScope(ctx, keys, frozenDigest, isolatedLifetimeProfile, operational)
	if permit != nil {
		permit.issuer = s
	}
	return permit, err
}

func (s *replayPublishStepStore) consumeReplaySealPermit(ctx context.Context, keys PrivateReplayKeys,
	frozenDigest [32]byte, permit *privateSealPermit) error {
	accepted := permit.consume(s, keys.envelopeID, keys.envelopeFP, frozenDigest)
	if !keys.valid || !accepted {
		return errClaimStoreUnavailable
	}
	if err := s.claimStore.checkOriginalReplayKeys(ctx, keys, true); err != nil {
		return errClaimStoreUnavailable
	}
	if s.step != nil {
		step := s.step
		s.step = nil
		step()
	}
	cryptotest.SetGlobalRandom(s.t, s.seed)
	return nil
}

func openReplayPublishStepCustody(t *testing.T, root string, seed uint64, step func()) (*PrivateReplayCustody, *replayPublishStepStore) {
	t.Helper()
	custody, err := OpenPrivateReplayCustody(context.Background(), root)
	replayRequireOK(t, err)
	t.Cleanup(func() { _ = custody.Close() })
	wrapper := &replayPublishStepStore{claimStore: custody.store, t: t, seed: seed, step: step}
	custody.store = wrapper
	return custody, wrapper
}

func publishReplaySealedBytes(t *testing.T, root string, frozen PrivateReplayFrozen, seed uint64) []byte {
	t.Helper()
	custody, _ := openReplayPublishStepCustody(t, root, seed, nil)
	grant, err := custody.ReserveSealUse(context.Background(), frozen)
	if err != nil || grant.permit == nil {
		t.Fatalf("reserve publication permit: %v", err)
	}
	pub, err := custody.PublishSealedSynthetic(context.Background(), frozen, grant)
	replayRequireOK(t, err)
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(pub.descriptor.ref)))
	replayRequireOK(t, err)
	return raw
}

func TestReplayCustodyPublishRefusesReplacedFile(t *testing.T) {
	const seed = uint64(0x5eed)
	record, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 86)
	frozen, err := NewPrivateReplayFrozen(record.claim, record.plan, keys, fixtureReplayPayload(t, record, keys))
	replayRequireOK(t, err)
	basename := fmt.Sprintf("%x", frozen.objectID)
	t.Run("descriptor_replaced_during_write", func(t *testing.T) {
		firstRoot := fixtureReplayRoot(t)
		sealed := publishReplaySealedBytes(t, firstRoot, frozen, seed)
		root := fixtureReplayRoot(t)
		allocatedFD := -1
		stepRan := false
		step := func() {
			stepRan = true
			path := filepath.Join(root, "objects", "v1", basename)
			replayRequireOK(t, os.WriteFile(path, sealed, 0o600))
			if allocatedFD < 0 {
				t.Fatal("allocation descriptor was not observed")
			}
			replacement := filepath.Join(root, "objects", "v1", "replacement")
			fd, err := unix.Open(replacement, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
			replayRequireOK(t, err)
			replayRequireOK(t, unix.Fchmod(fd, 0o600))
			replayRequireOK(t, unix.Dup2(fd, allocatedFD))
			replayRequireOK(t, unix.Close(fd))
		}
		custody, _ := openReplayPublishStepCustody(t, root, seed, step)
		custody.allocatorAfterCreate = func(fd int) { allocatedFD = fd }
		grant, err := custody.ReserveSealUse(context.Background(), frozen)
		if err != nil || grant.permit == nil {
			t.Fatalf("reserve publication permit: %v", err)
		}
		pub, err := custody.PublishSealedSynthetic(context.Background(), frozen, grant)
		t.Logf("replaced descriptor refusal: %v", err)
		replayRequireErr(t, err, errClaimStoreUnavailable)
		if !stepRan || pub.descriptor.valid() {
			t.Fatalf("replaced descriptor: stepRan=%t valid=%t error=%v", stepRan, pub.descriptor.valid(), err)
		}
	})
	t.Run("visible_file_renamed_during_write", func(t *testing.T) {
		firstRoot := fixtureReplayRoot(t)
		sealed := publishReplaySealedBytes(t, firstRoot, frozen, seed)
		root := fixtureReplayRoot(t)
		stepRan := false
		step := func() {
			stepRan = true
			path := filepath.Join(root, "objects", "v1", basename)
			replayRequireOK(t, os.Rename(path, path+".detached"))
			replayRequireOK(t, os.WriteFile(path, sealed, 0o600))
		}
		custody, _ := openReplayPublishStepCustody(t, root, seed, step)
		grant, err := custody.ReserveSealUse(context.Background(), frozen)
		if err != nil || grant.permit == nil {
			t.Fatalf("reserve publication permit: %v", err)
		}
		pub, err := custody.PublishSealedSynthetic(context.Background(), frozen, grant)
		t.Logf("renamed visible file refusal: %v", err)
		replayRequireErr(t, err, errClaimStoreUnavailable)
		if !stepRan || pub.descriptor.valid() {
			t.Fatalf("renamed visible file: stepRan=%t valid=%t error=%v", stepRan, pub.descriptor.valid(), err)
		}
	})
}
