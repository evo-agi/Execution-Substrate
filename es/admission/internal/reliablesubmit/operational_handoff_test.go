package reliablesubmit

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOperationalHandoffMigrationCompatibility(t *testing.T) {
	t.Run("IndependentScope3Wire", testOperationalOriginalWireVector)
	for _, fixture := range []struct {
		name    string
		version int
	}{
		{"bootstrap", 0},
		{"initial", 1},
		{"operation-replay", 2},
		{"original-custody", 3},
		{"fixture-progress", 4},
		{"operational-handoff", 5},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			ctx := context.Background()
			path := fixtureMigrationPath(t, fixture.name)
			beforeLegacy := fixtureSchemaVersion(t, path, fixture.version)
			store, err := openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: path})
			if err != nil {
				t.Fatal(err)
			}
			var version, count int
			if err := store.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != sqliteClaimStoreSchemaVersion {
				t.Fatalf("schema = %d, err = %v", version, err)
			}
			if err := store.db.QueryRowContext(ctx, "SELECT count(*) FROM reliable_submit_migrations").Scan(&count); err != nil || count != sqliteClaimStoreSchemaVersion {
				t.Fatalf("ledger rows = %d, err = %v", count, err)
			}
			if fixture.version > 0 && !reflect.DeepEqual(beforeLegacy, fixtureLegacyProjection(t, store.db, sqliteClaimStoreSchemaVersion)) {
				t.Fatal("migration changed the carried legacy row")
			}
			if err := store.close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: path})
			if err != nil {
				t.Fatal(err)
			}
			if err := reopened.close(); err != nil {
				t.Fatal(err)
			}
		})
	}

	t.Run("MixedLedgerRefuses", func(t *testing.T) {
		ctx := context.Background()
		path := fixtureMigrationPath(t, "mixed")
		fixtureSchemaVersion(t, path, 5)
		raw := openNonmigratingSQLiteFixture(t, path)
		if _, err := raw.db.Exec("DELETE FROM reliable_submit_migrations WHERE version=5"); err != nil {
			t.Fatal(err)
		}
		if err := raw.close(); err != nil {
			t.Fatal(err)
		}
		store, err := openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: path})
		if store != nil || !errors.Is(err, errClaimStoreUnsupported) && !errors.Is(err, errClaimStoreCorrupt) {
			t.Fatalf("mixed schema opened: %v", err)
		}
	})
}

type operationalStoreFixture struct {
	t          *testing.T
	root, path string
	c          *OperationalCustody
	base       durableClaimRecord
	keys       PrivateReplayKeys
	token      OperationalAdmissionToken
}

// The store fixture's admission identity. The installation equals the one
// the fixture payload carries in its deployment leaf.
var (
	operationalStoreFixtureInstallation = [32]byte(bytes.Repeat([]byte{23}, 32))
	operationalStoreFixtureDigest       = [32]byte(bytes.Repeat([]byte{41}, 32))
)

const operationalStoreFixtureEpoch uint64 = 1

// newOperationalStoreFixture opens a provisioned domain and commissions its
// admission row at generation 1.
func newOperationalStoreFixture(t *testing.T, root string) *operationalStoreFixture {
	t.Helper()
	f := newUncommissionedOperationalStoreFixture(t, root)
	token, err := f.c.CommissionOperationalAdmission(context.Background(), operationalStoreFixtureInstallation, operationalStoreFixtureEpoch, operationalStoreFixtureDigest, operationalStoreFixtureFloor)
	if err != nil || !token.Valid() {
		t.Fatalf("commission fixture admission: %v", err)
	}
	f.token = token
	return f
}

func newUncommissionedOperationalStoreFixture(t *testing.T, root string) *operationalStoreFixture {
	t.Helper()
	ctx := context.Background()
	synthetic, err := OpenPrivateReplayCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	keys := fixtureReplayKeys(t, 231)
	for _, k := range []struct {
		id string
		p  int
		fp [32]byte
	}{
		{keys.bindingID, 1, keys.bindingFP}, {keys.envelopeID, 2, keys.envelopeFP},
	} {
		if _, err := synthetic.sqliteStore().db.Exec("INSERT INTO reliable_submit_key_registry VALUES (?,?,?,1)", k.id, k.p, k.fp[:]); err != nil {
			t.Fatal(err)
		}
	}
	if err := synthetic.Close(); err != nil {
		t.Fatal(err)
	}
	c, err := OpenProvisionedOperationalCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	base, _ := syntheticReplayRecordFixture(t)
	return &operationalStoreFixture{t: t, root: root, path: filepath.Join(root, "reliable-submit.sqlite3"), c: c, base: base, keys: keys}
}

// This independent test vector uses the fixture's existing scalar/object
// construction, with operational deployment and scope leaves supplied anew.
func operationalFixturePayload(t *testing.T, base durableClaimRecord, keys PrivateReplayKeys, root string) []byte {
	t.Helper()
	f := progressVectorFields(t, fixtureReplayPayload(t, base, keys)[14:])
	realm := [][]byte{[]byte{0, 1}, bytes.Repeat([]byte{23}, 32), binary.BigEndian.AppendUint64(nil, 1), bytes.Repeat([]byte{24}, 32),
		bytes.Repeat([]byte{25}, 32), []byte("127.0.0.1"), []byte{0x11, 0x22}, []byte("global"), []byte("dc1"), []byte("es-operational-v1"),
		[]byte(root + "/stage"), []byte(root + "/results"), bytes.Repeat([]byte{26}, 32), bytes.Repeat([]byte{27}, 32)}
	placement := progressVectorFields(t, f[6])
	placement[0], placement[1], placement[2] = realm[10], realm[11], realm[8]
	f[6] = progressVectorObject(placement...)
	digest := bytes.Repeat([]byte{28}, 32)
	f[5] = progressVectorObject([]byte("fixture@sha256:"+fmtHex(digest)), digest, []byte("owned-proof"), []byte{2}, realm[8])
	prov := progressVectorFields(t, f[7])
	prov[0], prov[4] = []byte("operational_local_v2"), []byte(`{"claims":{},"seal":{}}`)
	f[7] = progressVectorObject(prov...)
	formats := progressVectorFields(t, f[8])
	formats[3], formats[4] = []byte{0, 3}, []byte{0, 3}
	f[8] = progressVectorObject(formats...)
	f[9] = []byte{3}
	f = append(f, progressVectorObject(realm...))
	body := progressVectorObject(f...)
	header := binary.BigEndian.AppendUint16([]byte("ESRSPAY3"), 3)
	header = binary.BigEndian.AppendUint32(header, uint32(len(body)))
	return append(header, body...)
}

func TestOperationalHandoffV2CustodyStructure(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	current := operationalFixturePayload(t, f.base, f.keys, f.root)
	if _, err := operationalOriginalView(context.Background(), current); err != nil {
		t.Fatalf("fixture v2 framing refused: %v", err)
	}
	build := func(variant string, record []byte) []byte {
		fields := progressVectorFields(t, current[14:])
		provenance := progressVectorFields(t, fields[7])
		provenance[0], provenance[4] = []byte(variant), record
		fields[7] = progressVectorObject(provenance...)
		body := progressVectorObject(fields...)
		header := binary.BigEndian.AppendUint16([]byte("ESRSPAY3"), 3)
		header = binary.BigEndian.AppendUint32(header, uint32(len(body)))
		return append(header, body...)
	}
	valid := build("operational_local_v2", []byte(`{"claims":{},"seal":{}}`))
	if _, err := operationalOriginalView(context.Background(), valid); err != nil {
		t.Fatalf("bounded opaque v2 leaf refused by custody: %v", err)
	}
	if _, err := freezeReplayOriginal(operationalReplayFormat, f.base.claim, f.base.plan, f.keys, valid); err != nil {
		t.Fatalf("v2 custody freeze refused: %v", err)
	}
	// The lengths are written out: the cap is 262,144 bytes (256 KiB), and these
	// two vectors are what pins the value of OperationalEvidenceLimit.
	atCap := build("operational_local_v2", bytes.Repeat([]byte{'x'}, 262144))
	if _, err := operationalOriginalView(context.Background(), atCap); err != nil {
		t.Fatalf("evidence at the shared cap refused by custody: %v", err)
	}
	// The published v1 layout: the v1 literal with an inherited provenance
	// sequence, empty or not. Scope-3 custody refuses the literal itself.
	publishedEmpty := binary.BigEndian.AppendUint16(nil, 0)
	legacyMember := progressVectorObject([]byte("synthetic"), []byte("record"), []byte("owner"))
	legacySequence := binary.BigEndian.AppendUint16(nil, 1)
	legacySequence = binary.BigEndian.AppendUint32(legacySequence, uint32(len(legacyMember)))
	legacySequence = append(legacySequence, legacyMember...)
	for name, raw := range map[string][]byte{
		"empty leaf":                      build("operational_local_v2", nil),
		"invalid UTF8":                    build("operational_local_v2", []byte{0xff}),
		"over cap":                        build("operational_local_v2", bytes.Repeat([]byte{'x'}, 262145)),
		"unknown variant":                 build("operational_local_v3", []byte("{}")),
		"published v1 empty sequence":     build("operational_local_v1", publishedEmpty),
		"v1 nonempty sequence":            build("operational_local_v1", legacySequence),
		"v1 cannot carry opaque evidence": build("operational_local_v1", []byte("{}")),
		"v1 sequence member framing":      build("operational_local_v1", []byte{0, 1, 0, 0, 0, 8}),
		"fixture scope literal":           build("synthetic_progress_nonoperational_v1", []byte("{}")),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := operationalOriginalView(context.Background(), raw); err == nil {
				t.Fatal("invalid scope-3 provenance reached authenticated use")
			}
			if _, err := freezeReplayOriginal(operationalReplayFormat, f.base.claim, f.base.plan, f.keys, raw); err == nil {
				t.Fatal("invalid scope-3 provenance could be frozen")
			}
		})
	}
}

func (f *operationalStoreFixture) establish(base durableClaimRecord) OperationalDisposition {
	f.t.Helper()
	raw := operationalFixturePayload(f.t, base, f.keys, f.root)
	return f.c.EstablishOperational(context.Background(), base.claim, base.plan, f.keys, raw, f.token).Disposition()
}

func (f *operationalStoreFixture) borrow(c *OperationalCustody, base durableClaimRecord, use func(*OperationalAccess, OperationalProjection)) OperationalDisposition {
	f.t.Helper()
	raw := operationalFixturePayload(f.t, base, f.keys, f.root)
	intent := progressVectorFields(f.t, raw[14:])[1]
	return c.WithOperationalOriginal(context.Background(), base.claim, f.keys, intent, OperationalRetainedRead,
		func(view *OperationalOriginalView) (OperationalOriginalMatch, error) {
			fields, err := view.Fields()
			if err != nil || len(fields) != 11 {
				f.t.Fatalf("borrowed original invalid: %v", err)
			}
			return MatchOperationalOriginal(base.claim, base.plan, raw)
		}, use).Disposition()
}

func operationalTestMutation(t *testing.T) OperationalMutation {
	t.Helper()
	m, err := NewOperationalMutation()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// testOperationalQualification models a process that holds whatever token
// the store currently has. Tests of the fence present an explicit token with
// testOperationalQualificationWith instead.
func testOperationalQualification(a *OperationalAccess) OperationalQualification {
	return func(current OperationalAdmissionToken) (OperationalOriginalMatch, error) {
		return OperationalOriginalMatch{claim: a.record.claim, plan: a.record.plan, digest: a.digest, admission: current}, nil
	}
}

func testOperationalQualificationWith(a *OperationalAccess, held OperationalAdmissionToken) OperationalQualification {
	return func(OperationalAdmissionToken) (OperationalOriginalMatch, error) {
		return OperationalOriginalMatch{claim: a.record.claim, plan: a.record.plan, digest: a.digest, admission: held}, nil
	}
}

// testStageEntry is one folder (tag 1) or file (tag 2) of a synthetic stage.
type testStageEntry struct {
	name string
	tag  byte
	mode uint32
}

// testRunStage is every folder and file ES stages for a run.
var testRunStage = []testStageEntry{
	{"payload", 1, 0o750}, {"payload/artifact.tar.gz", 2, 0o600},
	{"run", 1, 0o750}, {"run/platform", 1, 0o750}, {"run/platform/es-runtime-support", 2, 0o750}, {"run/result", 1, 0o750},
}

func testOperationalStagePreimage(p OperationalProjection) []byte {
	return testOperationalStagePreimageOf(p, testRunStage)
}

func testOperationalStagePreimageOf(p OperationalProjection, entries []testStageEntry) []byte {
	// These descriptors are synthetic storage operands. The admission tests
	// prove real held descriptors before issuing any sender.
	buf := append([]byte("ESOHSTG2"), p.original[:]...)
	frame := func(data []byte) { buf = append(binary.BigEndian.AppendUint32(buf, uint32(len(data))), data...) }
	frame([]byte(p.run))
	buf = append(buf, p.intent[:]...)
	project := [32]byte{32}
	buf = append(buf, project[:]...)
	metadata := func(tag byte, mode uint32) {
		buf = append(buf, tag)
		buf = binary.BigEndian.AppendUint32(buf, 501)
		buf = binary.BigEndian.AppendUint32(buf, 20)
		buf = binary.BigEndian.AppendUint32(buf, mode)
	}
	metadata(1, 0o750)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(entries)))
	for i, entry := range entries {
		frame([]byte(entry.name))
		metadata(entry.tag, entry.mode)
		var digest [32]byte
		var length uint64
		if entry.tag == 2 {
			digest = sha256.Sum256([]byte{byte(i)})
			length = 1
		}
		buf = append(binary.BigEndian.AppendUint64(buf, length), digest[:]...)
	}
	return buf
}

// A row at revision 3 has no stamp and takes any well-formed stage. A row at
// revision 4 has the stamp of a stopped attempt, and only a stage that
// measures the same ref goes on to the marker. No other revision binds one.
func TestOperationalStageBindsToTheRetainedStamp(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	bind := func(a *OperationalAccess, p OperationalProjection, project, locator [32]byte, raw []byte) (*OperationalStageProof, error) {
		return a.BindOperationalStage(p, project, locator, raw, func() ([]byte, error) { return bytes.Clone(raw), nil })
	}
	project, locator := [32]byte{32}, [32]byte{31}
	if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
		held := OperationalAdmissionToken{installation: operationalStoreFixtureInstallation, epoch: operationalStoreFixtureEpoch,
			generation: 1, digest: operationalStoreFixtureDigest}
		for revision := int64(1); revision <= 5; revision++ {
			p = operationalDriveTo(t, a, p, revision, held)
			// The cut before the stage takes the same two revisions: no row
			// without its intent, and none that has the marker.
			cut := a.Prestage(context.Background(), p, testOperationalQualificationWith(a, held)).Disposition()
			if want := revision == 3 || revision == 4; (cut == OperationalNoChange) != want {
				t.Fatalf("revision %d: the cut before the stage: %d", revision, cut)
			}
			same := testOperationalStagePreimage(p)
			// The same layout with other contents: the last file's digest differs.
			other := bytes.Clone(same)
			other[len(other)-93] ^= 1
			if !validOperationalStagePreimage(p, project, other) && revision >= 3 {
				t.Fatal("the other stage is not well formed")
			}
			stage, err := bind(a, p, project, locator, same)
			if want := revision == 3 || revision == 4; (err == nil) != want || (stage != nil) != want {
				t.Fatalf("revision %d: the measured stage: %v", revision, err)
			}
			stage, err = bind(a, p, project, locator, other)
			if want := revision == 3; (err == nil) != want || (stage != nil) != want {
				t.Fatalf("revision %d: another stage: %v", revision, err)
			}
			for name, refused := range map[string]func() (*OperationalStageProof, error){
				"another project":   func() (*OperationalStageProof, error) { return bind(a, p, [32]byte{33}, locator, same) },
				"no project":        func() (*OperationalStageProof, error) { return bind(a, p, [32]byte{}, locator, same) },
				"another locator":   func() (*OperationalStageProof, error) { return bind(a, p, project, [32]byte{33}, same) },
				"no locator":        func() (*OperationalStageProof, error) { return bind(a, p, project, [32]byte{}, same) },
				"no second measure": func() (*OperationalStageProof, error) { return a.BindOperationalStage(p, project, locator, same, nil) },
			} {
				if stage, err := refused(); err == nil || stage != nil {
					t.Fatalf("revision %d: a stage with %s was bound", revision, name)
				}
			}
		}
	}) != OperationalCurrent {
		t.Fatal("borrow")
	}
}

// The preimage of a stage ref is exactly the layout the handoff document
// names. Every byte of it but a file's length and digest is fixed by the row
// and the layout, so any other value is refused.
func TestOperationalStagePreimageIsTheOneLayout(t *testing.T) {
	p := OperationalProjection{original: [32]byte{1}, run: "esoh-run", intent: [32]byte{2}}
	project := [32]byte{32}
	raw := testOperationalStagePreimage(p)
	if !validOperationalStagePreimage(p, project, raw) {
		t.Fatal("the real layout is refused")
	}
	for name, changed := range map[string][]byte{
		"nothing": nil, "a byte less": raw[:len(raw)-1], "a byte more": append(bytes.Clone(raw), 0),
		"the earlier label": bytes.Replace(raw, []byte("ESOHSTG2"), []byte("ESOHSTG1"), 1),
		"only the prefix":   raw[:8+32+4+len(p.run)+64],
	} {
		if validOperationalStagePreimage(p, project, changed) {
			t.Fatalf("%s is accepted", name)
		}
	}
	// Where the lengths, digests, owners and groups are. The root's owner and
	// group are free, and every entry repeats them.
	prefix := 8 + 32 + 4 + len(p.run) + 64
	owners := map[int]bool{}
	for i := 1; i < 9; i++ {
		owners[prefix+i] = true
	}
	free := map[int]bool{}
	at := prefix + 13 + 2
	for _, entry := range []struct {
		name string
		file bool
	}{{"payload", false}, {"payload/artifact.tar.gz", true}, {"run", false}, {"run/platform", false}, {"run/platform/es-runtime-support", true}, {"run/result", false}} {
		at += 4 + len(entry.name) + 13
		for i := 0; i < 40; i++ {
			free[at+i] = entry.file
		}
		at += 40
	}
	if at != len(raw) {
		t.Fatalf("layout ends at %d of %d bytes", at, len(raw))
	}
	for i := range raw {
		changed := bytes.Clone(raw)
		changed[i] ^= 0x80
		if got := validOperationalStagePreimage(p, project, changed); got && !free[i] {
			t.Fatalf("another value at byte %d (owner %t) is accepted", i, owners[i])
		}
	}
	// The same owner and group everywhere is another commissioned owner.
	owned := bytes.ReplaceAll(raw, []byte{0, 0, 1, 245, 0, 0, 0, 20}, []byte{0, 0, 1, 246, 0, 0, 0, 21})
	if !validOperationalStagePreimage(p, project, owned) {
		t.Fatal("another owner of the whole stage is refused")
	}
}

// A stage is bound only with exactly the folders and files ES stages for every
// run. The certificate files ES once staged for a run that logged in to Vault
// are refused, each alone and both together, wherever they stand.
func TestOperationalStagePreimageHoldsOnlyWhatEveryRunHas(t *testing.T) {
	p := OperationalProjection{original: [32]byte{41}, run: operationalRunName([32]byte{42}), intent: [32]byte{43}}
	project := [32]byte{32}
	valid := testOperationalStagePreimage(p)
	if !validOperationalStagePreimage(p, project, valid) {
		t.Fatal("the stage of every run is refused")
	}
	// The number of entries stands after the metadata of the stage's root.
	count := len("ESOHSTG2") + 32 + 4 + len(p.run) + 32 + 32 + 13
	if got := binary.BigEndian.Uint16(valid[count:]); int(got) != len(testRunStage) {
		t.Fatalf("the test reads %d entries at byte %d, want %d", got, count, len(testRunStage))
	}
	ca := testStageEntry{"run/platform/workload-ca-bundle.pem", 2, 0o640}
	vaultCA := testStageEntry{"run/platform/workload-vault-ca.pem", 2, 0o640}
	for at := 0; at <= len(testRunStage); at++ {
		for _, extra := range [][]testStageEntry{{ca}, {vaultCA}, {ca, vaultCA}, {vaultCA, ca}} {
			raw := testOperationalStagePreimageOf(p, slices.Insert(slices.Clone(testRunStage), at, extra...))
			if validOperationalStagePreimage(p, project, raw) {
				t.Errorf("a stage with %v at %d is accepted", extra, at)
			}
			binary.BigEndian.PutUint16(raw[count:], uint16(len(testRunStage)))
			if validOperationalStagePreimage(p, project, raw) {
				t.Errorf("a stage with %v at %d that counts only the usual entries is accepted", extra, at)
			}
		}
	}
	for at := range testRunStage {
		if validOperationalStagePreimage(p, project, testOperationalStagePreimageOf(p, slices.Delete(slices.Clone(testRunStage), at, at+1))) {
			t.Errorf("a stage without %s is accepted", testRunStage[at].name)
		}
	}
	for _, wrong := range []int{0, len(testRunStage) - 1, len(testRunStage) + 1, 1<<16 - 1} {
		raw := bytes.Clone(valid)
		binary.BigEndian.PutUint16(raw[count:], uint16(wrong))
		if validOperationalStagePreimage(p, project, raw) {
			t.Errorf("a stage with the usual entries that counts %d of them is accepted", wrong)
		}
	}
	if validOperationalStagePreimage(p, project, append(bytes.Clone(valid), 0)) {
		t.Error("a stage with a byte after its last entry is accepted")
	}
}

func testOperationalMarker(t *testing.T, a *OperationalAccess, p OperationalProjection, m OperationalMutation) *OperationalMarkerCandidate {
	t.Helper()
	raw := testOperationalStagePreimage(p)
	proof := &OperationalStageProof{access: a, projection: p, preimage: raw, ref: sha256.Sum256(raw),
		locator: [32]byte{31}, project: [32]byte{32}, measure: func() ([]byte, error) { return bytes.Clone(raw), nil }}
	proof.self = proof
	marker, err := a.BindOperationalMarker(p, m, proof)
	if err != nil {
		t.Fatal(err)
	}
	return marker
}

func operationalStoreProgress(t *testing.T, a *OperationalAccess, p OperationalProjection) OperationalProjection {
	t.Helper()
	ctx := context.Background()
	qualify := testOperationalQualification(a)
	apply := func(cmd OperationalCommand) {
		status, next := a.Apply(ctx, p, operationalTestMutation(t), cmd, qualify)
		if status != OperationalApplied {
			t.Fatalf("progress from %d: %d", p.Revision(), status)
		}
		p = next
	}
	assign, err := NewAssignOperationalRun()
	if err != nil {
		t.Fatal(err)
	}
	apply(assign)
	intent, err := a.BindOperationalIntent(p, [32]byte{31})
	if err != nil {
		t.Fatal(err)
	}
	apply(intent)
	raw := testOperationalStagePreimage(p)
	stage, err := a.BindOperationalStage(p, [32]byte{32}, [32]byte{31}, raw, func() ([]byte, error) { return bytes.Clone(raw), nil })
	if err != nil {
		t.Fatal(err)
	}
	apply(stage)
	return p
}

func TestOperationalHandoffWriterDisposition(t *testing.T) {
	t.Run("PrestageCleanupResults", testOperationalPrestageCleanupResults)
	for _, c := range []struct {
		name                string
		fault, rollback     bool
		want                OperationalDisposition
		callbacks, revision int
	}{
		{"DirectApplied", false, false, OperationalMarkerDirect, 1, 5},
		{"Rollback", true, true, OperationalDefinitelyNotApplied, 0, 4},
		{"CommitReplyLostAndConfirmed", true, false, OperationalOwnCommitConfirmed, 0, 5},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			if c.fault && f.c.ConfigureOperationalCommitFaultForProof(OperationalMark, c.rollback) != nil {
				t.Fatal("fault setup")
			}
			callbacks := 0
			out := f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
				p = operationalStoreProgress(t, a, p)
				mutation := operationalTestMutation(t)
				marker := testOperationalMarker(t, a, p, mutation)
				mint := func(OperationalProjection) { callbacks++ }
				admit := testOperationalQualification(a)
				status, _ := a.ApplyFirstMarker(context.Background(), p, mutation, marker, admit, mint)
				if status != c.want || callbacks != c.callbacks {
					t.Fatalf("disposition=%d callbacks=%d", status, callbacks)
				}
				if c.want == OperationalMarkerDirect {
					status, _ = a.ApplyFirstMarker(context.Background(), p, mutation, marker, admit, mint)
					if status != OperationalExactReplay || callbacks != 1 {
						t.Fatalf("exact marker replay=%d callbacks=%d", status, callbacks)
					}
				}
			})
			if out != OperationalCurrent {
				t.Fatalf("original lookup=%d", out)
			}
			f.borrow(f.c, f.base, func(_ *OperationalAccess, p OperationalProjection) {
				if p.Revision() != int64(c.revision) {
					t.Fatalf("retained revision %d", p.Revision())
				}
			})
		})
	}
}

func TestOperationalHandoffFirstMarkerCAS(t *testing.T) {
	for _, otherWins := range []bool{false, true} {
		t.Run(fmt.Sprintf("SecondHandleWins-%t", otherWins), func(t *testing.T) {
			ctx := context.Background()
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			other, err := OpenProvisionedOperationalCustody(ctx, f.root)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) { operationalStoreProgress(t, a, p) })
			chosen, loser := f.c, other
			if otherWins {
				chosen, loser = other, f.c
			}
			senders := 0
			if f.borrow(loser, f.base, func(a *OperationalAccess, stale OperationalProjection) {
				if stale.Revision() != 4 {
					t.Fatal("missing shared predecessor")
				}
				admit := testOperationalQualification(a)
				count := func(OperationalProjection) { senders++ }
				f.borrow(chosen, f.base, func(b *OperationalAccess, p OperationalProjection) {
					mutation := operationalTestMutation(t)
					marker := testOperationalMarker(t, b, p, mutation)
					k, _ := b.ApplyFirstMarker(ctx, p, mutation, marker, testOperationalQualification(b), count)
					if k != OperationalMarkerDirect {
						t.Fatalf("writer did not win: %d", k)
					}
				})
				mutation := operationalTestMutation(t)
				marker := testOperationalMarker(t, a, stale, mutation)
				k, _ := a.ApplyFirstMarker(ctx, stale, mutation, marker, admit, count)
				if k != OperationalStale || senders != 1 {
					t.Fatalf("second marker disposition=%d senders=%d", k, senders)
				}
			}) != OperationalCurrent {
				t.Fatal("first read failed")
			}
		})
	}
}

func TestOperationalHandoffKeyCutsAndCapacity(t *testing.T) {
	testOperationalReservationAndObjectBudget(t)
	t.Run("RetiredPairCannotGrantNewObject", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if err := f.c.base.store.transitionReplayKeyState(context.Background(), f.keys.bindingID, replayKeyStateRetired); err != nil {
			t.Fatal(err)
		}
		if f.establish(f.base) != OperationalRefused {
			t.Fatal("retired key granted a new original")
		}
		entries, err := os.ReadDir(filepath.Join(f.root, "objects", "v1"))
		if err != nil || len(entries) != 0 {
			t.Fatalf("refusal created residue: %d %v", len(entries), err)
		}
	})
	t.Run("ExistingKeyAtFourSlotCapacity", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if f.establish(f.base) != OperationalApplied {
			t.Fatal("initial claim")
		}
		for i := 1; i <= 4; i++ {
			boot := f.base
			boot.claim = mustPrivateClaimID(t, boot.claim.caller, mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{byte(i + 181)}, 32)))
			expected := OperationalApplied
			if i == 4 {
				expected = OperationalRefused
			}
			if actual := f.establish(boot); actual != expected {
				t.Fatalf("capacity %d: %d", i, actual)
			}
		}
		if f.establish(f.base) != OperationalOccupied || f.borrow(f.c, f.base, func(_ *OperationalAccess, p OperationalProjection) {
			if p.Revision() != 1 {
				t.Fatal("occupied state changed")
			}
		}) != OperationalCurrent {
			t.Fatal("existing classification lost at capacity")
		}
	})
	t.Run("ScopeScopedRunCollision", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if f.establish(f.base) != OperationalApplied {
			t.Fatal("first establish")
		}
		base := f.base
		base.claim = mustPrivateClaimID(t, base.claim.caller, mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{173}, 32)))
		if f.establish(base) != OperationalApplied {
			t.Fatal("second establish")
		}
		cmd, err := NewAssignOperationalRun()
		if err != nil {
			t.Fatal(err)
		}
		for i, row := range []durableClaimRecord{f.base, base} {
			f.borrow(f.c, row, func(a *OperationalAccess, p OperationalProjection) {
				k, out := a.Apply(context.Background(), p, operationalTestMutation(t), cmd, testOperationalQualification(a))
				if i == 0 && k != OperationalApplied || i == 1 && (k == OperationalApplied || out.Revision() != 0) {
					t.Fatalf("same scoped run decision=%d on claim %d", k, i)
				}
			})
		}
		f.borrow(f.c, base, func(_ *OperationalAccess, p OperationalProjection) {
			if p.Revision() != 1 {
				t.Fatal("colliding row assigned")
			}
		})
	})
}

func TestOperationalHandoffSchema4BinaryRefusesSchema5(t *testing.T) {
	probe := os.Getenv("ES_REPLAY_SCHEMA4_PROBE")
	if probe == "" {
		t.Fatal("authenticated schema-4 opener is required")
	}
	root := fixtureReplayRoot(t)
	path := filepath.Join(root, "reliable-submit.sqlite3")
	legacy, _ := syntheticReplayRecordFixture(t)
	_, sealed, descriptor := unclaimedReplaySealedFixture(t, legacy, fixtureReplayKeys(t, 61))
	legacy, err := newReplayDurableClaimRecord(legacy.claim, legacy.plan, descriptor, legacy.createdAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, descriptor.ref), sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	seedProgressMigrationV3WithOriginal(t, path, legacy)
	progress := legacy
	progress.claim = mustPrivateClaimID(t, legacy.claim.caller, mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{64}, 32)))
	seedHistoricalSchema4Progress(t, root, path, progress, fixtureReplayKeys(t, 62))
	f := newOperationalStoreFixture(t, root)
	if f.establish(legacy) != OperationalOccupied || f.borrow(f.c, legacy, func(_ *OperationalAccess, _ OperationalProjection) {
		t.Fatal("legacy claim was projected through the operational original")
	}) != OperationalRefused {
		t.Fatal("legacy caller/key occupation was not preserved")
	}
	f.base.claim = mustPrivateClaimID(t, legacy.claim.caller, mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{65}, 32)))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("populate operational original")
	}
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	before := replayLogicalWitness(t, path, 0)
	if before.version != sqliteClaimStoreSchemaVersion || before.digest != sqliteSchema7SHA256 || len(before.claims) != 5 ||
		len(before.ledger) != sqliteClaimStoreSchemaVersion || len(before.keys) != 8 || len(before.grants) != 4 {
		t.Fatalf("incomplete target schema=%d claims=%d ledger=%d keys=%d grants=%d", before.version, len(before.claims), len(before.ledger), len(before.keys), len(before.grants))
	}
	snapshot := func() map[string][]byte {
		t.Helper()
		result := map[string][]byte{}
		dir := filepath.Join(root, "objects", "v1")
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 3 {
			t.Fatalf("sealed objects=%d error=%v", len(entries), err)
		}
		for _, d := range entries {
			b, err := os.ReadFile(filepath.Join(dir, d.Name()))
			if err != nil {
				t.Fatal(err)
			}
			result[d.Name()] = b
		}
		return result
	}
	objects := snapshot()
	physical := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			name := path + suffix
			info, err := os.Lstat(name)
			if os.IsNotExist(err) {
				out[suffix] = "absent"
				continue
			}
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
				t.Fatalf("unqualified physical fixture for %q: %v", suffix, err)
			}
			payload, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			// This opener turns the write-ahead log on before it reads the
			// schema version. That changes these fields of the header: the
			// write and read version, the change counter and its copy. It
			// also deletes the empty journal.
			if suffix == "-journal" && len(payload) == 0 {
				out[suffix] = "absent"
				continue
			}
			if suffix == "" && len(payload) >= 100 {
				for _, field := range [][]byte{payload[18:20], payload[24:28], payload[92:96]} {
					clear(field)
				}
			}
			sys, ok := info.Sys().(*syscall.Stat_t)
			if !ok || sys.Nlink != 1 || sys.Uid != uint32(os.Getuid()) || sys.Gid != uint32(os.Getgid()) {
				t.Fatalf("unqualified owner or identity for %q", suffix)
			}
			out[suffix] = fmt.Sprintf("size=%d digest=%x mode=%o device=%d inode=%d links=%d", len(payload), sha256.Sum256(payload), info.Mode().Perm(), sys.Dev, sys.Ino, sys.Nlink)
		}
		return out
	}
	fileBefore := physical()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, probe, "-test.run=^TestPreviousSchema4OpenerProbe$", "-test.v")
	cmd.Env = append(os.Environ(), "ES_REPLAY_SCHEMA4_TARGET="+path)
	output, err := cmd.CombinedOutput()
	fileAfter := physical()
	t.Logf("quiescent old opener cuts main/WAL/SHM/journal: before=%v after=%v", fileBefore, fileAfter)
	if !reflect.DeepEqual(fileBefore, fileAfter) {
		t.Error("old opener changed quiescent physical state")
	}
	if err != nil || !strings.Contains(string(output), "SCHEMA4_REFUSED_SCHEMA5") ||
		!strings.Contains(string(output), "--- PASS: TestPreviousSchema4OpenerProbe") {
		t.Fatalf("old opener exit: %v: %s", err, output)
	}
	if !reflect.DeepEqual(before, replayLogicalWitness(t, path, 0)) || !reflect.DeepEqual(objects, snapshot()) {
		t.Fatal("old opener changed durable facts or sealed objects")
	}
	t.Log("SCHEMA4_REFUSED_SCHEMA5 with complete logical and sealed-object equality")
}

func TestOperationalHandoffHeldWriterExcludesPrestage(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	other, err := OpenProvisionedOperationalCustody(ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
		cmd, err := NewAssignOperationalRun()
		if err != nil {
			t.Fatal(err)
		}
		admit := testOperationalQualification(a)
		k, assigned := a.Apply(ctx, p, operationalTestMutation(t), cmd, admit)
		if k != OperationalApplied {
			t.Fatal("assign")
		}
		intent, err := a.BindOperationalIntent(assigned, [32]byte{80})
		if err != nil {
			t.Fatal(err)
		}
		k, prepared := a.Apply(ctx, assigned, operationalTestMutation(t), intent, admit)
		if k != OperationalApplied {
			t.Fatal("intent")
		}
		writer, err := other.base.sqliteStore().checkedConn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		if _, err := writer.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			t.Fatal(err)
		}
		defer writer.ExecContext(ctx, "ROLLBACK")
		blocked, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
		defer cancel()
		stageAuthorizations := 0
		cut := func(current OperationalAdmissionToken) (OperationalOriginalMatch, error) {
			stageAuthorizations++
			return admit(current)
		}
		if k := a.Prestage(blocked, prepared, cut).Disposition(); k == OperationalNoChange || stageAuthorizations != 0 {
			t.Fatalf("unsettled writer admitted a stage: %d %d", k, stageAuthorizations)
		}
		if _, err := writer.ExecContext(ctx, "ROLLBACK"); err != nil {
			t.Fatal(err)
		}
		if k := a.Prestage(ctx, prepared, cut).Disposition(); k != OperationalNoChange || stageAuthorizations != 1 {
			t.Fatalf("settled writer did not admit stage: %d %d", k, stageAuthorizations)
		}
	}) != OperationalCurrent {
		t.Fatal("original was not authenticated")
	}
}

func testOperationalReservationAndObjectBudget(t *testing.T) {
	t.Run("PersistentSharedReservationLimit", func(t *testing.T) {
		ctx := context.Background()
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		other := fixtureReplayKeys(t, 151)
		for n := 0; n < 32; n++ {
			frozenDigest := [32]byte{byte(n + 1), 141}
			if _, err := f.c.base.store.reserveReplaySealUse(ctx, other, frozenDigest, false); err != nil {
				t.Fatalf("shared reservation %d: %v", n, err)
			}
		}
		if f.establish(f.base) != OperationalRefused {
			t.Fatal("operational reservation crossed the aggregate limit")
		}
		var count int
		if err := f.c.base.sqliteStore().db.QueryRow("SELECT sum(granted_count) FROM reliable_submit_seal_use").Scan(&count); err != nil || count != 32 {
			t.Fatalf("ledger count=%d error=%v", count, err)
		}
		entries, err := os.ReadDir(filepath.Join(f.root, "objects", "v1"))
		if err != nil || len(entries) != 0 {
			t.Fatalf("ungranted original left residue: %v", err)
		}
	})
	t.Run("UnexpectedNameAndQualifiedOrphans", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			names   int
			pattern string
		}{
			{"UnexpectedName", 1, "unexpected-%d"},
			{"QualifiedOrphans", 32, "%064x"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
				dir := filepath.Join(f.root, "objects", "v1")
				for n := 1; n <= tc.names; n++ {
					if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf(tc.pattern, n)), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if f.establish(f.base) != OperationalRefused {
					t.Fatal("invalid object accounting admitted new work")
				}
				entries, err := os.ReadDir(dir)
				if err != nil || len(entries) != tc.names {
					t.Fatalf("changed retained names count=%d error=%v", len(entries), err)
				}
				var charged int
				if err := f.c.base.sqliteStore().db.QueryRow("SELECT sum(granted_count) FROM reliable_submit_seal_use").Scan(&charged); err != nil || charged != 1 {
					t.Fatalf("reservation was lost or refunded: %d, %v", charged, err)
				}
			})
		}
	})
	t.Run("IncompleteOrForeignKeyPair", func(t *testing.T) {
		for _, name := range []string{"Missing", "MismatchedFingerprint", "MixedPurpose", "Revoked"} {
			t.Run(name, func(t *testing.T) {
				f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
				var err error
				switch name {
				case "Missing":
					f.keys, err = NewPrivateReplayKeys("Unprovisioned-Binding", f.keys.binding[:], f.keys.envelopeID, f.keys.envelope[:])
				case "MismatchedFingerprint":
					f.keys, err = NewPrivateReplayKeys(f.keys.bindingID, bytes.Repeat([]byte{156}, 32), f.keys.envelopeID, f.keys.envelope[:])
				case "MixedPurpose":
					f.keys, err = NewPrivateReplayKeys(f.keys.envelopeID, f.keys.envelope[:], f.keys.bindingID, f.keys.binding[:])
				case "Revoked":
					err = f.c.base.store.transitionReplayKeyState(context.Background(), f.keys.envelopeID, replayKeyStateRevoked)
				}
				if err != nil {
					t.Fatal(err)
				}
				if f.establish(f.base) != OperationalRefused {
					t.Fatal("unqualified original key pair admitted new work")
				}
				var grants int
				if err := f.c.base.sqliteStore().db.QueryRow("SELECT count(*) FROM reliable_submit_seal_use").Scan(&grants); err != nil || grants != 0 {
					t.Fatalf("unqualified pair changed the ledger: %d, %v", grants, err)
				}
			})
		}
	})
}

func testOperationalOriginalWireVector(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	raw := operationalFixturePayload(t, f.base, f.keys, f.root)
	fields := progressVectorFields(t, raw[14:])
	frozen, err := freezeReplayOriginal(operationalReplayFormat, f.base.claim, f.base.plan, f.keys, raw)
	if err != nil {
		t.Fatal(err)
	}
	field := func(number uint16, value []byte) []byte {
		out := binary.BigEndian.AppendUint16(nil, number)
		out = append(out, 1)
		return append(binary.BigEndian.AppendUint32(out, uint32(len(value))), value...)
	}
	mac := func(domain string, items ...[]byte) []byte {
		actual := hmac.New(sha256.New, f.keys.binding[:])
		actual.Write([]byte(domain))
		for _, item := range items {
			actual.Write(item)
		}
		return actual.Sum(nil)
	}
	if !bytes.Equal(frozen.intentMAC[:], mac("ESRSINT3", field(2, fields[1]))) ||
		!bytes.Equal(frozen.contextMAC[:], mac("ESRSCTX3", field(6, fields[5]), field(7, fields[6]), field(8, fields[7]), field(11, fields[10]))) {
		t.Fatal("scope-3 commitments differ from the independent vector")
	}
	preimage := append([]byte("ESRSFRZ3"), f.keys.bindingFP[:]...)
	preimage = append(preimage, f.keys.envelopeFP[:]...)
	preimage = append(preimage, frozen.header...)
	if frozen.digest != sha256.Sum256(append(preimage, raw...)) {
		t.Fatal("scope-3 permit does not bind independent wire bytes")
	}
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("did not seal the vector")
	}
	dir := filepath.Join(f.root, "objects", "v1")
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("vector envelope count=%d error=%v", len(entries), err)
	}
	sealed, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil || len(sealed) < 54 || string(sealed[:8]) != "ESRSENV3" ||
		binary.BigEndian.Uint16(sealed[8:10]) != 3 || binary.BigEndian.Uint16(sealed[14:16]) != 14 {
		t.Fatalf("vector wrapper shape or header: %v", err)
	}
	end := binary.BigEndian.Uint32(sealed[10:14])
	if end > 4096 || uint64(end)+28 >= uint64(len(sealed)) {
		t.Fatal("vector wrapper header length")
	}
	header := sealed[:end]
	block, err := aes.NewCipher(f.keys.envelope[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := gcm.Open(nil, sealed[end:end+12], sealed[end+12:], append([]byte("ESRSAAD3"), header...))
	if err != nil || !bytes.Equal(decoded, raw) {
		t.Fatal("independent AES-GCM did not authenticate the exact vector")
	}
	for _, tc := range []struct {
		name  string
		alter func([]byte) []byte
	}{
		{"WrongScope", func(raw []byte) []byte { raw[9] = 2; return raw }},
		{"WrongMagic", func(raw []byte) []byte { raw[7] = '2'; return raw }},
		{"UnknownField", func(raw []byte) []byte { raw[17] = 12; return raw }},
		{"DuplicateField", func(raw []byte) []byte {
			next := 16 + 7 + len(fields[0])
			raw[next+1] = 1
			return raw
		}},
		{"OverflowLength", func(raw []byte) []byte { binary.BigEndian.PutUint32(raw[19:23], ^uint32(0)); return raw }},
		{"ExcessCount", func(raw []byte) []byte { binary.BigEndian.PutUint16(raw[14:16], 65535); return raw }},
		{"TrailingByte", func(raw []byte) []byte { return append(raw, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := operationalOriginalView(context.Background(), tc.alter(bytes.Clone(raw))); err == nil {
				t.Fatal("invalid operational original parsed")
			}
		})
	}
	if _, _, err := progressReplayFormat.parseHeader(sealed); err == nil {
		t.Fatal("scope-2 wrapper accepted the scope-3 object")
	}
}

func TestOperationalHandoffOpeningCapacity(t *testing.T) {
	ctx := context.Background()
	for _, count := range []int{0, 3, 4, 5} {
		t.Run(fmt.Sprintf("OperationalRows%d", count), func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			fixtureKeys := fixtureReplayKeys(t, 57)
			legacy, _ := syntheticReplayRecordFixture(t)
			legacyFrozen, err := freezeReplayOriginal(syntheticReplayFormat, legacy.claim, legacy.plan, fixtureKeys, fixtureReplayPayload(t, legacy, fixtureKeys))
			if err != nil {
				t.Fatal(err)
			}
			permit, err := f.c.base.ReserveSealUse(ctx, legacyFrozen)
			if err != nil {
				t.Fatal(err)
			}
			publication, err := f.c.base.PublishSealedSynthetic(ctx, legacyFrozen, permit)
			if err != nil {
				t.Fatal(err)
			}
			if _, established, err := f.c.base.EstablishSyntheticClaim(ctx, legacyFrozen, publication); err != nil || !established {
				t.Fatal("legacy seed", err)
			}
			for i := 0; i < count; i++ {
				base := f.base
				base.claim = mustPrivateClaimID(t, base.claim.caller, mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{byte(190 + i)}, 32)))
				if i < 4 {
					if f.establish(base) != OperationalApplied {
						t.Fatal("normal slot refused", i)
					}
					continue
				}
				if f.establish(base) != OperationalRefused {
					t.Fatal("normal writer exceeded cap")
				}
				// Provision a fully authenticated additional row as test setup without using the operational slot gate.
				raw := operationalFixturePayload(t, base, f.keys, f.root)
				frozen, err := freezeReplayOriginal(operationalReplayFormat, base.claim, base.plan, f.keys, raw)
				if err != nil {
					t.Fatal(err)
				}
				grant, err := f.c.base.store.reserveReplaySealUse(ctx, f.keys, frozen.digest, false)
				if err != nil {
					t.Fatal(err)
				}
				sealed, err := f.c.base.publishReplayOriginal(ctx, frozen, PrivateReplaySealPermit{permit: grant})
				if err != nil {
					t.Fatal(err)
				}
				mutation, err := randomOperationalMutation()
				if err != nil {
					t.Fatal(err)
				}
				r, err := newOperationalRecord(base.claim, base.plan, sealed.descriptor, time.Now(), mutation)
				if err != nil {
					t.Fatal(err)
				}
				args, err := sqliteRecordArgs(r)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.c.base.sqliteStore().db.Exec(sqliteInsertReplayClaimSQL, args...); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.c.Close(); err != nil {
				t.Fatal(err)
			}
			before := replayLogicalWitness(t, f.path, 0)
			c, err := OpenProvisionedOperationalCustody(ctx, f.root)
			if count == 5 {
				if c != nil || !errors.Is(err, errOperationalCapacity) {
					t.Fatalf("overfull store opened: %v", err)
				}
			} else if err != nil || c == nil {
				t.Fatalf("eligible store failed to open: %v", err)
			} else {
				f.c = c
				if count == 4 {
					base := f.base
					base.claim = mustPrivateClaimID(t, base.claim.caller, mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{190}, 32)))
					if f.establish(base) != OperationalOccupied || f.borrow(c, base, func(_ *OperationalAccess, p OperationalProjection) {
						if p.Revision() != 1 {
							t.Fatal("existing claim changed")
						}
					}) != OperationalCurrent {
						t.Fatal("full store lost existing claim")
					}
					unoccupied := f.base
					unoccupied.claim = mustPrivateClaimID(t, f.base.claim.caller, mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{199}, 32)))
					if status := f.establish(unoccupied); status != OperationalRefused {
						t.Fatalf("full-store new claim disposition: %d", status)
					}
				}
				if err := c.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if !reflect.DeepEqual(before, replayLogicalWitness(t, f.path, 0)) {
				t.Fatal("opening qualification changed durable state")
			}
		})
	}
}

func TestOperationalHandoffSchema5MalformedRefusal(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("fixture establishment")
	}
	db := f.c.base.sqliteStore().db
	snapshot := func() map[string][32]byte {
		t.Helper()
		original := filepath.Join(f.root, "objects", "v1")
		entries, err := os.ReadDir(original)
		if err != nil || len(entries) != 1 {
			t.Fatalf("fixture original: %v (count %d)", err, len(entries))
		}
		body, err := os.ReadFile(filepath.Join(original, entries[0].Name()))
		if err != nil {
			t.Fatal(err)
		}
		return map[string][32]byte{entries[0].Name(): sha256.Sum256(body)}
	}
	const from = " FROM reliable_submit_claims WHERE codec_version=5"
	const columns = "claim_rowid," + sqliteClaimColumns + "," + sqliteReplayColumns
	valid := func(revision claimRevision) durableClaimRecord {
		t.Helper()
		record, err := scanSQLiteClaim(db.QueryRow("SELECT " + columns + from))
		if err != nil || record.revision != revision || record.progressRowID <= 0 || !record.replay.validForScope(3) {
			t.Fatalf("unchanged fixture projection at revision %d: %v", revision, err)
		}
		return record
	}
	type invalidProjection struct{ name, field, expression string }
	refuses := func(t *testing.T, c invalidProjection) {
		t.Helper()
		fields := strings.Split(columns, ",")
		found := false
		for i, k := range fields {
			if strings.TrimSpace(k) == c.field {
				fields[i], found = c.expression, true
			}
		}
		if !found {
			t.Fatal("fixture column not present")
		}
		if c.expression == "x''" {
			var kind string
			var n, present int
			if err := db.QueryRow("SELECT typeof(x''),length(x''),x'' IS NOT NULL"+from).Scan(&kind, &n, &present); err != nil ||
				kind != "blob" || n != 0 || present != 1 {
				t.Fatalf("empty non-NULL BLOB control: %q %d %d %v", kind, n, present, err)
			}
		}
		record, err := scanSQLiteClaim(db.QueryRow("SELECT " + strings.Join(fields, ",") + from))
		if !errors.Is(err, errClaimStoreCorrupt) || record.progressRowID != 0 {
			t.Errorf("malformed row did not return corruption: %v", err)
		}
	}
	checkPhase := func(t *testing.T, revision claimRevision, cases []invalidProjection) {
		t.Helper()
		beforeRecord := valid(revision)
		before := replayLogicalWitness(t, f.path, 0)
		original := snapshot()
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) { refuses(t, c) })
		}
		if !beforeRecord.equal(valid(revision)) || !reflect.DeepEqual(before, replayLogicalWitness(t, f.path, 0)) ||
			!reflect.DeepEqual(original, snapshot()) {
			t.Fatal("read-only projections changed row, rowid, schema, ledger or original")
		}
	}
	t.Run("Unassigned", func(t *testing.T) {
		checkPhase(t, 1, []invalidProjection{
			{"WrongCodec", "codec_version", "6"}, {"WrongScope", "replay_scope", "2"},
			{"NullCommitment", "intent_commitment", "NULL"}, {"OutOfOrderStage", "staging_ref", "randomblob(32)"},
			{"TextPhysicalRow", "claim_rowid", "CAST(claim_rowid AS TEXT)"}, {"EmptyRun", "run_ref", "x''"},
			{"EmptyReceipt", "receipt_ref", "x''"}, {"EmptyIntent", "effect_intent_ref", "x''"},
			{"EmptyStamp", "staging_ref", "x''"}, {"EmptyMarker", "dispatch_ref", "x''"},
			{"EmptyObservation", "provider_observation_ref", "x''"}, {"EmptyReconciliation", "reconciliation_ref", "x''"},
			{"SizedReconciliation", "reconciliation_ref", "randomblob(32)"},
		})
	})
	ctx := context.Background()
	if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
		p = operationalStoreProgress(t, a, p)
		run := valid(4).phase.run
		if !validOperationalRun(run) || len(run.ref.value) != 69 {
			t.Fatal("fixture did not retain a 69-byte run")
		}
		t.Run("Assigned", func(t *testing.T) {
			checkPhase(t, 4, []invalidProjection{
				{"FixtureWidthRun", "run_ref", "randomblob(32)"},
				{"BadPrefixRun", "run_ref", "CAST('oops-' || substr(CAST(run_ref AS TEXT),6) AS BLOB)"},
				{"UppercaseRun", "run_ref", "CAST('esoh-A' || substr(CAST(run_ref AS TEXT),7) AS BLOB)"},
				{"NonhexRun", "run_ref", "CAST('esoh-g' || substr(CAST(run_ref AS TEXT),7) AS BLOB)"},
				{"ZeroSuffixRun", "run_ref", "CAST('esoh-' || printf('%064d',0) AS BLOB)"},
				{"ShortIntent", "effect_intent_ref", "randomblob(31)"},
				{"LongStamp", "staging_ref", "randomblob(33)"},
				{"TextStamp", "staging_ref", "CAST(hex(staging_ref) AS TEXT)"},
			})
		})
		onApplied := func(OperationalProjection) {}
		admit := testOperationalQualification(a)
		mutation := operationalTestMutation(t)
		marker := testOperationalMarker(t, a, p, mutation)
		k, marked := a.ApplyFirstMarker(ctx, p, mutation, marker, admit, onApplied)
		if k != OperationalMarkerDirect {
			t.Fatalf("fixture marker: %d", k)
		}
		project, realm := [32]byte{32}, [32]byte{31}
		preimage := binary.BigEndian.AppendUint64(a.evidenceInput(marked, project, realm), 74)
		eval := [16]byte{75}
		preimage = append(preimage, eval[:]...)
		proof, err := a.BindVerifiedOperationalObservation(marked, project, realm, preimage, replayHMAC(a.keys.binding, "ESOHEVD1", preimage))
		if err != nil {
			t.Fatal(err)
		}
		k, p = a.Apply(ctx, marked, operationalTestMutation(t), proof, nil)
		if k != OperationalApplied || !p.Receipt().Valid() {
			t.Fatalf("fixture acceptance: %d", k)
		}
	}) != OperationalCurrent {
		t.Fatal("fixture original was not borrowed")
	}
	t.Run("Accepted", func(t *testing.T) {
		checkPhase(t, 6, []invalidProjection{
			{"ShortReceipt", "receipt_ref", "randomblob(31)"}, {"LongReceipt", "receipt_ref", "randomblob(33)"},
			{"ShortObservation", "provider_observation_ref", "randomblob(31)"},
			{"LongMarker", "dispatch_ref", "randomblob(33)"}, {"NullReceipt", "receipt_ref", "NULL"},
		})
	})
	t.Run("MissingScopedRunIndex", func(t *testing.T) {
		if _, err := db.Exec("DROP INDEX reliable_submit_operational_run_ref_unique"); err != nil {
			t.Fatal(err)
		}
		c, err := OpenProvisionedOperationalCustody(context.Background(), f.root)
		if c != nil || !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("noncanonical shape qualified: %v", err)
		}
	})
}

func TestOperationalHandoffIndependentReceiptVectors(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	ctx := context.Background()
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	var oldAccess *OperationalAccess
	var aged *OperationalPositiveProof
	if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
		oldAccess = a
		p = operationalStoreProgress(t, a, p)
		m := operationalTestMutation(t)
		marker := testOperationalMarker(t, a, p, m)
		project, locator := [32]byte{32}, [32]byte{31}
		var mutation [32]byte
		copy(mutation[:], m.value.ref.value)
		base := append(binary.BigEndian.AppendUint32(bytes.Clone(p.original[:]), uint32(len(p.run))), []byte(p.run)...)
		preimage := append([]byte("ESOHMRK1"), base...)
		for _, field := range [][32]byte{p.intent, p.stamp, project, locator, mutation} {
			preimage = append(preimage, field[:]...)
		}
		if sha256.Sum256(binary.BigEndian.AppendUint64(preimage, 4)) != marker.Ref() {
			t.Fatal("independent marker preimage differs")
		}
		copyOfMarker := *marker
		if k, _ := a.ApplyFirstMarker(ctx, p, m, &copyOfMarker, testOperationalQualification(a), func(OperationalProjection) {
			t.Fatal("copied marker issued callback")
		}); k != OperationalRefused {
			t.Fatal("copied marker accepted")
		}
		k, marked := a.ApplyFirstMarker(ctx, p, m, marker, testOperationalQualification(a), func(OperationalProjection) {})
		if k != OperationalMarkerDirect {
			t.Fatalf("marker %v", k)
		}
		for _, field := range [][32]byte{marked.stamp, marked.dispatch, project, locator} {
			base = append(base, field[:]...)
		}
		index := uint64(0x0102030405060708)
		evaluation := [16]byte{0x13, 0x26, 0x32, 0x45, 0x55, 0x66, 0x4a, 0x22, 0xb3, 0x3c, 0x94, 0x86, 0xa1, 0x6e, 0x41, 0xff}
		word := append(binary.BigEndian.AppendUint64(bytes.Clone(base), index), evaluation[:]...)
		mac := func(domain string, data []byte) [32]byte {
			h := hmac.New(sha256.New, f.keys.binding[:])
			_, _ = h.Write(append([]byte(domain), data...))
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			return sum
		}
		wantW := mac("ESOHEVD1", word)
		wantR := mac("ESOHREC1", append(bytes.Clone(base), wantW[:]...))
		for _, mutation := range []string{"zero", "original", "frame", "index", "uuid", "truncated"} {
			t.Run(mutation, func(t *testing.T) {
				wrong := bytes.Clone(word)
				witness := wantW
				switch mutation {
				case "zero":
					witness = [32]byte{}
				case "original":
					wrong[0] ^= 1
				case "frame":
					wrong[35] ^= 1
				case "index":
					clear(wrong[len(base) : len(base)+8])
				case "uuid":
					clear(wrong[len(base)+8:])
				case "truncated":
					wrong = wrong[:len(wrong)-1]
				}
				if mutation != "zero" {
					witness = mac("ESOHEVD1", wrong)
				}
				if proof, err := a.BindVerifiedOperationalObservation(marked, project, locator, wrong, witness); err == nil || proof != nil {
					t.Fatal("invalid witness acquired authority")
				}
			})
		}
		proof, err := a.BindVerifiedOperationalObservation(marked, project, locator, word, wantW)
		if err != nil || !bytes.Equal(proof.observation.ref.value, wantW[:]) || !bytes.Equal(proof.receipt.ref.value, wantR[:]) {
			t.Fatalf("valid vector refused: %v", err)
		}
		aged = proof
		copied := *proof
		if k, _ := a.Apply(ctx, marked, operationalTestMutation(t), &copied, nil); k != OperationalRefused {
			t.Fatal("copied acceptance proof admitted")
		}
		if f.borrow(f.c, f.base, func(other *OperationalAccess, otherProjection OperationalProjection) {
			if k, _ := other.Apply(ctx, otherProjection, operationalTestMutation(t), proof, nil); k != OperationalRefused {
				t.Fatal("foreign access accepted a proof")
			}
		}) != OperationalCurrent {
			t.Fatal("foreign access fixture failed")
		}
		k, accepted := a.Apply(ctx, marked, operationalTestMutation(t), proof, nil)
		if k != OperationalApplied || !a.VerifyOperationalReceipt(accepted, project, locator) {
			t.Fatalf("valid acceptance %v", k)
		}
	}) != OperationalCurrent {
		t.Fatal("fixture original was unavailable")
	}
	if k, _ := oldAccess.Apply(ctx, aged.projection, operationalTestMutation(t), aged, nil); k != OperationalRefused {
		t.Fatal("expired access accepted a proof")
	}
}

func testOperationalPrestageCleanupResults(t *testing.T) {
	for _, variant := range []string{"success", "modeled-release-response", "modeled-rollback-response", "caller-canceled"} {
		t.Run(variant, func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var events []string
			var observed OperationalCheck
			proof := OperationalPrestageProofHooks{
				AfterSemantic: func() { events = append(events, "semantic") },
				AfterRollback: func(ok bool) bool {
					if !ok {
						t.Fatal("real rollback did not succeed")
					}
					events = append(events, "rollback")
					return variant == "modeled-rollback-response"
				},
				AfterRelease: func(ok bool) bool {
					if !ok {
						t.Fatal("real connection release did not succeed")
					}
					events = append(events, "release")
					if variant == "caller-canceled" {
						cancel()
					}
					return variant == "modeled-release-response"
				},
				Observe: func(check OperationalCheck) { observed = check; events = append(events, "result") },
			}
			if err := f.c.ConfigureOperationalPrestageProofForProof(proof); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.c.ConfigureOperationalPrestageProofForProof(OperationalPrestageProofHooks{}) })
			var check OperationalCheck
			if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
				qualify := testOperationalQualification(a)
				assign, err := NewAssignOperationalRun()
				if err != nil {
					t.Fatal(err)
				}
				status, next := a.Apply(context.Background(), p, operationalTestMutation(t), assign, qualify)
				if status != OperationalApplied {
					t.Fatalf("assign=%v", status)
				}
				p = next
				intent, err := a.BindOperationalIntent(p, [32]byte{31})
				if err != nil {
					t.Fatal(err)
				}
				status, next = a.Apply(context.Background(), p, operationalTestMutation(t), intent, qualify)
				if status != OperationalApplied || next.Revision() != 3 {
					t.Fatalf("intent=%v revision=%d", status, next.Revision())
				}
				p = next
				check = a.Prestage(ctx, p, qualify)
			}) != OperationalCurrent {
				t.Fatal("original borrow")
			}
			wantEvents := []string{"semantic", "rollback", "release", "result"}
			if variant == "modeled-rollback-response" {
				wantEvents = []string{"semantic", "rollback", "result"}
			}
			if !reflect.DeepEqual(events, wantEvents) || check != observed || check.Disposition() != OperationalNoChange {
				t.Fatalf("events=%v check=%+v observed=%+v", events, check, observed)
			}
			want := OperationalReasonNone
			switch variant {
			case "modeled-release-response":
				want = OperationalClosed
			case "modeled-rollback-response":
				want = OperationalClosed
			case "caller-canceled":
				want = OperationalCanceled
			}
			if check.Reason() != want {
				t.Fatalf("reason=%v want=%v", check.Reason(), want)
			}
			var revision, stamp, marker, receipt int
			if err := f.c.base.sqliteStore().db.QueryRow("SELECT revision, staging_ref IS NOT NULL, dispatch_ref IS NOT NULL, receipt_ref IS NOT NULL FROM reliable_submit_claims WHERE codec_version=5").Scan(&revision, &stamp, &marker, &receipt); err != nil {
				t.Fatal(err)
			}
			if revision != 3 || stamp != 0 || marker != 0 || receipt != 0 {
				t.Fatalf("state revision=%d stamp=%d marker=%d receipt=%d", revision, stamp, marker, receipt)
			}
		})
	}
	for _, variant := range []string{"KeyDenied", "StaleWinner"} {
		t.Run(variant, func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			var events []string
			if err := f.c.ConfigureOperationalPrestageProofForProof(OperationalPrestageProofHooks{
				AfterSemantic: func() { events = append(events, "semantic") },
				Observe:       func(OperationalCheck) { events = append(events, "result") },
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.c.ConfigureOperationalPrestageProofForProof(OperationalPrestageProofHooks{}) })
			var check OperationalCheck
			if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
				qualify := testOperationalQualification(a)
				assign, err := NewAssignOperationalRun()
				if err != nil {
					t.Fatal(err)
				}
				status, next := a.Apply(context.Background(), p, operationalTestMutation(t), assign, qualify)
				if status != OperationalApplied {
					t.Fatalf("assign=%v", status)
				}
				p = next
				intent, err := a.BindOperationalIntent(p, [32]byte{31})
				if err != nil {
					t.Fatal(err)
				}
				status, next = a.Apply(context.Background(), p, operationalTestMutation(t), intent, qualify)
				if status != OperationalApplied || next.Revision() != 3 {
					t.Fatalf("intent=%v revision=%d", status, next.Revision())
				}
				p = next
				if variant == "KeyDenied" {
					if _, err := f.c.base.sqliteStore().db.Exec("UPDATE reliable_submit_key_registry SET state=3 WHERE purpose=1"); err != nil {
						t.Fatal(err)
					}
				} else {
					other, err := OpenProvisionedOperationalCustody(context.Background(), f.root)
					if err != nil {
						t.Fatal(err)
					}
					defer other.Close()
					if f.borrow(other, f.base, func(b *OperationalAccess, winner OperationalProjection) {
						if winner.Revision() != 3 {
							t.Fatalf("winner predecessor=%d", winner.Revision())
						}
						raw := testOperationalStagePreimage(winner)
						stage, err := b.BindOperationalStage(winner, [32]byte{32}, [32]byte{31}, raw, func() ([]byte, error) { return bytes.Clone(raw), nil })
						if err != nil {
							t.Fatal(err)
						}
						status, advanced := b.Apply(context.Background(), winner, operationalTestMutation(t), stage, testOperationalQualification(b))
						if status != OperationalApplied || advanced.Revision() != 4 {
							t.Fatalf("winner stage=%v revision=%d", status, advanced.Revision())
						}
					}) != OperationalCurrent {
						t.Fatal("winner borrow")
					}
				}
				check = a.Prestage(context.Background(), p, qualify)
			}) != OperationalCurrent {
				t.Fatal("original borrow")
			}
			want := OperationalRefused
			if variant == "StaleWinner" {
				want = OperationalStale
			}
			if check.Disposition() != want || check.Reason() == OperationalReasonNone || !reflect.DeepEqual(events, []string{"result"}) {
				t.Fatalf("variant=%s check=%+v events=%v", variant, check, events)
			}
			var revision int
			if err := f.c.base.sqliteStore().db.QueryRow("SELECT revision FROM reliable_submit_claims WHERE codec_version=5").Scan(&revision); err != nil {
				t.Fatal(err)
			}
			wantRevision := 3
			if variant == "StaleWinner" {
				wantRevision = 4
			}
			if revision != wantRevision {
				t.Fatalf("retained revision=%d want=%d", revision, wantRevision)
			}
		})
	}
}

// The private handoff sizes a job before the claim is stored with the names
// of OperationalLocatorShape (report 28-redteam.md, RT28-2). That is right
// only while every assigned run gives a stage and a job name of exactly those
// lengths, made of bytes that JSON writes as themselves.
func TestOperationalLocatorShapeHasTheLengthsOfEveryAssignedRun(t *testing.T) {
	stage, job := OperationalLocatorShape()
	if stage != "esoh-"+fmtHex(make([]byte, 32)) || job != "esoh-job-"+fmtHex(make([]byte, 32)) {
		t.Fatalf("OperationalLocatorShape() = %q, %q", stage, job)
	}
	for i := 0; i < 64; i++ {
		command, err := NewAssignOperationalRun()
		if err != nil {
			t.Fatal(err)
		}
		assigned := OperationalProjection{run: string(command.run.ref.value)}
		gotStage, gotJob, ok := assigned.Locator()
		if !ok || len(gotStage) != len(stage) || len(gotJob) != len(job) {
			t.Fatalf("assigned run %q gives %q, %q; the shape is %q, %q", assigned.run, gotStage, gotJob, stage, job)
		}
		for _, name := range []string{gotStage, gotJob} {
			for _, c := range []byte(name) {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					t.Fatalf("assigned name %q holds byte %q, which a JSON encoding may escape", name, c)
				}
			}
		}
	}
}

type portIssuerTestStore struct {
	claimStore
}

func (s *portIssuerTestStore) reserveReplaySealUseWithScope(ctx context.Context, keys PrivateReplayKeys,
	frozenDigest [32]byte, isolatedLifetimeProfile bool, operational *PrivateReplayFrozen) (*privateSealPermit, error) {
	permit, err := s.claimStore.reserveReplaySealUseWithScope(ctx, keys, frozenDigest, isolatedLifetimeProfile, operational)
	if permit != nil {
		permit.issuer = s
	}
	return permit, err
}

func (s *portIssuerTestStore) consumeReplaySealPermit(ctx context.Context, keys PrivateReplayKeys,
	frozenDigest [32]byte, permit *privateSealPermit) error {
	accepted := permit.consume(s, keys.envelopeID, keys.envelopeFP, frozenDigest)
	if !keys.valid || !accepted {
		return errClaimStoreUnavailable
	}
	if err := s.claimStore.checkOriginalReplayKeys(ctx, keys, true); err != nil {
		return errClaimStoreUnavailable
	}
	return nil
}

func TestOperationalCustodyPermitBindsToIssuingStoreValue(t *testing.T) {
	ctx := context.Background()
	t.Run("WrappingStoreEstablishes", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		issuer := &portIssuerTestStore{claimStore: f.c.base.store}
		f.c.base.store = issuer
		raw := operationalFixturePayload(t, f.base, f.keys, f.root)
		check := f.c.EstablishOperational(ctx, f.base.claim, f.base.plan, f.keys, raw, f.token)
		if check.Disposition() != OperationalApplied {
			t.Fatalf("wrapping store establish disposition=%d reason=%d", check.Disposition(), check.Reason())
		}
		record, err := issuer.claimStore.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
		if err != nil || record.codecVersion != durableClaimCodecVersionOperational {
			t.Fatalf("established claim: codec=%d err=%v", record.codecVersion, err)
		}
	})

	t.Run("ForeignStorePermitRefusedAndBurned", func(t *testing.T) {
		root := fixtureReplayRoot(t)
		custody, err := OpenPrivateReplayCustody(ctx, root)
		if err != nil {
			t.Fatal(err)
		}
		defer custody.Close()
		frozen := allocatorFrozenFixture(t, 1)
		grant, err := custody.sqliteStore().reserveReplaySealUse(ctx, frozen.keys, frozen.digest, false)
		if err != nil || grant == nil {
			t.Fatalf("reserve grant: %v", err)
		}
		custody.store = &portIssuerTestStore{claimStore: custody.store}
		publication, err := custody.PublishSealedSynthetic(ctx, frozen, PrivateReplaySealPermit{permit: grant})
		if !errors.Is(err, errClaimStoreUnavailable) || publication.descriptor.valid() || !grant.used {
			t.Fatalf("foreign permit publication err=%v valid=%t burned=%t", err, publication.descriptor.valid(), grant.used)
		}
	})
}

func TestOperationalTurnAfterCloseRefuses(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	other := f.second()
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	ran := false
	result := other.operationalTurn(context.Background(), OperationalEstablish, func(claimWriter) operationalTurnResult {
		ran = true
		return operationalTurnResult{kind: OperationalNoChange}
	})
	if result.kind != OperationalRefused || ran {
		t.Fatalf("closed custody turn kind=%d stepRan=%t", result.kind, ran)
	}
}

func TestOperationalEstablishRefusesUnregisteredKeys(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	keys := fixtureReplayKeys(t, 99)
	registryRows := func() int {
		t.Helper()
		var count int
		if err := f.c.base.sqliteStore().db.QueryRow("SELECT count(*) FROM reliable_submit_key_registry").Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before := registryRows()
	raw := operationalFixturePayload(t, f.base, keys, f.root)
	check := f.c.EstablishOperational(ctx, f.base.claim, f.base.plan, keys, raw, f.token)
	if check.Disposition() != OperationalRefused || registryRows() != before {
		t.Fatalf("unregistered key establish disposition=%d reason=%d rows=%d want=%d",
			check.Disposition(), check.Reason(), registryRows(), before)
	}
	if claims := f.count("SELECT count(*) FROM reliable_submit_claims WHERE codec_version=5"); claims != 0 {
		t.Fatalf("unregistered key establish stored %d claims", claims)
	}
}

func TestOperationalEstablishRetiredAfterCommitIsReleaseFailed(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	reads := 0
	store.a1ReadBeginAttempt = func(ctx context.Context, conn *sql.Conn) error {
		reads++
		if reads == 2 {
			a1ReadRetireIndependently(t, store, f.keys)
		}
		return beginRead(ctx, conn)
	}
	t.Cleanup(func() { store.a1ReadBeginAttempt = nil })
	raw := operationalFixturePayload(t, f.base, f.keys, f.root)
	check := f.c.EstablishOperational(ctx, f.base.claim, f.base.plan, f.keys, raw, f.token)
	t.Logf("retired-after-commit establish disposition=%d reason=%d reads=%d", check.Disposition(), check.Reason(), reads)
	if check.Disposition() != OperationalAppliedReleaseFailed || reads != 2 {
		t.Fatalf("retired-after-commit establish disposition=%d reason=%d reads=%d, want applied release failed after second read",
			check.Disposition(), check.Reason(), reads)
	}
	loaded, err := store.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
	if err != nil || loaded.codecVersion != durableClaimCodecVersionOperational {
		t.Fatalf("retired-after-commit claim: codec=%d error=%v, want committed operational claim", loaded.codecVersion, err)
	}
}

func operationalTestEstablished(t *testing.T) *operationalStoreFixture {
	t.Helper()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	return f
}

func operationalTestCopiedCustody(c *OperationalCustody) *OperationalCustody {
	return &OperationalCustody{self: c, base: c.base, open: c.open, db: c.db,
		fault: c.fault, prestageProof: c.prestageProof, releaseProof: c.releaseProof, admissionCommit: c.admissionCommit}
}

func operationalTestAssign(t *testing.T) AssignOperationalRun {
	t.Helper()
	cmd, err := NewAssignOperationalRun()
	if err != nil {
		t.Fatal(err)
	}
	return cmd
}

func operationalTestBorrowed(t *testing.T, f *operationalStoreFixture, use func(*OperationalAccess, OperationalProjection)) {
	t.Helper()
	if f.borrow(f.c, f.base, use) != OperationalCurrent {
		t.Fatal("borrow")
	}
}

func operationalTestPayloadWith(t *testing.T, raw []byte, change func(deployment, placement, image [][]byte)) []byte {
	t.Helper()
	fields := progressVectorFields(t, raw[14:])
	deployment := progressVectorFields(t, fields[10])
	placement := progressVectorFields(t, fields[6])
	image := progressVectorFields(t, fields[5])
	change(deployment, placement, image)
	fields[10] = progressVectorObject(deployment...)
	fields[6] = progressVectorObject(placement...)
	fields[5] = progressVectorObject(image...)
	body := progressVectorObject(fields...)
	header := binary.BigEndian.AppendUint16([]byte("ESRSPAY3"), 3)
	header = binary.BigEndian.AppendUint32(header, uint32(len(body)))
	return append(header, body...)
}

func operationalTestFrame(buf, value []byte) []byte {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	return append(append(buf, length[:]...), value...)
}

func operationalTestFixed32(value byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = value
	}
	return out
}

func operationalTestInputBinding(t *testing.T, fill byte) durableOperationInputBinding {
	t.Helper()
	binding, err := newDurableOperationInputBinding(bytes.Repeat([]byte{fill}, durableOperationInputBindingLength))
	if err != nil {
		t.Fatal(err)
	}
	return binding
}

func operationalTestDescriptor(t *testing.T, mutation durableMutationRef, kind durableOperationKind,
	binding durableOperationInputBinding) durableLatestOperationDescriptor {
	t.Helper()
	descriptor, err := newCompleteDurableLatestOperationDescriptor(mutation, kind, binding)
	if err != nil {
		t.Fatal(err)
	}
	return descriptor
}

func TestOperationalDeploymentGrammarAndOriginalValidation(t *testing.T) {
	ctx := context.Background()
	labels := []struct {
		name string
		raw  []byte
		ok   bool
	}{
		{"empty", nil, false}, {"letter", []byte("a"), true}, {"max", []byte(strings.Repeat("a", 63)), true},
		{"over", []byte(strings.Repeat("a", 64)), false}, {"leading hyphen", []byte("-a"), false}, {"uppercase", []byte("A"), false},
	}
	for _, row := range labels {
		if operationalDNSLabel(row.raw) != row.ok {
			t.Fatalf("DNS label %s", row.name)
		}
	}
	for _, row := range []struct {
		name string
		raw  []byte
		ok   bool
	}{{"single", []byte("a"), true}, {"empty label", []byte("a..b"), false}} {
		if operationalDNSName(row.raw) != row.ok {
			t.Fatalf("DNS name %s", row.name)
		}
	}
	path512 := "/" + strings.Repeat("a", 127) + "/" + strings.Repeat("b", 127) + "/" + strings.Repeat("c", 127) + "/" + strings.Repeat("d", 127)
	for _, row := range []struct {
		name string
		raw  []byte
		ok   bool
	}{
		{"relative", []byte("relative"), false}, {"double slash", []byte("/a//b"), false},
		{"over 512", []byte(path512 + "a"), false}, {"parent", []byte("/a/../b"), false},
		{"underscore", []byte("/a/b_c.d-e"), true}, {"space", []byte("/a/ b"), false},
		{"component 129", []byte("/" + strings.Repeat("a", 129)), false}, {"valid", []byte("/a/b"), true},
	} {
		if operationalDeploymentPath(row.raw) != row.ok {
			t.Fatalf("deployment path %s", row.name)
		}
	}
	if operationalNonzeroRef(make([]byte, 32)) || operationalNonzeroRef(bytes.Repeat([]byte{1}, 31)) ||
		operationalNonzeroRef(bytes.Repeat([]byte{1}, 33)) || !operationalNonzeroRef(bytes.Repeat([]byte{1}, 32)) {
		t.Fatal("referenced-nonzero rule")
	}
	validRun := "esoh-" + strings.Repeat("0", 63) + "1"
	run := func(s string) RunRef {
		t.Helper()
		return mustPrivateRunRef(t, []byte(s))
	}
	if !validOperationalRun(run(validRun)) || validOperationalRun(run(validRun+"0")) {
		t.Fatal("operational run grammar")
	}
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	base := operationalFixturePayload(t, f.base, f.keys, f.root)
	rows := []struct {
		name   string
		change func(d, p, im [][]byte)
	}{
		{"schema version", func(d, _, _ [][]byte) {
			d[0] = []byte{0, 2}
		}},
		{"zero installation", func(d, _, _ [][]byte) {
			d[1] = make([]byte, 32)
		}},
		{"zero epoch", func(d, _, _ [][]byte) {
			d[2] = make([]byte, 8)
		}},
		{"invalid DNS name", func(d, _, _ [][]byte) {
			d[5] = []byte("bad_name")
		}},
		{"zero port", func(d, _, _ [][]byte) {
			d[6] = []byte{0, 0}
		}},
		{"invalid label", func(d, _, _ [][]byte) {
			d[7] = []byte("Bad")
		}},
		{"relative path", func(d, p, _ [][]byte) {
			d[10] = []byte("relative")
			p[0] = []byte("relative")
		}},
		{"wrong namespace", func(d, _, _ [][]byte) {
			d[9] = []byte("es-operational-v2")
		}},
		{"placement datacenter", func(_, p, _ [][]byte) {
			p[3] = []byte("dc2")
		}},
		{"placement stage path", func(_, p, _ [][]byte) {
			p[0] = []byte("/other/stage")
		}},
		{"zero image digest", func(_, _, im [][]byte) {
			im[1] = make([]byte, 32)
			im[0] = []byte("fixture@sha256:" + fmtHex(make([]byte, 32)))
		}},
		{"empty image issuer", func(_, _, im [][]byte) {
			im[2] = []byte{}
		}},
		{"image datacenter", func(_, _, im [][]byte) {
			im[4] = []byte("dc2")
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			raw := operationalTestPayloadWith(t, base, row.change)
			check := f.c.EstablishOperational(ctx, f.base.claim, f.base.plan, f.keys, raw, f.token)
			if check.Disposition() != OperationalRefused || check.Reason() != OperationalIntegrity || f.charged() != [3]int{} {
				t.Fatalf("establish disposition=%d reason=%d charged=%v", check.Disposition(), check.Reason(), f.charged())
			}
		})
	}
}

type operationalStageTestEntry struct {
	name     string
	tag      byte
	uid, gid uint32
	mode     uint32
	length   uint64
	digest   [32]byte
}

func operationalStageTestMetadata(tag byte, uid, gid, mode uint32) []byte {
	b := binary.BigEndian.AppendUint32([]byte{tag}, uid)
	b = binary.BigEndian.AppendUint32(b, gid)
	return binary.BigEndian.AppendUint32(b, mode)
}

func operationalStageTestRaw(p OperationalProjection, root []byte, entries []operationalStageTestEntry) []byte {
	buf := append([]byte("ESOHSTG2"), p.original[:]...)
	buf = operationalTestFrame(buf, []byte(p.run))
	buf = append(buf, p.intent[:]...)
	buf = append(buf, 32)
	buf = append(buf, make([]byte, 31)...)
	buf = append(buf, root...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(entries)))
	for _, e := range entries {
		buf = operationalTestFrame(buf, []byte(e.name))
		buf = append(buf, operationalStageTestMetadata(e.tag, e.uid, e.gid, e.mode)...)
		buf = binary.BigEndian.AppendUint64(buf, e.length)
		buf = append(buf, e.digest[:]...)
	}
	return buf
}

func operationalStageTestEntryOf(name string, tag byte, mode uint32, length uint64, digest [32]byte) operationalStageTestEntry {
	return operationalStageTestEntry{
		name:   name,
		tag:    tag,
		uid:    501,
		gid:    20,
		mode:   mode,
		length: length,
		digest: digest,
	}
}

func operationalStageTestEntries() []operationalStageTestEntry {
	zero := [32]byte{}
	return []operationalStageTestEntry{
		operationalStageTestEntryOf("payload", 1, 0o750, 0, zero),
		operationalStageTestEntryOf("payload/artifact.tar.gz", 2, 0o600, 1, sha256.Sum256([]byte{0})),
		operationalStageTestEntryOf("run", 1, 0o750, 0, zero),
		operationalStageTestEntryOf("run/platform", 1, 0o750, 0, zero),
		operationalStageTestEntryOf("run/platform/es-runtime-support", 2, 0o750, 1, sha256.Sum256([]byte{1})),
		operationalStageTestEntryOf("run/result", 1, 0o750, 0, zero),
	}
}

func TestOperationalStagePreimageRules(t *testing.T) {
	f := operationalTestEstablished(t)
	var saved *OperationalStageProof
	operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
		p = operationalDriveTo(t, a, p, 3, f.token)
		project, locator := [32]byte{32}, [32]byte{31}
		root := operationalStageTestMetadata(1, 501, 20, 0o750)
		raw := func(entries []operationalStageTestEntry, root []byte) []byte {
			return operationalStageTestRaw(p, root, entries)
		}
		bind := func(raw []byte) (*OperationalStageProof, error) {
			return a.BindOperationalStage(p, project, locator, raw, func() ([]byte, error) {
				return bytes.Clone(raw), nil
			})
		}
		base := operationalStageTestEntries()
		if _, err := bind(raw(base, root)); err != nil {
			t.Fatalf("control stage: %v", err)
		}
		entries := func(change func([]operationalStageTestEntry)) []operationalStageTestEntry {
			e := operationalStageTestEntries()
			change(e)
			return e
		}
		rows := []struct {
			name string
			raw  func() []byte
		}{
			{"short", func() []byte {
				return raw(base, root)[:220]
			}},
			{"tag", func() []byte {
				return raw(entries(func(e []operationalStageTestEntry) {
					e[0].tag = 2
				}), root)
			}},
			{"uid", func() []byte {
				return raw(entries(func(e []operationalStageTestEntry) {
					e[0].uid = 502
				}), root)
			}},
			{"gid", func() []byte {
				return raw(entries(func(e []operationalStageTestEntry) {
					e[0].gid = 21
				}), root)
			}},
			{"mode", func() []byte {
				return raw(entries(func(e []operationalStageTestEntry) {
					e[0].mode = 0o770
				}), root)
			}},
			{"root mode", func() []byte {
				return raw(base, operationalStageTestMetadata(1, 501, 20, 0o770))
			}},
			{"root owner", func() []byte {
				return raw(base, operationalStageTestMetadata(1, 502, 20, 0o750))
			}},
			{"directory length", func() []byte {
				return raw(entries(func(e []operationalStageTestEntry) {
					e[0].length = 1
				}), root)
			}},
			{"directory digest", func() []byte {
				return raw(entries(func(e []operationalStageTestEntry) {
					e[0].digest[0] = 1
				}), root)
			}},
			{"file zero digest", func() []byte {
				return raw(entries(func(e []operationalStageTestEntry) {
					e[1].digest = [32]byte{}
				}), root)
			}},
			{"file over", func() []byte {
				return raw(entries(func(e []operationalStageTestEntry) {
					e[1].length = 262145
				}), root)
			}},
			{"trailing", func() []byte {
				return append(raw(base, root), 0)
			}},
		}
		for _, row := range rows {
			t.Run(row.name, func(t *testing.T) {
				if proof, err := bind(row.raw()); err == nil || !errors.Is(err, errClaimStoreUnavailable) || proof != nil {
					t.Fatalf("stage binding = %v", err)
				}
			})
		}
		maxFiles := operationalStageTestEntries()
		maxFiles[1].length, maxFiles[4].length = 262144, 262144
		if _, err := bind(raw(maxFiles, root)); err != nil {
			t.Fatalf("both files at their limit: %v", err)
		}
		measured := raw(base, root)
		var measureErr error
		stage, err := a.BindOperationalStage(p, project, locator, measured, func() ([]byte, error) {
			return bytes.Clone(measured), measureErr
		})
		if err != nil || !stage.Requalify() {
			t.Fatalf("control requalify: %v", err)
		}
		copied := *stage
		if copied.Requalify() {
			t.Fatal("copied stage requalified")
		}
		measureErr = errors.New("measurement failed")
		if stage.Requalify() {
			t.Fatal("stage requalified after measure error")
		}
		measureErr = nil
		measured[len(measured)-1] ^= 1
		if stage.Requalify() {
			t.Fatal("stage requalified after bytes changed")
		}
		saved = stage
	})
	if saved == nil || saved.Requalify() {
		t.Fatal("stage requalified after borrow")
	}
}

func TestOperationalIdentityIntentAndRefusalPreimages(t *testing.T) {
	f := operationalTestEstablished(t)
	operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
		resolved, inapplicable, err := sqliteWitnessMasks(a.record.plan.Witness())
		if err != nil {
			t.Fatal(err)
		}
		frame := operationalTestFrame
		u16 := binary.BigEndian.AppendUint16
		u64 := binary.BigEndian.AppendUint64
		d := a.record.replay
		o := u64([]byte("ESOHORIG1"), uint64(a.record.progressRowID))
		o = append(o, a.record.claim.caller.ref.value...)
		o = append(o, a.record.claim.submitKey.ref.value...)
		o = frame(o, a.record.plan.binding.ref.value)
		o = u16(o, uint16(resolved))
		o = u16(o, uint16(inapplicable))
		o = u64(o, uint64(a.record.createdAt.UnixNano()))
		o = frame(o, a.header)
		o = frame(o, []byte(d.ref))
		o = u64(o, uint64(d.size))
		o = append(o, d.fileSHA[:]...)
		o = append(o, d.bindingKeyFP[:]...)
		o = append(o, d.envelopeKeyFP[:]...)
		original := sha256.Sum256(o)
		if got, _, _, _, _ := p.Bindings(); got != original {
			t.Fatal("original identity differs from the published preimage")
		}
		var b0, b1, b2, b3, b4 [32]byte
		for i := range b0 {
			b0[i], b1[i], b2[i], b3[i], b4[i] = 1, 2, 3, 4, 5
		}
		proj := OperationalProjection{original: b0, intent: b1, stamp: b2, dispatch: b3, observation: b4}
		g0, g1, g2, g3, g4 := proj.Bindings()
		if g0 != b0 || g1 != b1 || g2 != b2 || g3 != b3 || g4 != b4 {
			t.Fatal("projection bindings changed field order")
		}
		run := "esoh-" + strings.Repeat("0", 63) + "1"
		proj.run = run
		project, locator, request := [32]byte{32}, [32]byte{31}, [32]byte{33}
		input := frame(proj.original[:], []byte(run))
		input = append(input, proj.stamp[:]...)
		input = append(input, proj.dispatch[:]...)
		input = append(input, project[:]...)
		input = append(input, locator[:]...)
		input = append(input, request[:]...)
		input = u16(input, 403)
		h := hmac.New(sha256.New, f.keys.binding[:])
		_, _ = h.Write([]byte("ESOHREF1"))
		_, _ = h.Write(input)
		var want [32]byte
		copy(want[:], h.Sum(nil))
		if got := a.operationalRefusalRef(proj, project, locator, request, 403); got != want {
			t.Fatal("refusal reference differs from the published preimage")
		}
	})
}

func TestOperationalIdentityFixedPreimageVectors(t *testing.T) {
	claim := mustPrivateClaimID(
		t,
		mustPrivateCallerRef(t, bytes.Repeat([]byte{0x11}, 32)),
		mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{0x22}, 32)),
	)
	plan := mustPrivateBoundPlan(t, mustPrivatePlanBinding(t, []byte("fixed-binding")), mustPrivateCompleteWitness(t))
	record := durableClaimRecord{
		progressRowID: 7,
		claim:         claim,
		plan:          plan,
		replay: replayClaimDescriptor{
			ref:           "objects/v1/" + strings.Repeat("a", 64),
			size:          29,
			fileSHA:       operationalTestFixed32(0x33),
			bindingKeyFP:  operationalTestFixed32(0x44),
			envelopeKeyFP: operationalTestFixed32(0x55),
		},
		createdAt: time.Unix(1700000000, 123456789).UTC(),
	}
	identity, err := operationalIdentity(record, []byte("fixed-header"))
	if err != nil {
		t.Fatal(err)
	}
	const wantIdentity = "c09b52570ac9579606ef038175f30e4168b3f2b4a85c63815516299307f84800"
	if got := fmt.Sprintf("%x", identity); got != wantIdentity {
		t.Fatalf("fixed original identity = %s, want %s", got, wantIdentity)
	}
	projection := OperationalProjection{
		original: operationalTestFixed32(1),
		run:      "esoh-" + strings.Repeat("0", 63) + "1",
	}
	intent := operationalIntentRef(projection, operationalTestFixed32(0x31))
	const wantIntent = "e09b4223feb1ef903ebdb6aaf3958c00d9e54dc1fa84dcdb38b021730518c707"
	if got := fmt.Sprintf("%x", intent); got != wantIntent {
		t.Fatalf("fixed intent reference = %s, want %s", got, wantIntent)
	}
}

func TestOperationalOriginalMatchRefusals(t *testing.T) {
	f := operationalTestEstablished(t)
	raw := operationalFixturePayload(t, f.base, f.keys, f.root)
	if _, err := MatchOperationalOriginal(f.base.claim, BoundPlan{}, raw); !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("invalid plan: %v", err)
	}
	if _, err := MatchAdmittedOperationalOriginal(f.base.claim, f.base.plan, raw, OperationalAdmissionToken{}); !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("invalid token: %v", err)
	}
	match, err := MatchAdmittedOperationalOriginal(f.base.claim, f.base.plan, raw, f.token)
	if err != nil || match.admission != f.token {
		t.Fatalf("admitted match token: %v", err)
	}
}

func TestOperationalBorrowRefusalsAndViewLifetime(t *testing.T) {
	var zero OperationalProjection
	if stage, job, ok := zero.Locator(); ok || stage != "" || job != "" {
		t.Fatalf("zero locator = %q, %q, %t", stage, job, ok)
	}
	ctx := context.Background()
	f := operationalTestEstablished(t)
	raw := operationalFixturePayload(t, f.base, f.keys, f.root)
	intent := progressVectorFields(t, raw[14:])[1]
	use := func(*OperationalAccess, OperationalProjection) {
	}
	var check OperationalCheck
	good := func(*OperationalOriginalView) (OperationalOriginalMatch, error) {
		return MatchOperationalOriginal(f.base.claim, f.base.plan, raw)
	}
	copied := operationalTestCopiedCustody(f.c)
	rows := []struct {
		name    string
		custody *OperationalCustody
		ctx     context.Context
		verify  func(*OperationalOriginalView) (OperationalOriginalMatch, error)
		use     func(*OperationalAccess, OperationalProjection)
		intent  []byte
		read    OperationalOriginalRead
		want    OperationalReason
	}{
		{"nil custody", nil, ctx, good, use, intent, OperationalRetainedRead, OperationalClosed},
		{"copied custody", copied, ctx, good, use, intent, OperationalRetainedRead, OperationalClosed},
		{"nil verify", f.c, ctx, nil, use, intent, OperationalRetainedRead, OperationalIntegrity},
		{"nil use", f.c, ctx, good, nil, intent, OperationalRetainedRead, OperationalIntegrity},
		{"short intent", f.c, ctx, good, use, []byte{1}, OperationalRetainedRead, OperationalIntegrity},
		{"large intent", f.c, ctx, good, use, bytes.Repeat([]byte{1}, 262145), OperationalRetainedRead, OperationalIntegrity},
		{"bad read", f.c, ctx, good, use, intent, OperationalOriginalRead(99), OperationalIntegrity},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			calls := 0
			v, u := row.verify, row.use
			if v != nil {
				inner := v
				v = func(view *OperationalOriginalView) (OperationalOriginalMatch, error) {
					calls++
					return inner(view)
				}
			}
			if u != nil {
				inner := u
				u = func(a *OperationalAccess, p OperationalProjection) {
					calls++
					inner(a, p)
				}
			}
			check := row.custody.WithOperationalOriginal(row.ctx, f.base.claim, f.keys, row.intent, row.read, v, u)
			if check.Disposition() != OperationalRefused || check.Reason() != row.want || calls != 0 {
				t.Fatalf("borrow disposition=%d reason=%d calls=%d", check.Disposition(), check.Reason(), calls)
			}
		})
	}
	missing := operationalTestClaim(t, f, 77)
	if check := f.c.WithOperationalOriginal(ctx, missing.claim, f.keys, intent, OperationalRetainedRead, good, use); check.Disposition() != OperationalAbsent {
		t.Fatalf("missing claim: %d", check.Disposition())
	}
	closed := f.second()
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	check = closed.WithOperationalOriginal(ctx, f.base.claim, f.keys, intent, OperationalRetainedRead, good, use)
	if check.Disposition() != OperationalRefused || check.Reason() != OperationalClosed {
		t.Fatalf("closed custody: %d %d", check.Disposition(), check.Reason())
	}
	f2 := operationalTestEstablished(t)
	raw2 := operationalFixturePayload(t, f2.base, f2.keys, f2.root)
	intent2 := progressVectorFields(t, raw2[14:])[1]
	verify2 := func(*OperationalOriginalView) (OperationalOriginalMatch, error) {
		return MatchOperationalOriginal(f2.base.claim, f2.base.plan, raw2)
	}
	for _, id := range []string{f2.keys.bindingID, f2.keys.envelopeID} {
		if err := f2.c.base.store.transitionReplayKeyState(ctx, id, replayKeyStateRetired); err != nil {
			t.Fatal(err)
		}
	}
	used := 0
	use2 := func(*OperationalAccess, OperationalProjection) {
		used++
	}
	check = f2.c.WithOperationalOriginal(ctx, f2.base.claim, f2.keys, intent2, OperationalRetainedRead, verify2, use2)
	if check.Disposition() != OperationalCurrent || used != 1 {
		t.Fatalf("retired retained read: %d used=%d", check.Disposition(), used)
	}
	check = f2.c.WithOperationalOriginal(ctx, f2.base.claim, f2.keys, intent2, OperationalEstablishmentRead, verify2, use2)
	if check.Disposition() != OperationalRefused || check.Reason() != OperationalIntegrity || used != 1 {
		t.Fatalf("retired establishment read: %d reason=%d", check.Disposition(), check.Reason())
	}
	f3 := operationalTestEstablished(t)
	raw3 := operationalFixturePayload(t, f3.base, f3.keys, f3.root)
	intent3 := progressVectorFields(t, raw3[14:])[1]
	good3 := func(*OperationalOriginalView) (OperationalOriginalMatch, error) {
		return MatchOperationalOriginal(f3.base.claim, f3.base.plan, raw3)
	}
	otherIntent := bytes.Clone(intent3)
	otherIntent[len(otherIntent)-1] ^= 1
	check = f3.c.WithOperationalOriginal(ctx, f3.base.claim, f3.keys, otherIntent, OperationalRetainedRead, good3, use)
	if check.Disposition() != OperationalConflict || check.Reason() != OperationalIntentConflict {
		t.Fatalf("another intent: %d reason=%d", check.Disposition(), check.Reason())
	}
	failing := func(*OperationalOriginalView) (OperationalOriginalMatch, error) {
		m, _ := good3(nil)
		return m, errClaimStoreUnavailable
	}
	check = f3.c.WithOperationalOriginal(ctx, f3.base.claim, f3.keys, intent3, OperationalRetainedRead, failing, use)
	if check.Disposition() != OperationalRefused || check.Reason() != OperationalIntegrity {
		t.Fatalf("failing verifier: %d reason=%d", check.Disposition(), check.Reason())
	}
	var view *OperationalOriginalView
	check = f3.c.WithOperationalOriginal(ctx, f3.base.claim, f3.keys, intent3, OperationalRetainedRead,
		func(v *OperationalOriginalView) (OperationalOriginalMatch, error) {
			view = v
			if _, err := v.Fields(); err != nil {
				return OperationalOriginalMatch{}, err
			}
			return good3(v)
		}, use)
	if check.Disposition() != OperationalCurrent || view == nil {
		t.Fatalf("valid borrow: %d", check.Disposition())
	}
	if _, err := view.Fields(); !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("view after callback: %v", err)
	}
	f.driveOperational(f.base, 4, "")
	if _, err := f.c.base.sqliteStore().db.ExecContext(ctx, `UPDATE reliable_submit_claims SET revision=revision+1,
updated_at_unix_ns=updated_at_unix_ns+1, retention_state=3, unavailable_at_unix_ns=updated_at_unix_ns+1, unavailable_reason='retention',
last_mutation_ref=randomblob(32), latest_operation_kind=10, latest_operation_input_digest=randomblob(32) WHERE codec_version=5`); err != nil {
		t.Fatal(err)
	}
	if check := f.read(f.c, f.base, OperationalRetainedRead, false); check.Disposition() != OperationalRefused || check.Reason() != OperationalIntegrity {
		t.Fatalf("forged expired read: %d %d", check.Disposition(), check.Reason())
	}
	f4 := operationalTestEstablished(t)
	f4.driveOperational(f4.base, 5, "accept")
	var expiryView *OperationalOriginalView
	verifyExpiry := func(v *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
		expiryView = v
		return f4.expiryCheck()(v)
	}
	count, _, check := f4.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f4.keys, verifyExpiry)
	if count != 1 || check.Disposition() != OperationalApplied || expiryView == nil {
		t.Fatalf("expiry: count=%d disposition=%d", count, check.Disposition())
	}
	if _, err := expiryView.Fields(); !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("expiry view after check: %v", err)
	}
}

func TestOperationalPrestageAndApplyGuardRules(t *testing.T) {
	ctx := context.Background()
	f := operationalTestEstablished(t)
	operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
		if check := a.Prestage(ctx, p, nil); check.Disposition() != OperationalRefused || check.Reason() != OperationalClosed {
			t.Fatalf("prestage nil qualification: %d %d", check.Disposition(), check.Reason())
		}
		if check := a.Prestage(ctx, p, testOperationalQualificationWith(a, f.token)); check.Disposition() != OperationalRefused {
			t.Fatalf("prestage revision one: %d", check.Disposition())
		}
		p = operationalDriveTo(t, a, p, 3, f.token)
		for _, id := range []string{f.keys.bindingID, f.keys.envelopeID} {
			if err := f.c.base.store.transitionReplayKeyState(ctx, id, replayKeyStateRetired); err != nil {
				t.Fatal(err)
			}
		}
		if check := a.Prestage(ctx, p, testOperationalQualificationWith(a, f.token)); check.Disposition() != OperationalRefused {
			t.Fatalf("prestage retired keys: %d", check.Disposition())
		}
	})
	f2 := operationalTestEstablished(t)
	operationalTestBorrowed(t, f2, func(a *OperationalAccess, p OperationalProjection) {
		p = operationalDriveTo(t, a, p, 4, f2.token)
		m := operationalTestMutation(t)
		marker := testOperationalMarker(t, a, p, m)
		status, out := a.Apply(ctx, p, m, marker, testOperationalQualification(a))
		row := f2.row(f2.base)
		if status != OperationalRefused || out.Revision() != 0 || row["revision"] != int64(4) || row["dispatch_ref"] != nil {
			t.Fatalf("marker through Apply: %d %d revision=%v", status, out.Revision(), row["revision"])
		}
	})
	f3 := operationalTestEstablished(t)
	operationalTestBorrowed(t, f3, func(a *OperationalAccess, p OperationalProjection) {
		locator, project := [32]byte{31}, [32]byte{32}
		if _, err := a.BindOperationalIntent(p, locator); err == nil {
			t.Fatal("intent bound at revision one")
		}
		status, p := a.Apply(ctx, p, operationalTestMutation(t), operationalTestAssign(t), testOperationalQualification(a))
		if status != OperationalApplied {
			t.Fatalf("assign: %d", status)
		}
		bad := p
		bad.original[0] ^= 1
		if _, err := a.BindOperationalIntent(bad, locator); err == nil {
			t.Fatal("intent for another projection")
		}
		intentCommand, err := a.BindOperationalIntent(p, locator)
		if err != nil {
			t.Fatal(err)
		}
		status, p = a.Apply(ctx, p, operationalTestMutation(t), intentCommand, testOperationalQualification(a))
		if status != OperationalApplied {
			t.Fatalf("intent: %d", status)
		}
		raw := testOperationalStagePreimage(p)
		measure := func() ([]byte, error) {
			return bytes.Clone(raw), nil
		}
		if _, err := a.BindOperationalStage(p, project, locator, append(bytes.Clone(raw), 0), measure); err == nil {
			t.Fatal("stage with trailing bytes")
		}
		stage, err := a.BindOperationalStage(p, project, locator, raw, measure)
		if err != nil {
			t.Fatal(err)
		}
		status, p = a.Apply(ctx, p, operationalTestMutation(t), stage, testOperationalQualification(a))
		if status != OperationalApplied {
			t.Fatalf("stamp: %d", status)
		}
		if marker, err := a.BindOperationalMarker(p, OperationalMutation{}, stage); !errors.Is(err, errClaimStoreUnavailable) || marker != nil {
			t.Fatalf("marker with zero mutation: marker=%v err=%v", marker, err)
		}
		pre := binary.BigEndian.AppendUint64(a.evidenceInput(p, project, locator), 74)
		eval := [16]byte{75}
		pre = append(pre, eval[:]...)
		if proof, err := a.BindVerifiedOperationalObservation(p, project, locator, pre, replayHMAC(a.keys.binding, "ESOHEVD1", pre)); err == nil || proof != nil {
			t.Fatal("positive observation before marked revision")
		}
		intent := stage.projection.intent[0]
		stage.projection.intent[0] ^= 1
		if _, err := a.BindOperationalMarker(p, operationalTestMutation(t), stage); err == nil {
			t.Fatal("marker with stage for another intent")
		}
		stage.projection.intent[0] = intent
		f3.borrow(f3.c, f3.base, func(other *OperationalAccess, pOther OperationalProjection) {
			if _, err := other.BindOperationalMarker(pOther, operationalTestMutation(t), stage); err == nil {
				t.Fatal("marker with stage from another access")
			}
		})
	})
	f4 := operationalTestEstablished(t)
	operationalTestBorrowed(t, f4, func(a *OperationalAccess, p OperationalProjection) {
		p = operationalDriveTo(t, a, p, 3, f4.token)
		raw := testOperationalStagePreimage(p)
		current := bytes.Clone(raw)
		stage, err := a.BindOperationalStage(p, [32]byte{32}, [32]byte{31}, raw, func() ([]byte, error) {
			return bytes.Clone(current), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		status, p := a.Apply(ctx, p, operationalTestMutation(t), stage, testOperationalQualification(a))
		if status != OperationalApplied {
			t.Fatalf("stamp: %d", status)
		}
		m := operationalTestMutation(t)
		marker, err := a.BindOperationalMarker(p, m, stage)
		if err != nil {
			t.Fatal(err)
		}
		current[len(current)-1] ^= 1
		if _, err := a.BindOperationalMarker(p, operationalTestMutation(t), stage); err == nil {
			t.Fatal("marker bound with stale stage")
		}
		senders := 0
		status, out := a.ApplyFirstMarker(ctx, p, m, marker, testOperationalQualificationWith(a, f4.token),
			func(OperationalProjection) {
				senders++
			})
		row := f4.row(f4.base)
		if status != OperationalRefused || out.Revision() != 0 || senders != 0 || row["revision"] != int64(4) || row["dispatch_ref"] != nil {
			t.Fatalf("stale stage marker: %d %d senders=%d", status, out.Revision(), senders)
		}
	})
}

func TestOperationalLimitsCapacityAndReleaseFences(t *testing.T) {
	ctx := context.Background()
	t.Run("ExpiryMaximumLimit", func(t *testing.T) {
		f := operationalTestEstablished(t)
		count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), maxOperationalExpiryBatch, f.keys, f.expiryCheck())
		if count != 1 || check.Disposition() != OperationalApplied {
			t.Fatalf("maximum limit: count=%d disposition=%d", count, check.Disposition())
		}
	})
	t.Run("MarkerReleaseRetiredKeys", func(t *testing.T) {
		f := operationalTestEstablished(t)
		if err := f.c.ConfigureOperationalReleaseProofForProof(func(op OperationalOperation) {
			if op != OperationalMark {
				return
			}
			for _, id := range []string{f.keys.bindingID, f.keys.envelopeID} {
				if err := f.c.base.store.transitionReplayKeyState(ctx, id, replayKeyStateRetired); err != nil {
					t.Error(err)
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		senders := 0
		operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
			p = operationalDriveTo(t, a, p, 4, f.token)
			m := operationalTestMutation(t)
			marker := testOperationalMarker(t, a, p, m)
			status, out := a.ApplyFirstMarker(ctx, p, m, marker, testOperationalQualificationWith(a, f.token),
				func(OperationalProjection) {
					senders++
				})
			if status != OperationalAppliedReleaseFailed || out.Revision() != 0 || senders != 0 {
				t.Fatalf("marker retired keys: %d %d senders=%d", status, out.Revision(), senders)
			}
		})
		if f.row(f.base)["dispatch_ref"] == nil || f.revision() != 5 {
			t.Fatal("marker not committed")
		}
	})
	t.Run("MarkerReleaseStaleStage", func(t *testing.T) {
		f := operationalTestEstablished(t)
		var current []byte
		if err := f.c.ConfigureOperationalReleaseProofForProof(func(op OperationalOperation) {
			if op == OperationalMark && len(current) > 0 {
				current[len(current)-1] ^= 1
			}
		}); err != nil {
			t.Fatal(err)
		}
		senders := 0
		operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
			p = operationalDriveTo(t, a, p, 3, f.token)
			raw := testOperationalStagePreimage(p)
			current = bytes.Clone(raw)
			stage, err := a.BindOperationalStage(p, [32]byte{32}, [32]byte{31}, raw, func() ([]byte, error) {
				return bytes.Clone(current), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			status, p := a.Apply(ctx, p, operationalTestMutation(t), stage, testOperationalQualification(a))
			if status != OperationalApplied {
				t.Fatalf("stamp: %d", status)
			}
			m := operationalTestMutation(t)
			marker, err := a.BindOperationalMarker(p, m, stage)
			if err != nil {
				t.Fatal(err)
			}
			status, out := a.ApplyFirstMarker(ctx, p, m, marker, testOperationalQualificationWith(a, f.token),
				func(OperationalProjection) {
					senders++
				})
			if status != OperationalAppliedReleaseFailed || out.Revision() != 0 || senders != 0 {
				t.Fatalf("marker stale stage at release: %d %d senders=%d", status, out.Revision(), senders)
			}
		})
	})
	t.Run("OwnCommitReleaseUnknown", func(t *testing.T) {
		f := operationalTestEstablished(t)
		other := f.second()
		releaseCalls := 0
		if err := f.c.ConfigureOperationalReleaseProofForProof(func(op OperationalOperation) {
			if op == OperationalMark {
				releaseCalls++
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.c.ConfigureOperationalCommitFaultForProof(OperationalMark, false, func() {
			if _, err := f.advance(other, operationalStoreFixtureDigestB, 1); err != nil {
				t.Error(err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		senders := 0
		operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
			p = operationalDriveTo(t, a, p, 4, f.token)
			m := operationalTestMutation(t)
			marker := testOperationalMarker(t, a, p, m)
			status, out := a.ApplyFirstMarker(ctx, p, m, marker, testOperationalQualificationWith(a, f.token),
				func(OperationalProjection) {
					senders++
				})
			if status != OperationalUnknown || out.Revision() != 0 || senders != 0 || releaseCalls != 0 {
				t.Fatalf("own commit release: %d %d senders=%d release=%d", status, out.Revision(), senders, releaseCalls)
			}
		})
	})
}

func TestOperationalTimeNeverGoesBackward(t *testing.T) {
	ctx := context.Background()
	forgeTimes := func(t *testing.T, f *operationalStoreFixture, at time.Time) int64 {
		t.Helper()
		ns := at.UnixNano()
		forgeStoreClaimValues(t, f.c.base.sqliteStore().db, f.row(f.base)["claim_rowid"].(int64),
			[]string{"created_at_unix_ns", "updated_at_unix_ns"}, []any{ns, ns}, false)
		return ns
	}
	t.Run("ApplyFutureStoredTime", func(t *testing.T) {
		f := operationalTestEstablished(t)
		ns := forgeTimes(t, f, time.Now().Add(24*time.Hour).UTC())
		operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
			status, next := a.Apply(ctx, p, operationalTestMutation(t), operationalTestAssign(t), testOperationalQualification(a))
			if status != OperationalApplied || next.Revision() != 2 || f.row(f.base)["updated_at_unix_ns"].(int64) < ns {
				t.Fatalf("apply future time: %d %d", status, next.Revision())
			}
		})
	})
	t.Run("ExpiryFutureStoredTime", func(t *testing.T) {
		f := operationalTestEstablished(t)
		future := time.Now().Add(24 * time.Hour).UTC()
		ns := forgeTimes(t, f, future)
		count, _, check := f.c.ExpireOperational(ctx, future.Add(24*time.Hour), 8, f.keys, f.expiryCheck())
		after := f.row(f.base)
		if count != 1 || check.Disposition() != OperationalApplied || after["retention_state"] != int64(3) ||
			after["updated_at_unix_ns"] != ns || after["unavailable_at_unix_ns"] != ns {
			t.Fatalf("expiry future time: count=%d disposition=%d row=%v", count, check.Disposition(), after)
		}
	})
	t.Run("ExpiryWallClock", func(t *testing.T) {
		f := operationalTestEstablished(t)
		forgeTimes(t, f, time.Now().Add(-2*time.Hour).UTC())
		before := time.Now().Add(-time.Minute)
		count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
		if count != 1 || check.Disposition() != OperationalApplied || f.row(f.base)["updated_at_unix_ns"].(int64) < before.UnixNano() {
			t.Fatalf("expiry wall clock: count=%d disposition=%d", count, check.Disposition())
		}
	})
}

func TestOperationalAccessScopedCommandsAndLifetime(t *testing.T) {
	ctx := context.Background()
	project, locator, request := operationalTestProject, operationalTestLocator, operationalTestRequest
	t.Run("ForeignAccessCommands", func(t *testing.T) {
		f := operationalTestEstablished(t)
		operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
			status, p := a.Apply(ctx, p, operationalTestMutation(t), operationalTestAssign(t), testOperationalQualification(a))
			if status != OperationalApplied {
				t.Fatalf("assign: %d", status)
			}
			f.borrow(f.c, f.base, func(other *OperationalAccess, pOther OperationalProjection) {
				intent, err := a.BindOperationalIntent(p, locator)
				if err != nil {
					t.Fatal(err)
				}
				status, out := other.Apply(ctx, pOther, operationalTestMutation(t), intent, testOperationalQualification(other))
				if status != OperationalRefused || out.Revision() != 0 || f.revision() != 2 {
					t.Fatalf("foreign intent: %d %d revision=%d", status, out.Revision(), f.revision())
				}
			})
			intent, err := a.BindOperationalIntent(p, locator)
			if err != nil {
				t.Fatal(err)
			}
			status, p = a.Apply(ctx, p, operationalTestMutation(t), intent, testOperationalQualification(a))
			if status != OperationalApplied {
				t.Fatalf("intent: %d", status)
			}
			stageRaw := testOperationalStagePreimage(p)
			stage, err := a.BindOperationalStage(p, project, locator, stageRaw, func() ([]byte, error) {
				return bytes.Clone(stageRaw), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			f.borrow(f.c, f.base, func(other *OperationalAccess, pOther OperationalProjection) {
				status, out := other.Apply(ctx, pOther, operationalTestMutation(t), stage, testOperationalQualification(other))
				if status != OperationalRefused || out.Revision() != 0 || f.revision() != 3 {
					t.Fatalf("foreign stage: %d %d revision=%d", status, out.Revision(), f.revision())
				}
			})
			status, p = a.Apply(ctx, p, operationalTestMutation(t), stage, testOperationalQualification(a))
			if status != OperationalApplied {
				t.Fatalf("stamp: %d", status)
			}
			m := operationalTestMutation(t)
			marker := testOperationalMarker(t, a, p, m)
			senders := 0
			status, out := a.ApplyFirstMarker(ctx, p, operationalTestMutation(t), marker, testOperationalQualification(a),
				func(OperationalProjection) {
					senders++
				})
			if status != OperationalRefused || out.Revision() != 0 || senders != 0 || f.revision() != 4 {
				t.Fatalf("marker mutation mismatch: %d %d senders=%d revision=%d", status, out.Revision(), senders, f.revision())
			}
			status, p = a.ApplyFirstMarker(ctx, p, m, marker, testOperationalQualification(a),
				func(OperationalProjection) {
					senders++
				})
			if status != OperationalMarkerDirect || senders != 1 {
				t.Fatalf("marker: %d senders=%d", status, senders)
			}
			proof := operationalTestAcceptance(t, a, p)
			f.borrow(f.c, f.base, func(other *OperationalAccess, pOther OperationalProjection) {
				status, out := other.Apply(ctx, pOther, operationalTestMutation(t), proof, nil)
				if status != OperationalRefused || out.Revision() != 0 || f.revision() != 5 {
					t.Fatalf("foreign acceptance: %d %d revision=%d", status, out.Revision(), f.revision())
				}
			})
		})
	})
	t.Run("BindingsAfterBorrow", func(t *testing.T) {
		f := operationalTestEstablished(t)
		var old *OperationalAccess
		var accepted OperationalProjection
		operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
			old = a
			p = operationalDriveTo(t, a, p, 5, f.token)
			proof := operationalTestAcceptance(t, a, p)
			var status OperationalDisposition
			status, accepted = a.Apply(ctx, p, operationalTestMutation(t), proof, nil)
			if status != OperationalApplied || accepted.Revision() != 6 {
				t.Fatalf("acceptance: %d %d", status, accepted.Revision())
			}
			if record, err := a.BindOperationalRefusal(accepted, project, locator, request, 403); err == nil || record != nil {
				t.Fatal("refusal bound on accepted row")
			}
		})
		if old.VerifyOperationalReceipt(accepted, project, locator) {
			t.Fatal("expired access verified receipt")
		}
		f2 := operationalTestEstablished(t)
		var oldRefuse *OperationalAccess
		var refused OperationalProjection
		operationalTestBorrowed(t, f2, func(a *OperationalAccess, p OperationalProjection) {
			oldRefuse = a
			p = operationalDriveTo(t, a, p, 5, f2.token)
			status, out := a.Apply(ctx, p, operationalTestMutation(t), operationalTestRefusal(t, a, p, 403), nil)
			if status != OperationalApplied || !out.Refused() {
				t.Fatalf("refusal: %d", status)
			}
			refused = out
		})
		if oldRefuse.VerifyOperationalRefusal(refused, project, locator, request) {
			t.Fatal("expired access verified refusal")
		}
		f3 := operationalTestEstablished(t)
		var oldBind *OperationalAccess
		var marked OperationalProjection
		var pre []byte
		var witness [32]byte
		operationalTestBorrowed(t, f3, func(a *OperationalAccess, p OperationalProjection) {
			oldBind = a
			p = operationalDriveTo(t, a, p, 5, f3.token)
			marked = p
			pre = binary.BigEndian.AppendUint64(a.evidenceInput(p, project, locator), 74)
			eval := [16]byte{75}
			pre = append(pre, eval[:]...)
			witness = replayHMAC(a.keys.binding, "ESOHEVD1", pre)
			if _, err := a.BindVerifiedOperationalObservation(p, project, locator, pre, witness); err != nil {
				t.Fatal(err)
			}
		})
		if _, err := oldBind.BindVerifiedOperationalObservation(marked, project, locator, pre, witness); err == nil {
			t.Fatal("expired access bound observation")
		}
	})
}

func TestOperationalCopiedCustodyRefusesOperations(t *testing.T) {
	ctx := context.Background()
	f := operationalTestEstablished(t)
	copied := operationalTestCopiedCustody(f.c)
	count, skips, check := copied.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
	if count != 0 || skips.Total() != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalClosed ||
		f.row(f.base)["retention_state"] != int64(1) {
		t.Fatalf("copied expiry: count=%d skips=%d disposition=%d reason=%d", count, skips.Total(), check.Disposition(), check.Reason())
	}
	if err := copied.ConfigureOperationalPrestageProofForProof(OperationalPrestageProofHooks{}); !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("copied custody configured proof hooks: %v", err)
	}
}

func TestOperationalCloseIsIdempotent(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.c.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestOperationalExpiryEmptyTurnAnswersNoChange(t *testing.T) {
	ctx := context.Background()
	f := operationalTestEstablished(t)
	f.driveOperational(f.base, 5, "accept")
	rewrote := false
	checkFn := f.expiryCheck()
	verify := func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
		match, check, err := checkFn(view)
		return match, func(a *OperationalAccess, p OperationalProjection) bool {
			ok := check(a, p)
			if ok && !rewrote {
				rewrote = true
				row := f.row(f.base)
				ref := bytes.Clone(row["provider_observation_ref"].([]byte))
				ref[len(ref)-1] ^= 1
				forgeStoreClaimValues(t, f.c.base.sqliteStore().db, row["claim_rowid"].(int64),
					[]string{"provider_observation_ref"}, []any{ref}, false)
			}
			return ok
		}, err
	}
	count, skips, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, verify)
	if !rewrote || count != 0 || skips.Total() != 0 || check.Disposition() != OperationalNoChange {
		t.Fatalf("empty expiry turn: rewrote=%t count=%d skips=%d disposition=%d", rewrote, count, skips.Total(), check.Disposition())
	}
}

func TestOperationalClaimClockAndOptionalTimeRules(t *testing.T) {
	t.Run("SystemClock", func(t *testing.T) {
		got := (systemClaimClock{}).Now()
		if got.Location() != time.UTC || got != got.Round(0) {
			t.Fatalf("system clock = %v location=%v", got, got.Location())
		}
	})
	t.Run("FixedClock", func(t *testing.T) {
		zone := time.FixedZone("offset", 19800)
		input := time.Date(2026, 2, 3, 4, 5, 6, 7, zone)
		got := (fixedClaimClock{now: input}).Now()
		if got.Location() != time.UTC || !got.Equal(input) || got != got.Round(0) {
			t.Fatalf("fixed clock = %v location=%v", got, got.Location())
		}
	})
	t.Run("SomeClaimTime", func(t *testing.T) {
		zone := time.FixedZone("offset", 19800)
		input := time.Date(2026, 2, 3, 4, 5, 6, 7, zone)
		got := someClaimTime(input)
		if got != someClaimTime(input.UTC()) {
			t.Fatalf("someClaimTime = %v, want normalized", got)
		}
	})
	t.Run("OptionalTimePresence", func(t *testing.T) {
		present := someClaimTime(time.Unix(1700000000, 0))
		absent := noClaimTime()
		if present.equal(absent) || absent.equal(present) {
			t.Fatal("optional time equality ignored presence")
		}
	})
}

func TestOperationalDurableDescriptorValidationRules(t *testing.T) {
	mutation := mustPrivateMutationRef(t, bytes.Repeat([]byte{0x51}, 32))
	binding := operationalTestInputBinding(t, 0x52)
	complete := operationalTestDescriptor(t, mutation, durableOperationAssignRun, binding)
	t.Run("BindingValidityEquality", func(t *testing.T) {
		invalid := binding
		invalid.valid = false
		if binding.equal(invalid) || invalid.equal(binding) {
			t.Fatal("binding equality ignored validity")
		}
	})
	t.Run("BindingBytesAreACopy", func(t *testing.T) {
		returned := binding.bytes()
		if len(returned) != durableOperationInputBindingLength {
			t.Fatalf("binding bytes length=%d", len(returned))
		}
		returned[0] ^= 0xff
		if binding.bytes()[0] != 0x52 {
			t.Fatal("binding bytes aliased the stored bytes")
		}
	})
	t.Run("BindingFormat", func(t *testing.T) {
		invalid := durableOperationInputBinding{}
		if got := fmt.Sprintf("%#v", binding); got != "durableOperationInputBinding{opaque}" {
			t.Fatalf("valid binding format = %q", got)
		}
		if got := fmt.Sprintf("%#v", invalid); got != "durableOperationInputBinding{invalid}" {
			t.Fatalf("invalid binding format = %q", got)
		}
	})
	t.Run("DescriptorFormat", func(t *testing.T) {
		if got := fmt.Sprintf("%#v", complete); got != "durableLatestOperationDescriptor{opaque}" {
			t.Fatalf("complete descriptor format = %q", got)
		}
		if got := fmt.Sprintf("%#v", durableLatestOperationDescriptor{}); got != "durableLatestOperationDescriptor{invalid}" {
			t.Fatalf("invalid descriptor format = %q", got)
		}
	})
	t.Run("CompleteConstructorChecksDescriptor", func(t *testing.T) {
		_, err := newCompleteDurableLatestOperationDescriptor(mutation, durableOperationAssignRun, durableOperationInputBinding{})
		if !errors.Is(err, errInvalidDurableLatestOperation) {
			t.Fatalf("incomplete descriptor constructor error = %v", err)
		}
	})
	t.Run("LegacyConstructorChecksDescriptor", func(t *testing.T) {
		_, err := newLegacyDurableLatestOperationDescriptor(durableMutationRef{})
		if !errors.Is(err, errInvalidDurableLatestOperation) {
			t.Fatalf("invalid legacy descriptor constructor error = %v", err)
		}
	})
	t.Run("CompleteChecksKind", func(t *testing.T) {
		invalid := durableLatestOperationDescriptor{
			mutation: mutation,
			kind:     durableOperationInvalid,
			binding:  binding,
		}
		if invalid.complete() {
			t.Fatal("complete accepted an invalid kind")
		}
	})
	t.Run("CompleteChecksMutation", func(t *testing.T) {
		invalid := durableLatestOperationDescriptor{
			mutation: durableMutationRef{},
			kind:     durableOperationAssignRun,
			binding:  binding,
		}
		if invalid.complete() {
			t.Fatal("complete accepted an invalid mutation")
		}
	})
	t.Run("LegacyChecksMutation", func(t *testing.T) {
		invalid := durableLatestOperationDescriptor{mutation: durableMutationRef{}}
		if invalid.legacyUnbound() {
			t.Fatal("legacyUnbound accepted an invalid mutation")
		}
	})
	t.Run("OperationalCodecRejectsCallObservation", func(t *testing.T) {
		call := operationalTestDescriptor(t, mutation, durableOperationRecordProviderCallObservation, binding)
		if call.validForCodec(durableClaimCodecVersionOperational, mutation) {
			t.Fatal("operational codec accepted a call observation")
		}
	})
	t.Run("UnknownCodecRejected", func(t *testing.T) {
		if complete.validForCodec(0, mutation) || complete.validForCodec(999, mutation) {
			t.Fatal("validForCodec accepted an unknown codec")
		}
	})
}

func TestOperationalDurableDescriptorEqualityRules(t *testing.T) {
	mutation := mustPrivateMutationRef(t, bytes.Repeat([]byte{0x61}, 32))
	otherMutation := mustPrivateMutationRef(t, bytes.Repeat([]byte{0x62}, 32))
	binding := operationalTestInputBinding(t, 0x63)
	otherBinding := operationalTestInputBinding(t, 0x64)
	base := operationalTestDescriptor(t, mutation, durableOperationAssignRun, binding)
	t.Run("ConstructorClonesMutation", func(t *testing.T) {
		mutable := mustPrivateMutationRef(t, bytes.Repeat([]byte{0x65}, 32))
		descriptor, err := newCompleteDurableLatestOperationDescriptor(mutable, durableOperationAssignRun, binding)
		if err != nil {
			t.Fatal(err)
		}
		mutable.ref.value[0] ^= 0xff
		if !descriptor.mutation.equal(mustPrivateMutationRef(t, bytes.Repeat([]byte{0x65}, 32))) {
			t.Fatal("descriptor mutation aliased its input bytes")
		}
	})
	t.Run("KindMismatch", func(t *testing.T) {
		other := operationalTestDescriptor(t, mutation, durableOperationRecordProviderEffectIntent, binding)
		if base.equal(other) {
			t.Fatal("descriptor equality ignored kind")
		}
	})
	t.Run("BindingMismatch", func(t *testing.T) {
		other := operationalTestDescriptor(t, mutation, durableOperationAssignRun, otherBinding)
		if base.equal(other) {
			t.Fatal("descriptor equality ignored binding")
		}
	})
	t.Run("MutationMismatch", func(t *testing.T) {
		other := operationalTestDescriptor(t, otherMutation, durableOperationAssignRun, binding)
		if base.equal(other) {
			t.Fatal("descriptor equality ignored mutation")
		}
	})
	t.Run("PartialIncomingConflict", func(t *testing.T) {
		partial := durableLatestOperationDescriptor{mutation: mutation, kind: durableOperationAssignRun}
		if got := compareDurableLatestOperation(base, partial); got != durableOperationReplayConflict {
			t.Fatalf("partial incoming replay = %d", got)
		}
	})
	t.Run("EstablishPredecessor", func(t *testing.T) {
		_, err := deriveDurableOperationDescriptor(mutation, durableOperationEstablishClaim, initialClaimRevision)
		if !errors.Is(err, errInvalidDurableOperationInputBinding) {
			t.Fatalf("establish predecessor error = %v", err)
		}
	})
	t.Run("OperationPartTags", func(t *testing.T) {
		run := mustPrivateRunRef(t, bytes.Repeat([]byte{0x66}, 32))
		fact := mustPrivateFactRef(t, bytes.Repeat([]byte{0x67}, 32))
		if got := operationPartRunRef(run).tag; got != durableOperationPartRunRef {
			t.Fatalf("run ref part tag = %d", got)
		}
		if got := operationPartFactRef(fact).tag; got != durableOperationPartFactRef {
			t.Fatalf("fact ref part tag = %d", got)
		}
	})
}

func TestOperationalActiveRecordValidationRules(t *testing.T) {
	ctx := context.Background()
	load := func(t *testing.T, f *operationalStoreFixture) durableClaimRecord {
		t.Helper()
		record, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	invalid := func(t *testing.T, record durableClaimRecord) {
		t.Helper()
		if err := record.validate(); !errors.Is(err, errInvalidDurableRecord) {
			t.Fatalf("validate = %v, want invalid record", err)
		}
	}
	t.Run("ZeroLastMutation", func(t *testing.T) {
		f := operationalTestEstablished(t)
		record := load(t, f)
		zero := durableMutationRef{ref: opaqueRef{value: make([]byte, 32)}}
		record.lastMutation = zero
		record.latestOperation.mutation = zero.clone()
		invalid(t, record)
	})
	t.Run("RevisionOneOtherPhase", func(t *testing.T) {
		f := operationalTestEstablished(t)
		record := load(t, f)
		record.phase.tag = durablePhaseAmbiguousBeforeAssignment
		invalid(t, record)
	})
	t.Run("RevisionOneOtherOperation", func(t *testing.T) {
		f := operationalTestEstablished(t)
		record := load(t, f)
		descriptor, err := deriveDurableOperationDescriptor(
			record.lastMutation,
			durableOperationAssignRun,
			initialClaimRevision,
		)
		if err != nil {
			t.Fatal(err)
		}
		record.latestOperation = descriptor
		invalid(t, record)
	})
	t.Run("ActiveRevisionSeven", func(t *testing.T) {
		f := operationalTestEstablished(t)
		f.driveOperational(f.base, 5, "accept")
		record := load(t, f)
		record.revision = 7
		invalid(t, record)
	})
	t.Run("NonterminalOtherPhase", func(t *testing.T) {
		f := operationalTestEstablished(t)
		f.driveOperational(f.base, 2, "")
		record := load(t, f)
		record.phase.tag = durablePhasePendingAfterAssignment
		invalid(t, record)
	})
	t.Run("ExpiredRecordInvalid", func(t *testing.T) {
		f := operationalTestEstablished(t)
		record := load(t, f)
		record.createdAt = time.Time{}
		_, err := expiredOperationalRecord(record, time.Unix(1700000000, 0).UTC(), f.keys)
		if !errors.Is(err, errInvalidDurableRecord) {
			t.Fatalf("expired record validation error = %v", err)
		}
	})
}

func TestOperationalStorageReasonMappings(t *testing.T) {
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	rows := []struct {
		name string
		ctx  context.Context
		err  error
		want OperationalReason
	}{
		{"Canceled", canceled, errClaimStoreUnavailable, OperationalCanceled},
		{"Capacity", ctx, errOperationalCapacity, OperationalCapacity},
		{"Corrupt", ctx, errClaimStoreCorrupt, OperationalIntegrity},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			got := operationalStorageReason(row.ctx, row.err)
			if got != row.want {
				t.Fatalf("reason=%d want=%d err=%v", got, row.want, row.err)
			}
		})
	}
}

func TestOperationalBorrowExpiredUnqualifiedCustody(t *testing.T) {
	ctx := context.Background()
	f := operationalTestEstablished(t)
	count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
	if count != 1 || check.Disposition() != OperationalApplied {
		t.Fatalf("expiry: count=%d disposition=%d", count, check.Disposition())
	}
	if err := os.Chmod(f.path, 0o640); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(f.path, 0o600); err != nil {
			t.Errorf("restore database mode: %v", err)
		}
	}()
	check = f.read(f.c, f.base, OperationalRetainedRead, false)
	if check.Disposition() != OperationalRefused || check.Reason() != OperationalIntegrity {
		t.Fatalf("unqualified borrow: disposition=%d reason=%d", check.Disposition(), check.Reason())
	}
}

func TestOperationalBindVerifiedRejectsZeroRealm(t *testing.T) {
	project := [32]byte{32}
	f := operationalTestEstablished(t)
	var target [32]byte
	operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
		p = operationalDriveTo(t, a, p, 5, f.token)
		target = operationalIntentRef(p, [32]byte{})
	})
	row := f.row(f.base)
	forgeStoreClaimValues(t, f.c.base.sqliteStore().db, row["claim_rowid"].(int64),
		[]string{"effect_intent_ref"}, []any{target[:]}, false)
	operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
		if p.intent != target {
			t.Fatal("forged intent did not project")
		}
		pre := binary.BigEndian.AppendUint64(a.evidenceInput(p, project, [32]byte{}), 74)
		eval := [16]byte{75}
		pre = append(pre, eval[:]...)
		witness := replayHMAC(a.keys.binding, "ESOHEVD1", pre)
		proof, err := a.BindVerifiedOperationalObservation(p, project, [32]byte{}, pre, witness)
		if !errors.Is(err, errClaimStoreUnavailable) || proof != nil {
			t.Fatalf("zero realm proof=%v err=%v", proof, err)
		}
	})
}

func TestOperationalNewRecordNormalizationAndWireDomain(t *testing.T) {
	ctx := context.Background()
	f := operationalTestEstablished(t)
	record, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("NormalizedTime", func(t *testing.T) {
		zone := time.FixedZone("offset", 19800)
		now := time.Date(2026, 2, 3, 4, 5, 6, 7, zone)
		got, err := newOperationalRecord(record.claim, record.plan, record.replay, now, record.lastMutation.clone())
		if err != nil {
			t.Fatal(err)
		}
		if got.createdAt.Location() != time.UTC || got.updatedAt.Location() != time.UTC {
			t.Fatalf("record times = %v, %v", got.createdAt, got.updatedAt)
		}
	})
	t.Run("EstablishmentWireDomain", func(t *testing.T) {
		mutation := mustPrivateMutationRef(t, bytes.Repeat([]byte{0x56}, 32))
		now := time.Unix(1700000000, 123).UTC()
		got, err := newOperationalRecord(record.claim, record.plan, record.replay, now, mutation)
		if err != nil {
			t.Fatal(err)
		}
		resolved, inapplicable, err := sqliteWitnessMasks(record.plan.Witness())
		if err != nil {
			t.Fatal(err)
		}
		wire := []byte("ESRSEST2")
		wire = append(wire, record.claim.caller.ref.value...)
		wire = append(wire, record.claim.submitKey.ref.value...)
		wire = binary.BigEndian.AppendUint32(wire, uint32(len(record.plan.binding.ref.value)))
		wire = append(wire, record.plan.binding.ref.value...)
		wire = binary.BigEndian.AppendUint16(wire, uint16(resolved))
		wire = binary.BigEndian.AppendUint16(wire, uint16(inapplicable))
		wire = append(wire, byte(durablePhasePendingBeforeAssignment))
		wire = binary.BigEndian.AppendUint64(wire, uint64(now.UnixNano()))
		wire = binary.BigEndian.AppendUint16(wire, durableClaimCodecVersionOperational)
		d := record.replay
		wire = append(wire, byte(d.scope))
		wire = binary.BigEndian.AppendUint16(wire, uint16(d.intentFormat))
		wire = append(wire, d.intentMAC[:]...)
		wire = append(wire, d.contextMAC[:]...)
		wire = binary.BigEndian.AppendUint16(wire, uint16(d.wrapperFormat))
		wire = binary.BigEndian.AppendUint16(wire, uint16(d.payloadFormat))
		wire = binary.BigEndian.AppendUint16(wire, uint16(d.algorithm))
		wire = append(wire, d.ref...)
		wire = binary.BigEndian.AppendUint32(wire, uint32(d.size))
		wire = append(wire, d.fileSHA[:]...)
		wire = binary.BigEndian.AppendUint16(wire, uint16(len(d.bindingKeyID)))
		wire = append(wire, d.bindingKeyID...)
		wire = append(wire, d.bindingKeyFP[:]...)
		wire = binary.BigEndian.AppendUint16(wire, uint16(len(d.envelopeKeyID)))
		wire = append(wire, d.envelopeKeyID...)
		wire = append(wire, d.envelopeKeyFP[:]...)
		preimage := append([]byte(durableOperationInputBindingDomain), 0)
		preimage = binary.BigEndian.AppendUint16(preimage, uint16(durableOperationEstablishClaim))
		preimage = binary.BigEndian.AppendUint64(preimage, 0)
		preimage = binary.BigEndian.AppendUint16(preimage, durableOperationPartSyntheticDescriptor)
		preimage = binary.BigEndian.AppendUint32(preimage, uint32(len(wire)))
		preimage = append(preimage, wire...)
		want := sha256.Sum256(preimage)
		if !got.latestOperation.binding.valid || got.latestOperation.binding.value != want {
			t.Fatalf("establishment binding = %x, want %x", got.latestOperation.binding.value, want)
		}
	})
}

type beforeTurnClaimStore struct {
	claimStore
	before func()
}

func (s *beforeTurnClaimStore) reserveReplaySealUseWithScope(ctx context.Context, keys PrivateReplayKeys,
	frozenDigest [32]byte, isolatedLifetimeProfile bool, operational *PrivateReplayFrozen) (*privateSealPermit, error) {
	permit, err := s.claimStore.reserveReplaySealUseWithScope(ctx, keys, frozenDigest, isolatedLifetimeProfile, operational)
	if permit != nil {
		permit.issuer = s
	}
	return permit, err
}

func (s *beforeTurnClaimStore) consumeReplaySealPermit(ctx context.Context, keys PrivateReplayKeys,
	frozenDigest [32]byte, permit *privateSealPermit) error {
	accepted := permit.consume(s, keys.envelopeID, keys.envelopeFP, frozenDigest)
	if !keys.valid || !accepted {
		return errClaimStoreUnavailable
	}
	if err := s.claimStore.checkOriginalReplayKeys(ctx, keys, true); err != nil {
		return errClaimStoreUnavailable
	}
	return nil
}

func (s *beforeTurnClaimStore) runOperationalTurn(ctx context.Context, turn operationalTurnSpec) operationalTurnResult {
	if s.before != nil {
		before := s.before
		s.before = nil
		before()
	}
	return s.claimStore.runOperationalTurn(ctx, turn)
}

type retryingOperationalTurnStore struct {
	claimStore
	turns int
}

func (s *retryingOperationalTurnStore) runOperationalTurn(ctx context.Context, turn operationalTurnSpec) operationalTurnResult {
	s.turns++
	first := turn
	first.fault = operationalCommitFault{op: turn.op, rollback: true}
	_ = s.claimStore.runOperationalTurn(ctx, first)
	s.turns++
	return s.claimStore.runOperationalTurn(ctx, turn)
}

type recordOverrideClaimStore struct {
	claimStore
	override func(durableClaimRecord) durableClaimRecord
}

func (s *recordOverrideClaimStore) loadClaim(ctx context.Context, query loadClaimQuery) (durableClaimRecord, error) {
	record, err := s.claimStore.loadClaim(ctx, query)
	if err != nil || s.override == nil {
		return record, err
	}
	return s.override(record), nil
}

func TestOperationalDNSNameLengthBoundary(t *testing.T) {
	valid253 := strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63),
		strings.Repeat("c", 63), strings.Repeat("d", 61)}, ".")
	invalid254 := strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63),
		strings.Repeat("c", 63), strings.Repeat("d", 62)}, ".")
	if len(valid253) != 253 || len(invalid254) != 254 {
		t.Fatalf("DNS name lengths = %d and %d", len(valid253), len(invalid254))
	}
	if !operationalDNSName([]byte(valid253)) {
		t.Fatal("253-byte DNS name was refused")
	}
	if operationalDNSName([]byte(invalid254)) {
		t.Fatal("254-byte DNS name was accepted")
	}
}

func TestOperationalActiveProgressRejectsRevisionBelowTwo(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	f.driveOperational(f.base, 2, "")
	record, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
	if err != nil {
		t.Fatal(err)
	}
	record.revision = 0
	err = record.validateActiveOperationalProgress()
	t.Logf("active progress revision zero error: %v", err)
	if !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("active progress revision zero error = %v", err)
	}
}

func TestOperationalCloseRefusesNilAndCopiedCustody(t *testing.T) {
	var nilCustody *OperationalCustody
	if err := nilCustody.Close(); !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("nil custody close error = %v", err)
	}
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	copied := operationalTestCopiedCustody(f.c)
	if err := copied.Close(); !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("copied custody close error = %v", err)
	}
	if err := f.c.Close(); err != nil {
		t.Fatalf("original custody after copied close: %v", err)
	}
}

func TestOperationalBorrowAcceptsTwoByteIntentLength(t *testing.T) {
	ctx := context.Background()
	f := operationalTestEstablished(t)
	raw := operationalFixturePayload(t, f.base, f.keys, f.root)
	verifyCalls, useCalls := 0, 0
	verify := func(*OperationalOriginalView) (OperationalOriginalMatch, error) {
		verifyCalls++
		return MatchOperationalOriginal(f.base.claim, f.base.plan, raw)
	}
	use := func(*OperationalAccess, OperationalProjection) {
		useCalls++
	}
	check := f.c.WithOperationalOriginal(ctx, f.base.claim, f.keys, []byte{0x01, 0x02},
		OperationalRetainedRead, verify, use)
	t.Logf("two-byte intent borrow disposition=%d reason=%d", check.Disposition(), check.Reason())
	if check.Disposition() != OperationalConflict || check.Reason() != OperationalIntentConflict ||
		verifyCalls != 1 || useCalls != 0 {
		t.Fatalf("two-byte intent borrow: disposition=%d reason=%d verify=%d use=%d",
			check.Disposition(), check.Reason(), verifyCalls, useCalls)
	}
}

func TestOperationalAuthenticateObjectRejectsCanceledContext(t *testing.T) {
	f := operationalTestEstablished(t)
	operationalTestBorrowed(t, f, func(a *OperationalAccess, _ OperationalProjection) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		defer cancel()
		raw, header, err := a.authenticateObject(ctx)
		t.Logf("canceled object authentication error: %v", err)
		if !errors.Is(err, errClaimStoreUnavailable) || raw != nil || header != nil {
			t.Fatalf("canceled object authentication raw=%d header=%d err=%v", len(raw), len(header), err)
		}
	})
}

func TestOperationalAuthenticateObjectDetectsReadError(t *testing.T) {
	f := operationalTestEstablished(t)
	operationalTestBorrowed(t, f, func(a *OperationalAccess, _ OperationalProjection) {
		rel := a.record.replay.ref[11:]
		fd, err := unix.Openat(f.c.base.parentFD, rel, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("open write-only object handle: %v", err)
		}
		defer func() {
			if closeErr := unix.Close(fd); closeErr != nil {
				t.Errorf("close write-only object handle: %v", closeErr)
			}
		}()
		probe := &OperationalAccess{
			issuer: a.issuer, record: a.record.clone(), keys: a.keys, life: a.life,
			objectFD: fd, object: a.object,
		}
		probe.self = probe
		raw, header, authErr := probe.authenticateObject(context.Background())
		t.Logf("write-only object authentication error: %v", authErr)
		if !errors.Is(authErr, errClaimStoreUnavailable) || raw != nil || header != nil {
			t.Fatalf("write-only object authentication raw=%d header=%d err=%v", len(raw), len(header), authErr)
		}
	})
}

func TestOperationalEstablishRefusesChangedOriginal(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	raw := operationalFixturePayload(t, f.base, f.keys, f.root)
	original := f.c.base.store
	wrapper := &beforeTurnClaimStore{claimStore: original, before: func() {
		raw[len(raw)-1] ^= 0x01
	}}
	f.c.base.store = wrapper
	check := f.c.EstablishOperational(ctx, f.base.claim, f.base.plan, f.keys, raw, f.token)
	f.c.base.store = original
	claims := f.count("SELECT count(*) FROM reliable_submit_claims WHERE codec_version=5")
	t.Logf("changed original establish disposition=%d reason=%d claims=%d", check.Disposition(), check.Reason(), claims)
	if check.Disposition() != OperationalRefused || check.Reason() != OperationalUnavailable || claims != 0 {
		t.Fatalf("changed original establish disposition=%d reason=%d claims=%d",
			check.Disposition(), check.Reason(), claims)
	}
}

func TestOperationalBindMarkerRefusesStageForAnotherRun(t *testing.T) {
	ctx := context.Background()
	f := operationalTestEstablished(t)
	operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
		status, p := a.Apply(ctx, p, operationalTestMutation(t), operationalTestAssign(t), testOperationalQualification(a))
		if status != OperationalApplied {
			t.Fatalf("assign: %d", status)
		}
		intent, err := a.BindOperationalIntent(p, [32]byte{31})
		if err != nil {
			t.Fatal(err)
		}
		status, p = a.Apply(ctx, p, operationalTestMutation(t), intent, testOperationalQualification(a))
		if status != OperationalApplied {
			t.Fatalf("intent: %d", status)
		}
		raw := testOperationalStagePreimage(p)
		stage, err := a.BindOperationalStage(p, [32]byte{32}, [32]byte{31}, raw, func() ([]byte, error) {
			return bytes.Clone(raw), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		status, p = a.Apply(ctx, p, operationalTestMutation(t), stage, testOperationalQualification(a))
		if status != OperationalApplied {
			t.Fatalf("stamp: %d", status)
		}
		before := f.row(f.base)
		badStage := *stage
		badStage.self = &badStage
		badStage.projection.run = p.run + "-other"
		marker, err := a.BindOperationalMarker(p, operationalTestMutation(t), &badStage)
		t.Logf("stage for another run error: %v", err)
		if !errors.Is(err, errClaimStoreUnavailable) || marker != nil || !reflect.DeepEqual(before, f.row(f.base)) {
			t.Fatalf("stage for another run marker=%v err=%v", marker, err)
		}
	})
}

func TestOperationalProjectionEqualComparesIntent(t *testing.T) {
	base := OperationalProjection{
		revision: 5, run: "esoh-" + strings.Repeat("0", 63) + "1",
		original: [32]byte{1}, intent: [32]byte{2}, stamp: [32]byte{3},
		dispatch: [32]byte{4}, observation: [32]byte{5},
	}
	if !operationalProjectionEqual(base, base) {
		t.Fatal("identical projections did not compare equal")
	}
	other := base
	other.intent[0] ^= 0x01
	if operationalProjectionEqual(base, other) {
		t.Fatal("projection equality ignored intent")
	}
}

func TestOperationalCopiedAccessPrestageRefused(t *testing.T) {
	ctx := context.Background()
	f := operationalTestEstablished(t)
	operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
		p = operationalDriveTo(t, a, p, 3, f.token)
		before := f.row(f.base)
		copied := &OperationalAccess{
			issuer: a.issuer, record: a.record.clone(), keys: a.keys, life: a.life,
			objectFD: a.objectFD, object: a.object, header: a.header, digest: a.digest,
		}
		copied.self = a
		check := copied.Prestage(ctx, p, testOperationalQualification(copied))
		t.Logf("copied access prestage disposition=%d reason=%d", check.Disposition(), check.Reason())
		if check.Disposition() != OperationalRefused || check.Reason() != OperationalClosed ||
			!reflect.DeepEqual(before, f.row(f.base)) {
			t.Fatalf("copied access prestage disposition=%d reason=%d", check.Disposition(), check.Reason())
		}
		original := a.Prestage(ctx, p, testOperationalQualification(a))
		if original.Disposition() != OperationalNoChange || original.Reason() != OperationalReasonNone {
			t.Fatalf("original access prestage disposition=%d reason=%d", original.Disposition(), original.Reason())
		}
	})
}

func TestOperationalCommandShapeRejectsInvalidAssignRun(t *testing.T) {
	f := operationalTestEstablished(t)
	operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
		before := f.row(f.base)
		shape, err := a.operationalCommandShape(p, operationalTestMutation(t), AssignOperationalRun{})
		t.Logf("invalid assign run shape error: %v", err)
		if !errors.Is(err, errInvalidDurableRecord) || shape.op != 0 || shape.transition != nil ||
			!reflect.DeepEqual(before, f.row(f.base)) {
			t.Fatalf("invalid assign run shape op=%d err=%v", shape.op, err)
		}
	})
}

func TestOperationalAcceptanceShapeRechecksProjection(t *testing.T) {
	ctx := context.Background()
	f := operationalTestEstablished(t)
	operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
		p = operationalDriveTo(t, a, p, 5, f.token)
		proof := operationalTestAcceptance(t, a, p)
		shape, err := a.operationalCommandShape(p, operationalTestMutation(t), proof)
		if err != nil {
			t.Fatalf("acceptance shape: %v", err)
		}
		record, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
		if err != nil {
			t.Fatal(err)
		}
		before := f.row(f.base)
		tampered := record.clone()
		last := tampered.replay.ref[len(tampered.replay.ref)-1]
		replacement := byte('0')
		if last == '0' {
			replacement = '1'
		}
		tampered.replay.ref = tampered.replay.ref[:len(tampered.replay.ref)-1] + string(replacement)
		actual, projectErr := projectOperational(tampered, a.header, a.keys)
		if projectErr != nil || operationalProjectionEqual(actual, proof.projection) {
			t.Fatalf("tampered record projection err=%v equal=%t", projectErr, operationalProjectionEqual(actual, proof.projection))
		}
		phase, _, _, transitionErr := shape.transition(tampered, time.Now())
		t.Logf("acceptance transition for another projection error: %v", transitionErr)
		if !errors.Is(transitionErr, errInvalidDurableRecord) || phase != nil || !reflect.DeepEqual(before, f.row(f.base)) {
			t.Fatalf("acceptance transition phase=%v err=%v", phase, transitionErr)
		}
	})
}

func TestOperationalFactStepPropagatesHydrationError(t *testing.T) {
	ctx := context.Background()
	f := operationalTestEstablished(t)
	f.driveOperational(f.base, 2, "")
	record, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
	if err != nil {
		t.Fatal(err)
	}
	crafted := record.clone()
	crafted.phase.run = RunRef{}
	shape, err := operationalFactStep(OperationalIntent, [32]byte{0x51}, nil)
	if err != nil {
		t.Fatalf("operationalFactStep: %v", err)
	}
	phase, _, _, transitionErr := shape.transition(crafted, time.Now())
	t.Logf("fact step hydration error: %v", transitionErr)
	if !errors.Is(transitionErr, errInvalidDurableRecord) || phase != nil {
		t.Fatalf("fact step phase=%v err=%v", phase, transitionErr)
	}
}

func TestOperationalExpiryRefusesNilCustody(t *testing.T) {
	var custody *OperationalCustody
	count, skips, check := custody.ExpireOperational(context.Background(), time.Now().Add(time.Hour), 1,
		PrivateReplayKeys{}, nil)
	t.Logf("nil custody expiry disposition=%d reason=%d", check.Disposition(), check.Reason())
	if count != 0 || skips.Total() != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalClosed {
		t.Fatalf("nil custody expiry count=%d skips=%d disposition=%d reason=%d",
			count, skips.Total(), check.Disposition(), check.Reason())
	}
}

func TestOperationalExpiryCountsEachRowOnceWhenTurnRetries(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	bases := []durableClaimRecord{f.base, operationalTestClaim(t, f, 221), operationalTestClaim(t, f, 222)}
	for _, base := range bases {
		if f.establish(base) != OperationalApplied {
			t.Fatal("establish")
		}
	}
	original := f.c.base.store
	retry := &retryingOperationalTurnStore{claimStore: original}
	f.c.base.store = retry
	count, skips, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
	f.c.base.store = original
	t.Logf("retried expiry count=%d disposition=%d reason=%d skips=%d turns=%d",
		count, check.Disposition(), check.Reason(), skips.Total(), retry.turns)
	if retry.turns != 2 || count != len(bases) || check.Disposition() != OperationalApplied ||
		check.Reason() != OperationalReasonNone || skips.Total() != 0 {
		t.Fatalf("retried expiry count=%d disposition=%d reason=%d skips=%d turns=%d",
			count, check.Disposition(), check.Reason(), skips.Total(), retry.turns)
	}
	for _, base := range bases {
		if f.row(base)["retention_state"] != int64(3) {
			t.Fatalf("claim was not expired: retention=%v", f.row(base)["retention_state"])
		}
	}
}

func TestOperationalExpirySelectionRechecksRecordShape(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	rows := []struct {
		name   string
		mutate func(*durableClaimRecord)
	}{
		{"codec version", func(r *durableClaimRecord) {
			r.codecVersion = durableClaimCodecVersionProgress
		}},
		{"retention state", func(r *durableClaimRecord) {
			r.retention = durableRetentionFact{
				state: durableRetentionTombstoned, unavailableAt: someClaimTime(r.updatedAt), reason: operationalRetentionReason,
			}
		}},
		{"cutoff", func(r *durableClaimRecord) {
			r.updatedAt = future
		}},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			before := f.row(f.base)
			original := f.c.base.store
			mutate := tc.mutate
			f.c.base.store = &recordOverrideClaimStore{claimStore: original, override: func(r durableClaimRecord) durableClaimRecord {
				altered := r.clone()
				mutate(&altered)
				return altered
			}}
			selected, skips, reason := f.c.selectOperationalExpiry(ctx, future, 8, f.keys, f.expiryCheck())
			f.c.base.store = original
			if len(selected) != 0 || skips.Total() != 0 || reason != OperationalReasonNone ||
				!reflect.DeepEqual(before, f.row(f.base)) {
				t.Fatalf("selection selected=%d skips=%d reason=%d", len(selected), skips.Total(), reason)
			}
		})
	}
}

func TestOperationalExpiredRecordRequiresActiveRetention(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	f.driveOperational(f.base, 5, "")
	record, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
	if err != nil {
		t.Fatal(err)
	}
	before := f.row(f.base)
	now := time.Now().UTC()
	baseline, err := expiredOperationalRecord(record, now, f.keys)
	if err != nil || baseline.validate() != nil {
		t.Fatalf("control expiry error=%v", err)
	}
	crafted := record.clone()
	crafted.retention = durableRetentionFact{
		state: durableRetentionTombstoned, unavailableAt: someClaimTime(record.updatedAt), reason: operationalRetentionReason,
	}
	expired, err := expiredOperationalRecord(crafted, now, f.keys)
	t.Logf("expired record from non-active retention error: %v", err)
	if !errors.Is(err, errInvalidDurableRecord) || expired.revision != 0 || expired.claim.Valid() ||
		!reflect.DeepEqual(before, f.row(f.base)) {
		t.Fatalf("expired record from non-active retention revision=%d err=%v", expired.revision, err)
	}
}

func TestOperationalExpiryAuthenticatorRejectsInvalidWitness(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	f.driveOperational(f.base, 5, "")
	record, err := f.c.base.store.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
	if err != nil {
		t.Fatal(err)
	}
	if hash, err := operationalExpiryAuthenticator(f.keys, record); err != nil || hash == ([32]byte{}) {
		t.Fatalf("control authenticator hash=%x err=%v", hash, err)
	}
	crafted := record.clone()
	crafted.plan.witness = EffectivePlanWitness{}
	hash, err := operationalExpiryAuthenticator(f.keys, crafted)
	t.Logf("invalid witness authenticator error: %v", err)
	if !errors.Is(err, errInvalidDurableRecord) || hash != ([32]byte{}) {
		t.Fatalf("invalid witness authenticator hash=%x err=%v", hash, err)
	}
}

func TestOperationalAuthenticateObjectRechecksVisibilityAfterRead(t *testing.T) {
	f := operationalTestEstablished(t)
	operationalTestBorrowed(t, f, func(a *OperationalAccess, _ OperationalProjection) {
		deadline := time.Now().Add(30 * time.Second)
		attempts := 0
		refusals := 0
		refused := false
		for time.Now().Before(deadline) {
			attempts++
			if err := unix.Fchmod(a.objectFD, 0o600); err != nil {
				t.Fatalf("restore object mode before attempt: %v", err)
			}
			if _, err := unix.Seek(a.objectFD, 1, io.SeekStart); err != nil {
				t.Fatalf("set object offset before attempt: %v", err)
			}
			stop := make(chan struct{})
			finished := make(chan struct{})
			var chmodErr error
			go func() {
				defer close(finished)
				for {
					select {
					case <-stop:
						return
					default:
					}
					offset, err := unix.Seek(a.objectFD, 0, io.SeekCurrent)
					if err != nil {
						continue
					}
					if offset != 1 {
						chmodErr = unix.Fchmod(a.objectFD, 0o640)
						return
					}
					runtime.Gosched()
				}
			}()
			raw, header, authErr := a.authenticateObject(context.Background())
			close(stop)
			<-finished
			if chmodErr != nil {
				t.Fatalf("change object mode during attempt: %v", chmodErr)
			}
			if err := unix.Fchmod(a.objectFD, 0o600); err != nil {
				t.Fatalf("restore object mode after attempt: %v", err)
			}
			if authErr != nil {
				offset, seekErr := unix.Seek(a.objectFD, 0, io.SeekCurrent)
				if seekErr != nil {
					t.Fatalf("read object offset after attempt: %v", seekErr)
				}
				if offset != int64(a.record.replay.size) {
					continue
				}
				if !errors.Is(authErr, errClaimStoreUnavailable) || raw != nil || header != nil {
					t.Fatalf("visibility recheck raw=%d header=%d err=%v", len(raw), len(header), authErr)
				}
				t.Logf("visibility recheck attempt %d error: %v", attempts, authErr)
				refusals++
				if refusals == 10 {
					refused = true
					break
				}
			}
		}
		if !refused {
			t.Fatalf("authenticateObject was not refused ten times after %d attempts", attempts)
		}
	})
}

func TestOperationalObjectChangesRefusedByLookAndApply(t *testing.T) {
	ctx := context.Background()
	rows := []struct {
		name   string
		change func(*testing.T, int, string, string, []byte)
	}{
		{"deleted", func(t *testing.T, parentFD int, name, _ string, _ []byte) {
			if err := unix.Unlinkat(parentFD, name, 0); err != nil {
				t.Fatalf("delete object file: %v", err)
			}
		}},
		{"replaced with same bytes", func(t *testing.T, _ int, name, full string, sealed []byte) {
			replacement := filepath.Join(filepath.Dir(full), name+".replacement")
			if err := os.WriteFile(replacement, sealed, 0o600); err != nil {
				t.Fatalf("write replacement object: %v", err)
			}
			if err := os.Chmod(replacement, 0o600); err != nil {
				t.Fatalf("mode replacement object: %v", err)
			}
			if err := os.Rename(replacement, full); err != nil {
				t.Fatalf("rename replacement object: %v", err)
			}
		}},
		{"moved with symbolic link in place", func(t *testing.T, _ int, name, full string, _ []byte) {
			moved := filepath.Join(filepath.Dir(full), name+".moved")
			if err := os.Rename(full, moved); err != nil {
				t.Fatalf("move object file: %v", err)
			}
			if err := os.Symlink(moved, full); err != nil {
				t.Fatalf("place symbolic link: %v", err)
			}
		}},
		{"given a hard link", func(t *testing.T, _ int, name, full string, _ []byte) {
			second := filepath.Join(filepath.Dir(full), name+".link")
			if err := os.Link(full, second); err != nil {
				t.Fatalf("hard link object file: %v", err)
			}
		}},
		{"mode 0640", func(t *testing.T, _ int, _, full string, _ []byte) {
			if err := os.Chmod(full, 0o640); err != nil {
				t.Fatalf("change object mode: %v", err)
			}
		}},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			f := operationalTestEstablished(t)
			operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
				name := a.record.replay.ref[11:]
				full := filepath.Join(f.root, a.record.replay.ref)
				sealed, err := os.ReadFile(full)
				if err != nil {
					t.Fatalf("read object file: %v", err)
				}
				raw, header, err := a.authenticateObject(ctx)
				if err != nil || len(raw) == 0 || len(header) == 0 {
					t.Fatalf("control authenticateObject raw=%d header=%d err=%v", len(raw), len(header), err)
				}
				tc.change(t, f.c.base.parentFD, name, full, sealed)
				raw, header, err = a.authenticateObject(ctx)
				t.Logf("%s authenticateObject error: %v", tc.name, err)
				if !errors.Is(err, errClaimStoreUnavailable) || raw != nil || header != nil {
					t.Fatalf("%s authenticateObject raw=%d header=%d err=%v", tc.name, len(raw), len(header), err)
				}
				before := f.row(f.base)
				status, out := a.Apply(ctx, p, operationalTestMutation(t), operationalTestAssign(t),
					testOperationalQualification(a))
				t.Logf("%s apply disposition=%d revision=%d", tc.name, status, out.Revision())
				if status != OperationalRefused || out.Revision() != 0 || !reflect.DeepEqual(before, f.row(f.base)) {
					t.Fatalf("%s apply disposition=%d revision=%d row changed=%t",
						tc.name, status, out.Revision(), !reflect.DeepEqual(before, f.row(f.base)))
				}
			})
		})
	}
}

func TestOperationalForeignProjectionRefused(t *testing.T) {
	ctx := context.Background()
	setupPair := func(t *testing.T) (*operationalStoreFixture, durableClaimRecord) {
		t.Helper()
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		second := operationalTestClaim(t, f, 219)
		for _, base := range []durableClaimRecord{f.base, second} {
			if f.establish(base) != OperationalApplied {
				t.Fatal("establish pair claim")
			}
		}
		return f, second
	}
	advance := func(t *testing.T, f *operationalStoreFixture, a *OperationalAccess, p OperationalProjection,
		revision int64, terminal string) OperationalProjection {
		t.Helper()
		p = operationalDriveTo(t, a, p, revision, f.token)
		if terminal == "" {
			return p
		}
		var cmd OperationalCommand
		switch terminal {
		case "accept":
			cmd = operationalTestAcceptance(t, a, p)
		case "refuse":
			cmd = operationalTestRefusal(t, a, p, 403)
		default:
			t.Fatalf("unknown terminal %q", terminal)
		}
		status, next := a.Apply(ctx, p, operationalTestMutation(t), cmd, nil)
		if status != OperationalApplied {
			t.Fatalf("%s: %d", terminal, status)
		}
		return next
	}
	secondProjection := func(t *testing.T, f *operationalStoreFixture, second durableClaimRecord,
		revision int64, terminal string) OperationalProjection {
		t.Helper()
		var out OperationalProjection
		if f.borrow(f.c, second, func(a *OperationalAccess, p OperationalProjection) {
			out = advance(t, f, a, p, revision, terminal)
		}) != OperationalCurrent {
			t.Fatal("borrow second claim")
		}
		return out
	}
	t.Run("apply revision one", func(t *testing.T) {
		f, second := setupPair(t)
		var foreign OperationalProjection
		if f.borrow(f.c, second, func(_ *OperationalAccess, p OperationalProjection) {
			foreign = p
		}) != OperationalCurrent {
			t.Fatal("borrow second claim")
		}
		operationalTestBorrowed(t, f, func(a *OperationalAccess, _ OperationalProjection) {
			before := f.row(f.base)
			status, out := a.Apply(ctx, foreign, operationalTestMutation(t), operationalTestAssign(t),
				testOperationalQualification(a))
			t.Logf("foreign revision one apply disposition=%d revision=%d", status, out.Revision())
			if status != OperationalRefused || out.Revision() != 0 || !reflect.DeepEqual(before, f.row(f.base)) {
				t.Fatalf("foreign revision one apply disposition=%d revision=%d row changed=%t",
					status, out.Revision(), !reflect.DeepEqual(before, f.row(f.base)))
			}
		})
	})
	t.Run("prestage revision three", func(t *testing.T) {
		f, second := setupPair(t)
		foreign := secondProjection(t, f, second, 3, "")
		operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
			p = advance(t, f, a, p, 3, "")
			before := f.row(f.base)
			own := a.Prestage(ctx, p, testOperationalQualification(a))
			if own.Disposition() != OperationalNoChange || own.Reason() != OperationalReasonNone {
				t.Fatalf("own prestage disposition=%d reason=%d", own.Disposition(), own.Reason())
			}
			check := a.Prestage(ctx, foreign, testOperationalQualification(a))
			t.Logf("foreign prestage disposition=%d reason=%d", check.Disposition(), check.Reason())
			if check.Disposition() != OperationalRefused || check.Reason() != OperationalIntegrity ||
				!reflect.DeepEqual(before, f.row(f.base)) {
				t.Fatalf("foreign prestage disposition=%d reason=%d row changed=%t",
					check.Disposition(), check.Reason(), !reflect.DeepEqual(before, f.row(f.base)))
			}
		})
	})
	t.Run("bind revision five", func(t *testing.T) {
		f, second := setupPair(t)
		foreign := secondProjection(t, f, second, 5, "")
		operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
			p = advance(t, f, a, p, 5, "")
			before := f.row(f.base)
			preimage := binary.BigEndian.AppendUint64(
				a.evidenceInput(foreign, operationalTestProject, operationalTestLocator), 74)
			eval := [16]byte{75}
			preimage = append(preimage, eval[:]...)
			witness := replayHMAC(a.keys.binding, "ESOHEVD1", preimage)
			proof, err := a.BindVerifiedOperationalObservation(
				foreign, operationalTestProject, operationalTestLocator, preimage, witness)
			t.Logf("foreign observation proof error: %v", err)
			if !errors.Is(err, errClaimStoreUnavailable) || proof != nil ||
				!reflect.DeepEqual(before, f.row(f.base)) {
				t.Fatalf("foreign observation proof=%v err=%v", proof, err)
			}
			refusal, err := a.BindOperationalRefusal(
				foreign, operationalTestProject, operationalTestLocator, operationalTestRequest, 403)
			t.Logf("foreign refusal record error: %v", err)
			if !errors.Is(err, errClaimStoreUnavailable) || refusal != nil ||
				!reflect.DeepEqual(before, f.row(f.base)) {
				t.Fatalf("foreign refusal record=%v err=%v", refusal, err)
			}
			ownPreimage := binary.BigEndian.AppendUint64(
				a.evidenceInput(p, operationalTestProject, operationalTestLocator), 74)
			ownPreimage = append(ownPreimage, eval[:]...)
			ownWitness := replayHMAC(a.keys.binding, "ESOHEVD1", ownPreimage)
			ownProof, err := a.BindVerifiedOperationalObservation(
				p, operationalTestProject, operationalTestLocator, ownPreimage, ownWitness)
			if err != nil || ownProof == nil {
				t.Fatalf("own observation proof=%v err=%v", ownProof, err)
			}
			ownRefusal, err := a.BindOperationalRefusal(
				p, operationalTestProject, operationalTestLocator, operationalTestRequest, 403)
			if err != nil || ownRefusal == nil {
				t.Fatalf("own refusal record=%v err=%v", ownRefusal, err)
			}
		})
	})
	t.Run("verify accepted revision six", func(t *testing.T) {
		f, second := setupPair(t)
		foreign := secondProjection(t, f, second, 5, "accept")
		if foreign.Revision() != 6 || !foreign.Receipt().Valid() {
			t.Fatalf("foreign accepted projection revision=%d receipt=%t",
				foreign.Revision(), foreign.Receipt().Valid())
		}
		operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
			p = advance(t, f, a, p, 5, "accept")
			if !a.VerifyOperationalReceipt(p, operationalTestProject, operationalTestLocator) {
				t.Fatal("own accepted receipt did not verify")
			}
			if a.VerifyOperationalReceipt(foreign, operationalTestProject, operationalTestLocator) {
				t.Fatal("foreign accepted receipt verified")
			}
		})
	})
	t.Run("verify refused revision six", func(t *testing.T) {
		f, second := setupPair(t)
		foreign := secondProjection(t, f, second, 5, "refuse")
		if foreign.Revision() != 6 || !foreign.Refused() || foreign.Receipt().Valid() {
			t.Fatalf("foreign refused projection revision=%d refused=%t receipt=%t",
				foreign.Revision(), foreign.Refused(), foreign.Receipt().Valid())
		}
		operationalTestBorrowed(t, f, func(a *OperationalAccess, p OperationalProjection) {
			p = advance(t, f, a, p, 5, "refuse")
			if !a.VerifyOperationalRefusal(
				p, operationalTestProject, operationalTestLocator, operationalTestRequest) {
				t.Fatal("own refusal record did not verify")
			}
			if a.VerifyOperationalRefusal(
				foreign, operationalTestProject, operationalTestLocator, operationalTestRequest) {
				t.Fatal("foreign refusal record verified")
			}
		})
	})
}
