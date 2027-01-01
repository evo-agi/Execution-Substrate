package admission

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
	"execution-substrate/es/internal/ownershipnorm"
	"golang.org/x/sys/unix"
)

func syntheticResultAuthenticator() *retainedResultAuthenticator {
	return &retainedResultAuthenticator{
		storeID: "test_store",
		keyID:   "test_key",
		key:     [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9},
	}
}

func TestRetainedResultAuthRecordRejectsNoncanonicalAndUnauthenticatedBytes(t *testing.T) {
	auth := syntheticResultAuthenticator()
	record := retainedResultRecord{
		storeID:   "test_store",
		keyID:     "test_key",
		runID:     "run-0123456789abcdef",
		submitter: sha256.Sum256([]byte(testGrantCaller)),
		end:       ownershipnorm.WorkloadTimedOut,
		root:      custodyIdentity{Device: 1, Inode: 2, Mode: unix.S_IFDIR},
		run:       custodyIdentity{Device: 1, Inode: 3, Mode: unix.S_IFDIR},
		final:     custodyIdentity{Device: 1, Inode: 4, Mode: unix.S_IFREG},
		length:    17,
		digest:    sha256.Sum256([]byte("synthetic payload")),
	}
	encoded := auth.encodeRecord(retainedResultRecordCurrent, record)
	if len(encoded) > retainedResultRecordMaxBytes {
		t.Fatalf("record exceeded bounded format: %d", len(encoded))
	}
	got, err := auth.verifyRecord(retainedResultRecordCurrent, encoded)
	if err != nil || got != record {
		t.Fatalf("canonical record did not verify: got=%+v err=%v", got, err)
	}
	for _, test := range []struct {
		name string
		data []byte
	}{
		{"truncated", encoded[:len(encoded)-1]},
		{"trailing", append(bytes.Clone(encoded), '\n')},
		{"forged", bytes.Replace(bytes.Clone(encoded), []byte("length=0000000000000011"), []byte("length=0000000000000012"), 1)},
		{"forged submitter", bytes.Replace(bytes.Clone(encoded), []byte(hex.EncodeToString(record.submitter[:])), []byte(hex.EncodeToString(testRunSubmitterDigestOf(testOtherCaller))), 1)},
		{"forged workload end", bytes.Replace(bytes.Clone(encoded), []byte("workload_end=timed_out"), []byte("workload_end=exited"), 1)},
		{"unknown version", bytes.Replace(bytes.Clone(encoded), []byte("commit-v3"), []byte("commit-v4"), 1)},
		{"oversized", bytes.Repeat([]byte{'x'}, retainedResultRecordMaxBytes+1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := auth.verifyRecord(retainedResultRecordCurrent, test.data); err == nil {
				t.Fatal("invalid completion record authenticated")
			}
		})
	}
	wrongKey := *auth
	wrongKey.key[0] ^= 1
	if _, err := wrongKey.verifyRecord(retainedResultRecordCurrent, encoded); err == nil {
		t.Fatal("different key authenticated an existing record")
	}
	var absent *retainedResultAuthenticator
	if _, err := absent.verifyRecord(retainedResultRecordCurrent, encoded); err == nil {
		t.Fatal("nil verifier authenticated a record")
	}
	for _, test := range []struct {
		name   string
		change func(*retainedResultRecord)
	}{
		{"invalid run identifier", func(record *retainedResultRecord) { record.runID = "not-a-run-id" }},
		{"length beyond readable size", func(record *retainedResultRecord) { record.length = ^uint64(0) }},
	} {
		invalid := record
		test.change(&invalid)
		if _, err := auth.verifyRecord(retainedResultRecordCurrent, auth.encodeRecord(retainedResultRecordCurrent, invalid)); err == nil {
			t.Fatalf("signed record with %s authenticated", test.name)
		}
	}
	uppercaseMAC := bytes.Clone(encoded)
	macStart := bytes.LastIndex(uppercaseMAC, []byte("mac=")) + len("mac=")
	for i := macStart; i < len(uppercaseMAC)-1; i++ {
		if uppercaseMAC[i] >= 'a' && uppercaseMAC[i] <= 'f' {
			uppercaseMAC[i] -= 'a' - 'A'
		}
	}
	if bytes.Equal(uppercaseMAC, encoded) {
		t.Fatal("fixture MAC had no lowercase hex letters")
	}
	if _, err := auth.verifyRecord(retainedResultRecordCurrent, uppercaseMAC); err == nil {
		t.Fatal("noncanonical uppercase MAC authenticated a record")
	}
	signedPayload := encoded[:bytes.LastIndex(encoded, []byte("mac="))]
	for _, test := range []struct {
		name    string
		payload []byte
	}{
		{"signed unknown version", bytes.Replace(bytes.Clone(signedPayload), []byte("commit-v3"), []byte("commit-v4"), 1)},
		{"signed earlier version with a workload end", bytes.Replace(bytes.Clone(signedPayload), []byte("commit-v3"), []byte("commit-v2"), 1)},
		{"signed without the workload end line", bytes.Replace(bytes.Clone(signedPayload), []byte("workload_end=timed_out\n"), nil, 1)},
		{"signed unknown workload end", bytes.Replace(bytes.Clone(signedPayload), []byte("workload_end=timed_out"), []byte("workload_end=finished"), 1)},
		{"signed empty workload end", bytes.Replace(bytes.Clone(signedPayload), []byte("workload_end=timed_out"), []byte("workload_end="), 1)},
		{"signed only the first line", signedPayload[:bytes.IndexByte(signedPayload, '\n')+1]},
		{"signed uppercase digest", bytes.Replace(bytes.Clone(signedPayload), []byte("sha256="+hex.EncodeToString(record.digest[:])), []byte("sha256=A"+hex.EncodeToString(record.digest[:])[1:]), 1)},
		{"signed duplicate field", append(bytes.Clone(signedPayload), []byte("length=0000000000000011\n")...)},
		{"signed uppercase submitter", bytes.Replace(bytes.Clone(signedPayload), []byte("submitter_sha256="+hex.EncodeToString(record.submitter[:])), []byte("submitter_sha256="+strings.ToUpper(hex.EncodeToString(record.submitter[:]))), 1)},
		{"signed short submitter", bytes.Replace(bytes.Clone(signedPayload), []byte("submitter_sha256="+hex.EncodeToString(record.submitter[:])), []byte("submitter_sha256="+hex.EncodeToString(record.submitter[:31])), 1)},
		{"signed without the submitter line", bytes.Replace(bytes.Clone(signedPayload), []byte("submitter_sha256="+hex.EncodeToString(record.submitter[:])+"\n"), nil, 1)},
		{"signed submitter after root", bytes.Replace(bytes.Replace(bytes.Clone(signedPayload), []byte("submitter_sha256="+hex.EncodeToString(record.submitter[:])+"\n"), nil, 1), []byte("run_dir="), []byte("submitter_sha256="+hex.EncodeToString(record.submitter[:])+"\nrun_dir="), 1)},
		{"signed owner line", bytes.Replace(bytes.Clone(signedPayload), []byte("submitter_sha256="), []byte("owner_sha256="), 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			mac := hmac.New(sha256.New, auth.key[:])
			_, _ = mac.Write(test.payload)
			signed := append(bytes.Clone(test.payload), []byte("mac="+hex.EncodeToString(mac.Sum(nil))+"\n")...)
			if _, err := auth.verifyRecord(retainedResultRecordCurrent, signed); err == nil {
				t.Fatal("authenticated but noncanonical completion record was accepted")
			}
		})
	}
}

func TestRetainedResultAuthKeyLoadRejectsUnsafeFiles(t *testing.T) {
	root := physicalTestTempDir(t)
	stage := filepath.Join(root, "stage")
	results := filepath.Join(root, "results")
	keyDir := filepath.Join(root, "auth")
	for _, path := range []string{stage, results, keyDir} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keyPath := filepath.Join(keyDir, "key")
	key := bytes.Repeat([]byte{0x53}, 32)
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := esconfig.ExecutionConfig{
		StagingRootDir: stage,
		ResultsRootDir: results,
		RetainedResultAuth: esconfig.RetainedResultAuthConfig{
			StoreID: "test_store", KeyID: "test_key", KeyFile: keyPath,
		},
	}
	invalidConfig := cfg
	invalidConfig.RetainedResultAuth.StoreID = ""
	if auth, err := loadRetainedResultAuthenticator(invalidConfig); err == nil || auth != nil {
		t.Fatalf("invalid retained result auth config loaded: auth=%v err=%v", auth != nil, err)
	}
	auth, err := loadRetainedResultAuthenticator(cfg)
	if err != nil || auth == nil || !bytes.Equal(auth.key[:], key) || auth.storeID != "test_store" || auth.keyID != "test_key" {
		t.Fatalf("safe synthetic key did not load or names wrong store/key: auth=%v err=%v", auth != nil, err)
	}
	if err := os.Chmod(keyDir, 0o770); err != nil {
		t.Fatal(err)
	}
	badAuth, err := loadRetainedResultAuthenticator(cfg)
	if err := os.Chmod(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err == nil || badAuth != nil {
		t.Fatalf("group-writable key parent directory was accepted: auth=%v err=%v", badAuth != nil, err)
	}
	if err := os.Chmod(keyDir, 0o702); err != nil {
		t.Fatal(err)
	}
	badAuth, err = loadRetainedResultAuthenticator(cfg)
	if err := os.Chmod(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err == nil || badAuth != nil {
		t.Fatalf("world-writable key parent directory was accepted: auth=%v err=%v", badAuth != nil, err)
	}
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x44}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(auth.key[:], key) {
		t.Fatal("loaded key changed after provisioned file mutation")
	}
	if err := os.WriteFile(keyPath, key[:31], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRetainedResultAuthenticator(cfg); err == nil {
		t.Fatal("short key was accepted")
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRetainedResultAuthenticator(cfg); err == nil {
		t.Fatal("world-readable key was accepted")
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "missing"), keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRetainedResultAuthenticator(cfg); err == nil {
		t.Fatal("symlinked key was accepted")
	}
}

func TestRetainedResultKeyStatRejectsEachUnsafeIdentityAccessAndLength(t *testing.T) {
	good := unix.Stat_t{Mode: unix.S_IFREG | 0o600, Nlink: 1, Uid: uint32(os.Geteuid()), Gid: uint32(os.Getegid()), Size: sha256.Size}
	if err := validateRetainedResultKeyStat(good); err != nil {
		t.Fatalf("safe key stat was rejected: %v", err)
	}
	for _, test := range []struct {
		name    string
		change  func(*unix.Stat_t)
		wantErr bool
	}{
		{"0400", func(s *unix.Stat_t) { s.Mode = unix.S_IFREG | 0o400 }, false},
		{"directory", func(s *unix.Stat_t) { s.Mode = unix.S_IFDIR | 0o600 }, true},
		{"symlink", func(s *unix.Stat_t) { s.Mode = unix.S_IFLNK | 0o600 }, true},
		{"hard link", func(s *unix.Stat_t) { s.Nlink = 2 }, true},
		{"owner", func(s *unix.Stat_t) { s.Uid++ }, true},
		{"short", func(s *unix.Stat_t) { s.Size = sha256.Size - 1 }, true},
		{"long", func(s *unix.Stat_t) { s.Size = sha256.Size + 1 }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			stat := good
			test.change(&stat)
			if err := validateRetainedResultKeyStat(stat); (err != nil) != test.wantErr {
				t.Fatalf("validateRetainedResultKeyStat = %v, wantErr=%t", err, test.wantErr)
			}
		})
	}
}

func TestRetainedResultReviewKeyLoaderPreservesSpaceBearingParent(t *testing.T) {
	root := physicalTestTempDir(t)
	stage := filepath.Join(root, "stage")
	results := filepath.Join(root, "results")
	exactParent := filepath.Join(root, "auth ")
	trimmedParent := filepath.Join(root, "auth")
	for _, path := range []string{stage, results, exactParent, trimmedParent} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	exactPath := filepath.Join(exactParent, "key")
	trimmedPath := filepath.Join(trimmedParent, "key")
	exactKey := bytes.Repeat([]byte{0x53}, sha256.Size)
	trimmedKey := bytes.Repeat([]byte{0x67}, sha256.Size)
	if err := os.WriteFile(trimmedPath, trimmedKey, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := esconfig.ExecutionConfig{
		StagingRootDir:     stage + " ",
		ResultsRootDir:     " " + results + " ",
		RetainedResultAuth: esconfig.RetainedResultAuthConfig{StoreID: "test_store", KeyID: "test_key", KeyFile: exactPath},
	}
	if auth, err := loadRetainedResultAuthenticator(cfg); err == nil || auth != nil || strings.Contains(err.Error(), exactPath) {
		t.Fatalf("absent exact key path substituted trimmed alternative: auth=%v err=%v", auth != nil, err)
	}
	if err := os.WriteFile(exactPath, exactKey, 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := loadRetainedResultAuthenticator(cfg)
	if err != nil || auth == nil || !bytes.Equal(auth.key[:], exactKey) || bytes.Equal(auth.key[:], trimmedKey) {
		t.Fatalf("loader did not use exact space-bearing parent: auth=%v err=%v", auth != nil, err)
	}
	for _, rootPath := range []string{stage, results} {
		cfg.RetainedResultAuth.KeyFile = filepath.Join(rootPath, "key")
		if auth, err := loadRetainedResultAuthenticator(cfg); err == nil || auth != nil || strings.Contains(err.Error(), cfg.RetainedResultAuth.KeyFile) {
			t.Fatalf("loader accepted key inside effective root: auth=%v err=%v", auth != nil, err)
		}
	}
}

func TestRetainedResultReviewKeyLoaderPreservesSpaceBearingAncestor(t *testing.T) {
	workspace := physicalTestTempDir(t)
	stage := filepath.Join(workspace, "stage")
	results := filepath.Join(workspace, "results")
	exactAncestor := filepath.Join(workspace, "auth ")
	otherAncestor := filepath.Join(workspace, "auth")
	for _, path := range []string{stage, results, otherAncestor, filepath.Join(otherAncestor, "keys")} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	exactPath := filepath.Join(exactAncestor, "keys", "key")
	otherPath := filepath.Join(otherAncestor, "keys", "key")
	exactKey := bytes.Repeat([]byte{0x53}, sha256.Size)
	otherKey := bytes.Repeat([]byte{0x67}, sha256.Size)
	if err := os.WriteFile(otherPath, otherKey, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := esconfig.ExecutionConfig{
		StagingRootDir: " " + stage + " ",
		ResultsRootDir: results + " ",
		RetainedResultAuth: esconfig.RetainedResultAuthConfig{
			StoreID: "test_store", KeyID: "test_key", KeyFile: exactPath,
		},
	}
	assertRefused := func(reason string) {
		t.Helper()
		auth, err := loadRetainedResultAuthenticator(cfg)
		if err == nil || auth != nil {
			t.Fatalf("%s accepted an unsafe or missing exact key", reason)
		}
		if strings.Contains(err.Error(), exactPath) || strings.Contains(err.Error(), otherPath) ||
			strings.Contains(err.Error(), string(exactKey)) || strings.Contains(err.Error(), string(otherKey)) {
			t.Fatalf("%s disclosed key material or path", reason)
		}
	}
	assertRefused("missing exact hierarchy")
	for _, path := range []string{exactAncestor, filepath.Join(exactAncestor, "keys")} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	assertRefused("missing exact key")
	if err := os.WriteFile(exactPath, exactKey, 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := loadRetainedResultAuthenticator(cfg)
	if err != nil || auth == nil || !bytes.Equal(auth.key[:], exactKey) || bytes.Equal(auth.key[:], otherKey) {
		t.Fatalf("exact nested key was not loaded: auth=%v err=%v", auth != nil, err)
	}
	if err := os.Remove(exactPath); err != nil {
		t.Fatal(err)
	}
	assertRefused("exact key removed")
	if err := os.Rename(exactAncestor, filepath.Join(workspace, "displaced-auth")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(otherAncestor, exactAncestor); err != nil {
		t.Fatal(err)
	}
	assertRefused("symlinked exact ancestor")
	otherAfter, err := os.ReadFile(otherPath)
	if err != nil || !bytes.Equal(otherAfter, otherKey) {
		t.Fatalf("loader changed alternative key fixture: err=%v", err)
	}
	if info, err := os.Lstat(exactAncestor); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("loader changed symlink fixture: info=%v err=%v", info, err)
	}
}

func TestRetainedResultAuthPublicReaderRejectsIncompleteAndAlteredPairs(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(t *testing.T, service *Service, locator executionLocator)
	}{
		{"unmarked final", func(t *testing.T, s *Service, l executionLocator) {
			if err := os.Remove(filepath.Join(s.retainedResultRunDir(l), retainedResultRecordCurrent.fileName)); err != nil {
				t.Fatal(err)
			}
		}},
		{"record only", func(t *testing.T, s *Service, l executionLocator) {
			if err := os.Remove(s.retainedResultBundlePath(l)); err != nil {
				t.Fatal(err)
			}
		}},
		{"forged record", func(t *testing.T, s *Service, l executionLocator) {
			path := filepath.Join(s.retainedResultRunDir(l), retainedResultRecordCurrent.fileName)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			data[len(data)-2] ^= 1
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"mutated final", func(t *testing.T, s *Service, l executionLocator) {
			path := s.retainedResultBundlePath(l)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			data[0] ^= 1
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"replaced final with same bytes", func(t *testing.T, s *Service, l executionLocator) {
			path := s.retainedResultBundlePath(l)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path, path+".displaced"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"wrong store", func(t *testing.T, s *Service, l executionLocator) {
			s.resultAuth.storeID = "other_store"
		}},
		{"wrong key identifier", func(t *testing.T, s *Service, l executionLocator) {
			s.resultAuth.keyID = "other_key"
		}},
		{"wrong key", func(t *testing.T, s *Service, l executionLocator) {
			s.resultAuth.key[0] ^= 1
		}},
	} {
		for _, handoff := range []controlstate.RunHandoff{"", controlstate.HandoffConfirmed, controlstate.HandoffNotConfirmed} {
			t.Run(test.name+map[bool]string{true: "/no run record", false: "/" + string(handoff)}[handoff == ""], func(t *testing.T) {
				service, locator, _ := newResultTestService(t)
				writeRetainedResultBundleBytes(t, service, locator, []byte("synthetic committed bytes"))
				test.mutate(t, service, locator)
				// The submitter is the one in the run record, and without a
				// record the one that the live job shows.
				if handoff != "" {
					records := newAccessRunRecords()
					records.put(accessRecord(locator.RunID, testGrantCaller, handoff))
					service.runs = records
				}
				// Only the run's submitter learns that the pair is invalid; ES
				// looks the job up and asks Nomad nothing else, so it neither
				// retains nor repairs the pair.
				var lookups atomic.Int32
				service.nomadClient = submitterJobNomad(t, testGrantCaller, &lookups)
				bundle, err := service.Result(testCallerContext(), locator.RunID)
				settleRunHandoffs(t, service)
				if err == nil || err.Status != http.StatusConflict || err.Code != codeResultUnavailable || len(bundle.Payload) != 0 {
					t.Fatalf("incomplete or altered pair was served: bundle=%q err=%+v", bundle.Payload, err)
				}
				if got := lookups.Load(); got != 1 {
					t.Fatalf("the submitter's read looked the job up %d times, want 1", got)
				}
				// Any other caller gets the answer for a run that does not exist.
				for who, caller := range notTheSubmitter {
					bundle, err = service.Result(contextOf(caller), locator.RunID)
					if !reflect.DeepEqual(err, executionNotFoundError()) || len(bundle.Payload) != 0 {
						t.Fatalf("the read of an invalid pair by %s: bundle=%q err=%+v, want execution_not_found", who, bundle.Payload, err)
					}
				}
			})
		}
	}
}

func TestRetainedResultReviewHeldFileRejectsLateMetadataChange(t *testing.T) {
	for _, test := range []struct {
		name      string
		change    func(t *testing.T, finalPath string)
		wantMode  os.FileMode
		wantLinks uint64
	}{
		{"mode", func(t *testing.T, finalPath string) {
			if err := os.Chmod(finalPath, 0o644); err != nil {
				t.Fatal(err)
			}
		}, 0o644, 1},
		{"hard_link", func(t *testing.T, finalPath string) {
			if err := os.Link(finalPath, finalPath+".extra"); err != nil {
				t.Fatal(err)
			}
		}, 0o600, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, locator, _ := newResultTestService(t)
			writeRetainedResultBundleBytes(t, service, locator, []byte("synthetic committed bytes"))
			finalPath := service.retainedResultBundlePath(locator)
			recordPath := filepath.Join(service.retainedResultRunDir(locator), retainedResultRecordCurrent.fileName)
			recordBytes, err := os.ReadFile(recordPath)
			if err != nil {
				t.Fatal(err)
			}
			record, err := service.resultAuth.verifyRecord(retainedResultRecordCurrent, recordBytes)
			if err != nil {
				t.Fatal(err)
			}
			directory, exists, err := openRetainedResultDirectory(service.cfg.Execution.ResultsRootDir, locator.RunID, executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}, false)
			if err != nil || !exists {
				t.Fatalf("open retained directory: exists=%t err=%v", exists, err)
			}
			defer directory.close()
			payload, ok, err := directory.readRegularFileExpectedWithHook(resultBundleFileName, &record, func() error {
				test.change(t, finalPath)
				return nil
			})
			if err == nil || ok || len(payload) != 0 {
				t.Fatalf("late metadata change passed held read: ok=%t payload=%q err=%v", ok, payload, err)
			}
			withSubmitterJob(t, service)
			bundle, publicErr := service.Result(testCallerContext(), locator.RunID)
			if publicErr == nil || publicErr.Status != http.StatusConflict || publicErr.Code != codeResultUnavailable || len(bundle.Payload) != 0 {
				t.Fatalf("late metadata change was publicly served: bundle=%q err=%+v", bundle.Payload, publicErr)
			}
			info, err := os.Lstat(finalPath)
			if err != nil || info.Mode().Perm() != test.wantMode {
				t.Fatalf("reader repaired or unlinked final: info=%v err=%v", info, err)
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || uint64(stat.Nlink) != test.wantLinks {
				t.Fatalf("reader changed final link count: stat=%v", stat)
			}
			if after, err := os.ReadFile(recordPath); err != nil || !bytes.Equal(after, recordBytes) {
				t.Fatalf("reader changed completion record: err=%v", err)
			}
		})
	}
}

func TestRetainedResultAuthReaderNeedsVerifierEvenForExistingPair(t *testing.T) {
	service, locator, _ := newResultTestService(t)
	writeRetainedResultBundleBytes(t, service, locator, []byte("synthetic committed bytes"))
	// An exact struct copy of the unlocked Service models a restart with the
	// same retained state. Reflection keeps vet's copylocks check enabled for
	// every ordinary assignment.
	var restarted Service
	reflect.ValueOf(&restarted).Elem().Set(reflect.ValueOf(service).Elem())
	restarted.resultAuth = syntheticResultAuthenticator()
	bundle, err := restarted.Result(testCallerContext(), locator.RunID)
	if err != nil || string(bundle.Payload) != "synthetic committed bytes" {
		t.Fatalf("same-key restart could not read pair: bundle=%q err=%+v", bundle.Payload, err)
	}
	restarted.resultAuth = nil
	bundle, err = restarted.Result(testCallerContext(), locator.RunID)
	if err == nil || err.Status != http.StatusConflict || len(bundle.Payload) != 0 {
		t.Fatalf("missing verifier served pair: bundle=%q err=%+v", bundle.Payload, err)
	}
}

func TestRetainedResultAuthCrossRunRecordIsUnavailable(t *testing.T) {
	service, first, _ := newResultTestService(t)
	second := newExecutionLocatorFromRunID("run-fedcba9876543210")
	writeRetainedResultBundleBytes(t, service, first, []byte("shared bytes"))
	writeRetainedResultBundleBytes(t, service, second, []byte("shared bytes"))
	firstRecord, err := os.ReadFile(filepath.Join(service.retainedResultRunDir(first), retainedResultRecordCurrent.fileName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(service.retainedResultRunDir(second), retainedResultRecordCurrent.fileName), firstRecord, 0o600); err != nil {
		t.Fatal(err)
	}
	withSubmitterJob(t, service)
	bundle, resultErr := service.Result(testCallerContext(), second.RunID)
	if resultErr == nil || resultErr.Status != http.StatusConflict || len(bundle.Payload) != 0 {
		t.Fatalf("cross-run record replay was served: bundle=%q err=%+v", bundle.Payload, resultErr)
	}
}

func TestRetainedResultAuthPreexistingUnmarkedFinalIsNeverAdopted(t *testing.T) {
	service, locator, _ := newResultTestService(t)
	custody, _ := claimFinishedRunCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
	if err := custody.writeFile("run/result/summary.txt", []byte("stable result"), stableStageFileMode); err != nil {
		t.Fatal(err)
	}
	if err := custody.close(); err != nil {
		t.Fatal(err)
	}
	if retained, err := service.retainTerminalResult(locator, testRunSubmitter); err != nil || !retained {
		t.Fatalf("first retention: %t %v", retained, err)
	}
	recordPath := filepath.Join(service.retainedResultRunDir(locator), retainedResultRecordCurrent.fileName)
	if err := os.Remove(recordPath); err != nil {
		t.Fatal(err)
	}
	if retained, err := service.retainTerminalResult(locator, testRunSubmitter); err == nil || retained {
		t.Fatalf("pre-existing unmarked final was adopted: retained=%t err=%v", retained, err)
	}
	if _, err := os.Lstat(recordPath); !os.IsNotExist(err) {
		t.Fatalf("unmarked final gained record: %v", err)
	}
	withSubmitterJob(t, service)
	bundle, resultErr := service.Result(testCallerContext(), locator.RunID)
	if resultErr == nil || resultErr.Status != http.StatusConflict || len(bundle.Payload) != 0 {
		t.Fatalf("unmarked final was served: bundle=%q err=%+v", bundle.Payload, resultErr)
	}
}

func TestRetainedResultAuthRecordHasNoSecretOrKeyPath(t *testing.T) {
	service, locator, _ := newResultTestService(t)
	writeRetainedResultBundleBytes(t, service, locator, []byte("synthetic committed bytes"))
	data, err := os.ReadFile(filepath.Join(service.retainedResultRunDir(locator), retainedResultRecordCurrent.fileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, service.resultAuth.key[:]) || strings.Contains(string(data), service.cfg.Execution.RetainedResultAuth.KeyFile) {
		t.Fatal("private record contains key material or key path")
	}
}

func TestRetainedResultRecordIsBoundToRunIDAndDirectoryIdentities(t *testing.T) {
	service, locator, _ := newResultTestService(t)
	writeRetainedResultBundleBytes(t, service, locator, []byte("bound result"))
	recordPath := filepath.Join(service.retainedResultRunDir(locator), retainedResultRecordCurrent.fileName)
	original, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	record, err := service.resultAuth.verifyRecord(retainedResultRecordCurrent, original)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name                string
		runID               string
		rootInode, runInode uint64
	}{
		{"run id", "run-fedcba9876543210", 0, 0},
		{"root identity", "", 1, 0},
		{"run directory identity", "", 0, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			altered := record
			if test.runID != "" {
				altered.runID = test.runID
			}
			altered.root.Inode += test.rootInode
			altered.run.Inode += test.runInode
			if err := os.WriteFile(recordPath, service.resultAuth.encodeRecord(retainedResultRecordCurrent, altered), 0o600); err != nil {
				t.Fatal(err)
			}
			withSubmitterJob(t, service)
			bundle, publicErr := service.Result(testCallerContext(), locator.RunID)
			if publicErr == nil || publicErr.Status != http.StatusConflict || publicErr.Code != codeResultUnavailable || publicErr.Message == "" || len(bundle.Payload) != 0 {
				t.Fatalf("altered record served: bundle=%q err=%+v", bundle.Payload, publicErr)
			}
		})
	}
}

func TestRetainedResultRecordPublicationChecksBoundsAndExistingRecord(t *testing.T) {
	directory, runPath := newRetainedResultDirectoryFixture(t)
	recordPath := filepath.Join(runPath, retainedResultRecordCurrent.fileName)
	for _, data := range [][]byte{nil, bytes.Repeat([]byte{'x'}, retainedResultRecordMaxBytes+1)} {
		if err := directory.publishRetainedResultRecord(data); err == nil {
			t.Fatal("invalid record data was published")
		}
		if entries, err := os.ReadDir(runPath); err != nil || len(entries) != 0 {
			t.Fatalf("invalid record changed result directory: entries=%v err=%v", entries, err)
		}
	}
	data := []byte("existing record bytes\n")
	if err := os.WriteFile(recordPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := directory.publishRetainedResultRecord(data); err != nil {
		t.Fatalf("identical existing record rejected: %v", err)
	}
	other := []byte("another record bytes\n")
	if err := os.WriteFile(recordPath, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := directory.publishRetainedResultRecord(data); err == nil {
		t.Fatal("conflicting existing record accepted")
	}
	if got, err := os.ReadFile(recordPath); err != nil || !bytes.Equal(got, other) {
		t.Fatalf("conflicting record changed: %q err=%v", got, err)
	}
}

func TestRetainedResultRecordPublicationRevalidatesBeforeEachEffect(t *testing.T) {
	injected := errors.New("injected revalidation failure")
	for _, test := range []struct {
		name        string
		failAt      int
		wrongOwner  bool
		wantTemp    bool
		emptyAtFail bool
	}{
		{"before temporary file", 1, false, false, false},
		{"after temporary open", 2, true, true, false},
		{"before write", 3, false, true, true},
		{"before commit rename", 4, false, true, false},
		{"chown failure", 0, true, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.failAt == 0 && os.Geteuid() == 0 {
				t.Skip("chown failure needs an unprivileged owner")
			}
			directory, runPath := newRetainedResultDirectoryFixture(t)
			if test.wrongOwner {
				directory.owner.UID++
			}
			calls := 0
			var tempContent []byte
			directory.verifyEffect = func() error {
				calls++
				if calls != test.failAt {
					return nil
				}
				if test.emptyAtFail {
					matches, _ := filepath.Glob(filepath.Join(runPath, ".commit-*"))
					if len(matches) == 1 {
						tempContent, _ = os.ReadFile(matches[0])
					}
				}
				return injected
			}
			err := directory.publishRetainedResultRecord([]byte("record bytes\n"))
			if test.failAt == 0 {
				if err == nil || errors.Is(err, injected) {
					t.Fatalf("chown failure = %v, want another error", err)
				}
			} else if !errors.Is(err, injected) {
				t.Fatalf("revalidation failure = %v, want injected", err)
			}
			matches, _ := filepath.Glob(filepath.Join(runPath, ".commit-*"))
			_, recordErr := os.Lstat(filepath.Join(runPath, retainedResultRecordCurrent.fileName))
			if recordErr == nil || (len(matches) > 0) != test.wantTemp || (test.emptyAtFail && len(tempContent) != 0) {
				t.Fatalf("failed publication left record=%v temporaries=%d content=%q", recordErr, len(matches), tempContent)
			}
		})
	}
}

func newRetainedResultDirectoryFixture(t *testing.T) (*retainedResultDirectory, string) {
	t.Helper()
	root := physicalTestTempDir(t)
	owner := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
	runID := "run-0123456789abcdef"
	directory, exists, err := openRetainedResultDirectory(root, runID, owner, true)
	if err != nil || !exists {
		t.Fatalf("open retained result directory: exists=%t err=%v", exists, err)
	}
	t.Cleanup(func() { _ = directory.close() })
	return directory, filepath.Join(root, runID)
}
