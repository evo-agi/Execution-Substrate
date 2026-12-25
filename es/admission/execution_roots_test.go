package admission

import (
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestQualifiedExecutionRootsAcceptSamePresentationSiblings(t *testing.T) {
	parent := physicalTestTempDir(t)
	staging := filepath.Join(parent, "staging")
	results := filepath.Join(parent, "results")
	for _, root := range []string{staging, results} {
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := qualifyExecutionRoots(staging, results, nil)
	if err != nil {
		t.Fatalf("same-presentation siblings were rejected: %v", err)
	}
	defer roots.close()
	if !roots.staging.observed() || !roots.results.observed() {
		t.Fatal("existing sibling roots were recorded as missing intent")
	}
}

func TestQualifiedExecutionRootsRejectEqualAndVisibleAncestorRoots(t *testing.T) {
	root := physicalTestTempDir(t)
	if roots, err := qualifyExecutionRoots(root, root, nil); err == nil {
		_ = roots.close()
		t.Fatal("equal roots were accepted")
	}
	child := filepath.Join(root, "child")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatal(err)
	}
	if roots, err := qualifyExecutionRoots(root, child, nil); err == nil {
		_ = roots.close()
		t.Fatal("staging ancestor of results was accepted")
	}
	if roots, err := qualifyExecutionRoots(child, root, nil); err == nil {
		_ = roots.close()
		t.Fatal("results ancestor of staging was accepted")
	}
}

func TestQualifiedExecutionRootsSeparatesObservedObjectsFromMissingIntent(t *testing.T) {
	parent := physicalTestTempDir(t)
	results := filepath.Join(parent, "results")
	if err := os.Mkdir(results, 0o755); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(parent, "staging")
	roots, err := qualifyExecutionRoots(staging, results, nil)
	if err != nil {
		t.Fatalf("one missing sibling intent was rejected: %v", err)
	}
	defer roots.close()
	if roots.staging.observed() || len(roots.staging.missingSuffix) != 1 || roots.staging.missingSuffix[0] != "staging" {
		t.Fatalf("staging absence was not retained as one missing suffix: %#v", roots.staging.missingSuffix)
	}
	if !roots.results.observed() {
		t.Fatal("existing results root was not observed")
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Fatal("qualification mutated missing staging intent")
	}
}

func TestQualifiedExecutionRootsRejectDualMissingLookupAmbiguity(t *testing.T) {
	parent := physicalTestTempDir(t)
	staging := filepath.Join(parent, "Area")
	results := filepath.Join(parent, "area")
	if roots, err := qualifyExecutionRoots(staging, results, nil); err == nil {
		_ = roots.close()
		t.Fatal("dual-unobserved names in one lookup context were accepted")
	}
	for _, path := range []string{staging, results} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("dual-missing qualification changed %s", path)
		}
	}
}

func TestQualifiedExecutionRootsRejectMissingNestedIntentBeforeProvisioning(t *testing.T) {
	staging := physicalTestTempDir(t)
	results := filepath.Join(staging, "nested", "results")
	if roots, err := qualifyExecutionRoots(staging, results, nil); err == nil {
		_ = roots.close()
		t.Fatal("missing result intent within staging was accepted")
	}
	if _, err := os.Stat(filepath.Join(staging, "nested")); !os.IsNotExist(err) {
		t.Fatal("nested missing intent was provisioned before refusal")
	}
}

func TestStartupProvisioningReobservesAfterEveryCreatedRootComponent(t *testing.T) {
	base := physicalTestTempDir(t)
	stagingParent := filepath.Join(base, "staging-parent")
	results := filepath.Join(base, "results")
	for _, path := range []string{stagingParent, results} {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	staging := filepath.Join(stagingParent, "one", "two")
	ledger := &executionRootAcquisitionLedger{}
	roots, err := provisionExecutionRoots(staging, results, ledger)
	if err != nil {
		t.Fatalf("provision roots: %v", err)
	}
	defer roots.close()
	if ledger.Count != 3 {
		t.Fatalf("expected initial acquisition and one reobservation per created component, got %d", ledger.Count)
	}
	if !roots.staging.observed() || !roots.results.observed() {
		t.Fatal("provisioning did not return two observed roots")
	}
}

func TestStartupProvisioningReprovesBeforeCreatingResultsRoot(t *testing.T) {
	base := physicalTestTempDir(t)
	stagingParent := filepath.Join(base, "staging-parent")
	resultsParent := filepath.Join(base, "results-parent")
	for _, path := range []string{stagingParent, resultsParent} {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	staging := filepath.Join(stagingParent, "staging")
	results := filepath.Join(resultsParent, "results")
	ledger := &executionRootAcquisitionLedger{}
	roots, err := provisionExecutionRoots(staging, results, ledger)
	if err != nil {
		t.Fatalf("provision disjoint missing roots: %v", err)
	}
	defer roots.close()
	if ledger.Count != 3 {
		t.Fatalf("expected a new pair proof after staging and after results creation, got %d", ledger.Count)
	}
	for _, root := range []string{staging, results} {
		if info, err := os.Stat(root); err != nil || !info.IsDir() {
			t.Fatalf("root was not provisioned: %s err=%v", root, err)
		}
	}
}

func TestQualifiedExecutionRootsDetectReplacementBeforeEffect(t *testing.T) {
	parent := physicalTestTempDir(t)
	staging := filepath.Join(parent, "staging")
	results := filepath.Join(parent, "results")
	for _, root := range []string{staging, results} {
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sentinel := filepath.Join(results, "sentinel")
	if err := os.WriteFile(sentinel, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := qualifyExecutionRoots(staging, results, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer roots.close()
	displaced := results + "-displaced"
	if err := os.Rename(results, displaced); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(results, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := roots.reobserve(); err == nil {
		t.Fatal("visible results-root replacement was accepted")
	}
	content, err := os.ReadFile(filepath.Join(displaced, "sentinel"))
	if err != nil || string(content) != "unchanged" {
		t.Fatalf("replacement detection changed sentinel: %q err=%v", content, err)
	}
}

func TestExecutionRootCapabilityProbeCoversBothConfiguredRoots(t *testing.T) {
	parent := physicalTestTempDir(t)
	staging := filepath.Join(parent, "staging")
	results := filepath.Join(parent, "results")
	for _, root := range []string{staging, results} {
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ledger := &executionRootAcquisitionLedger{}
	roots, err := qualifyExecutionRoots(staging, results, ledger)
	if err != nil {
		t.Fatal(err)
	}
	defer roots.close()
	owner, err := roots.owner()
	if err != nil {
		t.Fatal(err)
	}
	if err := roots.probeCapabilities(owner); err != nil {
		t.Fatalf("probe both roots: %v", err)
	}
	if ledger.Count < 10 {
		t.Fatalf("capability probe skipped checked root boundaries: got %d acquisitions", ledger.Count)
	}
	// The staging root holds the probe directory and its symbolic link. The
	// probe directory holds the nested directory, and that holds one entry
	// for each mode staging uses, with the roots' owner and the exact mode.
	stagingEntries, err := os.ReadDir(staging)
	if err != nil || len(stagingEntries) != 2 {
		t.Fatalf("capability probe retained fixtures in %s: entries=%v err=%v", staging, stagingEntries, err)
	}
	probeName := ""
	for _, entry := range stagingEntries {
		switch {
		case strings.HasPrefix(entry.Name(), ".execution-substrate-staging-probe-") && strings.HasSuffix(entry.Name(), "-symlink"):
		case strings.HasPrefix(entry.Name(), ".execution-substrate-staging-probe-") && entry.IsDir():
			probeName = entry.Name()
		default:
			t.Fatalf("unexpected retained probe entry %q", entry.Name())
		}
	}
	if probeName == "" {
		t.Fatalf("capability probe retained no probe directory in %s", staging)
	}
	requireTestProbeEntries(t, filepath.Join(staging, probeName), owner, map[string]uint32{
		"nested": unix.S_IFDIR | stableStageDirMode,
	})
	wantStaged := map[string]uint32{}
	for _, mode := range stagedDirectoryModes() {
		if mode != stableStageDirMode {
			wantStaged[fmt.Sprintf("directory-%04o", uint32(mode))] = unix.S_IFDIR | uint32(mode)
		}
	}
	for _, mode := range stagedFileModes() {
		wantStaged[fmt.Sprintf("file-%04o", uint32(mode))] = unix.S_IFREG | uint32(mode)
	}
	if len(wantStaged) != 6 {
		t.Fatalf("staged modes = %v, want five file modes and one directory mode beyond the stable stage mode", wantStaged)
	}
	requireTestProbeEntries(t, filepath.Join(staging, probeName, "nested"), owner, wantStaged)

	// The results root holds the natural result directory, and that holds
	// what retention would leave: the evidence-mode file, the collision
	// target, and the bundle-mode file under the free name it was renamed to.
	resultEntries, err := os.ReadDir(results)
	if err != nil || len(resultEntries) != 1 || !resultEntries[0].IsDir() || !strings.HasPrefix(resultEntries[0].Name(), ".execution-substrate-result-dir-probe-") {
		t.Fatalf("capability probe retained fixtures in %s: entries=%v err=%v", results, resultEntries, err)
	}
	resultDir := filepath.Join(results, resultEntries[0].Name())
	requireTestProbeEntries(t, resultDir, owner, map[string]uint32{
		"evidence":  unix.S_IFREG | retainedNormalizationEvidenceFileMode,
		"collision": unix.S_IFREG,
		"renamed":   unix.S_IFREG | retainedResultBundleFileMode,
	})
}

// requireTestProbeEntries checks that directory holds exactly the named
// entries. A want value with permission bits must match the entry's type and
// exact mode, and the entry must have the roots' owner; a want value of a type
// alone checks the type only.
func requireTestProbeEntries(t *testing.T, directory string, owner executionPlatformStateOwner, want map[string]uint32) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Fatalf("probe entries in %s = %v, want %v", directory, entries, want)
	}
	for _, entry := range entries {
		wantMode, ok := want[entry.Name()]
		if !ok {
			t.Fatalf("unexpected probe entry %s in %s", entry.Name(), directory)
		}
		var stat unix.Stat_t
		if err := unix.Lstat(filepath.Join(directory, entry.Name()), &stat); err != nil {
			t.Fatal(err)
		}
		mode := uint32(stat.Mode)
		if wantMode&0o7777 == 0 {
			if mode&unix.S_IFMT != wantMode {
				t.Fatalf("probe entry %s has mode %o, want type %o", entry.Name(), mode, wantMode)
			}
			continue
		}
		if !sameCustodyRecordedMode(mode, wantMode) || int(stat.Uid) != owner.UID || int(stat.Gid) != owner.GID {
			t.Fatalf("probe entry %s = mode %o owner %d:%d, want mode %o owner %d:%d", entry.Name(), mode, stat.Uid, stat.Gid, wantMode, owner.UID, owner.GID)
		}
	}
}

func TestRetainedResultReviewNaturalDirectoryProbeRejectsExpectedOwnerMismatch(t *testing.T) {
	parent := physicalTestTempDir(t)
	stage := filepath.Join(parent, "stage")
	results := filepath.Join(parent, "results")
	for _, path := range []string{stage, results} {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := qualifyExecutionRoots(stage, results, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer roots.close()
	actual, err := roots.owner()
	if err != nil {
		t.Fatal(err)
	}
	wrong := actual
	wrong.UID++
	if err := roots.probeNaturalResultDirectory(wrong, "owner-mismatch"); err == nil || !strings.Contains(err.Error(), "natural retained result directory creation is unavailable") {
		t.Fatalf("natural owner mismatch passed: %v", err)
	}
	path := filepath.Join(results, ".execution-substrate-result-dir-probe-owner-mismatch")
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != retainedResultRunDirMode {
		t.Fatalf("mismatched probe was repaired or removed: info=%v err=%v", info, err)
	}
}

func TestRetainedResultReviewExistingRunDirectoryIsNotRepaired(t *testing.T) {
	root := physicalTestTempDir(t)
	runID := "run-0123456789abcdef"
	path := filepath.Join(root, runID)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	directory, _, err := openRetainedResultDirectory(root, runID, executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}, true)
	if directory != nil {
		defer directory.close()
	}
	if err == nil {
		t.Fatal("pre-existing wrong-mode result directory was accepted")
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("pre-existing directory was repaired or removed: info=%v err=%v", info, err)
	}
}

func modeledExecutionRootWithIdentity(observed bool, identity custodyIdentity, chain ...custodyIdentity) *executionRootPlan {
	plan := &executionRootPlan{existingIdentity: identity, componentIdentities: chain}
	if !observed {
		plan.missingSuffix = []string{"missing"}
	}
	return plan
}

func modeledSourceExecutionRoot(observed bool, presentation string, device string, source string) *executionRootPlan {
	plan := &executionRootPlan{platform: executionRootPlatformObservation{
		presentation: presentation,
		sourceDevice: device,
		sourcePath:   source,
	}}
	if !observed {
		plan.missingSuffix = []string{"missing"}
	}
	return plan
}

func TestExecutionRootComponentRelationClassifiesSiblingsAndAncestors(t *testing.T) {
	testCases := []struct {
		name  string
		left  string
		right string
		want  executionRootPathRelation
	}{
		{name: "equal", left: "/volume/Area", right: "/volume/Area", want: executionRootPathsEqual},
		{name: "root equal", left: "/", right: "/", want: executionRootPathsEqual},
		{name: "left ancestor", left: "/volume/Area", right: "/volume/Area/child", want: executionRootLeftAncestor},
		{name: "right ancestor", left: "/volume/Area/child", right: "/volume/Area", want: executionRootRightAncestor},
		{name: "left root ancestor", left: "/", right: "/volume", want: executionRootLeftAncestor},
		{name: "right root ancestor", left: "/volume", right: "/", want: executionRootRightAncestor},
		{name: "shared name prefix siblings", left: "/volume/staging", right: "/volume/staging2", want: executionRootPathsDisjoint},
		{name: "reverse shared name prefix siblings", left: "/volume/staging2", right: "/volume/staging", want: executionRootPathsDisjoint},
		{name: "case-sensitive siblings", left: "/volume/Area", right: "/volume/area", want: executionRootPathsDisjoint},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := executionRootComponentRelation(testCase.left, testCase.right)
			if got != testCase.want {
				t.Fatalf("relation(%q, %q) = %d, want %d", testCase.left, testCase.right, got, testCase.want)
			}
		})
	}
}

func TestExecutionRootIdentityChainSearchChecksEveryEntry(t *testing.T) {
	match := custodyIdentity{Device: 7, Inode: 11, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: 1, GID: 2}
	other := custodyIdentity{Device: 7, Inode: 12, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: 1, GID: 2}
	otherType := custodyIdentity{Device: 7, Inode: 11, Mode: unix.S_IFREG | 0o750, Links: 1, UID: 1, GID: 2}
	testCases := []struct {
		name  string
		chain []custodyIdentity
		want  bool
	}{
		{name: "empty chain", chain: nil, want: false},
		{name: "first entry", chain: []custodyIdentity{match, other}, want: true},
		{name: "middle entry", chain: []custodyIdentity{other, match, other}, want: true},
		{name: "last entry", chain: []custodyIdentity{other, other, match}, want: true},
		{name: "different inode", chain: []custodyIdentity{other}, want: false},
		{name: "same inode another type", chain: []custodyIdentity{otherType}, want: false},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := identityAppearsInChain(match, testCase.chain)
			if got != testCase.want {
				t.Fatalf("identityAppearsInChain(%+v, %v) = %t, want %t", match, testCase.chain, got, testCase.want)
			}
		})
	}
}

func TestVisibleExecutionRootAncestryClassifiesEachRelation(t *testing.T) {
	slashID := custodyIdentity{Device: 7, Inode: 1, Mode: unix.S_IFDIR | 0o755, Links: 2, UID: 1, GID: 2}
	parentID := custodyIdentity{Device: 7, Inode: 20, Mode: unix.S_IFDIR | 0o755, Links: 2, UID: 1, GID: 2}
	stagingID := custodyIdentity{Device: 7, Inode: 21, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: 1, GID: 2}
	resultsID := custodyIdentity{Device: 7, Inode: 22, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: 1, GID: 2}
	distantID := custodyIdentity{Device: 7, Inode: 30, Mode: unix.S_IFDIR | 0o755, Links: 2, UID: 1, GID: 2}
	testCases := []struct {
		name    string
		staging *executionRootPlan
		results *executionRootPlan
		want    string
	}{
		{
			name:    "observed siblings",
			staging: modeledExecutionRootWithIdentity(true, stagingID, slashID, parentID, stagingID),
			results: modeledExecutionRootWithIdentity(true, resultsID, slashID, parentID, resultsID),
		},
		{
			name:    "staging equals results",
			staging: modeledExecutionRootWithIdentity(true, stagingID, slashID, parentID, stagingID),
			results: modeledExecutionRootWithIdentity(true, stagingID, slashID, parentID, stagingID),
			want:    "execution staging root aliases or contains execution results root",
		},
		{
			name:    "staging ancestor of results",
			staging: modeledExecutionRootWithIdentity(true, stagingID, slashID, stagingID),
			results: modeledExecutionRootWithIdentity(true, resultsID, slashID, stagingID, resultsID),
			want:    "execution staging root aliases or contains execution results root",
		},
		{
			name:    "results ancestor of staging",
			staging: modeledExecutionRootWithIdentity(true, stagingID, slashID, resultsID, stagingID),
			results: modeledExecutionRootWithIdentity(true, resultsID, slashID, resultsID),
			want:    "execution results root aliases or contains execution staging root",
		},
		{
			name:    "missing results inside observed staging",
			staging: modeledExecutionRootWithIdentity(true, stagingID, slashID, stagingID),
			results: modeledExecutionRootWithIdentity(false, stagingID, slashID, stagingID),
			want:    "execution staging root aliases or contains execution results root",
		},
		{
			name:    "missing staging inside observed results",
			staging: modeledExecutionRootWithIdentity(false, resultsID, slashID, resultsID),
			results: modeledExecutionRootWithIdentity(true, resultsID, slashID, resultsID),
			want:    "execution results root aliases or contains execution staging root",
		},
		{
			name:    "dual missing in one context",
			staging: modeledExecutionRootWithIdentity(false, parentID, slashID, parentID),
			results: modeledExecutionRootWithIdentity(false, parentID, slashID, parentID),
			want:    "dual-missing execution roots share one unobserved lookup context",
		},
		{
			name:    "dual missing disjoint parents",
			staging: modeledExecutionRootWithIdentity(false, parentID, slashID, parentID),
			results: modeledExecutionRootWithIdentity(false, distantID, slashID, distantID),
		},
		{
			name:    "missing staging sibling of observed results",
			staging: modeledExecutionRootWithIdentity(false, parentID, slashID, parentID),
			results: modeledExecutionRootWithIdentity(true, resultsID, slashID, parentID, resultsID),
		},
		{
			name:    "observed staging sibling of missing results",
			staging: modeledExecutionRootWithIdentity(true, stagingID, slashID, parentID, stagingID),
			results: modeledExecutionRootWithIdentity(false, parentID, slashID, parentID),
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			err := classifyVisibleExecutionRootAncestry(testCase.staging, testCase.results)
			if err != nil {
				t.Logf("%s refusal: %v", testCase.name, err)
			}
			if testCase.want == "" {
				if err != nil {
					t.Fatalf("visible ancestry refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("visible ancestry = %v, want refusal containing %q", err, testCase.want)
			}
		})
	}
}

func TestExecutionRootCoordinateRelationClassifiesEachObservationState(t *testing.T) {
	observed := &executionRootPlan{}
	missing := &executionRootPlan{missingSuffix: []string{"missing"}}
	testCases := []struct {
		name     string
		staging  *executionRootPlan
		results  *executionRootPlan
		relation executionRootPathRelation
		want     string
	}{
		{name: "both observed disjoint", staging: observed, results: observed, relation: executionRootPathsDisjoint},
		{
			name: "both observed equal", staging: observed, results: observed,
			relation: executionRootPathsEqual, want: "equal or ancestor-related physical coordinates",
		},
		{
			name: "both observed left ancestor", staging: observed, results: observed,
			relation: executionRootLeftAncestor, want: "equal or ancestor-related physical coordinates",
		},
		{
			name: "both observed right ancestor", staging: observed, results: observed,
			relation: executionRootRightAncestor, want: "equal or ancestor-related physical coordinates",
		},
		{name: "both missing disjoint", staging: missing, results: missing, relation: executionRootPathsDisjoint},
		{
			name: "both missing equal", staging: missing, results: missing,
			relation: executionRootPathsEqual, want: "dual-missing execution roots do not have canonically disjoint existing parents",
		},
		{
			name: "both missing left ancestor", staging: missing, results: missing,
			relation: executionRootLeftAncestor, want: "dual-missing execution roots do not have canonically disjoint existing parents",
		},
		{
			name: "both missing right ancestor", staging: missing, results: missing,
			relation: executionRootRightAncestor, want: "dual-missing execution roots do not have canonically disjoint existing parents",
		},
		{name: "missing staging disjoint", staging: missing, results: observed, relation: executionRootPathsDisjoint},
		{name: "missing staging left ancestor", staging: missing, results: observed, relation: executionRootLeftAncestor},
		{
			name: "missing staging equal", staging: missing, results: observed,
			relation: executionRootPathsEqual, want: "missing staging-root intent is within execution results root",
		},
		{
			name: "missing staging right ancestor", staging: missing, results: observed,
			relation: executionRootRightAncestor, want: "missing staging-root intent is within execution results root",
		},
		{name: "missing results disjoint", staging: observed, results: missing, relation: executionRootPathsDisjoint},
		{name: "missing results right ancestor", staging: observed, results: missing, relation: executionRootRightAncestor},
		{
			name: "missing results equal", staging: observed, results: missing,
			relation: executionRootPathsEqual, want: "missing results-root intent is within execution staging root",
		},
		{
			name: "missing results left ancestor", staging: observed, results: missing,
			relation: executionRootLeftAncestor, want: "missing results-root intent is within execution staging root",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			err := classifyExecutionRootCoordinateRelation(testCase.staging, testCase.results, testCase.relation)
			if err != nil {
				t.Logf("%s refusal: %v", testCase.name, err)
			}
			if testCase.want == "" {
				if err != nil {
					t.Fatalf("coordinate relation refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("coordinate relation = %v, want refusal containing %q", err, testCase.want)
			}
		})
	}
}

func TestExecutionRootPlatformObservationClassificationCoversSourceEvidence(t *testing.T) {
	testCases := []struct {
		name  string
		left  *executionRootPlan
		right *executionRootPlan
		want  string
	}{
		{
			name:  "distinct source devices accept ancestor source paths",
			left:  modeledSourceExecutionRoot(true, "/view/staging", "8:1", "/source"),
			right: modeledSourceExecutionRoot(true, "/view/results", "8:2", "/source/child"),
		},
		{
			name:  "same device sibling source paths",
			left:  modeledSourceExecutionRoot(true, "/view/staging", "8:1", "/source/staging"),
			right: modeledSourceExecutionRoot(true, "/view/results", "8:1", "/source/results"),
		},
		{
			name:  "same device ancestor source paths",
			left:  modeledSourceExecutionRoot(true, "/view/left", "8:1", "/source/shared"),
			right: modeledSourceExecutionRoot(true, "/view/right", "8:1", "/source/shared/child"),
			want:  "equal or ancestor-related physical coordinates",
		},
		{
			name:  "incomplete left source device",
			left:  modeledSourceExecutionRoot(true, "/view/staging", "", "/source/staging"),
			right: modeledSourceExecutionRoot(true, "/view/results", "8:1", "/source/results"),
			want:  "incomplete Linux execution-root topology evidence",
		},
		{
			name:  "incomplete right source device",
			left:  modeledSourceExecutionRoot(true, "/view/staging", "8:1", "/source/staging"),
			right: modeledSourceExecutionRoot(true, "/view/results", "", "/source/results"),
			want:  "incomplete Linux execution-root topology evidence",
		},
		{
			name:  "incomplete left source path",
			left:  modeledSourceExecutionRoot(true, "/view/staging", "8:1", ""),
			right: modeledSourceExecutionRoot(true, "/view/results", "8:1", "/source/results"),
			want:  "incomplete Linux execution-root topology evidence",
		},
		{
			name:  "incomplete right source path",
			left:  modeledSourceExecutionRoot(true, "/view/staging", "8:1", "/source/staging"),
			right: modeledSourceExecutionRoot(true, "/view/results", "8:1", ""),
			want:  "incomplete Linux execution-root topology evidence",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			err := classifyExecutionRootPlatformObservations(testCase.left, testCase.right)
			if err != nil {
				t.Logf("%s refusal: %v", testCase.name, err)
			}
			if testCase.want == "" {
				if err != nil {
					t.Fatalf("platform observations refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("platform observations = %v, want refusal containing %q", err, testCase.want)
			}
		})
	}
}

func TestPlanExecutionRootRefusesInvalidPathsAndKeepsRootDescriptorPrivate(t *testing.T) {
	t.Run("relative path", func(t *testing.T) {
		plan, err := planExecutionRoot("es-relative-missing-parent/staging")
		if plan != nil {
			_ = plan.close()
			t.Fatal("relative execution root returned a plan")
		}
		if err == nil {
			t.Fatal("relative execution root was accepted")
		}
		t.Logf("relative execution root refusal: %v", err)
		if !strings.Contains(err.Error(), "absolute non-root path") {
			t.Fatalf("relative execution root refused for another reason: %v", err)
		}
	})
	t.Run("root path", func(t *testing.T) {
		plan, err := planExecutionRoot("/")
		if plan != nil {
			_ = plan.close()
			t.Fatal("root path returned a plan")
		}
		if err == nil {
			t.Fatal("root path was accepted")
		}
		t.Logf("root path refusal: %v", err)
		if !strings.Contains(err.Error(), "absolute non-root path") {
			t.Fatalf("root path refused for another reason: %v", err)
		}
	})
	t.Run("padded roots", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		staging := filepath.Join(parent, "staging")
		results := filepath.Join(parent, "results")
		for _, root := range []string{staging, results} {
			if err := os.Mkdir(root, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		roots, err := qualifyExecutionRoots(" "+staging+" ", " "+results+" ", nil)
		if err != nil {
			t.Fatalf("padded execution roots were rejected: %v", err)
		}
		if !roots.staging.observed() || !roots.results.observed() {
			_ = roots.close()
			t.Fatal("padded execution roots were not observed")
		}
		if err := roots.close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("unclean paths", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		staging := filepath.Join(parent, "staging")
		results := filepath.Join(parent, "results")
		for _, root := range []string{staging, results} {
			if err := os.Mkdir(root, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		roots, err := qualifyExecutionRoots(parent+"//staging//", parent+"//results", nil)
		if err != nil {
			t.Fatalf("unclean execution roots were rejected: %v", err)
		}
		if !roots.staging.observed() || !roots.results.observed() {
			_ = roots.close()
			t.Fatal("unclean execution roots were not observed")
		}
		if err := roots.close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("root descriptor is close on exec and names root", func(t *testing.T) {
		missing := "/es-admission-missing-" + filepath.Base(physicalTestTempDir(t))
		if _, err := os.Lstat(missing); !os.IsNotExist(err) {
			t.Skipf("fixture path %s is not absent: %v", missing, err)
		}
		plan, err := planExecutionRoot(missing)
		if err != nil {
			t.Fatalf("plan missing execution root: %v", err)
		}
		defer func() {
			if closeErr := plan.close(); closeErr != nil {
				t.Errorf("close plan: %v", closeErr)
			}
		}()
		if plan.observed() || len(plan.missingSuffix) != 1 || plan.missingSuffix[0] != filepath.Base(missing) {
			t.Fatalf("missing root plan = observed %t suffix %v, want one missing component", plan.observed(), plan.missingSuffix)
		}
		var rootStat unix.Stat_t
		if err := unix.Stat(string(os.PathSeparator), &rootStat); err != nil {
			t.Fatal(err)
		}
		if !sameCustodyObject(plan.existingIdentity, custodyIdentityFromStat(rootStat)) {
			t.Fatalf("root plan descriptor identity = %+v, want the filesystem root", plan.existingIdentity)
		}
		flags, err := unix.FcntlInt(uintptr(plan.existingFD), unix.F_GETFD, 0)
		if err != nil {
			t.Fatal(err)
		}
		if flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("root descriptor is not close-on-exec")
		}
	})
}

func TestQualifiedExecutionRootsReleaseDescriptorsOnRefusal(t *testing.T) {
	parent := physicalTestTempDir(t)
	staging := filepath.Join(parent, "staging")
	if err := os.Mkdir(staging, 0o755); err != nil {
		t.Fatal(err)
	}
	before := openProcessDescriptorCount(t)
	for attempt := 0; attempt < 8; attempt++ {
		roots, err := qualifyExecutionRoots(staging, "/", nil)
		if roots != nil {
			_ = roots.close()
			t.Fatal("invalid results path returned qualified roots")
		}
		if err == nil {
			t.Fatal("root results path was accepted")
		}
		if attempt == 0 {
			t.Logf("invalid results path refusal: %v", err)
		}
	}
	afterInvalidResults := openProcessDescriptorCount(t)
	if afterInvalidResults > before+2 {
		t.Fatalf("invalid results path leaked descriptors: before=%d after=%d", before, afterInvalidResults)
	}
	for attempt := 0; attempt < 8; attempt++ {
		roots, err := qualifyExecutionRoots("/", staging, nil)
		if roots != nil {
			_ = roots.close()
			t.Fatal("invalid staging path returned qualified roots")
		}
		if err == nil {
			t.Fatal("root staging path was accepted")
		}
		if attempt == 0 {
			t.Logf("invalid staging path refusal: %v", err)
		}
	}
	afterInvalidStaging := openProcessDescriptorCount(t)
	if afterInvalidStaging > before+2 {
		t.Fatalf("invalid staging path leaked descriptors: before=%d after=%d", before, afterInvalidStaging)
	}
	for attempt := 0; attempt < 8; attempt++ {
		roots, err := qualifyExecutionRoots(staging, staging, nil)
		if roots != nil {
			_ = roots.close()
			t.Fatal("equal roots returned qualified roots")
		}
		if err == nil {
			t.Fatal("equal roots were accepted")
		}
		if attempt == 0 {
			t.Logf("equal roots refusal: %v", err)
		}
	}
	afterEqual := openProcessDescriptorCount(t)
	if afterEqual > before+2 {
		t.Fatalf("equal roots leaked descriptors: before=%d after=%d", before, afterEqual)
	}
}

func TestExecutionRootPlanAndRootsCloseReportDescriptorsAndAreIdempotent(t *testing.T) {
	var nilPlan *executionRootPlan
	if err := nilPlan.close(); err != nil {
		t.Fatalf("nil execution root plan close: %v", err)
	}
	root := physicalTestTempDir(t)
	plan, err := planExecutionRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	existingFD, parentFD := plan.existingFD, plan.parentFD
	if err := plan.close(); err != nil {
		t.Fatalf("execution root plan close: %v", err)
	}
	if plan.existingFD != -1 || plan.parentFD != -1 {
		t.Fatalf("plan close left descriptors: existingFD=%d parentFD=%d", plan.existingFD, plan.parentFD)
	}
	for _, fd := range []int{existingFD, parentFD} {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err == nil {
			t.Fatalf("descriptor %d is still open after plan close", fd)
		} else if !errors.Is(err, unix.EBADF) {
			t.Fatalf("descriptor %d close check = %v, want EBADF", fd, err)
		}
	}
	if err := plan.close(); err != nil {
		t.Fatalf("second execution root plan close: %v", err)
	}

	var nilRoots *qualifiedExecutionRoots
	if err := nilRoots.close(); err != nil {
		t.Fatalf("nil qualified roots close: %v", err)
	}
	closedFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Close(closedFD); err != nil {
		t.Fatal(err)
	}
	broken := &qualifiedExecutionRoots{
		staging: &executionRootPlan{existingFD: closedFD, parentFD: -1},
		results: &executionRootPlan{existingFD: -1, parentFD: -1},
	}
	if err := broken.close(); err == nil {
		t.Fatal("qualified roots close dropped a descriptor close failure")
	} else {
		t.Logf("broken qualified roots close refusal: %v", err)
		if !errors.Is(err, unix.EBADF) {
			t.Fatalf("broken qualified roots close = %v, want EBADF refusal", err)
		}
	}
	if !broken.closed {
		t.Fatal("failed qualified roots close did not mark the custody closed")
	}
}

func TestQualifiedExecutionRootsReobserveRefusesClosedOrIncompleteCustody(t *testing.T) {
	var nilRoots *qualifiedExecutionRoots
	if err := nilRoots.reobserve(); err == nil {
		t.Fatal("nil qualified roots were reobserved")
	} else {
		t.Logf("nil qualified roots refusal: %v", err)
		if !strings.Contains(err.Error(), "custody is closed") {
			t.Fatalf("nil qualified roots refused for another reason: %v", err)
		}
	}
	for _, roots := range []*qualifiedExecutionRoots{
		{},
		{staging: &executionRootPlan{existingFD: -1}},
		{results: &executionRootPlan{existingFD: -1}},
	} {
		if err := roots.reobserve(); err == nil {
			t.Fatal("incomplete qualified roots were reobserved")
		} else {
			t.Logf("incomplete qualified roots refusal: %v", err)
			if !strings.Contains(err.Error(), "custody is closed") {
				t.Fatalf("incomplete qualified roots refused for another reason: %v", err)
			}
		}
	}
	_, roots := newQualifiedExecutionRootsForTest(t)
	ledger := &executionRootAcquisitionLedger{}
	roots.acquisitions = ledger
	roots.closed = true
	err := roots.reobserve()
	if err == nil {
		roots.closed = false
		_ = roots.close()
		t.Fatal("closed qualified roots were reobserved")
	}
	t.Logf("closed qualified roots refusal: %v", err)
	if !strings.Contains(err.Error(), "custody is closed") {
		roots.closed = false
		_ = roots.close()
		t.Fatalf("closed qualified roots refused for another reason: %v", err)
	}
	if ledger.Count != 0 {
		roots.closed = false
		_ = roots.close()
		t.Fatalf("closed qualified roots changed acquisition count to %d", ledger.Count)
	}
	roots.closed = false
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestExecutionRootPlanVerificationRejectsChangedOrIncompleteObjects(t *testing.T) {
	t.Run("nil plan", func(t *testing.T) {
		if err := verifyExecutionRootPlan(nil); err == nil {
			t.Fatal("nil plan passed verification")
		} else {
			t.Logf("nil plan refusal: %v", err)
		}
	})
	t.Run("closed plan", func(t *testing.T) {
		err := verifyExecutionRootPlan(&executionRootPlan{existingFD: -1})
		if err == nil {
			t.Fatal("closed plan passed verification")
		}
		t.Logf("closed plan refusal: %v", err)
		if !strings.Contains(err.Error(), "plan is closed") {
			t.Fatalf("closed plan refused for another reason: %v", err)
		}
	})
	t.Run("valid observed plan", func(t *testing.T) {
		root := filepath.Join(physicalTestTempDir(t), "root")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		plan, err := planExecutionRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if closeErr := plan.close(); closeErr != nil {
				t.Errorf("close plan: %v", closeErr)
			}
		}()
		if err := verifyExecutionRootPlan(plan); err != nil {
			t.Fatalf("valid observed plan refused: %v", err)
		}
	})
	t.Run("held identity changed on missing plan", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		plan, err := planExecutionRoot(filepath.Join(parent, "missing-child"))
		if err != nil {
			t.Fatal(err)
		}
		defer plan.close()
		plan.existingIdentity.Inode++
		err = verifyExecutionRootPlan(plan)
		if err == nil {
			t.Fatal("changed held identity passed verification")
		}
		t.Logf("changed held identity refusal: %v", err)
		if !strings.Contains(err.Error(), "held execution-root identity changed") {
			t.Fatalf("changed held identity refused for another reason: %v", err)
		}
	})
	t.Run("missing intent became visible", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		missing := filepath.Join(parent, "missing-child")
		plan, err := planExecutionRoot(missing)
		if err != nil {
			t.Fatal(err)
		}
		defer plan.close()
		if err := os.Mkdir(missing, 0o755); err != nil {
			t.Fatal(err)
		}
		err = verifyExecutionRootPlan(plan)
		if err == nil {
			t.Fatal("missing intent that became visible passed verification")
		}
		t.Logf("visible missing intent refusal: %v", err)
		if !strings.Contains(err.Error(), "missing execution-root intent became visible") {
			t.Fatalf("visible missing intent refused for another reason: %v", err)
		}
	})
	t.Run("missing intent lookup error", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		plan, err := planExecutionRoot(filepath.Join(parent, "missing-child"))
		if err != nil {
			t.Fatal(err)
		}
		defer plan.close()
		plan.missingSuffix = []string{strings.Repeat("x", 300)}
		err = verifyExecutionRootPlan(plan)
		if err == nil {
			t.Fatal("missing intent lookup error was accepted")
		}
		t.Logf("missing intent lookup failure: %v", err)
		if !errors.Is(err, unix.ENAMETOOLONG) {
			t.Fatalf("missing intent lookup = %v, want ENAMETOOLONG", err)
		}
	})
	t.Run("held descriptor fstat error", func(t *testing.T) {
		root := physicalTestTempDir(t)
		fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Close(fd); err != nil {
			t.Fatal(err)
		}
		plan := &executionRootPlan{existingFD: fd, parentFD: -1, missingSuffix: []string{"missing"}}
		err = verifyExecutionRootPlan(plan)
		if err == nil {
			t.Fatal("closed held descriptor passed verification")
		}
		t.Logf("closed held descriptor refusal: %v", err)
		if !errors.Is(err, unix.EBADF) {
			t.Fatalf("closed held descriptor = %v, want EBADF", err)
		}
	})
	t.Run("observed parent identity changed", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		root := filepath.Join(parent, "root")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		plan, err := planExecutionRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		defer plan.close()
		plan.parentIdentity.Inode++
		err = verifyExecutionRootPlan(plan)
		if err == nil {
			t.Fatal("changed parent identity passed verification")
		}
		t.Logf("changed parent identity refusal: %v", err)
		if !strings.Contains(err.Error(), "held execution-root parent changed") {
			t.Fatalf("changed parent identity refused for another reason: %v", err)
		}
	})
	t.Run("observed plan without held parent", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		root := filepath.Join(parent, "root")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		plan, err := planExecutionRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		defer plan.close()
		if err := unix.Close(plan.parentFD); err != nil {
			t.Fatal(err)
		}
		plan.parentFD = -1
		err = verifyExecutionRootPlan(plan)
		if err == nil {
			t.Fatal("observed plan without held parent passed verification")
		}
		t.Logf("no held parent refusal: %v", err)
		if !strings.Contains(err.Error(), "observed execution root has no held parent") {
			t.Fatalf("no held parent refused for another reason: %v", err)
		}
	})
	t.Run("held parent fstat error", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		root := filepath.Join(parent, "root")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		plan, err := planExecutionRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		parentFD := plan.parentFD
		if err := unix.Close(parentFD); err != nil {
			t.Fatal(err)
		}
		err = verifyExecutionRootPlan(plan)
		plan.parentFD = -1
		if closeErr := plan.close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err == nil {
			t.Fatal("closed held parent passed verification")
		}
		t.Logf("closed held parent refusal: %v", err)
		if !errors.Is(err, unix.EBADF) {
			t.Fatalf("closed held parent = %v, want EBADF", err)
		}
	})
	t.Run("visible entry names another object", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		root := filepath.Join(parent, "root")
		sibling := filepath.Join(parent, "sibling")
		for _, path := range []string{root, sibling} {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		plan, err := planExecutionRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		defer plan.close()
		plan.leafName = "sibling"
		err = verifyExecutionRootPlan(plan)
		if err == nil {
			t.Fatal("visible entry naming another object passed verification")
		}
		t.Logf("visible replacement refusal: %v", err)
		if !strings.Contains(err.Error(), "visible execution root no longer names the held object") {
			t.Fatalf("visible replacement refused for another reason: %v", err)
		}
	})
	t.Run("visible entry removed", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		root := filepath.Join(parent, "root")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		plan, err := planExecutionRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		defer plan.close()
		if err := os.Remove(root); err != nil {
			t.Fatal(err)
		}
		err = verifyExecutionRootPlan(plan)
		if err == nil {
			t.Fatal("removed visible root passed verification")
		}
		t.Logf("removed visible root refusal: %v", err)
		if !errors.Is(err, unix.ENOENT) {
			t.Fatalf("removed visible root = %v, want ENOENT", err)
		}
	})
}

func newQualifiedExecutionRootsForTest(t *testing.T) (string, *qualifiedExecutionRoots) {
	t.Helper()
	parent := physicalTestTempDir(t)
	staging := filepath.Join(parent, "staging")
	results := filepath.Join(parent, "results")
	for _, root := range []string{staging, results} {
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := qualifyExecutionRoots(staging, results, nil)
	if err != nil {
		t.Fatal(err)
	}
	return parent, roots
}

func TestQualifiedExecutionRootsReobserveRejectsSymlinkReplacement(t *testing.T) {
	for _, testCase := range []struct {
		name string
		root func(*qualifiedExecutionRoots) *executionRootPlan
	}{
		{name: "staging root", root: func(roots *qualifiedExecutionRoots) *executionRootPlan { return roots.staging }},
		{name: "results root", root: func(roots *qualifiedExecutionRoots) *executionRootPlan { return roots.results }},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, roots := newQualifiedExecutionRootsForTest(t)
			path := testCase.root(roots).configuredPath
			displaced := path + "-displaced"
			if err := os.Rename(path, displaced); err != nil {
				_ = roots.close()
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Base(displaced), path); err != nil {
				_ = roots.close()
				t.Fatal(err)
			}
			err := roots.reobserve()
			if err == nil {
				_ = roots.close()
				t.Fatal("symlinked execution root was reobserved")
			}
			t.Logf("symlinked %s refusal: %v", testCase.name, err)
			if !strings.Contains(err.Error(), "visible execution root no longer names the held object") {
				_ = roots.close()
				t.Fatalf("symlinked %s refused for another reason: %v", testCase.name, err)
			}
			if closeErr := roots.close(); closeErr != nil {
				t.Fatal(closeErr)
			}
		})
	}
}

func TestQualifiedExecutionRootsReobserveReportsRemovedRootKind(t *testing.T) {
	for _, testCase := range []struct {
		name string
		root func(*qualifiedExecutionRoots) *executionRootPlan
	}{
		{name: "staging root", root: func(roots *qualifiedExecutionRoots) *executionRootPlan { return roots.staging }},
		{name: "results root", root: func(roots *qualifiedExecutionRoots) *executionRootPlan { return roots.results }},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, roots := newQualifiedExecutionRootsForTest(t)
			path := testCase.root(roots).configuredPath
			if err := os.Remove(path); err != nil {
				_ = roots.close()
				t.Fatal(err)
			}
			err := roots.reobserve()
			if err == nil {
				_ = roots.close()
				t.Fatal("removed execution root was reobserved")
			}
			t.Logf("removed %s refusal: %v", testCase.name, err)
			if !errors.Is(err, unix.ENOENT) {
				_ = roots.close()
				t.Fatalf("removed %s refusal = %v, want ENOENT", testCase.name, err)
			}
			if closeErr := roots.close(); closeErr != nil {
				t.Fatal(closeErr)
			}
		})
	}
}

func TestExecutionRootDescriptorTransferRefusesUnavailablePlans(t *testing.T) {
	operations := []struct {
		name string
		run  func(*executionRootPlan) (*qualifiedDirectory, error)
	}{
		{name: "take", run: takeExecutionRootQualifiedDirectory},
		{name: "duplicate", run: duplicateExecutionRootQualifiedDirectory},
	}
	for _, operation := range operations {
		t.Run(operation.name+"/nil plan", func(t *testing.T) {
			directory, err := operation.run(nil)
			if directory != nil {
				_ = directory.close()
				t.Fatal("nil plan returned a qualified directory")
			}
			if err == nil {
				t.Fatal("nil plan was transferred")
			}
			t.Logf("nil plan refusal: %v", err)
		})
		unavailable := func(t *testing.T, mutate func(*executionRootPlan)) {
			t.Helper()
			_, roots := newQualifiedExecutionRootsForTest(t)
			plan := roots.staging
			mutate(plan)
			directory, err := operation.run(plan)
			if directory != nil {
				if closeErr := directory.close(); closeErr != nil {
					_ = roots.close()
					t.Fatal(closeErr)
				}
			}
			if err == nil {
				_ = roots.close()
				t.Fatal("unavailable execution root plan was transferred")
			}
			t.Logf("unavailable plan refusal: %v", err)
			if !strings.Contains(err.Error(), "execution root is not available for descriptor") {
				_ = roots.close()
				t.Fatalf("unavailable plan refused for another reason: %v", err)
			}
			if closeErr := roots.close(); closeErr != nil {
				t.Fatal(closeErr)
			}
		}
		t.Run(operation.name+"/missing presentation", func(t *testing.T) {
			unavailable(t, func(plan *executionRootPlan) { plan.platform.presentation = "" })
		})
		t.Run(operation.name+"/unobserved plan", func(t *testing.T) {
			unavailable(t, func(plan *executionRootPlan) { plan.missingSuffix = []string{"missing"} })
		})
		t.Run(operation.name+"/closed root descriptor", func(t *testing.T) {
			unavailable(t, func(plan *executionRootPlan) {
				if err := unix.Close(plan.existingFD); err != nil {
					t.Fatal(err)
				}
				plan.existingFD = -1
			})
		})
		t.Run(operation.name+"/closed parent descriptor", func(t *testing.T) {
			unavailable(t, func(plan *executionRootPlan) {
				if err := unix.Close(plan.parentFD); err != nil {
					t.Fatal(err)
				}
				plan.parentFD = -1
			})
		})
	}
}

func TestExecutionRootDescriptorTransferPreservesFieldsAndPrivateDescriptors(t *testing.T) {
	parent, roots := newQualifiedExecutionRootsForTest(t)
	stagingPlan := roots.staging
	wantStagingPath := stagingPlan.platform.presentation
	wantStagingParentPath := filepath.Dir(wantStagingPath)
	wantStagingLeaf := filepath.Base(wantStagingPath)
	stagingPlan.configuredPath = filepath.Join(parent, "elsewhere", "configured-staging-alias")
	stagingPlan.leafName = "configured-leaf-alias"
	stagingCopy, err := roots.duplicateStagingQualifiedDirectory()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	if stagingCopy.path != wantStagingPath || stagingCopy.parentPath != wantStagingParentPath || stagingCopy.leafName != wantStagingLeaf {
		_ = stagingCopy.close()
		_ = roots.close()
		t.Fatalf("duplicated staging directory = path %q parent %q leaf %q, want %q %q %q",
			stagingCopy.path, stagingCopy.parentPath, stagingCopy.leafName,
			wantStagingPath, wantStagingParentPath, wantStagingLeaf)
	}
	if stagingCopy.identity != stagingPlan.existingIdentity || stagingCopy.parentIdentity != stagingPlan.parentIdentity {
		_ = stagingCopy.close()
		_ = roots.close()
		t.Fatal("duplicated staging directory changed identities")
	}
	if err := stagingCopy.close(); err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	directory, err := roots.takeStagingQualifiedDirectory()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	if directory.path != wantStagingPath || directory.parentPath != wantStagingParentPath || directory.leafName != wantStagingLeaf {
		_ = directory.close()
		_ = roots.close()
		t.Fatalf("taken staging directory = path %q parent %q leaf %q, want %q %q %q",
			directory.path, directory.parentPath, directory.leafName,
			wantStagingPath, wantStagingParentPath, wantStagingLeaf)
	}
	if directory.identity != stagingPlan.existingIdentity || directory.parentIdentity != stagingPlan.parentIdentity {
		_ = directory.close()
		_ = roots.close()
		t.Fatal("taken staging directory changed identities")
	}
	if stagingPlan.existingFD != -1 || stagingPlan.parentFD != -1 {
		_ = directory.close()
		_ = roots.close()
		t.Fatalf("take left plan descriptors attached: existingFD=%d parentFD=%d", stagingPlan.existingFD, stagingPlan.parentFD)
	}
	var stagingHeld, stagingParentHeld unix.Stat_t
	if err := unix.Fstat(directory.fd, &stagingHeld); err != nil {
		_ = directory.close()
		_ = roots.close()
		t.Fatal(err)
	}
	if !sameCustodyObject(directory.identity, custodyIdentityFromStat(stagingHeld)) {
		_ = directory.close()
		_ = roots.close()
		t.Fatal("taken staging descriptor does not name the staged directory")
	}
	if err := unix.Fstat(directory.parentFD, &stagingParentHeld); err != nil {
		_ = directory.close()
		_ = roots.close()
		t.Fatal(err)
	}
	if !sameCustodyObject(directory.parentIdentity, custodyIdentityFromStat(stagingParentHeld)) {
		_ = directory.close()
		_ = roots.close()
		t.Fatal("taken staging parent descriptor does not name the parent directory")
	}
	if err := directory.close(); err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	resultsPlan := roots.results
	wantResultsPath := resultsPlan.platform.presentation
	wantResultsParentPath := filepath.Dir(wantResultsPath)
	wantResultsLeaf := filepath.Base(wantResultsPath)
	resultsPlan.configuredPath = filepath.Join(parent, "elsewhere", "configured-results-alias")
	resultsPlan.leafName = "configured-leaf-alias"
	resultsCopy, err := roots.duplicateResultsQualifiedDirectory()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	if resultsCopy.path != wantResultsPath || resultsCopy.parentPath != wantResultsParentPath || resultsCopy.leafName != wantResultsLeaf {
		_ = resultsCopy.close()
		_ = roots.close()
		t.Fatalf("duplicated results directory = path %q parent %q leaf %q, want %q %q %q",
			resultsCopy.path, resultsCopy.parentPath, resultsCopy.leafName,
			wantResultsPath, wantResultsParentPath, wantResultsLeaf)
	}
	if resultsCopy.identity != resultsPlan.existingIdentity || resultsCopy.parentIdentity != resultsPlan.parentIdentity {
		_ = resultsCopy.close()
		_ = roots.close()
		t.Fatal("duplicated results directory changed identities")
	}
	if resultsCopy.fd == resultsPlan.existingFD || resultsCopy.parentFD == resultsPlan.parentFD {
		_ = resultsCopy.close()
		_ = roots.close()
		t.Fatal("duplicated results directory reused plan descriptors")
	}
	for _, fd := range []int{resultsCopy.fd, resultsCopy.parentFD} {
		flags, fcntlErr := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if fcntlErr != nil {
			_ = resultsCopy.close()
			_ = roots.close()
			t.Fatal(fcntlErr)
		}
		if flags&unix.FD_CLOEXEC == 0 {
			_ = resultsCopy.close()
			_ = roots.close()
			t.Fatalf("duplicated results descriptor %d is not close-on-exec", fd)
		}
	}
	var resultsHeld, resultsParentHeld unix.Stat_t
	if err := unix.Fstat(resultsCopy.fd, &resultsHeld); err != nil {
		_ = resultsCopy.close()
		_ = roots.close()
		t.Fatal(err)
	}
	if !sameCustodyObject(resultsCopy.identity, custodyIdentityFromStat(resultsHeld)) {
		_ = resultsCopy.close()
		_ = roots.close()
		t.Fatal("duplicated results descriptor does not name the results directory")
	}
	if err := unix.Fstat(resultsCopy.parentFD, &resultsParentHeld); err != nil {
		_ = resultsCopy.close()
		_ = roots.close()
		t.Fatal(err)
	}
	if !sameCustodyObject(resultsCopy.parentIdentity, custodyIdentityFromStat(resultsParentHeld)) {
		_ = resultsCopy.close()
		_ = roots.close()
		t.Fatal("duplicated results parent descriptor does not name the parent directory")
	}
	if err := resultsCopy.close(); err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	if err := roots.close(); err != nil {
		t.Fatal(err)
	}
}

func TestExecutionRootDescriptorDuplicationClosesPartialDescriptorsOnFailure(t *testing.T) {
	t.Run("root descriptor closed", func(t *testing.T) {
		root := filepath.Join(physicalTestTempDir(t), "root")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		plan, err := planExecutionRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		plan.platform.presentation = root
		if err := unix.Close(plan.existingFD); err != nil {
			t.Fatal(err)
		}
		directory, err := duplicateExecutionRootQualifiedDirectory(plan)
		if directory != nil {
			_ = directory.close()
			plan.existingFD = -1
			_ = plan.close()
			t.Fatal("closed root descriptor was duplicated")
		}
		if err == nil {
			plan.existingFD = -1
			_ = plan.close()
			t.Fatal("closed root descriptor duplication was accepted")
		}
		t.Logf("closed root descriptor duplication refusal: %v", err)
		plan.existingFD = -1
		if closeErr := plan.close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	})
	t.Run("parent descriptor closed", func(t *testing.T) {
		root := filepath.Join(physicalTestTempDir(t), "root")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		plan, err := planExecutionRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		plan.platform.presentation = root
		if err := unix.Close(plan.parentFD); err != nil {
			t.Fatal(err)
		}
		plan.parentFD = 1 << 20
		before := openProcessDescriptorCount(t)
		for attempt := 0; attempt < 8; attempt++ {
			directory, dupErr := duplicateExecutionRootQualifiedDirectory(plan)
			if directory != nil {
				_ = directory.close()
				plan.parentFD = -1
				_ = plan.close()
				t.Fatal("closed parent descriptor was duplicated")
			}
			if dupErr == nil {
				plan.parentFD = -1
				_ = plan.close()
				t.Fatal("closed parent descriptor duplication was accepted")
			}
			if attempt == 0 {
				t.Logf("closed parent descriptor duplication refusal: %v", dupErr)
			}
		}
		after := openProcessDescriptorCount(t)
		plan.parentFD = -1
		if closeErr := plan.close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if after > before+2 {
			t.Fatalf("failed duplication leaked descriptors: before=%d after=%d", before, after)
		}
	})
}

func TestExecutionRootOwnerRequiresMatchingUIDAndGIDAndObservedRoots(t *testing.T) {
	stagingID := custodyIdentity{Device: 7, Inode: 21, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: 4242, GID: 4343}
	resultsID := custodyIdentity{Device: 7, Inode: 22, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: 4242, GID: 4343}
	plan := func(identity custodyIdentity, missing bool) *executionRootPlan {
		root := &executionRootPlan{existingIdentity: identity}
		if missing {
			root.missingSuffix = []string{"missing"}
		}
		return root
	}
	var nilRoots *qualifiedExecutionRoots
	nilOwner, nilErr := nilRoots.owner()
	if nilErr == nil {
		t.Fatal("nil qualified roots returned an owner")
	}
	t.Logf("nil qualified roots owner refusal: %v", nilErr)
	if nilOwner != (executionPlatformStateOwner{}) {
		t.Fatalf("nil qualified roots owner = %+v, want zero", nilOwner)
	}
	testCases := []struct {
		name          string
		staging       custodyIdentity
		results       custodyIdentity
		stagingMiss   bool
		resultsMiss   bool
		wantOwner     executionPlatformStateOwner
		wantErrSubstr string
	}{
		{
			name:      "matching owners with distinct UID and GID",
			staging:   stagingID,
			results:   resultsID,
			wantOwner: executionPlatformStateOwner{UID: 4242, GID: 4343},
		},
		{
			name:          "staging owning user differs",
			staging:       custodyIdentity{Device: 7, Inode: 21, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: 4243, GID: 4343},
			results:       resultsID,
			wantErrSubstr: "execution staging and results roots must have the same owner",
		},
		{
			name:          "staging group differs",
			staging:       custodyIdentity{Device: 7, Inode: 21, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: 4242, GID: 4344},
			results:       resultsID,
			wantErrSubstr: "execution staging and results roots must have the same owner",
		},
		{
			name:          "results owning user differs",
			staging:       stagingID,
			results:       custodyIdentity{Device: 7, Inode: 22, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: 4243, GID: 4343},
			wantErrSubstr: "execution staging and results roots must have the same owner",
		},
		{
			name:          "results group differs",
			staging:       stagingID,
			results:       custodyIdentity{Device: 7, Inode: 22, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: 4242, GID: 4344},
			wantErrSubstr: "execution staging and results roots must have the same owner",
		},
		{
			name:          "staging root missing",
			staging:       stagingID,
			results:       resultsID,
			stagingMiss:   true,
			wantErrSubstr: "execution roots are not both observed",
		},
		{
			name:          "results root missing",
			staging:       stagingID,
			results:       resultsID,
			resultsMiss:   true,
			wantErrSubstr: "execution roots are not both observed",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			roots := &qualifiedExecutionRoots{
				staging: plan(testCase.staging, testCase.stagingMiss),
				results: plan(testCase.results, testCase.resultsMiss),
			}
			got, err := roots.owner()
			if err != nil {
				t.Logf("%s refusal: %v", testCase.name, err)
			}
			if testCase.wantErrSubstr != "" {
				if err == nil || !strings.Contains(err.Error(), testCase.wantErrSubstr) {
					t.Fatalf("owner = %+v, %v, want refusal containing %q", got, err, testCase.wantErrSubstr)
				}
				if got != (executionPlatformStateOwner{}) {
					t.Fatalf("refused owner = %+v, want zero", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("owner refused matching roots: %v", err)
			}
			if got != testCase.wantOwner {
				t.Fatalf("owner = %+v, want %+v", got, testCase.wantOwner)
			}
		})
	}
}

type failingRandomReader struct {
	err error
}

func (reader failingRandomReader) Read([]byte) (int, error) {
	return 0, reader.err
}

func TestExecutionRootCapabilityProbeRequiresBothRootsObserved(t *testing.T) {
	var nilRoots *qualifiedExecutionRoots
	err := nilRoots.probeCapabilities(executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()})
	if err == nil {
		t.Fatal("nil qualified roots passed the capability probe")
	}
	t.Logf("nil qualified roots capability refusal: %v", err)
	for _, testCase := range []struct {
		name         string
		missingRoot  string
		existingRoot string
	}{
		{name: "missing staging root", missingRoot: "staging", existingRoot: "results"},
		{name: "missing results root", missingRoot: "results", existingRoot: "staging"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			parent := physicalTestTempDir(t)
			missingPath := filepath.Join(parent, testCase.missingRoot)
			existingPath := filepath.Join(parent, testCase.existingRoot)
			if err := os.Mkdir(existingPath, 0o755); err != nil {
				t.Fatal(err)
			}
			roots, qualifyErr := qualifyExecutionRoots(missingPath, existingPath, nil)
			if qualifyErr != nil {
				t.Fatalf("qualify one missing sibling root: %v", qualifyErr)
			}
			owner := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
			probeErr := roots.probeCapabilities(owner)
			if probeErr == nil {
				_ = roots.close()
				t.Fatal("unobserved roots passed the capability probe")
			}
			t.Logf("unobserved roots capability refusal: %v", probeErr)
			if !strings.Contains(probeErr.Error(), "unavailable for capability probes") {
				_ = roots.close()
				t.Fatalf("unobserved roots refused for another reason: %v", probeErr)
			}
			entries, readErr := os.ReadDir(parent)
			if readErr != nil {
				_ = roots.close()
				t.Fatal(readErr)
			}
			if len(entries) != 1 || entries[0].Name() != testCase.existingRoot {
				_ = roots.close()
				t.Fatalf("unobserved root probe changed parent entries: %v", entries)
			}
			existingEntries, readErr := os.ReadDir(existingPath)
			if readErr != nil {
				_ = roots.close()
				t.Fatal(readErr)
			}
			if len(existingEntries) != 0 {
				_ = roots.close()
				t.Fatalf("unobserved root probe left entries in %s: %v", existingPath, existingEntries)
			}
			if closeErr := roots.close(); closeErr != nil {
				t.Fatal(closeErr)
			}
		})
	}
}

func TestExecutionRootCapabilityProbeUsesFreshNamesAndClosesDescriptors(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	staging := roots.staging.configuredPath
	results := roots.results.configuredPath
	owner, err := roots.owner()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	before := openProcessDescriptorCount(t)
	for attempt := 0; attempt < 4; attempt++ {
		if probeErr := roots.probeCapabilities(owner); probeErr != nil {
			_ = roots.close()
			t.Fatalf("capability probe attempt %d: %v", attempt+1, probeErr)
		}
	}
	after := openProcessDescriptorCount(t)
	if after > before+2 {
		_ = roots.close()
		t.Fatalf("capability probes leaked descriptors: before=%d after=%d", before, after)
	}
	stagingEntries, err := os.ReadDir(staging)
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	directories := map[string]bool{}
	symlinks := map[string]bool{}
	for _, entry := range stagingEntries {
		name := entry.Name()
		if !strings.HasPrefix(name, ".execution-substrate-staging-probe-") {
			_ = roots.close()
			t.Fatalf("unexpected staging probe entry %q", name)
		}
		if strings.HasSuffix(name, "-symlink") {
			symlinks[name] = true
			continue
		}
		if !entry.IsDir() {
			_ = roots.close()
			t.Fatalf("staging probe entry %q is not a directory", name)
		}
		token := strings.TrimPrefix(name, ".execution-substrate-staging-probe-")
		if token == "" {
			_ = roots.close()
			t.Fatalf("staging probe entry %q has no token", name)
		}
		directories[name] = true
		var stat unix.Stat_t
		if err := unix.Lstat(filepath.Join(staging, name), &stat); err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		if !sameCustodyRecordedMode(uint32(stat.Mode), unix.S_IFDIR|uint32(stableStageDirMode)) ||
			int(stat.Uid) != owner.UID || int(stat.Gid) != owner.GID {
			_ = roots.close()
			t.Fatalf("staging probe directory %q = mode %o owner %d:%d, want mode %o owner %d:%d",
				name, stat.Mode, stat.Uid, stat.Gid,
				unix.S_IFDIR|stableStageDirMode, owner.UID, owner.GID)
		}
	}
	if len(directories) != 4 || len(symlinks) != 4 {
		_ = roots.close()
		t.Fatalf("staging probe entries = %d directories and %d symlinks, want four each: %v", len(directories), len(symlinks), stagingEntries)
	}
	for name := range directories {
		if !symlinks[name+"-symlink"] {
			_ = roots.close()
			t.Fatalf("staging probe directory %q has no matching symlink", name)
		}
	}
	resultEntries, err := os.ReadDir(results)
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	if len(resultEntries) != 4 {
		_ = roots.close()
		t.Fatalf("result probe directories = %v, want four", resultEntries)
	}
	for _, entry := range resultEntries {
		name := entry.Name()
		if !strings.HasPrefix(name, ".execution-substrate-result-dir-probe-") || !entry.IsDir() {
			_ = roots.close()
			t.Fatalf("unexpected result probe entry %q", name)
		}
		token := strings.TrimPrefix(name, ".execution-substrate-result-dir-probe-")
		if token == "" {
			_ = roots.close()
			t.Fatalf("result probe entry %q has no token", name)
		}
		var stat unix.Stat_t
		if err := unix.Lstat(filepath.Join(results, name), &stat); err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		if !sameCustodyRecordedMode(uint32(stat.Mode), unix.S_IFDIR|uint32(retainedResultRunDirMode)) ||
			int(stat.Uid) != owner.UID || int(stat.Gid) != owner.GID {
			_ = roots.close()
			t.Fatalf("result probe directory %q = mode %o owner %d:%d, want mode %o owner %d:%d",
				name, stat.Mode, stat.Uid, stat.Gid,
				unix.S_IFDIR|retainedResultRunDirMode, owner.UID, owner.GID)
		}
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestExecutionRootCapabilityProbeReportsRandomTokenFailureBeforeMutation(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	owner, err := roots.owner()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	injected := errors.New("injected random source failure")
	previous := cryptorand.Reader
	cryptorand.Reader = failingRandomReader{err: injected}
	defer func() { cryptorand.Reader = previous }()
	probeErr := roots.probeCapabilities(owner)
	if probeErr == nil {
		_ = roots.close()
		t.Fatal("capability probe accepted a failing random source")
	}
	t.Logf("failing random source refusal: %v", probeErr)
	if !errors.Is(probeErr, injected) {
		_ = roots.close()
		t.Fatalf("failing random source = %v, want injected failure", probeErr)
	}
	for _, root := range []string{roots.staging.configuredPath, roots.results.configuredPath} {
		entries, readErr := os.ReadDir(root)
		if readErr != nil {
			_ = roots.close()
			t.Fatal(readErr)
		}
		if len(entries) != 0 {
			_ = roots.close()
			t.Fatalf("failing random source left entries in %s: %v", root, entries)
		}
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestExecutionRootProbeStagedDirectoryRefusesStaleStagingRootBeforeCreating(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	owner, err := roots.owner()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	staging := roots.staging.configuredPath
	displaced := staging + "-displaced"
	if err := os.Rename(staging, displaced); err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	if err := os.Mkdir(staging, 0o755); err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	fd, probeErr := roots.probeStagedDirectory(roots.staging.existingFD, "stale-probe", stableStageDirMode, owner, "staging probe directory")
	if fd != -1 {
		_ = unix.Close(fd)
		_ = roots.close()
		t.Fatal("stale staging root probe returned a descriptor")
	}
	if probeErr == nil {
		_ = roots.close()
		t.Fatal("stale staging root passed the probe")
	}
	t.Logf("stale staging root refusal: %v", probeErr)
	if !strings.Contains(probeErr.Error(), "execution staging root changed") {
		_ = roots.close()
		t.Fatalf("stale staging root refused for another reason: %v", probeErr)
	}
	entries, readErr := os.ReadDir(displaced)
	if readErr != nil {
		_ = roots.close()
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		_ = roots.close()
		t.Fatalf("stale staging root probe created %v before reobserving", entries)
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestExecutionRootProbeStagedDirectoryReportsOpenFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a mode-000 directory")
	}
	_, roots := newQualifiedExecutionRootsForTest(t)
	owner, err := roots.owner()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	staging := roots.staging.configuredPath
	fd, probeErr := roots.probeStagedDirectory(roots.staging.existingFD, "open-failure", 0, owner, "staging probe directory")
	if fd != -1 {
		_ = unix.Close(fd)
		_ = roots.close()
		t.Fatal("mode-000 probe directory returned a descriptor")
	}
	if chmodErr := os.Chmod(filepath.Join(staging, "open-failure"), 0o750); chmodErr != nil {
		_ = roots.close()
		t.Fatal(chmodErr)
	}
	if probeErr == nil {
		_ = roots.close()
		t.Fatal("mode-000 probe directory passed the probe")
	}
	t.Logf("mode-000 probe directory refusal: %v", probeErr)
	if !errors.Is(probeErr, unix.EACCES) {
		_ = roots.close()
		t.Fatalf("mode-000 probe directory = %v, want EACCES refusal", probeErr)
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestExecutionRootProbeStagedDirectoryReportsOwnershipChangeFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may give a directory any group")
	}
	_, roots := newQualifiedExecutionRootsForTest(t)
	owner := executionPlatformStateOwner{UID: os.Getuid(), GID: testGroupIDOutsideProcessGroups(t)}
	fd, err := roots.probeStagedDirectory(roots.staging.existingFD, "ownership-failure", stableStageDirMode, owner, "staging probe directory")
	if fd != -1 {
		_ = unix.Close(fd)
		_ = roots.close()
		t.Fatal("ownership change failure returned a descriptor")
	}
	if err == nil {
		_ = roots.close()
		t.Fatal("ownership change failure passed the probe")
	}
	t.Logf("staging probe ownership change refusal: %v", err)
	if !errors.Is(err, unix.EPERM) {
		_ = roots.close()
		t.Fatalf("ownership change failure = %v, want EPERM refusal", err)
	}
	if !strings.Contains(err.Error(), "staging probe directory ownership is unavailable") {
		_ = roots.close()
		t.Fatalf("ownership change failure named another refusal: %v", err)
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestExecutionRootProbeStagedDirectoryRefusalClosesDescriptor(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	foreign := executionPlatformStateOwner{UID: os.Getuid() + 54321, GID: os.Getgid()}
	before := openProcessDescriptorCount(t)
	for attempt := 0; attempt < 8; attempt++ {
		fd, err := roots.probeStagedDirectory(
			roots.staging.existingFD, fmt.Sprintf("owner-refusal-%d", attempt),
			stableStageDirMode, foreign, "staging probe directory")
		if fd != -1 {
			_ = unix.Close(fd)
			_ = roots.close()
			t.Fatal("foreign-owner probe returned a descriptor")
		}
		if err == nil {
			_ = roots.close()
			t.Fatal("foreign-owner probe directory was accepted")
		}
		if attempt == 0 {
			t.Logf("foreign-owner probe refusal: %v", err)
			if !strings.Contains(err.Error(), "does not belong to the execution roots' owning user") {
				_ = roots.close()
				t.Fatalf("foreign-owner probe refused for another reason: %v", err)
			}
		}
	}
	after := openProcessDescriptorCount(t)
	if after > before+2 {
		_ = roots.close()
		t.Fatalf("foreign-owner probe refusals leaked descriptors: before=%d after=%d", before, after)
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestExecutionRootStagedEntriesPropagatesProbeRefusals(t *testing.T) {
	parent, roots := newQualifiedExecutionRootsForTest(t)
	owner, err := roots.owner()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	t.Run("preexisting staged file", func(t *testing.T) {
		nested := filepath.Join(parent, "nested-file")
		if err := os.Mkdir(nested, 0o750); err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		name := fmt.Sprintf("file-%04o", uint32(stableStageFileMode))
		path := filepath.Join(nested, name)
		if err := os.WriteFile(path, []byte("keep"), 0o400); err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		before, err := os.Lstat(path)
		if err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		nestedFD, err := unix.Open(nested, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		probeErr := roots.probeStagedEntries(nestedFD, owner)
		closeErr := unix.Close(nestedFD)
		if closeErr != nil {
			_ = roots.close()
			t.Fatal(closeErr)
		}
		if probeErr == nil {
			_ = roots.close()
			t.Fatal("preexisting staged probe file was accepted")
		}
		t.Logf("preexisting staged file refusal: %v", probeErr)
		if !errors.Is(probeErr, unix.EEXIST) {
			_ = roots.close()
			t.Fatalf("preexisting staged file = %v, want EEXIST refusal", probeErr)
		}
		after, err := os.Lstat(path)
		if err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		if !os.SameFile(before, after) || before.Mode() != after.Mode() || string(content) != "keep" {
			_ = roots.close()
			t.Fatalf("preexisting staged file changed: before=%v after=%v content=%q", before.Mode(), after.Mode(), content)
		}
	})
	t.Run("preexisting staged directory", func(t *testing.T) {
		nested := filepath.Join(parent, "nested-directory")
		if err := os.Mkdir(nested, 0o750); err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		name := fmt.Sprintf("directory-%04o", uint32(governedMountDirMode))
		path := filepath.Join(nested, name)
		if err := os.WriteFile(path, []byte("keep"), 0o400); err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		before, err := os.Lstat(path)
		if err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		nestedFD, err := unix.Open(nested, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		probeErr := roots.probeStagedEntries(nestedFD, owner)
		closeErr := unix.Close(nestedFD)
		if closeErr != nil {
			_ = roots.close()
			t.Fatal(closeErr)
		}
		if probeErr == nil {
			_ = roots.close()
			t.Fatal("preexisting staged probe directory was accepted")
		}
		t.Logf("preexisting staged directory refusal: %v", probeErr)
		if !errors.Is(probeErr, unix.EEXIST) {
			_ = roots.close()
			t.Fatalf("preexisting staged directory = %v, want EEXIST refusal", probeErr)
		}
		after, err := os.Lstat(path)
		if err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			_ = roots.close()
			t.Fatal(err)
		}
		if !os.SameFile(before, after) || before.Mode() != after.Mode() || string(content) != "keep" {
			_ = roots.close()
			t.Fatalf("preexisting staged directory changed: before=%v after=%v content=%q", before.Mode(), after.Mode(), content)
		}
	})
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestRetainedResultReviewNaturalDirectoryProbeRefusesStaleResultsRootBeforeCreating(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	owner, err := roots.owner()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	results := roots.results.configuredPath
	displaced := results + "-displaced"
	if err := os.Rename(results, displaced); err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	if err := os.Mkdir(results, 0o755); err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	probeErr := roots.probeNaturalResultDirectory(owner, "stale")
	if probeErr == nil {
		_ = roots.close()
		t.Fatal("stale results root passed the natural directory probe")
	}
	t.Logf("stale results root natural probe refusal: %v", probeErr)
	if !strings.Contains(probeErr.Error(), "execution results root changed") {
		_ = roots.close()
		t.Fatalf("stale results root natural probe refused for another reason: %v", probeErr)
	}
	entries, readErr := os.ReadDir(displaced)
	if readErr != nil {
		_ = roots.close()
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		_ = roots.close()
		t.Fatalf("stale results root natural probe created %v before reobserving", entries)
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestRetainedResultReviewNaturalDirectoryProbeRejectsGroupMismatch(t *testing.T) {
	parent := physicalTestTempDir(t)
	stage := filepath.Join(parent, "stage")
	results := filepath.Join(parent, "results")
	for _, path := range []string{stage, results} {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := qualifyExecutionRoots(stage, results, nil)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := roots.owner()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	wrong := actual
	wrong.GID++
	probeErr := roots.probeNaturalResultDirectory(wrong, "group-mismatch")
	if probeErr == nil {
		_ = roots.close()
		t.Fatal("natural directory probe accepted a wrong group")
	}
	t.Logf("natural directory group mismatch refusal: %v", probeErr)
	if !strings.Contains(probeErr.Error(), "natural retained result directory creation is unavailable") {
		_ = roots.close()
		t.Fatalf("natural directory group mismatch refused for another reason: %v", probeErr)
	}
	path := filepath.Join(results, ".execution-substrate-result-dir-probe-group-mismatch")
	info, statErr := os.Lstat(path)
	if statErr != nil || !info.IsDir() || info.Mode().Perm() != retainedResultRunDirMode {
		_ = roots.close()
		t.Fatalf("mismatched natural group probe was repaired or removed: info=%v err=%v", info, statErr)
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestRetainedResultReviewNaturalDirectoryProbeReportsOpenFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a mode-000 directory")
	}
	_, roots := newQualifiedExecutionRootsForTest(t)
	owner, err := roots.owner()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	results := roots.results.configuredPath
	previousMask := syscall.Umask(0o777)
	probeErr := roots.probeNaturalResultDirectory(owner, "mask-open")
	syscall.Umask(previousMask)
	probePath := filepath.Join(results, ".execution-substrate-result-dir-probe-mask-open")
	if chmodErr := os.Chmod(probePath, 0o750); chmodErr != nil {
		_ = roots.close()
		t.Fatal(chmodErr)
	}
	if probeErr == nil {
		_ = roots.close()
		t.Fatal("unopenable natural result directory passed the probe")
	}
	t.Logf("unopenable natural result directory refusal: %v", probeErr)
	if !errors.Is(probeErr, unix.EACCES) {
		_ = roots.close()
		t.Fatalf("unopenable natural result directory = %v, want EACCES refusal", probeErr)
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestRetainedResultFilesProbeRefusesPreexistingEntriesWithoutChangingThem(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	owner, err := roots.owner()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	results := roots.results.configuredPath
	for _, testCase := range []struct {
		name    string
		entry   string
		mode    os.FileMode
		content string
	}{
		{name: "bundle", entry: "bundle", mode: 0o600, content: "old bundle"},
		{name: "evidence", entry: "evidence", mode: 0o640, content: "old evidence"},
		{name: "collision", entry: "collision", mode: 0o600, content: "old collision"},
		{name: "renamed", entry: "renamed", mode: 0o600, content: "old renamed"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			directory := filepath.Join(results, "case-"+testCase.name)
			if err := os.Mkdir(directory, 0o750); err != nil {
				t.Fatal(err)
			}
			preexisting := filepath.Join(directory, testCase.entry)
			if err := os.WriteFile(preexisting, []byte(testCase.content), testCase.mode); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(preexisting)
			if err != nil {
				t.Fatal(err)
			}
			directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			probeErr := roots.probeRetainedResultFiles(directoryFD, owner)
			closeErr := unix.Close(directoryFD)
			if closeErr != nil {
				t.Fatal(closeErr)
			}
			if probeErr == nil {
				t.Fatal("preexisting result probe entry was accepted")
			}
			t.Logf("preexisting %s refusal: %v", testCase.entry, probeErr)
			if !errors.Is(probeErr, unix.EEXIST) {
				t.Fatalf("preexisting %s refusal = %v, want EEXIST", testCase.entry, probeErr)
			}
			after, err := os.Lstat(preexisting)
			if err != nil {
				t.Fatalf("preexisting %s entry was removed: %v", testCase.entry, err)
			}
			content, err := os.ReadFile(preexisting)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) || before.Mode() != after.Mode() || string(content) != testCase.content {
				t.Fatalf("preexisting %s changed: before=%v after=%v content=%q", testCase.entry, before.Mode(), after.Mode(), content)
			}
		})
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestStartupProvisioningCreatesRootsWithConfiguredMode(t *testing.T) {
	previousMask := syscall.Umask(0)
	defer syscall.Umask(previousMask)
	base := physicalTestTempDir(t)
	stagingParent := filepath.Join(base, "staging-parent")
	resultsParent := filepath.Join(base, "results-parent")
	for _, path := range []string{stagingParent, resultsParent} {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	staging := filepath.Join(stagingParent, "one", "two")
	results := filepath.Join(resultsParent, "results")
	roots, err := provisionExecutionRoots(staging, results, nil)
	if err != nil {
		t.Fatalf("provision roots: %v", err)
	}
	for _, path := range []string{stagingParent, filepath.Join(stagingParent, "one"), staging, resultsParent, results} {
		info, statErr := os.Stat(path)
		if statErr != nil {
			_ = roots.close()
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o755 {
			_ = roots.close()
			t.Fatalf("provisioned path %s mode = %04o, want 0755", path, info.Mode().Perm())
		}
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestStartupProvisioningReleasesIntermediateDescriptors(t *testing.T) {
	base := physicalTestTempDir(t)
	stagingParent := filepath.Join(base, "staging-parent")
	resultsParent := filepath.Join(base, "results-parent")
	for _, path := range []string{stagingParent, resultsParent} {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	staging := filepath.Join(stagingParent, "one", "two")
	results := filepath.Join(resultsParent, "results")
	before := openProcessDescriptorCount(t)
	roots, err := provisionExecutionRoots(staging, results, &executionRootAcquisitionLedger{})
	if err != nil {
		t.Fatalf("provision roots: %v", err)
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	after := openProcessDescriptorCount(t)
	if after > before+2 {
		t.Fatalf("provisioning leaked descriptors: before=%d after=%d", before, after)
	}
}

func TestStartupProvisioningReportsCreateRefusalAndClosesDescriptors(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root creates directories in a read-only parent")
	}
	t.Run("staging create refused", func(t *testing.T) {
		base := physicalTestTempDir(t)
		readonly := filepath.Join(base, "readonly")
		results := filepath.Join(base, "results")
		for _, path := range []string{readonly, results} {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(readonly, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Chmod(readonly, 0o755); err != nil {
				t.Errorf("restore read-only parent mode: %v", err)
			}
		})
		staging := filepath.Join(readonly, "staging")
		before := openProcessDescriptorCount(t)
		for attempt := 0; attempt < 8; attempt++ {
			roots, err := provisionExecutionRoots(staging, results, nil)
			if roots != nil {
				_ = roots.close()
				t.Fatal("refused staging creation returned roots")
			}
			if err == nil {
				t.Fatal("staging root in a read-only parent was created")
			}
			if attempt == 0 {
				t.Logf("staging create refusal: %v", err)
				if !strings.Contains(err.Error(), "create execution staging root component") {
					t.Fatalf("staging create refused for another reason: %v", err)
				}
			}
		}
		after := openProcessDescriptorCount(t)
		if after > before+2 {
			t.Fatalf("failed staging provisioning leaked descriptors: before=%d after=%d", before, after)
		}
	})
	t.Run("results create refused", func(t *testing.T) {
		base := physicalTestTempDir(t)
		stagingParent := filepath.Join(base, "staging-parent")
		readonly := filepath.Join(base, "readonly")
		for _, path := range []string{stagingParent, readonly} {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(readonly, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Chmod(readonly, 0o755); err != nil {
				t.Errorf("restore read-only parent mode: %v", err)
			}
		})
		staging := filepath.Join(stagingParent, "staging")
		results := filepath.Join(readonly, "results")
		before := openProcessDescriptorCount(t)
		for attempt := 0; attempt < 8; attempt++ {
			roots, err := provisionExecutionRoots(staging, results, nil)
			if roots != nil {
				_ = roots.close()
				t.Fatal("refused results creation returned roots")
			}
			if err == nil {
				t.Fatal("results root in a read-only parent was created")
			}
			if attempt == 0 {
				t.Logf("results create refusal: %v", err)
				if !strings.Contains(err.Error(), "create execution results root component") {
					t.Fatalf("results create refused for another reason: %v", err)
				}
			}
		}
		after := openProcessDescriptorCount(t)
		if after > before+2 {
			t.Fatalf("failed results provisioning leaked descriptors: before=%d after=%d", before, after)
		}
	})
}

func TestCreateNextExecutionRootComponentRefusesInvalidIntent(t *testing.T) {
	parent := physicalTestTempDir(t)
	missing := filepath.Join(parent, "missing-child")
	plan, err := planExecutionRoot(missing)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := plan.close(); closeErr != nil {
			t.Errorf("close missing plan: %v", closeErr)
		}
	}()
	var nilRoots *qualifiedExecutionRoots
	if err := nilRoots.createNextConfiguredRootComponent(plan); err == nil {
		t.Fatal("nil roots created a root component")
	} else {
		t.Logf("nil roots create refusal: %v", err)
	}
	if _, statErr := os.Lstat(missing); !os.IsNotExist(statErr) {
		t.Fatalf("nil roots created %s: %v", missing, statErr)
	}
	existingRoot := filepath.Join(parent, "existing")
	if err := os.Mkdir(existingRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	observedPlan, err := planExecutionRoot(existingRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := observedPlan.close(); closeErr != nil {
			t.Errorf("close observed plan: %v", closeErr)
		}
	}()
	if err := (&qualifiedExecutionRoots{}).createNextConfiguredRootComponent(observedPlan); err == nil {
		t.Fatal("observed plan created a root component")
	} else {
		t.Logf("observed plan create refusal: %v", err)
		if !strings.Contains(err.Error(), "no missing component") {
			t.Fatalf("observed plan refused for another reason: %v", err)
		}
	}
	if err := (&qualifiedExecutionRoots{}).createNextConfiguredRootComponent(nil); err == nil {
		t.Fatal("nil plan created a root component")
	} else {
		t.Logf("nil plan create refusal: %v", err)
		if !strings.Contains(err.Error(), "no missing component") {
			t.Fatalf("nil plan refused for another reason: %v", err)
		}
	}
	badPlan, err := planExecutionRoot(filepath.Join(parent, "bad-missing"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := badPlan.close(); closeErr != nil {
			t.Errorf("close bad plan: %v", closeErr)
		}
	}()
	badPlan.existingIdentity.Inode++
	err = (&qualifiedExecutionRoots{}).createNextConfiguredRootComponent(badPlan)
	if err == nil {
		t.Fatal("changed held identity created a root component")
	}
	t.Logf("changed held identity create refusal: %v", err)
	if !strings.Contains(err.Error(), "held execution-root identity changed") {
		t.Fatalf("changed held identity refused for another reason: %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(parent, "bad-missing")); !os.IsNotExist(statErr) {
		t.Fatalf("refused create left %s: %v", filepath.Join(parent, "bad-missing"), statErr)
	}
}

func TestPlanExecutionRootRefusesSymlinkAndNonDirectoryComponents(t *testing.T) {
	parent := physicalTestTempDir(t)
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink("target", link); err != nil {
		t.Fatal(err)
	}
	plan, err := planExecutionRoot(filepath.Join(link, "staging"))
	if plan != nil {
		_ = plan.close()
		t.Fatal("symlink component returned a plan")
	}
	if err == nil {
		t.Fatal("symlink component was accepted")
	}
	t.Logf("symlink component refusal: %v", err)
	if !errors.Is(err, unix.ELOOP) {
		t.Fatalf("symlink component refusal = %v, want ELOOP", err)
	}
	file := filepath.Join(parent, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err = planExecutionRoot(filepath.Join(file, "staging"))
	if plan != nil {
		_ = plan.close()
		t.Fatal("non-directory component returned a plan")
	}
	if err == nil {
		t.Fatal("non-directory component was accepted")
	}
	t.Logf("non-directory component refusal: %v", err)
	if !errors.Is(err, unix.ENOTDIR) {
		t.Fatalf("non-directory component refusal = %v, want ENOTDIR", err)
	}
}

func TestRetainedResultFilesProbeRefusesStaleResultsRootBeforeCreating(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	owner, err := roots.owner()
	if err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	results := roots.results.configuredPath
	displaced := results + "-displaced"
	if err := os.Rename(results, displaced); err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	if err := os.Mkdir(results, 0o755); err != nil {
		_ = roots.close()
		t.Fatal(err)
	}
	probeErr := roots.probeRetainedResultFiles(roots.results.existingFD, owner)
	if probeErr == nil {
		_ = roots.close()
		t.Fatal("stale results root passed the retained result files probe")
	}
	t.Logf("stale results root retained probe refusal: %v", probeErr)
	if !strings.Contains(probeErr.Error(), "execution results root changed") {
		_ = roots.close()
		t.Fatalf("stale results root retained probe refused for another reason: %v", probeErr)
	}
	entries, readErr := os.ReadDir(displaced)
	if readErr != nil {
		_ = roots.close()
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		_ = roots.close()
		t.Fatalf("stale results root retained probe created %v before reobserving", entries)
	}
	newEntries, readErr := os.ReadDir(results)
	if readErr != nil {
		_ = roots.close()
		t.Fatal(readErr)
	}
	if len(newEntries) != 0 {
		_ = roots.close()
		t.Fatalf("stale results root retained probe created %v in the replacement root", newEntries)
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestQualifiedExecutionRootsReportVisibleAncestryRefusal(t *testing.T) {
	base := physicalTestTempDir(t)
	root := filepath.Join(base, "root")
	child := filepath.Join(root, "child")
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}
	testCases := []struct {
		name    string
		staging string
		results string
		want    string
	}{
		{
			name: "equal roots", staging: root, results: root,
			want: "execution staging root aliases or contains execution results root",
		},
		{
			name: "staging ancestor", staging: root, results: child,
			want: "execution staging root aliases or contains execution results root",
		},
		{
			name: "results ancestor", staging: child, results: root,
			want: "execution results root aliases or contains execution staging root",
		},
		{
			name: "missing results inside staging", staging: root, results: filepath.Join(root, "missing", "results"),
			want: "execution staging root aliases or contains execution results root",
		},
		{
			name: "dual missing one parent", staging: filepath.Join(base, "Area"), results: filepath.Join(base, "area"),
			want: "dual-missing execution roots share one unobserved lookup context",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			roots, err := qualifyExecutionRoots(testCase.staging, testCase.results, nil)
			if roots != nil {
				_ = roots.close()
			}
			if err == nil {
				t.Fatal("conflicting visible roots were accepted")
			}
			t.Logf("%s refusal: %v", testCase.name, err)
			if !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("%s refusal = %v, want message %q", testCase.name, err, testCase.want)
			}
		})
	}
}

func TestQualifiedExecutionRootsCloseLeavesClosedCustodyUntouched(t *testing.T) {
	root := physicalTestTempDir(t)
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	roots := &qualifiedExecutionRoots{
		closed:  true,
		staging: &executionRootPlan{existingFD: fd, parentFD: -1},
		results: &executionRootPlan{existingFD: -1, parentFD: -1},
	}
	if err := roots.close(); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("closed qualified roots close: %v", err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		t.Fatalf("close on closed custody closed its descriptor: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatal(err)
	}
}

func TestQualifiedExecutionRootsReobserveReportsPlatformObservationFailure(t *testing.T) {
	resultsRoot := filepath.Join(physicalTestTempDir(t), "results")
	if err := os.Mkdir(resultsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	resultsPlan, err := planExecutionRoot(resultsRoot)
	if err != nil {
		t.Fatal(err)
	}
	resultsPlan.componentIdentities = nil
	resultsPlan.platform = executionRootPlatformObservation{
		presentation: "/results-synthetic",
		filesystemID: "3:4",
		mountedOn:    "/other-mount",
		sourceDevice: "2:2",
		sourcePath:   "/results-source",
	}
	rootFD, err := unix.Open(string(os.PathSeparator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = resultsPlan.close()
		t.Fatal(err)
	}
	parentFD, err := unix.Open(string(os.PathSeparator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(rootFD)
		_ = resultsPlan.close()
		t.Fatal(err)
	}
	var rootStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil {
		_ = unix.Close(rootFD)
		_ = unix.Close(parentFD)
		_ = resultsPlan.close()
		t.Fatal(err)
	}
	rootIdentity := custodyIdentityFromStat(rootStat)
	stagingPlan := &executionRootPlan{
		existingFD:       rootFD,
		existingIdentity: rootIdentity,
		parentFD:         parentFD,
		parentIdentity:   rootIdentity,
		leafName:         ".",
		platform: executionRootPlatformObservation{
			presentation: "/",
			filesystemID: "1:2",
			mountedOn:    "/",
			sourceDevice: "1:1",
			sourcePath:   "/staging-source",
		},
	}
	roots := &qualifiedExecutionRoots{staging: stagingPlan, results: resultsPlan}
	err = roots.reobserve()
	if err == nil {
		_ = roots.close()
		t.Fatal("reobserve accepted a platform observation failure")
	}
	t.Logf("platform observation failure refusal: %v", err)
	if !strings.Contains(err.Error(), "could not be proven physically separate") {
		_ = roots.close()
		t.Fatalf("platform observation failure refused for another reason: %v", err)
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

func TestQualifiedExecutionRootsReobserveReportsPlatformClassificationFailure(t *testing.T) {
	root := physicalTestTempDir(t)
	stagingPlan, err := planExecutionRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	resultsPlan, err := planExecutionRoot(root)
	if err != nil {
		_ = stagingPlan.close()
		t.Fatal(err)
	}
	stagingPlan.componentIdentities = nil
	resultsPlan.componentIdentities = nil
	roots := &qualifiedExecutionRoots{staging: stagingPlan, results: resultsPlan}
	err = roots.reobserve()
	if err == nil {
		_ = roots.close()
		t.Fatal("reobserve accepted a platform classification failure")
	}
	t.Logf("platform classification failure refusal: %v", err)
	if !strings.Contains(err.Error(), "equal or ancestor-related physical coordinates") {
		_ = roots.close()
		t.Fatalf("platform classification failure refused for another reason: %v", err)
	}
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

type scriptedRandomReader struct {
	data []byte
}

func (reader *scriptedRandomReader) Read(p []byte) (int, error) {
	return copy(p, reader.data), nil
}

func executionRootSequenceToken(attempt int) []byte {
	token := make([]byte, 16)
	value := uint64(attempt) + 1
	for index := range token {
		token[index] = byte(value>>(8*(index%8))) ^ byte(index)
	}
	return token
}

// racingForRefusal reports whether a folder-swap test tries again. A swap meets
// the probe between two of its steps only by luck, on a busy machine sometimes
// once in a quarter of a minute. A test ends when it has met the refusal three
// times, or at least once within a minute. One that never met it has checked
// nothing: it gives up after three minutes and fails.
func racingForRefusal(met int, start time.Time) bool {
	if met == 0 {
		return time.Since(start) < 3*time.Minute
	}
	return met < 3 && time.Since(start) < time.Minute
}

func changedRootProbeRefusal(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, "execution staging root changed") ||
		strings.Contains(message, "execution roots could not be proven physically separate")
}

func TestExecutionRootProbeRefusesSymlinkSwappedBeforeOpen(t *testing.T) {
	testCases := []struct {
		name   string
		action string
		want   string
	}{
		{
			name: "replaced by directory", action: "directory",
			want: "no-follow open unexpectedly traversed a staging probe symlink",
		},
		{
			name: "removed", action: "remove",
			want: "no-follow open did not prove staging symlink refusal",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, roots := newQualifiedExecutionRootsForTest(t)
			defer func() {
				if err := roots.close(); err != nil {
					t.Errorf("close execution roots: %v", err)
				}
			}()
			owner, err := roots.owner()
			if err != nil {
				t.Fatal(err)
			}
			previous := cryptorand.Reader
			reader := &scriptedRandomReader{}
			cryptorand.Reader = reader
			defer func() { cryptorand.Reader = previous }()
			staging := roots.staging.configuredPath
			results := roots.results.configuredPath
			start := time.Now()
			met := 0
			for attempt := 0; racingForRefusal(met, start); attempt++ {
				tokenBytes := executionRootSequenceToken(attempt)
				reader.data = tokenBytes
				token := fmt.Sprintf("%x", tokenBytes)
				probeName := ".execution-substrate-staging-probe-" + token
				probeDir := filepath.Join(staging, probeName)
				linkPath := filepath.Join(staging, probeName+"-symlink")
				resultDir := filepath.Join(results, ".execution-substrate-result-dir-probe-"+token)
				stop := make(chan struct{})
				acted := make(chan bool, 1)
				go func() {
					for {
						select {
						case <-stop:
							acted <- false
							return
						default:
						}
						if _, err := os.Lstat(linkPath); err != nil {
							continue
						}
						var actionErr error
						switch testCase.action {
						case "directory":
							actionErr = os.Remove(linkPath)
							if actionErr == nil {
								actionErr = os.Mkdir(linkPath, 0o750)
							}
						case "remove":
							actionErr = os.Remove(linkPath)
						}
						acted <- actionErr == nil
						return
					}
				}()
				probeErr := roots.probeCapabilities(owner)
				close(stop)
				didAct := <-acted
				if probeErr != nil {
					if didAct {
						t.Logf("%s refusal: %v", testCase.name, probeErr)
						if strings.Contains(probeErr.Error(), testCase.want) {
							met++
						} else if testCase.action == "directory" &&
							strings.Contains(probeErr.Error(), "no-follow open did not prove staging symlink refusal") {
							// The remove/mkdir gap let open observe the name absent; retry.
						} else {
							t.Fatalf("%s refused for another reason: %v", testCase.name, probeErr)
						}
					}
				} else if _, statErr := os.Lstat(resultDir); os.IsNotExist(statErr) {
					t.Fatalf("%s probe accepted without its natural probe after symlink swap", testCase.name)
				}
				for _, path := range []string{probeDir, linkPath, resultDir} {
					if err := os.RemoveAll(path); err != nil {
						t.Fatalf("remove symlink swap fixture %s: %v", path, err)
					}
				}
			}
			if met == 0 {
				t.Fatalf("%s symlink swap never met the refusal in %v", testCase.name, time.Since(start).Round(time.Second))
			}
		})
	}
}

func TestRetainedResultFilesProbeReportsIdentityChangeAfterRename(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	defer func() {
		if err := roots.close(); err != nil {
			t.Errorf("close execution roots: %v", err)
		}
	}()
	owner, err := roots.owner()
	if err != nil {
		t.Fatal(err)
	}
	results := roots.results.configuredPath
	start := time.Now()
	met := 0
	for attempt := 0; racingForRefusal(met, start); attempt++ {
		directory := filepath.Join(results, fmt.Sprintf("identity-change-%d", attempt))
		if err := os.Mkdir(directory, 0o750); err != nil {
			t.Fatal(err)
		}
		directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		changed := make(chan bool, 1)
		go func() {
			bundlePath := filepath.Join(directory, "bundle")
			evidencePath := filepath.Join(directory, "evidence")
			for {
				select {
				case <-stop:
					changed <- false
					return
				default:
				}
				if _, err := os.Lstat(evidencePath); err != nil {
					continue
				}
				changed <- os.Chmod(bundlePath, 0o644) == nil
				return
			}
		}()
		probeErr := roots.probeRetainedResultFiles(directoryFD, owner)
		close(stop)
		didChange := <-changed
		if err := unix.Close(directoryFD); err != nil {
			t.Fatal(err)
		}
		// A change that the probe accepted may have come after its final check, so
		// it isn't judged. Without that check no change is ever refused.
		if didChange && probeErr != nil {
			t.Logf("changed result file refusal: %v", probeErr)
			if !strings.Contains(probeErr.Error(), "no-replace rename did not keep the result probe file") {
				t.Fatalf("changed result file refused for another reason: %v", probeErr)
			}
			met++
		}
		if err := os.RemoveAll(directory); err != nil {
			t.Fatal(err)
		}
	}
	if met == 0 {
		t.Fatalf("result file identity change race never met the refusal in %v", time.Since(start).Round(time.Second))
	}
}

func TestRetainedResultFilesProbeReportsMissingBundleBeforeFirstRename(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	defer func() {
		if err := roots.close(); err != nil {
			t.Errorf("close execution roots: %v", err)
		}
	}()
	owner, err := roots.owner()
	if err != nil {
		t.Fatal(err)
	}
	results := roots.results.configuredPath
	start := time.Now()
	met := 0
	for attempt := 0; racingForRefusal(met, start); attempt++ {
		directory := filepath.Join(results, fmt.Sprintf("missing-bundle-%d", attempt))
		if err := os.Mkdir(directory, 0o750); err != nil {
			t.Fatal(err)
		}
		directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		early := make(chan bool, 1)
		go func() {
			bundlePath := filepath.Join(directory, "bundle")
			bundleAway := filepath.Join(directory, "bundle-away")
			evidencePath := filepath.Join(directory, "evidence")
			collisionPath := filepath.Join(directory, "collision")
			for {
				select {
				case <-stop:
					early <- false
					return
				default:
				}
				if _, err := os.Lstat(evidencePath); err != nil {
					continue
				}
				if err := os.Rename(bundlePath, bundleAway); err != nil {
					early <- false
					return
				}
				_, statErr := os.Lstat(collisionPath)
				early <- os.IsNotExist(statErr)
				return
			}
		}()
		probeErr := roots.probeRetainedResultFiles(directoryFD, owner)
		close(stop)
		didEarly := <-early
		if err := unix.Close(directoryFD); err != nil {
			t.Fatal(err)
		}
		if didEarly {
			if probeErr == nil {
				t.Fatal("probe accepted after the bundle disappeared before the first rename")
			}
			t.Logf("missing bundle refusal: %v", probeErr)
			if !strings.Contains(probeErr.Error(), "no-replace rename onto an existing result name did not report it as existing") {
				t.Fatalf("missing bundle refused for another reason: %v", probeErr)
			}
			met++
		}
		if err := os.RemoveAll(directory); err != nil {
			t.Fatal(err)
		}
	}
	if met == 0 {
		t.Fatalf("missing bundle race never met the refusal in %v", time.Since(start).Round(time.Second))
	}
}

func TestRetainedResultFilesProbeReportsUnexpectedReplacement(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	defer func() {
		if err := roots.close(); err != nil {
			t.Errorf("close execution roots: %v", err)
		}
	}()
	owner, err := roots.owner()
	if err != nil {
		t.Fatal(err)
	}
	results := roots.results.configuredPath
	start := time.Now()
	met := 0
	for attempt := 0; racingForRefusal(met, start); attempt++ {
		directory := filepath.Join(results, fmt.Sprintf("replaced-collision-%d", attempt))
		if err := os.Mkdir(directory, 0o750); err != nil {
			t.Fatal(err)
		}
		directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		removed := make(chan bool, 1)
		go func() {
			collisionPath := filepath.Join(directory, "collision")
			for {
				select {
				case <-stop:
					removed <- false
					return
				default:
				}
				if _, err := os.Lstat(collisionPath); err != nil {
					continue
				}
				removed <- os.Remove(collisionPath) == nil
				return
			}
		}()
		probeErr := roots.probeRetainedResultFiles(directoryFD, owner)
		close(stop)
		<-removed
		if err := unix.Close(directoryFD); err != nil {
			t.Fatal(err)
		}
		if probeErr == nil {
			if _, statErr := os.Lstat(filepath.Join(directory, "renamed")); statErr != nil {
				t.Fatalf("probe accepted without renamed result probe file: %v", statErr)
			}
		} else {
			t.Logf("unexpected replacement refusal: %v", probeErr)
			if !strings.Contains(probeErr.Error(), "no-replace rename unexpectedly replaced a result probe destination") {
				t.Fatalf("unexpected replacement refused for another reason: %v", probeErr)
			}
			met++
		}
		if err := os.RemoveAll(directory); err != nil {
			t.Fatal(err)
		}
	}
	if met == 0 {
		t.Fatalf("unexpected replacement race never met the refusal in %v", time.Since(start).Round(time.Second))
	}
}

func TestRetainedResultFilesProbeReportsSwappedResultFile(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	defer func() {
		if err := roots.close(); err != nil {
			t.Errorf("close execution roots: %v", err)
		}
	}()
	owner, err := roots.owner()
	if err != nil {
		t.Fatal(err)
	}
	results := roots.results.configuredPath
	start := time.Now()
	met := 0
	for attempt := 0; racingForRefusal(met, start); attempt++ {
		directory := filepath.Join(results, fmt.Sprintf("swapped-result-%d", attempt))
		if err := os.Mkdir(directory, 0o750); err != nil {
			t.Fatal(err)
		}
		decoyPath := filepath.Join(directory, "decoy")
		if err := os.WriteFile(decoyPath, []byte("decoy"), 0o644); err != nil {
			t.Fatal(err)
		}
		directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		swapped := make(chan bool, 1)
		go func() {
			renamedPath := filepath.Join(directory, "renamed")
			for {
				select {
				case <-stop:
					swapped <- false
					return
				default:
				}
				if _, err := os.Lstat(renamedPath); err != nil {
					continue
				}
				swapped <- os.Rename(decoyPath, renamedPath) == nil
				return
			}
		}()
		probeErr := roots.probeRetainedResultFiles(directoryFD, owner)
		close(stop)
		<-swapped
		if err := unix.Close(directoryFD); err != nil {
			t.Fatal(err)
		}
		if probeErr != nil {
			t.Logf("swapped result file refusal: %v", probeErr)
			if strings.Contains(probeErr.Error(), "retained result file mode 0600 is unavailable") {
				t.Fatalf("swapped result file reached the final identity check: %v", probeErr)
			}
			if strings.HasSuffix(probeErr.Error(), "no-replace rename did not move the result probe file") {
				met++
			} else if !strings.Contains(probeErr.Error(), "no-replace rename did not keep the result probe file: retained result file has an invalid identity") {
				t.Fatalf("swapped result file refused for another reason: %v", probeErr)
			}
		}
		if err := os.RemoveAll(directory); err != nil {
			t.Fatal(err)
		}
	}
	if met == 0 {
		t.Fatalf("result file swap race never met the refusal in %v", time.Since(start).Round(time.Second))
	}
}

func TestExecutionRootProbeRechecksChangedRootBeforeLink(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	defer func() {
		if err := roots.close(); err != nil {
			t.Errorf("close execution roots: %v", err)
		}
	}()
	owner, err := roots.owner()
	if err != nil {
		t.Fatal(err)
	}
	staging := roots.staging.configuredPath
	decoy := staging + "-swap-decoy"
	away := staging + "-swap-away"
	if err := os.Mkdir(decoy, 0o750); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, path := range []string{decoy, away} {
			if err := os.RemoveAll(path); err != nil {
				t.Errorf("remove swap fixture %s: %v", path, err)
			}
		}
	}()
	previous := cryptorand.Reader
	reader := &scriptedRandomReader{}
	cryptorand.Reader = reader
	defer func() { cryptorand.Reader = previous }()
	fileModes := stagedFileModes()
	firstFileName := fmt.Sprintf("file-%04o", uint32(fileModes[0]))
	lastFileName := fmt.Sprintf("file-%04o", uint32(fileModes[len(fileModes)-1]))
	start := time.Now()
	met := 0
	for attempt := 0; racingForRefusal(met, start); attempt++ {
		tokenBytes := executionRootSequenceToken(attempt)
		reader.data = tokenBytes
		token := fmt.Sprintf("%x", tokenBytes)
		probeName := ".execution-substrate-staging-probe-" + token
		probeDir := filepath.Join(staging, probeName)
		nestedDir := filepath.Join(probeDir, nestedStagingProbeName)
		triggerPath := filepath.Join(nestedDir, firstFileName)
		lastPathAway := filepath.Join(away, probeName, nestedStagingProbeName, lastFileName)
		stop := make(chan struct{})
		type swapResult struct {
			swapped bool
			early   bool
		}
		result := make(chan swapResult, 1)
		go func() {
			for {
				select {
				case <-stop:
					result <- swapResult{}
					return
				default:
				}
				if _, err := os.Lstat(triggerPath); err != nil {
					continue
				}
				if err := os.Rename(staging, away); err != nil {
					result <- swapResult{}
					return
				}
				if err := os.Rename(decoy, staging); err != nil {
					_ = os.Rename(away, staging)
					result <- swapResult{}
					return
				}
				_, statErr := os.Lstat(lastPathAway)
				result <- swapResult{swapped: true, early: os.IsNotExist(statErr)}
				return
			}
		}()
		probeErr := roots.probeCapabilities(owner)
		close(stop)
		swapped := <-result
		violation := ""
		if swapped.swapped && swapped.early {
			linkPathAway := filepath.Join(away, probeName+"-symlink")
			_, linkErr := os.Lstat(linkPathAway)
			if probeErr == nil {
				violation = "probe accepted after the staging root changed before linking"
			} else if linkErr == nil {
				violation = fmt.Sprintf("probe created the staging symlink after a changed-root check: %v", probeErr)
			} else {
				t.Logf("changed root before link refusal: %v", probeErr)
				if !changedRootProbeRefusal(probeErr) {
					violation = fmt.Sprintf("changed root before link refused for another reason: %v", probeErr)
				}
			}
		}
		if swapped.swapped {
			if err := os.Rename(staging, decoy); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(away, staging); err != nil {
				t.Fatal(err)
			}
		} else if probeErr != nil {
			t.Fatalf("probe failed without a root swap: %v", probeErr)
		}
		resultDir := filepath.Join(roots.results.configuredPath, ".execution-substrate-result-dir-probe-"+token)
		for _, path := range []string{probeDir, filepath.Join(staging, probeName+"-symlink"), resultDir} {
			if err := os.RemoveAll(path); err != nil {
				t.Fatalf("remove changed-root fixture %s: %v", path, err)
			}
		}
		if violation != "" {
			t.Fatal(violation)
		}
		if swapped.swapped && swapped.early && changedRootProbeRefusal(probeErr) {
			met++
		}
	}
	if met == 0 {
		t.Fatalf("changed root before link race never met the refusal in %v", time.Since(start).Round(time.Second))
	}
}

func supplementalTestGroup(t *testing.T) int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range groups {
		if group != os.Getegid() && group != os.Getgid() {
			return group
		}
	}
	t.Skip("this process has no supplementary group other than its effective GID")
	return -1
}

func TestExecutionRootProbeRechecksChangedRootBeforeStagedFiles(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	defer func() {
		if err := roots.close(); err != nil {
			t.Errorf("close execution roots: %v", err)
		}
	}()
	group := supplementalTestGroup(t)
	owner := executionPlatformStateOwner{UID: os.Geteuid(), GID: group}
	staging := roots.staging.configuredPath
	decoy := staging + "-swap-decoy"
	away := staging + "-swap-away"
	if err := os.Mkdir(decoy, 0o750); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, path := range []string{decoy, away} {
			if err := os.RemoveAll(path); err != nil {
				t.Errorf("remove swap fixture %s: %v", path, err)
			}
		}
	}()
	oldUmask := syscall.Umask(0o077)
	defer syscall.Umask(oldUmask)
	directoryName := fmt.Sprintf("directory-%04o", uint32(governedMountDirMode))
	start := time.Now()
	met := 0
	for attempt := 0; racingForRefusal(met, start); attempt++ {
		nestedName := fmt.Sprintf("nested-%d", attempt)
		nestedDir := filepath.Join(staging, nestedName)
		if err := os.Mkdir(nestedDir, 0o750); err != nil {
			t.Fatal(err)
		}
		nestedFD, err := unix.Open(nestedDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		triggerPath := filepath.Join(nestedDir, directoryName)
		stop := make(chan struct{})
		ready := make(chan struct{})
		type stagedSwapResult struct {
			swapped bool
		}
		swapped := make(chan stagedSwapResult, 1)
		go func() {
			first := true
			for {
				select {
				case <-stop:
					swapped <- stagedSwapResult{}
					return
				default:
				}
				var stat unix.Stat_t
				err := unix.Lstat(triggerPath, &stat)
				if first {
					first = false
					close(ready)
				}
				if err != nil || int(stat.Gid) != owner.GID {
					continue
				}
				if err := os.Rename(staging, away); err != nil {
					swapped <- stagedSwapResult{}
					return
				}
				if err := os.Rename(decoy, staging); err != nil {
					_ = os.Rename(away, staging)
					swapped <- stagedSwapResult{}
					return
				}
				swapped <- stagedSwapResult{swapped: true}
				return
			}
		}()
		<-ready
		probeErr := roots.probeStagedEntries(nestedFD, owner)
		close(stop)
		swap := <-swapped
		if err := unix.Close(nestedFD); err != nil {
			t.Fatal(err)
		}
		violation := ""
		if swap.swapped {
			var childStat unix.Stat_t
			childPath := filepath.Join(away, nestedName, directoryName)
			childErr := unix.Lstat(childPath, &childStat)
			if childErr != nil {
				violation = fmt.Sprintf("stat changed-root staged probe directory: %v", childErr)
			} else if probeErr != nil && !changedRootProbeRefusal(probeErr) {
				violation = fmt.Sprintf("changed root before staged files refused for another reason: %v", probeErr)
			} else if probeErr != nil && os.FileMode(childStat.Mode).Perm() == governedMountDirMode {
				t.Logf("changed root before staged files refusal: %v", probeErr)
				met++
			}
		}
		if swap.swapped {
			if err := os.Rename(staging, decoy); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(away, staging); err != nil {
				t.Fatal(err)
			}
		} else if probeErr != nil {
			violation = fmt.Sprintf("probe failed without a root swap: %v", probeErr)
		}
		if err := os.RemoveAll(nestedDir); err != nil {
			t.Fatal(err)
		}
		if swap.swapped {
			if err := os.RemoveAll(filepath.Join(away, nestedName)); err != nil {
				t.Fatal(err)
			}
		}
		if violation != "" {
			t.Fatal(violation)
		}
	}
	if met == 0 {
		t.Fatalf("changed root before staged files race never met the refusal in %v", time.Since(start).Round(time.Second))
	}
}

func TestStagedDirectoryProbeReportsChangedRootAfterOwnership(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	defer func() {
		if err := roots.close(); err != nil {
			t.Errorf("close execution roots: %v", err)
		}
	}()
	group := supplementalTestGroup(t)
	owner := executionPlatformStateOwner{UID: os.Geteuid(), GID: group}
	staging := roots.staging.configuredPath
	decoy := staging + "-swap-decoy"
	hidden := staging + "-swap-hidden"
	if err := os.Mkdir(decoy, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(hidden, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hidden, 0o300); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(hidden, 0o700); err != nil {
			t.Errorf("restore hidden fixture mode: %v", err)
		}
		for _, path := range []string{decoy, hidden} {
			if err := os.RemoveAll(path); err != nil {
				t.Errorf("remove swap fixture %s: %v", path, err)
			}
		}
	}()
	oldUmask := syscall.Umask(0o077)
	defer syscall.Umask(oldUmask)
	start := time.Now()
	met := 0
	for attempt := 0; racingForRefusal(met, start); attempt++ {
		nestedName := fmt.Sprintf("staged-nested-%d", attempt)
		nestedDir := filepath.Join(staging, nestedName)
		if err := os.Mkdir(nestedDir, 0o750); err != nil {
			t.Fatal(err)
		}
		nestedFD, err := unix.Open(nestedDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		childName := "probe"
		childPath := filepath.Join(nestedDir, childName)
		childPathAway := filepath.Join(hidden, "away", nestedName, childName)
		stop := make(chan struct{})
		ready := make(chan struct{})
		type ownerSwapResult struct {
			swapped bool
		}
		swapped := make(chan ownerSwapResult, 1)
		go func() {
			first := true
			for {
				select {
				case <-stop:
					swapped <- ownerSwapResult{}
					return
				default:
				}
				var stat unix.Stat_t
				err := unix.Lstat(childPath, &stat)
				if first {
					first = false
					close(ready)
				}
				if err != nil || int(stat.Gid) != owner.GID {
					continue
				}
				if err := os.Rename(staging, filepath.Join(hidden, "away")); err != nil {
					swapped <- ownerSwapResult{}
					return
				}
				if err := os.Rename(decoy, staging); err != nil {
					_ = os.Rename(filepath.Join(hidden, "away"), staging)
					swapped <- ownerSwapResult{}
					return
				}
				swapped <- ownerSwapResult{swapped: true}
				return
			}
		}()
		<-ready
		probeFD, probeErr := roots.probeStagedDirectory(nestedFD, childName, stableStageDirMode, owner, "staged changed-root probe")
		close(stop)
		swap := <-swapped
		if probeFD >= 0 {
			if err := unix.Close(probeFD); err != nil {
				t.Fatal(err)
			}
		}
		if err := unix.Close(nestedFD); err != nil {
			t.Fatal(err)
		}
		violation := ""
		if swap.swapped {
			var childStat unix.Stat_t
			childErr := unix.Lstat(childPathAway, &childStat)
			if childErr != nil {
				violation = fmt.Sprintf("stat changed-root child directory: %v", childErr)
			} else if probeErr == nil {
				// A swap after the post-ownership recheck is not judged.
			} else if !changedRootProbeRefusal(probeErr) {
				violation = fmt.Sprintf("changed root after ownership refused for another reason: %v", probeErr)
			} else if os.FileMode(childStat.Mode).Perm() != stableStageDirMode {
				t.Logf("changed root after ownership refusal: %v", probeErr)
				met++
			} else {
				violation = fmt.Sprintf("changed root after ownership refused after the recheck: %v", probeErr)
			}
			if err := os.Chmod(hidden, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(staging, decoy); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(hidden, "away"), staging); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(hidden, 0o300); err != nil {
				t.Fatal(err)
			}
		} else if probeErr != nil {
			violation = fmt.Sprintf("probe failed without a root swap: %v", probeErr)
		}
		if err := os.RemoveAll(nestedDir); err != nil {
			t.Fatal(err)
		}
		if violation != "" {
			t.Fatal(violation)
		}
	}
	if met == 0 {
		t.Fatalf("changed root after ownership race never met the refusal in %v", time.Since(start).Round(time.Second))
	}
}

func TestStagedDirectoryProbeReportsChangedRootAfterOwnerCheck(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	defer func() {
		if err := roots.close(); err != nil {
			t.Errorf("close execution roots: %v", err)
		}
	}()
	group := supplementalTestGroup(t)
	owner := executionPlatformStateOwner{UID: os.Geteuid(), GID: group}
	staging := roots.staging.configuredPath
	decoy := staging + "-swap-decoy"
	hidden := staging + "-swap-hidden"
	if err := os.Mkdir(decoy, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(hidden, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hidden, 0o300); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(hidden, 0o700); err != nil {
			t.Errorf("restore hidden fixture mode: %v", err)
		}
		for _, path := range []string{decoy, hidden} {
			if err := os.RemoveAll(path); err != nil {
				t.Errorf("remove swap fixture %s: %v", path, err)
			}
		}
	}()
	oldUmask := syscall.Umask(0o077)
	defer syscall.Umask(oldUmask)
	start := time.Now()
	met := 0
	for attempt := 0; racingForRefusal(met, start); attempt++ {
		nestedName := fmt.Sprintf("owner-nested-%d", attempt)
		nestedDir := filepath.Join(staging, nestedName)
		if err := os.Mkdir(nestedDir, 0o750); err != nil {
			t.Fatal(err)
		}
		nestedFD, err := unix.Open(nestedDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		childName := "probe"
		childPath := filepath.Join(nestedDir, childName)
		childPathAway := filepath.Join(hidden, "away", nestedName, childName)
		stop := make(chan struct{})
		ready := make(chan struct{})
		type ownerCheckSwapResult struct {
			swapped bool
		}
		swapped := make(chan ownerCheckSwapResult, 1)
		go func() {
			first := true
			for {
				select {
				case <-stop:
					swapped <- ownerCheckSwapResult{}
					return
				default:
				}
				_, err := os.Lstat(childPath)
				if first {
					first = false
					close(ready)
				}
				if err != nil {
					continue
				}
				if err := os.Rename(staging, filepath.Join(hidden, "away")); err != nil {
					swapped <- ownerCheckSwapResult{}
					return
				}
				if err := os.Rename(decoy, staging); err != nil {
					_ = os.Rename(filepath.Join(hidden, "away"), staging)
					swapped <- ownerCheckSwapResult{}
					return
				}
				swapped <- ownerCheckSwapResult{swapped: true}
				return
			}
		}()
		<-ready
		probeFD, probeErr := roots.probeStagedDirectory(nestedFD, childName, stableStageDirMode, owner, "staged owner-check probe")
		close(stop)
		swap := <-swapped
		if probeFD >= 0 {
			if err := unix.Close(probeFD); err != nil {
				t.Fatal(err)
			}
		}
		if err := unix.Close(nestedFD); err != nil {
			t.Fatal(err)
		}
		violation := ""
		if swap.swapped {
			var childStat unix.Stat_t
			statErr := unix.Lstat(childPathAway, &childStat)
			if statErr != nil {
				violation = fmt.Sprintf("stat changed-root child directory: %v", statErr)
			} else if probeErr == nil {
				// A swap after the owner-check recheck is not judged.
			} else if !changedRootProbeRefusal(probeErr) {
				violation = fmt.Sprintf("changed root after owner check refused for another reason: %v", probeErr)
			} else if int(childStat.Gid) != owner.GID {
				// The probe refused before changing ownership: at the owner-check recheck.
				t.Logf("changed root after owner check refusal: %v", probeErr)
				met++
			}
			if err := os.Chmod(hidden, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(staging, decoy); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(hidden, "away"), staging); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(hidden, 0o300); err != nil {
				t.Fatal(err)
			}
		} else if probeErr != nil {
			violation = fmt.Sprintf("probe failed without a root swap: %v", probeErr)
		}
		if err := os.RemoveAll(nestedDir); err != nil {
			t.Fatal(err)
		}
		if violation != "" {
			t.Fatal(violation)
		}
	}
	if met == 0 {
		t.Fatalf("changed root after owner check race never met the refusal in %v", time.Since(start).Round(time.Second))
	}
}
