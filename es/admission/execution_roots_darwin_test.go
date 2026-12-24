//go:build darwin

package admission

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinExecutionRootPresentationUsesFGETPATHAndFstatfsIdentity(t *testing.T) {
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
	defer roots.close()
	presentation, err := darwinDescriptorPath(roots.staging.existingFD)
	if err != nil {
		t.Fatal(err)
	}
	var filesystem unix.Statfs_t
	if err := unix.Fstatfs(roots.staging.existingFD, &filesystem); err != nil {
		t.Fatal(err)
	}
	wantFilesystemID := darwinFilesystemID(filesystem.Fsid)
	wantMountedOn := darwinCString(filesystem.Mntonname[:])
	if roots.staging.platform.presentation != presentation ||
		roots.staging.platform.filesystemID != wantFilesystemID ||
		roots.staging.platform.mountedOn != wantMountedOn {
		t.Fatalf("Darwin observation did not bind F_GETPATH and fstatfs identity: %+v, want presentation %q filesystem %q mount %q",
			roots.staging.platform, presentation, wantFilesystemID, wantMountedOn)
	}
}

func TestDarwinExecutionRootsAcceptSamePresentationSiblings(t *testing.T) {
	left := &executionRootPlan{platform: executionRootPlatformObservation{presentation: "/volume/staging", filesystemID: "1:2", mountedOn: "/volume"}}
	right := &executionRootPlan{platform: executionRootPlatformObservation{presentation: "/volume/results", filesystemID: "1:2", mountedOn: "/volume"}}
	if err := classifyExecutionRootPlatformObservations(left, right); err != nil {
		t.Fatalf("same-presentation siblings rejected: %v", err)
	}
}

func TestDarwinExecutionRootsRejectSameFSIDDifferentPresentations(t *testing.T) {
	left := &executionRootPlan{platform: executionRootPlatformObservation{presentation: "/left/staging", filesystemID: "1:2", mountedOn: "/left"}}
	right := &executionRootPlan{platform: executionRootPlatformObservation{presentation: "/right/results", filesystemID: "1:2", mountedOn: "/right"}}
	if err := classifyExecutionRootPlatformObservations(left, right); err == nil {
		t.Fatal("same-FSID distinct presentations were accepted")
	}
}

func TestDarwinExecutionRootsRejectDescriptorAncestryAndCaseAlias(t *testing.T) {
	testCases := []struct {
		name  string
		left  string
		right string
	}{
		{name: "forward canonical ancestry", left: "/volume/Area", right: "/volume/Area/results"},
		{name: "reverse canonical ancestry", left: "/volume/area/staging", right: "/volume/area"},
		{name: "canonical equality from case alias", left: "/volume/Area", right: "/volume/Area"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			left := &executionRootPlan{platform: executionRootPlatformObservation{presentation: testCase.left, filesystemID: "1:2", mountedOn: "/volume"}}
			right := &executionRootPlan{platform: executionRootPlatformObservation{presentation: testCase.right, filesystemID: "1:2", mountedOn: "/volume"}}
			if err := classifyExecutionRootPlatformObservations(left, right); err == nil {
				t.Fatal("canonical descriptor ancestry was accepted")
			}
		})
	}
}

func TestDarwinExecutionRootsRejectCanonicallyDescendantMountpoint(t *testing.T) {
	records := []darwinMountRecord{
		{filesystemID: "1:2", mountedOn: "/volume"},
		{filesystemID: "3:4", mountedOn: "/volume/Area/child"},
	}
	if !darwinHasDescendantMount("/volume/Area", records) {
		t.Fatal("canonical descendant mountpoint was not detected")
	}
	if darwinHasDescendantMount("/volume/area", records) {
		t.Fatal("case-sensitive sibling control was treated as ancestry")
	}
}

func TestDarwinExecutionRootAncestryFailsClosedWhenUnprovable(t *testing.T) {
	left := &executionRootPlan{platform: executionRootPlatformObservation{presentation: "/volume/staging", filesystemID: "1:2", mountedOn: "/volume"}}
	right := &executionRootPlan{platform: executionRootPlatformObservation{presentation: "/volume/results"}}
	if err := classifyExecutionRootPlatformObservations(left, right); err == nil {
		t.Fatal("incomplete Darwin identity evidence was accepted")
	}
}

func TestDarwinExecutionRootPlatformObservationsRequireEvidenceAndAcceptDistinctFilesystems(t *testing.T) {
	leftComplete := executionRootPlatformObservation{presentation: "/volume/staging", filesystemID: "1:2", mountedOn: "/volume"}
	rightComplete := executionRootPlatformObservation{presentation: "/volume/results", filesystemID: "1:2", mountedOn: "/volume"}
	testCases := []struct {
		name        string
		changeLeft  func(*executionRootPlatformObservation)
		changeRight func(*executionRootPlatformObservation)
		want        string
	}{
		{name: "complete same-filesystem siblings"},
		{
			name:       "missing left filesystem ID",
			changeLeft: func(observation *executionRootPlatformObservation) { observation.filesystemID = "" },
			want:       "incomplete Darwin execution-root topology evidence",
		},
		{
			name:        "missing right filesystem ID",
			changeRight: func(observation *executionRootPlatformObservation) { observation.filesystemID = "" },
			want:        "incomplete Darwin execution-root topology evidence",
		},
		{
			name:       "missing left mounted-on",
			changeLeft: func(observation *executionRootPlatformObservation) { observation.mountedOn = "" },
			want:       "incomplete Darwin execution-root topology evidence",
		},
		{
			name:        "missing right mounted-on",
			changeRight: func(observation *executionRootPlatformObservation) { observation.mountedOn = "" },
			want:        "incomplete Darwin execution-root topology evidence",
		},
		{
			name: "distinct filesystems with distinct mount points accepted",
			changeRight: func(observation *executionRootPlatformObservation) {
				observation.filesystemID = "3:4"
				observation.mountedOn = "/other"
			},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			left := leftComplete
			right := rightComplete
			if testCase.changeLeft != nil {
				testCase.changeLeft(&left)
			}
			if testCase.changeRight != nil {
				testCase.changeRight(&right)
			}
			err := classifyExecutionRootPlatformObservations(
				&executionRootPlan{platform: left},
				&executionRootPlan{platform: right},
			)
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

func TestDarwinFilesystemIDSeparatesBothFields(t *testing.T) {
	base := darwinFilesystemID(unix.Fsid{Val: [2]int32{11, 22}})
	otherFirst := darwinFilesystemID(unix.Fsid{Val: [2]int32{33, 22}})
	otherSecond := darwinFilesystemID(unix.Fsid{Val: [2]int32{11, 44}})
	if base == otherFirst || base == otherSecond {
		t.Fatalf("filesystem ID collides across Fsid values: %q %q %q", base, otherFirst, otherSecond)
	}
}

func TestDarwinCStringDecodesNullTerminatedBytes(t *testing.T) {
	testCases := []struct {
		name  string
		value []byte
		want  string
	}{
		{name: "null terminated", value: []byte("volume\x00tail"), want: "volume"},
		{name: "no terminator", value: []byte("volume"), want: "volume"},
		{name: "empty", value: nil, want: ""},
		{name: "immediate terminator", value: []byte("\x00volume"), want: ""},
		{name: "multiple records", value: []byte("first\x00second\x00"), want: "first"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := darwinCString(testCase.value)
			if got != testCase.want {
				t.Fatalf("darwinCString(%q) = %q, want %q", testCase.value, got, testCase.want)
			}
		})
	}
}

func TestDarwinDescriptorPathRejectsClosedDescriptor(t *testing.T) {
	root := physicalTestTempDir(t)
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatal(err)
	}
	path, err := darwinDescriptorPath(fd)
	if path != "" || err == nil {
		t.Fatalf("closed descriptor path = %q, %v, want refusal", path, err)
	}
	t.Logf("closed descriptor path refusal: %v", err)
	if !errors.Is(err, unix.EBADF) {
		t.Fatalf("closed descriptor path = %v, want EBADF", err)
	}
}

func TestDarwinHasDescendantMountAcceptsOnlyProperDescendants(t *testing.T) {
	testCases := []struct {
		name         string
		presentation string
		mountedOn    string
		want         bool
	}{
		{name: "proper descendant", presentation: "/volume/Area", mountedOn: "/volume/Area/child", want: true},
		{name: "nested descendant", presentation: "/volume/Area", mountedOn: "/volume/Area/child/grandchild", want: true},
		{name: "exact root", presentation: "/volume/Area", mountedOn: "/volume/Area", want: false},
		{name: "ancestor mountpoint", presentation: "/volume/Area", mountedOn: "/volume", want: false},
		{name: "case sibling", presentation: "/volume/Area", mountedOn: "/volume/area", want: false},
		{name: "shared name prefix sibling", presentation: "/volume/Area", mountedOn: "/volume/Area2", want: false},
		{name: "root proper ancestor", presentation: "/", mountedOn: "/volume", want: true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			records := []darwinMountRecord{{mountedOn: testCase.mountedOn}}
			got := darwinHasDescendantMount(testCase.presentation, records)
			if got != testCase.want {
				t.Fatalf("darwinHasDescendantMount(%q, %q) = %t, want %t", testCase.presentation, testCase.mountedOn, got, testCase.want)
			}
		})
	}
}

func TestDarwinExecutionRootObservationRejectsReplacedAndRemovedPresentation(t *testing.T) {
	newObservedPlan := func(t *testing.T, root string) *executionRootPlan {
		t.Helper()
		plan, err := planExecutionRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if closeErr := plan.close(); closeErr != nil {
				t.Errorf("close execution root plan: %v", closeErr)
			}
		})
		return plan
	}
	t.Run("rewalked path names another object", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		root := filepath.Join(parent, "root")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		plan := newObservedPlan(t, root)
		records, err := readStableDarwinMounts()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(root); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		err = observeDarwinExecutionRoot(plan, records)
		if err == nil {
			t.Fatal("rewalked path naming another object was accepted")
		}
		t.Logf("rewalked presentation refusal: %v", err)
		if !strings.Contains(err.Error(), "descriptor presentation rewalk changed identity") {
			t.Fatalf("rewalked presentation refused for another reason: %v", err)
		}
	})
	t.Run("presentation path removed", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		root := filepath.Join(parent, "root")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		plan := newObservedPlan(t, root)
		records, err := readStableDarwinMounts()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(root); err != nil {
			t.Fatal(err)
		}
		err = observeDarwinExecutionRoot(plan, records)
		if err == nil {
			t.Fatal("removed descriptor presentation was accepted")
		}
		t.Logf("removed presentation refusal: %v", err)
		if !strings.Contains(err.Error(), "rewalk descriptor presentation") {
			t.Fatalf("removed presentation refused for another reason: %v", err)
		}
	})
	t.Run("held identity differs from descriptor", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		root := filepath.Join(parent, "root")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		plan := newObservedPlan(t, root)
		records, err := readStableDarwinMounts()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(root); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		var replacement unix.Stat_t
		if err := unix.Lstat(root, &replacement); err != nil {
			t.Fatal(err)
		}
		plan.existingIdentity = custodyIdentityFromStat(replacement)
		err = observeDarwinExecutionRoot(plan, records)
		if err == nil {
			t.Fatal("held identity differing from descriptor was accepted")
		}
		t.Logf("held identity refusal: %v", err)
		if !strings.Contains(err.Error(), "held descriptor identity changed") {
			t.Fatalf("held identity refused for another reason: %v", err)
		}
	})
}

func TestDarwinExecutionRootObservationRequiresUniqueMountRecord(t *testing.T) {
	parent := physicalTestTempDir(t)
	root := filepath.Join(parent, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	setupPlan, err := planExecutionRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	records, err := readStableDarwinMounts()
	if err != nil {
		_ = setupPlan.close()
		t.Fatal(err)
	}
	var filesystem unix.Statfs_t
	if err := unix.Fstatfs(setupPlan.existingFD, &filesystem); err != nil {
		_ = setupPlan.close()
		t.Fatal(err)
	}
	fsid := darwinFilesystemID(filesystem.Fsid)
	mountedOn := darwinCString(filesystem.Mntonname[:])
	if err := setupPlan.close(); err != nil {
		t.Fatal(err)
	}
	var matching darwinMountRecord
	found := false
	for _, record := range records {
		if record.filesystemID == fsid && record.mountedOn == mountedOn {
			matching = record
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no mount record matches %s on %s", fsid, mountedOn)
	}
	for _, testCase := range []struct {
		name    string
		records []darwinMountRecord
	}{
		{name: "no records", records: nil},
		{name: "unrelated record", records: []darwinMountRecord{{filesystemID: "99:98", mountedOn: "/elsewhere"}}},
		{name: "same filesystem another mountpoint", records: []darwinMountRecord{{filesystemID: matching.filesystemID, mountedOn: "/different-mountpoint"}}},
		{name: "same mountpoint another filesystem", records: []darwinMountRecord{{filesystemID: "99:98", mountedOn: matching.mountedOn}}},
		{name: "duplicate matching record", records: []darwinMountRecord{matching, matching}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			plan, planErr := planExecutionRoot(root)
			if planErr != nil {
				t.Fatal(planErr)
			}
			t.Cleanup(func() {
				if closeErr := plan.close(); closeErr != nil {
					t.Errorf("close execution root plan: %v", closeErr)
				}
			})
			err := observeDarwinExecutionRoot(plan, testCase.records)
			if err == nil {
				t.Fatal("ambiguous or absent mount record selection was accepted")
			}
			t.Logf("%s refusal: %v", testCase.name, err)
			if !strings.Contains(err.Error(), "does not select exactly one getfsstat record") {
				t.Fatalf("%s refused for another reason: %v", testCase.name, err)
			}
		})
	}
}

func TestDarwinExecutionRootObservationHandlesDescendantMountpointByObservationState(t *testing.T) {
	t.Run("observed root rejects descendant mountpoint", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		root := filepath.Join(parent, "root")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		plan, err := planExecutionRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if closeErr := plan.close(); closeErr != nil {
				t.Errorf("close execution root plan: %v", closeErr)
			}
		})
		presentation, err := darwinDescriptorPath(plan.existingFD)
		if err != nil {
			t.Fatal(err)
		}
		records, err := readStableDarwinMounts()
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, darwinMountRecord{filesystemID: "99:98", mountedOn: filepath.Join(presentation, "child")})
		err = observeDarwinExecutionRoot(plan, records)
		if err == nil {
			t.Fatal("observed root with descendant mountpoint was accepted")
		}
		t.Logf("descendant mountpoint refusal: %v", err)
		if !strings.Contains(err.Error(), "execution root contains a descendant mountpoint") {
			t.Fatalf("descendant mountpoint refused for another reason: %v", err)
		}
	})
	t.Run("missing root ignores sibling descendant mountpoint", func(t *testing.T) {
		parent := physicalTestTempDir(t)
		missing := filepath.Join(parent, "missing")
		plan, err := planExecutionRoot(missing)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if closeErr := plan.close(); closeErr != nil {
				t.Errorf("close execution root plan: %v", closeErr)
			}
		})
		presentation, err := darwinDescriptorPath(plan.existingFD)
		if err != nil {
			t.Fatal(err)
		}
		records, err := readStableDarwinMounts()
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, darwinMountRecord{filesystemID: "99:98", mountedOn: filepath.Join(presentation, "child")})
		if err := observeDarwinExecutionRoot(plan, records); err != nil {
			t.Fatalf("missing root with sibling descendant mountpoint refused: %v", err)
		}
		if plan.platform.presentation != presentation {
			t.Fatalf("missing root presentation = %q, want %q", plan.platform.presentation, presentation)
		}
	})
}

func TestDarwinPlatformObservationReportsWhichRootFailed(t *testing.T) {
	for _, testCase := range []struct {
		name         string
		clearStaging bool
		want         string
	}{
		{name: "staging observation failure", clearStaging: true, want: "staging:"},
		{name: "results observation failure", clearStaging: false, want: "results:"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			parent := physicalTestTempDir(t)
			staging := filepath.Join(parent, "staging")
			results := filepath.Join(parent, "results")
			for _, path := range []string{staging, results} {
				if err := os.Mkdir(path, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			stagingPlan, err := planExecutionRoot(staging)
			if err != nil {
				t.Fatal(err)
			}
			resultsPlan, err := planExecutionRoot(results)
			if err != nil {
				_ = stagingPlan.close()
				t.Fatal(err)
			}
			if testCase.clearStaging {
				err = os.Remove(staging)
			} else {
				err = os.Remove(results)
			}
			if err != nil {
				_ = stagingPlan.close()
				_ = resultsPlan.close()
				t.Fatal(err)
			}
			err = platformObserveExecutionRoots(stagingPlan, resultsPlan)
			if closeErr := stagingPlan.close(); closeErr != nil {
				if err == nil {
					t.Fatal(closeErr)
				}
			}
			if closeErr := resultsPlan.close(); closeErr != nil {
				if err == nil {
					t.Fatal(closeErr)
				}
			}
			if err == nil {
				t.Fatal("removed root observation passed")
			}
			t.Logf("%s refusal: %v", testCase.name, err)
			if !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("%s refused for another reason: %v", testCase.name, err)
			}
		})
	}
}

func TestDarwinExecutionRootReobserveDoesNotAccumulateDescriptors(t *testing.T) {
	_, roots := newQualifiedExecutionRootsForTest(t)
	before := openCustodyTestDescriptorCount(t)
	for attempt := 0; attempt < 8; attempt++ {
		if err := roots.reobserve(); err != nil {
			_ = roots.close()
			t.Fatalf("reobserve %d: %v", attempt+1, err)
		}
	}
	after := openCustodyTestDescriptorCount(t)
	if closeErr := roots.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if after > before+2 {
		t.Fatalf("reobservation leaked descriptors: before=%d after=%d", before, after)
	}
}

func TestDarwinExecutionRootObservationRejectsInvalidHeldDescriptor(t *testing.T) {
	err := observeDarwinExecutionRoot(&executionRootPlan{existingFD: -1}, nil)
	if err == nil {
		t.Fatal("invalid held descriptor was observed")
	}
	t.Logf("invalid held descriptor refusal: %v", err)
	if !errors.Is(err, unix.EBADF) {
		t.Fatalf("invalid held descriptor = %v, want EBADF", err)
	}
}

func TestDarwinExecutionRootObservationRejectsDescriptorWithoutPath(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(fds[0], true); err != nil {
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fds[0], &stat); err != nil {
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
		t.Fatal(err)
	}
	plan := &executionRootPlan{existingFD: fds[0], existingIdentity: custodyIdentityFromStat(stat)}
	err := observeDarwinExecutionRoot(plan, nil)
	closeReadErr := unix.Close(fds[0])
	closeWriteErr := unix.Close(fds[1])
	if closeReadErr != nil || closeWriteErr != nil {
		t.Fatalf("close pipe descriptors: read=%v write=%v", closeReadErr, closeWriteErr)
	}
	if err == nil {
		t.Fatal("descriptor without a path was observed")
	}
	t.Logf("descriptor without path refusal: %v", err)
	if !errors.Is(err, unix.EBADF) {
		t.Fatalf("descriptor without path refusal = %v, want EBADF", err)
	}
}
