package admission

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestResolveExecutionPlatformStateOwnerModelAcceptsMatchingRoots(t *testing.T) {
	owner, err := resolveExecutionPlatformStateOwnerModel(
		"/stage",
		"/results",
		func(path string) (executionPlatformStateOwner, error) {
			return executionPlatformStateOwner{UID: 2001, GID: 2001}, nil
		},
	)
	if err != nil {
		t.Fatalf("expected matching roots to resolve, got %v", err)
	}
	if owner != (executionPlatformStateOwner{UID: 2001, GID: 2001}) {
		t.Fatalf("unexpected owner %+v", owner)
	}
}

func TestResolveExecutionPlatformStateOwnerModelRejectsMismatchedRoots(t *testing.T) {
	for _, test := range []struct {
		name    string
		results executionPlatformStateOwner
	}{
		{"gid", executionPlatformStateOwner{UID: 2001, GID: 2002}},
		{"uid", executionPlatformStateOwner{UID: 2002, GID: 2001}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := resolveExecutionPlatformStateOwnerModel(
				"/stage",
				"/results",
				func(path string) (executionPlatformStateOwner, error) {
					if path == "/stage" {
						return executionPlatformStateOwner{UID: 2001, GID: 2001}, nil
					}
					return test.results, nil
				},
			)
			want := fmt.Sprintf("%d:%d", test.results.UID, test.results.GID)
			if err == nil || !strings.Contains(err.Error(), "must resolve to the same target owner uid:gid") ||
				!strings.Contains(err.Error(), "2001:2001") || !strings.Contains(err.Error(), want) {
				t.Fatalf("expected actionable mismatch error naming 2001:2001 and %s, got %v", want, err)
			}
		})
	}
}

func TestResolveExecutionPlatformStateOwnerModelWrapsPathLookupFailures(t *testing.T) {
	for _, test := range []struct {
		name string
		path string
	}{
		{"staging", "/stage"},
		{"results", "/results"},
	} {
		t.Run(test.name, func(t *testing.T) {
			boom := errors.New("boom")
			_, err := resolveExecutionPlatformStateOwnerModel(
				"/stage",
				"/results",
				func(path string) (executionPlatformStateOwner, error) {
					if path == test.path {
						return executionPlatformStateOwner{}, boom
					}
					return executionPlatformStateOwner{UID: 2001, GID: 2001}, nil
				},
			)
			if err == nil || !errors.Is(err, boom) || !strings.Contains(err.Error(), "execution."+test.name+"_root_dir") {
				t.Fatalf("expected wrapped %s-root lookup error, got %v", test.name, err)
			}
		})
	}
}

func TestResolveExecutionPlatformStateOwnerModelUsesPathResolverWhenNil(t *testing.T) {
	staging := physicalTestTempDir(t)
	results := physicalTestTempDir(t)
	owner, err := resolveExecutionPlatformStateOwnerModel(staging, results, nil)
	if err != nil {
		t.Fatalf("resolve configured roots: %v", err)
	}
	want := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
	if owner != want {
		t.Fatalf("owner = %+v, want %+v", owner, want)
	}
}

func TestStableStageAndRetainedResultModesStayPrivate(t *testing.T) {
	if stableStageDirMode != 0o750 || stableStageFileMode != 0o640 || stableStageExecFileMode != 0o750 ||
		retainedNormalizationEvidenceFileMode != 0o640 || retainedResultBundleFileMode != 0o600 || retainedResultRunDirMode != 0o750 {
		t.Fatalf("stable or retained modes changed: dir=%o file=%o exec=%o evidence=%o bundle=%o run=%o",
			stableStageDirMode, stableStageFileMode, stableStageExecFileMode,
			retainedNormalizationEvidenceFileMode, retainedResultBundleFileMode, retainedResultRunDirMode)
	}
}

type fakeOwnershipFileInfo struct {
	os.FileInfo
	sys any
}

func (info fakeOwnershipFileInfo) Sys() any { return info.sys }

func TestOwnershipFromPathAndIDsReadTheDirectoryOwnerWithoutCreating(t *testing.T) {
	root := physicalTestTempDir(t)
	want := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
	owner, err := executionPlatformStateOwnerFromPath(root)
	if err != nil || owner != want {
		t.Fatalf("owner = %+v, %v, want %+v", owner, err, want)
	}
	info, err := os.Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := ownershipIDsFromInfo(info)
	if err != nil || uid != want.UID || gid != want.GID {
		t.Fatalf("ownership ids = %d:%d, %v, want %d:%d", uid, gid, err, want.UID, want.GID)
	}
	missing := filepath.Join(root, "missing")
	if _, err := executionPlatformStateOwnerFromPath(missing); err == nil {
		t.Fatal("missing configured path resolved an owner")
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("missing configured path was created or changed: %v", err)
	}
	if _, _, err := ownershipIDsFromInfo(fakeOwnershipFileInfo{sys: "unsupported ownership metadata"}); err == nil {
		t.Fatal("unsupported ownership metadata was accepted")
	}
	uid, gid, err = ownershipIDsFromInfo(fakeOwnershipFileInfo{sys: &syscall.Stat_t{Uid: 2001, Gid: 2002}})
	if err != nil || uid != 2001 || gid != 2002 {
		t.Fatalf("ownership ids = %d:%d, %v, want 2001:2002", uid, gid, err)
	}
}

func TestOwnershipExpectationsForRunCarryOwnerAndRunID(t *testing.T) {
	for _, requireMarker := range []bool{false, true} {
		got := ownershipExpectationsForRun("run-0123456789abcdef", executionPlatformStateOwner{UID: 2001, GID: 2002}, requireMarker)
		if got.RunID != "run-0123456789abcdef" || got.ExpectedUID == nil || *got.ExpectedUID != 2001 ||
			got.ExpectedGID == nil || *got.ExpectedGID != 2002 || got.RequireMarker != requireMarker {
			t.Fatalf("expectations = %+v, want owner 2001:2002 marker=%t", got, requireMarker)
		}
	}
}
