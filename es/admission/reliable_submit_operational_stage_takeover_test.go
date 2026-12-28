package admission

// A keyed submit whose attempt stopped before the first marker is finished by
// the next submit with the same key (reliable_submit_operational_handoff.md,
// section 5). These tests leave the stage of a stopped attempt in every state
// a stop can leave it in, and in states only something else can.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"execution-substrate/es/admission/internal/reliablesubmit"
)

// stoppedOperationalStage stops an attempt that staged everything, before its
// stamp or after it, and returns the stage folder it left.
func stoppedOperationalStage(t *testing.T, stamped bool) (*operationalFixture, operationalHandoffResult, string) {
	t.Helper()
	f := makeOperationalFixture(t, "")
	if err := f.domain.custody.ConfigureOperationalCommitFaultForProof(reliablesubmit.OperationalStamp, !stamped); err != nil {
		t.Fatal(err)
	}
	first := f.submit()
	state := operationalPrestageStateAt(t, f)
	if first.run == "" || state.Stamp != stamped || state.Marker || state.StageEntries != 1 || state.Posts != 0 {
		t.Fatalf("stopped attempt: %s state=%+v", operationalResultText(first), state)
	}
	return f, first, filepath.Join(f.domain.realm.staging, first.run)
}

func stampedName(stamped bool) string {
	if stamped {
		return "stamped"
	}
	return "not stamped"
}

// stagedContent describes what is staged under root: the path, type, mode and
// SHA-256 of every entry, the root included.
func stagedContent(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%s %v", strings.TrimPrefix(path, root), info.Mode())
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			line += fmt.Sprintf(" %x", sha256.Sum256(raw))
		}
		lines = append(lines, line)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

// stagedPaths lists the folders and the files of a stage, without its root.
func stagedPaths(t *testing.T, root string) (folders, files []string) {
	t.Helper()
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || path == root {
			return err
		}
		if entry.IsDir() {
			folders = append(folders, strings.TrimPrefix(path, root+"/"))
		} else {
			files = append(files, strings.TrimPrefix(path, root+"/"))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sort.Strings(folders)
	sort.Strings(files)
	return folders, files
}

func mustOperational(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
}

func operationalStageFolder(run string, relative string) string {
	if relative == "" {
		return run
	}
	return run + "/" + relative
}

func assertOperationalStageRefused(t *testing.T, out operationalHandoffResult, what string) {
	t.Helper()
	want := fmt.Sprintf("kind=%d reason=%d operation=0 write=0 run=false receipt=false",
		operationalUnavailable, reliablesubmit.OperationalIntegrity)
	if got := operationalResultText(out); got != want || out.expired != 0 {
		t.Fatalf("%s: answer %s expired=%d, want %s", what, got, out.expired, want)
	}
}

func operationalStageLogLine(folder string, name string, problem string) string {
	return fmt.Sprintf("es submit refused: staging folder %q holds object %q: %s\n", folder, name, problem)
}

func TestOperationalStageLeftUnfinishedIsCompletedUnderTheSameKey(t *testing.T) {
	type leftover struct {
		name  string
		leave func(t *testing.T, root string)
	}
	_, _, sample := stoppedOperationalStage(t, false)
	folders, files := stagedPaths(t, sample)
	if want := []string{"payload", "run", "run/platform", "run/result"}; strings.Join(folders, " ") != strings.Join(want, " ") || len(files) < 2 {
		t.Fatalf("stage layout: folders=%v files=%v", folders, files)
	}
	leftovers := []leftover{
		{"as it was", func(*testing.T, string) {}},
		{"no stage at all", func(t *testing.T, root string) { mustOperational(t, os.RemoveAll(root)) }},
		{"an empty stage", func(t *testing.T, root string) {
			mustOperational(t, os.RemoveAll(filepath.Join(root, "payload")), os.RemoveAll(filepath.Join(root, "run")))
		}},
		// ES makes a folder or file first and sets its mode after that. Under a
		// strict umask the first mode is a narrower one.
		{"modes not set yet", func(t *testing.T, root string) {
			for _, folder := range append([]string{"."}, folders...) {
				mustOperational(t, os.Chmod(filepath.Join(root, folder), 0o700))
			}
			for _, file := range files {
				mustOperational(t, os.Chmod(filepath.Join(root, file), 0o600))
			}
		}},
	}
	for _, path := range append(append([]string(nil), folders...), files...) {
		leftovers = append(leftovers, leftover{"without " + path, func(t *testing.T, root string) {
			mustOperational(t, os.RemoveAll(filepath.Join(root, path)))
		}})
	}
	for _, path := range files {
		for name, change := range map[string]func([]byte) []byte{
			"empty":       func([]byte) []byte { return nil },
			"half of":     func(raw []byte) []byte { return raw[:len(raw)/2] },
			"other bytes": func(raw []byte) []byte { raw[len(raw)-1] ^= 1; return raw },
			"longer":      func(raw []byte) []byte { return append(raw, 'x') },
		} {
			leftovers = append(leftovers, leftover{name + " " + path, func(t *testing.T, root string) {
				raw, err := os.ReadFile(filepath.Join(root, path))
				mustOperational(t, err)
				if len(raw) < 2 {
					t.Fatalf("%s holds %d bytes", path, len(raw))
				}
				mustOperational(t, os.WriteFile(filepath.Join(root, path), change(raw), 0o600))
			}})
		}
	}
	for _, stamped := range []bool{false, true} {
		for _, left := range leftovers {
			t.Run(stampedName(stamped)+"/"+left.name, func(t *testing.T) {
				f, first, root := stoppedOperationalStage(t, stamped)
				want := stagedContent(t, root)
				left.leave(t, root)
				before, asked := operationalPrestageStateAt(t, f), f.egs.count()
				out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
				assertOperationalCompleted(t, f, out, "the next submit")
				if requests := f.egs.count() - asked; requests != 1 {
					t.Fatalf("the next submit sent %d trust requests, want the one of its confirmation", requests)
				}
				if after := operationalPrestageStateAt(t, f); out.run != first.run || after.StageEntries != 1 || after.Claims != 1 || after.Grants != before.Grants {
					t.Fatalf("the next submit did not finish the same run: %s state=%+v", operationalResultText(out), after)
				}
				if got := stagedContent(t, root); got != want {
					t.Fatalf("what the run was sent with:\n%s\nwant:\n%s", got, want)
				}
			})
		}
	}
}

// A file that is complete already is written again, in the same object. Its
// bytes can be in memory only, after a sync that failed, and a second sync does
// not say so.
func TestOperationalStageCompleteFilesAreWrittenAgain(t *testing.T) {
	f, first, root := stoppedOperationalStage(t, true)
	_, files := stagedPaths(t, root)
	old := time.Unix(1, 0)
	before := map[string]unix.Stat_t{}
	for _, path := range files {
		var st unix.Stat_t
		mustOperational(t, os.Chtimes(filepath.Join(root, path), old, old), unix.Lstat(filepath.Join(root, path), &st))
		before[path] = st
	}
	want := stagedContent(t, root)
	out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
	assertOperationalCompleted(t, f, out, "the next submit")
	for _, path := range files {
		var st unix.Stat_t
		mustOperational(t, unix.Lstat(filepath.Join(root, path), &st))
		if st.Ino != before[path].Ino || st.Mtim.Sec <= old.Unix() {
			t.Errorf("%s: inode %d, before %d; written again: %t", path, st.Ino, before[path].Ino, st.Mtim.Sec > old.Unix())
		}
	}
	if got := stagedContent(t, root); out.run != first.run || got != want {
		t.Fatalf("run %q, want %q; what the run was sent with:\n%s\nwant:\n%s", out.run, first.run, got, want)
	}
}

// Something that no stopped attempt leaves in a stage is evidence of another
// writer, for example of a run that started. ES then sends nothing, says that
// the submit failed rather than that it is pending, and touches nothing
// outside the stage. Once the object is gone the same key completes.
func TestOperationalStageWithForeignObjectIsRefused(t *testing.T) {
	outside := func(t *testing.T) string {
		path := filepath.Join(t.TempDir(), "outside")
		mustOperational(t, os.WriteFile(path, []byte("outside the stage"), 0o600))
		return path
	}
	statChangeOn := map[string]int{
		"a run folder looked at with another owner":       2,
		"a run folder of another user at its final check": 3,
		"a file of another user at its final check":       2,
		"a folder looked at with another owner":           2,
		"a folder of another user at its final check":     3,
	}
	for _, foreign := range []struct {
		name       string
		folder     func(run string) string
		object     string
		problem    string
		plant      func(t *testing.T, root, outside string) (planted string)
		statChange func(stat *unix.Stat_t)
	}{
		{"a file beside the payload", func(run string) string { return operationalStageFolder(run, "payload") }, "extra", "a name too many",
			func(t *testing.T, root, _ string) string {
				path := filepath.Join(root, "payload", "extra")
				mustOperational(t, os.WriteFile(path, nil, 0o600))
				return path
			}, nil},
		{"a file in the root", func(run string) string { return operationalStageFolder(run, "") }, "extra", "a name too many",
			func(t *testing.T, root, _ string) string {
				path := filepath.Join(root, "extra")
				mustOperational(t, os.WriteFile(path, nil, 0o600))
				return path
			}, nil},
		{"a result", func(run string) string { return operationalStageFolder(run, "run/result") }, "output.json", "a name too many",
			func(t *testing.T, root, _ string) string {
				path := filepath.Join(root, "run", "result", "output.json")
				mustOperational(t, os.WriteFile(path, []byte("{}"), 0o600))
				return path
			}, nil},
		{"a work folder", func(run string) string { return operationalStageFolder(run, "run") }, "work", "a name too many",
			func(t *testing.T, root, _ string) string {
				path := filepath.Join(root, "run", "work")
				mustOperational(t, os.Mkdir(path, 0o750))
				return path
			}, nil},
		{"a link in place of the payload", func(run string) string { return operationalStageFolder(run, "payload") }, "artifact.tar.gz",
			"a link where a file belongs", func(t *testing.T, root, outside string) string {
				path := filepath.Join(root, "payload", "artifact.tar.gz")
				mustOperational(t, os.Remove(path), os.Symlink(outside, path))
				return path
			}, nil},
		{"a second name of the payload", func(run string) string { return operationalStageFolder(run, "payload") }, "artifact.tar.gz",
			"more than one name", func(t *testing.T, root, outside string) string {
				path := filepath.Join(root, "payload", "artifact.tar.gz")
				mustOperational(t, os.Remove(path), os.Link(outside, path))
				return path
			}, nil},
		{"a FIFO in place of the payload", func(run string) string { return operationalStageFolder(run, "payload") }, "artifact.tar.gz",
			"a pipe where a file belongs", func(t *testing.T, root, _ string) string {
				path := filepath.Join(root, "payload", "artifact.tar.gz")
				mustOperational(t, os.Remove(path), unix.Mkfifo(path, 0o600))
				return path
			}, nil},
		{"a folder in place of the payload", func(run string) string { return operationalStageFolder(run, "payload") }, "artifact.tar.gz",
			"a folder where a file belongs", func(t *testing.T, root, _ string) string {
				path := filepath.Join(root, "payload", "artifact.tar.gz")
				mustOperational(t, os.Remove(path), os.Mkdir(path, 0o750))
				return path
			}, nil},
		{"a file in place of a folder", func(run string) string { return operationalStageFolder(run, "run") }, "result",
			"a file where a folder belongs", func(t *testing.T, root, _ string) string {
				path := filepath.Join(root, "run", "result")
				mustOperational(t, os.Remove(path), os.WriteFile(path, nil, 0o600))
				return path
			}, nil},
		{"a link in place of a folder", func(run string) string { return operationalStageFolder(run, "run") }, "result",
			"a link where a folder belongs", func(t *testing.T, root, outside string) string {
				path := filepath.Join(root, "run", "result")
				mustOperational(t, os.Remove(path), os.Symlink(filepath.Dir(outside), path))
				return path
			}, nil},
		{"a link in place of the run folder", func(string) string { return "." }, "", "a link where a folder belongs",
			func(t *testing.T, root, outside string) string {
				mustOperational(t, os.RemoveAll(root))
				mustOperational(t, os.Symlink(filepath.Dir(outside), root))
				return root
			}, nil},
		{"a run folder of another user", func(string) string { return "." }, "", "another owner",
			func(t *testing.T, root, _ string) string {
				return root
			}, func(stat *unix.Stat_t) { stat.Uid++ }},
		{"a run folder of another group", func(string) string { return "." }, "", "another group",
			func(t *testing.T, root, _ string) string {
				return root
			}, func(stat *unix.Stat_t) { stat.Gid++ }},
		{"a run folder of another mode", func(string) string { return "." }, "", "another mode",
			func(t *testing.T, root, _ string) string {
				return root
			}, func(stat *unix.Stat_t) { stat.Mode = (stat.Mode &^ 0o7777) | 0o700 }},
		{"a run folder looked at with another owner", func(string) string { return "." }, "",
			"it could not be looked at: claimed staging root does not belong to the execution roots' owning user",
			func(t *testing.T, root, _ string) string {
				return root
			}, func(stat *unix.Stat_t) { stat.Uid++ }},
		{"a run folder of another user at its final check", func(string) string { return "." }, "", "another owner",
			func(t *testing.T, root, _ string) string {
				return root
			}, func(stat *unix.Stat_t) { stat.Uid++ }},
		{"a file of another user", func(run string) string { return operationalStageFolder(run, "payload") }, "artifact.tar.gz",
			"another owner", func(t *testing.T, root, _ string) string {
				return filepath.Join(root, "payload", "artifact.tar.gz")
			}, func(stat *unix.Stat_t) { stat.Uid++ }},
		{"a file of another user at its final check", func(run string) string { return operationalStageFolder(run, "payload") },
			"artifact.tar.gz", "another owner", func(t *testing.T, root, _ string) string {
				return filepath.Join(root, "payload", "artifact.tar.gz")
			}, func(stat *unix.Stat_t) { stat.Uid++ }},
		{"a file of another group", func(run string) string { return operationalStageFolder(run, "payload") }, "artifact.tar.gz",
			"another group", func(t *testing.T, root, _ string) string {
				return filepath.Join(root, "payload", "artifact.tar.gz")
			}, func(stat *unix.Stat_t) { stat.Gid++ }},
		{"a file of another device", func(run string) string { return operationalStageFolder(run, "payload") }, "artifact.tar.gz",
			"another device", func(t *testing.T, root, _ string) string {
				return filepath.Join(root, "payload", "artifact.tar.gz")
			}, func(stat *unix.Stat_t) { stat.Dev++ }},
		{"a file of another mode", func(run string) string { return operationalStageFolder(run, "payload") }, "artifact.tar.gz",
			"another mode", func(t *testing.T, root, _ string) string {
				return filepath.Join(root, "payload", "artifact.tar.gz")
			}, func(stat *unix.Stat_t) { stat.Mode = (stat.Mode &^ 0o7777) | 0o644 }},
		{"a folder of another user", func(run string) string { return operationalStageFolder(run, "") }, "payload",
			"another owner", func(t *testing.T, root, _ string) string {
				return filepath.Join(root, "payload")
			}, func(stat *unix.Stat_t) { stat.Uid++ }},
		{"a folder looked at with another owner", func(run string) string { return operationalStageFolder(run, "") }, "payload",
			"it could not be looked at: staging directory does not belong to the execution roots' owning user",
			func(t *testing.T, root, _ string) string {
				return filepath.Join(root, "payload")
			}, func(stat *unix.Stat_t) { stat.Uid++ }},
		{"a folder of another user at its final check", func(run string) string { return operationalStageFolder(run, "") }, "payload",
			"another owner", func(t *testing.T, root, _ string) string {
				return filepath.Join(root, "payload")
			}, func(stat *unix.Stat_t) { stat.Uid++ }},
		{"a folder of another group", func(run string) string { return operationalStageFolder(run, "") }, "payload",
			"another group", func(t *testing.T, root, _ string) string {
				return filepath.Join(root, "payload")
			}, func(stat *unix.Stat_t) { stat.Gid++ }},
		{"a folder of another mode", func(run string) string { return operationalStageFolder(run, "") }, "payload",
			"another mode", func(t *testing.T, root, _ string) string {
				return filepath.Join(root, "payload")
			}, func(stat *unix.Stat_t) { stat.Mode = (stat.Mode &^ 0o7777) | 0o700 }},
		{"a folder of another device", func(run string) string { return operationalStageFolder(run, "") }, "payload",
			"another device", func(t *testing.T, root, _ string) string {
				return filepath.Join(root, "payload")
			}, func(stat *unix.Stat_t) { stat.Dev++ }},
		{"a name with a line break", func(run string) string { return operationalStageFolder(run, "payload") }, "line\nbreak",
			"a name too many", func(t *testing.T, root, _ string) string {
				path := filepath.Join(root, "payload", "line\nbreak")
				mustOperational(t, os.WriteFile(path, nil, 0o600))
				return path
			}, nil},
	} {
		for _, stamped := range []bool{false, true} {
			t.Run(foreign.name+"/"+stampedName(stamped), func(t *testing.T) {
				f, first, root := stoppedOperationalStage(t, stamped)
				path := outside(t)
				planted := foreign.plant(t, root, path)
				expectedObject := foreign.object
				if expectedObject == "" {
					expectedObject = first.run
				}
				var resetStatCalls func()
				if foreign.statChange != nil {
					targetFolder := foreign.folder(first.run)
					targetName := expectedObject
					change := foreign.statChange
					on := statChangeOn[foreign.name]
					statCalls := 0
					resetStatCalls = func() { statCalls = 0 }
					stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
						if folder != targetFolder || name != targetName {
							return
						}
						statCalls++
						if on != 0 && statCalls != on {
							return
						}
						change(stat)
					}
					t.Cleanup(func() { stagingStatForTest = nil })
				}
				logs := captureOperationalLog(t)
				before := operationalPrestageStateAt(t, f)
				for i := 0; i < 2; i++ {
					if resetStatCalls != nil {
						resetStatCalls()
					}
					out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
					after := operationalPrestageStateAt(t, f)
					assertOperationalStageRefused(t, out, fmt.Sprintf("resend %d", i+1))
					if i == 0 {
						t.Logf("resend refused: %s", operationalResultText(out))
					}
					if after.Revision != before.Revision || after.Marker || after.Posts != 0 {
						t.Fatalf("submit %d: %s before=%+v after=%+v", i, operationalResultText(out), before, after)
					}
				}
				wantLine := operationalStageLogLine(foreign.folder(first.run), expectedObject, foreign.problem)
				if got := logs.String(); got != wantLine+wantLine {
					t.Fatalf("log lines = %q, want %q", got, wantLine+wantLine)
				}
				if count := strings.Count(logs.String(), "\n"); count != 2 {
					t.Fatalf("log is %d lines, want 2 in %q", count, logs.String())
				}
				raw, err := os.ReadFile(path)
				entries, listErr := os.ReadDir(filepath.Dir(path))
				if err != nil || listErr != nil || string(raw) != "outside the stage" || len(entries) != 1 {
					t.Fatalf("ES changed something outside the stage: %q %v %v", raw, entries, errors.Join(err, listErr))
				}
				stagingStatForTest = nil
				mustOperational(t, os.RemoveAll(planted))
				out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
				assertOperationalCompleted(t, f, out, "the submit after the object was removed")
				if out.run != first.run {
					t.Fatal("the submit after the object was removed finished another run")
				}
				if got := logs.String(); got != wantLine+wantLine {
					t.Fatalf("successful resend wrote another log line: %q", got)
				}
			})
		}
	}
}

func TestOperationalStageValidationLogsChangedObject(t *testing.T) {
	for _, row := range []struct {
		name     string
		problem  string
		folder   func(run string) string
		object   string
		mode     os.FileMode
		rootMode os.FileMode
		seam     func(stat *unix.Stat_t)
	}{
		{"a file of another mode", "another mode", func(run string) string { return operationalStageFolder(run, "payload") },
			"artifact.tar.gz", 0o644, 0, nil},
		{"a file of another owner", "another owner", func(run string) string { return operationalStageFolder(run, "payload") },
			"artifact.tar.gz", 0, 0, func(stat *unix.Stat_t) { stat.Uid++ }},
		{"a file of another group", "another group", func(run string) string { return operationalStageFolder(run, "payload") },
			"artifact.tar.gz", 0, 0, func(stat *unix.Stat_t) { stat.Gid++ }},
		{"a folder of another owner", "another owner", func(run string) string { return operationalStageFolder(run, "") },
			"payload", 0, 0, func(stat *unix.Stat_t) { stat.Uid++ }},
		{"a folder of another group", "another group", func(run string) string { return operationalStageFolder(run, "") },
			"payload", 0, 0, func(stat *unix.Stat_t) { stat.Gid++ }},
		{"the run folder of another owner", "another owner", func(string) string { return "." },
			"", 0, 0, func(stat *unix.Stat_t) { stat.Uid++ }},
		{"the run folder of another group", "another group", func(string) string { return "." },
			"", 0, 0, func(stat *unix.Stat_t) { stat.Gid++ }},
		{"the run folder of another mode", "another mode", func(string) string { return "." },
			"", 0, 0o700, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			f, first, root := stoppedOperationalStage(t, false)
			path := filepath.Join(root, "payload", "artifact.tar.gz")
			folder := row.folder(first.run)
			object := row.object
			if object == "" {
				object = first.run
			}
			active := false
			seamArmed := false
			beforeStagingHandoffValidationForTest = func(*stagingCustody) {
				if !active {
					return
				}
				if row.mode != 0 {
					if err := os.Chmod(path, row.mode); err != nil {
						t.Error(err)
					}
				}
				if row.rootMode != 0 {
					if err := os.Chmod(root, row.rootMode); err != nil {
						t.Error(err)
					}
				}
				if row.seam != nil {
					seamArmed = true
				}
			}
			t.Cleanup(func() {
				beforeStagingHandoffValidationForTest = nil
				stagingStatForTest = nil
			})
			if row.seam != nil {
				change := row.seam
				stagingStatForTest = func(gotFolder, gotName string, stat *unix.Stat_t) {
					if !seamArmed || gotFolder != folder || gotName != object {
						return
					}
					seamArmed = false
					change(stat)
				}
			}
			logs := captureOperationalLog(t)
			before := operationalPrestageStateAt(t, f)
			active = true
			for i := 0; i < 2; i++ {
				out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
				assertOperationalStageRefused(t, out, fmt.Sprintf("resend %d", i+1))
				if i == 0 {
					t.Logf("resend refused: %s", operationalResultText(out))
				}
				if after := operationalPrestageStateAt(t, f); after.Revision != before.Revision || after.Marker || after.Posts != 0 {
					t.Fatalf("submit %d: before=%+v after=%+v", i, before, after)
				}
			}
			wantLine := operationalStageLogLine(folder, object, row.problem)
			if got := logs.String(); got != wantLine+wantLine {
				t.Fatalf("log lines = %q, want %q", got, wantLine+wantLine)
			}
			active = false
			seamArmed = false
			stagingStatForTest = nil
			out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
			assertOperationalCompleted(t, f, out, "the submit after the change was gone")
			if out.run != first.run {
				t.Fatal("the submit after the change was gone finished another run")
			}
			if got := logs.String(); got != wantLine+wantLine {
				t.Fatalf("successful resend wrote another log line: %q", got)
			}
		})
	}
}

func TestOperationalStageRefusalLogQuotesAndBoundsHostileName(t *testing.T) {
	hostile := "line\nbreak\xff" + strings.Repeat("x", 300)
	truncated := hostile[:255]
	if utf8.ValidString(truncated) {
		t.Fatal("hostile name fixture is valid UTF-8")
	}
	for _, row := range []struct {
		name   string
		folder string
		entry  string
		logged string
	}{
		{"hostile object name", "run-1/payload", hostile, truncated},
		{"hostile folder", "run-1/line\nbreak\xff", "extra", "extra"},
	} {
		t.Run(row.name, func(t *testing.T) {
			reader := &scriptedDirectoryEntryReader{entries: scriptedDirectoryEntries(row.entry)}
			logs := captureOperationalLog(t)
			err := validateExpectedDirectoryEntries(row.folder, reader, expectedFileChildren(),
				func(string, *custodyExpectedNode) error {
					t.Fatal("unexpected name reached validation")
					return nil
				})
			if err == nil || err.Error() != "staging directory contains an unexpected child" {
				t.Fatalf("hostile name refusal = %v", err)
			}
			t.Logf("refusal: %v", err)
			got := logs.String()
			if strings.Count(got, "\n") != 1 {
				t.Fatalf("log is not one line: %q", got)
			}
			want := operationalStageLogLine(row.folder, row.logged, "a name too many")
			if got != want {
				t.Fatalf("log = %q, want %q", got, want)
			}
		})
	}
}

func TestStageObjectDescriptionAndLookupProblems(t *testing.T) {
	owner := executionPlatformStateOwner{UID: 1000, GID: 1001}
	good := custodyIdentity{Device: 7, Mode: unix.S_IFREG | 0o600, Links: 1, UID: 1000, GID: 1001}
	for _, row := range []struct {
		name      string
		observed  custodyIdentity
		wantType  uint32
		device    uint64
		checkGID  bool
		checkMode bool
		modeBits  uint32
		want      string
	}{
		{"link", custodyIdentity{Mode: unix.S_IFLNK | 0o777}, unix.S_IFREG, 7, true, true, 0o600, "a link where a file belongs"},
		{"pipe", custodyIdentity{Mode: unix.S_IFIFO | 0o600}, unix.S_IFREG, 7, true, true, 0o600, "a pipe where a file belongs"},
		{"socket", custodyIdentity{Mode: unix.S_IFSOCK | 0o600}, unix.S_IFREG, 7, true, true, 0o600, "a socket where a file belongs"},
		{"character device", custodyIdentity{Mode: unix.S_IFCHR | 0o600}, unix.S_IFREG, 7, true, true, 0o600,
			"a device where a file belongs"},
		{"block device", custodyIdentity{Mode: unix.S_IFBLK | 0o600}, unix.S_IFREG, 7, true, true, 0o600,
			"a device where a file belongs"},
		{"folder", custodyIdentity{Mode: unix.S_IFDIR | 0o750}, unix.S_IFREG, 7, true, true, 0o600,
			"a folder where a file belongs"},
		{"file", custodyIdentity{Mode: unix.S_IFREG | 0o600}, unix.S_IFDIR, 7, true, true, 0o750,
			"a file where a folder belongs"},
		{"unknown kind", custodyIdentity{Mode: 0o600}, unix.S_IFREG, 7, true, true, 0o600,
			"another kind of object where a file belongs"},
		{"hard link", custodyIdentity{Device: 7, Mode: unix.S_IFREG | 0o600, Links: 2, UID: 1000, GID: 1001}, unix.S_IFREG, 7, true, true, 0o600,
			"more than one name"},
		{"another owner", custodyIdentity{Device: 7, Mode: unix.S_IFREG | 0o600, Links: 1, UID: 1001, GID: 1001}, unix.S_IFREG, 7, true, true, 0o600,
			"another owner"},
		{"another group", custodyIdentity{Device: 7, Mode: unix.S_IFREG | 0o600, Links: 1, UID: 1000, GID: 1002}, unix.S_IFREG, 7, true, true, 0o600,
			"another group"},
		{"group not checked", custodyIdentity{Device: 7, Mode: unix.S_IFREG | 0o600, Links: 1, UID: 1000, GID: 1002}, unix.S_IFREG, 7, false, true, 0o600,
			"another object in its place"},
		{"another device", custodyIdentity{Device: 8, Mode: unix.S_IFREG | 0o600, Links: 1, UID: 1000, GID: 1001}, unix.S_IFREG, 7, true, true, 0o600,
			"another device"},
		{"another mode", custodyIdentity{Device: 7, Mode: unix.S_IFREG | 0o644, Links: 1, UID: 1000, GID: 1001}, unix.S_IFREG, 7, true, true, 0o600,
			"another mode"},
		{"mode not checked", custodyIdentity{Device: 7, Mode: unix.S_IFREG | 0o644, Links: 1, UID: 1000, GID: 1001}, unix.S_IFREG, 7, false, false, 0o600,
			"another object in its place"},
		{"other object", good, unix.S_IFREG, 7, true, true, 0o600, "another object in its place"},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := describeStageObject(row.observed, row.wantType, owner, row.device, row.checkGID, row.checkMode, row.modeBits)
			if got != row.want {
				t.Fatalf("problem = %q, want %q", got, row.want)
			}
		})
	}
	if got := stageLookupProblem(unix.ENOENT); got != "missing" {
		t.Fatalf("missing lookup = %q", got)
	}
	if got, want := stageLookupProblem(unix.EIO), "it could not be looked at: "+unix.EIO.Error(); got != want {
		t.Fatalf("failed lookup = %q, want %q", got, want)
	}
	if got := stageOpenProblem(-1, "missing", unix.ENOENT, unix.S_IFREG, owner, 7); got != "missing" {
		t.Fatalf("missing open = %q", got)
	}
	if got, want := stageOpenProblem(-1, "unreadable", unix.EIO, unix.S_IFREG, owner, 7),
		"it could not be opened: "+unix.EIO.Error(); got != want {
		t.Fatalf("failed open = %q, want %q", got, want)
	}
	if got := stageFolderBelowRoot("run-1", ""); got != "run-1" {
		t.Fatalf("root folder below stage root = %q", got)
	}
	if got := stageFolderBelowRoot("run-1", "payload"); got != "run-1/payload" {
		t.Fatalf("nested folder below stage root = %q", got)
	}
	if got := stageParentFolder("run-1"); got != "." {
		t.Fatalf("parent of the stage folder = %q", got)
	}
	if got := stageParentFolder("run-1/payload"); got != "run-1" {
		t.Fatalf("parent of a nested folder = %q", got)
	}
}

func TestOperationalStageDirectoryRefusalsLogEachProblem(t *testing.T) {
	for _, row := range []struct {
		name     string
		expected map[string]*custodyExpectedNode
		observed []string
		object   string
		problem  string
		wantErr  string
	}{
		{"an empty name", expectedFileChildren(), []string{""}, "", "a malformed name",
			"staging directory contains a malformed child name"},
		{"a name with a slash", expectedFileChildren(), []string{"bad/name"}, "bad/name", "a malformed name",
			"staging directory contains a malformed child name"},
		{"the same name twice", expectedFileChildren("alpha"), []string{"alpha", "alpha"}, "alpha",
			"the same name twice", "staging directory contains a duplicate child name"},
		{"a missing child", expectedFileChildren("alpha", "beta"), []string{"alpha"}, "beta",
			"missing", "staging directory is missing an expected child"},
	} {
		t.Run(row.name, func(t *testing.T) {
			reader := &scriptedDirectoryEntryReader{entries: scriptedDirectoryEntries(row.observed...)}
			logs := captureOperationalLog(t)
			err := validateExpectedDirectoryEntries("run-1/payload", reader, row.expected, func(string, *custodyExpectedNode) error {
				return nil
			})
			if err == nil || err.Error() != row.wantErr {
				t.Fatalf("directory refusal = %v, want %q", err, row.wantErr)
			}
			t.Logf("refusal: %v", err)
			want := operationalStageLogLine("run-1/payload", row.object, row.problem)
			if got := logs.String(); got != want {
				t.Fatalf("log = %q, want %q", got, want)
			}
		})
	}
}

// The parent of the stages is shared: other runs are staged beside this one at
// any time, also within one check of this stage. That says nothing about this
// run, so the submit completes at once.
func TestOperationalStageChecksIgnoreNeighbours(t *testing.T) {
	f := makeOperationalFixture(t, "")
	calls := 0
	beforeStagingHandoffValidationForTest = func(c *stagingCustody) {
		calls++
		neighbour := filepath.Join(c.stagingRootPath, fmt.Sprintf("neighbour-%d", calls))
		if err := os.Mkdir(neighbour, 0o750); err != nil {
			t.Error(err)
		}
		if calls%2 == 0 {
			if err := os.Remove(neighbour); err != nil {
				t.Error(err)
			}
		}
	}
	defer func() { beforeStagingHandoffValidationForTest = nil }()
	out := f.submit()
	posts, _, _ := f.receiver.counts()
	// The stamp, the marker and the POST each check the stage, and each check
	// compares the parent before and after a neighbour came or went.
	if calls < 6 || out.kind != operationalAccepted || out.operation != reliablesubmit.OperationalAccept ||
		out.write != reliablesubmit.OperationalApplied || posts != 1 {
		t.Fatalf("submit beside %d neighbours: %s posts=%d", calls, operationalResultText(out), posts)
	}
}

// What a neighbour may do beside the stage nobody may do in it, and the shared
// folder must keep its mode. One measurement looks at the start and at the
// end: a change that only one of the two can see refuses the attempt before it
// asks for a stamp. The same key completes once the change is gone.
func TestOperationalStageChangedDuringItsCheckIsRefused(t *testing.T) {
	parentMode := func(root string) (func() error, error) {
		parent := filepath.Dir(root)
		info, err := os.Stat(parent)
		if err != nil {
			return nil, err
		}
		return func() error { return os.Chmod(parent, info.Mode().Perm()) }, os.Chmod(parent, info.Mode().Perm()&^0o011)
	}
	for name, row := range map[string]struct {
		at      int // the look that sees the change; the next look undoes it
		change  func(root string) (undo func() error, err error)
		wantLog func(runID string) string
	}{
		"a new file": {2, func(root string) (func() error, error) {
			extra := filepath.Join(root, "payload", "extra")
			return func() error { return os.Remove(extra) }, os.WriteFile(extra, nil, 0o600)
		}, func(runID string) string {
			return operationalStageLogLine(operationalStageFolder(runID, "payload"), "extra", "a name too many")
		}},
		"new times of the root": {2, func(root string) (func() error, error) {
			return func() error { return nil }, os.Chtimes(root, time.Unix(1, 0), time.Unix(1, 0))
		}, func(runID string) string {
			return operationalStageLogLine(".", runID, "the folder changed during the check")
		}},
		"other bytes in a staged file": {1, func(root string) (func() error, error) {
			path := filepath.Join(root, "payload", "artifact.tar.gz")
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			changed := append(append([]byte(nil), raw[:len(raw)-1]...), raw[len(raw)-1]^1)
			return func() error { return os.WriteFile(path, raw, 0o600) }, os.WriteFile(path, changed, 0o600)
		}, func(runID string) string {
			return operationalStageLogLine(operationalStageFolder(runID, "payload"), "artifact.tar.gz", "its content changed")
		}},
		"the shared folder's mode at the start": {1, parentMode, func(string) string { return "" }},
		"the shared folder's mode at the end":   {2, parentMode, func(string) string { return "" }},
	} {
		t.Run(name, func(t *testing.T) {
			f := makeOperationalFixture(t, "")
			looks, undo := 0, func() error { return errors.New("nothing was changed") }
			runID := ""
			beforeStagingHandoffValidationForTest = func(c *stagingCustody) {
				looks++
				runID = c.runID
				var err error
				switch looks {
				case row.at:
					undo, err = row.change(filepath.Join(c.stagingRootPath, c.runID))
				case row.at + 1:
					err = undo()
				}
				if err != nil {
					t.Error(err)
				}
			}
			defer func() { beforeStagingHandoffValidationForTest = nil }()
			logs := captureOperationalLog(t)
			out := f.submit()
			beforeStagingHandoffValidationForTest = nil
			if state := operationalPrestageStateAt(t, f); looks != row.at || out.reason != reliablesubmit.OperationalIntegrity ||
				out.operation != reliablesubmit.OperationalIntent || state.Stamp || state.Marker || state.Posts != 0 {
				t.Fatalf("a stage changed during its check: looks=%d %s state=%+v", looks, operationalResultText(out), state)
			}
			if got, want := logs.String(), row.wantLog(runID); got != want {
				t.Fatalf("refusal log = %q, want %q", got, want)
			}
			mustOperational(t, undo())
			assertOperationalCompleted(t, f, f.submit(), "the resend")
			if got, want := logs.String(), row.wantLog(runID); got != want {
				t.Fatalf("successful resend changed the refusal log: %q, want %q", got, want)
			}
		})
	}
}

// Another process with the same key may write in the stage only while no
// attempt is alive, and only while the claim has no marker. So the lock of a
// stage that exists is held when the row is read at the cut, and until the
// attempt ends.
func TestOperationalStageIsLockedFromTheCutToTheEnd(t *testing.T) {
	for name, resumed := range map[string]bool{"new stage": false, "stage of a stopped attempt": true} {
		t.Run(name, func(t *testing.T) {
			f, first, _ := stoppedOperationalStage(t, false)
			if !resumed {
				mustOperational(t, os.RemoveAll(filepath.Join(f.domain.realm.staging, first.run)))
			}
			d, other := f.reopen(), f.reopen()
			seen := []string{}
			observe := func(point string) {
				tree := operationalStageTree(t, f)
				stage, err := other.takeOverOperationalStage(first.run)
				switch {
				case stage != nil:
					seen = append(seen, point+" free")
					mustOperational(t, stage.close())
				case err == nil:
					seen = append(seen, point+" none")
				case errors.Is(err, errOperationalStageOccupied):
					seen = append(seen, point+" locked")
				default:
					t.Errorf("%s: %v", point, err)
				}
				if now := operationalStageTree(t, f); errors.Is(err, errOperationalStageOccupied) && now != tree {
					t.Errorf("%s: a claim that found the stage locked changed it:\nbefore:\n%s\nnow:\n%s", point, tree, now)
				}
			}
			d.proof = &operationalHandoffProofHooks{
				beforePrestage:    func() { observe("cut") },
				beforeMaterialize: func() { observe("write") },
				beforeStamp:       func() { observe("stamp") },
				beforeMarker:      func() { observe("marker") },
				beforeEntrySample: func() { observe("post") },
				beforeObservation: func() { observe("observation") },
			}
			out := f.service.handoffOperational(context.Background(), d, d.caller, f.raw)
			assertOperationalCompleted(t, f, out, "the submit")
			observe("end")
			want := "cut locked, write locked, stamp locked, marker locked, post locked, observation locked, end free"
			if !resumed {
				want = strings.Replace(want, "cut locked", "cut none", 1)
			}
			if got := strings.Join(seen, ", "); got != want {
				t.Fatalf("stage lock: %s, want %s", got, want)
			}
		})
	}
}

// Another submit can make the stage after this one's cut found none. This one
// then says pending and changes nothing, also when the other is finished.
func TestOperationalStageMadeByAnotherSubmitFirst(t *testing.T) {
	f, first, root := stoppedOperationalStage(t, false)
	mustOperational(t, os.RemoveAll(root))
	d := f.reopen()
	var tree string
	d.proof = &operationalHandoffProofHooks{beforeStageCreate: func() {
		assertOperationalCompleted(t, f, f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw), "the other submit")
		tree = operationalStageTree(t, f)
	}}
	out := f.service.handoffOperational(context.Background(), d, d.caller, f.raw)
	if out.kind != operationalPending || out.reason != reliablesubmit.OperationalOccupiedReason || out.run != first.run {
		t.Fatalf("the submit that lost the stage: %s", operationalResultText(out))
	}
	if now := operationalStageTree(t, f); tree == "" || now != tree {
		t.Fatalf("the submit that lost the stage changed it:\nbefore:\n%s\nnow:\n%s", tree, now)
	}
	if posts, _, _ := f.receiver.counts(); posts != 1 {
		t.Fatalf("posts=%d", posts)
	}
}

// A claim that an earlier submit finished while this one was on its way to the
// stage is stale at the cut. The stage then belongs to the run that was sent,
// and this submit changes nothing in it. The claim of the stage root itself
// comes before the cut and sets the root's owner and mode, to what they are.
func TestOperationalStageOfASentRunIsNotTouched(t *testing.T) {
	f, first, root := stoppedOperationalStage(t, false)
	d := f.reopen()
	inStage := func() string {
		lines := strings.Split(operationalStageTree(t, f), "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, root+" ") {
				lines[i], _, _ = strings.Cut(line, " changed=")
			}
		}
		return strings.Join(lines, "\n")
	}
	var tree string
	ran := false
	// The claim is qualified once after this submit read its row and before it
	// looks for a stage.
	f.service.operationalProof.evaluated = func(bool) {
		if ran {
			return // the earlier submit's own checks
		}
		ran = true
		winner := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
		if winner.kind != operationalAccepted || winner.run != first.run {
			t.Errorf("the earlier submit: %s", operationalResultText(winner))
		}
		if err := errors.Join(
			os.WriteFile(filepath.Join(root, "run", "result", "output.json"), []byte("{}"), 0o600),
			os.WriteFile(filepath.Join(root, "run", "platform", "es-runtime-support"), []byte("changed by the run"), 0o750)); err != nil {
			t.Error(err)
		}
		tree = inStage()
	}
	out := f.service.handoffOperational(context.Background(), d, d.caller, f.raw)
	if !ran || out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalStaleReason {
		t.Fatalf("the later submit: ran=%t %s", ran, operationalResultText(out))
	}
	if state := operationalPrestageStateAt(t, f); state.Posts != 1 || state.Revision != 6 {
		t.Fatalf("the later submit acted on a finished claim: %+v", state)
	}
	if now := inStage(); now != tree {
		t.Fatalf("the later submit changed the stage of a sent run:\nbefore:\n%s\nnow:\n%s", tree, now)
	}
}

// A claim is stored for one Nomad and one job template. ES set up for another
// one, for example after an upgrade of Nomad, sends nothing for a claim without
// a dispatch record, changes nothing and does not say that it goes on. The
// claim ends when it expires.
func TestOperationalClaimStoredForAnotherNomadDoesNotGoOn(t *testing.T) {
	ctx := context.Background()
	for _, stop := range []struct {
		name string
		at   reliablesubmit.OperationalOperation
	}{
		{"established", reliablesubmit.OperationalEstablish}, {"run assigned", reliablesubmit.OperationalAssign},
		{"intent", reliablesubmit.OperationalIntent}, {"stamped", reliablesubmit.OperationalStamp},
	} {
		for _, other := range []string{"Nomad build", "job template"} {
			t.Run(stop.name+"/another "+other, func(t *testing.T) {
				f, first, seeded := operationalSeedAt(t, stop.at)
				template := f.template
				if other == "job template" {
					f.template = bytes.Replace(template, []byte(`"Stop":false`), []byte(`"Stop":true`), 1)
				}
				domain := changedRealmDomain(t, f, func(realm *operationalRealm) {
					if other == "Nomad build" {
						realm.build[0] ^= 1
					}
					realm.template = sha256.Sum256(operationalFrame([]byte("ESOHJTPL1"), f.template))
				})
				if domain.realm == f.domain.realm {
					t.Fatal("control: the setup did not change")
				}
				f.template = template
				tree := operationalStageTree(t, f)
				out := f.service.handoffOperational(ctx, domain, domain.caller, f.raw)
				assertOperationalRefusal(t, f, seeded, out, reliablesubmit.OperationalIntegrity)
				if now := operationalStageTree(t, f); now != tree {
					t.Fatalf("the refused submit changed the stage:\nbefore:\n%s\nnow:\n%s", tree, now)
				}
				if stop.at == reliablesubmit.OperationalStamp {
					count, _, check := domain.expireOperational(ctx, time.Now().Add(time.Hour), 8)
					expired := f.service.handoffOperational(ctx, domain, domain.caller, f.raw)
					if posts, _, _ := f.receiver.counts(); count != 1 || check.Disposition() != reliablesubmit.OperationalApplied ||
						expired.kind != operationalExpired || expired.expired != reliablesubmit.OperationalExpiredUnknown || posts != 0 {
						t.Fatalf("expired=%d disposition=%d posts=%d %s class=%d", count, check.Disposition(), posts, operationalResultText(expired), expired.expired)
					}
					return
				}
				// Control: under the setup that it was stored for, it goes on.
				again := f.service.handoffOperational(ctx, f.reopen(), f.domain.caller, f.raw)
				assertOperationalCompleted(t, f, again, "the submit under the first setup")
				if first.run != "" && again.run != first.run {
					t.Fatalf("run %q, want %q", again.run, first.run)
				}
			})
		}
	}
}

// The same holds for a claim whose job was sent, also when Nomad accepted it:
// ES set up for another Nomad cannot read what became of it, sends nothing and
// names no run. A claim without a receipt expires as unknown. One with a
// receipt does not expire under this setup, and the setup that it was stored
// for still reads it.
func TestOperationalSentClaimStoredForAnotherNomadIsNotRead(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, mode string
		answer     operationalResultKind
	}{
		{"accepted", "", operationalAccepted}, {"answer unknown", "post-status-500", operationalAmbiguous},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makeOperationalFixture(t, tc.mode)
			first := f.submit()
			sent := operationalPrestageStateAt(t, f)
			if first.kind != tc.answer || sent.Posts != 1 {
				t.Fatalf("control: the first submit: %s state=%+v", operationalResultText(first), sent)
			}
			domain := changedRealmDomain(t, f, func(realm *operationalRealm) { realm.build[0] ^= 1 })
			submit := func(d *operationalDomain) operationalHandoffResult {
				return f.service.handoffOperational(ctx, d, d.caller, f.raw)
			}
			assertOperationalRefusal(t, f, sent, submit(domain), reliablesubmit.OperationalIntegrity)
			count, skips, _ := domain.expireOperational(ctx, time.Now().Add(time.Hour), 8)
			later := submit(domain)
			if tc.answer == operationalAccepted {
				if count != 0 || skips.Total() != 1 {
					t.Fatalf("a claim with a receipt for another Nomad: expired=%d skipped=%d", count, skips.Total())
				}
				assertOperationalRefusal(t, f, sent, later, reliablesubmit.OperationalIntegrity)
				if own := submit(f.reopen()); own.kind != operationalAccepted || own.run != first.run || !own.receipt.Valid() {
					t.Fatalf("control: under the first setup: %s", operationalResultText(own))
				}
			} else if count != 1 || later.kind != operationalExpired || later.expired != reliablesubmit.OperationalExpiredUnknown {
				t.Fatalf("a claim without a receipt: expired=%d, then %s class=%d", count, operationalResultText(later), later.expired)
			}
			if posts, _, _ := f.receiver.counts(); posts != 1 {
				t.Fatalf("%d POSTs for one key", posts)
			}
		})
	}
}

// A power loss at any time after the marker's COMMIT leaves at least what that
// COMMIT synced: the database file. With nothing but that file the next submit
// with the same key finds the marker and sends nothing.
func TestOperationalJobIsSentWithItsMarkerInTheDatabaseFile(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	path := filepath.Join(f.root, "reliable-submit.sqlite3")
	var atSend []byte
	f.domain.proof = &operationalHandoffProofHooks{beforeEntrySample: func() {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Error(err)
		}
		atSend = raw
	}}
	first := f.submit()
	assertOperationalCompleted(t, f, first, "the first submit")
	f.db.SetMaxIdleConns(0) // closes the test's own connections; the next query opens a new one
	mustOperational(t, f.domain.custody.Close())
	others, err := filepath.Glob(path + "-*")
	mustOperational(t, err)
	for _, name := range others {
		mustOperational(t, os.Remove(name))
	}
	mustOperational(t, os.WriteFile(path, atSend, 0o600))
	if state := operationalPrestageStateAt(t, f); state.Revision != 5 || !state.Marker || state.Receipt {
		t.Fatalf("the database file holds no marker when the job is sent: %+v", state)
	}
	out := f.service.handoffOperational(ctx, f.reopen(), f.domain.caller, f.raw)
	assertOperationalCompleted(t, f, out, "the submit after the power loss") // with the one POST of the first submit
	if out.run != first.run {
		t.Fatalf("the submit after the power loss answers for run %q, want %q", out.run, first.run)
	}
}

// Submits with one key at the same time, over a stage that a stopped attempt
// left or over none, send one POST for one run. A submit that finds a live
// attempt says pending.
func TestOperationalStageConcurrentSubmitsSendOnce(t *testing.T) {
	rounds := raceRounds(t, 12)
	kinds := map[string]int{}
	for round := 0; round < rounds; round++ {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			f, first, root := stoppedOperationalStage(t, round%2 == 1)
			if round%3 == 0 {
				mustOperational(t, os.RemoveAll(root))
			}
			const callers = 4
			results := make([]operationalHandoffResult, callers)
			start := make(chan struct{})
			var group sync.WaitGroup
			for i := range results {
				d := f.reopen()
				group.Add(1)
				go func() {
					defer group.Done()
					<-start
					results[i] = f.service.handoffOperational(context.Background(), d, d.caller, f.raw)
				}()
			}
			close(start)
			group.Wait()
			for _, out := range results {
				kinds[operationalResultText(out)]++
				if out.run != "" && out.run != first.run {
					t.Fatalf("a submit answered for another run: %s", operationalResultText(out))
				}
			}
			last := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
			if posts, _, _ := f.receiver.counts(); posts != 1 || last.kind != operationalAccepted || last.run != first.run {
				t.Fatalf("after %d submits at once: posts=%d last=%s", callers, posts, operationalResultText(last))
			}
		})
	}
	t.Logf("results: %v", kinds)
}

func TestClaimRunRootLocksKeyedRootsOnly(t *testing.T) {
	root := physicalTestTempDir(t)
	mustOperational(t, os.Chmod(root, 0o750))
	owner := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
	claim := func(run string, kind runRootClaim) (*stagingCustody, error) {
		t.Helper()
		parent, err := openQualifiedDirectoryExact(root)
		mustOperational(t, err)
		return claimRunRoot(parent, run, owner, kind)
	}
	// An ordinary Submit's root is not locked: a lock on it is free.
	ordinary, err := claim("ordinary", newRunRoot)
	mustOperational(t, err)
	second, err := claim("ordinary", stoppedKeyedRunRoot)
	mustOperational(t, err)
	mustOperational(t, second.close(), ordinary.close())

	held, err := claim("keyed", newKeyedRunRoot)
	mustOperational(t, err)
	if _, err := claim("keyed", newKeyedRunRoot); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("a second new root: %v", err)
	}
	if _, err := claim("keyed", stoppedKeyedRunRoot); !errors.Is(err, runRootBusyError{}) {
		t.Fatalf("a root whose claim is open: %v", err)
	}
	mustOperational(t, held.close())
	taken, err := claim("keyed", stoppedKeyedRunRoot)
	mustOperational(t, err)
	if _, err := claim("keyed", stoppedKeyedRunRoot); !errors.Is(err, runRootBusyError{}) {
		t.Fatalf("a root that was taken over and is open: %v", err)
	}
	mustOperational(t, taken.close())
	if _, err := claim("missing", stoppedKeyedRunRoot); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("a root that does not exist: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("taking over a missing root made it: %v", err)
	}
}

// Only a claim of a stopped attempt's root may use what is there. Every other
// claim makes each of its entries itself.
func TestStagingCustodyReusesEntriesOnlyInATakenOverRoot(t *testing.T) {
	root := physicalTestTempDir(t)
	mustOperational(t, os.Chmod(root, 0o750))
	owner := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
	for _, kind := range []runRootClaim{newRunRoot, newKeyedRunRoot} {
		parent, err := openQualifiedDirectoryExact(root)
		mustOperational(t, err)
		run := fmt.Sprintf("run-%d", kind)
		custody, err := claimRunRoot(parent, run, owner, kind)
		mustOperational(t, err)
		mustOperational(t, os.Mkdir(filepath.Join(root, run, "payload"), 0o750),
			os.WriteFile(filepath.Join(root, run, "file"), []byte("same"), 0o640))
		if err := custody.ensureDirectory("payload", stableStageDirMode); !errors.Is(err, unix.EEXIST) {
			t.Fatalf("claim %d used a folder it did not make: %v", kind, err)
		}
		if err := custody.writeFile("file", []byte("same"), stableStageFileMode); !errors.Is(err, unix.EEXIST) {
			t.Fatalf("claim %d used a file it did not make: %v", kind, err)
		}
		mustOperational(t, custody.close())
	}
	// In a taken-over root, a pipe is no file, and a file of another user or
	// device is refused unchanged. Owner and device are modelled:
	// only root can give a file away or mount one here.
	parent, err := openQualifiedDirectoryExact(root)
	mustOperational(t, err)
	custody, err := claimRunRoot(parent, "run-1", owner, stoppedKeyedRunRoot)
	mustOperational(t, err)
	defer custody.close()
	refused := func(what, name string) {
		t.Helper()
		if fd, err := custody.reopenStagedFile(custody.rootFD, name, name); err == nil || fd != -1 {
			t.Fatalf("%s was used: fd=%d err=%v", what, fd, err)
		}
	}
	mustOperational(t, unix.Mkfifo(filepath.Join(root, "run-1", "pipe"), 0o640))
	refused("a pipe", "pipe")
	custody.owner.UID++
	refused("a file of another user", "file")
	custody.owner.UID--
	custody.rootIdentity.Device++
	refused("a file of another device", "file")
	custody.rootIdentity.Device--
	if raw, err := os.ReadFile(filepath.Join(root, "run-1", "file")); err != nil || string(raw) != "same" {
		t.Fatalf("a refused file was changed: %q %v", raw, err)
	}
	// ES's own file is emptied before it is written, whatever it holds: ext4
	// can lose bytes that are written over the ones of a failed sync.
	fd, err := custody.reopenStagedFile(custody.rootFD, "file", "file")
	mustOperational(t, err)
	defer unix.Close(fd)
	if raw, err := os.ReadFile(filepath.Join(root, "run-1", "file")); err != nil || len(raw) != 0 {
		t.Fatalf("a file to write again still holds %q: %v", raw, err)
	}
}

func assertStageLogLine(t *testing.T, logs *bytes.Buffer, folder string, name string, problem string) {
	t.Helper()
	want := operationalStageLogLine(folder, name, problem)
	if got := logs.String(); got != want {
		t.Fatalf("log = %q, want %q", got, want)
	}
}

func openHeldRootForRefusalLogTest(t *testing.T, custody *stagingCustody) *custodyHeldDirectory {
	t.Helper()
	fd, node, err := custody.openRegisteredDirectoryNode("")
	mustOperational(t, err)
	t.Cleanup(func() { _ = unix.Close(fd) })
	return &custodyHeldDirectory{
		custodyExpectedChild: custodyExpectedChild{name: custody.rootName, node: node},
		fd:                   fd,
		folder:               custody.rootName,
	}
}

func materializedCustodyForRefusalLogTest(t *testing.T) (*stagingCustody, executionPackageLayout, resolvedExecutionMaterial) {
	t.Helper()
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	material := resolvedExecutionMaterial{payloadBytes: []byte("payload"), runtimeSupportBytes: []byte("support")}
	run := resolvedRunProjection{layout: layout}
	_, failure := materializeExecutionInputs(context.Background(), custody, run, material)
	if failure != nil {
		t.Fatalf("materialize staged tests: %+v", failure)
	}
	return custody, layout, material
}

func TestEnsureChildDirectoryMkdirRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
	mustOperational(t, os.Mkdir(layout.payloadStageDir, stableStageDirMode))
	mustOperational(t, os.Chmod(layout.payloadStageDir, stableStageDirMode))
	logs := captureOperationalLog(t)
	err := custody.ensureDirectory("payload", stableStageDirMode)
	if err == nil || !errors.Is(err, unix.EEXIST) || !strings.HasPrefix(err.Error(), "exclusively create staging directory:") {
		t.Fatalf("mkdir refusal = %v", err)
	}
	t.Logf("refusal: %v", err)
	assertStageLogLine(t, logs, runID, "payload", "another object in its place")
}

func TestOpenRegisteredDirectoryNodeRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	t.Run("child replaced", func(t *testing.T) {
		custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		mustOperational(t, custody.ensureDirectory("payload", stableStageDirMode))
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder == runID && name == "payload" {
				stat.Ino++
			}
		}
		logs := captureOperationalLog(t)
		_, _, err := custody.openRegisteredDirectoryNode("payload")
		if err == nil || err.Error() != "staging directory was replaced" {
			t.Fatalf("replaced child refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, runID, "payload", "another object in its place")
	})
	t.Run("child open error", func(t *testing.T) {
		custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		mustOperational(t, custody.ensureDirectory("payload", stableStageDirMode))
		mustOperational(t, os.Remove(layout.payloadStageDir))
		mustOperational(t, os.Symlink("missing", layout.payloadStageDir))
		logs := captureOperationalLog(t)
		_, _, err := custody.openRegisteredDirectoryNode("payload")
		if err == nil {
			t.Fatal("symlinked child was opened")
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, runID, "payload", "a link where a folder belongs")
	})
	t.Run("expected root identity changed", func(t *testing.T) {
		custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		custody.expectedRoot.identity.Inode++
		logs := captureOperationalLog(t)
		_, _, err := custody.openRegisteredDirectoryNode("")
		if err == nil || err.Error() != "staging root expected identity changed" {
			t.Fatalf("expected root identity refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "another object in its place")
	})
	t.Run("nested child replaced", func(t *testing.T) {
		custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		mustOperational(t, custody.ensureDirectory("run", stableStageDirMode))
		mustOperational(t, custody.ensureDirectory("run/platform", stableStageDirMode))
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder == operationalStageFolder(runID, "run") && name == "platform" {
				stat.Ino++
			}
		}
		logs := captureOperationalLog(t)
		_, _, err := custody.openRegisteredDirectoryNode("run/platform")
		if err == nil || err.Error() != "staging directory was replaced" {
			t.Fatalf("nested child refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, operationalStageFolder(runID, "run"), "platform", "another object in its place")
	})
}

func TestClaimRunRootRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	setup := func(t *testing.T) (string, string, executionPlatformStateOwner, *qualifiedDirectory) {
		t.Helper()
		root := physicalTestTempDir(t)
		mustOperational(t, os.Chmod(root, 0o750))
		path := filepath.Join(root, runID)
		mustOperational(t, os.Mkdir(path, stableStageDirMode))
		mustOperational(t, os.Chmod(path, stableStageDirMode))
		parent, err := openQualifiedDirectoryExact(root)
		mustOperational(t, err)
		owner := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
		return root, path, owner, parent
	}
	t.Run("open error after the Fstatat", func(t *testing.T) {
		_, path, owner, parent := setup(t)
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder != "." || name != runID {
				return
			}
			mustOperational(t, os.Rename(path, path+".moved"))
			mustOperational(t, os.Symlink(".", path))
		}
		logs := captureOperationalLog(t)
		custody, err := claimRunRoot(parent, runID, owner, stoppedKeyedRunRoot)
		if custody != nil || err == nil {
			t.Fatalf("claim accepted a symlink: custody=%v err=%v", custody, err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "a link where a folder belongs")
	})
	t.Run("identity changed after the open", func(t *testing.T) {
		_, path, owner, parent := setup(t)
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder != "." || name != runID {
				return
			}
			mustOperational(t, os.Rename(path, path+".moved"))
			mustOperational(t, os.Mkdir(path, stableStageDirMode))
			mustOperational(t, os.Chmod(path, stableStageDirMode))
		}
		logs := captureOperationalLog(t)
		custody, err := claimRunRoot(parent, runID, owner, stoppedKeyedRunRoot)
		if custody != nil || err == nil || err.Error() != "exclusive run staging claim identity changed" {
			t.Fatalf("claim identity refusal: custody=%v err=%v", custody, err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "another object in its place")
	})
	t.Run("owner check fallback", func(t *testing.T) {
		_, _, owner, parent := setup(t)
		calls := 0
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder != "." || name != runID {
				return
			}
			calls++
			if calls == 2 {
				stat.Uid++
			}
		}
		logs := captureOperationalLog(t)
		custody, err := claimRunRoot(parent, runID, owner, stoppedKeyedRunRoot)
		problem := "it could not be looked at: claimed staging root does not belong to the execution roots' owning user"
		if custody != nil || err == nil || err.Error() != "claimed staging root does not belong to the execution roots' owning user" {
			t.Fatalf("claim owner refusal: custody=%v err=%v", custody, err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, problem)
	})
	t.Run("final identity seam", func(t *testing.T) {
		_, _, owner, parent := setup(t)
		calls := 0
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder != "." || name != runID {
				return
			}
			calls++
			if calls == 3 {
				stat.Uid++
			}
		}
		logs := captureOperationalLog(t)
		custody, err := claimRunRoot(parent, runID, owner, stoppedKeyedRunRoot)
		if custody != nil || err == nil || err.Error() != "claimed staging root has an invalid identity" {
			if custody != nil {
				_ = custody.close()
			}
			t.Fatalf("claim final identity refusal: custody=%v err=%v", custody, err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "another owner")
	})
}

func TestEnsureChildDirectoryRegistrationRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
	mustOperational(t, custody.ensureDirectory("shared/path", stableStageDirMode))
	custody.expectedRoot.children["shared"].children["path"].identity.Mode |= 0o4000
	logs := captureOperationalLog(t)
	err := custody.ensureDirectory("shared/path", stableStageDirMode)
	if err == nil || err.Error() != "staging directory registration changed" {
		t.Fatalf("registration refusal = %v", err)
	}
	t.Logf("refusal: %v", err)
	assertStageLogLine(t, logs, operationalStageFolder(runID, "shared"), "path", "another mode")
}

func TestEnsureChildDirectoryReplacedRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
	mustOperational(t, custody.ensureDirectory("payload", stableStageDirMode))
	mustOperational(t, os.Rename(layout.payloadStageDir, layout.payloadStageDir+".moved"))
	mustOperational(t, os.Mkdir(layout.payloadStageDir, stableStageDirMode))
	mustOperational(t, os.Chmod(layout.payloadStageDir, stableStageDirMode))
	logs := captureOperationalLog(t)
	err := custody.ensureDirectory("payload", stableStageDirMode)
	if err == nil || err.Error() != "staging directory was replaced" {
		t.Fatalf("replaced directory refusal = %v", err)
	}
	t.Logf("refusal: %v", err)
	assertStageLogLine(t, logs, runID, "payload", "another object in its place")
}

func TestEnsureChildDirectoryFinalSeamRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
	mustOperational(t, custody.ensureDirectory("payload", stableStageDirMode))
	calls := 0
	t.Cleanup(func() { stagingStatForTest = nil })
	stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
		if folder != runID || name != "payload" {
			return
		}
		calls++
		if calls == 3 {
			stat.Mode = (stat.Mode &^ 0o7777) | 0o700
		}
	}
	logs := captureOperationalLog(t)
	err := custody.ensureDirectory("payload", stableStageDirMode)
	if err == nil || err.Error() != "staging directory has an invalid identity" {
		t.Fatalf("final directory seam refusal = %v", err)
	}
	t.Logf("refusal: %v", err)
	assertStageLogLine(t, logs, runID, "payload", "another mode")
}

func TestCreateFileOpenRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
	mustOperational(t, custody.ensureDirectory("payload", stableStageDirMode))
	path := filepath.Join(layout.payloadStageDir, "file")
	mustOperational(t, os.WriteFile(path, []byte("outside"), stableStageFileMode))
	logs := captureOperationalLog(t)
	err := custody.writeFile("payload/file", []byte("owned"), stableStageFileMode)
	if err == nil || !errors.Is(err, unix.EEXIST) || !strings.HasPrefix(err.Error(), "exclusively create staging file:") {
		t.Fatalf("create file refusal = %v", err)
	}
	t.Logf("refusal: %v", err)
	assertStageLogLine(t, logs, operationalStageFolder(runID, "payload"), "file", "another object in its place")
}

func TestCreateFileFinalSeamRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
	mustOperational(t, custody.ensureDirectory("payload", stableStageDirMode))
	t.Cleanup(func() { stagingStatForTest = nil })
	stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
		if folder == operationalStageFolder(runID, "payload") && name == "file" {
			stat.Mode = (stat.Mode &^ 0o7777) | 0o700
		}
	}
	logs := captureOperationalLog(t)
	err := custody.writeFile("payload/file", []byte("x"), stableStageFileMode)
	if err == nil || err.Error() != "staging file has an invalid identity" {
		t.Fatalf("final file seam refusal = %v", err)
	}
	t.Logf("refusal: %v", err)
	assertStageLogLine(t, logs, operationalStageFolder(runID, "payload"), "file", "another mode")
}

func TestReopenStagedFileSeamRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
	path := filepath.Join(layout.stageRootDir, "file")
	mustOperational(t, os.WriteFile(path, []byte("x"), stableStageFileMode))
	mustOperational(t, os.Chmod(path, stableStageFileMode))
	t.Cleanup(func() { stagingStatForTest = nil })
	stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
		if folder == runID && name == "file" {
			stat.Uid++
		}
	}
	logs := captureOperationalLog(t)
	fd, err := custody.reopenStagedFile(custody.rootFD, "file", "file")
	if err == nil || fd != -1 || err.Error() != "existing staging file has an invalid identity" {
		t.Fatalf("reopen refusal = fd=%d err=%v", fd, err)
	}
	t.Logf("refusal: %v", err)
	assertStageLogLine(t, logs, runID, "file", "another owner")
}

func TestRevalidateDirectoryRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	t.Run("directory changed before validation", func(t *testing.T) {
		custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		held := openHeldRootForRefusalLogTest(t, custody)
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder == "." && name == runID {
				stat.Mode = (stat.Mode &^ 0o7777) | 0o700
			}
		}
		logs := captureOperationalLog(t)
		err := custody.revalidateDirectoryChildren(held)
		if err == nil || err.Error() != "staging directory changed before handoff validation" {
			t.Fatalf("directory entered refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "another mode")
	})
	t.Run("directory identity changed during enumeration", func(t *testing.T) {
		custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		held := openHeldRootForRefusalLogTest(t, custody)
		calls := 0
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder != "." || name != runID {
				return
			}
			calls++
			if calls == 2 {
				stat.Uid++
			}
		}
		logs := captureOperationalLog(t)
		err := custody.revalidateDirectoryChildren(held)
		if err == nil || err.Error() != "staging directory changed before handoff validation" {
			t.Fatalf("directory enumeration refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "another owner")
	})
	t.Run("directory times changed during enumeration", func(t *testing.T) {
		custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		held := openHeldRootForRefusalLogTest(t, custody)
		calls := 0
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder != "." || name != runID {
				return
			}
			calls++
			if calls == 2 {
				stat.Mtim.Sec++
			}
		}
		logs := captureOperationalLog(t)
		err := custody.revalidateDirectoryChildren(held)
		if err == nil || err.Error() != "staging directory changed before handoff validation" {
			t.Fatalf("directory enumeration refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "the folder changed during the check")
	})
	t.Run("finished directory identity changed", func(t *testing.T) {
		custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		held := openHeldRootForRefusalLogTest(t, custody)
		mustOperational(t, unix.Fstat(held.fd, &held.entered))
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder == "." && name == runID {
				stat.Gid++
			}
		}
		logs := captureOperationalLog(t)
		err := custody.revalidateFinishedDirectory(custody.parentFD, held)
		if err == nil || err.Error() != "staging directory changed during handoff validation" {
			t.Fatalf("finished directory refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "another group")
	})
	t.Run("finished directory times changed", func(t *testing.T) {
		custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		held := openHeldRootForRefusalLogTest(t, custody)
		mustOperational(t, unix.Fstat(held.fd, &held.entered))
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder == "." && name == runID {
				stat.Mtim.Sec++
			}
		}
		logs := captureOperationalLog(t)
		err := custody.revalidateFinishedDirectory(custody.parentFD, held)
		if err == nil || err.Error() != "staging directory changed during handoff validation" {
			t.Fatalf("finished directory refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "the folder changed during the check")
	})
	t.Run("finished directory lookup missing", func(t *testing.T) {
		custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		held := openHeldRootForRefusalLogTest(t, custody)
		mustOperational(t, os.Rename(layout.stageRootDir, layout.stageRootDir+".moved"))
		mustOperational(t, unix.Fstat(held.fd, &held.entered))
		logs := captureOperationalLog(t)
		err := custody.revalidateFinishedDirectory(custody.parentFD, held)
		if err == nil || !errors.Is(err, unix.ENOENT) {
			t.Fatalf("finished directory lookup refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "missing")
	})
	t.Run("finished directory visible replaced", func(t *testing.T) {
		custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		held := openHeldRootForRefusalLogTest(t, custody)
		mustOperational(t, os.Rename(layout.stageRootDir, layout.stageRootDir+".moved"))
		mustOperational(t, os.Mkdir(layout.stageRootDir, stableStageDirMode))
		mustOperational(t, os.Chmod(layout.stageRootDir, stableStageDirMode))
		mustOperational(t, unix.Fstat(held.fd, &held.entered))
		logs := captureOperationalLog(t)
		err := custody.revalidateFinishedDirectory(custody.parentFD, held)
		if err == nil || err.Error() != "staging directory was replaced during handoff validation" {
			t.Fatalf("finished directory replacement refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "another object in its place")
	})
	t.Run("finished directory visible identity changed", func(t *testing.T) {
		custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		held := openHeldRootForRefusalLogTest(t, custody)
		mustOperational(t, unix.Fstat(held.fd, &held.entered))
		calls := 0
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder != "." || name != runID {
				return
			}
			calls++
			if calls == 2 {
				stat.Ino++
			}
		}
		logs := captureOperationalLog(t)
		err := custody.revalidateFinishedDirectory(custody.parentFD, held)
		if err == nil || err.Error() != "staging directory was replaced during handoff validation" {
			t.Fatalf("finished directory visible refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "another object in its place")
	})
}

func TestRevalidateExpectedChildAtRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	setup := func(t *testing.T) (*stagingCustody, executionPackageLayout, *custodyExpectedNode) {
		t.Helper()
		custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		mustOperational(t, custody.writeFile("file", []byte("x"), stableStageFileMode))
		return custody, layout, custody.expectedRoot.children["file"]
	}
	t.Run("missing lookup", func(t *testing.T) {
		custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		expected := newCustodyExpectedFile(custodyIdentity{Mode: unix.S_IFREG | stableStageFileMode, Links: 1})
		logs := captureOperationalLog(t)
		_, err := custody.revalidateExpectedChildAt(custody.rootFD, runID, "missing", expected)
		if err == nil || !errors.Is(err, unix.ENOENT) {
			t.Fatalf("missing child refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, runID, "missing", "missing")
	})
	t.Run("visible before object changed", func(t *testing.T) {
		custody, _, expected := setup(t)
		calls := 0
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder != runID || name != "file" {
				return
			}
			calls++
			if calls == 1 {
				stat.Ino++
			}
		}
		logs := captureOperationalLog(t)
		_, err := custody.revalidateExpectedChildAt(custody.rootFD, runID, "file", expected)
		if err == nil || err.Error() != "staging object changed before handoff" {
			t.Fatalf("visible before refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, runID, "file", "another object in its place")
	})
	t.Run("open error after the Fstatat", func(t *testing.T) {
		custody, layout, expected := setup(t)
		path := filepath.Join(layout.stageRootDir, "file")
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder != runID || name != "file" {
				return
			}
			mustOperational(t, os.Remove(path))
			mustOperational(t, os.Symlink("missing", path))
		}
		logs := captureOperationalLog(t)
		_, err := custody.revalidateExpectedChildAt(custody.rootFD, runID, "file", expected)
		if err == nil || !errors.Is(err, unix.ELOOP) {
			t.Fatalf("symlinked child refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, runID, "file", "a link where a file belongs")
	})
	t.Run("opened object changed", func(t *testing.T) {
		custody, layout, expected := setup(t)
		path := filepath.Join(layout.stageRootDir, "file")
		changed := false
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if changed || folder != runID || name != "file" {
				return
			}
			changed = true
			replacement := path + ".new"
			mustOperational(t, os.WriteFile(replacement, []byte("y"), stableStageFileMode))
			mustOperational(t, os.Chmod(replacement, stableStageFileMode))
			mustOperational(t, os.Rename(replacement, path))
		}
		logs := captureOperationalLog(t)
		_, err := custody.revalidateExpectedChildAt(custody.rootFD, runID, "file", expected)
		if err == nil || err.Error() != "staging object changed before handoff" {
			t.Fatalf("opened object refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, runID, "file", "another object in its place")
	})
	t.Run("visible object missing after open", func(t *testing.T) {
		custody, layout, expected := setup(t)
		path := filepath.Join(layout.stageRootDir, "file")
		calls := 0
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder != runID || name != "file" {
				return
			}
			calls++
			if calls == 2 {
				mustOperational(t, os.Remove(path))
			}
		}
		logs := captureOperationalLog(t)
		_, err := custody.revalidateExpectedChildAt(custody.rootFD, runID, "file", expected)
		if err == nil || !errors.Is(err, unix.ENOENT) {
			t.Fatalf("visible object refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, runID, "file", "missing")
	})
	t.Run("visible object changed after open", func(t *testing.T) {
		custody, _, expected := setup(t)
		calls := 0
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if folder != runID || name != "file" {
				return
			}
			calls++
			if calls == 3 {
				stat.Gid++
			}
		}
		logs := captureOperationalLog(t)
		_, err := custody.revalidateExpectedChildAt(custody.rootFD, runID, "file", expected)
		if err == nil || err.Error() != "staging object changed before handoff" {
			t.Fatalf("visible object refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, runID, "file", "another group")
	})
}

func TestVerifyVisibleRootIdentityMissingLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
	mustOperational(t, os.Rename(layout.stageRootDir, layout.stageRootDir+".moved"))
	logs := captureOperationalLog(t)
	err := custody.verifyVisibleRootIdentity()
	if err == nil || !errors.Is(err, unix.ENOENT) {
		t.Fatalf("visible root refusal = %v", err)
	}
	t.Logf("refusal: %v", err)
	assertStageLogLine(t, logs, ".", runID, "missing")
}

func TestVerifyVisibleRootIdentityChangedLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
	calls := 0
	t.Cleanup(func() { stagingStatForTest = nil })
	stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
		if folder != "." || name != runID {
			return
		}
		calls++
		if calls == 2 {
			stat.Ino++
		}
	}
	logs := captureOperationalLog(t)
	err := custody.verifyVisibleRootIdentity()
	if err == nil || err.Error() != "visible staging root no longer names the held root" {
		t.Fatalf("visible root identity refusal = %v", err)
	}
	t.Logf("refusal: %v", err)
	assertStageLogLine(t, logs, ".", runID, "another object in its place")
}

func TestMeasureOperationalStageRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	t.Run("root mode changed before entries", func(t *testing.T) {
		custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), runID)
		mustOperational(t, os.Chmod(layout.stageRootDir, 0o700))
		custody.rootIdentity.Mode = unix.S_IFDIR | 0o700
		custody.expectedRoot.identity.Mode = unix.S_IFDIR | 0o700
		logs := captureOperationalLog(t)
		_, err := measureOperationalStage(custody, resolvedExecutionMaterial{}, [32]byte{1}, layout.runID,
			[32]byte{2}, [32]byte{3}, false)
		if !errors.Is(err, errPrivateReplayUnavailable) {
			t.Fatalf("root mode refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "another mode")
	})
	t.Run("final snapshot identity changed", func(t *testing.T) {
		custody, layout, material := materializedCustodyForRefusalLogTest(t)
		originalSync := custody.syncDirectory
		parentSyncs := 0
		armed := false
		seamCalls := 0
		custody.syncDirectory = func(fd int) error {
			if fd == custody.parentFD {
				parentSyncs++
				if parentSyncs == 2 {
					armed = true
				}
			}
			return originalSync(fd)
		}
		t.Cleanup(func() { stagingStatForTest = nil })
		stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
			if !armed || folder != "." || name != custody.rootName {
				return
			}
			seamCalls++
			if seamCalls != 2 {
				return
			}
			mustOperational(t, os.Chmod(layout.stageRootDir, 0o700))
			armed = false
		}
		logs := captureOperationalLog(t)
		_, err := measureOperationalStage(custody, material, [32]byte{1}, layout.runID,
			[32]byte{2}, [32]byte{3}, false)
		if !errors.Is(err, errPrivateReplayUnavailable) {
			t.Fatalf("final snapshot refusal = %v", err)
		}
		t.Logf("refusal: %v", err)
		assertStageLogLine(t, logs, ".", runID, "another mode")
	})
	measureWithChange := func(t *testing.T, change func(executionPackageLayout) error) (*bytes.Buffer, error) {
		t.Helper()
		custody, layout, material := materializedCustodyForRefusalLogTest(t)
		originalSync := custody.syncDirectory
		changed := false
		custody.syncDirectory = func(fd int) error {
			if fd == custody.parentFD && !changed {
				changed = true
				mustOperational(t, change(layout))
			}
			return originalSync(fd)
		}
		logs := captureOperationalLog(t)
		_, err := measureOperationalStage(custody, material, [32]byte{1}, layout.runID,
			[32]byte{2}, [32]byte{3}, false)
		return logs, err
	}
	for _, row := range []struct {
		name    string
		problem string
		change  func(executionPackageLayout) error
	}{
		{"file replaced by a link", "a link where a file belongs", func(layout executionPackageLayout) error {
			if err := os.Remove(layout.payloadArchivePath); err != nil {
				return err
			}
			return os.Symlink("missing", layout.payloadArchivePath)
		}},
		{"file missing", "missing", func(layout executionPackageLayout) error {
			return os.Remove(layout.payloadArchivePath)
		}},
		{"file grown past the limit", "it changed during the check", func(layout executionPackageLayout) error {
			return os.WriteFile(layout.payloadArchivePath, bytes.Repeat([]byte("x"), 262145), 0o600)
		}},
		{"file with another mode", "another mode", func(layout executionPackageLayout) error {
			return os.Chmod(layout.payloadArchivePath, 0o644)
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			logs, err := measureWithChange(t, row.change)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("staged file refusal = %v", err)
			}
			t.Logf("refusal: %v", err)
			assertStageLogLine(t, logs, operationalStageFolder(runID, "payload"), "artifact.tar.gz", row.problem)
		})
	}
}

func TestOperationalStageEntryRefusalLogs(t *testing.T) {
	runID := "run-0123456789abcdef"
	for _, row := range []struct {
		name    string
		problem string
		change  func(stat *unix.Stat_t)
	}{
		{"directory reported as a file", "a file where a folder belongs", func(stat *unix.Stat_t) {
			stat.Mode = (stat.Mode &^ unix.S_IFMT) | unix.S_IFREG
		}},
		{"directory with another mode", "another mode", func(stat *unix.Stat_t) {
			stat.Mode = (stat.Mode &^ 0o7777) | 0o700
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			custody, _, _ := materializedCustodyForRefusalLogTest(t)
			calls := 0
			t.Cleanup(func() { stagingStatForTest = nil })
			stagingStatForTest = func(folder, name string, stat *unix.Stat_t) {
				if folder != runID || name != "payload" {
					return
				}
				calls++
				if calls == 2 {
					row.change(stat)
				}
			}
			logs := captureOperationalLog(t)
			_, _, err := custody.operationalStageEntry(operationalStageEntry{path: "payload", directory: true, mode: 0o750}, false)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("directory entry refusal = %v", err)
			}
			t.Logf("refusal: %v", err)
			assertStageLogLine(t, logs, runID, "payload", row.problem)
		})
	}
}
