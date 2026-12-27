package pathtrust

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"execution-substrate/internal/testutil"
)

const nobody = 65534

// layout is <top>/upper/folder, both 0755, with a file "secret" (0600) and a
// folder "state" (0700) in folder, all of the user the tests run as.
type layout struct{ upper, folder, secret, state string }

func newLayout(t *testing.T) layout {
	t.Helper()
	upper := filepath.Join(t.TempDir(), "upper")
	l := layout{upper: upper, folder: filepath.Join(upper, "folder")}
	l.secret, l.state = filepath.Join(l.folder, "secret"), filepath.Join(l.folder, "state")
	for _, folder := range []string{l.upper, l.folder, l.state} {
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(l.secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	chmod(t, l.upper, 0o755)
	chmod(t, l.folder, 0o755)
	return l
}

func chmod(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) string {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	return link
}

// checkCase is one path and the one line that Check answers with; an empty
// want is an accepted path.
type checkCase struct {
	name string
	path func(t *testing.T, l layout) Path
	want string
}

// runCheckCases holds each case's path to the rule. also, when it is given,
// sees the path and whether the case refuses it.
func runCheckCases(t *testing.T, cases []checkCase, also ...func(t *testing.T, path Path, refused bool)) {
	t.Helper()
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			l := newLayout(t)
			path := test.path(t, l)
			err := Service("ARS").Check(path)
			for _, look := range also {
				look(t, path, test.want != "")
			}
			if test.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			want := strings.NewReplacer("{upper}", l.upper, "{folder}", l.folder, "{secret}", l.secret, "{state}", l.state,
				"{me}", fmt.Sprint(os.Geteuid())).Replace(test.want)
			if err == nil || err.Error() != want {
				t.Fatalf("got  %v\nwant %s", err, want)
			}
			if !errors.As(err, new(Refusal)) {
				t.Fatalf("%v is not a Refusal", err)
			}
		})
	}
}

func file(path string) Path   { return Path{Name: "tls.key_file", Value: path} }
func folder(path string) Path { return Path{Name: "storage.root_dir", Value: path, Folder: true} }
func made(path string) Path {
	return Path{Name: "execution.staging_root_dir", Value: path, Folder: true, MadeAtStart: true}
}

func TestCheckHoldsEveryPathToTheParentFolderRule(t *testing.T) {
	const notAbsolute = " is not an absolute path in its shortest form: write it from / without a trailing slash, a doubled slash, . or .."
	withMode := func(which func(layout) string, mode fs.FileMode, path func(layout) Path) func(*testing.T, layout) Path {
		return func(t *testing.T, l layout) Path {
			chmod(t, which(l), mode)
			return path(l)
		}
	}
	secret := func(l layout) Path { return file(l.secret) }
	state := func(l layout) Path { return folder(l.state) }
	missing := func(l layout) Path { return made(filepath.Join(l.state, "a", "b")) }
	upperOf := func(l layout) string { return l.upper }
	folderOf := func(l layout) string { return l.folder }
	stateOf := func(l layout) string { return l.state }
	secretOf := func(l layout) string { return l.secret }
	plain := func(path func(layout) Path) func(*testing.T, layout) Path {
		return func(_ *testing.T, l layout) Path { return path(l) }
	}

	runCheckCases(t, []checkCase{
		{"a file", plain(secret), ""},
		{"a state folder", plain(state), ""},
		{"a missing folder the service makes", plain(missing), ""},
		{"an existing folder the service would make", plain(func(l layout) Path { return made(l.state) }), ""},
		{"a file its group can read", withMode(secretOf, 0o640, secret), ""},
		{"a state folder its group can read", withMode(stateOf, 0o750, state), ""},

		{"a relative path", plain(func(layout) Path { return file("tls/key.pem") }), `tls.key_file "tls/key.pem"` + notAbsolute},
		{"an empty path", plain(func(layout) Path { return file("") }), `tls.key_file ""` + notAbsolute},
		{"a path with ..", plain(func(l layout) Path { return file(l.folder + "/state/../secret") }), `tls.key_file "{folder}/state/../secret"` + notAbsolute},
		{"a trailing slash", plain(func(l layout) Path { return folder(l.state + "/") }), `storage.root_dir "{state}/"` + notAbsolute},

		{"a file that is a link", func(t *testing.T, l layout) Path { return file(symlink(t, l.secret, l.folder+"/link")) },
			"tls.key_file {folder}/link is a link: name what it points to, by a path with no link"},
		{"a file that is a broken link", func(t *testing.T, l layout) Path { return file(symlink(t, l.folder+"/none", l.folder+"/link")) },
			"tls.key_file {folder}/link is a link: name what it points to, by a path with no link"},
		{"a state folder that is a link", func(t *testing.T, l layout) Path { return folder(symlink(t, l.state, l.folder+"/link")) },
			"storage.root_dir {folder}/link is a link: name what it points to, by a path with no link"},
		{"a folder the service would make that is a broken link", func(t *testing.T, l layout) Path { return made(symlink(t, l.folder+"/none", l.folder+"/link")) },
			"execution.staging_root_dir {folder}/link is a link: name what it points to, by a path with no link"},
		{"a folder for a file", plain(func(l layout) Path { return file(l.state) }), "tls.key_file {state} is not a regular file: name a regular file"},
		{"a FIFO for a file", func(t *testing.T, l layout) Path {
			if err := syscall.Mkfifo(l.folder+"/fifo", 0o600); err != nil {
				t.Fatal(err)
			}
			return file(l.folder + "/fifo")
		}, "tls.key_file {folder}/fifo is not a regular file: name a regular file"},
		{"a file for a folder", plain(func(l layout) Path { return folder(l.secret) }), "storage.root_dir {secret} is not a folder: name a folder"},
		{"a file its group can write", withMode(secretOf, 0o620, secret), "tls.key_file {secret} has mode 0620: remove its group and other write permission (chmod go-w)"},
		{"a file others can write", withMode(secretOf, 0o602, secret), "tls.key_file {secret} has mode 0602: remove its group and other write permission (chmod go-w)"},
		{"a file with the sticky bit that others can write", withMode(secretOf, 0o602|fs.ModeSticky, secret), "tls.key_file {secret} has mode 0602: remove its group and other write permission (chmod go-w)"},
		{"a state folder its group can write", withMode(stateOf, 0o770, state), "storage.root_dir {state} has mode 0770: remove its group and other write permission (chmod go-w)"},
		{"a state folder with the sticky bit that others can write", withMode(stateOf, 0o777|fs.ModeSticky, state), "storage.root_dir {state} is a folder that other users can write, and its sticky bit does not protect the state in it: name a folder that other users cannot write"},
		{"a state folder with the sticky bit that only its owner can write", withMode(stateOf, 0o755|fs.ModeSticky, state), ""},

		{"a parent its group can write", withMode(folderOf, 0o775, secret), "{folder}, above tls.key_file, has mode 0775: its group and others must not write it"},
		{"a parent others can write", withMode(folderOf, 0o757, secret), "{folder}, above tls.key_file, has mode 0757: its group and others must not write it"},
		{"a parent with the sticky bit", withMode(folderOf, 0o777|fs.ModeSticky, secret), ""},
		{"a folder higher up its group can write", withMode(upperOf, 0o775, secret), "{upper}, above tls.key_file, has mode 0775: its group and others must not write it"},
		{"a folder higher up with the sticky bit", withMode(upperOf, 0o777|fs.ModeSticky, secret), ""},
		{"a folder above a state folder that its group can write", withMode(upperOf, 0o775, state), "{upper}, above storage.root_dir, has mode 0775: its group and others must not write it"},
		{"a link above", func(t *testing.T, l layout) Path { return file(symlink(t, l.folder, l.upper+"/link") + "/secret") },
			"{upper}/link, above tls.key_file, is a link: name tls.key_file by a path with no link"},

		{"a missing folder below one its group can write", withMode(folderOf, 0o775, func(l layout) Path { return made(l.folder + "/a/b") }),
			"{folder}, above execution.staging_root_dir, has mode 0775: its group and others must not write it"},
		{"a missing folder in one with the sticky bit", withMode(folderOf, 0o777|fs.ModeSticky, func(l layout) Path { return made(l.folder + "/a/b") }),
			"execution.staging_root_dir {folder}/a/b does not exist, and other users can make it first in {folder}: make it yourself before ARS starts, or name a folder elsewhere"},
		{"a missing folder in one with the sticky bit that only its group can write", withMode(folderOf, 0o770|fs.ModeSticky, func(l layout) Path { return made(l.folder + "/a") }),
			"execution.staging_root_dir {folder}/a does not exist, and other users can make it first in {folder}: make it yourself before ARS starts, or name a folder elsewhere"},
		{"a missing folder whose first one is in one with the sticky bit", withMode(folderOf, 0o777|fs.ModeSticky, func(l layout) Path { return made(l.folder + "/a") }),
			"execution.staging_root_dir {folder}/a does not exist, and other users can make it first in {folder}: make it yourself before ARS starts, or name a folder elsewhere"},
		{"a missing folder below a link", func(t *testing.T, l layout) Path { return made(symlink(t, l.folder, l.upper+"/link") + "/a/b") },
			"{upper}/link, above execution.staging_root_dir, is a link: name execution.staging_root_dir by a path with no link"},
	})
}

// A missing path is an error of the file system, not a refusal, and names
// the field and the first file or folder that is missing; only a folder the
// service makes may be missing.
func TestCheckReportsAMissingPath(t *testing.T) {
	l := newLayout(t)
	for path, missing := range map[Path]string{
		file(l.folder + "/none"):         l.folder + "/none: no such file or directory",
		file(l.folder + "/none/key"):     l.folder + "/none: no such file or directory",
		folder(l.folder + "/none"):       l.folder + "/none: no such file or directory",
		made(l.secret + "/below-a-file"): l.secret + "/below-a-file: not a directory",
	} {
		err := Service("ARS").Check(path)
		if want := "check " + path.Name + ": look at " + missing; err == nil || errors.As(err, new(Refusal)) || err.Error() != want {
			t.Errorf("%+v: got %v, want %s", path, err, want)
		}
	}
}

// CheckAbove gives the error of the file system as it is, so that a caller
// can tell it from a refusal; Check adds the name of the path.
func TestCheckAboveReportsAMissingFolder(t *testing.T) {
	l := newLayout(t)
	below := l.folder + "/none/key"
	itself, err := Service("ES").CheckAbove("the state folder", below)
	if itself != nil || !errors.Is(err, fs.ErrNotExist) || errors.As(err, new(Refusal)) {
		t.Fatalf("CheckAbove: %v, %v", itself, err)
	}
	if err := Service("ES").Check(file(below)); !errors.Is(err, fs.ErrNotExist) || !strings.HasPrefix(err.Error(), "check tls.key_file: ") {
		t.Fatalf("Check: %v", err)
	}
	if itself, err := Service("ES").CheckAbove("the state folder", l.folder+"/none"); itself != nil || err != nil {
		t.Fatalf("CheckAbove of a path that is missing itself: %v, %v", itself, err)
	}
	if itself, err := Service("ES").CheckAbove("the state folder", l.folder+"/"+strings.Repeat("x", 300)); itself != nil || !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Fatalf("CheckAbove of a path that cannot be looked at: %v, %v", itself, err)
	}
}

func TestCheckAboveRefusesAFileAboveThePath(t *testing.T) {
	l := newLayout(t)
	_, err := Service("ES").CheckAbove("the state folder", l.secret+"/state")
	if want := l.secret + ", above the state folder, is not a folder"; !errors.As(err, new(Refusal)) || err.Error() != want {
		t.Fatalf("CheckAbove: %v; want the refusal %q", err, want)
	}
}

// CheckItself judges each path and none of the folders above it.
func TestCheckItselfLooksAtNoFolderAbove(t *testing.T) {
	l := newLayout(t)
	chmod(t, l.folder, 0o777)
	if err := Service("ARS").CheckItself(file(l.secret), folder(l.state)); err != nil {
		t.Fatalf("sound paths in a folder that others can write: %v", err)
	}
	chmod(t, l.state, 0o770)
	want := "storage.root_dir " + l.state + " has mode 0770: remove its group and other write permission (chmod go-w)"
	if err := Service("ARS").CheckItself(file(l.secret), folder(l.state)); !errors.As(err, new(Refusal)) || err.Error() != want {
		t.Fatalf("got  %v\nwant %s", err, want)
	}
}

// Check looks at every path, and answers with the first refusal.
func TestCheckLooksAtEveryPath(t *testing.T) {
	l := newLayout(t)
	good := file(l.secret)
	if err := Service("ES").Check(); err != nil {
		t.Fatalf("no path: %v", err)
	}
	first, second := folder(l.secret), file(l.state)
	if err := Service("ES").Check(good, first, second); err == nil || !strings.Contains(err.Error(), "is not a folder") {
		t.Fatalf("the first refusal: %v", err)
	}
	if err := Service("ES").Check(good, good, second); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Fatalf("the last path: %v", err)
	}
}

// The owner rule with real owners, in the service and in the launchers' host
// check. Giving a file or folder away needs root, so the service's user is
// root here, and nobody is someone else.
func TestCheckRefusesPathsOfAnotherUser(t *testing.T) {
	if !testutil.ContinueAsRoot(t) {
		return
	}
	give := func(which func(layout) string, sticky bool, path func(layout) Path) func(*testing.T, layout) Path {
		return func(t *testing.T, l layout) Path {
			if sticky {
				chmod(t, l.folder, 0o777|fs.ModeSticky)
			}
			if err := os.Lchown(which(l), nobody, nobody); err != nil {
				t.Fatal(err)
			}
			return path(l)
		}
	}
	secret := func(l layout) Path { return file(l.secret) }
	runCheckCases(t, []checkCase{
		{"a parent", give(func(l layout) string { return l.folder }, false, secret),
			"{folder}, above tls.key_file, belongs to user 65534: every folder above it must belong to root or to ARS's user 0"},
		{"a folder higher up", give(func(l layout) string { return l.upper }, false, secret),
			"{upper}, above tls.key_file, belongs to user 65534: every folder above it must belong to root or to ARS's user 0"},
		{"a state folder", give(func(l layout) string { return l.state }, false, func(l layout) Path { return folder(l.state) }),
			"storage.root_dir {state} belongs to user 65534: it must belong to root or to ARS's user 0"},
		{"the folder a missing one goes into", give(func(l layout) string { return l.state }, false, func(l layout) Path { return made(l.state + "/a") }),
			"{state}, above execution.staging_root_dir, belongs to user 65534: every folder above it must belong to root or to ARS's user 0"},
		{"a file in a folder only its owner can write", give(func(l layout) string { return l.secret }, false, secret),
			"tls.key_file {secret} belongs to user 65534: it must belong to root or to ARS's user 0"},
		{"a file in a folder with the sticky bit", give(func(l layout) string { return l.secret }, true, secret),
			"tls.key_file {secret} belongs to user 65534: it must belong to root or to ARS's user 0"},
	}, func(t *testing.T, path Path, refused bool) {
		if path.MadeAtStart {
			return // The launcher makes the folder before it checks.
		}
		group, field, _ := strings.Cut(path.Name, ".")
		config := filepath.Join(t.TempDir(), "ars.json")
		if err := os.WriteFile(config, []byte(fmt.Sprintf(`{%q: {%q: %q}}`, group, field, path.Value)), 0o600); err != nil {
			t.Fatal(err)
		}
		output, code := HostCheck(t, "ars", config, "0", "0")
		if refused && (code != 1 || !strings.Contains(output, " belongs to user 65534: give it to root (")) || !refused && code != 0 {
			t.Fatalf("the launchers' host check: refused: want %v, got exit %d, %s", refused, code, output)
		}
	})
}

// Supported-local: ES runs as root and reads the operator's files. It is the
// one service that then accepts a file of another user, and only where that
// user could not put another file in its place.
func TestCheckAcceptsTheOperatorsFilesForESAsRoot(t *testing.T) {
	if !testutil.ContinueAsRoot(t) {
		return
	}
	l := newLayout(t)
	if err := os.Chown(l.secret, nobody, nobody); err != nil {
		t.Fatal(err)
	}
	refusal := fmt.Sprintf("tls.key_file %s belongs to user %d: it must belong to root or to ", l.secret, nobody)
	if err := Service("ES").Check(file(l.secret)); err != nil {
		t.Errorf("ES: %v", err)
	}
	for _, service := range []Service{"ARS", "EGS", "AGS"} {
		if err := service.Check(file(l.secret)); err == nil || err.Error() != refusal+string(service)+"'s user 0" {
			t.Errorf("%s: got %v, want %s%s's user 0", service, err, refusal, service)
		}
	}
	for _, mode := range []fs.FileMode{0o777, 0o770, 0o757} {
		chmod(t, l.folder, mode|fs.ModeSticky)
		if err := Service("ES").Check(file(l.secret)); err == nil || err.Error() != refusal+"ES's user 0" {
			t.Errorf("ES, in a folder with the sticky bit and mode %o: got %v, want %sES's user 0", mode, err, refusal)
		}
	}
}

// A service that is not root accepts the files and folders of root and its
// own, and refuses those of a third user. The test takes each user's rights
// in turn and gives them back.
func TestCheckAcceptsRootAndTheServicesOwnUser(t *testing.T) {
	if !testutil.ContinueAsRoot(t) {
		return
	}
	l := newLayout(t)
	if err := os.Chown(l.state, nobody, nobody); err != nil {
		t.Fatal(err)
	}
	theirs := filepath.Join(l.folder, "theirs")
	if err := os.WriteFile(theirs, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(theirs, nobody, nobody); err != nil {
		t.Fatal(err)
	}
	// The test's own folders above l.upper belong to root here and must let
	// every user pass.
	for folder := filepath.Dir(l.upper); folder != os.TempDir() && folder != "/"; folder = filepath.Dir(folder) {
		chmod(t, folder, 0o755)
	}
	key := filepath.Join(l.state, "key")
	for _, test := range []struct {
		uid         int
		above, file string
	}{
		{nobody, "<nil>", "<nil>"},
		{
			nobody - 1,
			fmt.Sprintf("%s, above the key, belongs to user %d: every folder above it must belong to root or to ES's user %d", l.state, nobody, nobody-1),
			fmt.Sprintf("tls.key_file %s belongs to user %d: it must belong to root or to ES's user %d", theirs, nobody, nobody-1),
		},
	} {
		if err := syscall.Seteuid(test.uid); err != nil {
			t.Fatal(err)
		}
		_, above := Service("ES").CheckAbove("the key", key)
		theirFile, rootsFile := Service("ES").Check(file(theirs)), Service("ES").Check(file(l.secret))
		if back := syscall.Seteuid(0); back != nil {
			t.Fatal(back)
		}
		if got := fmt.Sprint(above); got != test.above {
			t.Errorf("a folder above, as user %d: got  %s\nwant %s", test.uid, got, test.above)
		}
		if got := fmt.Sprint(theirFile); got != test.file {
			t.Errorf("a file, as user %d: got  %s\nwant %s", test.uid, got, test.file)
		}
		if rootsFile != nil {
			t.Errorf("root's file, as user %d: %v", test.uid, rootsFile)
		}
	}
}

// HostCheck runs the launchers' host check with args and returns what it
// prints and its exit code. services_test.go uses it too.
func HostCheck(t *testing.T, args ...string) (string, int) {
	t.Helper()
	command := exec.Command("python3", append([]string{"-I", "-X", "utf8", testutil.Path("scripts/internal/service_paths_host_check.py")}, args...)...)
	command.Dir = t.TempDir()
	output, err := command.CombinedOutput()
	if err != nil && !errors.As(err, new(*exec.ExitError)) {
		t.Fatal(err)
	}
	return string(output), command.ProcessState.ExitCode()
}
