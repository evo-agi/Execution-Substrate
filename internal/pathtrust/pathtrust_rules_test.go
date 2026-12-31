package pathtrust

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/internal/testutil"
)

type SharedTrustRulesLayout struct {
	upper  string
	folder string
	secret string
	state  string
}

func SharedTrustRulesNewLayout(t *testing.T) SharedTrustRulesLayout {
	t.Helper()
	upper := filepath.Join(t.TempDir(), "upper")
	layout := SharedTrustRulesLayout{upper: upper, folder: filepath.Join(upper, "folder")}
	layout.secret = filepath.Join(layout.folder, "secret")
	layout.state = filepath.Join(layout.folder, "state")
	for _, folder := range []string{layout.upper, layout.folder, layout.state} {
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(layout.secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	SharedTrustRulesChmod(t, layout.upper, 0o755)
	SharedTrustRulesChmod(t, layout.folder, 0o755)
	return layout
}

func SharedTrustRulesChmod(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func SharedTrustRulesSymlink(t *testing.T, target, link string) string {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	return link
}

func SharedTrustRulesFile(path string) Path {
	return Path{Name: "tls.key_file", Value: path}
}

func SharedTrustRulesFolder(path string) Path {
	return Path{Name: "storage.root_dir", Value: path, Folder: true}
}

func SharedTrustRulesMade(path string) Path {
	return Path{Name: "execution.staging_root_dir", Value: path, Folder: true, MadeAtStart: true}
}

func SharedTrustRulesRefusal(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; want a refusal containing %q", want)
	}
	t.Logf("refusal: %v", err)
	if !errors.As(err, new(Refusal)) {
		t.Fatalf("got kind %T; want a Refusal", err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("got another refusal; want one containing %q", want)
	}
}

func TestSharedTrustRulesCheckRefusesWriteBitsOnGroupAndOthersSeparately(t *testing.T) {
	ts := []struct {
		name   string
		path   func(SharedTrustRulesLayout) string
		mode   fs.FileMode
		pathOf func(SharedTrustRulesLayout) Path
		want   string
	}{
		{"file group write only", func(l SharedTrustRulesLayout) string { return l.secret }, 0o620,
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "has mode 0620"},
		{"file others write only", func(l SharedTrustRulesLayout) string { return l.secret }, 0o602,
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "has mode 0602"},
		{"file sticky group write only", func(l SharedTrustRulesLayout) string { return l.secret }, 0o620 | fs.ModeSticky,
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "has mode 0620"},
		{"state folder group write only", func(l SharedTrustRulesLayout) string { return l.state }, 0o770,
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFolder(l.state) }, "has mode 0770"},
		{"state folder others write only", func(l SharedTrustRulesLayout) string { return l.state }, 0o707,
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFolder(l.state) }, "has mode 0707"},
		{"sticky state folder group write only", func(l SharedTrustRulesLayout) string { return l.state }, 0o770 | fs.ModeSticky,
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFolder(l.state) }, "sticky bit does not protect"},
		{"sticky state folder others write only", func(l SharedTrustRulesLayout) string { return l.state }, 0o707 | fs.ModeSticky,
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFolder(l.state) }, "sticky bit does not protect"},
		{"parent group write only", func(l SharedTrustRulesLayout) string { return l.folder }, 0o775,
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "above tls.key_file, has mode 0775"},
		{"parent others write only", func(l SharedTrustRulesLayout) string { return l.folder }, 0o757,
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "above tls.key_file, has mode 0757"},
		{"upper group write only", func(l SharedTrustRulesLayout) string { return l.upper }, 0o775,
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "above tls.key_file, has mode 0775"},
		{"upper others write only", func(l SharedTrustRulesLayout) string { return l.upper }, 0o757,
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "above tls.key_file, has mode 0757"},
	}
	for _, test := range ts {
		t.Run("SharedTrustRules "+test.name, func(t *testing.T) {
			layout := SharedTrustRulesNewLayout(t)
			SharedTrustRulesChmod(t, test.path(layout), test.mode)
			err := Service("ARS").Check(test.pathOf(layout))
			SharedTrustRulesRefusal(t, err, test.want)
		})
	}
}

func TestSharedTrustRulesCheckRefusesNonShortestPathForms(t *testing.T) {
	ts := []struct {
		name string
		path func(SharedTrustRulesLayout) Path
	}{
		{"relative", func(SharedTrustRulesLayout) Path { return SharedTrustRulesFile("tls/key.pem") }},
		{"empty", func(SharedTrustRulesLayout) Path { return SharedTrustRulesFile("") }},
		{"trailing slash on folder", func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFolder(l.state + "/") }},
		{"doubled slash", func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.folder + "//secret") }},
		{"dot component", func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.folder + "/./secret") }},
		{"dotdot component", func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.folder + "/state/../secret") }},
		{"dotdot at end", func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFolder(l.folder + "/state/..") }},
	}
	for _, test := range ts {
		t.Run("SharedTrustRules "+test.name, func(t *testing.T) {
			layout := SharedTrustRulesNewLayout(t)
			err := Service("ARS").Check(test.path(layout))
			SharedTrustRulesRefusal(t, err, "is not an absolute path in its shortest form")
		})
	}
}

func TestSharedTrustRulesCheckMissingFolderRules(t *testing.T) {
	ts := []struct {
		name  string
		mode  fs.FileMode
		path  func(SharedTrustRulesLayout) Path
		want  string
		isRef bool
	}{
		{"holder group write only", 0o775, func(l SharedTrustRulesLayout) Path { return SharedTrustRulesMade(l.folder + "/a/b") },
			"above execution.staging_root_dir, has mode 0775", true},
		{"holder others write only", 0o757, func(l SharedTrustRulesLayout) Path { return SharedTrustRulesMade(l.folder + "/a/b") },
			"above execution.staging_root_dir, has mode 0757", true},
		{"sticky holder group write only", 0o770 | fs.ModeSticky, func(l SharedTrustRulesLayout) Path { return SharedTrustRulesMade(l.folder + "/a") },
			"does not exist, and other users can make it first", true},
		{"sticky holder others write only", 0o757 | fs.ModeSticky, func(l SharedTrustRulesLayout) Path { return SharedTrustRulesMade(l.folder + "/a") },
			"does not exist, and other users can make it first", true},
		{"owner-only holder", 0o755, func(l SharedTrustRulesLayout) Path { return SharedTrustRulesMade(l.folder + "/a/b/c") }, "", false},
		{"owner-only sticky holder", 0o755 | fs.ModeSticky, func(l SharedTrustRulesLayout) Path { return SharedTrustRulesMade(l.folder + "/a") }, "", false},
	}
	for _, test := range ts {
		t.Run("SharedTrustRules "+test.name, func(t *testing.T) {
			layout := SharedTrustRulesNewLayout(t)
			SharedTrustRulesChmod(t, layout.folder, test.mode)
			err := Service("ARS").Check(test.path(layout))
			if !test.isRef {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			SharedTrustRulesRefusal(t, err, test.want)
		})
	}
	t.Run("SharedTrustRules missing folder below a link", func(t *testing.T) {
		layout := SharedTrustRulesNewLayout(t)
		link := SharedTrustRulesSymlink(t, layout.folder, layout.upper+"/link")
		err := Service("ARS").Check(SharedTrustRulesMade(link + "/a/b"))
		SharedTrustRulesRefusal(t, err, "above execution.staging_root_dir, is a link")
	})
	t.Run("SharedTrustRules missing folder below a file", func(t *testing.T) {
		layout := SharedTrustRulesNewLayout(t)
		path := SharedTrustRulesMade(layout.secret + "/below")
		err := Service("ARS").Check(path)
		if err == nil || errors.As(err, new(Refusal)) {
			t.Fatalf("got %v, want a file system error that is not a Refusal", err)
		}
		if !strings.HasPrefix(err.Error(), "check "+path.Name+": ") || !strings.Contains(err.Error(), path.Value) {
			t.Fatalf("got %v, want the field and path in a file system error", err)
		}
	})
}

func TestSharedTrustRulesCheckItselfLeavesOutFoldersAboveAndMissingFolder(t *testing.T) {
	layout := SharedTrustRulesNewLayout(t)
	missing := SharedTrustRulesMade(layout.folder + "/a/b")
	if err := Service("ARS").Check(missing); err != nil {
		t.Fatalf("Check refused a missing folder the service makes: %v", err)
	}
	err := Service("ARS").CheckItself(missing)
	if err == nil || errors.As(err, new(Refusal)) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("CheckItself on a missing folder: got %v, want the file system error", err)
	}
	SharedTrustRulesChmod(t, layout.folder, 0o777)
	if err := Service("ARS").CheckItself(SharedTrustRulesFile(layout.secret), SharedTrustRulesFolder(layout.state)); err != nil {
		t.Fatalf("CheckItself looked at a folder above: %v", err)
	}
	SharedTrustRulesChmod(t, layout.secret, 0o620)
	err = Service("ARS").CheckItself(SharedTrustRulesFile(layout.secret))
	SharedTrustRulesRefusal(t, err, "has mode 0620")
}

type SharedTrustRulesFileInfo struct {
	mode fs.FileMode
	sys  any
}

func (i SharedTrustRulesFileInfo) Name() string       { return "secret" }
func (i SharedTrustRulesFileInfo) Size() int64        { return 0 }
func (i SharedTrustRulesFileInfo) Mode() fs.FileMode  { return i.mode }
func (i SharedTrustRulesFileInfo) ModTime() time.Time { return time.Time{} }
func (i SharedTrustRulesFileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i SharedTrustRulesFileInfo) Sys() any           { return i.sys }

func TestSharedTrustRulesOwnerTrustsRootAndOwnUserAndIgnoresGroup(t *testing.T) {
	me := uint32(os.Geteuid())
	otherUser := me + 1
	if otherUser == 0 {
		otherUser = 1
	}
	otherGroup := uint32(os.Geteuid()) + 2
	if otherGroup == 0 {
		otherGroup = 1
	}
	ts := []struct {
		name    string
		info    SharedTrustRulesFileInfo
		want    string
		refused bool
	}{
		{"root user with another group", SharedTrustRulesFileInfo{0o600, &syscall.Stat_t{Uid: 0, Gid: otherGroup}}, "", false},
		{"own user with another group", SharedTrustRulesFileInfo{0o600, &syscall.Stat_t{Uid: me, Gid: otherGroup}}, "", false},
		{"another user", SharedTrustRulesFileInfo{0o600, &syscall.Stat_t{Uid: otherUser, Gid: me}}, "belongs to user", true},
		{"no owner metadata", SharedTrustRulesFileInfo{0o600, "not a Stat_t"}, "cannot read the owner", true},
		{"nil owner metadata", SharedTrustRulesFileInfo{0o600, nil}, "cannot read the owner", true},
	}
	for _, test := range ts {
		t.Run("SharedTrustRules "+test.name, func(t *testing.T) {
			err := Service("ARS").checkOwner("tls.key_file", "/synthetic/secret", test.info)
			if !test.refused {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			SharedTrustRulesRefusal(t, err, test.want)
		})
	}
}

func TestSharedTrustRulesOwnerRefusesAnotherOwnerAndAcceptsAnotherGroupOnDisk(t *testing.T) {
	if !testutil.ContinueAsRoot(t) {
		return
	}
	const other = 65534
	ts := []struct {
		name    string
		change  func(t *testing.T, l SharedTrustRulesLayout)
		path    func(SharedTrustRulesLayout) Path
		want    string
		refused bool
	}{
		{"another user owns the file",
			func(t *testing.T, l SharedTrustRulesLayout) {
				if err := os.Lchown(l.secret, other, 0); err != nil {
					t.Fatal(err)
				}
			},
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "belongs to user 65534", true},
		{"another user owns the state folder",
			func(t *testing.T, l SharedTrustRulesLayout) {
				if err := os.Lchown(l.state, other, 0); err != nil {
					t.Fatal(err)
				}
			},
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFolder(l.state) }, "belongs to user 65534", true},
		{"another user owns a parent folder",
			func(t *testing.T, l SharedTrustRulesLayout) {
				if err := os.Lchown(l.folder, other, 0); err != nil {
					t.Fatal(err)
				}
			},
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "belongs to user 65534", true},
		{"another user owns the folder a missing one goes into",
			func(t *testing.T, l SharedTrustRulesLayout) {
				if err := os.Lchown(l.state, other, 0); err != nil {
					t.Fatal(err)
				}
			},
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesMade(l.state + "/a") }, "belongs to user 65534", true},
		{"another group owns the file",
			func(t *testing.T, l SharedTrustRulesLayout) {
				if err := os.Lchown(l.secret, 0, other); err != nil {
					t.Fatal(err)
				}
			},
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "", false},
		{"another group owns the state folder",
			func(t *testing.T, l SharedTrustRulesLayout) {
				if err := os.Lchown(l.state, 0, other); err != nil {
					t.Fatal(err)
				}
			},
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFolder(l.state) }, "", false},
		{"ES accepts the operator's file as root",
			func(t *testing.T, l SharedTrustRulesLayout) {
				if err := os.Lchown(l.secret, other, 0); err != nil {
					t.Fatal(err)
				}
			},
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "", false},
		{"ES refuses the operator's file directly in a sticky group-writable folder",
			func(t *testing.T, l SharedTrustRulesLayout) {
				if err := os.Chmod(l.folder, 0o770|fs.ModeSticky); err != nil {
					t.Fatal(err)
				}
				if err := os.Lchown(l.secret, other, 0); err != nil {
					t.Fatal(err)
				}
			},
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "belongs to user 65534", true},
		{"ES refuses the operator's file directly in a sticky others-writable folder",
			func(t *testing.T, l SharedTrustRulesLayout) {
				if err := os.Chmod(l.folder, 0o757|fs.ModeSticky); err != nil {
					t.Fatal(err)
				}
				if err := os.Lchown(l.secret, other, 0); err != nil {
					t.Fatal(err)
				}
			},
			func(l SharedTrustRulesLayout) Path { return SharedTrustRulesFile(l.secret) }, "belongs to user 65534", true},
	}
	for _, test := range ts {
		t.Run("SharedTrustRules "+test.name, func(t *testing.T) {
			layout := SharedTrustRulesNewLayout(t)
			test.change(t, layout)
			service := Service("ARS")
			if strings.HasPrefix(test.name, "ES") {
				service = Service("ES")
			}
			err := service.Check(test.path(layout))
			if !test.refused {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			SharedTrustRulesRefusal(t, err, test.want)
		})
	}
}
