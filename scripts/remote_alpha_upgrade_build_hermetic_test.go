package scripts_test

import (
	"archive/zip"
	"bytes"
	"debug/buildinfo"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The builds of the service upgrade and the ES upgrade are hermetic by
// construction (check 4 of the AGS upgrade, U93-1 to U93-3): each runs go and
// git in a new build root, with a clone of its own and go folders of its
// own, and judges only what still comes from outside that root. These tests
// pin the parts of that the build tests with the fake go do not: access
// control lists, the clone comparison and git's environment, read through
// the shared build inputs block, and the module download, with the real go.

// upgradeProbePrelude loads the upgrade helper at argv[1] as the module m.
const upgradeProbePrelude = `
import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
`

// upgradeProbe runs body after upgradeProbePrelude for the upgrade helper at
// script, a path of the repository, with args as argv[2:] and env added to
// the test's environment, and returns what it printed, as JSON, into got.
func upgradeProbe(t *testing.T, script, body string, got any, env []string, args ...string) {
	t.Helper()
	cmd := exec.Command("python3", append([]string{"-I", "-B", "-c", upgradeProbePrelude + body, repoPath(script)}, args...)...)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), env...)
	output, err := cmd.Output()
	if err != nil {
		var stderr []byte
		if exitErr, ok := err.(*exec.ExitError); ok {
			stderr = exitErr.Stderr
		}
		t.Fatalf("%v: %s %s", err, output, stderr)
	}
	if err := json.Unmarshal(output, got); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
}

// The git that build runs gets the build's own empty HOME, BUILD_PATH and
// the pinned settings, whatever the caller's HOME (check 4 of the AGS
// upgrade, S94-4).
func TestAGSAndESUpgradesGiveGitTheBuildsOwnHome(t *testing.T) {
	t.Parallel()

	for _, script := range []string{upgradeServicePython, upgradeESPython} {
		t.Run(filepath.Base(script), func(t *testing.T) {
			t.Parallel()

			var got map[string]string
			upgradeProbe(t, script, `print(json.dumps(m.build_git_env("/the/build/home")))`, &got, []string{"HOME=/the/caller/home"})
			want := map[string]string{"HOME": "/the/build/home", "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
			for key, value := range buildGitEnv {
				want[key] = value
			}
			if len(got) != len(want) {
				t.Errorf("git env %v, want %v", got, want)
			}
			for key, value := range want {
				if got[key] != value {
					t.Errorf("git env %s=%q, want %q", key, got[key], value)
				}
			}
		})
	}
}

// A .git below the top of the build's clone is a file or folder the commit
// lacks, as any other: only the clone's own .git at its top is left out of
// the comparison (check 4 of the AGS upgrade, S94-3). The clone is a new
// clone of the commit, so such a .git could only come from go; the probe
// puts one into a repository of the test's and asks clone_tree_problems.
func TestAGSAndESUpgradesRefuseANestedDotGitInTheClone(t *testing.T) {
	t.Parallel()

	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(filepath.Join(repo, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "sub", "a.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "maintenance.auto=false", "-c", "gc.auto=0"}, args...)...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-q", "-m", "fixture")
	const probe = `print(json.dumps(m.clone_tree_problems(sys.argv[2], m.build_git_env(sys.argv[3]))))`
	home := t.TempDir()
	// The subtests share one repository, which the test changes between the two groups, so they stay in order.
	for _, script := range []string{upgradeServicePython, upgradeESPython} {
		t.Run(filepath.Base(script), func(t *testing.T) {
			var got []string
			upgradeProbe(t, script, probe, &got, nil, repo, home)
			if len(got) != 0 {
				t.Fatalf("the commit's own clone: %q", got)
			}
		})
	}
	if err := os.MkdirAll(filepath.Join(repo, "sub", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{filepath.Join("sub", ".git", "config"): "[core]\n", ".github/.git": "gitdir: /elsewhere\n"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(repo, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, script := range []string{upgradeServicePython, upgradeESPython} {
		t.Run(filepath.Base(script)+" with nested .git", func(t *testing.T) {
			var got []string
			upgradeProbe(t, script, probe, &got, nil, repo, home)
			want := []string{".github/.git is not in the commit", "sub/.git/config is not in the commit"}
			sort.Strings(got)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("problems %q, want %q", got, want)
			}
		})
	}
}

// The build reads a macOS access control list from the text acl_to_text
// writes: an entry that allows any right that changes a file, or what a
// folder holds, to an account other than the builder (uid 501 here) and
// root is a problem; a deny entry, an entry with only reading rights and
// an entry for the builder or root are not; and a line it cannot read is a
// problem too, as is a text without the header line acl_to_text writes.
// The id is read from the end of an entry, since a name may hold a colon
// (S95-2 of check 5 of the AGS upgrade), and a rights word acl_to_text does
// not write, or an empty one, is an entry it cannot read, for a deny entry
// too (W93-2 and S96-2 of check 6). The probe runs on every system: it reads
// text only.
func TestAGSAndESUpgradesReadMacOSAccessControlLists(t *testing.T) {
	t.Parallel()

	const uuid = "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C"
	writes := []string{"write", "append", "add_file", "add_subdirectory", "delete", "delete_child", "writeattr", "writeextattr", "writesecurity", "chown"}
	cases := map[string]string{
		"user:" + uuid + ":builder:501:allow,file_inherit,directory_inherit:read,write,append,delete":                "",
		"user:" + uuid + ":root:0:allow:write,chown":                                                                 "",
		"group:" + uuid + ":everyone:12:deny:delete":                                                                 "",
		"group:" + uuid + ":admin:80:allow:read,execute,readattr,readextattr,readsecurity,list,search":               "",
		"group:" + uuid + ":wheel:0:allow:add_file":                                                                  "an entry of its access control list lets another account write (group:" + uuid + ":wheel:0:allow:add_file)",
		"user:" + uuid + ":other:502:allow:read":                                                                     "",
		"not an entry":                                                                                               "its access control list holds an entry build cannot read (not an entry)",
		"user:" + uuid + ":other:502:maybe:write":                                                                    "its access control list holds an entry build cannot read (user:" + uuid + ":other:502:maybe:write)",
		"user:" + uuid + ":other:502:allow,inherited:read":                                                           "",
		"group:" + uuid + ":everyone:12:deny,only_inherit:delete":                                                    "",
		"user:" + uuid + ":other:502:allow,sideways:read":                                                            "its access control list holds an entry build cannot read (user:" + uuid + ":other:502:allow,sideways:read)",
		"user:" + uuid + ":builder:501:allow,directory_inherit:write,append":                                         "",
		"user:" + uuid + ":other:502:allow,limit_inherit:read":                                                       "",
		"user:" + uuid + ":other:502:allow,limit_inherit,only_inherit,file_inherit,directory_inherit,inherited:read": "",
		"user:" + uuid + ":502:allow:write":                                                                          "its access control list holds an entry build cannot read (user:" + uuid + ":502:allow:write)",
		"user:" + uuid + ":a:0:b:502:allow:write":                                                                    "an entry of its access control list lets another account write (user:" + uuid + ":a:0:b:502:allow:write)",
		"user:" + uuid + ":x:501::502:allow:write":                                                                   "an entry of its access control list lets another account write (user:" + uuid + ":x:501::502:allow:write)",
		"user:" + uuid + ":build:er:501:allow:write":                                                                 "",
		"user:" + uuid + ":other:502:allow:read,execute,list,search,readattr,readextattr,readsecurity,synchronize":   "",
		"user:" + uuid + ":other:502:allow:frobnicate":                                                               "its access control list holds an entry build cannot read (user:" + uuid + ":other:502:allow:frobnicate)",
		"user:" + uuid + ":other:502:allow:read,frobnicate":                                                          "its access control list holds an entry build cannot read (user:" + uuid + ":other:502:allow:read,frobnicate)",
		"user:" + uuid + ":builder:501:allow:frobnicate":                                                             "its access control list holds an entry build cannot read (user:" + uuid + ":builder:501:allow:frobnicate)",
		"group:" + uuid + ":everyone:12:deny:frobnicate":                                                             "its access control list holds an entry build cannot read (group:" + uuid + ":everyone:12:deny:frobnicate)",
		"user:" + uuid + ":other:502:allow:":                                                                         "its access control list holds an entry build cannot read (user:" + uuid + ":other:502:allow:)",
		"user:" + uuid + ":other:502:allow:read,,write":                                                              "its access control list holds an entry build cannot read (user:" + uuid + ":other:502:allow:read,,write)",
	}
	for _, right := range writes {
		entry := "user:" + uuid + ":other:502:allow:read," + right
		cases[entry] = "an entry of its access control list lets another account write (" + entry + ")"
		entry = "group:" + uuid + ":everyone:12:allow,directory_inherit:" + right
		cases[entry] = "an entry of its access control list lets another account write (" + entry + ")"
	}
	var texts []string
	var wants []string
	for entry, want := range cases {
		texts = append(texts, "!#acl 1\n"+entry+"\n")
		wants = append(wants, want)
	}
	// An entry that is a problem after ones that are not is still found.
	texts = append(texts, "!#acl 1\ngroup:"+uuid+":everyone:12:deny:delete\nuser:"+uuid+":other:502:allow:delete_child\n", "!#acl 1\n", "")
	wants = append(wants, "an entry of its access control list lets another account write (user:"+uuid+":other:502:allow:delete_child)", "", "")
	// A text without the header line, whose first entry would otherwise be
	// read as the header and skipped.
	texts = append(texts, "user:"+uuid+":other:502:allow:write\n", "!#acl 2\nuser:"+uuid+":other:502:allow:read\n")
	wants = append(wants, "its access control list is not in the form build reads (user:"+uuid+":other:502:allow:write)",
		"its access control list is not in the form build reads (!#acl 2)")
	raw, err := json.Marshal(texts)
	if err != nil {
		t.Fatal(err)
	}
	const probe = `print(json.dumps([m.darwin_acl_write_problem(text, 501) or "" for text in json.loads(sys.argv[2])]))`
	for _, script := range []string{upgradeServicePython, upgradeESPython} {
		t.Run(filepath.Base(script), func(t *testing.T) {
			t.Parallel()

			var got []string
			upgradeProbe(t, script, probe, &got, nil, string(raw))
			if len(got) != len(wants) {
				t.Fatalf("got %d answers for %d lists", len(got), len(wants))
			}
			for i := range wants {
				if got[i] != wants[i] {
					t.Errorf("list %q: %q, want %q", texts[i], got[i], wants[i])
				}
			}
		})
	}
}

// Linux POSIX access control list tags, as the kernel stores them in the
// system.posix_acl_access and system.posix_acl_default attributes.
const (
	aclUserObj  = 0x01
	aclUser     = 0x02
	aclGroupObj = 0x04
	aclMask     = 0x10
	aclOther    = 0x20
	aclNoID     = 0xffffffff
)

// setPosixACL sets the attribute name of path to the POSIX access control
// list of entries ({tag, rights, id}), through Python's os.setxattr, which
// this test binary may lack on the system it is built for.
func setPosixACL(t *testing.T, path, name string, entries ...[3]uint32) {
	t.Helper()
	value := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range entries {
		value = binary.LittleEndian.AppendUint16(value, uint16(entry[0]))
		value = binary.LittleEndian.AppendUint16(value, uint16(entry[1]))
		value = binary.LittleEndian.AppendUint32(value, entry[2])
	}
	cmd := exec.Command("python3", "-I", "-c", "import os, sys\nos.setxattr(sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3]), follow_symlinks=False)",
		path, name, hex.EncodeToString(value))
	cmd.Dir = filepath.Dir(path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("set %s on %s: %v %s", name, path, err, out)
	}
}

// setDefaultACL gives the folder at path a minimal default access control
// list, which what is made in it takes.
func setDefaultACL(t *testing.T, path string) {
	setPosixACL(t, path, "system.posix_acl_default", [3]uint32{aclUserObj, 7, aclNoID}, [3]uint32{aclGroupObj, 5, aclNoID}, [3]uint32{aclOther, 5, aclNoID})
}

// macACL adds the entry to the access control list of path with chmod +a.
func macACL(t *testing.T, path, entry string) {
	t.Helper()
	cmd := exec.Command("/bin/chmod", "+a", entry, path)
	cmd.Dir = filepath.Dir(path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("chmod +a %q %s: %v %s", entry, path, err, out)
	}
	// An entry that denies delete would keep the test's cleanup from
	// removing path, so the list goes first.
	t.Cleanup(func() {
		cmd := exec.Command("/bin/chmod", "-N", path)
		cmd.Dir = filepath.Dir(path)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("chmod -N %s: %v %s", path, err, out)
		}
	})
}

// The build refuses an access control list through which an account other
// than the builder and root could change what it builds from, or what is
// made in the build root: on Linux a default list on any folder it judges
// (an access list's rights for others are bounded by its mask, which is the
// group's bits of the mode the build already judges), and on macOS an entry
// that allows another account a right that writes; and a build root that
// carries any list (check 4 of the AGS upgrade, U93-1). Each system's
// cases run on that system, with its own way of setting a list.
func TestAGSAndESUpgradesRefuseAccessControlListsOthersCouldWriteThrough(t *testing.T) {
	t.Parallel()

	type aclCase struct {
		name string
		set  func(t *testing.T, r *agsBuildRepo) (out string)
		says []string // what stderr holds, with %t for the folder that holds the fixture; none when the build goes through
	}
	var cases []aclCase
	payload := func(t *testing.T) string { return filepath.Join(t.TempDir(), "payload") }
	switch runtime.GOOS {
	case "linux":
		cases = []aclCase{
			{"a default list on the temporary folder", func(t *testing.T, r *agsBuildRepo) string {
				setDefaultACL(t, r.tmp)
				return payload(t)
			}, []string{"the temporary folder: %t/tmp carries a default access control list, which what is made in it takes"}},
			{"a default list on a folder of GOROOT", func(t *testing.T, r *agsBuildRepo) string {
				src := filepath.Join(r.state, "goroot", "src")
				if err := os.Mkdir(src, 0o755); err != nil {
					t.Fatal(err)
				}
				setDefaultACL(t, src)
				return payload(t)
			}, []string{"GOROOT: %t/state/goroot/src carries a default access control list"}},
			{"a default list on a folder of the checkout's .git", func(t *testing.T, r *agsBuildRepo) string {
				setDefaultACL(t, filepath.Join(r.repo, ".git", "objects"))
				return payload(t)
			}, []string{"the checkout: %t/repo/.git/objects carries a default access control list"}},
			{"a default list on the folder the payload folder goes into", func(t *testing.T, r *agsBuildRepo) string {
				drop := filepath.Join(filepath.Dir(r.repo), "drop")
				if err := os.Mkdir(drop, 0o755); err != nil {
					t.Fatal(err)
				}
				setDefaultACL(t, drop)
				return filepath.Join(drop, "payload")
			}, []string{"the payload folder: %t/drop carries a default access control list"}},
			// An access list that gives another account all rights, masked
			// to the group's bits r-x, lets it write nothing.
			{"an access list for another account, masked", func(t *testing.T, r *agsBuildRepo) string {
				setPosixACL(t, r.tmp, "system.posix_acl_access", [3]uint32{aclUserObj, 7, aclNoID}, [3]uint32{aclUser, 7, 4242},
					[3]uint32{aclGroupObj, 5, aclNoID}, [3]uint32{aclMask, 5, aclNoID}, [3]uint32{aclOther, 5, aclNoID})
				if mode := fileMode(t, r.tmp).Perm(); mode != 0o755 {
					t.Fatalf("the temporary folder has mode %v with the list, want 0755", mode)
				}
				return payload(t)
			}, nil},
		}
	case "darwin":
		me, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		cases = []aclCase{
			{"an entry that lets everyone add to the temporary folder", func(t *testing.T, r *agsBuildRepo) string {
				macACL(t, r.tmp, "everyone allow add_file,add_subdirectory")
				return payload(t)
				// acl_to_text names the folder rights add_file and
				// add_subdirectory by the file rights of the same bits.
			}, []string{"the temporary folder: %t/tmp: an entry of its access control list lets another account write (group:", ":everyone:12:allow:write,append)"}},
			{"an entry that lets everyone write a file of GOROOT", func(t *testing.T, r *agsBuildRepo) string {
				version := filepath.Join(r.state, "goroot", "VERSION")
				if err := os.WriteFile(version, []byte("go1.26.12\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				macACL(t, version, "everyone allow write")
				return payload(t)
			}, []string{"GOROOT: %t/state/goroot/VERSION: an entry of its access control list lets another account write (group:"}},
			{"an entry that lets everyone write a file of the checkout's .git", func(t *testing.T, r *agsBuildRepo) string {
				macACL(t, filepath.Join(r.repo, ".git", "HEAD"), "everyone allow write")
				return payload(t)
			}, []string{"the checkout: %t/repo/.git/HEAD: an entry of its access control list lets another account write (group:"}},
			{"entries for the builder, and an entry that denies", func(t *testing.T, r *agsBuildRepo) string {
				macACL(t, r.tmp, me.Username+" allow add_file,add_subdirectory")
				macACL(t, r.tmp, "everyone deny delete")
				return payload(t)
			}, nil},
			// The builder's own entry, which new folders in the temporary
			// folder inherit: the build root then carries a list.
			{"an entry the build root inherits", func(t *testing.T, r *agsBuildRepo) string {
				macACL(t, r.tmp, me.Username+" allow add_file,add_subdirectory,directory_inherit")
				return payload(t)
			}, []string{"the build root: %t/tmp/remote-alpha-build-", " carries an access control list"}},
		}
	default:
		t.Fatalf("no access control list cases for %s", runtime.GOOS)
	}
	for _, script := range []string{upgradeServicePython, upgradeESPython} {
		for _, tc := range cases {
			t.Run(filepath.Base(script)+": "+tc.name, func(t *testing.T) {
				t.Parallel()

				r := newBuildRepo(t, script)
				goBin := r.fakeGo("go1.26.12", r.commit, "false")
				out := tc.set(t, r)
				_, stderr, code := r.build(goBin, out, r.commit)
				requireNoBuildRoot(t, r.tmp)
				if len(tc.says) == 0 {
					if code != 0 {
						t.Fatalf("build: exit %d\n%s", code, stderr)
					}
					return
				}
				for _, part := range tc.says {
					want := strings.ReplaceAll(part, "%t", filepath.Dir(r.repo))
					if code != 1 || !strings.Contains(stderr, "could change what go builds from: ") || !strings.Contains(stderr, want) {
						t.Fatalf("build: exit %d, stderr %q, want %q", code, stderr, want)
					}
				}
				if _, err := os.Lstat(out); err == nil {
					t.Fatalf("a refused build made the payload folder")
				}
			})
		}
	}
}

// The macOS branch of the access control list check, run on any system
// with the platform and the list put in, as text and as bytes (S95-4 of
// check 5 of the AGS upgrade; no other test reaches it on Linux): the build
// root may carry no list at all, and a folder of the inputs no entry that
// lets another account write, whether its text shows a right that writes
// or its bytes hold a generic right that acl_to_text does not print (X93-1
// of check 7).
func TestAGSAndESUpgradesJudgeMacOSListsOnAnySystem(t *testing.T) {
	t.Parallel()

	const uuid = "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C"
	builders := "user:" + uuid + ":builder:501:allow,directory_inherit:write,append"
	others := "group:" + uuid + ":everyone:12:allow:write,append"
	readOnly := "user:" + uuid + ":other:502:allow:read"
	type list struct {
		Text   string `json:"text"`
		Rights uint32 `json:"rights"` // of the one entry in the list's bytes
	}
	lists := []list{{"!#acl 1\n" + builders + "\n", 0x26}, {"!#acl 1\n" + others + "\n", 0x24}, {"", 0},
		{"!#acl 1\n" + readOnly + "\n", 0x2}, {"!#acl 1\n" + readOnly + "\n", 0x00800002}}
	raw, err := json.Marshal(lists)
	if err != nil {
		t.Fatal(err)
	}
	const probe = `
import struct
m.sys.platform = "darwin"
st = os.lstat(os.getcwd())
answers = []
for entry in json.loads(sys.argv[2]):
    ext = b"" if not entry["text"] else (struct.pack("=I16s16sII", 0x012CC16D, bytes(16), bytes(16), 1, 0) +
                                         struct.pack("=16sII", bytes(16), 1, entry["rights"]))
    m.darwin_acl = lambda path, entry=entry, ext=ext: (entry["text"], ext)
    answers.append([m.build_acl_problem("/p", st, 501, any_list=True) or "", m.build_acl_problem("/p", st, 501) or ""])
print(json.dumps(answers))`
	wants := [][2]string{
		{"/p carries an access control list", ""},
		{"/p carries an access control list", "/p: an entry of its access control list lets another account write (" + others + ")"},
		{"", ""},
		{"/p carries an access control list", ""},
		{"/p carries an access control list", "/p: an entry of its access control list holds rights build cannot read (0x00800002)"},
	}
	for _, script := range []string{upgradeServicePython, upgradeESPython} {
		t.Run(filepath.Base(script), func(t *testing.T) {
			t.Parallel()

			var got [][2]string
			upgradeProbe(t, script, probe, &got, nil, string(raw))
			if len(got) != len(wants) {
				t.Fatalf("got %d answers for %d lists", len(got), len(wants))
			}
			for i := range wants {
				if got[i] != wants[i] {
					t.Errorf("list %+v: %q, want %q", lists[i], got[i], wants[i])
				}
			}
		})
	}
}

// macOSACLBytes is a macOS access control list as acl_copy_ext_native
// writes it, in host order: the magic number, the owner's and the group's
// guids, the entry count and the list's flags, then for each entry its
// guid, its flags (1: allow) and rights.
func macOSACLBytes(magic uint32, count int, rights ...uint32) []byte {
	b := binary.NativeEndian.AppendUint32(nil, magic)
	b = append(b, make([]byte, 32)...)
	b = binary.NativeEndian.AppendUint32(b, uint32(count))
	b = binary.NativeEndian.AppendUint32(b, 0)
	for _, r := range rights {
		b = append(b, make([]byte, 16)...)
		b = binary.NativeEndian.AppendUint32(b, 1)
		b = binary.NativeEndian.AppendUint32(b, r)
	}
	return b
}

// The macOS reader judges an entry's rights as bits as well as by their
// text: acl_to_text does not print the generic rights the kernel honours,
// and generic write and generic all grant every right that writes, so any
// bit outside the 14 rights acl_to_text names is a list build cannot read,
// and so are bytes not in the form acl_copy_ext_native writes (X93-1 of
// check 7 of the AGS upgrade). Each of the 32 bits is also judged alone: the
// 14 named ones are read, the 18 others refused (S98-1 of check 8). The
// probe runs on every system: it reads bytes only.
func TestAGSAndESUpgradesReadMacOSAccessControlListBits(t *testing.T) {
	t.Parallel()

	const magic = 0x012CC16D
	const named = 0x00103FFE
	cannot := func(rights uint32) string {
		return fmt.Sprintf("an entry of its access control list holds rights build cannot read (0x%08x)", rights)
	}
	type bitsCase struct {
		name string
		ext  []byte
		want string
	}
	cases := []bitsCase{
		{"no entry", macOSACLBytes(magic, 0), ""},
		{"every named right", macOSACLBytes(magic, 1, 0x00103FFE), ""},
		{"read and synchronize, then write", macOSACLBytes(magic, 2, 0x00100002, 0x4), ""},
		{"read and generic write", macOSACLBytes(magic, 1, 0x00800002), cannot(0x00800002)},
		{"read and generic all", macOSACLBytes(magic, 1, 0x00200002), cannot(0x00200002)},
		{"generic read", macOSACLBytes(magic, 1, 0x01000000), cannot(0x01000000)},
		{"generic execute", macOSACLBytes(magic, 1, 0x00400000), cannot(0x00400000)},
		{"bit 0", macOSACLBytes(magic, 1, 0x1), cannot(0x1)},
		{"bit 14", macOSACLBytes(magic, 1, 0x4000), cannot(0x4000)},
		{"bit 31", macOSACLBytes(magic, 1, 0x80000002), cannot(0x80000002)},
		{"a generic right in the second entry", macOSACLBytes(magic, 2, 0x2, 0x00800000), cannot(0x00800000)},
		{"another magic number", macOSACLBytes(magic+1, 1, 0x2), "its access control list is not in the form build reads (68 bytes)"},
		{"fewer entries than the count", macOSACLBytes(magic, 2, 0x2), "its access control list is not in the form build reads (68 bytes)"},
		{"more entries than the count", macOSACLBytes(magic, 0, 0x00800000), "its access control list is not in the form build reads (68 bytes)"},
		{"no room for the list's flags", macOSACLBytes(magic, 0)[:40], "its access control list is not in the form build reads (40 bytes)"},
		{"no room for the count", macOSACLBytes(magic, 0)[:36], "its access control list is not in the form build reads (36 bytes)"},
	}
	for bit := 0; bit < 32; bit++ {
		rights := uint32(1) << bit
		want := ""
		if rights&named == 0 {
			want = cannot(rights)
		}
		cases = append(cases, bitsCase{fmt.Sprintf("rights bit %d alone", bit), macOSACLBytes(magic, 1, rights), want})
	}
	var hexes []string
	for _, tc := range cases {
		hexes = append(hexes, hex.EncodeToString(tc.ext))
	}
	raw, err := json.Marshal(hexes)
	if err != nil {
		t.Fatal(err)
	}
	const probe = `print(json.dumps([m.darwin_acl_bits_problem(bytes.fromhex(h)) or "" for h in json.loads(sys.argv[2])]))`
	for _, script := range []string{upgradeServicePython, upgradeESPython} {
		t.Run(filepath.Base(script), func(t *testing.T) {
			t.Parallel()

			var got []string
			upgradeProbe(t, script, probe, &got, nil, string(raw))
			if len(got) != len(cases) {
				t.Fatalf("got %d answers for %d lists", len(got), len(cases))
			}
			for i, tc := range cases {
				if got[i] != tc.want {
					t.Errorf("%s: %q, want %q", tc.name, got[i], tc.want)
				}
			}
		})
	}
}

// A folder others can write is refused even with the sticky bit unless that
// is allowed for it, and a link in a path is judged by the folders it leads
// to as well; and on Linux the build root is refused for any list, an access
// list too, while a folder of the inputs only for a default list (an access
// list is held to the group's mode bits). S95-4 of check 5 of the AGS
// upgrade. The lists are Linux's, so on another system only the folders and
// the link are judged.
func TestAGSAndESUpgradesJudgeStickyFoldersLinksAndLinuxLists(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	folder := func(name string, mode os.FileMode) string {
		path := filepath.Join(base, name)
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	withList := folder("withlist", 0o755)
	linux := runtime.GOOS == "linux"
	if linux {
		setPosixACL(t, withList, "system.posix_acl_access", [3]uint32{aclUserObj, 7, aclNoID}, [3]uint32{aclUser, 7, 4242},
			[3]uint32{aclGroupObj, 5, aclNoID}, [3]uint32{aclMask, 5, aclNoID}, [3]uint32{aclOther, 5, aclNoID})
	}
	sticky := folder("sticky", 0o777|os.ModeSticky)
	open := folder("open", 0o755)
	if err := os.Mkdir(filepath.Join(open, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(open, "inner"), link); err != nil {
		t.Fatal(err)
	}
	// The build names the folder the link leads to by its real path, which
	// on macOS is under /private/var, not /var.
	realOpen, err := filepath.EvalSymlinks(open)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal([]string{withList, sticky, link})
	if err != nil {
		t.Fatal(err)
	}
	const probe = `
paths = json.loads(sys.argv[2])
st = os.lstat(paths[0])
me = os.geteuid()
print(json.dumps({
  "list_any": m.build_acl_problem(paths[0], st, me, any_list=True) or "",
  "list_default_only": m.build_acl_problem(paths[0], st, me) or "",
  "sticky_refused": m.build_path_problems(paths[1], me),
  "sticky_allowed": m.build_path_problems(paths[1], me, sticky_ok=True),
  "link": m.build_path_problems(paths[2], me),
}))`
	found := func(problems []string, path, what string) bool {
		for _, p := range problems {
			if strings.HasPrefix(p, path+" ") && strings.Contains(p, what) {
				return true
			}
		}
		return false
	}
	for _, script := range []string{upgradeServicePython, upgradeESPython} {
		t.Run(filepath.Base(script), func(t *testing.T) {
			t.Parallel()

			var got struct {
				ListAny         string   `json:"list_any"`
				ListDefaultOnly string   `json:"list_default_only"`
				StickyRefused   []string `json:"sticky_refused"`
				StickyAllowed   []string `json:"sticky_allowed"`
				Link            []string `json:"link"`
			}
			upgradeProbe(t, script, probe, &got, nil, string(raw))
			if linux && got.ListAny != withList+" carries an access control list" {
				t.Errorf("an access list, any list refused: %q", got.ListAny)
			}
			if linux && got.ListDefaultOnly != "" {
				t.Errorf("an access list, only a default list refused: %q", got.ListDefaultOnly)
			}
			if !found(got.StickyRefused, sticky, "is writable by its group or others") {
				t.Errorf("a sticky folder others can write, not allowed: %q", got.StickyRefused)
			}
			if found(got.StickyAllowed, sticky, "is writable by its group or others") {
				t.Errorf("a sticky folder others can write, allowed: %q", got.StickyAllowed)
			}
			if !found(got.Link, realOpen, "is writable by its group or others") {
				t.Errorf("a link into a folder others can write: %q", got.Link)
			}
		})
	}
}

// The build follows every path it judges one name at a time, as the kernel
// does, and judges every folder and link on the way (RT95-1 of the red-team
// of PR 95): a go program, a GOROOT, a temporary folder, a checkout's .git
// and the folder the payload folder goes into, each reached through two
// links whose middle link lies in a folder others can write, are refused,
// in every carrier of the shared block; so is a path whose "link/../.."
// leaves that folder out of its text and of where it leads. The same
// targets reached through one link in a tight folder pass, and a loop of
// links is refused.
func TestScriptsBuildsJudgeEveryLinkOnTheWay(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	mkdir := func(rel string, mode os.FileMode) {
		path := filepath.Join(base, rel)
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	link := func(rel, target string) {
		if err := os.Symlink(target, filepath.Join(base, rel)); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range []string{"safe", "safe/go", "safe/go/bin", "safe/tmp", "safe/checkout", "safe/checkout/.git",
		"safe/out", "safe/a", "safe/a/b", "safe/y"} {
		mkdir(rel, 0o755)
	}
	for rel, mode := range map[string]os.FileMode{"safe/go/bin/go": 0o755, "safe/checkout/.git/HEAD": 0o644} {
		if err := os.WriteFile(filepath.Join(base, rel), []byte("x\n"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(base, rel), mode); err != nil {
			t.Fatal(err)
		}
	}
	mkdir("open", 0o755)
	for _, name := range []string{"go", "tmp", "checkout", "out"} {
		link("open/"+name, filepath.Join(base, "safe", name))
		link("first-"+name, filepath.Join(base, "open", name))
	}
	link("open/l", filepath.Join(base, "safe/a/b"))
	link("ok-go", filepath.Join(base, "safe/go"))
	link("loop1", filepath.Join(base, "loop2"))
	link("loop2", filepath.Join(base, "loop1"))
	// ".." after a link goes up from where the link led, as the kernel goes
	// (C95-2 and S95-6 of the rechecks of PR 95): f/abs/../x and
	// f/rel/../x reach safe/p/x, which others can write, and not f/x, which
	// is tight, nor safe/p/t/x, which does not exist; the same for the file
	// g. A judge that ignored ".." or took it from the path's text would
	// accept them.
	for _, rel := range []string{"f", "f/x", "safe/p", "safe/p/t", "safe/p/x"} {
		mkdir(rel, 0o755)
	}
	for rel, mode := range map[string]os.FileMode{"f/g": 0o644, "safe/p/g": 0o666} {
		if err := os.WriteFile(filepath.Join(base, rel), []byte("x\n"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(base, rel), mode); err != nil {
			t.Fatal(err)
		}
	}
	link("f/abs", filepath.Join(base, "safe/p/t"))
	link("f/rel", "../safe/p/t")
	// A chain of 41 links in a tight folder, c0 -> c1 -> ... -> c40 -> safe:
	// from c1 the path passes 40 links, from c0 41, one more than Linux
	// follows (macOS follows 32 and refuses a longer path itself, so
	// nothing is reached there through 33 to 40 links).
	mkdir("chain", 0o755)
	for i := 0; i < 40; i++ {
		link(fmt.Sprintf("chain/c%d", i), fmt.Sprintf("c%d", i+1))
	}
	link("chain/c40", filepath.Join(base, "safe"))
	// Others may write the folder that holds the middle links, and
	// safe/p/x.
	for _, rel := range []string{"open", "safe/p/x"} {
		if err := os.Chmod(filepath.Join(base, rel), 0o777); err != nil {
			t.Fatal(err)
		}
	}
	// The build names folders by where it reaches them, which on macOS is
	// under /private/var, not /var.
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(realBase, "open")
	const probe = `
b = sys.argv[2]
me = os.geteuid()
p = lambda rel: os.path.join(b, rel)
print(json.dumps({
  "go program": m.build_path_problems(p("first-go/bin/go"), me, kind="file"),
  "GOROOT": m.build_path_problems(p("first-go"), me, walk=True),
  "temporary folder": m.build_path_problems(p("first-tmp"), me, sticky_ok=True),
  ".git": m.build_path_problems(p("first-checkout/.git"), me, walk=True),
  "payload folder's place": m.build_path_problems(p("first-out"), me, sticky_ok=True),
  "link/../..": m.build_path_problems(p("open/l/../../y"), me),
  "inputs": m.build_input_problems(me, p("first-go"), p("first-tmp"), p("first-checkout"), p("first-out/payload")),
  "one link, tight": m.build_path_problems(p("ok-go/bin/go"), me, kind="file"),
  "one link, tight, walk": m.build_path_problems(p("ok-go"), me, walk=True),
  "dot dot, tight": m.build_path_problems(p("safe/a/../y"), me),
  "loop": m.build_path_problems(p("loop1/x"), me),
  "abs link, dot dot": m.build_path_problems(p("f/abs/../x"), me),
  "rel link, dot dot": m.build_path_problems(p("f/rel/../x"), me),
  "abs link, dot dot, file": m.build_path_problems(p("f/abs/../g"), me, kind="file"),
  "rel link, dot dot, file": m.build_path_problems(p("f/rel/../g"), me, kind="file"),
  "40 links": m.build_path_problems(p("chain/c1/a"), me),
  "41 links": m.build_path_problems(p("chain/c0/a"), me),
}))`
	refusesOpen := func(problems []string, prefix string) bool {
		for _, p := range problems {
			if strings.HasPrefix(p, prefix+open+" ") && strings.Contains(p, "is writable by its group or others") {
				return true
			}
		}
		return false
	}
	for _, script := range sharedBuildBlockCarriers {
		t.Run(filepath.Base(script), func(t *testing.T) {
			t.Parallel()

			var got map[string][]string
			upgradeProbe(t, script, probe, &got, nil, base)
			for _, name := range []string{"go program", "GOROOT", "temporary folder", ".git", "payload folder's place", "link/../.."} {
				if !refusesOpen(got[name], "") {
					t.Errorf("%s reached through a link in a folder others can write, not refused: %q", name, got[name])
				}
			}
			for _, label := range []string{"GOROOT: ", "the temporary folder: ", "the checkout: ", "the payload folder: "} {
				if !refusesOpen(got["inputs"], label) {
					t.Errorf("build_input_problems: %s reached through a link in a folder others can write, not refused: %q", label, got["inputs"])
				}
			}
			for _, name := range []string{"one link, tight", "one link, tight, walk", "dot dot, tight"} {
				if len(got[name]) != 0 {
					t.Errorf("%s: refused: %q", name, got[name])
				}
			}
			if want := filepath.Join(base, "loop1/x") + ": too many symbolic links on the way"; !slices.Contains(got["loop"], want) {
				t.Errorf("a loop of links: %q, want %q", got["loop"], want)
			}
			for name, want := range map[string]string{
				"abs link, dot dot":       filepath.Join(realBase, "safe/p/x") + " is writable by its group or others (0777)",
				"rel link, dot dot":       filepath.Join(realBase, "safe/p/x") + " is writable by its group or others (0777)",
				"abs link, dot dot, file": filepath.Join(realBase, "safe/p/g") + " is writable by its group or others (0666)",
				"rel link, dot dot, file": filepath.Join(realBase, "safe/p/g") + " is writable by its group or others (0666)",
			} {
				if !slices.Equal(got[name], []string{want}) {
					t.Errorf("%s: %q, want only %q", name, got[name], want)
				}
			}
			if len(got["40 links"]) != 0 {
				t.Errorf("a path through 40 links in a tight folder: refused: %q", got["40 links"])
			}
			if want := []string{filepath.Join(base, "chain/c0/a") + ": too many symbolic links on the way"}; !slices.Equal(got["41 links"], want) {
				t.Errorf("a path through 41 links: %q, want %q", got["41 links"], want)
			}
		})
	}
}

// clone_files hands a carrier other files of the commit from the build's
// clone (the deployment's scripts, RT95-2 of the red-team of PR 95): each is
// read once, without following a link, and must be the commit's blob with
// the commit's mode, or the build refuses; a name that is no file of the
// commit is refused too.
func TestScriptsBuildsHandOnOnlyTheCommitsFiles(t *testing.T) {
	t.Parallel()

	const probe = `
import stat
clone, home = sys.argv[2], sys.argv[3]
env = m.build_git_env(home)
p = lambda name: os.path.join(clone, name)
out = {}
def take(label, names):
    try:
        out[label] = {n: [d.decode(), mo.decode()] for n, (d, mo) in m.clone_files(clone, env, names).items()}
    except m.Refusal as exc:
        out[label] = str(exc)
take("as committed", ["a.sh", "sub/b.sh"])
take("no file of the commit", ["c.sh"])
take("a folder of the commit", ["sub"])
with open(p("a.sh"), "a") as f:
    f.write("# changed\n")
take("changed bytes", ["a.sh"])
with open(p("a.sh"), "w") as f:
    f.write("a\n")
os.chmod(p("a.sh"), 0o755)
take("changed mode", ["a.sh"])
os.chmod(p("a.sh"), 0o644)
os.rename(p("a.sh"), p("a.real"))
os.symlink("a.real", p("a.sh"))
take("a link", ["a.sh"])
print(json.dumps(out))`
	clone := t.TempDir()
	if err := os.Chmod(clone, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(clone, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"a.sh": 0o644, "sub/b.sh": 0o755} {
		path := filepath.Join(clone, filepath.FromSlash(name))
		if err := os.WriteFile(path, []byte(filepath.Base(name)[:1]+"\n"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}, {"commit", "-q", "-m", "fixture"}} {
		cmd := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
			"-c", "maintenance.auto=false", "-c", "gc.auto=0"}, args...)...)
		cmd.Dir = clone
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	const changed = "the build's clone changed while go built: a.sh differs from the commit"
	// The subtests share one clone, which each probe changes and the next restores, so they stay in order.
	for _, script := range sharedBuildBlockCarriers {
		t.Run(filepath.Base(script), func(t *testing.T) {
			// Each carrier gets the commit as it is: the probe changes a.sh.
			cmd := exec.Command("git", "checkout", "-q", "-f", "HEAD", "--", ".")
			cmd.Dir = clone
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git checkout: %v %s", err, out)
			}
			_ = os.Remove(filepath.Join(clone, "a.real"))
			if err := os.Chmod(filepath.Join(clone, "a.sh"), 0o644); err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			upgradeProbe(t, script, probe, &got, nil, clone, t.TempDir())
			committed, _ := got["as committed"].(map[string]any)
			want := map[string][]string{"a.sh": {"a\n", "100644"}, "sub/b.sh": {"b\n", "100755"}}
			if len(committed) != len(want) {
				t.Errorf("as committed: %v, want %v", got["as committed"], want)
			}
			for name, w := range want {
				pair, _ := committed[name].([]any)
				if len(pair) != 2 || pair[0] != w[0] || pair[1] != w[1] {
					t.Errorf("as committed: %s is %v, want %v", name, committed[name], w)
				}
			}
			for label, want := range map[string]string{
				"no file of the commit":  "c.sh is not a file of the commit",
				"a folder of the commit": "sub is not a file of the commit",
				"changed bytes":          changed,
				"changed mode":           changed,
			} {
				if got[label] != want {
					t.Errorf("%s: %v, want %q", label, got[label], want)
				}
			}
			if link, _ := got["a link"].(string); !strings.HasPrefix(link, "the build's clone: a.sh: ") {
				t.Errorf("a link: %v, want a refusal that names the build's clone and a.sh", got["a link"])
			}
		})
	}
}

// RT95-4 of the red-team of PR 95: on a macOS volume mounted with ownership
// ignored, every account other than root sees itself as the owner of every
// file (xnu, vnode_attr_handle_uid_and_gid), so the owner check passed
// there for every account. The path judge now reads each volume's statfs
// flags once, by the first folder or file it reaches there, and refuses a
// volume with MNT_IGNORE_OWNERSHIP, or one whose flags it cannot read.
// Here statfs_fields reads crafted bytes in the layout of xnu's
// bsd/sys/mount.h, and the judge runs with stand-ins for statfs; the
// macOS test (remote_alpha_build_volume_ownership_darwin_test.go) reads a
// real disk image mounted with ownership ignored, and one without.
func TestScriptsBuildsRefuseAVolumeThatIgnoresOwnership(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"tree", "tree/a", "tree/a/b", "tree/.git"} {
		if err := os.MkdirAll(filepath.Join(base, rel), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(base, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "tree/a/b/f"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const probe = `
import errno, struct
base = sys.argv[2]
me = os.geteuid()
def raw(flags=0x00201000, bsize=4096, fstype=b"hfs", mnt=b"/Volumes/owners off", size=2168):
    b = bytearray(2168)
    struct.pack_into("=I", b, 0, bsize)
    struct.pack_into("=I", b, 64, flags)
    b[72:72 + len(fstype)] = fstype
    b[88:88 + len(mnt)] = mnt
    return bytes(b[:size]) if size <= 2168 else bytes(b) + b"\0" * (size - 2168)
def fields(**kw):
    try:
        return list(m.statfs_fields(raw(**kw)))
    except ValueError as exc:
        return "ValueError: " + str(exc)
out = {
  "ignores": fields(),
  "keeps": fields(flags=0x00001000),
  "short": fields(size=2160),
  "no block size": fields(bsize=0),
  "type unended": fields(fstype=b"x" * 16),
  "no type": fields(fstype=b""),
  "type not a name": fields(fstype=b"a b"),
  "mount not absolute": fields(mnt=b"Volumes/x"),
  "mount unended": fields(mnt=b"/" * 1024),
}
calls = []
def judge_with(result):
    def fake(path):
        calls.append(path)
        if isinstance(result, Exception):
            raise result
        return result
    m.BUILD_VOLUME_FLAGS = fake
    del calls[:]
    problems = m.build_path_problems(os.path.join(base, "tree"), me, walk=True)
    return {"problems": problems, "calls": len(calls)}
out["judge ignores"] = judge_with((0x00201000, "/Volumes/owners off"))
out["judge keeps"] = judge_with((0x00001000, "/"))
out["judge cannot read"] = judge_with(OSError(errno.EACCES, os.strerror(errno.EACCES), base))
out["judge unreadable layout"] = judge_with(ValueError("f_bsize 0"))
m.BUILD_VOLUME_FLAGS = lambda path: (0x00201000, "/Volumes/owners off")
out["inputs"] = m.build_input_problems(me, os.path.join(base, "tree"), os.path.join(base, "tree"), os.path.join(base, "tree"), os.path.join(base, "tree", "payload"))
print(json.dumps(out))`
	const ignores = "/ lies on a volume that ignores ownership (mounted on /Volumes/owners off), where every account sees itself as the owner of every file"
	for _, script := range sharedBuildBlockCarriers {
		t.Run(filepath.Base(script), func(t *testing.T) {
			t.Parallel()

			var got map[string]any
			upgradeProbe(t, script, probe, &got, nil, base)
			if fmt.Sprint(got["ignores"]) != fmt.Sprint([]any{float64(0x00201000), "/Volumes/owners off"}) {
				t.Errorf("statfs_fields: %v", got["ignores"])
			}
			if fmt.Sprint(got["keeps"]) != fmt.Sprint([]any{float64(0x00001000), "/Volumes/owners off"}) {
				t.Errorf("statfs_fields without the flag: %v", got["keeps"])
			}
			for _, name := range []string{"short", "no block size", "type unended", "no type", "type not a name", "mount not absolute", "mount unended"} {
				if text, _ := got[name].(string); !strings.HasPrefix(text, "ValueError: ") {
					t.Errorf("statfs_fields read a layout that is not statfs's (%s): %v", name, got[name])
				}
			}
			judged := func(name string) ([]string, float64) {
				entry, _ := got[name].(map[string]any)
				list, _ := entry["problems"].([]any)
				problems := make([]string, 0, len(list))
				for _, p := range list {
					problems = append(problems, fmt.Sprint(p))
				}
				calls, _ := entry["calls"].(float64)
				return problems, calls
			}
			// One volume here: its flags are read once, by "/", the first
			// folder reached, and a volume that ignores ownership is said
			// once, however many folders and files the walk reaches on it.
			for name, want := range map[string][]string{
				"judge ignores":           {ignores},
				"judge keeps":             {},
				"judge cannot read":       {"/: whether its volume ignores ownership cannot be read (Permission denied)"},
				"judge unreadable layout": {"/: whether its volume ignores ownership cannot be read (statfs does not read as build reads it: f_bsize 0)"},
			} {
				problems, calls := judged(name)
				if !slices.Equal(problems, want) || calls != 1 {
					t.Errorf("%s: %q after %v reads of statfs, want %q after one", name, problems, calls, want)
				}
			}
			inputs := fmt.Sprint(got["inputs"])
			for _, label := range []string{"GOROOT: ", "the temporary folder: ", "the checkout: ", "the payload folder: "} {
				if !strings.Contains(inputs, label+ignores) {
					t.Errorf("build_input_problems does not refuse %son a volume that ignores ownership: %s", label, inputs)
				}
			}
		})
	}
}

// go_build starts go in a session of its own, so that its process group is
// go's alone, with umask 077, waits 900 s at most, and then kills the whole
// group, children too, and says so; an interrupt while it waits kills the
// group too and reaches the caller (G02, the 11th decision of S95-4; W93-1
// and S96-1 of check 6 of the AGS upgrade); go is reaped before go_build
// returns (OX93-1 of check 7). A kill that finds the group already gone
// (go ended between the wait and the kill) hides neither the refusal nor
// the interrupt, and go reads nothing from the caller's standard input
// (O97-1 and O97-2 of check 7). The probe cuts the real wait to 0.3 s, and
// go is a script that sleeps.
func TestAGSAndESUpgradesRunGoBuildInItsOwnGroupAndKillTheGroup(t *testing.T) {
	t.Parallel()
	// The probe cuts the wait for go to 0.3 s to test the timeout path.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	goBin := filepath.Join(dir, "go")
	if err := os.WriteFile(goBin, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	const probe = `
import errno
calls = {"killpg": []}
procs = []
real_popen = m.subprocess.Popen
class P(real_popen):
    def __init__(self, *args, **kwargs):
        calls["session"] = kwargs.get("start_new_session")
        calls["umask"] = kwargs.get("umask")
        calls["stdin_null"] = kwargs.get("stdin") == m.subprocess.DEVNULL
        super().__init__(*args, **kwargs)
        calls["pid"] = self.pid
        procs.append(self)
    def communicate(self, input=None, timeout=None):
        calls["timeout"] = timeout
        calls["leader"] = os.getpgid(self.pid) == self.pid
        if sys.argv[3].startswith("interrupt"):
            raise KeyboardInterrupt()
        return super().communicate(input, 0.3)
m.subprocess.Popen = P
real_killpg = m.os.killpg
def killpg(pid, sig):
    calls["killpg"].append([pid, int(sig)])
    real_killpg(pid, sig)
    if sys.argv[3].endswith("group gone"):
        raise ProcessLookupError(errno.ESRCH, os.strerror(errno.ESRCH))
m.os.killpg = killpg
out = {"raised": "", "interrupted": False, "other": ""}
try:
    m.go_build(sys.argv[2], dict(os.environ), os.getcwd(), os.path.join(os.getcwd(), "out"), "./cmd/ags")
except m.Refusal as exc:
    out["raised"] = str(exc)
except KeyboardInterrupt:
    out["interrupted"] = True
except BaseException as exc:
    out["other"] = repr(exc)
out["calls"] = calls
out["reaped"] = bool(procs) and procs[0].returncode is not None
print(json.dumps(out))`
	type result struct {
		Raised      string `json:"raised"`
		Interrupted bool   `json:"interrupted"`
		Other       string `json:"other"`
		Reaped      bool   `json:"reaped"`
		Calls       struct {
			Session   bool     `json:"session"`
			Umask     int      `json:"umask"`
			StdinNull bool     `json:"stdin_null"`
			Timeout   int      `json:"timeout"`
			Leader    bool     `json:"leader"`
			Pid       int      `json:"pid"`
			Killpg    [][2]int `json:"killpg"`
		} `json:"calls"`
	}
	for _, script := range []string{upgradeServicePython, upgradeESPython} {
		for _, how := range []string{"limit", "interrupt", "limit, group gone", "interrupt, group gone"} {
			script, how := script, how
			t.Run(filepath.Base(script)+"/"+how, func(t *testing.T) {
				t.Parallel()
				var got result
				upgradeProbe(t, script, probe, &got, nil, goBin, how)
				if got.Other != "" {
					t.Errorf("go_build raised %s, which hid the refusal or the interrupt", got.Other)
				}
				if !got.Calls.StdinNull {
					t.Errorf("go's standard input is not /dev/null")
				}
				if !got.Calls.Session || !got.Calls.Leader {
					t.Errorf("go did not run in a session of its own: session %v, leader %v", got.Calls.Session, got.Calls.Leader)
				}
				if got.Calls.Umask != 0o077 {
					t.Errorf("go ran with umask %o, want 077", got.Calls.Umask)
				}
				if got.Calls.Timeout != 900 {
					t.Errorf("the wait for go was %d s, want 900", got.Calls.Timeout)
				}
				if !got.Reaped {
					t.Errorf("go_build returned before it reaped the go it killed")
				}
				if len(got.Calls.Killpg) != 1 || got.Calls.Killpg[0] != [2]int{got.Calls.Pid, 9} {
					t.Errorf("killpg calls %v, want one of (%d, SIGKILL)", got.Calls.Killpg, got.Calls.Pid)
				}
				switch strings.TrimSuffix(how, ", group gone") {
				case "limit":
					if got.Raised != "go build ./cmd/ags did not finish within 900 s" {
						t.Errorf("refusal %q, want that go did not finish within 900 s", got.Raised)
					}
				case "interrupt":
					if !got.Interrupted || got.Raised != "" {
						t.Errorf("an interrupt while waiting for go: reached the caller %v, refusal %q", got.Interrupted, got.Raised)
					}
				}
			})
		}
	}
}

// moduleZip is the zip of module path at version holding files, laid out as
// go's module proxy protocol serves it.
func moduleZip(t *testing.T, path, version string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, data := range files {
		f, err := w.Create(path + "@" + version + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The build's module cache is new, so go downloads every module the commit
// needs: first from the caller's module download cache as a file:// proxy,
// then from proxy.golang.org, with GOFLAGS=-mod=readonly and GOSUMDB=off, so
// that go takes a module only as the commit's go.sum pins it (check 4 of the
// AGS upgrade, U93-1). This test builds, with the real go, a commit that
// needs a module that only the caller's download cache holds: the build
// takes it; with the module's zip there changed, go refuses it; and with
// the commit's go.sum gone, go refuses to build. The caller's GOROOT names
// a folder that does not exist, which neither go env nor go build gets
// (S95-4 of check 5 of the AGS upgrade). The ES upgrade carries the same
// block (TestAGSAndESUpgradesCheckTheBuildInputsAlike).
func TestAGSUpgradeBuildTakesModulesOnlyAsGoSumPinsThem(t *testing.T) {
	t.Parallel()

	const dep, version = "example.invalid/dep", "v1.0.0"
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	if goBin, err = filepath.Abs(goBin); err != nil {
		t.Fatal(err)
	}
	goBin = privateGo(t, goBin)
	// A proxy folder of the test's that serves the module.
	proxy := t.TempDir()
	at := filepath.Join(proxy, filepath.FromSlash(dep), "@v")
	if err := os.MkdirAll(at, 0o755); err != nil {
		t.Fatal(err)
	}
	modFile := "module " + dep + "\n\ngo 1.26\n"
	for name, data := range map[string][]byte{"list": []byte(version + "\n"), version + ".info": []byte(`{"Version":"` + version + `","Time":"2026-01-01T00:00:00Z"}`),
		version + ".mod": []byte(modFile),
		version + ".zip": moduleZip(t, dep, version, map[string]string{"go.mod": modFile, "dep.go": "package dep\n\nconst Name = \"dep\"\n"})} {
		if err := os.WriteFile(filepath.Join(at, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The checkout: a module that needs it.
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(base, "repo")
	files := map[string]string{
		"go.mod":          "module execution-substrate\n\ngo 1.26.12\n\nrequire " + dep + " " + version + "\n",
		"cmd/ags/main.go": "package main\n\nimport \"" + dep + "\"\n\nfunc main() { println(dep.Name) }\n",
		"scripts/internal/agsconfigcheck/main.go": "package main\n\nfunc main() {}\n",
		filepath.FromSlash(upgradeServicePython):  mustRead(t, repoPath(upgradeServicePython)),
	}
	for name, data := range files {
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// go mod tidy writes go.sum from the proxy, through the caller's module
	// cache, whose download cache then holds the module. -modcacherw leaves
	// that cache writable, so that the test's cleanup can remove it when the
	// test does not run as root.
	modcache := filepath.Join(t.TempDir(), "gomodcache")
	goEnv := []string{"GOWORK=off", "GOENV=off", "GOTOOLCHAIN=local", "GOFLAGS=-modcacherw", "GOSUMDB=off", "GONOSUMDB=", "GOPRIVATE=", "GONOPROXY=",
		"GOPROXY=file://" + proxy, "GOMODCACHE=" + modcache, "GOCACHE=" + filepath.Join(t.TempDir(), "gocache"), "GOPATH=" + filepath.Join(t.TempDir(), "gopath")}
	tidy := exec.Command(goBin, "mod", "tidy")
	tidy.Dir = repo
	tidy.Env = append(os.Environ(), goEnv...)
	if out, err := tidy.CombinedOutput(); err != nil {
		t.Fatalf("go mod tidy: %v\n%s", err, out)
	}
	sum := mustRead(t, filepath.Join(repo, "go.sum"))
	if !strings.Contains(sum, dep+" "+version+" h1:") {
		t.Fatalf("go.sum %q does not pin %s", sum, dep)
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "maintenance.auto=false", "-c", "gc.auto=0"}, args...)...)
		cmd.Dir = repo
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-q", "-m", "fixture")
	commit := git("rev-parse", "HEAD")
	dropGroupAndOtherWrite(t, repo)
	tmp := t.TempDir()
	if err := os.Chmod(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(modcache, "cache", "download")
	before := treeListing(t, seed)
	build := func(commit string) (string, string, int) {
		t.Helper()
		out := filepath.Join(t.TempDir(), "payload")
		cmd := exec.Command("python3", "-I", "-B", filepath.Join(repo, filepath.FromSlash(upgradeServicePython)), "build", "--service", "ags", "--out", out, "--commit", commit, "--go", goBin)
		cmd.Dir = t.TempDir()
		cmd.Env = append(os.Environ(), "GOMODCACHE="+modcache, "GOPATH=", "TMPDIR="+tmp, "HOME="+t.TempDir(), "GOROOT="+filepath.Join(base, "no-such-goroot"))
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		code := 0
		if err := cmd.Run(); err != nil {
			exitErr, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatal(err)
			}
			code = exitErr.ExitCode()
		}
		requireNoBuildRoot(t, tmp)
		return out, stderr.String(), code
	}

	out, stderr, code := build(commit)
	if code != 0 {
		t.Fatalf("build: exit %d\n%s", code, stderr)
	}
	info, err := buildinfo.ReadFile(filepath.Join(out, "ags"))
	if err != nil {
		t.Fatal(err)
	}
	var pinned string
	for _, line := range strings.Split(sum, "\n") {
		if fields := strings.Fields(line); len(fields) == 3 && fields[0] == dep && fields[1] == version {
			pinned = fields[2]
		}
	}
	if len(info.Deps) != 1 || info.Deps[0].Path != dep || info.Deps[0].Version != version || info.Deps[0].Sum != pinned {
		t.Fatalf("ags was built with %+v, want %s %s %s", info.Deps, dep, version, pinned)
	}
	if after := treeListing(t, seed); after != before {
		t.Fatalf("the build changed the caller's module download cache:\n%s\nwas\n%s", after, before)
	}

	// The module's zip in the caller's download cache, which go made
	// read-only, changed.
	zipPath := filepath.Join(seed, filepath.FromSlash(dep), "@v", version+".zip")
	if err := os.Chmod(filepath.Dir(zipPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(zipPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zipPath, moduleZip(t, dep, version, map[string]string{"go.mod": modFile, "dep.go": "package dep\n\nconst Name = \"changed\"\n"}), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := build(commit); code != 1 || !strings.Contains(stderr, "go build ./cmd/ags failed: ") ||
		!strings.Contains(stderr, "verifying "+dep+"@"+version+": checksum mismatch") {
		t.Fatalf("build with a changed module zip: exit %d\n%s", code, stderr)
	}

	// A commit without go.sum: go does not add what is missing.
	git("rm", "-q", "go.sum")
	git("commit", "-q", "-m", "no go.sum")
	dropGroupAndOtherWrite(t, repo)
	if _, stderr, code := build(git("rev-parse", "HEAD")); code != 1 || !strings.Contains(stderr, "go build ./cmd/ags failed: ") ||
		!strings.Contains(stderr, "missing go.sum entry") {
		t.Fatalf("build of a commit without go.sum: exit %d\n%s", code, stderr)
	}
}

// A checkout made with git clone --depth builds: the build's clone fetches
// the commit at depth 1, so that it has a shallow file of its own and go's
// VCS stamp, which reads only the commit, works (S95-1 of check 5 of the AGS
// upgrade). The go here is a wrapper of the real go that records, after
// each go build, what go's telemetry folder in its HOME holds: only the
// mode file that go telemetry off wrote, so go build wrote no counter file
// and started no telemetry process in the root (V93-3 of check 5).
func TestAGSUpgradeBuildTakesAShallowCheckoutWithGoTelemetryOff(t *testing.T) {
	t.Parallel()

	realGo, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	if realGo, err = filepath.Abs(realGo); err != nil {
		t.Fatal(err)
	}
	realGo = privateGo(t, realGo)
	record := filepath.Join(t.TempDir(), "telemetry")
	goBin := filepath.Join(t.TempDir(), "go")
	wrapper := fmt.Sprintf("#!/bin/bash\n%q \"$@\"\ncode=$?\nif [ \"$1\" = build ]; then\n"+
		"  for dir in \"$HOME/.config/go/telemetry\" \"$HOME/Library/Application Support/go/telemetry\"; do\n"+
		"    if [ -d \"$dir\" ]; then ls -A \"$dir\" | tr '\\n' ' ' >> %q; fi\n  done\n  echo >> %q\nfi\nexit $code\n", realGo, record, record)
	if err := os.WriteFile(goBin, []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(goBin, 0o755); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(base, "repo")
	write := func(name, data string) {
		t.Helper()
		path := filepath.Join(repo, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
			"-c", "maintenance.auto=false", "-c", "gc.auto=0"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write("go.mod", "module execution-substrate\n\ngo 1.26.12\n")
	write("cmd/ags/main.go", "package main\n\nfunc main() {}\n")
	write("scripts/internal/agsconfigcheck/main.go", "package main\n\nfunc main() {}\n")
	write(upgradeServicePython, mustRead(t, repoPath(upgradeServicePython)))
	git(repo, "init", "-q")
	git(repo, "add", ".")
	git(repo, "commit", "-q", "-m", "one")
	write("cmd/ags/main.go", "package main\n\nfunc main() { println(1) }\n")
	git(repo, "commit", "-q", "-am", "two")
	shallow := filepath.Join(base, "shallow")
	git(base, "clone", "-q", "--depth", "1", "file://"+repo, shallow)
	if git(shallow, "rev-parse", "--is-shallow-repository") != "true" {
		t.Fatal("the checkout is not shallow")
	}
	dropGroupAndOtherWrite(t, shallow)
	commit := git(shallow, "rev-parse", "HEAD")
	tmp := t.TempDir()
	if err := os.Chmod(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "payload")
	cmd := exec.Command("python3", "-I", "-B", filepath.Join(shallow, filepath.FromSlash(upgradeServicePython)), "build", "--service", "ags", "--out", out, "--commit", commit, "--go", goBin)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "GOMODCACHE="+t.TempDir(), "GOPATH=", "TMPDIR="+tmp, "HOME="+t.TempDir())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("build of a shallow checkout: %v\n%s", err, stderr.String())
	}
	requireNoBuildRoot(t, tmp)
	info, err := buildinfo.ReadFile(filepath.Join(out, "ags"))
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{}
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	if settings["vcs.revision"] != commit || settings["vcs.modified"] != "false" {
		t.Errorf("ags carries %v, want the commit %s, unmodified", info.Settings, commit)
	}
	if held := mustRead(t, record); held != "mode \nmode \n" {
		t.Errorf("after the two go builds go's telemetry folder held %q, want only its mode file", held)
	}
}
