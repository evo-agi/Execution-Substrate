package scripts_test

// Tests for the rules of the ES binary deployment's build
// (scripts/internal/remote_alpha_deploy_es_binaries_build.py) that the
// existing tests did not hold, each named after the rule it keeps.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runDeployBuildRulesProbe(t *testing.T, body string, got any, args ...string) {
	t.Helper()
	upgradeProbe(t, deployBuildPython, body, got, nil, args...)
}

const DeployBuildRulesOutcomePrelude = `
import hashlib, json, os, struct, sys

def DeployBuildRulesOutcome(fn):
    try:
        return [True, fn()]
    except m.Refusal as exc:
        return [False, "refused: " + str(exc)]
    except BaseException as exc:
        return [False, "error: " + type(exc).__name__ + ": " + str(exc)]

def DeployBuildRulesElf(data, sections_first=False):
    names = b"\x00.shstrtab\x00.go.buildinfo\x00"
    if sections_first:
        sections_at = 64
        names_at = sections_at + 3 * 64
        info_at = (names_at + len(names) + 15) // 16 * 16
        total = info_at + len(data)
    else:
        names_at = 64
        info_at = (names_at + len(names) + 15) // 16 * 16
        sections_at = (info_at + len(data) + 7) // 8 * 8
        total = sections_at + 3 * 64
    blob = bytearray(total)
    hdr = bytearray(64)
    hdr[0:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", hdr, 0x28, sections_at)
    struct.pack_into("<HHH", hdr, 0x3A, 64, 3, 1)
    blob[0:64] = hdr
    blob[names_at:names_at + len(names)] = names
    blob[info_at:info_at + len(data)] = data
    def sec(index, name, typ, off, size):
        struct.pack_into("<IIQQQQ", blob, sections_at + index * 64, name, typ, 0, 0, off, size)
    sec(1, 1, 3, names_at, len(names))
    sec(2, 11, 1, info_at, len(data))
    return bytes(blob), info_at, sections_at, names

def DeployBuildRulesBlob(version, modinfo, framed=False, sections_first=False):
    sent = b"0w\xaf\x0c\x92t\b\x02A\xe1\xc1\a\xe6\xd6\x18\xe6" + b"\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2"
    inner = sent[:16] + modinfo + sent[16:] if framed else modinfo
    def uv(text):
        n = len(text)
        out = bytearray()
        while True:
            c = n & 0x7f
            n >>= 7
            if n:
                out.append(c | 0x80)
            else:
                out.append(c)
                break
        return bytes(out)
    version_bytes = version.encode() if isinstance(version, str) else version
    body = b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16) + uv(version_bytes) + version_bytes + uv(inner) + inner
    return DeployBuildRulesElf(body, sections_first=sections_first)
`

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesGoBuildInfoParsing(t *testing.T) {
	t.Parallel()
	settings := "build\t-buildmode=exe\nbuild\t-compiler=gc\nbuild\t-trimpath=true\n" +
		"build\tCGO_ENABLED=0\nbuild\tGOARCH=amd64\nbuild\tGOOS=linux\n" +
		"build\tGOAMD64=v1\nbuild\tvcs=git\nbuild\tvcs.revision=" + strings.Repeat("a", 40) + "\n" +
		"build\tvcs.time=2026-12-04T00:00:00Z\nbuild\tvcs.modified=false\n"
	probe := DeployBuildRulesOutcomePrelude + `
settings_text = sys.argv[2]
path_line = "path\texecution-substrate/cmd/es\n"
framed_inner = path_line + settings_text
out = {}
def info(text, framed=True, sections_first=False):
    if isinstance(text, str):
        text = text.encode()
    blob, info_at, sections_at, names = DeployBuildRulesBlob("go1.26.12", text, framed, sections_first)
    return blob, info_at, sections_at, names
blob, info_at, sections_at, names = info(framed_inner)
out["framed"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(blob)))
unframed = path_line + "build\tGOOS=linux\nbuild\tGOARCH=amd64\n" + "x" * 40 + "\n"
u, _, _, _ = info(unframed.encode(), framed=False)
out["unframed"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(u)))
boundary = "build\tX=y\n" + "a" * 5 + "\n" + "b" * 16
b, _, _, _ = info(boundary.encode(), framed=False)
out["boundary32"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(b)))
sections_first, _, _, _ = info(framed_inner, sections_first=True)
out["sections_first"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(sections_first)))
def patched(change):
    data = bytearray(blob)
    change(data)
    return bytes(data)
out["bad_class"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(patched(lambda d: d.__setitem__(4, 1)))))
out["short63"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(blob[:63])))
out["len64"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(blob[:64])))
out["shentsize"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(patched(lambda d: struct.pack_into("<H", d, 0x3A, 65)))))
out["shstrndx"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(patched(lambda d: struct.pack_into("<H", d, 0x3E, 3)))))
def past_end(d):
    struct.pack_into("<Q", d, sections_at + 2 * 64 + 24, len(d) - 5)
out["section_past_end"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(patched(past_end))))
def name_outside(d):
    struct.pack_into("<I", d, sections_at + 64, len(names))
out["name_outside"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(patched(name_outside))))
def duplicate(d):
    fields = struct.unpack_from("<IIQQQQ", d, sections_at + 2 * 64)
    struct.pack_into("<IIQQQQ", d, sections_at, *fields)
out["duplicate"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(patched(duplicate))))
def no_buildinfo(d):
    struct.pack_into("<I", d, sections_at + 2 * 64, 1)
out["no_buildinfo"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(patched(no_buildinfo))))
out["bad_magic"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(patched(lambda d: d.__setitem__(info_at + 13, d[info_at + 13] ^ 1)))))
out["bad_flag"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(patched(lambda d: d.__setitem__(info_at + 15, 1)))))
def suffix_section(d):
    off = bytes(d).index(b".go.buildinfo\x00", 64)
    d[off + len(b".go.buildinfo")] = ord("X")
    d[off + len(b".go.buildinfo") + 1] = 0
    old_size = struct.unpack_from("<Q", d, sections_at + 64 + 32)[0]
    struct.pack_into("<Q", d, sections_at + 64 + 32, old_size + 1)
out["suffix_section"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(patched(suffix_section))))
header32 = b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16)
h32, _, _, _ = DeployBuildRulesElf(header32)
out["header32"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(h32)))
nopath, _, _, _ = info(settings_text.encode())
out["no_path"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(nopath)))
path_without_tab, _, _, _ = info(("path execution-substrate/cmd/es\n" + settings_text).encode())
out["path_without_tab"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(path_without_tab)))
no_equals, _, _, _ = info((path_line + "build\tflag\n").encode())
out["setting_without_equals"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(no_equals)))
invalid_utf8, _, _, _ = info(b"path\t\xff\n")
out["invalid_utf8"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(invalid_utf8)))
repeated, _, _, _ = info((path_line + "build\tGOOS=linux\nbuild\tGOOS=darwin\n").encode())
out["repeated"] = DeployBuildRulesOutcome(lambda: list(m.go_build_info(repeated)))
def uv(data):
    data, rest = m.go_uvarint_string(data)
    return [len(data), data[:8].hex(), len(rest)]
for name, data in {"empty": b"", "trunc": b"\x80", "ten": b"\x80" * 9 + b"\x00",
                   "eleven": b"\x80" * 10 + b"\x00", "mask": b"\x81\x00a",
                   "term80": b"\x80\x00", "shift8": b"\x82\x01" + b"x" * 130,
                   "exact": b"\x02ab", "rest": b"\x01ab"}.items():
    out["uv_" + name] = DeployBuildRulesOutcome(lambda data=data: uv(data))
out["stamp_bad"] = DeployBuildRulesOutcome(lambda: m.build_stamp(b"not elf", "es"))
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got, settings)
	requireOutcome := func(name string, wantOK bool, want any) {
		t.Helper()
		raw, ok := got[name].([]any)
		if !ok || len(raw) != 2 || raw[0] != wantOK {
			t.Fatalf("%s: %v, want outcome %v %v", name, got[name], wantOK, want)
		}
		if wantOK {
			if fmt.Sprint(raw[1]) != fmt.Sprint(want) {
				t.Errorf("%s: %v, want %v", name, raw[1], want)
			}
		} else if raw[1] != want {
			t.Errorf("%s: %q, want %q", name, raw[1], want)
		}
	}
	requireOK := func(name string) {
		t.Helper()
		raw, _ := got[name].([]any)
		if raw == nil || raw[0] != true {
			t.Fatalf("%s: %v, want success", name, got[name])
		}
	}
	requireRefusal := func(name, contains string) {
		t.Helper()
		raw, ok := got[name].([]any)
		if !ok || len(raw) != 2 || raw[0] != false {
			t.Fatalf("%s: %v, want a refusal naming %q", name, got[name], contains)
		}
		text, _ := raw[1].(string)
		if !strings.Contains(text, contains) {
			t.Fatalf("%s: %q, want the refusal naming %q", name, text, contains)
		}
	}
	requireOK("framed")
	requireOK("unframed")
	requireOK("boundary32")
	requireOK("sections_first")
	requireOK("no_path")
	requireOK("path_without_tab")
	requireOK("setting_without_equals")
	bad64 := "refused: not a 64-bit little-endian ELF file"
	requireRefusal("bad_class", bad64)
	requireRefusal("short63", bad64)
	requireRefusal("len64", "the ELF section headers are malformed")
	requireRefusal("shentsize", "the ELF section headers are malformed")
	requireRefusal("shstrndx", "the ELF section headers are malformed")
	requireRefusal("section_past_end", "an ELF section lies outside the file")
	requireRefusal("name_outside", "an ELF section name lies outside its table")
	requireRefusal("duplicate", "the binary has two .go.buildinfo sections")
	requireRefusal("no_buildinfo", "carries no Go build info in the inline format")
	requireRefusal("bad_magic", "carries no Go build info in the inline format")
	requireRefusal("bad_flag", "carries no Go build info in the inline format")
	requireRefusal("suffix_section", "carries no Go build info in the inline format")
	requireRefusal("header32", "the Go build info is truncated")
	requireRefusal("invalid_utf8", "the Go build info is not readable")
	requireRefusal("repeated", "the Go build info repeats a build setting")
	requireRefusal("stamp_bad", "refused: es: not a 64-bit little-endian ELF file")
	requireOutcome("uv_empty", false, "refused: the Go build info is truncated")
	requireOutcome("uv_trunc", false, "refused: the Go build info is truncated")
	requireOutcome("uv_eleven", false, "refused: the Go build info is truncated")
	requireOutcome("uv_ten", true, []any{float64(0), "", float64(0)})
	requireOutcome("uv_mask", true, []any{float64(1), "61", float64(0)})
	requireOutcome("uv_term80", true, []any{float64(0), "", float64(0)})
	requireOutcome("uv_shift8", true, []any{float64(130), "7878787878787878", float64(0)})
	requireOutcome("uv_exact", true, []any{float64(2), "6162", float64(0)})
	requireOutcome("uv_rest", true, []any{float64(1), "61", float64(1)})
	b, ok := got["framed"].([]any)
	if !ok || len(b) != 2 {
		t.Fatalf("framed: %v", got["framed"])
	}
	versionMainSettings, ok := b[1].([]any)
	if !ok || len(versionMainSettings) != 3 || versionMainSettings[0] != "go1.26.12" ||
		versionMainSettings[1] != "execution-substrate/cmd/es" {
		t.Fatalf("framed build info: %v", b[1])
	}
	settingsGot, ok := versionMainSettings[2].(map[string]any)
	if !ok || settingsGot["vcs.modified"] != "false" || settingsGot["GOOS"] != "linux" {
		t.Fatalf("framed settings: %v", versionMainSettings[2])
	}
	boundary, _ := got["boundary32"].([]any)
	if boundary == nil || !strings.Contains(fmt.Sprint(boundary), "map[X:y]") {
		t.Fatalf("boundary 32: %v", got["boundary32"])
	}
	withoutTab, _ := got["path_without_tab"].([]any)
	if withoutTab == nil || !strings.Contains(fmt.Sprint(withoutTab), "<nil>") {
		t.Fatalf("path without tab: %v", got["path_without_tab"])
	}
	noEquals, _ := got["setting_without_equals"].([]any)
	if noEquals == nil || !strings.Contains(fmt.Sprint(noEquals), "map[flag:]") {
		t.Fatalf("setting without equals: %v", got["setting_without_equals"])
	}
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesAccessControlLists(t *testing.T) {
	t.Parallel()
	probe := DeployBuildRulesOutcomePrelude + `
import errno
base = os.getcwd()
folder = os.path.join(base, "folder")
os.mkdir(folder)
file = os.path.join(base, "file")
with open(file, "wb") as handle:
    handle.write(b"x")
link = os.path.join(base, "link")
os.symlink(file, link)
st_dir, st_file, st_link = os.lstat(folder), os.lstat(file), os.lstat(link)
calls = []
actions = {}
def fake_getxattr(path, name, follow_symlinks=True):
    calls.append([os.path.basename(path), name])
    act = actions.get((os.path.basename(path), name))
    if act is None:
        raise OSError(errno.ENODATA, os.strerror(errno.ENODATA), path)
    if isinstance(act, int):
        raise OSError(act, os.strerror(act), path)
    return act
m.os.getxattr = fake_getxattr
m.sys.platform = "linux"
out = {}
def acl(path, st, any_list=False):
    del calls[:]
    try:
        return [m.build_acl_problem(path, st, 501, any_list=any_list), list(calls)]
    except BaseException as exc:
        return ["error: " + type(exc).__name__ + ": " + str(exc), list(calls)]
access = "system.posix_acl_access"
default = "system.posix_acl_default"
actions.clear()
actions[("folder", default)] = b"x"
out["linux_default"] = acl(folder, st_dir)
actions.clear()
actions[("file", default)] = b"x"
out["linux_file_default"] = acl(file, st_file)
actions.clear()
actions[("folder", access)] = b"x"
out["linux_any"] = acl(folder, st_dir, any_list=True)
actions.clear()
actions[("folder", access)] = b"x"
actions[("folder", default)] = b"x"
out["linux_both"] = acl(folder, st_dir, any_list=True)
actions.clear()
actions[("file", access)] = b"x"
out["linux_file_any"] = acl(file, st_file, any_list=True)
actions.clear()
actions[("folder", default)] = errno.ENOTSUP
out["linux_enotsup"] = acl(folder, st_dir)
actions.clear()
actions[("folder", default)] = errno.ENODATA
out["linux_enodata"] = acl(folder, st_dir)
actions.clear()
actions[("folder", default)] = errno.EACCES
out["linux_eacces"] = acl(folder, st_dir)
actions.clear()
out["linux_symlink"] = acl(link, st_link, any_list=True)
darwin_calls = []
def fake_darwin(path):
    darwin_calls.append(path)
    if path == "/error":
        raise OSError(errno.EACCES, os.strerror(errno.EACCES), path)
    valid_ext = struct.pack("=I", 0x012CC16D) + bytes(32) + struct.pack("=II", 0, 0)
    if path == "/text":
        return "!#acl 1\nuser:0000:other:502:allow:read\n", valid_ext
    if path == "/any":
        return "!#acl 1\nuser:0000:builder:501:allow:read\n", valid_ext
    return "", b""
m.darwin_acl = fake_darwin
m.sys.platform = "darwin"
out["darwin_empty"] = m.build_acl_problem("/empty", st_dir, 501)
out["darwin_text"] = m.build_acl_problem("/text", st_dir, 501)
out["darwin_any"] = m.build_acl_problem("/any", st_dir, 501, any_list=True)
out["darwin_error"] = m.build_acl_problem("/error", st_dir, 501)
darwin_calls[:] = []
out["darwin_link"] = m.build_acl_problem(link, st_link, 501, any_list=True)
out["darwin_link_calls"] = list(darwin_calls)
uuid = "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C"
def text(line):
    return m.darwin_acl_write_problem("!#acl 1\n" + line + "\n", 501)
out["text_blank"] = text("\nuser:" + uuid + ":other:502:allow:read")
out["text_deny_write"] = text("group:" + uuid + ":everyone:12:deny:write,append")
out["text_user_builder"] = text("user:" + uuid + ":builder:501:allow:write")
out["text_user_root"] = text("user:" + uuid + ":root:0:allow:write")
out["text_user_other"] = text("user:" + uuid + ":other:502:allow:write")
out["text_group_builder"] = text("group:" + uuid + ":staff:501:allow:write")
out["text_group_root"] = text("group:" + uuid + ":wheel:0:allow:write")
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got)
	requireProblem := func(name, path, contains string) {
		t.Helper()
		value, ok := got[name].([]any)
		if !ok || len(value) != 2 {
			t.Fatalf("%s: %v, want a problem naming %q", name, got[name], contains)
		}
		text, _ := value[0].(string)
		if !strings.Contains(text, contains) || (path != "" && !strings.Contains(text, path)) {
			t.Fatalf("%s: %q, want a problem naming %q", name, text, contains)
		}
	}
	requireNone := func(name string) {
		t.Helper()
		value, ok := got[name].([]any)
		if !ok || len(value) != 2 || value[0] != nil {
			t.Fatalf("%s: %v, want no problem", name, got[name])
		}
	}
	requireCalls := func(name string, want int) {
		t.Helper()
		raw, ok := got[name].([]any)
		if !ok || len(raw) != 2 {
			t.Fatalf("%s: %v, want two fields", name, got[name])
		}
		calls, ok := raw[1].([]any)
		if !ok || len(calls) != want {
			t.Fatalf("%s: calls %v, want %d", name, raw[1], want)
		}
	}
	requireProblem("linux_default", "", "carries a default access control list, which what is made in it takes")
	requireCalls("linux_default", 1)
	requireNone("linux_file_default")
	requireCalls("linux_file_default", 0)
	requireProblem("linux_any", "", "carries an access control list")
	requireCalls("linux_any", 1)
	requireProblem("linux_both", "", "carries an access control list")
	requireCalls("linux_both", 1)
	requireProblem("linux_file_any", "", "carries an access control list")
	requireCalls("linux_file_any", 1)
	requireNone("linux_enotsup")
	requireCalls("linux_enotsup", 1)
	requireNone("linux_enodata")
	requireCalls("linux_enodata", 1)
	requireProblem("linux_eacces", "", "its access control list cannot be read (Permission denied)")
	requireCalls("linux_eacces", 1)
	requireNone("linux_symlink")
	requireCalls("linux_symlink", 0)
	requireNil := func(name string) {
		t.Helper()
		if got[name] != nil {
			t.Fatalf("%s: %v, want no problem", name, got[name])
		}
	}
	requireDirect := func(name, contains string) {
		t.Helper()
		text := fmt.Sprint(got[name])
		if !strings.Contains(text, contains) {
			t.Fatalf("%s: %q, want %q", name, text, contains)
		}
	}
	requireNil("darwin_empty")
	requireNil("darwin_text")
	requireDirect("darwin_any", "carries an access control list")
	requireDirect("darwin_error", "its access control list cannot be read (Permission denied)")
	requireNil("darwin_link")
	if calls, ok := got["darwin_link_calls"].([]any); !ok || len(calls) != 0 {
		t.Fatalf("darwin_link_calls: %v, want no darwin_acl call on a symlink", got["darwin_link_calls"])
	}
	requireNil("text_blank")
	requireNil("text_deny_write")
	requireNil("text_user_builder")
	requireNil("text_user_root")
	requireDirect("text_user_other", "lets another account write")
	requireDirect("text_group_builder", "lets another account write")
	requireDirect("text_group_root", "lets another account write")
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesDarwinAclAndStatfs(t *testing.T) {
	t.Parallel()
	probe := DeployBuildRulesOutcomePrelude + `
import ctypes, errno, types
class DeployBuildRulesLibc:
    def __init__(self, mode):
        self.mode = mode
        self.freed = []
        self.text_buf = ctypes.create_string_buffer(b"user:0000:other:502:allow:read")
        self.acl = 1234
    def acl_get_link_np(self, path, typ):
        if self.mode == "missing":
            ctypes.set_errno(errno.ENOENT)
            return None
        if self.mode == "eacces":
            ctypes.set_errno(errno.EACCES)
            return None
        return self.acl
    def acl_size(self, acl):
        if self.mode == "size_neg":
            ctypes.set_errno(errno.EINVAL)
            return -1
        return 4
    def acl_copy_ext_native(self, buf, acl, size):
        if self.mode == "copy_neg":
            ctypes.set_errno(errno.EIO)
            return -1
        ctypes.memmove(buf, b"ACLX", 4)
        return 4
    def acl_to_text(self, acl, nothing):
        if self.mode == "text_null":
            ctypes.set_errno(errno.EINVAL)
            return None
        return ctypes.cast(self.text_buf, ctypes.c_void_p).value
    def acl_free(self, ptr):
        self.freed.append(ptr)
def run_acl(mode):
    libc = DeployBuildRulesLibc(mode)
    m.BUILD_DARWIN_LIBC.clear()
    m.BUILD_DARWIN_LIBC["libc"] = libc
    try:
        text, ext = m.darwin_acl("/x")
        return ["ok", text, ext.hex(), len(libc.freed)]
    except OSError as exc:
        return ["oserror", exc.errno, len(libc.freed)]
    except BaseException as exc:
        return ["error", type(exc).__name__ + ": " + str(exc), len(libc.freed)]
out = {}
for mode in ("success", "missing", "eacces", "size_neg", "copy_neg", "text_null"):
    out["acl_" + mode] = run_acl(mode)
raw = bytearray(2168)
struct.pack_into("=I", raw, 0, 4096)
struct.pack_into("=I", raw, 64, 0x1234)
raw[72:75] = b"hfs"
raw[88:92] = b"/mnt"
out["statfs_fields"] = list(m.statfs_fields(bytes(raw)))
try:
    m.statfs_fields(bytes(raw) + b"\0")
    out["statfs_long"] = "accepted"
except ValueError:
    out["statfs_long"] = "ValueError"
raw[72:81] = b"apfs_-1a\0"
struct.pack_into("=I", raw, 64, 0x1000)
raw[88:96] = b"/Vol/a b"
out["statfs_valid"] = list(m.statfs_fields(bytes(raw)))
class DeployBuildRulesStatfsCall:
    def __init__(self, holder):
        self.holder = holder
    def __call__(self, path, buf):
        self.holder["calls"].append([path.hex(), len(buf)])
        if self.holder["fail"]:
            ctypes.set_errno(errno.EACCES)
            return -1
        body = bytearray(2168)
        struct.pack_into("=I", body, 0, 4096)
        struct.pack_into("=I", body, 64, 0x00201000)
        body[72:76] = b"apfs"
        body[88:92] = b"/mnt"
        ctypes.memmove(buf, bytes(body), len(body))
        return 0
class DeployBuildRulesLib:
    def __init__(self, holder):
        self.holder = holder
    def __getattr__(self, name):
        self.holder["names"].append(name)
        allowed = "statfs$INODE64" if self.holder["machine"] == "x86_64" else "statfs"
        if name != allowed:
            raise AttributeError(name)
        return DeployBuildRulesStatfsCall(self.holder)
def run_statfs(machine, fail):
    holder = {"machine": machine, "fail": fail, "calls": [], "names": []}
    m.BUILD_DARWIN_STATFS.clear()
    m.ctypes.CDLL = lambda path, use_errno=False: DeployBuildRulesLib(holder)
    m.os.uname = lambda: types.SimpleNamespace(machine=machine)
    try:
        result = m.darwin_statfs("/x")
        return ["ok", list(result), holder["calls"], holder["names"]]
    except OSError as exc:
        return ["oserror", exc.errno, holder["calls"], holder["names"]]
    except BaseException as exc:
        return ["error", type(exc).__name__ + ": " + str(exc), holder["calls"], holder["names"]]
out["statfs_x86"] = run_statfs("x86_64", False)
out["statfs_arm"] = run_statfs("arm64", False)
out["statfs_fail"] = run_statfs("arm64", True)
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got)
	requireACL := func(name string, want any) {
		t.Helper()
		if fmt.Sprint(got[name]) != fmt.Sprint(want) {
			t.Errorf("%s: %v, want %v", name, got[name], want)
		}
	}
	requireACL("acl_success", []any{"ok", "user:0000:other:502:allow:read", "41434c58", float64(2)})
	requireACL("acl_missing", []any{"ok", "", "", float64(0)})
	requireACL("acl_eacces", []any{"oserror", float64(13), float64(0)})
	requireACL("acl_size_neg", []any{"oserror", float64(22), float64(1)})
	requireACL("acl_copy_neg", []any{"oserror", float64(5), float64(1)})
	requireACL("acl_text_null", []any{"oserror", float64(22), float64(1)})
	requireACL("statfs_fields", []any{float64(0x1234), "/mnt"})
	requireACL("statfs_long", "ValueError")
	requireACL("statfs_valid", []any{float64(0x1000), "/Vol/a b"})
	wantStatfs := func(machine string) []any {
		name := "statfs"
		if machine == "x86_64" {
			name = "statfs$INODE64"
		}
		return []any{"ok", []any{float64(0x00201000), "/mnt"},
			[]any{[]any{"2f78", float64(2168)}}, []any{name}}
	}
	requireACL("statfs_x86", wantStatfs("x86_64"))
	requireACL("statfs_arm", wantStatfs("arm64"))
	requireACL("statfs_fail", []any{"oserror", float64(13),
		[]any{[]any{"2f78", float64(2168)}}, []any{"statfs"}})
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesPathOwnersModesAndWalk(t *testing.T) {
	t.Parallel()
	probe := DeployBuildRulesOutcomePrelude + `
import errno
base = os.path.realpath(os.getcwd())
me = os.geteuid()
good = os.path.join(base, "good")
os.mkdir(good)
os.chmod(good, 0o755)
plain = os.path.join(base, "plain")
with open(plain, "wb") as handle:
    handle.write(b"x\n")
os.chmod(plain, 0o644)
sym = os.path.join(base, "sym")
os.symlink(good, sym)
group = os.path.join(base, "group")
os.mkdir(group)
os.chmod(group, 0o775)
others = os.path.join(base, "others")
os.mkdir(others)
os.chmod(others, 0o757)
sticky = os.path.join(base, "sticky")
os.mkdir(sticky)
os.chmod(sticky, 0o1777)
child = os.path.join(group, "child")
os.mkdir(child)
os.chmod(child, 0o755)
sticky_only = os.path.join(base, "sticky_only")
os.mkdir(sticky_only)
os.chmod(sticky_only, 0o1755)
walkroot = os.path.join(base, "walkroot")
os.mkdir(walkroot)
os.chmod(walkroot, 0o755)
sub = os.path.join(walkroot, "sub")
os.mkdir(sub)
os.chmod(sub, 0o1777)
walklink = os.path.join(walkroot, "link")
os.symlink(plain, walklink)
empty_link = os.path.join(base, "empty_link")
os.symlink(group + "//", empty_link)
out = {}
real_lstat = os.lstat
def with_uid(path, uid):
    def fake(candidate):
        st = real_lstat(candidate)
        if candidate == path:
            values = (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid, st.st_gid,
                      st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
            return os.stat_result(values)
        return st
    return fake
def owner_case(path, uid, kind="folder", sticky_ok=False):
    m.os.lstat = with_uid(path, uid)
    try:
        return m.build_path_problems(path, me, kind=kind, sticky_ok=sticky_ok)
    finally:
        m.os.lstat = real_lstat
out["uid_root"] = owner_case(good, 0)
out["uid_builder"] = owner_case(good, me)
out["uid_other"] = owner_case(good, me + 1000)
out["symlink_other"] = owner_case(sym, me + 1000)
def path_case(path, **kw):
    try:
        return m.build_path_problems(path, me, **kw)
    except BaseException as exc:
        return ["error", type(exc).__name__ + ": " + str(exc)]
out["group_write"] = path_case(group)
out["other_write"] = path_case(others)
out["sticky_refused"] = path_case(sticky)
out["sticky_allowed"] = path_case(sticky, sticky_ok=True)
out["missing_file"] = path_case(os.path.join(base, "missing"), kind="file")
out["missing_folder_tight"] = path_case(os.path.join(base, "missingfolder"))
out["missing_under_sticky_only"] = path_case(os.path.join(sticky_only, "missingchild"))
out["dot_component"] = path_case(os.path.join(group, ".", "child"))
out["empty_link"] = path_case(empty_link)
out["dir_as_file"] = path_case(good, kind="file")
out["file_as_folder"] = path_case(plain)
out["file_on_the_way"] = path_case(os.path.join(plain, "below"))
def lstat_eacces(path):
    def fake(candidate):
        if candidate == path:
            raise OSError(errno.EACCES, os.strerror(errno.EACCES), path)
        return real_lstat(candidate)
    return fake
m.os.lstat = lstat_eacces(good)
try:
    out["lstat_eacces"] = path_case(good)
finally:
    m.os.lstat = real_lstat
out["walk_sticky"] = path_case(walkroot, walk=True)
real_walk = os.walk
def walk_error_stub(root, onerror=None, **kw):
    if onerror is not None:
        onerror(OSError(errno.EACCES, os.strerror(errno.EACCES), os.path.join(root, "bad")))
    return iter(())
m.os.walk = walk_error_stub
try:
    out["walk_error"] = path_case(walkroot, walk=True)
finally:
    m.os.walk = real_walk
def walk_lstat_stub(root, onerror=None, **kw):
    return iter([(root, [], ["missing"])])
m.os.walk = walk_lstat_stub
try:
    out["walk_lstat"] = path_case(walkroot, walk=True)
finally:
    m.os.walk = real_walk
acl_calls = []
real_acl = m.build_acl_problem
def fake_acl(path, st, builder, any_list=False):
    if path == good:
        acl_calls.append(path)
    return None
m.build_acl_problem = fake_acl
try:
    out["dedup_problems"] = m.build_path_problems(os.path.join(good, "..", "good"), me, sticky_ok=True)
finally:
    m.build_acl_problem = real_acl
out["dedup_acl_calls"] = len(acl_calls)
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got)
	problems := func(name string) []string {
		t.Helper()
		value, ok := got[name].([]any)
		if !ok {
			t.Fatalf("%s: %v, want a list of problems", name, got[name])
		}
		out := make([]string, 0, len(value))
		for _, item := range value {
			out = append(out, fmt.Sprint(item))
		}
		return out
	}
	requireEmpty := func(name string) {
		t.Helper()
		if list := problems(name); len(list) != 0 {
			t.Fatalf("%s: %q, want no problem", name, list)
		}
	}
	requireContains := func(name, contains string) {
		t.Helper()
		list := problems(name)
		found := false
		for _, problem := range list {
			if strings.Contains(problem, contains) {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: %q, want a problem containing %q", name, list, contains)
		}
	}
	requireEmpty("uid_root")
	requireEmpty("uid_builder")
	requireContains("uid_other", "belongs to uid ")
	requireContains("symlink_other", "belongs to uid ")
	requireContains("group_write", "is writable by its group or others (0775)")
	requireContains("other_write", "is writable by its group or others (0757)")
	requireContains("sticky_refused", "is writable by its group or others (1777)")
	requireEmpty("sticky_allowed")
	requireContains("missing_file", "does not exist")
	requireEmpty("missing_folder_tight")
	requireEmpty("missing_under_sticky_only")
	dot := problems("dot_component")
	if len(dot) != 1 || !strings.Contains(dot[0], "is writable by its group or others (0775)") ||
		strings.Contains(dot[0], "/.") {
		t.Errorf("dot_component: %q, want one canonical problem for the folder", dot)
	}
	emptyLink := problems("empty_link")
	if len(emptyLink) != 1 || !strings.Contains(emptyLink[0], "is writable by its group or others (0775)") ||
		strings.Contains(emptyLink[0], "//") {
		t.Errorf("empty_link: %q, want one problem for the folder reached", emptyLink)
	}
	requireContains("dir_as_file", "is not a regular file")
	requireContains("file_as_folder", "is not a folder")
	requireContains("file_on_the_way", "is not a folder")
	requireContains("lstat_eacces", "Permission denied")
	requireContains("walk_sticky", "is writable by its group or others (1777)")
	requireContains("walk_sticky", "link is a symbolic link")
	requireContains("walk_error", "bad: Permission denied")
	requireContains("walk_lstat", "missing: No such file or directory")
	if got["dedup_acl_calls"] != float64(1) {
		t.Errorf("dedup_acl_calls: %v, want the repeated folder judged once", got["dedup_acl_calls"])
	}
	if list, ok := got["dedup_problems"].([]any); !ok || len(list) != 0 {
		t.Errorf("dedup_problems: %v, want no problems", got["dedup_problems"])
	}
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesBuildInputsAndRefusalLimits(t *testing.T) {
	t.Parallel()
	probe := DeployBuildRulesOutcomePrelude + `
import errno
base = os.path.realpath(os.getcwd())
me = os.geteuid()
def mkdir(name, mode=0o755):
    path = os.path.join(base, name)
    os.mkdir(path)
    os.chmod(path, mode)
    return path
goroot = mkdir("goroot")
tmpdir = mkdir("tmp")
goroot2 = mkdir("goroot2")
tmp2 = mkdir("tmp2")
out_parent = mkdir("outparent")
checkout = mkdir("checkout")
os.mkdir(os.path.join(checkout, ".git"))
os.chmod(os.path.join(checkout, ".git"), 0o755)
out = {}
out["goroot_none"] = m.build_input_problems(me, None, tmpdir, checkout, os.path.join(out_parent, "payload"))
out["goroot_int"] = m.build_input_problems(me, 7, tmpdir, checkout, os.path.join(out_parent, "payload"))
checkout_link = mkdir("checkoutlink")
realgit = mkdir("realgit")
os.symlink(realgit, os.path.join(checkout_link, ".git"))
out["git_symlink"] = m.build_input_problems(me, goroot2, tmp2, checkout_link, os.path.join(out_parent, "payload"))
checkout_alt = mkdir("checkoutalt")
os.mkdir(os.path.join(checkout_alt, ".git"))
os.chmod(os.path.join(checkout_alt, ".git"), 0o755)
os.mkdir(os.path.join(checkout_alt, ".git", "objects"))
os.chmod(os.path.join(checkout_alt, ".git", "objects"), 0o755)
os.mkdir(os.path.join(checkout_alt, ".git", "objects", "info"))
os.chmod(os.path.join(checkout_alt, ".git", "objects", "info"), 0o755)
os.symlink(os.path.join(base, "missing-objects"), os.path.join(checkout_alt, ".git", "objects", "info", "alternates"))
out["alternates_broken"] = m.build_input_problems(me, goroot, tmpdir, checkout_alt, os.path.join(out_parent, "payload"))
drop = mkdir("drop", 0o1777)
out["sticky_payload_parent"] = m.build_input_problems(me, goroot, tmpdir, checkout, os.path.join(drop, "payload"))
sticky_tmp = mkdir("sticky_tmp", 0o1777)
out["sticky_tmp"] = m.build_input_problems(me, goroot, sticky_tmp, checkout, os.path.join(out_parent, "payload"))
def limits(name, fn):
    for count in (20, 21):
        problems = ["p%d" % i for i in range(count)]
        out[name + "_" + str(count)] = fn(problems)
limits("build_inputs_refusal", m.build_inputs_refusal)
limits("clone_tree_refusal", m.clone_tree_refusal)
limits("checkout_changes_refusal", lambda problems: m.checkout_changes_refusal(problems, "a" * 40))
out["clone_before"] = m.clone_tree_refusal(["x"])
out["clone_after"] = m.clone_tree_refusal(["x"], after=True)
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got)
	if fmt.Sprint(got["goroot_none"]) != "[go env did not name GOROOT]" {
		t.Errorf("goroot_none: %v", got["goroot_none"])
	}
	if fmt.Sprint(got["goroot_int"]) != "[go env did not name GOROOT]" {
		t.Errorf("goroot_int: %v", got["goroot_int"])
	}
	gitProblem := func(name string) {
		t.Helper()
		list, ok := got[name].([]any)
		if !ok {
			t.Fatalf("%s: %v, want problems", name, got[name])
		}
		found := false
		for _, item := range list {
			if strings.Contains(fmt.Sprint(item), ".git is not a folder") {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: %v, want .git is not a folder", name, got[name])
		}
	}
	gitProblem("git_symlink")
	alternates, ok := got["alternates_broken"].([]any)
	if !ok || !strings.Contains(fmt.Sprint(alternates), "objects/info/alternates names a folder of another repository") {
		t.Fatalf("alternates_broken: %v", got["alternates_broken"])
	}
	for _, name := range []string{"sticky_payload_parent", "sticky_tmp"} {
		if list, ok := got[name].([]any); !ok || len(list) != 0 {
			t.Fatalf("%s: %v, want no problems", name, got[name])
		}
	}
	checkLimit := func(name string) {
		t.Helper()
		text := fmt.Sprint(got[name])
		for i := 0; i < 20; i++ {
			if !strings.Contains(text, fmt.Sprintf("p%d", i)) {
				t.Fatalf("%s lacks p%d: %q", name, i, text)
			}
		}
		if strings.Contains(text, "p20") {
			t.Fatalf("%s shows p20: %q", name, text)
		}
	}
	checkLimit("build_inputs_refusal_20")
	checkLimit("clone_tree_refusal_20")
	checkLimit("checkout_changes_refusal_20")
	for _, name := range []string{"build_inputs_refusal_20", "clone_tree_refusal_20", "checkout_changes_refusal_20"} {
		if strings.Contains(fmt.Sprint(got[name]), "more)") {
			t.Errorf("%s shows more at exactly 20: %q", name, got[name])
		}
	}
	for _, name := range []string{"build_inputs_refusal_21", "clone_tree_refusal_21", "checkout_changes_refusal_21"} {
		text := fmt.Sprint(got[name])
		if !strings.Contains(text, "p19") || strings.Contains(text, "p20") || !strings.Contains(text, "(and 1 more)") {
			t.Errorf("%s: %q, want p0..p19 and (and 1 more)", name, text)
		}
	}
	before := fmt.Sprint(got["clone_before"])
	after := fmt.Sprint(got["clone_after"])
	if !strings.Contains(before, "the build's clone of the commit is not the commit: x; nothing was built") {
		t.Errorf("clone_before: %q", before)
	}
	if !strings.Contains(after, "the build's clone changed while go built: x") {
		t.Errorf("clone_after: %q", after)
	}
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesProcessRunnerAndGoBuild(t *testing.T) {
	t.Parallel()
	probe := DeployBuildRulesOutcomePrelude + `
import subprocess
base = os.path.realpath(os.getcwd())
out = {}
real_run = m.subprocess.run
captured = {}
def fake_run(args, **kwargs):
    captured["args"] = list(args)
    for key, value in kwargs.items():
        if key in ("stdin", "stdout", "stderr"):
            captured[key] = "DEVNULL" if value == subprocess.DEVNULL else ("PIPE" if value == subprocess.PIPE else repr(value))
        else:
            captured[key] = value
    raise subprocess.TimeoutExpired(args[0], kwargs.get("timeout"))
m.subprocess.run = fake_run
out["run_timeout"] = DeployBuildRulesOutcome(lambda: m.build_run(["prog", "arg"], {"X": "1"}, "/cwd"))
m.subprocess.run = real_run
out["run_captured"] = {
    "args": captured.get("args"),
    "stdin": captured.get("stdin"),
    "stdout": captured.get("stdout"),
    "stderr": captured.get("stderr"),
    "close_fds": captured.get("close_fds"),
    "timeout": captured.get("timeout"),
    "env": captured.get("env"),
    "cwd": captured.get("cwd"),
}
out["run_missing"] = DeployBuildRulesOutcome(lambda: m.build_run(["/no/such/program", "arg"], {"PATH": "/usr/bin:/bin"}, base))
def script(name, text):
    path = os.path.join(base, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, 0o755)
    return path
fakebin = os.path.join(base, "fakebin")
os.mkdir(fakebin)
os.chmod(fakebin, 0o755)
git = os.path.join(fakebin, "git")
with open(git, "w", encoding="utf-8") as handle:
    handle.write("#!/bin/sh\n")
    handle.write("if [ \"$1\" = fail ]; then\n")
    handle.write("  i=0\n")
    handle.write("  while [ $i -lt 500 ]; do\n")
    handle.write("    printf e >&2\n")
    handle.write("    i=$((i+1))\n")
    handle.write("  done\n")
    handle.write("  exit 1\n")
    handle.write("fi\n")
    handle.write("printf 'git-out\\n'\n")
os.chmod(git, 0o755)
saved_path = m.BUILD_PATH
m.BUILD_PATH = fakebin
out["git_ok"] = DeployBuildRulesOutcome(lambda: m.build_git(["ok"], {"PATH": "/usr/bin:/bin"}, base))
out["git_fail"] = DeployBuildRulesOutcome(lambda: m.build_git(["fail"], {"PATH": "/usr/bin:/bin"}, base))
m.BUILD_PATH = saved_path
home = os.path.join(base, "home")
os.mkdir(home)
os.chmod(home, 0o700)
env = m.build_git_env(home)
def checkout_config(name, text):
    folder = os.path.join(base, name)
    os.mkdir(folder)
    dot = os.path.join(folder, ".git")
    os.mkdir(dot)
    with open(os.path.join(dot, "config"), "w", encoding="utf-8") as handle:
        handle.write(text)
    return folder
co_ok = checkout_config("co_ok", "[core]\n\trepositoryformatversion = 0\n")
co_bad = checkout_config("co_bad", "[broken\n")
co_include = checkout_config("co_include", "[include]\n\tpath = /nonexistent\n")
co_folder = checkout_config("co_folder", "[includeIf \"gitdir:/\"]\n\tpath = /nonexistent\n")
out["config_ok"] = m.checkout_config_problems(co_ok, env)
out["config_bad"] = m.checkout_config_problems(co_bad, env)
out["config_include"] = m.checkout_config_problems(co_include, env)
out["config_folder"] = m.checkout_config_problems(co_folder, env)
real_popen = m.subprocess.Popen
recorded = {}
class DeployBuildRulesPopen:
    def __init__(self, args, **kwargs):
        recorded["args"] = list(args)
        for key, value in kwargs.items():
            if key in ("stdin", "stdout", "stderr"):
                recorded[key] = "DEVNULL" if value == subprocess.DEVNULL else ("PIPE" if value == subprocess.PIPE else repr(value))
            else:
                recorded[key] = value
        self.pid = 4321
        self.returncode = 0
    def communicate(self, timeout=None):
        recorded["timeout"] = timeout
        return b"", b""
m.subprocess.Popen = DeployBuildRulesPopen
out["go_options"] = DeployBuildRulesOutcome(lambda: m.go_build("/fake/go", {"K": "V"}, "/cwd", "/out", "./pkg") or "ok")
m.subprocess.Popen = real_popen
out["go_recorded"] = recorded
out["go_missing"] = DeployBuildRulesOutcome(lambda: m.go_build("/no/such/go", {"PATH": "/usr/bin:/bin"}, base, os.path.join(base, "out1"), "./pkg"))
long_go = script("long-go", "#!/bin/sh\nprintf '%0500d' 0 >&2\nexit 1\n")
out["go_long"] = DeployBuildRulesOutcome(lambda: m.go_build(long_go, {"PATH": "/usr/bin:/bin"}, base, os.path.join(base, "out2"), "./pkg"))
download_go = script(
    "download-go",
    "#!/bin/sh\nprintf 'go: downloading example.invalid/a v1.0.0\\n"
    "go: downloading example.invalid/b v1.0.0\\ncause line\\n' >&2\nexit 1\n",
)
out["go_download"] = DeployBuildRulesOutcome(lambda: m.go_build(download_go, {"PATH": "/usr/bin:/bin"}, base, os.path.join(base, "out3"), "./pkg"))
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got)
	timeoutOutcome, ok := got["run_timeout"].([]any)
	if !ok || len(timeoutOutcome) != 2 || timeoutOutcome[0] != false {
		t.Fatalf("run_timeout: %v, want a refusal", got["run_timeout"])
	}
	if !strings.Contains(fmt.Sprint(timeoutOutcome[1]), "prog arg did not run:") {
		t.Errorf("run_timeout: %q, want the program and argument named", timeoutOutcome[1])
	}
	captured, ok := got["run_captured"].(map[string]any)
	if !ok {
		t.Fatalf("run_captured: %v", got["run_captured"])
	}
	if fmt.Sprint(captured["args"]) != "[prog arg]" || captured["stdin"] != "DEVNULL" ||
		captured["stdout"] != "PIPE" || captured["stderr"] != "PIPE" ||
		captured["close_fds"] != true || captured["timeout"] != float64(300) ||
		captured["cwd"] != "/cwd" || fmt.Sprint(captured["env"]) != "map[X:1]" {
		t.Errorf("run_captured: %v", captured)
	}
	missing, _ := got["run_missing"].([]any)
	if missing == nil || missing[0] != false || !strings.Contains(fmt.Sprint(missing[1]), "program arg did not run:") {
		t.Errorf("run_missing: %v", got["run_missing"])
	}
	if fmt.Sprint(got["git_ok"]) != "[true git-out\n]" {
		t.Errorf("git_ok: %q", got["git_ok"])
	}
	gitFail, _ := got["git_fail"].([]any)
	if gitFail == nil || gitFail[0] != false || !strings.Contains(fmt.Sprint(gitFail[1]), "failed: "+strings.Repeat("e", 300)) ||
		strings.Contains(fmt.Sprint(gitFail[1]), strings.Repeat("e", 301)) {
		t.Errorf("git_fail: %v", got["git_fail"])
	}
	if fmt.Sprint(got["config_ok"]) != "[]" {
		t.Errorf("config_ok: %v", got["config_ok"])
	}
	if text := fmt.Sprint(got["config_bad"]); !strings.Contains(text, "git cannot read") {
		t.Errorf("config_bad: %v", got["config_bad"])
	}
	if text := fmt.Sprint(got["config_include"]); !strings.Contains(text, "includes other files (include.path)") {
		t.Errorf("config_include: %v", got["config_include"])
	}
	if text := fmt.Sprint(got["config_folder"]); !strings.Contains(text, "includes other files (includeif.gitdir:/.path)") {
		t.Errorf("config_folder: %v", got["config_folder"])
	}
	goOptions, _ := got["go_options"].([]any)
	if goOptions == nil || goOptions[0] != true {
		t.Fatalf("go_options: %v", got["go_options"])
	}
	goRecorded, ok := got["go_recorded"].(map[string]any)
	if !ok {
		t.Fatalf("go_recorded: %v", got["go_recorded"])
	}
	wantArgs := "[/fake/go build -trimpath -buildvcs=true -o /out ./pkg]"
	if fmt.Sprint(goRecorded["args"]) != wantArgs || goRecorded["cwd"] != "/cwd" ||
		fmt.Sprint(goRecorded["env"]) != "map[K:V]" || goRecorded["stdin"] != "DEVNULL" ||
		goRecorded["stdout"] != "PIPE" || goRecorded["stderr"] != "PIPE" ||
		goRecorded["start_new_session"] != true || goRecorded["close_fds"] != true ||
		goRecorded["umask"] != float64(0o077) || goRecorded["timeout"] != float64(900) {
		t.Errorf("go_recorded: %v", goRecorded)
	}
	goMissing, _ := got["go_missing"].([]any)
	if goMissing == nil || goMissing[0] != false || !strings.Contains(fmt.Sprint(goMissing[1]), "go build ./pkg did not start:") {
		t.Errorf("go_missing: %v", got["go_missing"])
	}
	goLong, _ := got["go_long"].([]any)
	wantLong := "refused: go build ./pkg failed: " + strings.Repeat("0", 400)
	if goLong == nil || goLong[0] != false || goLong[1] != wantLong {
		t.Errorf("go_long: %v, want %q", got["go_long"], wantLong)
	}
	goDownload, _ := got["go_download"].([]any)
	wantDownload := "refused: go build ./pkg failed: cause line"
	if goDownload == nil || goDownload[0] != false || goDownload[1] != wantDownload {
		t.Errorf("go_download: %v, want %q", got["go_download"], wantDownload)
	}
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesBlobCloneAndCleanup(t *testing.T) {
	t.Parallel()
	probe := DeployBuildRulesOutcomePrelude + `
import shutil, stat, subprocess, types
base = os.path.realpath(os.getcwd())
def blob_oid(data, sha256=False):
    header = b"blob %d\0" % len(data)
    return (hashlib.sha256 if sha256 else hashlib.sha1)(header + data).hexdigest()
def write_file(name, data, mode=0o644):
    path = os.path.join(base, name)
    with open(path, "wb") as handle:
        handle.write(data)
    os.chmod(path, mode)
    return path
out = {}
data = b"hello\n"
good = write_file("good", data)
oid = blob_oid(data)
out["blob_good"] = m.blob_problem(good, b"100644", oid)
execf = write_file("execf", data, 0o755)
out["blob_exec"] = m.blob_problem(execf, b"100755", oid)
out["blob_exec_as_plain"] = m.blob_problem(execf, b"100644", oid)
out["blob_plain_as_exec"] = m.blob_problem(good, b"100755", oid)
sha = write_file("sha", b"sha\n")
out["blob_sha256"] = m.blob_problem(sha, b"100644", blob_oid(b"sha\n", True))
out["blob_mode_160000"] = m.blob_problem(good, b"160000", oid)
fifo = os.path.join(base, "fifo")
os.mkfifo(fifo, 0o644)
out["blob_fifo_empty"] = m.blob_problem(fifo, b"100644", blob_oid(b""))
link = os.path.join(base, "link")
os.symlink(good, link)
out["blob_symlink"] = m.blob_problem(link, b"100644", oid)
out["blob_missing"] = m.blob_problem(os.path.join(base, "missing"), b"100644", oid)
home = os.path.join(base, "home")
os.mkdir(home)
os.chmod(home, 0o700)
env = m.build_git_env(home)
def git(repo, *args):
    git_env = dict(env, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    proc = subprocess.run(["git", "-C", repo] + list(args), env=git_env, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr)
repo = os.path.join(base, "repo")
os.mkdir(repo)
os.mkdir(os.path.join(repo, "sub"))
with open(os.path.join(repo, "a.txt"), "wb") as handle:
    handle.write(b"a\n")
with open(os.path.join(repo, "b.txt"), "wb") as handle:
    handle.write(b"b\n")
with open(os.path.join(repo, "empty.txt"), "wb") as handle:
    pass
with open(os.path.join(repo, "sub", "f.sh"), "wb") as handle:
    handle.write(b"f\n")
os.chmod(os.path.join(repo, "sub", "f.sh"), 0o755)
git(repo, "init", "-q")
git(repo, "add", ".")
git(repo, "-c", "user.name=t", "-c", "user.email=t@test.invalid", "commit", "-q", "-m", "fixture")
out["clone_clean"] = m.clone_tree_problems(repo, env)
out["clone_tracked_clean"] = m.clone_tree_problems(repo, env, tracked_only=True)
extra = os.path.join(repo, "extra")
with open(extra, "wb") as handle:
    handle.write(b"x\n")
out["clone_extra"] = m.clone_tree_problems(repo, env)
out["clone_tracked_extra"] = m.clone_tree_problems(repo, env, tracked_only=True)
os.remove(extra)
with open(os.path.join(repo, "a.txt"), "wb") as handle:
    handle.write(b"changed\n")
out["clone_changed"] = m.clone_tree_problems(repo, env)
with open(os.path.join(repo, "a.txt"), "wb") as handle:
    handle.write(b"a\n")
os.remove(os.path.join(repo, "b.txt"))
out["clone_missing"] = m.clone_tree_problems(repo, env)
with open(os.path.join(repo, "b.txt"), "wb") as handle:
    handle.write(b"b\n")
os.chmod(os.path.join(repo, "a.txt"), 0o755)
out["clone_mode"] = m.clone_tree_problems(repo, env)
os.chmod(os.path.join(repo, "a.txt"), 0o644)
nested = os.path.join(repo, "sub", ".git")
os.makedirs(nested)
with open(os.path.join(nested, "config"), "wb") as handle:
    handle.write(b"[core]\n")
out["clone_nested_git"] = m.clone_tree_problems(repo, env)
os.remove(os.path.join(nested, "config"))
os.rmdir(nested)
not_repo = os.path.join(base, "notrepo")
os.mkdir(not_repo)
out["clone_not_repo"] = m.clone_tree_problems(not_repo, env)
out["files_not_repo"] = DeployBuildRulesOutcome(lambda: m.clone_files(not_repo, env, ["a.txt"]))
real_run = m.build_run
def malformed_run(args, env, cwd, timeout=300):
    return types.SimpleNamespace(returncode=0, stdout=b"bad record\0", stderr=b"")
m.build_run = malformed_run
out["clone_malformed"] = DeployBuildRulesOutcome(lambda: m.clone_tree_problems(repo, env))
out["files_malformed"] = DeployBuildRulesOutcome(lambda: m.clone_files(repo, env, ["a.txt"]))
m.build_run = real_run
os.remove(os.path.join(repo, "empty.txt"))
os.mkfifo(os.path.join(repo, "empty.txt"), 0o644)
def fifo_result():
    result = m.clone_files(repo, env, ["empty.txt"])
    return {name: [len(data), mode.decode()] for name, (data, mode) in result.items()}
out["files_fifo"] = DeployBuildRulesOutcome(fifo_result)
outside = os.path.join(base, "outside")
os.mkdir(outside)
os.chmod(outside, 0o755)
keep = os.path.join(outside, "keep")
with open(keep, "wb") as handle:
    handle.write(b"keep\n")
root = os.path.join(base, "root")
os.mkdir(root)
os.chmod(root, 0o700)
root_sub = os.path.join(root, "sub")
os.mkdir(root_sub)
os.chmod(root_sub, 0o755)
os.symlink(outside, os.path.join(root, "link"))
m.remove_build_root(root)
out["cleanup_root_gone"] = not os.path.exists(root)
out["cleanup_outside_mode"] = oct(stat.S_IMODE(os.stat(outside).st_mode))
out["cleanup_outside_kept"] = os.path.exists(keep)
root2 = os.path.join(base, "root2")
os.mkdir(root2)
os.chmod(root2, 0o700)
root2_sub = os.path.join(root2, "sub")
os.mkdir(root2_sub)
os.chmod(root2_sub, 0o700)
real_chmod = m.os.chmod
def failing_chmod(path, mode):
    if path == root2_sub:
        raise PermissionError(13, "Permission denied", path)
    return real_chmod(path, mode)
m.os.chmod = failing_chmod
try:
    out["cleanup_chmod_error"] = DeployBuildRulesOutcome(lambda: m.remove_build_root(root2) or "ok")
finally:
    m.os.chmod = real_chmod
out["cleanup_root2_gone"] = not os.path.exists(root2)
root3 = os.path.join(base, "root3")
os.mkdir(root3)
os.chmod(root3, 0o700)
root3_sub = os.path.join(root3, "sub")
os.mkdir(root3_sub)
with open(os.path.join(root3_sub, "file"), "wb") as handle:
    handle.write(b"x")
os.chmod(root3_sub, 0o500)
def failing_chmod3(path, mode):
    if path == root3_sub:
        raise PermissionError(13, "Permission denied", path)
    return real_chmod(path, mode)
m.os.chmod = failing_chmod3
try:
    out["cleanup_rmtree_error"] = DeployBuildRulesOutcome(lambda: m.remove_build_root(root3) or "ok")
finally:
    m.os.chmod = real_chmod
out["cleanup_root3_gone"] = not os.path.exists(root3)
os.chmod(root3_sub, 0o700)
shutil.rmtree(root3)
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got)
	requireText := func(name, want string) {
		t.Helper()
		if fmt.Sprint(got[name]) != want {
			t.Errorf("%s: %v, want %q", name, got[name], want)
		}
	}
	requireText("blob_good", "<nil>")
	requireText("blob_exec", "<nil>")
	requireText("blob_exec_as_plain", "differs from the commit")
	requireText("blob_plain_as_exec", "differs from the commit")
	requireText("blob_sha256", "<nil>")
	requireText("blob_mode_160000", "differs from the commit")
	requireText("blob_fifo_empty", "differs from the commit")
	requireText("blob_symlink", "differs from the commit")
	requireText("blob_missing", "is missing")
	if list, ok := got["clone_clean"].([]any); !ok || len(list) != 0 {
		t.Errorf("clone_clean: %v", got["clone_clean"])
	}
	if list, ok := got["clone_tracked_clean"].([]any); !ok || len(list) != 0 {
		t.Errorf("clone_tracked_clean: %v", got["clone_tracked_clean"])
	}
	for name, want := range map[string]string{
		"clone_extra":      "extra is not in the commit",
		"clone_changed":    "a.txt differs from the commit",
		"clone_missing":    "b.txt is missing",
		"clone_mode":       "a.txt differs from the commit",
		"clone_nested_git": "sub/.git/config is not in the commit",
		"clone_not_repo":   "git ls-tree failed:",
		"clone_malformed":  "git ls-tree printed b'bad record'",
		"files_malformed":  "a.txt is not a file of the commit",
	} {
		if !strings.Contains(fmt.Sprint(got[name]), want) {
			t.Errorf("%s: %v, want %q", name, got[name], want)
		}
	}
	if list, ok := got["clone_tracked_extra"].([]any); !ok || len(list) != 0 {
		t.Errorf("clone_tracked_extra: %v", got["clone_tracked_extra"])
	}
	fifo, ok := got["files_fifo"].([]any)
	if !ok || len(fifo) != 2 || fifo[0] != false || !strings.Contains(fmt.Sprint(fifo[1]), "differs from the commit") {
		t.Errorf("files_fifo: %v, want a refusal naming the clone change", got["files_fifo"])
	}
	filesNotRepo, _ := got["files_not_repo"].([]any)
	if filesNotRepo == nil || filesNotRepo[0] != false ||
		!strings.Contains(fmt.Sprint(filesNotRepo[1]), "git ls-tree failed:") {
		t.Errorf("files_not_repo: %v", got["files_not_repo"])
	}
	requireText("cleanup_root_gone", "true")
	requireText("cleanup_outside_mode", "0o755")
	requireText("cleanup_outside_kept", "true")
	if outcome, ok := got["cleanup_chmod_error"].([]any); !ok || len(outcome) != 2 ||
		outcome[0] != true || outcome[1] != "ok" {
		t.Errorf("cleanup_chmod_error: %v", got["cleanup_chmod_error"])
	}
	requireText("cleanup_root2_gone", "true")
	if outcome, ok := got["cleanup_rmtree_error"].([]any); !ok || len(outcome) != 2 ||
		outcome[0] != true || outcome[1] != "ok" {
		t.Errorf("cleanup_rmtree_error: %v, want cleanup to keep going", got["cleanup_rmtree_error"])
	}
	requireText("cleanup_root3_gone", "false")
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesHermeticBuildRootAndFolders(t *testing.T) {
	t.Parallel()
	r := newBuildRepo(t, deployBuildPython)
	goBin := r.fakeGo("go1.26.12", r.commit, "false")
	probe := DeployBuildRulesOutcomePrelude + `
go_bin, repo, commit, tmp = sys.argv[2:6]
os.environ["TMPDIR"] = tmp
out = {}
real_mkdtemp = m.tempfile.mkdtemp
real_mkdir = m.os.mkdir
real_lstat = m.os.lstat
real_acl = m.build_acl_problem
real_checkout_config = m.checkout_config_problems
out_dir = os.path.join(tmp, "payload")
def call():
    return DeployBuildRulesOutcome(lambda: list(m.hermetic_build(go_bin, repo, commit, out_dir, (), lambda name, data: None)))
def root_case(name, mode, uid, acl_text=None):
    created = {}
    def fake_mkdtemp(prefix="tmp", dir=None):
        path = os.path.join(dir, prefix + name)
        os.mkdir(path, 0o700)
        os.chmod(path, mode)
        created["root"] = path
        if uid is not None:
            def fake_lstat(candidate, *args, **kwargs):
                st = real_lstat(candidate, *args, **kwargs)
                if candidate == path:
                    values = (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid, st.st_gid,
                              st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
                    return os.stat_result(values)
                return st
            m.os.lstat = fake_lstat
        if acl_text is not None:
            def fake_acl(p, st, builder, any_list=False):
                if p == path and any_list:
                    return acl_text
                return real_acl(p, st, builder, any_list=any_list)
            m.build_acl_problem = fake_acl
        return path
    m.tempfile.mkdtemp = fake_mkdtemp
    try:
        result = call()
    finally:
        m.tempfile.mkdtemp = real_mkdtemp
        m.os.lstat = real_lstat
        m.build_acl_problem = real_acl
    out[name] = {
        "result": result,
        "created": sorted(created.keys()),
        "gone": not os.path.exists(created["root"]) if "root" in created else False,
    }
root_case("mode_wrong", 0o755, None)
root_case("uid_other", 0o700, os.geteuid() + 1000)
root_case("uid_root", 0o700, 0)
root_case("acl", 0o700, None, "test access control list")
modes = {}
created_root = {}
def mkdtemp_recording(prefix="tmp", dir=None):
    path = os.path.join(dir, prefix + "folders")
    real_mkdir(path, 0o700)
    os.chmod(path, 0o700)
    created_root["root"] = path
    return path
def mkdir_recording(path, mode=0o777, *args, **kwargs):
    if path.startswith(created_root["root"] + os.sep):
        modes[os.path.basename(path)] = mode
    return real_mkdir(path, mode, *args, **kwargs)
m.tempfile.mkdtemp = mkdtemp_recording
m.os.mkdir = mkdir_recording
def stop_after_folders(*args, **kwargs):
    raise m.Refusal("stop after folders")
m.checkout_config_problems = stop_after_folders
try:
    outcome = call()
finally:
    m.tempfile.mkdtemp = real_mkdtemp
    m.os.mkdir = real_mkdir
    m.checkout_config_problems = real_checkout_config
out["folders"] = {"result": outcome, "modes": modes, "gone": not os.path.exists(created_root["root"])}
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got, goBin, r.repo, r.commit, r.tmp)
	checkRootRefusal := func(name, contains string) {
		t.Helper()
		entry, ok := got[name].(map[string]any)
		if !ok {
			t.Fatalf("%s: %v", name, got[name])
		}
		result, ok := entry["result"].([]any)
		if !ok || len(result) != 2 || result[0] != false {
			t.Fatalf("%s: %v, want a refusal", name, entry["result"])
		}
		text := fmt.Sprint(result[1])
		if !strings.Contains(text, "the build root:") || !strings.Contains(text, contains) {
			t.Errorf("%s: %q, want a refusal naming %q", name, text, contains)
		}
		if entry["gone"] != true {
			t.Errorf("%s: build root left behind: %v", name, entry["gone"])
		}
	}
	checkRootRefusal("mode_wrong", "is not the builder's alone (0755")
	checkRootRefusal("uid_other", "uid "+fmt.Sprint(os.Geteuid()+1000))
	checkRootRefusal("uid_root", "uid 0")
	checkRootRefusal("acl", "the build root: test access control list")
	folders, ok := got["folders"].(map[string]any)
	if !ok {
		t.Fatalf("folders: %v", got["folders"])
	}
	result, _ := folders["result"].([]any)
	if result == nil || result[0] != false || !strings.Contains(fmt.Sprint(result[1]), "stop after folders") {
		t.Errorf("folders result: %v", folders["result"])
	}
	if folders["gone"] != true {
		t.Errorf("folders build root left behind: %v", folders["gone"])
	}
	modes, ok := folders["modes"].(map[string]any)
	if !ok {
		t.Fatalf("folders modes: %v", folders["modes"])
	}
	for _, name := range []string{"home", "tmp", "gocache", "gomodcache", "gopath", "out"} {
		if modes[name] != float64(0o700) {
			t.Errorf("folder %s mode %v, want 0700", name, modes[name])
		}
	}
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesHermeticBuildEnvironment(t *testing.T) {
	t.Parallel()
	r := newBuildRepo(t, deployBuildPython)
	goBin := r.fakeGo("go1.26.12", r.commit, "false")
	probe := DeployBuildRulesOutcomePrelude + `
import types
go_bin, repo, commit, tmp, state = sys.argv[2:7]
os.environ["TMPDIR"] = tmp
goroot = os.path.join(state, "goroot")
out_dir = os.path.join(tmp, "payload")
env_json = os.path.join(state, "env-json")
out = {}
def run():
    return DeployBuildRulesOutcome(lambda: list(m.hermetic_build(go_bin, repo, commit, out_dir, (), lambda name, data: None)))
real_run = m.build_run
def with_goversion(rc, stdout, stderr, fn):
    def fake(args, env, cwd, timeout=300):
        if args and args[0] == go_bin and args[1:] == ["env", "GOVERSION"]:
            return types.SimpleNamespace(returncode=rc, stdout=stdout, stderr=stderr)
        return real_run(args, env, cwd, timeout)
    m.build_run = fake
    try:
        return fn()
    finally:
        m.build_run = real_run
out["version_fails"] = with_goversion(1, b"go1.26.12\n", b"", run)
out["version_stderr"] = with_goversion(1, b"", b"boom\n", run)
out["version_stderr_long"] = with_goversion(1, b"", b"e" * 500 + b"\n", run)
def write_env_json(text):
    with open(env_json, "w", encoding="utf-8") as handle:
        handle.write(text)
def remove_env_json():
    if os.path.exists(env_json):
        os.remove(env_json)
remove_env_json()
write_env_json("not json")
out["invalid_json"] = run()
remove_env_json()
write_env_json(json.dumps({"GOROOT": goroot}))
out["missing_modcache"] = run()
remove_env_json()
saved_tmp = os.environ.get("TMPDIR")
os.environ["TMPDIR"] = ""
try:
    out["empty_tmpdir"] = run()
finally:
    os.environ["TMPDIR"] = saved_tmp
def read_proxy():
    values = {}
    with open(os.path.join(state, "go-env"), encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            key, _, value = line.partition("=")
            values[key] = value
    return values.get("GOPROXY")
def seed_case(name, modcache):
    write_env_json(json.dumps({"GOROOT": goroot, "GOMODCACHE": modcache}))
    result = run()
    out[name] = {"result": result, "proxy": read_proxy()}
base = os.path.realpath(os.getcwd())
valid = os.path.join(base, "modcache")
os.makedirs(os.path.join(valid, "cache", "download"))
seed_case("seed_valid", valid)
missing = os.path.join(base, "modmissing")
os.mkdir(missing)
seed_case("seed_missing", missing)
relative = "relmod"
os.makedirs(os.path.join(relative, "cache", "download"))
seed_case("seed_relative", relative)
comma = os.path.join(base, "mod,comma")
os.makedirs(os.path.join(comma, "cache", "download"))
seed_case("seed_comma", comma)
remove_env_json()
saved_modcache = os.environ.get("GOMODCACHE")
os.environ["GOMODCACHE"] = valid
try:
    caller_result = run()
    out["caller_modcache"] = {"result": caller_result, "proxy": read_proxy()}
finally:
    if saved_modcache is None:
        os.environ.pop("GOMODCACHE", None)
    else:
        os.environ["GOMODCACHE"] = saved_modcache
out["expected_seed"] = "file://" + os.path.join(valid, "cache", "download") + ",https://proxy.golang.org"
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got, goBin, r.repo, r.commit, r.tmp, r.state)
	requireRefused := func(name, contains string) {
		t.Helper()
		outcome, ok := got[name].([]any)
		if !ok || len(outcome) != 2 || outcome[0] != false {
			t.Fatalf("%s: %v, want a refusal", name, got[name])
		}
		text := fmt.Sprint(outcome[1])
		if !strings.Contains(text, contains) {
			t.Errorf("%s: %q, want a refusal naming %q", name, text, contains)
		}
	}
	requireRefused("version_fails", "the build needs go1.26.12, found 'go1.26.12'")
	requireRefused("version_stderr", "found 'boom'")
	if text := fmt.Sprint(got["version_stderr_long"]); !strings.Contains(text, "found '"+strings.Repeat("e", 200)+"'") ||
		strings.Contains(text, strings.Repeat("e", 201)) {
		t.Errorf("version_stderr_long: %q, want 200 characters of go's error", text)
	}
	requireRefused("invalid_json", "go env did not name GOROOT and GOMODCACHE")
	requireRefused("missing_modcache", "go env did not name GOROOT and GOMODCACHE")
	emptyTmp, ok := got["empty_tmpdir"].([]any)
	if !ok || len(emptyTmp) != 2 || emptyTmp[0] != true {
		t.Errorf("empty_tmpdir: %v, want the fallback temporary folder accepted", got["empty_tmpdir"])
	}
	expectedSeed, _ := got["expected_seed"].(string)
	seedCase := func(name, wantProxy string) {
		t.Helper()
		entry, ok := got[name].(map[string]any)
		if !ok {
			t.Fatalf("%s: %v", name, got[name])
		}
		result, _ := entry["result"].([]any)
		if result == nil || result[0] != true {
			t.Fatalf("%s: %v, want success", name, entry["result"])
		}
		if entry["proxy"] != wantProxy {
			t.Errorf("%s: GOPROXY %q, want %q", name, entry["proxy"], wantProxy)
		}
	}
	seedCase("seed_valid", expectedSeed)
	seedCase("seed_missing", "https://proxy.golang.org")
	seedCase("seed_relative", "https://proxy.golang.org")
	seedCase("seed_comma", "https://proxy.golang.org")
	caller, ok := got["caller_modcache"].(map[string]any)
	if !ok {
		t.Fatalf("caller_modcache: %v", got["caller_modcache"])
	}
	callerResult, _ := caller["result"].([]any)
	if callerResult == nil || callerResult[0] != true || caller["proxy"] != expectedSeed {
		t.Errorf("caller_modcache: %v, proxy %v, want success with %q", caller["result"], caller["proxy"], expectedSeed)
	}
	r.git("config", "include.path", filepath.Join(t.TempDir(), "other"))
	dropGroupAndOtherWrite(t, r.repo)
	_, stderr, code := r.build(goBin, filepath.Join(t.TempDir(), "payload"), r.commit)
	if code != 1 || !strings.Contains(stderr, "includes other files (include.path)") {
		t.Fatalf("build: exit %d, stderr %q, want the checkout config include refused", code, stderr)
	}
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesHermeticBuildCloneHead(t *testing.T) {
	t.Parallel()
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	if realGit, err = filepath.Abs(realGit); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(t.TempDir(), "fakebin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("#!/bin/sh\ncase \"$PWD\" in\n  */clone)\n"+
		"    if [ \"$1\" = rev-parse ] && [ \"$2\" = --verify ] && [ \"$3\" = HEAD ]; then\n"+
		"      printf '%%s\\n' %q\n      exit 0\n    fi\n    ;;\nesac\nexec %q \"$@\"\n",
		strings.Repeat("b", 40), realGit)
	git := filepath.Join(fakeBin, "git")
	if err := os.WriteFile(git, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(git, 0o755); err != nil {
		t.Fatal(err)
	}
	r := newBuildRepo(t, deployBuildPython)
	goBin := r.fakeGo("go1.26.12", r.commit, "false")
	probe := DeployBuildRulesOutcomePrelude + `
go_bin, repo, commit, tmp, fakebin = sys.argv[2:7]
os.environ["TMPDIR"] = tmp
m.BUILD_PATH = fakebin
out_dir = os.path.join(tmp, "payload")
result = DeployBuildRulesOutcome(lambda: list(m.hermetic_build(go_bin, repo, commit, out_dir, (), lambda name, data: None)))
print(json.dumps({"result": result}))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got, goBin, r.repo, r.commit, r.tmp, fakeBin)
	outcome, ok := got["result"].([]any)
	if !ok || len(outcome) != 2 || outcome[0] != false {
		t.Fatalf("clone head: %v, want a refusal", got["result"])
	}
	want := "the build's clone is at " + strings.Repeat("b", 40) + ", not " + r.commit
	if !strings.Contains(fmt.Sprint(outcome[1]), want) {
		t.Errorf("clone head: %q, want %q", outcome[1], want)
	}
	requireNoBuildRoot(t, r.tmp)
}

func runDeployBuildRulesBuild(t *testing.T, r *agsBuildRepo, scripts bool, out string) (string, string, int) {
	t.Helper()
	args := []string{"-I", "-B", filepath.Join(r.repo, filepath.FromSlash(deployBuildPython)), "build",
		"--out", out, "--commit", r.commit, "--go", filepath.Join(r.state, "go")}
	if scripts {
		args = append(args, "--scripts")
	}
	cmd := exec.Command("python3", args...)
	cmd.Dir = r.state
	cmd.Env = append(append(os.Environ(),
		"GOCACHE="+filepath.Join(r.state, "gocache"),
		"GOMODCACHE="+filepath.Join(r.state, "gomodcache"),
		"GOPATH="+filepath.Join(r.state, "gopath"),
		"TMPDIR="+r.tmp), r.env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesCmdBuildBrokenLinks(t *testing.T) {
	t.Parallel()
	r, _ := newDeployScriptsRepo(t)
	goBin := r.fakeGo("go1.26.12", r.commit, "false")
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(parent, "payload")
	if err := os.Symlink(filepath.Join(parent, "missing-payload"), out); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := r.build(goBin, out, r.commit)
	if code != 1 || !strings.Contains(stderr, "already exists (File exists); name a new one") {
		t.Fatalf("build: exit %d, stderr %q, want the broken payload symlink refused", code, stderr)
	}
	if _, err := os.Lstat(filepath.Join(r.state, "go-env")); !os.IsNotExist(err) {
		t.Fatalf("the build ran go after the broken payload symlink: %v", err)
	}
	info, err := os.Lstat(out)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the broken payload symlink changed: %v %v", info, err)
	}
	r2, _ := newDeployScriptsRepo(t)
	r2.fakeGo("go1.26.12", r2.commit, "false")
	upload := filepath.Join(t.TempDir(), "upload")
	if err := os.Mkdir(upload, 0o755); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(upload, "scripts")
	if err := os.Symlink(filepath.Join(upload, "missing-scripts"), broken); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = runDeployBuildRulesBuild(t, r2, true, filepath.Join(upload, "payload"))
	if code != 1 || !strings.Contains(stderr, "already exists (File exists); name a new payload folder") {
		t.Fatalf("build --scripts: exit %d, stderr %q, want the broken scripts symlink refused", code, stderr)
	}
	if _, err := os.Lstat(filepath.Join(r2.state, "go-env")); !os.IsNotExist(err) {
		t.Fatalf("the build ran go after the broken scripts symlink: %v", err)
	}
	info, err = os.Lstat(broken)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the broken scripts symlink changed: %v %v", info, err)
	}
	requireNoBuildRoot(t, r.tmp)
	requireNoBuildRoot(t, r2.tmp)
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesWritePayloadAndScripts(t *testing.T) {
	t.Parallel()
	probe := DeployBuildRulesOutcomePrelude + `
import errno, stat
base = os.path.realpath(os.getcwd())
out = {}
def mode(path):
    return oct(stat.S_IMODE(os.stat(path).st_mode))
def read(path):
    with open(path, "rb") as handle:
        return handle.read().decode()
parent = os.path.join(base, "payload-parent")
os.mkdir(parent)
os.chmod(parent, 0o755)
first = os.path.join(parent, "first")
old_umask = os.umask(0o022)
try:
    sums = m.write_payload(first, {"a": b"alpha", "b": b"beta"})
finally:
    os.umask(old_umask)
out["wp_folder_mode"] = mode(first)
out["wp_file_modes"] = [mode(os.path.join(first, "a")), mode(os.path.join(first, "b"))]
out["wp_contents"] = [read(os.path.join(first, "a")), read(os.path.join(first, "b"))]
out["wp_sums"] = sums
second = os.path.join(parent, "second")
old_umask = os.umask(0o077)
try:
    m.write_payload(second, {"a": b"alpha"})
finally:
    os.umask(old_umask)
out["wp_umask_mode"] = mode(os.path.join(second, "a"))
failing_root = os.path.join(parent, "fchmod-fails")
real_fchmod = m.os.fchmod
def failing_fchmod(fd, mode):
    raise OSError(errno.EIO, os.strerror(errno.EIO))
m.os.fchmod = failing_fchmod
old_umask = os.umask(0o022)
try:
    out["wp_fchmod_fail"] = DeployBuildRulesOutcome(lambda: m.write_payload(failing_root, {"a": b"alpha"}))
finally:
    os.umask(old_umask)
    m.os.fchmod = real_fchmod
left = os.path.join(failing_root, "a")
out["wp_fchmod_left"] = [os.path.exists(left), mode(left) if os.path.exists(left) else "", read(left) if os.path.exists(left) else ""]
real_mkdir = m.os.mkdir
out_target = os.path.join(base, "outside")
with open(out_target, "wb") as handle:
    handle.write(b"keep")
os.chmod(out_target, 0o644)
race = os.path.join(parent, "race-link")
def mkdir_with_link(path, mode=0o777):
    real_mkdir(path, mode)
    os.symlink(out_target, os.path.join(path, "a"))
m.os.mkdir = mkdir_with_link
try:
    out["wp_symlink"] = DeployBuildRulesOutcome(lambda: m.write_payload(race, {"a": b"new"}))
finally:
    m.os.mkdir = real_mkdir
out["wp_symlink_target"] = read(out_target)
race2 = os.path.join(parent, "race-exists")
def mkdir_with_file(path, mode=0o777):
    real_mkdir(path, mode)
    with open(os.path.join(path, "a"), "wb") as handle:
        handle.write(b"old")
m.os.mkdir = mkdir_with_file
try:
    out["wp_exists"] = DeployBuildRulesOutcome(lambda: m.write_payload(race2, {"a": b"new"}))
finally:
    m.os.mkdir = real_mkdir
out["wp_exists_content"] = read(os.path.join(race2, "a"))
upload = os.path.join(base, "upload")
os.mkdir(upload)
os.chmod(upload, 0o755)
copies = {
    "scripts/run.sh": (b"#!/bin/sh\necho hi\n", b"100755"),
    "scripts/internal/a.sh": (b"a\n", b"100644"),
    "scripts/internal/b.sh": (b"b\n", b"100644"),
}
old_umask = os.umask(0o077)
try:
    m.write_scripts(upload, copies)
finally:
    os.umask(old_umask)
out["ws_modes"] = {
    "scripts": mode(os.path.join(upload, "scripts")),
    "internal": mode(os.path.join(upload, "scripts", "internal")),
    "run": mode(os.path.join(upload, "scripts", "run.sh")),
    "a": mode(os.path.join(upload, "scripts", "internal", "a.sh")),
    "b": mode(os.path.join(upload, "scripts", "internal", "b.sh")),
}
out["ws_contents"] = [
    read(os.path.join(upload, "scripts", "run.sh")),
    read(os.path.join(upload, "scripts", "internal", "a.sh")),
    read(os.path.join(upload, "scripts", "internal", "b.sh")),
]
race3 = os.path.join(base, "upload-race")
os.makedirs(os.path.join(race3, "scripts", "internal"))
os.chmod(race3, 0o755)
os.chmod(os.path.join(race3, "scripts"), 0o755)
os.chmod(os.path.join(race3, "scripts", "internal"), 0o755)
os.symlink(out_target, os.path.join(race3, "scripts", "internal", "b.sh"))
real_chmod = m.os.chmod
m.os.mkdir = lambda path, mode=0o777: None
m.os.chmod = lambda path, mode: None
try:
    out["ws_symlink"] = DeployBuildRulesOutcome(lambda: m.write_scripts(race3, {"scripts/internal/b.sh": (b"new", b"100644")}))
finally:
    m.os.mkdir = real_mkdir
    m.os.chmod = real_chmod
out["ws_symlink_target"] = read(out_target)
race4 = os.path.join(base, "upload-exists")
os.makedirs(os.path.join(race4, "scripts", "internal"))
os.chmod(race4, 0o755)
os.chmod(os.path.join(race4, "scripts"), 0o755)
os.chmod(os.path.join(race4, "scripts", "internal"), 0o755)
with open(os.path.join(race4, "scripts", "internal", "b.sh"), "wb") as handle:
    handle.write(b"old")
m.os.mkdir = lambda path, mode=0o777: None
m.os.chmod = lambda path, mode: None
try:
    out["ws_exists"] = DeployBuildRulesOutcome(lambda: m.write_scripts(race4, {"scripts/internal/b.sh": (b"new", b"100644")}))
finally:
    m.os.mkdir = real_mkdir
    m.os.chmod = real_chmod
out["ws_exists_content"] = read(os.path.join(race4, "scripts", "internal", "b.sh"))
relative_repo = os.path.join(base, "relative")
os.makedirs(os.path.join(relative_repo, "scripts", "internal"))
helper = os.path.join(relative_repo, "scripts", "internal", "remote_alpha_deploy_es_binaries_build.py")
with open(helper, "wb") as handle:
    pass
os.chmod(helper, 0o644)
for folder in (relative_repo, os.path.join(relative_repo, "scripts"), os.path.join(relative_repo, "scripts", "internal")):
    os.chmod(folder, 0o755)
saved_cwd = os.getcwd()
saved_file = m.__file__
os.chdir(relative_repo)
m.__file__ = os.path.join("scripts", "internal", "remote_alpha_deploy_es_binaries_build.py")
try:
    out["stage_relative_file"] = m.stage_scripts_problems(relative_repo, os.geteuid(), False)
finally:
    m.__file__ = saved_file
    os.chdir(saved_cwd)
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got)
	if got["wp_folder_mode"] != "0o755" {
		t.Errorf("payload folder mode: %v, want 0o755", got["wp_folder_mode"])
	}
	if fmt.Sprint(got["wp_file_modes"]) != "[0o755 0o755]" {
		t.Errorf("payload file modes: %v, want both 0o755", got["wp_file_modes"])
	}
	if fmt.Sprint(got["wp_contents"]) != "[alpha beta]" {
		t.Errorf("payload contents: %v", got["wp_contents"])
	}
	sums, ok := got["wp_sums"].(map[string]any)
	if !ok || sums["a"] != sha256Hex([]byte("alpha")) || sums["b"] != sha256Hex([]byte("beta")) {
		t.Errorf("payload sums: %v", got["wp_sums"])
	}
	if got["wp_umask_mode"] != "0o755" {
		t.Errorf("payload file mode under umask 077: %v, want 0o755", got["wp_umask_mode"])
	}
	fchmodFail, ok := got["wp_fchmod_fail"].([]any)
	if !ok || len(fchmodFail) != 2 || fchmodFail[0] != false ||
		!strings.Contains(fmt.Sprint(fchmodFail[1]), "OSError") ||
		!strings.Contains(fmt.Sprint(fchmodFail[1]), "Errno 5") {
		t.Fatalf("wp_fchmod_fail: %v, want the fchmod OSError", got["wp_fchmod_fail"])
	}
	left, ok := got["wp_fchmod_left"].([]any)
	if !ok || len(left) != 3 || left[0] != true || left[1] != "0o755" || left[2] != "" {
		t.Errorf("wp_fchmod_left: %v, want the empty payload file left with mode 0755", got["wp_fchmod_left"])
	}
	for name, kind := range map[string]string{
		"wp_symlink": "FileExistsError",
		"wp_exists":  "FileExistsError",
		"ws_symlink": "FileExistsError",
		"ws_exists":  "FileExistsError",
	} {
		outcome, ok := got[name].([]any)
		if !ok || len(outcome) != 2 || outcome[0] != false ||
			!strings.Contains(fmt.Sprint(outcome[1]), kind) {
			t.Fatalf("%s: %v, want an error of kind %s", name, got[name], kind)
		}
	}
	if got["wp_symlink_target"] != "keep" {
		t.Errorf("write_payload followed a symlink: target %q", got["wp_symlink_target"])
	}
	if got["wp_exists_content"] != "old" {
		t.Errorf("write_payload replaced an existing file: %q", got["wp_exists_content"])
	}
	if got["ws_symlink_target"] != "keep" {
		t.Errorf("write_scripts followed a symlink: target %q", got["ws_symlink_target"])
	}
	if got["ws_exists_content"] != "old" {
		t.Errorf("write_scripts replaced an existing file: %q", got["ws_exists_content"])
	}
	if fmt.Sprint(got["ws_modes"]) != "map[a:0o644 b:0o644 internal:0o755 run:0o755 scripts:0o755]" {
		t.Errorf("script modes: %v", got["ws_modes"])
	}
	if fmt.Sprint(got["ws_contents"]) != "[#!/bin/sh\necho hi\n a\n b\n]" {
		t.Errorf("script contents: %v", got["ws_contents"])
	}
	if list, ok := got["stage_relative_file"].([]any); !ok || len(list) != 0 {
		t.Errorf("stage_relative_file: %v, want the helper judged by its absolute path", got["stage_relative_file"])
	}
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesCmdBuildProvenanceAndLimits(t *testing.T) {
	t.Parallel()
	probe := DeployBuildRulesOutcomePrelude + `
import calendar, contextlib, io, stat, time, types
base = os.path.realpath(os.getcwd())
os.umask(0o022)
out = {}
def fake_hermetic(go, repo, commit, out_dir, packages, check_binary, files=()):
    return {"es": b"es-bytes"}, "go1.26.12", {}
def fake_payload(out_dir, blobs):
    os.mkdir(out_dir, 0o755)
    os.chmod(out_dir, 0o755)
    sums = {}
    for name, data in blobs.items():
        path = os.path.join(out_dir, name)
        with open(path, "wb") as handle:
            handle.write(data)
        os.chmod(path, 0o755)
        sums[name] = hashlib.sha256(data).hexdigest()
    return sums
m.hermetic_build = fake_hermetic
m.write_payload = fake_payload
m.stage_scripts_problems = lambda repo, builder, scripts: []
saved_tz = os.environ.get("TZ")
os.environ["TZ"] = "EST5"
time.tzset()
out_path = os.path.join(base, "payload")
args = types.SimpleNamespace(out=out_path, commit="a" * 40, go="/fake/go", scripts=False)
stdout = io.StringIO()
try:
    with contextlib.redirect_stdout(stdout):
        m.cmd_build(args)
finally:
    if saved_tz is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = saved_tz
    time.tzset()
printed = stdout.getvalue()
prov_path = os.path.join(out_path, "build-provenance.json")
with open(prov_path, "r", encoding="utf-8") as handle:
    content = handle.read()
parsed = json.loads(content)
built = calendar.timegm(time.strptime(parsed["built_at"], "%Y-%m-%dT%H:%M:%SZ"))
out["prov_stdout_equals_file"] = printed == content
out["prov_file_mode"] = oct(stat.S_IMODE(os.stat(prov_path).st_mode))
out["prov_built_at_delta"] = abs(built - time.time())
out["prov_fields"] = sorted(parsed.keys())
race_out = os.path.join(base, "prov-race")
target = os.path.join(base, "prov-target")
with open(target, "wb") as handle:
    handle.write(b"keep")
os.chmod(target, 0o644)
def fake_payload_link(out_dir, blobs):
    os.mkdir(out_dir, 0o755)
    os.chmod(out_dir, 0o755)
    os.symlink(target, os.path.join(out_dir, "build-provenance.json"))
    return {}
m.write_payload = fake_payload_link
race_args = types.SimpleNamespace(out=race_out, commit="a" * 40, go="/fake/go", scripts=False)
out["prov_symlink"] = DeployBuildRulesOutcome(lambda: m.cmd_build(race_args))
with open(target, "rb") as handle:
    out["prov_symlink_target"] = handle.read().decode()
def refusal_limits(count):
    m.stage_scripts_problems = lambda repo, builder, scripts: ["p%d" % i for i in range(count)]
    target = os.path.join(base, "limit-" + str(count))
    args = types.SimpleNamespace(out=target, commit="a" * 40, go="/fake/go", scripts=False)
    return DeployBuildRulesOutcome(lambda: m.cmd_build(args))
out["limit_20"] = refusal_limits(20)
out["limit_21"] = refusal_limits(21)
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got)
	if got["prov_stdout_equals_file"] != true {
		t.Errorf("the build printed other provenance than it wrote")
	}
	if got["prov_file_mode"] != "0o644" {
		t.Errorf("provenance mode: %v, want 0o644", got["prov_file_mode"])
	}
	delta, ok := got["prov_built_at_delta"].(float64)
	if !ok || delta > 600 {
		t.Errorf("built_at is not the current UTC time: %v seconds off", got["prov_built_at_delta"])
	}
	if fmt.Sprint(got["prov_fields"]) != "[build_commands built_at dirty_worktree git_commit git_status_short go_version schema sha256 source_kind]" {
		t.Errorf("provenance fields: %v", got["prov_fields"])
	}
	provSymlink, _ := got["prov_symlink"].([]any)
	if provSymlink == nil || provSymlink[0] != false ||
		!strings.Contains(fmt.Sprint(provSymlink[1]), "FileExistsError") || got["prov_symlink_target"] != "keep" {
		t.Errorf("prov_symlink: %v, target %q, want FileExistsError and the target kept", got["prov_symlink"], got["prov_symlink_target"])
	}
	for _, item := range []struct {
		name  string
		count int
	}{{"limit_20", 20}, {"limit_21", 21}} {
		outcome, ok := got[item.name].([]any)
		if !ok || len(outcome) != 2 || outcome[0] != false {
			t.Fatalf("%s: %v, want a refusal", item.name, got[item.name])
		}
		text := fmt.Sprint(outcome[1])
		if !strings.Contains(text, "p19") {
			t.Errorf("%s: %q, want p19 shown", item.name, text)
		}
		if item.count == 20 && strings.Contains(text, "more)") {
			t.Errorf("%s: %q, want no (and ... more) at 20", item.name, text)
		}
		if item.count == 21 && (!strings.Contains(text, "(and 1 more)") || strings.Contains(text, "p20")) {
			t.Errorf("%s: %q, want p0..p19 and (and 1 more)", item.name, text)
		}
	}
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesValidCommit(t *testing.T) {
	t.Parallel()
	probe := DeployBuildRulesOutcomePrelude + `
out = {}
def check(name, value):
    out[name] = DeployBuildRulesOutcome(lambda value=value: m.valid_commit(value))
valid = "0123456789abcdef" + "0123456789abcdef" + "01234567"
check("valid", valid)
check("all_hex", valid)
check("short", "abc1234")
check("upper", "A" * 40)
check("nonhex", "g" * 40)
check("long", "a" * 41)
check("empty", "")
check("none", None)
check("bytes", b"a" * 40)
check("forty_other", "a" * 39 + "0")
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got)
	check := func(name string, want bool) {
		t.Helper()
		outcome, ok := got[name].([]any)
		if !ok || len(outcome) != 2 || outcome[0] != true || outcome[1] != want {
			t.Errorf("%s: %v, want %v", name, got[name], want)
		}
	}
	check("valid", true)
	check("all_hex", true)
	check("short", false)
	check("upper", false)
	check("nonhex", false)
	check("long", false)
	check("empty", false)
	check("none", false)
	check("bytes", false)
	check("forty_other", true)
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesBuildSettingsRequired(t *testing.T) {
	t.Parallel()
	probe := DeployBuildRulesOutcomePrelude + `
settings = [
    "-buildmode=exe", "-compiler=gc", "-trimpath=true", "CGO_ENABLED=0",
    "GOARCH=amd64", "GOOS=linux", "GOAMD64=v1", "vcs=git",
    "vcs.revision=" + "a" * 40, "vcs.time=2026-12-04T00:00:00Z", "vcs.modified=false",
]
def blob_for(lines):
    mod = "path\texecution-substrate/cmd/es\n" + "".join("build\t" + line + "\n" for line in lines)
    return DeployBuildRulesBlob("go1.26.12", mod.encode(), True)[0]
out = {}
out["full"] = m.build_settings_problem(blob_for(settings), "limit") or ""
keys = ["-buildmode", "-compiler", "-trimpath", "CGO_ENABLED", "GOARCH", "GOOS", "GOAMD64", "vcs", "vcs.revision", "vcs.time", "vcs.modified"]
for key in keys:
    lines = [line for line in settings if not line.startswith(key + "=")]
    out["missing_" + key] = m.build_settings_problem(blob_for(lines), "limit") or ""
out["extra"] = m.build_settings_problem(blob_for(settings + ["DefaultGODEBUG=tlsrsakex=1"]), "limit") or ""
both = [line for line in settings if not line.startswith("-trimpath=")] + ["-ldflags=-X=y"]
out["both"] = m.build_settings_problem(blob_for(both), "limit") or ""
print(json.dumps(out))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got)
	if got["full"] != "" {
		t.Errorf("full settings: %v, want no problem", got["full"])
	}
	for _, key := range []string{"-buildmode", "-compiler", "-trimpath", "CGO_ENABLED", "GOARCH", "GOOS",
		"GOAMD64", "vcs", "vcs.revision", "vcs.time", "vcs.modified"} {
		text := fmt.Sprint(got["missing_"+key])
		if !strings.Contains(text, "it lacks "+key) || strings.Contains(text, "it carries") {
			t.Errorf("missing %s: %q, want only a lack of %s", key, text, key)
		}
	}
	if text := fmt.Sprint(got["extra"]); !strings.Contains(text, "it carries DefaultGODEBUG=tlsrsakex=1") ||
		strings.Contains(text, "it lacks") {
		t.Errorf("extra: %q, want the extra setting named", text)
	}
	both := fmt.Sprint(got["both"])
	carries, lacks := strings.Index(both, "it carries"), strings.Index(both, "it lacks")
	if carries < 0 || lacks < 0 || carries > lacks {
		t.Errorf("both: %q, want carries before lacks", both)
	}
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesCmdBuildRelativeOut(t *testing.T) {
	t.Parallel()
	r := newBuildRepo(t, deployBuildPython)
	goBin := r.fakeGo("go1.26.12", r.commit, "false")
	_, stderr, code := r.build(goBin, "payload", r.commit)
	if code != 0 {
		t.Fatalf("build with a relative payload folder: exit %d\n%s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(r.state, "payload", "build-provenance.json")); err != nil {
		t.Fatalf("the build did not put the payload relative to its working folder: %v", err)
	}
	requireNoBuildRoot(t, r.tmp)
}

func TestRemoteAlphaDeployESBinariesBuildDeployBuildRulesHermeticBuildCloneCommands(t *testing.T) {
	t.Parallel()
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	if realGit, err = filepath.Abs(realGit); err != nil {
		t.Fatal(err)
	}
	r := newBuildRepo(t, deployBuildPython)
	goBin := r.fakeGo("go1.26.12", r.commit, "false")
	probe := DeployBuildRulesOutcomePrelude + `
import shlex
go_bin, repo, commit, tmp, real_git = sys.argv[2:7]
os.environ["TMPDIR"] = tmp
base = os.path.realpath(os.getcwd())
fakebin = os.path.join(base, "fakebin")
os.mkdir(fakebin)
os.chmod(fakebin, 0o755)
log = os.path.join(base, "git.log")
config_copy = os.path.join(base, "config.copy")
NL = chr(10)
script = "#!/bin/sh" + NL
script += "echo \"$PWD|$*\" >> " + shlex.quote(log) + NL
script += "if [ \"$1\" = fetch ]; then" + NL
script += "  /bin/cp .git/config " + shlex.quote(config_copy) + " || exit 1" + NL
script += "fi" + NL
script += "exec " + shlex.quote(real_git) + " \"$@\"" + NL
git_path = os.path.join(fakebin, "git")
with open(git_path, "w", encoding="utf-8") as handle:
    handle.write(script)
os.chmod(git_path, 0o755)
m.BUILD_PATH = fakebin
out_dir = os.path.join(tmp, "payload")
result = DeployBuildRulesOutcome(lambda: list(m.hermetic_build(go_bin, repo, commit, out_dir, (), lambda name, data: None)))
with open(log, encoding="utf-8") as handle:
    lines = handle.read().splitlines()
with open(config_copy, encoding="utf-8") as handle:
    config = handle.read()
print(json.dumps({"result": result, "lines": lines, "config": config}))`
	var got map[string]any
	runDeployBuildRulesProbe(t, probe, &got, goBin, r.repo, r.commit, r.tmp, realGit)
	outcome, ok := got["result"].([]any)
	if !ok || len(outcome) != 2 || outcome[0] != true {
		t.Fatalf("clone commands: %v, want success", got["result"])
	}
	lines, ok := got["lines"].([]any)
	if !ok {
		t.Fatalf("clone commands log: %v", got["lines"])
	}
	requireArg := func(word string, args ...string) {
		t.Helper()
		for _, item := range lines {
			line := fmt.Sprint(item)
			fields := strings.SplitN(line, "|", 2)
			if len(fields) != 2 {
				continue
			}
			command := fields[1]
			if !strings.HasPrefix(command, word+" ") {
				continue
			}
			found := true
			for _, arg := range args {
				if !strings.Contains(command, arg) {
					found = false
				}
			}
			if found {
				return
			}
		}
		t.Fatalf("no %s command with %v in %v", word, args, lines)
	}
	requireArg("init", "--template=")
	requireArg("fetch", "--no-tags", "--no-auto-gc", "--depth=1")
	requireArg("checkout", "--detach")
	wantConfig := "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
	if got["config"] != wantConfig {
		t.Errorf("clone config: %q, want %q", got["config"], wantConfig)
	}
	requireNoBuildRoot(t, r.tmp)
}
