#!/usr/bin/env -S python3 -I
"""Remote Alpha ES binary deployment: build its payload.

This file is the build behind scripts/remote_alpha_deploy_es_binaries.sh,
whose stage step runs it on the caller's workstation:

  build --out <new folder> --commit <40-hex> --go <absolute path of go> [--scripts]

It builds es, es-runtime-support and the config checks of ES, AGS and EGS
of the named commit, which must be this clone's HEAD with its tracked files
unchanged, with go1.26.12, in the hermetic build of the build inputs block
below: a new build root with a new clone of the commit and new Go folders,
modules only as the commit's go.sum pins them, and the outside inputs
judged first. That block is the service upgrade's and the ES upgrade's, word
for word. Each binary's own Go build info must name its package and the
commit as a clean build, with exactly the build settings of the go build
info block. It writes the binaries and build-provenance.json into the new
payload folder, which may lie in the clone's ignored output folder, and
changes nothing else. With --scripts it also writes, from the build's
clone of the commit, the deployment's two scripts, which root runs on the
box, and scripts/internal/remote_alpha_output_dir.sh, whose function the
stage step puts in front of the batches that check the host's artifact
folder (root's install among them), into scripts/ next to the payload
folder (the upload tree), so that the files the stage step uploads, and
that output folder check, are the commit's, never copies of the caller's
worktree (RT95-2 of the red-team of PR 95, C95-1 of its rechecks). The
rest of each batch is the stage step's own text: its own scripts, this
file among them, run from the caller's worktree, so the clone, its
worktree too, must be writable by the operator alone. The build refuses
those scripts, and every folder on the way to them, when an account other
than the builder and root could change them, as it refuses such a .git
(stage_scripts_problems).

Whoever runs it is trusted with what it builds: root on the box installs
it. The checks guard against accidents and against other accounts of the
workstation, not against the builder.
"""

import argparse
import ctypes
import errno
import hashlib
import json
import os
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time


class Refusal(Exception):
    """A state the build refuses; nothing is built."""


SUPPORTED_GO_VERSION = "go1.26.12"
PROVENANCE = "build-provenance.json"
PROVENANCE_SCHEMA = "execution-substrate.remote-alpha.es-binary-deployment-payload.v2"
# What the payload holds: (file, package). The deployment installs es and
# es-runtime-support and runs the config checks on the box's configs first.
PAYLOAD = (("es", "./cmd/es"), ("es-runtime-support", "./cmd/es-runtime-support"),
           ("esconfigcheck", "./scripts/internal/esconfigcheck"),
           ("agsconfigcheck", "./scripts/internal/agsconfigcheck"),
           ("egsconfigcheck", "./scripts/internal/egsconfigcheck"))
# The files written with --scripts from the build's clone next to the
# payload folder: the deployment's two scripts, which the stage step uploads
# and root runs on the box, and the output folder check, whose function the
# stage step puts in front of the four batches that check the host's
# artifact folder (root's install among them).
STAGED_SCRIPTS = ("scripts/remote_alpha_deploy_es_binaries.sh", "scripts/internal/remote_alpha_deploy_es_binaries.sh",
                  "scripts/internal/remote_alpha_output_dir.sh")
HEX = set("0123456789abcdef")


def valid_commit(commit):
    return isinstance(commit, str) and len(commit) == 40 and set(commit) <= HEX


# --- go build info ---
# Go build info, read from a binary without running it: the Go version, the
# main package and the build settings, as `go version -m` prints them. The
# service upgrade (scripts/internal/remote_alpha_upgrade_service.py), the ES upgrade
# (scripts/internal/remote_alpha_upgrade_es.py) and the ES binary deployment's
# build (scripts/internal/remote_alpha_deploy_es_binaries_build.py) carry this
# block word for word, and a test holds them together. It raises the
# carrier's Refusal.
GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"


def go_uvarint_string(data):
    """(string, rest) of a Go uvarint-length-prefixed string."""
    length = shift = i = 0
    while True:
        if i >= len(data) or shift > 63:
            raise Refusal("the Go build info is truncated")
        byte = data[i]
        i += 1
        length |= (byte & 0x7F) << shift
        if byte < 0x80:
            break
        shift += 7
    if i + length > len(data):
        raise Refusal("the Go build info is truncated")
    return data[i:i + length], data[i + length:]


def go_build_info(blob):
    """(Go version, main package path, {build setting: value}) from a 64-bit
    little-endian ELF Go binary's .go.buildinfo section: what `go version
    -m` reads, read here without running anything. A test keeps the two in
    agreement. Build info that repeats a build setting is refused: go never
    writes one twice, and only one of the two values would be checked."""
    if blob[:6] != b"\x7fELF\x02\x01" or len(blob) < 64:
        raise Refusal("not a 64-bit little-endian ELF file")
    (shoff,) = struct.unpack_from("<Q", blob, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    if shentsize != 64 or shstrndx >= shnum or shoff + shnum * 64 > len(blob):
        raise Refusal("the ELF section headers are malformed")

    def section(index):
        name, _, _, _, offset, size = struct.unpack_from("<IIQQQQ", blob, shoff + index * 64)
        return name, offset, size

    def contents(offset, size):
        if offset + size > len(blob):
            raise Refusal("an ELF section lies outside the file")
        return blob[offset:offset + size]

    _, names_at, names_size = section(shstrndx)
    names = contents(names_at, names_size)
    data = None
    for index in range(shnum):
        name, offset, size = section(index)
        if name >= len(names):
            raise Refusal("an ELF section name lies outside its table")
        end = names.find(b"\0", name)
        if end >= 0 and names[name:end] == b".go.buildinfo":
            if data is not None:
                raise Refusal("the binary has two .go.buildinfo sections")
            data = contents(offset, size)
    if data is None or len(data) < 32 or data[:14] != GO_BUILDINFO_MAGIC or not data[15] & 2:
        raise Refusal("the binary carries no Go build info in the inline format of Go 1.18 and later")
    version, rest = go_uvarint_string(data[32:])
    modinfo, _ = go_uvarint_string(rest)
    if len(modinfo) >= 33 and modinfo[-17] == ord("\n"):
        modinfo = modinfo[16:-16]
    try:
        version = version.decode("utf-8")
        lines = modinfo.decode("utf-8").splitlines()
        main = next((line.split("\t")[1] for line in lines if line.startswith("path\t")), None)
        pairs = [line[len("build\t"):].partition("=")[::2] for line in lines if line.startswith("build\t")]
        settings = dict(pairs)
    except (UnicodeDecodeError, IndexError):
        raise Refusal("the Go build info is not readable") from None
    if len(settings) != len(pairs):
        raise Refusal("the Go build info repeats a build setting")
    return version, main, settings


def build_stamp(blob, what):
    """What a binary's own build info says: Go version, main package,
    vcs.revision and vcs.modified."""
    try:
        version, main, settings = go_build_info(blob)
    except Refusal as exc:
        raise Refusal(f"{what}: {exc}") from None
    return {"go_version": version, "main": main, "revision": settings.get("vcs.revision"),
            "modified": settings.get("vcs.modified")}


# The build settings that `go build -trimpath -buildvcs=true`, with the
# build's fixed environment, writes into each binary's build info: every one
# of them, each with this value (None: any value; vcs.revision is held to the
# commit by the stamp), and no other. Any other setting or value, among them
# DefaultGODEBUG, GOEXPERIMENT, -tags, -gcflags or another GOAMD64, would
# change what runs while the stamp still named a clean build of the commit,
# so the builds refuse it, and the upgrades' check and apply refuse a binary
# whose build info records it. Only what the build info records is seen:
# under -trimpath go leaves -ldflags out of it, and it never records
# -overlay or -toolexec, so a binary made elsewhere with any of those passes
# (TestBuildSettingsCheckSeesOnlyWhatTheBuildInfoRecords shows it). The
# builds keep them out of their own binaries by running go with a fixed
# command line and environment.
PAYLOAD_BUILD_SETTINGS = {"-buildmode": "exe", "-compiler": "gc", "-trimpath": "true", "CGO_ENABLED": "0",
                          "GOARCH": "amd64", "GOOS": "linux", "GOAMD64": "v1", "vcs": "git", "vcs.revision": None,
                          "vcs.time": None, "vcs.modified": "false"}


def build_settings_problem(blob, what):
    """Why a binary's build settings are not exactly the ones the remote alpha
    build writes, or None."""
    try:
        _, _, settings = go_build_info(blob)
    except Refusal as exc:
        raise Refusal(f"{what}: {exc}") from None
    other = sorted(f"{key}={value}" for key, value in settings.items()
                   if key not in PAYLOAD_BUILD_SETTINGS or PAYLOAD_BUILD_SETTINGS[key] not in (None, value))
    missing = sorted(key for key in PAYLOAD_BUILD_SETTINGS if key not in settings)
    if not other and not missing:
        return None
    parts = ([f"it carries {', '.join(other)}"] if other else []) + ([f"it lacks {', '.join(missing)}"] if missing else [])
    return f"{what} does not carry exactly the Go build settings the remote alpha build writes: " + "; ".join(parts)
# --- end of go build info ---


# --- build inputs ---
# The build is hermetic by construction (check 4 of the AGS upgrade, U93-1
# and U93-2): go and git work only in a new folder of the build's own, the
# build root, which tempfile.mkdtemp makes in the temporary folder (mode
# 0700, made by that call alone); build refuses a root that carries an
# access control list, so that no account but the builder and root can
# reach anything in it. In the root go gets a new Go cache, module cache,
# GOPATH, HOME and TMPDIR, so no cache of the caller's is used, and git a
# new clone of the commit: git init with no template (so no hook), a git
# config that build writes itself, and git fetch of the commit by its id,
# at depth 1, from the checkout, whose pack transfer hashes every object it
# receives. So the clone holds exactly the commit's files, whatever the
# checkout's objects, refs, worktree and attributes hold. Depth 1 gives the
# clone a shallow file of its own, so that a shallow checkout builds as a
# full one does: go's VCS stamp reads only the commit itself, and without
# the shallow file go's git log fails on the parents a shallow checkout
# lacks. The modules go needs come
# through go's own module download: GOPROXY is the caller's module download
# cache as a file:// proxy, then https://proxy.golang.org (no direct, so no
# version control program runs), and go checks every module's go.mod and
# files against the commit's go.sum (GOFLAGS=-mod=readonly, GOSUMDB=off),
# so that cache only supplies bytes the commit pins. Before go builds,
# build runs go telemetry off with go build's environment, which turns go's
# telemetry off in the root's HOME: go build then writes no counter file and
# starts no telemetry process (go starts that in a session of its own and
# does not wait for it, so the timeout's kill would not reach it, and it
# would write in the root while the build removes it). The binaries are
# built into the root and checked there, and the bytes checked are the
# bytes that write_payload writes into the payload folder.
#
# What still comes from outside the root, which build therefore judges:
# the go program and everything in GOROOT; the folders of BUILD_PATH and
# the git there; the temporary folder the root goes into; the checkout's
# .git and everything in it, whose config must include no other file
# (include, includeIf) and which must name no object store elsewhere
# (alternates, commondir); the folder the payload folder goes into; and
# the commit, by its id. For each, only the builder and root may be able to
# change it: every folder from / down to it must be the builder's or root's
# and writable by neither its group nor others (a folder above it may be,
# when it has the sticky bit, as /tmp has, and so may the temporary folder
# and the folder the payload folder goes into themselves), and so must
# everything in GOROOT and the checkout's .git, with no symbolic link
# there. No access control list may let another account write either: on
# Linux no folder may carry a default ACL, which what is made in it takes
# whatever the umask (an ACL of a file or folder itself is held to its
# group's mode bits, which are judged), and on macOS no entry may let an
# account other than the builder and root write, judged from the list's
# text and from its rights bits, since acl_to_text does not print the
# generic rights the kernel honours. A folder that does not exist yet must
# be one that no other account can make first.
# The rest is the system: git's own programs where git is installed (git
# --exec-path), the shared libraries and the dynamic loader, which build
# does not judge.
#
# What git reads. Every git that build runs (config, rev-parse and ls-tree
# in the checkout; init, fetch with the upload-pack it starts, checkout,
# rev-parse and ls-tree in the clone) and every git that go runs (status,
# log, config, for-each-ref and cat-file in the clone, for the VCS stamp
# and the main module's version) gets HOME set to the root's own empty
# folder and BUILD_GIT_ENV: no system or global git config and no system
# attributes, no replace objects, no optional locks or prompts, and
# core.fsmonitor, hooks and automatic maintenance off at the command scope,
# which no config overrides. So no git here starts maintenance, which git
# 2.47 and later leave running in the background, writing in the clone
# while the root is removed (the fetch also passes --no-auto-gc). In the
# checkout no git reads a worktree file, so none of its attributes or
# filters runs.
#
# What go compiles. build compares the clone's files with the tree of the
# commit itself, by their git blob hashes and modes, after the checkout and
# again after go builds: every file of the commit must be there with its
# content and its executable bit, and nothing else. It also refuses a
# checkout whose tracked files differ from the commit, compared the same
# way, so that what is built is what the caller sees (untracked and ignored
# files do not matter, since the clone does not hold them). go's builds run
# with umask 077. Other files of the commit that a carrier hands on with
# the binaries (files) come from the clone too, each read once and compared
# with the commit's tree by its git blob hash and mode before the clone's
# last comparison, so they are the commit's by construction and never the
# caller's worktree copies. The service upgrade (scripts/internal/remote_alpha_upgrade_service.py),
# the ES upgrade (scripts/internal/remote_alpha_upgrade_es.py) and the ES
# binary deployment's build
# (scripts/internal/remote_alpha_deploy_es_binaries_build.py) carry this
# block word for word, and a test holds them together. hermetic_build runs
# every build, and go_build is the one place where the remote alpha scripts
# run go build (a test refuses one elsewhere). The block raises the
# carrier's Refusal and reads its SUPPORTED_GO_VERSION.
BUILD_PATH = "/usr/bin:/bin"
BUILD_UMASK = 0o077
BUILD_INPUTS_SHOWN = 20
BUILD_GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1",
                 "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
                 "GIT_CONFIG_COUNT": "4", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false",
                 "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/dev/null",
                 "GIT_CONFIG_KEY_2": "maintenance.auto", "GIT_CONFIG_VALUE_2": "false",
                 "GIT_CONFIG_KEY_3": "gc.auto", "GIT_CONFIG_VALUE_3": "0"}
# What build reads of the caller's environment: go env gets these and the
# fixed settings below to name GOROOT and the caller's module cache, and
# TMPDIR names the temporary folder the root goes into. With the caller's
# HOME, go's telemetry acts there for go env, outside the root, as for any
# go command of the caller's: its counter files, and the upload process go
# starts unless the caller's mode is off. go build gets none
# of them: only the fixed settings, the root's folders, GOPROXY and
# BUILD_GIT_ENV, so no GOFLAGS, GOPROXY, GOINSECURE or GONOSUMDB of the
# caller's shapes what is built, and PATH is BUILD_PATH. GOWORK=off: without
# it go would also use a go.work file in any folder above the clone, and its
# godebug and replace lines would change the binaries while their build
# info still named a clean build of the commit. GOENV=off: without it go
# would read a go env file ($HOME/.config/go/env), which can set GOPROXY,
# GONOSUMDB, GOEXPERIMENT, GOAMD64 and the like.
BUILD_ENV_KEPT = ("HOME", "GOPATH", "GOMODCACHE", "TMPDIR")
BUILD_ENV_FIXED = {"PATH": BUILD_PATH, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOOS": "linux",
                   "GOARCH": "amd64", "GOFLAGS": "-mod=readonly", "GOWORK": "off", "GOENV": "off", "GOSUMDB": "off",
                   "LC_ALL": "C"}
BUILD_MODULE_PROXY = "https://proxy.golang.org"
BUILD_ROOT_FOLDERS = ("home", "tmp", "gocache", "gomodcache", "gopath", "out")
BUILD_CLONE_CONFIG = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
# The rights of a macOS access control list entry that change a file, or
# what a folder holds.
BUILD_ACL_WRITE_RIGHTS = frozenset(("write", "append", "add_file", "add_subdirectory", "delete", "delete_child",
                                    "writeattr", "writeextattr", "writesecurity", "chown"))
# Every rights word acl_to_text writes, those that write, those that read
# or look, and synchronize, which does neither; and list, search, add_file
# and add_subdirectory, older names of the bits it writes as read, execute,
# write and append.
BUILD_ACL_RIGHTS = BUILD_ACL_WRITE_RIGHTS | frozenset(("read", "execute", "list", "search", "readattr", "readextattr",
                                                       "readsecurity", "synchronize"))
# The rights bits acl_to_text names (Apple's kauth.h: bits 1 to 13, read to
# chown, and bit 20, synchronize). The kernel also honours generic rights
# (bits 21 to 24), which acl_to_text does not print, and generic write and
# generic all grant every right that writes: so an entry whose rights hold
# any other bit is one build cannot read, whatever its text says.
BUILD_ACL_NAMED_BITS = 0x00103FFE
# The kauth_filesec that acl_copy_ext_native writes: a magic number, the
# owner's and the group's guids, the entry count and the list's flags (44
# bytes), then 24 bytes for each entry: its guid, flags and rights.
BUILD_ACL_FILESEC_MAGIC = 0x012CC16D
# The inheritance flags acl_to_text writes after allow or deny.
BUILD_ACL_FLAGS = frozenset(("inherited", "file_inherit", "directory_inherit", "limit_inherit", "only_inherit"))
BUILD_DARWIN_LIBC = {}


def darwin_acl(path):
    """The extended access control list of path on macOS, read once, as
    (its text as acl_to_text writes it, its bytes as acl_copy_ext_native
    writes them), or ("", b"") when it has none."""
    if not BUILD_DARWIN_LIBC:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        libc.acl_get_link_np.restype = ctypes.c_void_p
        libc.acl_get_link_np.argtypes = (ctypes.c_char_p, ctypes.c_int)
        libc.acl_to_text.restype = ctypes.c_void_p
        libc.acl_to_text.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
        libc.acl_size.restype = ctypes.c_ssize_t
        libc.acl_size.argtypes = (ctypes.c_void_p,)
        libc.acl_copy_ext_native.restype = ctypes.c_ssize_t
        libc.acl_copy_ext_native.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ssize_t)
        libc.acl_free.argtypes = (ctypes.c_void_p,)
        BUILD_DARWIN_LIBC["libc"] = libc
    libc = BUILD_DARWIN_LIBC["libc"]
    acl = libc.acl_get_link_np(os.fsencode(path), 0x100)  # ACL_TYPE_EXTENDED
    if not acl:
        err = ctypes.get_errno()
        if err == errno.ENOENT:
            return "", b""
        raise OSError(err, os.strerror(err), path)
    try:
        size = libc.acl_size(acl)
        buf = ctypes.create_string_buffer(max(size, 0))
        size = libc.acl_copy_ext_native(buf, acl, size) if size >= 0 else size
        if size < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), path)
        text = libc.acl_to_text(acl, None)
        if not text:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), path)
        try:
            return ctypes.string_at(text).decode("utf-8", "replace"), buf.raw[:size]
        finally:
            libc.acl_free(text)
    finally:
        libc.acl_free(acl)


def darwin_acl_bits_problem(ext):
    """Why the macOS access control list ext, the bytes acl_copy_ext_native
    writes (BUILD_ACL_FILESEC_MAGIC's layout, in host order), is not in that
    form or holds an entry with a rights bit acl_to_text does not name, or
    None."""
    count = struct.unpack_from("=I", ext, 36)[0] if len(ext) >= 44 else -1
    if count < 0 or struct.unpack_from("=I", ext, 0)[0] != BUILD_ACL_FILESEC_MAGIC or len(ext) != 44 + 24 * count:
        return f"its access control list is not in the form build reads ({len(ext)} bytes)"
    for i in range(count):
        rights = struct.unpack_from("=I", ext, 44 + 24 * i + 20)[0]
        if rights & ~BUILD_ACL_NAMED_BITS:
            return f"an entry of its access control list holds rights build cannot read ({rights:#010x})"
    return None


def darwin_acl_write_problem(text, builder):
    """Why the macOS access control list text lets an account other than
    builder and root write, or None. A text that is not empty starts with
    the line acl_to_text writes first, !#acl 1, and each entry after it
    reads tag:uuid:name:id:allow|deny[,flags]:rights, the flags being how
    the entry is inherited and the rights words of BUILD_ACL_RIGHTS; it is
    read from its end, since a name may hold a colon. What does not read so
    is refused, an unknown or empty rights word too. An entry for others to
    inherit counts as their own: what is made in the folder takes it."""
    lines = text.splitlines()
    if lines and lines[0] != "!#acl 1":
        return f"its access control list is not in the form build reads ({lines[0]})"
    for line in lines[1:]:
        if not line.strip():
            continue
        fields = line.split(":")
        kind = fields[-2].split(",") if len(fields) >= 6 else [""]
        rights = set(fields[-1].split(","))
        if kind[0] not in ("allow", "deny") or not set(kind[1:]) <= BUILD_ACL_FLAGS or not rights <= BUILD_ACL_RIGHTS:
            return f"its access control list holds an entry build cannot read ({line})"
        if kind[0] != "allow" or not rights & BUILD_ACL_WRITE_RIGHTS:
            continue
        if fields[0] == "user" and fields[-3] in ("0", str(builder)):
            continue
        return f"an entry of its access control list lets another account write ({line})"
    return None


def build_acl_problem(path, st, builder, any_list=False):
    """Why an access control list of path (st: its lstat) could let an
    account other than builder and root change it or what is made in it, or
    None. any_list: any access control list at all."""
    if stat.S_ISLNK(st.st_mode):
        return None
    try:
        if sys.platform.startswith("linux"):
            names = ["system.posix_acl_default"] if stat.S_ISDIR(st.st_mode) else []
            if any_list:
                names.insert(0, "system.posix_acl_access")
            for name in names:
                try:
                    os.getxattr(path, name, follow_symlinks=False)
                except OSError as exc:
                    if exc.errno in (errno.ENODATA, errno.ENOTSUP):
                        continue
                    raise
                if name == "system.posix_acl_default":
                    return f"{path} carries a default access control list, which what is made in it takes"
                return f"{path} carries an access control list"
        elif sys.platform == "darwin":
            text, ext = darwin_acl(path)
            if text and any_list:
                return f"{path} carries an access control list"
            problem = (darwin_acl_bits_problem(ext) or darwin_acl_write_problem(text, builder)) if text else None
            if problem:
                return f"{path}: {problem}"
    except OSError as exc:
        return f"{path}: its access control list cannot be read ({exc.strerror})"
    return None



# A macOS volume mounted with ownership ignored (MNT_IGNORE_OWNERSHIP of
# statfs's f_flags, Finder's "Ignore ownership on this volume", mount's
# noowners, hdiutil's -owners off) reports every file to an account other
# than root as owned by that account (xnu bsd/vfs/kpi_vfs.c,
# vnode_attr_handle_uid_and_gid: uid 99 becomes the caller's uid), so the
# owner check passes there for every account, and every account may change
# what it holds (RT95-4 of the red-team of PR 95). build_path_problems
# refuses a folder or file on such a volume. statfs is read through
# libSystem with the layout of xnu's bsd/sys/mount.h for 64-bit inodes
# (__DARWIN_STRUCT_STATFS64; the symbol statfs$INODE64 on x86_64, statfs on
# arm64): f_bsize at byte 0, f_flags at 64, f_fstypename (16 bytes) at 72,
# f_mntonname (MAXPATHLEN, 1024 bytes) at 88, 2168 bytes in all. A layout
# that does not read so is refused, as is a statfs that fails.
BUILD_STATFS_SIZE = 2168
BUILD_STATFS_FLAGS_AT = 64
BUILD_STATFS_FSTYPENAME_AT = 72
BUILD_STATFS_MNTONNAME_AT = 88
BUILD_MNT_IGNORE_OWNERSHIP = 0x00200000
BUILD_DARWIN_STATFS = {}


def statfs_fields(raw):
    """(f_flags, f_mntonname) of raw, a macOS struct statfs as
    BUILD_STATFS_SIZE bytes in host order; raises ValueError when raw does
    not read as that layout."""
    if len(raw) != BUILD_STATFS_SIZE:
        raise ValueError(f"{len(raw)} bytes")
    bsize = struct.unpack_from("=I", raw, 0)[0]
    flags = struct.unpack_from("=I", raw, BUILD_STATFS_FLAGS_AT)[0]
    fstype = raw[BUILD_STATFS_FSTYPENAME_AT:BUILD_STATFS_MNTONNAME_AT]
    mnt = raw[BUILD_STATFS_MNTONNAME_AT:BUILD_STATFS_MNTONNAME_AT + 1024]
    name = fstype.split(b"\0", 1)[0]
    if (not bsize or b"\0" not in fstype or not name or not all(c.isalnum() or c in "_-" for c in name.decode("ascii", "replace"))
            or b"\0" not in mnt or not mnt.startswith(b"/")):
        raise ValueError(f"f_bsize {bsize}, f_fstypename {fstype!r}, f_mntonname {mnt[:64]!r}")
    return flags, os.fsdecode(mnt.split(b"\0", 1)[0])


def darwin_statfs(path):
    """(f_flags, f_mntonname) of the volume that holds path, by statfs on
    macOS (statfs_fields)."""
    if not BUILD_DARWIN_STATFS:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        call = getattr(libc, "statfs$INODE64" if os.uname().machine == "x86_64" else "statfs")
        call.restype = ctypes.c_int
        call.argtypes = (ctypes.c_char_p, ctypes.c_char_p)
        BUILD_DARWIN_STATFS["statfs"] = call
    buf = ctypes.create_string_buffer(BUILD_STATFS_SIZE)
    if BUILD_DARWIN_STATFS["statfs"](os.fsencode(path), buf) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), path)
    return statfs_fields(buf.raw)


# How build_path_problems reads a volume's flags: statfs on macOS; no other
# system ignores ownership so.
BUILD_VOLUME_FLAGS = darwin_statfs if sys.platform == "darwin" else None


def build_volume_problem(path):
    """Why the volume that holds path (a folder or regular file, not a link)
    lets every account own what it holds, or None (BUILD_VOLUME_FLAGS)."""
    try:
        flags, mnt = BUILD_VOLUME_FLAGS(path)
    except OSError as exc:
        return f"{path}: whether its volume ignores ownership cannot be read ({exc.strerror})"
    except ValueError as exc:
        return f"{path}: whether its volume ignores ownership cannot be read (statfs does not read as build reads it: {exc})"
    if flags & BUILD_MNT_IGNORE_OWNERSHIP:
        return (f"{path} lies on a volume that ignores ownership (mounted on {mnt}), where every account "
                f"sees itself as the owner of every file")
    return None

def build_path_problems(path, builder, kind="folder", walk=False, sticky_ok=False):
    """Why an account other than builder and root could change path (a
    folder, or with kind "file" a regular file), or []. walk: everything in
    the folder too. sticky_ok: the folder itself may be writable by others
    when it has the sticky bit.

    The path is followed one name at a time, as the kernel follows it: each
    symbolic link on the way is read and its target followed from the folder
    that holds the link (from / when the target is absolute), and ".." goes
    up from the folder reached so far, which after a link is where the link
    led. Every folder and link reached is judged, so a link in the middle of
    a path, and the folder that holds it, are judged too, however many links
    the path passes through (RT95-1 of the red-team of PR 95). A folder is
    judged by its name first, so that no other account can put something else
    there, and then from inside, by its entry ".", as the build finds it. On
    macOS a folder or file on a volume that ignores ownership is refused
    (build_volume_problem, RT95-4)."""
    if not isinstance(path, str) or not os.path.isabs(path):
        return [f"{path!r} is not an absolute path"]
    problems = []
    judged = set()
    volumes = set()

    def judge(shown, st, sticky):
        look = (shown, sticky, st.st_dev, st.st_ino)
        if look in judged:
            return
        judged.add(look)
        # Once for each volume reached, by its first folder or file: a
        # link lies on the volume of the folder that holds it.
        if BUILD_VOLUME_FLAGS and not stat.S_ISLNK(st.st_mode) and st.st_dev not in volumes:
            volumes.add(st.st_dev)
            volume = build_volume_problem(shown)
            if volume:
                problems.append(volume)
        if st.st_uid not in (0, builder):
            problems.append(f"{shown} belongs to uid {st.st_uid}")
        mode = stat.S_IMODE(st.st_mode)
        if not stat.S_ISLNK(st.st_mode) and mode & 0o022 and not (sticky and mode & stat.S_ISVTX):
            problems.append(f"{shown} is writable by its group or others ({mode:04o})")
        acl = build_acl_problem(shown, st, builder)
        if acl:
            problems.append(acl)

    def found():
        return list(dict.fromkeys(problems))

    names = [name for name in path.split("/") if name]
    real = "/"
    links = 0
    try:
        judge("/", os.lstat("/"), True)
        while names:
            name = names.pop(0)
            if name == ".":
                continue
            if name == "..":
                real = os.path.dirname(real)
                continue
            shown = os.path.join(real, name)
            try:
                st = os.lstat(shown)
            except FileNotFoundError:
                # Not there yet: judged below by the folder it would go in.
                names.insert(0, name)
                break
            if stat.S_ISLNK(st.st_mode):
                judge(shown, st, False)
                links += 1
                if links > 40:
                    return found() + [f"{path}: too many symbolic links on the way"]
                target = os.readlink(shown)
                if target.startswith("/"):
                    real = "/"
                names = [part for part in target.split("/") if part] + names
            elif stat.S_ISDIR(st.st_mode):
                judge(shown, st, True)
                judge(shown, os.stat(os.path.join(shown, ".")), True)
                real = shown
            elif names:
                return found() + [f"{shown} is not a folder"]
            else:
                real = shown
        if names:
            if kind == "file":
                return found() + [f"{path} does not exist"]
            mode = stat.S_IMODE(os.stat(os.path.join(real, ".")).st_mode)
            if mode & 0o022 and mode & stat.S_ISVTX:
                problems.append(f"{path} does not exist, and another account could make it first in {real}")
            return found()
        st = inside = os.lstat(real)
        if stat.S_ISDIR(st.st_mode):
            inside = os.stat(os.path.join(real, "."))
    except OSError as exc:
        return found() + [f"{exc.filename or path}: {exc.strerror}"]
    # Where the path leads, judged as the path itself.
    if kind == "file":
        if not stat.S_ISREG(st.st_mode):
            problems.append(f"{real} is not a regular file")
        judge(real, st, False)
    elif not stat.S_ISDIR(st.st_mode):
        return found() + [f"{real} is not a folder"]
    else:
        judge(real, st, sticky_ok)
        judge(real, inside, sticky_ok)
    if walk:
        def walk_error(exc):
            problems.append(f"{exc.filename}: {exc.strerror}")

        for top, dirs, files in os.walk(real, onerror=walk_error):
            for name in dirs + files:
                entry = os.path.join(top, name)
                try:
                    st = inside = os.lstat(entry)
                    if stat.S_ISDIR(st.st_mode):
                        inside = os.stat(os.path.join(entry, "."))
                except OSError as exc:
                    problems.append(f"{entry}: {exc.strerror}")
                    continue
                if stat.S_ISLNK(st.st_mode):
                    problems.append(f"{entry} is a symbolic link")
                elif not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                    problems.append(f"{entry} is neither a folder nor a regular file")
                else:
                    judge(entry, st, False)
                    judge(entry, inside, False)
    return found()


def build_input_problems(builder, goroot, tmpdir, checkout, out_dir):
    """Why an account other than builder and root could change what the
    build takes from outside its root, or the payload folder before root
    takes it, or []. goroot: GOROOT, as go env names it; tmpdir: the
    temporary folder the root goes into; checkout: the checkout whose commit
    is built; out_dir: the payload folder."""
    if not isinstance(goroot, str):
        return ["go env did not name GOROOT"]
    problems = [f"GOROOT: {p}" for p in build_path_problems(goroot, builder, walk=True)]
    for folder in BUILD_PATH.split(os.pathsep):
        problems += [f"PATH: {p}" for p in build_path_problems(folder, builder)]
    git = shutil.which("git", path=BUILD_PATH)
    if git is None:
        problems.append(f"PATH: there is no git in {BUILD_PATH}")
    else:
        problems += [f"git: {p}" for p in build_path_problems(git, builder, kind="file")]
    problems += [f"the temporary folder: {p}" for p in build_path_problems(tmpdir, builder, sticky_ok=True)]
    dot_git = os.path.join(checkout, ".git")
    if not os.path.isdir(dot_git) or os.path.islink(dot_git):
        problems.append(f"the checkout: {dot_git} is not a folder")
    else:
        problems += [f"the checkout: {p}" for p in build_path_problems(dot_git, builder, walk=True)]
    for name in ("objects/info/alternates", "commondir"):
        if os.path.lexists(os.path.join(dot_git, name)):
            problems.append(f"the checkout: {os.path.join(dot_git, name)} names a folder of another repository")
    problems += [f"the payload folder: {p}"
                 for p in build_path_problems(os.path.dirname(out_dir), builder, sticky_ok=True)]
    return problems


def build_inputs_refusal(problems):
    shown = "; ".join(problems[:BUILD_INPUTS_SHOWN])
    more = f" (and {len(problems) - BUILD_INPUTS_SHOWN} more)" if len(problems) > BUILD_INPUTS_SHOWN else ""
    return ("an account other than the builder and root could change what go builds from: " + shown + more +
            "; make each folder named here the builder's or root's, not writable by its group or others and with "
            "no access control list that lets another account write (setfacl -k takes a default one off on "
            "Linux, chmod -N every one on macOS), or point TMPDIR at another folder; nothing was built")


def build_git_env(home):
    """The environment build runs git with: BUILD_GIT_ENV and home as
    HOME."""
    return dict(BUILD_GIT_ENV, PATH=BUILD_PATH, LC_ALL="C", HOME=home)


def build_run(args, env, cwd, timeout=300):
    """Run a program of the build with no input and return its
    CompletedProcess; raises the carrier's Refusal when it does not start or
    finish."""
    try:
        return subprocess.run(args, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=timeout, close_fds=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refusal(f"{os.path.basename(args[0])} {args[1]} did not run: {exc}") from None


def build_git(args, env, cwd):
    """Run git with args in cwd and return what it printed; raises the
    carrier's Refusal when it fails."""
    proc = build_run([shutil.which("git", path=BUILD_PATH) or "git"] + args, env, cwd)
    if proc.returncode != 0:
        raise Refusal(f"git {args[0]} in {cwd} failed: {proc.stderr.decode(errors='replace').strip()[:300]}")
    return proc.stdout.decode(errors="replace")


def checkout_config_problems(checkout, env):
    """Why the git config of the checkout names another file, or []."""
    config = os.path.join(checkout, ".git", "config")
    proc = build_run([shutil.which("git", path=BUILD_PATH) or "git", "config", "--file", config, "--no-includes",
                      "--name-only", "--list"], env, checkout)
    if proc.returncode != 0:
        return [f"the checkout: git cannot read {config}: {proc.stderr.decode(errors='replace').strip()[:200]}"]
    names = sorted({name for name in proc.stdout.decode(errors="replace").splitlines()
                    if name.lower().startswith(("include.", "includeif."))})
    if names:
        return [f"the checkout: {config} includes other files ({', '.join(names)})"]
    return []


def go_build(go, env, repo, out, package):
    """Build package of the clone at repo into out, with -trimpath and the
    VCS stamp, go's environment env and umask BUILD_UMASK, in a process
    group of its own that is killed if go outlives 15 minutes. Raises the
    carrier's Refusal when go does not start or fails, with the first 400
    characters of what go said other than its "go: downloading" lines: a
    new module cache gives one for each module, and the cause follows
    them."""
    try:
        proc = subprocess.Popen([go, "build", "-trimpath", "-buildvcs=true", "-o", out, package], env=env, cwd=repo,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True, close_fds=True, umask=BUILD_UMASK)
    except OSError as exc:
        raise Refusal(f"go build {package} did not start: {exc.strerror}") from None
    try:
        _, err = proc.communicate(timeout=900)
    except BaseException as exc:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.wait()
        if isinstance(exc, subprocess.TimeoutExpired):
            raise Refusal(f"go build {package} did not finish within 900 s") from None
        raise
    if proc.returncode != 0:
        said = "\n".join(line for line in err.decode(errors="replace").splitlines()
                         if not line.startswith("go: downloading "))
        raise Refusal(f"go build {package} failed: {said.strip()[:400]}")


def blob_problem(path, mode, oid):
    """Why the file at path is not the blob oid with git mode mode, or
    None. It opens nothing but a regular file, and follows no link."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError:
        return "is missing"
    except OSError:
        return "differs from the commit"
    try:
        st = os.fstat(fd)
        if mode not in (b"100644", b"100755") or not stat.S_ISREG(st.st_mode) or \
                bool(st.st_mode & stat.S_IXUSR) != (mode == b"100755"):
            return "differs from the commit"
        handle = os.fdopen(fd, "rb")
        fd = None
    finally:
        if fd is not None:
            os.close(fd)
    with handle:
        data = handle.read()
    digest = hashlib.new("sha1" if len(oid) == 40 else "sha256", b"blob %d\0" % len(data) + data)
    return None if digest.hexdigest() == oid else "differs from the commit"


def clone_tree_problems(repo, git_env, tracked_only=False):
    """Why the files of the clone at repo are not exactly the tree of its
    HEAD commit, or []. Compared here by git blob hashes and modes, not
    asked of git status. tracked_only: only whether each file of the commit
    is there as the commit has it (a checkout's untracked and ignored files
    do not matter); a submodule or a link of the commit is left to the
    clone's comparison."""
    proc = build_run([shutil.which("git", path=BUILD_PATH) or "git", "ls-tree", "-r", "-z", "--full-tree", "HEAD"],
                     git_env, repo)
    if proc.returncode != 0:
        return [f"git ls-tree failed: {proc.stderr.decode(errors='replace').strip()[:200]}"]
    want = {}
    for record in proc.stdout.split(b"\0"):
        if record:
            meta, _, name = record.partition(b"\t")
            fields = meta.split(b" ")
            if len(fields) != 3 or not name:
                return [f"git ls-tree printed {record[:200]!r}"]
            want[name] = (fields[0], fields[2].decode("ascii", "replace"))
    top = os.fsencode(repo)
    problems = []
    if tracked_only:
        for rel, (mode, oid) in want.items():
            if mode in (b"100644", b"100755"):
                problem = blob_problem(os.path.join(top, rel), mode, oid)
                if problem:
                    problems.append(f"{os.fsdecode(rel)} {problem}")
        return problems
    seen = set()
    for folder, dirs, files in os.walk(top):
        if folder == top:
            dirs[:] = [name for name in dirs if name != b".git"]
            files = [name for name in files if name != b".git"]
        for name in dirs + files:
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, top)
            if stat.S_ISDIR(os.lstat(path).st_mode):
                continue
            if rel not in want:
                problems.append(f"{os.fsdecode(rel)} is not in the commit")
                continue
            seen.add(rel)
            problem = blob_problem(path, *want[rel])
            if problem:
                problems.append(f"{os.fsdecode(rel)} {problem}")
    for rel, (mode, _) in want.items():
        if rel not in seen:
            what = "is a submodule, which build does not take" if mode == b"160000" else "is missing"
            problems.append(f"{os.fsdecode(rel)} {what}")
    return problems


def clone_tree_refusal(problems, after=False):
    shown = "; ".join(problems[:BUILD_INPUTS_SHOWN])
    more = f" (and {len(problems) - BUILD_INPUTS_SHOWN} more)" if len(problems) > BUILD_INPUTS_SHOWN else ""
    if after:
        return "the build's clone changed while go built: " + shown + more
    return "the build's clone of the commit is not the commit: " + shown + more + "; nothing was built"


def checkout_changes_refusal(problems, commit):
    shown = "; ".join(problems[:BUILD_INPUTS_SHOWN])
    more = f" (and {len(problems) - BUILD_INPUTS_SHOWN} more)" if len(problems) > BUILD_INPUTS_SHOWN else ""
    return (f"the checkout changes files of commit {commit}, which is what the build builds: " + shown + more +
            "; commit or stash the changes; nothing was built")


def clone_files(clone, git_env, names):
    """The bytes and git mode of each path of names in the build's clone,
    {name: (bytes, b"100644" or b"100755")}, each read once and compared with
    the clone's commit by its git blob hash and mode; it follows no link."""
    git = shutil.which("git", path=BUILD_PATH) or "git"
    proc = build_run([git, "ls-tree", "-z", "--full-tree", "HEAD", "--"] + list(names), git_env, clone)
    if proc.returncode != 0:
        raise Refusal(f"git ls-tree failed: {proc.stderr.decode(errors='replace').strip()[:200]}")
    want = {}
    for record in proc.stdout.split(b"\0"):
        if record:
            meta, _, name = record.partition(b"\t")
            fields = meta.split(b" ")
            if len(fields) == 3:
                want[os.fsdecode(name)] = (fields[0], fields[2].decode("ascii", "replace"))
    copies = {}
    for name in names:
        mode, oid = want.get(name, (None, None))
        if mode not in (b"100644", b"100755"):
            raise Refusal(f"{name} is not a file of the commit")
        try:
            fd = os.open(os.path.join(clone, name), os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) |
                         getattr(os, "O_CLOEXEC", 0))
        except OSError as exc:
            raise Refusal(f"the build's clone: {name}: {exc.strerror}") from None
        with os.fdopen(fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            data = handle.read()
        digest = hashlib.new("sha1" if len(oid) == 40 else "sha256", b"blob %d\0" % len(data) + data).hexdigest()
        if not stat.S_ISREG(st.st_mode) or digest != oid or bool(st.st_mode & stat.S_IXUSR) != (mode == b"100755"):
            raise Refusal(clone_tree_refusal([f"{name} differs from the commit"], after=True))
        copies[name] = (data, mode)
    return copies


def remove_build_root(root):
    """Remove the build root, where go makes the module cache read-only."""
    for top, dirs, _ in os.walk(root):
        for name in dirs:
            path = os.path.join(top, name)
            try:
                if not os.path.islink(path):
                    os.chmod(path, 0o700)
            except OSError:
                pass
    shutil.rmtree(root, ignore_errors=True)


def hermetic_build(go, checkout, commit, out_dir, packages, check_binary, files=()):
    """Build each (name, package) of packages, a main package of commit as
    the checkout at checkout holds it, with the go program go, in a new
    build root, and return ({name: the binary's bytes}, the Go version,
    clone_files of files). out_dir: the payload folder the carrier makes
    next; check_binary(name, data) raises the carrier's Refusal for a binary
    it does not take; files: other paths of the commit the carrier hands on,
    taken from the build's clone (clone_files)."""
    builder = os.geteuid()
    problems = [f"the go program: {p}" for p in build_path_problems(go, builder, kind="file")]
    if problems:
        raise Refusal(build_inputs_refusal(problems))
    caller = {key: os.environ[key] for key in BUILD_ENV_KEPT if key in os.environ}
    probe = dict(caller, **BUILD_ENV_FIXED)
    proc = build_run([go, "env", "GOVERSION"], probe, checkout)
    version = proc.stdout.decode(errors="replace").strip()
    if proc.returncode != 0 or version != SUPPORTED_GO_VERSION:
        found = version or proc.stderr.decode(errors="replace").strip()[:200]
        raise Refusal(f"the build needs {SUPPORTED_GO_VERSION}, found {found!r}")
    proc = build_run([go, "env", "-json", "GOROOT", "GOMODCACHE"], probe, checkout)
    try:
        go_env = json.loads(proc.stdout.decode()) if proc.returncode == 0 else None
    except ValueError:
        go_env = None
    if not isinstance(go_env, dict) or not all(isinstance(go_env.get(key), str) for key in ("GOROOT", "GOMODCACHE")):
        raise Refusal(build_inputs_refusal(["go env did not name GOROOT and GOMODCACHE"]))
    tmpdir = caller.get("TMPDIR") or "/tmp"
    problems = build_input_problems(builder, go_env["GOROOT"], tmpdir, checkout, out_dir)
    if problems:
        raise Refusal(build_inputs_refusal(problems))
    root = tempfile.mkdtemp(prefix="remote-alpha-build-", dir=tmpdir)
    try:
        st = os.lstat(root)
        if st.st_uid != builder or stat.S_IMODE(st.st_mode) != 0o700:
            problems.append(f"the build root: {root} is not the builder's alone ({stat.S_IMODE(st.st_mode):04o}, "
                            f"uid {st.st_uid})")
        acl = build_acl_problem(root, st, builder, any_list=True)
        if acl:
            problems.append(f"the build root: {acl}")
        if problems:
            raise Refusal(build_inputs_refusal(problems))
        folders = {name: os.path.join(root, name) for name in BUILD_ROOT_FOLDERS}
        for path in folders.values():
            os.mkdir(path, 0o700)
        clone = os.path.join(root, "clone")
        git_env = build_git_env(folders["home"])
        problems = checkout_config_problems(checkout, git_env)
        if problems:
            raise Refusal(build_inputs_refusal(problems))
        head = build_git(["rev-parse", "--verify", "HEAD"], git_env, checkout).strip()
        if head != commit:
            raise Refusal(f"the checkout is at {head or '?'}, not {commit}")
        problems = clone_tree_problems(checkout, git_env, tracked_only=True)
        if problems:
            raise Refusal(checkout_changes_refusal(problems, commit))
        build_git(["init", "--quiet", "--template=", clone], git_env, root)
        with open(os.path.join(clone, ".git", "config"), "w", encoding="utf-8") as handle:
            handle.write(BUILD_CLONE_CONFIG)
        build_git(["fetch", "--quiet", "--no-tags", "--no-auto-gc", "--depth=1", checkout, commit], git_env, clone)
        build_git(["checkout", "--quiet", "--detach", commit], git_env, clone)
        head = build_git(["rev-parse", "--verify", "HEAD"], git_env, clone).strip()
        if head != commit:
            raise Refusal(f"the build's clone is at {head or '?'}, not {commit}")
        problems = clone_tree_problems(clone, git_env)
        if problems:
            raise Refusal(clone_tree_refusal(problems))
        proxy = BUILD_MODULE_PROXY
        seed = os.path.join(go_env["GOMODCACHE"], "cache", "download")
        if os.path.isabs(seed) and os.path.isdir(seed) and all(c.isalnum() or c in "/._-+~@" for c in seed):
            proxy = "file://" + seed + "," + proxy
        env = dict(BUILD_ENV_FIXED, HOME=folders["home"], TMPDIR=folders["tmp"], GOCACHE=folders["gocache"],
                   GOMODCACHE=folders["gomodcache"], GOPATH=folders["gopath"], GOPROXY=proxy, **BUILD_GIT_ENV)
        proc = build_run([go, "telemetry", "off"], env, folders["home"])
        if proc.returncode != 0:
            raise Refusal(f"go telemetry off failed: {proc.stderr.decode(errors='replace').strip()[:400]}")
        blobs = {}
        for name, package in packages:
            out = os.path.join(folders["out"], name)
            go_build(go, env, clone, out, package)
            with open(out, "rb") as handle:
                blobs[name] = handle.read()
            check_binary(name, blobs[name])
        copies = clone_files(clone, git_env, files) if files else {}
        problems = clone_tree_problems(clone, git_env)
        if problems:
            raise Refusal(clone_tree_refusal(problems, after=True))
        return blobs, version, copies
    finally:
        remove_build_root(root)


def write_payload(out_dir, blobs):
    """Make the payload folder out_dir and write each binary of blobs into
    it, mode 0755; return their SHA-256s."""
    os.mkdir(out_dir, 0o755)
    sums = {}
    for name, data in blobs.items():
        fd = os.open(os.path.join(out_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o755)
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o755)
            handle.write(data)
        sums[name] = hashlib.sha256(data).hexdigest()
    return sums
# --- end of build inputs ---


def check_payload_binary(name, blob, commit):
    """Refuse a binary of the payload whose own build info does not name a
    clean build of its package at commit with the supported Go, or carries
    build settings other than the build's (the go build info block)."""
    package = dict(PAYLOAD)[name]
    stamp = build_stamp(blob, name)
    want = {"go_version": SUPPORTED_GO_VERSION, "main": "execution-substrate/" + package[2:],
            "revision": commit, "modified": "false"}
    if stamp != want:
        raise Refusal(f"{name} does not carry the commit as a clean build of {package}: {stamp}")
    problem = build_settings_problem(blob, name)
    if problem:
        raise Refusal(problem)


def write_scripts(upload_dir, copies):
    """Write each script of copies (clone_files of STAGED_SCRIPTS) at its
    path under upload_dir, in folders it makes itself (0755), with the mode
    the commit gives it (0755 or 0644); it follows no link and replaces
    nothing."""
    made = set()
    for name, (data, mode) in copies.items():
        folder = upload_dir
        for part in os.path.dirname(name).split("/"):
            folder = os.path.join(folder, part)
            if folder not in made:
                os.mkdir(folder, 0o755)
                os.chmod(folder, 0o755)
                made.add(folder)
        perm = 0o755 if mode == b"100755" else 0o644
        fd = os.open(os.path.join(upload_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), perm)
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), perm)
            handle.write(data)


# The stage step's own scripts, which run from the caller's worktree and
# not from the build's clone; the build helper is this file.
STAGE_STEP_SCRIPTS = (
    "scripts/remote_alpha_deploy_es_binaries.sh",
    "scripts/internal/remote_alpha_deploy_es_binaries.sh",
)


def stage_scripts_problems(repo, builder, scripts):
    """Why an account other than builder and root could change the scripts
    the stage step runs from the caller's worktree, or []: this build helper,
    and with scripts (--scripts, which only the stage step passes) the
    wrapper and its internal script, each with every folder on the way to
    it, judged as the checkout's .git is (O6-1 of check 06 of PR 95). It
    catches a clone others can write before anyone stages from it; it cannot
    undo what such an account already changed."""
    paths = [os.path.abspath(__file__)]
    if scripts:
        paths += [os.path.join(repo, *name.split("/")) for name in STAGE_STEP_SCRIPTS]
    # A folder on the way to more than one of them is named once (N8-2 and
    # N95-6 of checks 08 and 09 of PR 95).
    return list(dict.fromkeys(p for path in paths for p in build_path_problems(path, builder, kind="file")))


def cmd_build(args):
    """Build the payload of the commit of this checkout (unprivileged), in a
    new build root (the build inputs block)."""
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    out_dir = os.path.abspath(args.out)
    if not valid_commit(args.commit):
        raise Refusal("the commit must be a full lower-case 40-character SHA-1")
    if os.path.lexists(out_dir):
        raise Refusal(f"the payload folder {out_dir} already exists (File exists); name a new one")
    upload_dir = os.path.dirname(out_dir)
    if args.scripts and os.path.lexists(os.path.join(upload_dir, "scripts")):
        raise Refusal(f"{os.path.join(upload_dir, 'scripts')} already exists (File exists); name a new payload folder")
    problems = stage_scripts_problems(repo, os.geteuid(), args.scripts)
    if problems:
        raise Refusal("an account other than the builder and root could change the scripts the stage step runs: " +
                      "; ".join(problems[:BUILD_INPUTS_SHOWN]) +
                      (f" (and {len(problems) - BUILD_INPUTS_SHOWN} more)" if len(problems) > BUILD_INPUTS_SHOWN else "") +
                      "; make each file and folder named here the builder's or root's, not writable by its group or "
                      "others and with no access control list that lets another account write (setfacl -k takes a "
                      "default one off on Linux, chmod -N every one on macOS); nothing was built")
    blobs, version, copies = hermetic_build(args.go, repo, args.commit, out_dir, PAYLOAD,
                                            lambda name, blob: check_payload_binary(name, blob, args.commit),
                                            STAGED_SCRIPTS if args.scripts else ())
    if args.scripts:
        write_scripts(upload_dir, copies)
    sums = write_payload(out_dir, blobs)
    prov = {"schema": PROVENANCE_SCHEMA, "source_kind": "local_build", "git_commit": args.commit,
            "go_version": version, "dirty_worktree": False, "git_status_short": [],
            "build_commands": [f"go build -trimpath -buildvcs=true -o payload/{name} {package}" for name, package in PAYLOAD],
            "sha256": sums, "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    path = os.path.join(out_dir, PROVENANCE)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(prov, indent=2, sort_keys=True) + "\n")
    print(json.dumps(prov, indent=2, sort_keys=True), flush=True)


def main(argv):
    parser = argparse.ArgumentParser(prog="remote_alpha_deploy_es_binaries_build.py")
    sub = parser.add_subparsers(dest="command", required=True)
    bd = sub.add_parser("build")
    bd.add_argument("--out", required=True)
    bd.add_argument("--commit", required=True)
    bd.add_argument("--go", required=True)
    bd.add_argument("--scripts", action="store_true")
    bd.set_defaults(func=cmd_build)
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except Refusal as exc:
        print(f"remote alpha ES binary deployment build refused: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
