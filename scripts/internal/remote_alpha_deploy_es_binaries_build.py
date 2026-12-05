#!/usr/bin/env -S python3 -I
"""Remote Alpha ES binary deployment: build its payload.

This file is the build behind scripts/remote_alpha_deploy_es_binaries.sh,
whose stage step runs it on the caller's workstation:

  build --out <new folder> --commit <40-hex> --go <absolute path of go>

It builds es, es-runtime-support and the config checks of ES, AGS and EGS
from this clone, which must be exactly the named commit (every file of its
tree, nothing else, ignored files included), with go1.26.5 and the fixed
environment, git settings and checks of the build inputs block below: the
ones the AGS upgrade's and the ES upgrade's builds use, word for word. Each
binary's own Go build info must name its package and the commit as a clean
build, with exactly the build settings of the go build info block. It writes
the binaries and build-provenance.json into the new payload folder, which
must lie outside the clone, and changes nothing else.

Whoever runs it is trusted with what it builds: root on the box installs
it. The checks guard against accidents and against other accounts of the
workstation, not against the builder.
"""

import argparse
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


SUPPORTED_GO_VERSION = "go1.26.5"
PROVENANCE = "build-provenance.json"
PROVENANCE_SCHEMA = "execution-substrate.remote-alpha.es-binary-deployment-payload.v2"
# What the payload holds: (file, package). The deployment installs es and
# es-runtime-support and runs the config checks on the box's configs first.
PAYLOAD = (("es", "./cmd/es"), ("es-runtime-support", "./cmd/es-runtime-support"),
           ("esconfigcheck", "./scripts/internal/esconfigcheck"),
           ("agsconfigcheck", "./scripts/internal/agsconfigcheck"),
           ("egsconfigcheck", "./scripts/internal/egsconfigcheck"))
BINARY_MAX_BYTES = 512 << 20
HEX = set("0123456789abcdef")


def valid_commit(commit):
    return isinstance(commit, str) and len(commit) == 40 and set(commit) <= HEX


def read_regular_file(path, limit):
    """The bytes of a regular file of at most limit bytes, opened without
    following a link."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        raise Refusal(f"{path}: {exc.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refusal(f"{path} is not a regular file")
        if st.st_size > limit:
            raise Refusal(f"{path} is larger than {limit} bytes")
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def run(args, env, cwd):
    """Run a short command (go env, git rev-parse) with bytes out."""
    try:
        return subprocess.run(args, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refusal(f"{os.path.basename(args[0])} {args[1]} did not run: {exc}") from None


# --- go build info ---
# Go build info, read from a binary without running it: the Go version, the
# main package and the build settings, as `go version -m` prints them. The
# AGS upgrade (scripts/internal/remote_alpha_upgrade_ags.py), the ES upgrade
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
        lines = modinfo.decode("utf-8").splitlines()
        main = next((line.split("\t")[1] for line in lines if line.startswith("path\t")), None)
        pairs = [line[len("build\t"):].partition("=")[::2] for line in lines if line.startswith("build\t")]
        settings = dict(pairs)
    except (UnicodeDecodeError, IndexError):
        raise Refusal("the Go build info is not readable") from None
    if len(settings) != len(pairs):
        raise Refusal("the Go build info repeats a build setting")
    return version.decode("utf-8"), main, settings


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
# DefaultGODEBUG, GOEXPERIMENT, -tags, -ldflags, -gcflags or another GOAMD64,
# would change what runs while the stamp still named a clean build of the
# commit, so the builds refuse it, and the upgrades' check and apply refuse
# it however the binary was made.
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
# What go builds from. go reads the standard library and its tools from
# GOROOT, takes a compiled package from GOCACHE after checking only its
# size, reads modules from GOMODCACHE without hashing them again, keeps the
# checksum database's state under GOPATH, runs git from PATH for the VCS
# stamp, works in the temporary folder, and compiles the clone's files. An
# account that could change any of them, or the go program, could change the
# binaries while their build info still named a clean build of the commit.
# So build refuses unless only the builder and root can change each: every
# folder from / down to it must be the builder's or root's and writable by
# neither its group nor others (a folder above it may be, when it has the
# sticky bit, as /tmp has, and so may the temporary folder itself), and so
# must everything in GOROOT, GOCACHE, GOMODCACHE and the clone, with no
# symbolic link there. A folder that does not exist yet must be one that no
# other account can make first. The payload folder goes into a folder that
# only the builder and root can change, or one with the sticky bit, so that
# no other account can put another folder in its place before root takes it.
#
# What git reads. go runs git status and git log in the clone for the VCS
# stamp, and build runs git rev-parse and git ls-tree there. git reads
# settings from /etc/gitconfig, ~/.gitconfig, ~/.config/git/config and the
# clone's .git/config, attributes and excludes from /etc/gitattributes,
# ~/.config/git and the clone, and objects from the clone's .git and any
# folder its alternates name; a core.fsmonitor setting runs its program at
# every git status, and a replace ref hands out another commit's tree. So
# the go builds and every git that build runs get HOME set to a new empty
# folder of the build's own (no .gitconfig, .config, .netrc or Go telemetry
# of the caller's reaches them; go's own folders are the ones go env named
# with the caller's HOME, passed by name), and BUILD_GIT_ENV: no system or
# global git config and no system attributes, no replace objects, no
# optional locks or prompts, and core.fsmonitor and hooks off at the
# command scope, which no config of the clone overrides. The clone's .git
# must be a folder there with no alternates and no common folder elsewhere.
#
# What go compiles. build compares the clone's files with the tree of its
# HEAD commit itself, by their git blob hashes and modes, before and after
# go builds: every file of the commit must be there with its content and
# its executable bit, and nothing else (any file outside .git that the
# commit lacks, ignored or not). No git setting, index flag (assume-unchanged,
# skip-worktree), exclude or file system monitor can hide a changed, extra or
# ignored file from that comparison. go's builds run with umask 077, so that
# what they add to the caches stays the builder's alone. The AGS upgrade
# (scripts/internal/remote_alpha_upgrade_ags.py), the ES upgrade
# (scripts/internal/remote_alpha_upgrade_es.py) and the ES binary
# deployment's build (scripts/internal/remote_alpha_deploy_es_binaries_build.py)
# carry this block word for word, and a test holds them together. go_build is
# the one place where the remote alpha scripts run go build (a test refuses
# one elsewhere), and it raises the carrier's Refusal.
BUILD_PATH = "/usr/bin:/bin"
BUILD_UMASK = 0o077
BUILD_INPUTS_SHOWN = 20
BUILD_GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1",
                 "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
                 "GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false",
                 "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/dev/null"}
# The environment build passes to go: only these of the caller's, and the
# fixed settings below. Nothing else, so no GOFLAGS, GOPROXY, GOINSECURE or
# GONOSUMDB of the caller's shapes what is built, and PATH is BUILD_PATH.
# GOWORK=off: without it go would also use a go.work file in any folder
# above the clone, which another account can write in /tmp, and its godebug
# and replace lines would change the binaries while their build info still
# names a clean build of the commit. GOENV=off: without it go would read the
# caller's go env file ($HOME/.config/go/env), which can set GOPROXY,
# GONOSUMDB, GOEXPERIMENT, GOAMD64 and the like. The caller's HOME reaches
# only go env, which names go's folders by it; go build gets those folders by
# name, HOME set to an empty folder of the build's own, and BUILD_GIT_ENV.
BUILD_ENV_KEPT = ("HOME", "GOPATH", "GOMODCACHE", "GOCACHE", "TMPDIR")
BUILD_ENV_FIXED = {"PATH": BUILD_PATH, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOOS": "linux",
                   "GOARCH": "amd64", "GOFLAGS": "-mod=readonly", "GOWORK": "off", "GOENV": "off", "LC_ALL": "C"}


def build_path_problems(path, builder, kind="folder", walk=False, sticky_ok=False):
    """Why an account other than builder and root could change path (a
    folder, or with kind "file" a regular file), or []. walk: everything in
    the folder too. sticky_ok: the folder itself may be writable by others
    when it has the sticky bit."""
    if not isinstance(path, str) or not os.path.isabs(path):
        return [f"{path!r} is not an absolute path"]
    problems = []
    judged = set()

    def judge(shown, st, sticky):
        if st.st_uid not in (0, builder):
            problems.append(f"{shown} belongs to uid {st.st_uid}")
        mode = stat.S_IMODE(st.st_mode)
        if not stat.S_ISLNK(st.st_mode) and mode & 0o022 and not (sticky and mode & stat.S_ISVTX):
            problems.append(f"{shown} is writable by its group or others ({mode:04o})")

    real = os.path.realpath(path)
    nearest = None
    # The path as given, whose links the folders they are in hold, and the
    # path they lead to.
    for candidate in dict.fromkeys((os.path.normpath(path), real)):
        parts = [part for part in candidate.split("/") if part]
        nearest = None
        for i in range(len(parts) + 1):
            shown = "/" + "/".join(parts[:i])
            leaf = i == len(parts)
            try:
                st = os.lstat(shown)
            except FileNotFoundError:
                break
            except OSError as exc:
                return problems + [f"{shown}: {exc.strerror}"]
            nearest = shown
            if shown in judged:
                continue
            judged.add(shown)
            if stat.S_ISLNK(st.st_mode):
                judge(shown, st, False)
            elif leaf and kind == "file":
                if not stat.S_ISREG(st.st_mode):
                    problems.append(f"{shown} is not a regular file")
                judge(shown, st, False)
            elif not stat.S_ISDIR(st.st_mode):
                return problems + [f"{shown} is not a folder"]
            else:
                judge(shown, st, sticky_ok if leaf else True)
    if nearest != real:
        if kind == "file":
            return problems + [f"{path} does not exist"]
        mode = stat.S_IMODE(os.lstat(nearest).st_mode)
        if mode & 0o022 and mode & stat.S_ISVTX:
            problems.append(f"{path} does not exist, and another account could make it first in {nearest}")
        return problems
    if walk:
        def walk_error(exc):
            problems.append(f"{exc.filename}: {exc.strerror}")

        for top, dirs, files in os.walk(real, onerror=walk_error):
            for name in dirs + files:
                entry = os.path.join(top, name)
                try:
                    st = os.lstat(entry)
                except OSError as exc:
                    problems.append(f"{entry}: {exc.strerror}")
                    continue
                if stat.S_ISLNK(st.st_mode):
                    problems.append(f"{entry} is a symbolic link")
                elif not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                    problems.append(f"{entry} is neither a folder nor a regular file")
                else:
                    judge(entry, st, False)
    return problems


def build_input_problems(builder, go_env, tmpdir, repo, out_dir):
    """Why an account other than builder and root could change what go
    builds from, or the payload folder before root takes it, or []. go_env:
    what `go env -json GOROOT GOCACHE GOMODCACHE GOPATH` says; tmpdir: the
    temporary folder go works in; repo: the clone; out_dir: the payload
    folder."""
    if not isinstance(go_env, dict) or not all(isinstance(go_env.get(key), str)
                                               for key in ("GOROOT", "GOCACHE", "GOMODCACHE", "GOPATH")):
        return ["go env did not name GOROOT, GOCACHE, GOMODCACHE and GOPATH"]
    problems = []
    for key in ("GOROOT", "GOCACHE", "GOMODCACHE"):
        problems += [f"{key}: {p}" for p in build_path_problems(go_env[key], builder, walk=True)]
    for entry in go_env["GOPATH"].split(os.pathsep):
        if entry:
            problems += [f"GOPATH: {p}" for p in build_path_problems(entry, builder)]
    for folder in BUILD_PATH.split(os.pathsep):
        problems += [f"PATH: {p}" for p in build_path_problems(folder, builder)]
    git = shutil.which("git", path=BUILD_PATH)
    if git is None:
        problems.append(f"PATH: there is no git in {BUILD_PATH}")
    else:
        problems += [f"git: {p}" for p in build_path_problems(git, builder, kind="file")]
    problems += [f"the temporary folder: {p}" for p in build_path_problems(tmpdir, builder, sticky_ok=True)]
    problems += [f"the clone: {p}" for p in build_path_problems(repo, builder, walk=True)]
    dot_git = os.path.join(repo, ".git")
    if not os.path.isdir(dot_git) or os.path.islink(dot_git):
        problems.append(f"the clone: {dot_git} is not a folder")
    for name in ("objects/info/alternates", "commondir"):
        if os.path.lexists(os.path.join(dot_git, name)):
            problems.append(f"the clone: {os.path.join(dot_git, name)} names a folder of another repository")
    problems += [f"the payload folder: {p}"
                 for p in build_path_problems(os.path.dirname(out_dir), builder, sticky_ok=True)]
    return problems


def build_inputs_refusal(problems):
    shown = "; ".join(problems[:BUILD_INPUTS_SHOWN])
    more = f" (and {len(problems) - BUILD_INPUTS_SHOWN} more)" if len(problems) > BUILD_INPUTS_SHOWN else ""
    return ("an account other than the builder and root could change what go builds from: " + shown + more +
            "; make each folder named here the builder's or root's and not writable by its group or others (for "
            "the builder's own clone, Go cache and module cache, chmod -R go-w), or point GOCACHE and GOMODCACHE "
            "at new folders of the builder's; nothing was built")


def build_git_env(home):
    """The environment build runs git with in the clone: BUILD_GIT_ENV and
    home as HOME."""
    return dict(BUILD_GIT_ENV, PATH=BUILD_PATH, LC_ALL="C", HOME=home)


def go_build(go, env, repo, out, package):
    """Build package of the clone at repo into out, with -trimpath and the
    VCS stamp, go's environment env and umask BUILD_UMASK, in a process
    group of its own that is killed if go outlives 15 minutes. Raises the
    carrier's Refusal when go does not start or fails."""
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
        raise Refusal(f"go build {package} failed: {err.decode(errors='replace').strip()[:400]}")


def clone_tree_problems(repo, git_env):
    """Why the files of the clone at repo are not exactly the tree of its
    HEAD commit, or []. Compared here by git blob hashes and modes, not
    asked of git status."""
    git = shutil.which("git", path=BUILD_PATH)
    try:
        proc = subprocess.run([git, "ls-tree", "-r", "-z", "--full-tree", "HEAD"], env=git_env, cwd=repo,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    except (OSError, subprocess.SubprocessError) as exc:
        return [f"git ls-tree did not run: {exc}"]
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
    problems = []
    seen = set()
    top = os.fsencode(repo)
    for folder, dirs, files in os.walk(top):
        if folder == top:
            dirs[:] = [name for name in dirs if name != b".git"]
            files = [name for name in files if name != b".git"]
        for name in dirs + files:
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, top)
            shown = os.fsdecode(rel)
            st = os.lstat(path)
            if stat.S_ISDIR(st.st_mode):
                continue
            if rel not in want:
                problems.append(f"{shown} is not in the commit")
                continue
            seen.add(rel)
            mode, oid = want[rel]
            # The clone holds only folders and regular files
            # (build_input_problems); S_ISREG keeps a named pipe made since
            # from being opened.
            if mode not in (b"100644", b"100755") or not stat.S_ISREG(st.st_mode) or \
                    bool(st.st_mode & stat.S_IXUSR) != (mode == b"100755"):
                problems.append(f"{shown} differs from the commit")
                continue
            with open(path, "rb") as handle:
                data = handle.read()
            digest = hashlib.new("sha1" if len(oid) == 40 else "sha256", b"blob %d\0" % len(data) + data)
            if digest.hexdigest() != oid:
                problems.append(f"{shown} differs from the commit")
    for rel, (mode, _) in want.items():
        if rel not in seen:
            what = "is a submodule, which build does not take" if mode == b"160000" else "is missing"
            problems.append(f"{os.fsdecode(rel)} {what}")
    return problems


def clone_tree_refusal(problems, after=False):
    shown = "; ".join(problems[:BUILD_INPUTS_SHOWN])
    more = f" (and {len(problems) - BUILD_INPUTS_SHOWN} more)" if len(problems) > BUILD_INPUTS_SHOWN else ""
    if after:
        return "the checkout changed while go built: " + shown + more
    return "the checkout has uncommitted, untracked or ignored files: " + shown + more + "; nothing was built"
# --- end of build inputs ---


def build_payload(args, repo, out_dir, home, env):
    """Check the clone and build the payload's binaries into out_dir with
    go's environment env and HOME home; return their SHA-256s."""
    git_env = build_git_env(home)
    git = shutil.which("git", path=BUILD_PATH)
    head = run([git, "rev-parse", "HEAD"], git_env, repo).stdout.decode(errors="replace").strip()
    if head != args.commit:
        raise Refusal(f"the checkout is at {head or '?'}, not {args.commit}")
    problems = clone_tree_problems(repo, git_env)
    if problems:
        raise Refusal(clone_tree_refusal(problems))
    os.mkdir(out_dir, 0o755)
    sums = {}
    for name, package in PAYLOAD:
        out = os.path.join(out_dir, name)
        go_build(args.go, env, repo, out, package)
        blob = read_regular_file(out, BINARY_MAX_BYTES)
        stamp = build_stamp(blob, name)
        want = {"go_version": SUPPORTED_GO_VERSION, "main": "execution-substrate/" + package[2:],
                "revision": args.commit, "modified": "false"}
        if stamp != want:
            raise Refusal(f"{name} does not carry the commit as a clean build of {package}: {stamp}")
        problem = build_settings_problem(blob, name)
        if problem:
            raise Refusal(problem)
        os.chmod(out, 0o755)
        sums[name] = hashlib.sha256(blob).hexdigest()
    problems = clone_tree_problems(repo, git_env)
    if problems:
        raise Refusal(clone_tree_refusal(problems, after=True))
    return sums


def cmd_build(args):
    """Build the payload from this clone (unprivileged)."""
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    out_dir = os.path.abspath(args.out)
    if out_dir == repo or out_dir.startswith(repo + os.sep):
        raise Refusal("the payload folder must be outside the checkout, which must stay clean")
    if not valid_commit(args.commit):
        raise Refusal("the commit must be a full lower-case 40-character SHA-1")
    env = {key: os.environ[key] for key in BUILD_ENV_KEPT if key in os.environ}
    env.update(BUILD_ENV_FIXED)
    go = args.go
    builder = os.geteuid()
    problems = [f"the go program: {p}" for p in build_path_problems(go, builder, kind="file")]
    if problems:
        raise Refusal(build_inputs_refusal(problems))
    proc = run([go, "env", "GOVERSION"], env, repo)
    version = proc.stdout.decode(errors="replace").strip()
    if proc.returncode != 0 or version != SUPPORTED_GO_VERSION:
        found = version or proc.stderr.decode(errors="replace").strip()[:200]
        raise Refusal(f"the build needs {SUPPORTED_GO_VERSION}, found {found!r}")
    proc = run([go, "env", "-json", "GOROOT", "GOCACHE", "GOMODCACHE", "GOPATH"], env, repo)
    try:
        go_env = json.loads(proc.stdout.decode()) if proc.returncode == 0 else None
    except ValueError:
        go_env = None
    tmpdir = env.get("TMPDIR") or "/tmp"
    problems = build_input_problems(builder, go_env, tmpdir, repo, out_dir)
    if problems:
        raise Refusal(build_inputs_refusal(problems))
    home = tempfile.mkdtemp(prefix="remote-alpha-build-home-", dir=tmpdir)
    try:
        sums = build_payload(args, repo, out_dir, home, dict(env, HOME=home, GOCACHE=go_env["GOCACHE"],
                                                             GOMODCACHE=go_env["GOMODCACHE"], GOPATH=go_env["GOPATH"],
                                                             **BUILD_GIT_ENV))
    finally:
        shutil.rmtree(home, ignore_errors=True)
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
