#!/usr/bin/env -S python3 -I
"""Check a service's paths on the host before a launcher starts it in a container.

ARS, EGS, AGS and ES refuse a secret, trust or state path that someone other
than root or their own user could replace through a folder above it
(.docs/system_overview/configuration.md, "Paths a service trusts";
internal/pathtrust). In a container a service sees only the files and
folders bound into it: Docker makes the folders above a bind mount for the
container, and follows a link in the host path before the service starts. So
scripts/02_start_ars.sh to 05_start_es.sh apply the same rule to the host's
folders, at every start.

Usage: service_paths_host_check.py <service> <config> <UID the service runs as> <UID of the launcher>
       service_paths_host_check.py --list <service> <config>

<service> is ars, egs, ags or es. The paths are the config file itself,
every "*_file" of the config, ARS's storage.root_dir, storage.runtime_dir and
the folder of its storage.index_file, and ES's state.dir and execution roots.
Two paths that ES checks are not here: execution.runtime_support_binary,
because ES runs the image's copy in its container, and the CA file that
SSL_CERT_FILE names, because the launcher does not pass that variable on.
--list prints each path's name and value, separated by a tab, and checks
nothing.

A file or folder may belong to root, to the user the service runs as or,
except for state.dir and the folders above it, to the user of the launcher:
in supported-local ES runs as root in its container and reads the files of
the operator, who starts that container and so controls it anyway. ES does
not judge the owner of a file there, so this check is the one that does.

On Linux a bind mount is followed to its source, whose folders are held to
the same rule, and a FUSE file system on the way, or one that hides such a
source, must be run by root or the service's user (internal/pathtrust,
mounts_linux.go). The container does not see the host's mounts, so this check
is the one that does. It learns the owner, mode and mount of a file or folder
in one look.

Exit 0: every path is accepted. Exit 1: refused, with one line on standard
error naming what is wrong and the next action.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
import unicodedata

GUIDE = '.docs/system_overview/configuration.md, "Paths a service trusts"'
STATE_GUIDE = '.docs/system_overview/configuration.md, "state"'
UID = re.compile(r"[0-9]{1,10}\Z", re.ASCII)
SERVICES = ("ars", "egs", "ags", "es")
MOUNT_TABLE = "/proc/self/mountinfo"
MOUNT_TABLE_LIMIT = 8 << 20  # the most that is read of it, as in internal/pathtrust
FUSE = re.compile(r"fuse|fuseblk|fuse\..*", re.ASCII)
FUSE_USER = re.compile(r"(?:^|,)user_id=([0-9]{1,10})(?=,|$)", re.ASCII)
FOLDERS = {
    "ars": (("storage", "root_dir"), ("storage", "runtime_dir")),
    "es": (("execution", "staging_root_dir"), ("execution", "results_root_dir")),
}


class Refusal(Exception):
    """One line for the operator: what is wrong and the next action."""


class TrustedPath:
    """One path, what a refusal calls it, and who may own a folder above it."""

    def __init__(self, name: str, value: str, folder: bool, owners: dict[int, str], service_uid: int, guide: str = GUIDE, what: str = ""):
        self.name = name
        self.value = value
        self.folder = folder
        self.owners = owners
        self.service_uid = service_uid
        self.guide = guide
        self.what = what or ("the folder" if folder else "the file")

    def refuse(self, message: str) -> None:
        raise Refusal(f"{message} ({self.guide})")


def load(service: str, config_path: str) -> dict:
    try:
        with open(config_path, "rb") as config_file:
            config = json.loads(config_file.read().decode("utf-8"))
    except UnicodeDecodeError as err:
        raise Refusal(f"the {service.upper()} config {config_path} is not valid UTF-8 (byte {err.start}: {err.reason}): write it in UTF-8 ({STATE_GUIDE if service == 'es' else GUIDE})") from None
    except (OSError, ValueError) as err:
        raise Refusal(f"cannot read the {service.upper()} config {config_path}: {err}") from None
    if not isinstance(config, dict):
        raise Refusal(f"cannot read the {service.upper()} config {config_path}: it is not a JSON object")
    return config


def files_of(value, prefix: str = ""):
    """Every "*_file" of the config, as control_plane_mount_specs mounts it.

    An empty one is left out: the service's own config check says which are
    required.
    """
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(child, str) and key.endswith("_file"):
                if child:
                    yield prefix + key, child
            else:
                yield from files_of(child, f"{prefix}{key}.")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from files_of(child, f"{prefix}{index}.")


def trim_space(value: str) -> str:
    """value without white space around it, as Go's strings.TrimSpace leaves it.

    str.strip() would also take U+001C to U+001F away, and so hide from
    check_form that the service opens a path that ends in one.
    """
    return re.sub(r"\A[^\S\x1c-\x1f]+|[^\S\x1c-\x1f]+\Z", "", value)


def owners_for(service: str, service_uid: int, launcher_uid: int | None = None) -> dict[int, str]:
    owners = {0: "root"}
    owners.setdefault(service_uid, f"user {service_uid}, the user {service.upper()} runs as")
    if launcher_uid is not None:
        owners.setdefault(launcher_uid, f"user {launcher_uid}, who starts it")
    return owners


def trusted_paths(service: str, config_path: str, config: dict, service_uid: int, launcher_uid: int) -> list[TrustedPath]:
    """The paths that the config names, state.dir first."""
    owners = owners_for(service, service_uid, launcher_uid)
    paths = []
    if service == "es":
        state = config.get("state")
        state_dir = state.get("dir") if isinstance(state, dict) else None
        if not isinstance(state_dir, str) or state_dir == "":
            raise Refusal(f"state.dir is not set in {config_path}: ES keeps its trust floor there; set it and run `es state init` once ({STATE_GUIDE})")
        paths.append(TrustedPath("state.dir", state_dir, True, owners_for(service, service_uid), service_uid, STATE_GUIDE, "the folder of ES's installation database"))
    paths += [TrustedPath(name, value, False, owners, service_uid) for name, value in files_of(config)]
    if service == "ars":
        # ARS keeps state beside its index (ars/config, TrustedPaths).
        storage = config.get("storage")
        index_file = storage.get("index_file") if isinstance(storage, dict) else None
        if isinstance(index_file, str) and index_file:
            paths.append(TrustedPath("the folder of storage.index_file", os.path.dirname(index_file), True, owners, service_uid))
    for group, key in FOLDERS.get(service, ()):
        fields = config.get(group)
        value = fields.get(key) if isinstance(fields, dict) else None
        if not isinstance(value, str) or not trim_space(value):
            continue
        if service == "es":
            # ES opens an execution root without white space around it and in
            # its shortest form, and its mount is made the same way.
            value = os.path.normpath(trim_space(value))
        paths.append(TrustedPath(f"{group}.{key}", value, True, owners, service_uid))
    return paths


def check_form(path: TrustedPath, config_path: str) -> None:
    """Refuse a value that the service, this check and Docker could read as different paths."""
    name, value, place = path.name, path.value, f" in {config_path}"
    if name == "the config file":
        place = ""
    if "\x00" in value:
        path.refuse(f"{name}{place} contains a NUL character, which no path on this host can hold: name {path.what}")
    if any(unicodedata.category(char) == "Cc" for char in value):
        path.refuse(f"{name}{place} contains a control character, such as a line break or a tab: name {path.what} by a path without one")
    # The service (Go) reads an escaped lone surrogate such as \udc80 as
    # U+FFFD, this check would read it as a byte that is not UTF-8, and
    # Docker as U+FFFD again: three names for one path. A U+FFFD that the
    # config holds as itself is refused too: the service cannot tell it from
    # one that stands in for something else.
    if any(0xD800 <= ord(char) <= 0xDFFF or char == "\ufffd" for char in value):
        path.refuse(f"{name}{place} holds U+FFFD or an escaped lone surrogate such as \\udc80: name {path.what} by a path in valid UTF-8 without U+FFFD")
    if ":" in value:
        path.refuse(f"{name} {value}{place} contains a colon, which `docker run -v` reads as a separator: name {path.what} by a path without one")
    if not value.startswith("/") or "//" in value or os.path.normpath(value) != value or value == "/":
        path.refuse(f"{name} {value}{place} must be an absolute path without a trailing slash, . or ..")


def others_can_write(info: os.stat_result) -> bool:
    return bool(info.st_mode & 0o022)


def check_owner(path: TrustedPath, where: str, info: os.stat_result) -> None:
    if info.st_uid not in path.owners:
        path.refuse(f"{where} belongs to user {info.st_uid}: give it to {' or to '.join(path.owners.values())}")


def check(path: TrustedPath) -> None:
    try:
        check_on_host(path)
    except PermissionError:
        path.refuse(f"cannot check {path.name} {path.value} on this host: user {os.geteuid()} cannot enter a folder above it: let that user in, or run the launcher as root")
    except OSError as err:
        path.refuse(f"cannot check {path.name} on this host: {err}")


def check_on_host(path: TrustedPath) -> None:
    name, value = path.name, path.value
    try:
        info, mount = look(value)
    except FileNotFoundError:
        if name == "state.dir":
            path.refuse(f"state.dir {value} does not exist on this host: on a new host run `es state init` once before ES first starts")
        path.refuse(f"{name} {value} does not exist on this host: name {path.what}")
    if stat.S_ISLNK(info.st_mode):
        path.refuse(f"{name} {value} is a symbolic link on this host: name {name} by a path with no link in it")
    if path.folder and not stat.S_ISDIR(info.st_mode):
        path.refuse(f"{name} {value} is not a folder on this host: name {path.what}")
    if not path.folder and not stat.S_ISREG(info.st_mode):
        path.refuse(f"{name} {value} is not a regular file on this host: name {path.what}")
    # state.dir itself is mounted, so ES sees its owner and mode and judges
    # them more strictly.
    if name != "state.dir":
        where = f"{name} {value} on this host"
        check_owner(path, where, info)
        if path.folder and others_can_write(info) and info.st_mode & stat.S_ISVTX:
            path.refuse(f"{where} is a folder that other users can write, and its sticky bit does not protect the state in it: name a folder that other users cannot write")
        if others_can_write(info):
            path.refuse(f"{where} has mode {stat.S_IMODE(info.st_mode):04o}: remove its group and other write permission (chmod go-w)")
    check_folders_above(path, f"{name} {value} on this host", value, [mount], set())


def way_to(value: str) -> list[str]:
    """The root folder, each folder below it on the way to value, and value."""
    way = [value]
    while os.path.dirname(way[0]) != way[0]:
        way.insert(0, os.path.dirname(way[0]))
    return way


def check_folders_above(path: TrustedPath, called: str, value: str, held_by: list[int], followed: set[int]) -> None:
    """Hold the folders above value to the rule, and the mounts on the way to it.

    value is the path itself or the source of a mount on the way to it, called
    is what a refusal calls it, and held_by has the mount that holds it.
    """
    for folder in reversed(way_to(value)[:-1]):
        info, mount = look(folder)
        check_folder(path, called, folder, info)
        held_by.append(mount)
    if sys.platform == "linux":
        check_mounts(path, called, value, held_by, followed)


def check_folder(path: TrustedPath, called: str, folder: str, info: os.stat_result) -> None:
    where = f"{folder}, above {called},"
    if stat.S_ISLNK(info.st_mode):
        path.refuse(f"{where} is a symbolic link: name {path.name} by a path with no link in it")
    if not stat.S_ISDIR(info.st_mode):
        path.refuse(f"{where} is not a folder: name {path.name} by a path of folders only")
    check_owner(path, where, info)
    if others_can_write(info) and not info.st_mode & stat.S_ISVTX:
        path.refuse(f"{where} has mode {stat.S_IMODE(info.st_mode):04o}: remove its group and other write permission, or move {path.name}")


class Mount:
    """One record of the mount table (proc_pid_mountinfo(5); internal/mountinfo)."""

    def __init__(self, line: str):
        fields = line.split(" ")
        separator = fields.index("-", 6)
        self.id, self.parent = int(fields[0]), int(fields[1])
        self.device = fields[2]
        self.root = unescape(fields[3])
        self.point = unescape(fields[4])
        self.type = fields[separator + 1]
        self.options = fields[separator + 3]


def unescape(value: str) -> str:
    return re.sub(r"\\(040|011|012|134)", lambda found: chr(int(found[1], 8)), value)


def read_mount_table() -> str:
    """The whole table, as ReadTable of internal/mountinfo returns it.

    A path in it can be of any length, so a table that is longer than the limit
    is refused. The refusal shows the longest record, so that an operator finds
    that mount.
    """
    # The kernel writes a carriage return in a name as it is. Without newline,
    # Python would end a line there too.
    with open(MOUNT_TABLE, encoding="utf-8", errors="surrogateescape", newline="\n") as table:
        content = table.read(MOUNT_TABLE_LIMIT + 1)
        if len(content) <= MOUNT_TABLE_LIMIT:
            return content
        # The record that the limit cuts can go on for far longer than that.
        *whole, first = content.split("\n")
        length, last, part = len(first), first, first
        while part and not part.endswith("\n"):
            part = table.readline(1 << 16)
            length, last = length + len(part.rstrip("\n")), last[-200:] + part.rstrip("\n")
    longest = max(whole, key=len, default="")
    if len(longest) >= length:
        length, first, last = len(longest), longest, longest
    shown = repr(first) if length <= 200 else f"{first[:200]!r} ... {last[-200:]!r} ({length} characters)"
    raise OSError(f"the table of mounts is longer than {MOUNT_TABLE_LIMIT} characters: unmount what its longest record names, {shown}")


def mount_table() -> list[Mount]:
    """The mounts whose record can be read.

    A mount whose source was removed has no path there, only one that ends in
    "//deleted". records_of refuses when it needs a record left out here.
    """
    mounts = []
    for line in read_mount_table().split("\n"):
        try:
            mount = Mount(line)
        except (ValueError, IndexError):
            continue
        if mount.root[:1] != "/" or os.path.normpath(mount.root) == mount.root:
            mounts.append(mount)
    return mounts


def look(place: str) -> tuple[os.stat_result, int]:
    """What stands at place, not following a link, and the ID of the mount that holds it.

    Both are of the same moment, because they are asked of the one thing that
    the open finds. The kernel knows the ID, so whoever serves the file system
    is not asked for it. Outside Linux the ID is 0.
    """
    if sys.platform != "linux":
        return os.lstat(place), 0
    opened = os.open(place, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        with open(f"/proc/self/fdinfo/{opened}", encoding="ascii") as facts:
            ids = [int(line.split()[1]) for line in facts if line.startswith("mnt_id:")]
        if not ids:
            raise OSError(f"this kernel does not say which mount holds {place}")
        try:
            return os.fstat(opened), ids[0]
        except (FileNotFoundError, NotADirectoryError) as err:
            # Something is there, whatever its file system says.
            raise OSError(f"cannot look at {place}: {err.strerror}") from None
    finally:
        os.close(opened)


def is_at(folder: str, place: str) -> bool:
    """Whether place is folder or lies below it."""
    return folder == place or place.startswith(folder.rstrip("/") + "/")


def records_of(ids: list[int], value: str) -> tuple[list[Mount], list[Mount]]:
    """The records of the mounts ids, which hold value or folders above it, and the whole table.

    The table can change while it is read, so it is read again when it lacks
    one of the mounts. The kernel gives the ID of a mount that is gone to a new
    one, which then lies elsewhere.
    """
    for _ in range(3):
        table = mount_table()
        found = {mount.id: mount for mount in table if is_at(mount.point, value)}
        if all(wanted in found for wanted in ids):
            return [found[wanted] for wanted in ids], table
    raise OSError(f"{MOUNT_TABLE} has no complete record of the mounts on the way to {value}")


def check_mounts(path: TrustedPath, called: str, value: str, held_by: list[int], followed: set[int]) -> None:
    mounts, table = records_of(held_by, value)
    for mount in mounts:
        if mount.id in followed:
            continue
        followed.add(mount.id)
        check_fuse(path, called, mount)
        source, missing = source_of(mount, table)
        mounted_from = f"which {path.name} {path.value} is mounted from on this host"
        if source:
            try:
                held_by = [look(source)[1]]
            except (FileNotFoundError, NotADirectoryError):
                held_by = []
            check_folders_above(path, f"{source}, {mounted_from}", source, held_by, followed)
            continue
        for place, shown_by in missing:
            check_hidden(path, f"{place}, {mounted_from}", place, shown_by, table)


def check_hidden(path: TrustedPath, called: str, source: str, shown_by: Mount, table: list[Mount]) -> None:
    """Accept the source of a mount that is not where the table has it when another mount hides it there.

    The check goes from the root folder down to source. As long as the mounts
    that lead there hold what it finds, each folder must follow the rule:
    below one that does not, a missing source proves nothing. The first thing
    that another mount holds hides the rest.
    """
    for step in way_to(source):
        try:
            info, held_by = look(step)
        except (FileNotFoundError, NotADirectoryError):
            break
        shows = mount_of(step, source, shown_by, table)
        hides = held_by != shows.id
        check_fuse(path, called, records_of([held_by], source)[0][0] if hides else shows)
        if hides:
            return
        if step != source:
            check_folder(path, called, step, info)
    path.refuse(f"{called}, is not there, and no other mount hides it: start the service again when nobody moves it")


def mount_of(step: str, source: str, shown_by: Mount, table: list[Mount]) -> Mount:
    """The mount that holds step when the way to source leads through the mounts that the table has it in."""
    by_id = {mount.id: mount for mount in table}
    mount = shown_by
    for _ in table:
        if is_at(mount.point, step):
            return mount
        if mount.parent not in by_id:
            break
        mount = by_id[mount.parent]
    raise OSError(f"{MOUNT_TABLE} has no complete record of the mounts on the way to {source}")


def check_fuse(path: TrustedPath, called: str, mount: Mount) -> None:
    if not FUSE.fullmatch(mount.type):
        return
    user = FUSE_USER.search(mount.options)
    if user is None:
        raise OSError(f"{MOUNT_TABLE} does not say which user runs the file system on {mount.point}")
    # Not the launcher's user: the service would refuse that one.
    if int(user[1]) not in (0, path.service_uid):
        path.refuse(f"{mount.point}, on the way to {called}, is a FUSE file system that user {user[1]} runs: that user decides what it shows, so name {path.name} on another file system")


def source_of(mount: Mount, table: list[Mount]) -> tuple[str, list[tuple[str, Mount]]]:
    """The first name of what a bind mount shows, or "" when nothing shows it.

    Of several mounts that show more of the same file system, the one that
    shows the most counts. A whole file system comes from its device, and not
    from a folder that someone could replace. The list holds the places where
    the table has the source, each with the mount that shows it there, and
    where something else is, or nothing.
    """
    if mount.root == "/":
        return "", []
    here, source, shown = os.lstat(mount.point), "", ""
    missing = []
    for other in table:
        above = other.root.rstrip("/") + "/"
        if other.device != mount.device or not mount.root.startswith(above) or (source and len(other.root) >= len(shown)):
            continue
        candidate = os.path.join(other.point, mount.root[len(above):])
        try:
            found = os.path.samestat(here, os.lstat(candidate))
        except (FileNotFoundError, NotADirectoryError):
            found = False
        if found:
            source, shown = candidate, other.root
        else:
            missing.append((candidate, other))
    return source, missing


def main(args: list[str]) -> int:
    label = "Service"
    try:
        listing = args[:1] == ["--list"]
        if listing:
            args = args[1:] + ["0", "0"]
        if len(args) != 4 or args[0] not in SERVICES or not UID.match(args[2]) or not UID.match(args[3]):
            raise Refusal("usage: service_paths_host_check.py <ars|egs|ags|es> <config> <numeric UID the service runs as> <numeric UID of the launcher>")
        service, config_path = args[0], args[1]
        label = service.upper()
        service_uid, launcher_uid = int(args[2]), int(args[3])
        if not listing:
            # The config names every other path, so it is judged first.
            config_file = TrustedPath("the config file", config_path, False, owners_for(service, service_uid, launcher_uid), service_uid)
            check_form(config_file, config_path)
            check(config_file)
        paths = trusted_paths(service, config_path, load(service, config_path), service_uid, launcher_uid)
        if listing:
            for path in paths:
                print(f"{path.name}\t{path.value}")
            return 0
        for path in paths:
            check_form(path, config_path)
        for path in paths:
            try:
                check(path)
            except Refusal as refusal:
                if path.name != "storage.runtime_dir":
                    raise
                # ARS says so too (ars/store, RuntimeDirRefused): the record of
                # a failed or interrupted sync is lost with this folder.
                raise Refusal(f"{refusal}; if an ARS ran since the host started, reboot the host before you make a new runtime directory or name another one") from None
    except Refusal as refusal:
        print(f"{label} start refused: {refusal}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
