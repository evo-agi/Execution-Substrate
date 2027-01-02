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
       service_paths_host_check.py --folder <name> <folder> <UID of the user who keeps state in it>

<service> is ars, egs, ags or es. The paths are the config file itself,
every "*_file" of the config, ARS's storage.root_dir, storage.runtime_dir and
the folder of its storage.index_file, and ES's state.dir and execution roots.
Two paths that ES checks are not here: execution.runtime_support_binary,
because ES runs the image's copy in its container, and the CA file that
SSL_CERT_FILE names, because the launcher does not pass that variable on.
--list prints each path's name and value, separated by a tab, and checks
nothing. --folder holds one folder that no config names to the same rule;
scripts/01_bringup.sh up uses it for the BRINGUP_DIR that its caller names.

A file or folder may belong to root, to the user the service runs as or,
except for state.dir and the folders above it, to the user of the launcher:
in supported-local ES runs as root in its container and reads the files of
the operator, who starts that container and so controls it anyway. ES does
not judge the owner of a file there, so this check is the one that does.

On Linux a bind mount is followed to its source, whose folders are held to
the same rule and which no other mount may hide. A FUSE file system there
must be run by root or the service's user, and a mount there must be sure to
stay where it is (internal/pathtrust, mounts_linux.go). The container does
not see the host's mounts, so this check is the one that does.
It learns the owner, mode and mount of a file or folder in one look, and goes
from the root folder down.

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
from typing import NamedTuple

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
    check_absolute(path, place)


def check_absolute(path: TrustedPath, place: str = "") -> None:
    value = path.value
    if not value.startswith("/") or "//" in value or os.path.normpath(value) != value or value == "/":
        path.refuse(f"{path.name} {value}{place} must be an absolute path without a trailing slash, . or ..")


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
        seen = look_along(value)
    except FileNotFoundError:
        if name == "state.dir":
            path.refuse(f"state.dir {value} does not exist on this host: on a new host run `es state init` once before ES first starts")
        path.refuse(f"{name} {value} does not exist on this host: name {path.what}")
    info = seen[-1].info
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
    check_above(path, f"{name} {value} on this host", value, seen, set())


class Sight(NamedTuple):
    """What a look found: what stands at a place, and the ID of the mount that holds it."""

    place: str
    info: os.stat_result
    mount: int


def way_to(value: str) -> list[str]:
    """The root folder, each folder below it on the way to value, and value."""
    way = [value]
    while os.path.dirname(way[0]) != way[0]:
        way.insert(0, os.path.dirname(way[0]))
    return way


def look_along(value: str) -> list[Sight]:
    """Look at the root folder, then at each folder below it on the way to value, and at value last.

    In that order, what the check finds below folders that follow the rule
    stays, and the folders can be held to the rule afterwards.
    """
    return [Sight(step, *look(step)) for step in way_to(value)]


def check_above(path: TrustedPath, called: str, value: str, seen: list[Sight], followed: set[int]) -> None:
    """Hold the folders above value to the rule, and the mounts on the way to it.

    value is the path itself or the source of a mount on the way to it, called
    is what a refusal calls it, and seen is what look_along found, without
    value when nothing stands there.
    """
    for index, folder in reversed(list(enumerate(seen))):
        if folder.place == value:
            continue
        check_folder(path, called, folder.place, folder.info)
        for at in seen[index + 1:index + 2]:
            check_point(path, called, folder, at)
    if sys.platform == "linux":
        check_mounts(path, called, value, seen, followed)


def check_point(path: TrustedPath, called: str, folder: Sight, at: Sight) -> None:
    """Refuse a mount directly in a folder that others can write.

    A mount goes where the file or folder goes that it was mounted on. The
    sticky bit leaves that one to its owner, whom nobody can see below the
    mount.
    """
    if at.mount != folder.mount and others_can_write(folder.info):
        path.refuse(f"{folder.place}, above {called}, is a folder that other users can write, and its sticky bit does not protect {at.place}, which is mounted in it: name {path.name} elsewhere")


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

    An automount mounts its file system on a folder when someone goes into
    that folder. look goes in, as the service will, so it finds what the
    service will find there. An open does that with O_DIRECTORY, and fails on
    anything else than a folder.
    """
    if sys.platform != "linux":
        return look_outside_linux(place), 0
    flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    opened = os.open(place, flags)
    not_inside = None
    try:
        try:
            inside = os.open(place, flags | os.O_DIRECTORY)
        except OSError as err:
            not_inside = err
        else:
            os.close(opened)
            opened = inside
        with open(f"/proc/self/fdinfo/{opened}", encoding="ascii") as facts:
            ids = [int(line.split()[1]) for line in facts if line.startswith("mnt_id:")]
        if not ids:
            raise OSError(f"this kernel does not say which mount holds {place}")
        try:
            info = os.fstat(opened)
        except (FileNotFoundError, NotADirectoryError) as err:
            raise cannot_look(place, err) from None
        if not_inside and stat.S_ISDIR(info.st_mode):
            raise cannot_look(place, not_inside)
        return info, ids[0]
    finally:
        os.close(opened)


def look_outside_linux(place: str) -> os.stat_result:
    """What stands at place, after going into it when it is a folder."""
    info = os.lstat(place)
    if not stat.S_ISDIR(info.st_mode):
        return info
    try:
        os.lstat(place + "/.")
    except PermissionError:
        pass  # That this user may not go in says nothing about what is there.
    except OSError as err:
        raise cannot_look(place, err) from None
    return os.lstat(place)


def cannot_look(place: str, err: OSError) -> OSError:
    """err for a place where something is, so that it does not say that nothing is."""
    return OSError(f"cannot look at {place}: {err.strerror}")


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
    raise no_record(value)


def check_mounts(path: TrustedPath, called: str, value: str, seen: list[Sight], followed: set[int]) -> None:
    first = {at.mount: at for at in reversed(seen)}  # of each mount, what the check saw first
    mounts, table = records_of([at.mount for at in reversed(seen)], value)
    for mount in mounts:
        # A mount that came after the look at its mount point shows a root
        # folder there that the check has not seen.
        if first[mount.id].place != mount.point:
            path.refuse(f"{mount.point}, on the way to {called}, was mounted during the check: start the service again")
        shown = first[mount.id].info
        if mount.id in followed:
            continue
        followed.add(mount.id)
        check_mount(path, called, mount, table)
        source, missing = source_of(mount, shown, table)
        mounted_from = f"which {path.name} {path.value} is mounted from on this host"
        if source:
            check_source(path, f"{source}, {mounted_from}", source, shown, followed)
            continue
        if missing:
            place, shown_by = missing[0]
            check_hidden(path, f"{place}, {mounted_from}", place, shown_by, table)


def check_source(path: TrustedPath, called: str, source: str, shown: os.stat_result, followed: set[int]) -> None:
    """Hold the folders above source to the rule.

    shown is what the mount shows: when the way down from the root folder
    leads to something else, source was moved since source_of found it.
    """
    try:
        seen = look_along(source)
    except (FileNotFoundError, NotADirectoryError):
        seen = []
    if not seen or not os.path.samestat(shown, seen[-1].info):
        path.refuse(f"{called}, was moved during the check: start the service again when nobody moves it")
    check_above(path, called, source, seen, followed)


def check_hidden(path: TrustedPath, called: str, source: str, shown_by: Mount, table: list[Mount]) -> None:
    """Refuse the source of a mount that is not where the table has it.

    When another mount hides it there, the next mount from that name takes
    what the name then leads to. Nothing in the table says what that will be:
    it depends on every mount on that way, on those that are made again before
    it, and on who has put something there.
    """
    by_id = {mount.id: mount for mount in table}
    for step in way_to(source):
        try:
            _, holds = look(step)
        except (FileNotFoundError, NotADirectoryError):
            break
        if holds == mount_of(step, source, shown_by, table).id:
            continue
        by = by_id.get(holds)
        if by is None or not is_at(by.point, step):
            raise no_record(source)
        path.refuse(f"{called}, is hidden by the mount on {by.point}: unmount that one, or bind the source under its own name")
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
    raise no_record(source)


def no_record(value: str) -> OSError:
    return OSError(f"{MOUNT_TABLE} has no complete record of the mounts on the way to {value}")


def check_mount(path: TrustedPath, called: str, mount: Mount, table: list[Mount]) -> None:
    """Refuse a mount when another user decides what it shows, or can make it go away.

    It goes when what it was mounted on is removed. In a folder, check_point
    sees to that. When it was mounted on another mount at the same place, only
    the root of a whole file system is sure to stay.
    """
    check_fuse(path, called, mount)
    by_id = {other.id: other for other in table}
    for _ in table:
        on = by_id.get(mount.parent)
        if on is None and mount.point != "/":  # what holds the root folder can be out of sight
            raise no_record(mount.point)
        if on is None or on.id == mount.id or on.point != mount.point:
            return
        mount = on
        check_fuse(path, called, mount)
        if mount.root != "/":
            path.refuse(f"{mount.point}, on the way to {called}, holds two mounts, one over the other, and the lower one shows {mount.root} of its file system: unmount one of them")


def check_fuse(path: TrustedPath, called: str, mount: Mount) -> None:
    if not FUSE.fullmatch(mount.type):
        return
    user = FUSE_USER.search(mount.options)
    if user is None:
        raise OSError(f"{MOUNT_TABLE} does not say which user runs the file system on {mount.point}")
    # Not the launcher's user: the service would refuse that one.
    if int(user[1]) not in (0, path.service_uid):
        path.refuse(f"{mount.point}, on the way to {called}, is a FUSE file system that user {user[1]} runs: that user decides what it shows, so name {path.name} on another file system")


def source_of(mount: Mount, here: os.stat_result, table: list[Mount]) -> tuple[str, list[tuple[str, Mount]]]:
    """The first name of what a bind mount shows, or "" when nothing shows it.

    Of several mounts that show more of the same file system, the one that
    shows the most counts. A whole file system comes from its device, and not
    from a folder that someone could replace. The list holds the places where
    the table has the source, each with the mount that shows it there, and
    where something else is, or nothing. here is what mount shows.
    """
    if mount.root == "/":
        return "", []
    source, shown = "", ""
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


def check_named_folder(args: list[str]) -> None:
    if len(args) != 3 or not UID.match(args[2]):
        raise Refusal("usage: service_paths_host_check.py --folder <name> <folder> <numeric UID of the user who keeps state in it>")
    name, value, uid = args[0], args[1], int(args[2])
    folder = TrustedPath(name, value, True, {0: "root", uid: f"user {uid}, who keeps state in it"}, uid)
    check_absolute(folder)
    try:
        check(folder)
    except Refusal as refusal:
        # What is in it may have come from whoever could write it.
        raise Refusal(f"{refusal}; if another user could write it until now, name a new folder instead") from None


def main(args: list[str]) -> int:
    label = "Service"
    try:
        if args[:1] == ["--folder"]:
            label = "Bring-up"
            check_named_folder(args[1:])
            return 0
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
