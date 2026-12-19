#!/usr/bin/env -S python3 -I
"""Check state.dir and state.runtime_dir on the host before scripts/05_start_es.sh starts ES in a container.

ES refuses a state.dir or state.runtime_dir that someone other than root or
its own user could replace, through the folder or any folder above it
(.docs/system_overview/configuration.md, "state"). In a container ES sees
only the folders bound into it: Docker makes the folders above the bind
mount for the container, and follows a link in the host path before ES
starts. So the launcher applies the same rule to the host's folders, at
every start, with the UID ES will run as.

Usage: es_state_dir_host_check.py <es.json> <UID ES runs as>
Exit 0: state.dir and state.runtime_dir are each a folder, not a link, and
every folder above each, up to /, is a folder, not a link, of root or that
UID, that group and others cannot write unless it has the sticky bit. Exit
1: refused, with one line on standard error naming what is wrong and the
next action.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys

GUIDE = '.docs/system_overview/configuration.md, "state"'
UID = re.compile(r"[0-9]{1,10}\Z", re.ASCII)


class Refusal(Exception):
    """One line for the operator: what is wrong and the next action."""


# Each folder: its key, what ES keeps there and how to set it, and what to
# do where it is missing.
FOLDERS = (
    ("dir", "ES keeps its trust floor there; set it and run `es state init` once",
     "on a new host run `es state init` once before ES first starts"),
    ("runtime_dir", "ES records there a write of its trust floor whose outcome is unknown; set it to a folder of ES's user that only a reboot clears",
     "make it as the user ES runs as, with mode 0700, after every boot, before ES starts"),
)


def folders_of(config_path: str) -> list[tuple[str, str, str]]:
    """The folders to check, in FOLDERS' order: (key, path, advice where missing)."""
    try:
        with open(config_path, encoding="utf-8") as config_file:
            config = json.load(config_file)
    except (OSError, ValueError) as err:
        raise Refusal(f"cannot read the ES config {config_path}: {err}") from None
    state = config.get("state") if isinstance(config, dict) else None
    folders = []
    for key, kept, missing in FOLDERS:
        path = state.get(key) if isinstance(state, dict) else None
        if not isinstance(path, str) or path == "":
            raise Refusal(f"state.{key} is not set in {config_path}: {kept} ({GUIDE})")
        if not path.startswith("/") or "//" in path or os.path.normpath(path) != path or path == "/":
            raise Refusal(f"state.{key} {path} in {config_path} must be an absolute path without a trailing slash, . or .. ({GUIDE})")
        folders.append((key, path, missing))
    return folders


def check(key: str, path: str, missing: str, es_uid: int) -> None:
    name = f"state.{key} {path}"
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise Refusal(f"{name} does not exist on this host: {missing} ({GUIDE})") from None
    if stat.S_ISLNK(info.st_mode):
        raise Refusal(f"{name} is a symbolic link on this host: name state.{key} by a path with no link in it ({GUIDE})")
    if not stat.S_ISDIR(info.st_mode):
        raise Refusal(f"{name} is not a folder on this host: name a folder ({GUIDE})")
    folder = path
    while os.path.dirname(folder) != folder:
        folder = os.path.dirname(folder)
        info = os.lstat(folder)
        where = f"{folder}, above {name} on this host,"
        if stat.S_ISLNK(info.st_mode):
            raise Refusal(f"{where} is a symbolic link: name state.{key} by a path with no link in it ({GUIDE})")
        if not stat.S_ISDIR(info.st_mode):
            raise Refusal(f"{where} is not a folder: name state.{key} by a path of folders only ({GUIDE})")
        if info.st_uid not in (0, es_uid):
            raise Refusal(f"{where} belongs to user {info.st_uid}: give it to root or to user {es_uid}, the user ES runs as ({GUIDE})")
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            raise Refusal(f"{where} has mode {stat.S_IMODE(info.st_mode):04o}: remove its group and other write permission, or move state.{key} ({GUIDE})")


def main(args: list[str]) -> int:
    try:
        if len(args) != 2 or not UID.match(args[1]):
            raise Refusal("usage: es_state_dir_host_check.py <es.json> <numeric UID ES runs as>")
        for key, path, missing in folders_of(args[0]):
            check(key, path, missing, int(args[1]))
    except Refusal as refusal:
        print(f"ES start refused: {refusal}", file=sys.stderr)
        return 1
    except OSError as err:
        print(f"ES start refused: cannot check state.dir and state.runtime_dir on this host: {err} ({GUIDE})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
