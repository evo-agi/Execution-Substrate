#!/usr/bin/env -S python3 -I
"""Check state.dir on the host before scripts/05_start_es.sh starts ES in a container.

ES refuses a state.dir that someone other than root or its own user could
replace, through the folder or any folder above it
(.docs/system_overview/configuration.md, "state"). In a container ES sees
only the folders bound into it: Docker makes the folders above the bind
mount for the container, and follows a link in the host path before ES
starts. So the launcher applies the same rule to the host's folders, at
every start, with the UID ES will run as.

Usage: es_state_dir_host_check.py <es.json> <UID ES runs as>
Exit 0: state.dir is a folder, not a link, and every folder above it, up to
/, is a folder, not a link, of root or that UID, that group and others
cannot write unless it has the sticky bit. Exit 1: refused, with one line
on standard error naming what is wrong and the next action.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
import unicodedata

GUIDE = '.docs/system_overview/configuration.md, "state"'
UID = re.compile(r"[0-9]{1,10}\Z", re.ASCII)


class Refusal(Exception):
    """One line for the operator: what is wrong and the next action."""


def state_dir_of(config_path: str) -> str:
    try:
        with open(config_path, "rb") as config_file:
            config = json.loads(config_file.read().decode("utf-8"))
    except UnicodeDecodeError as err:
        raise Refusal(f"the ES config {config_path} is not valid UTF-8 (byte {err.start}: {err.reason}): write it in UTF-8 ({GUIDE})") from None
    except (OSError, ValueError) as err:
        raise Refusal(f"cannot read the ES config {config_path}: {err}") from None
    state = config.get("state") if isinstance(config, dict) else None
    state_dir = state.get("dir") if isinstance(state, dict) else None
    if not isinstance(state_dir, str) or state_dir == "":
        raise Refusal(f"state.dir is not set in {config_path}: ES keeps its trust floor there; set it and run `es state init` once ({GUIDE})")
    if "\x00" in state_dir:
        raise Refusal(f"state.dir in {config_path} contains a NUL character, which no path on this host can hold: name the folder of ES's installation database ({GUIDE})")
    if any(unicodedata.category(char) == "Cc" for char in state_dir):
        raise Refusal(f"state.dir in {config_path} contains a control character, such as a line break or a tab: name the folder of ES's installation database by a path without one ({GUIDE})")
    # ES (Go) reads an escaped lone surrogate such as \udc80 as U+FFFD, the
    # host check would read it as a byte that is not UTF-8, and Docker as
    # U+FFFD again: three names for one state.dir. A U+FFFD that the config
    # holds as itself is refused too: ES cannot tell it from one that stands
    # in for something else.
    if any(0xD800 <= ord(char) <= 0xDFFF or char == "\ufffd" for char in state_dir):
        raise Refusal(f"state.dir in {config_path} holds U+FFFD or an escaped lone surrogate such as \\udc80: name the folder of ES's installation database by a path in valid UTF-8 without U+FFFD ({GUIDE})")
    if ":" in state_dir:
        raise Refusal(f"state.dir {state_dir} in {config_path} contains a colon, which `docker run -v` reads as a separator: name the folder of ES's installation database by a path without one ({GUIDE})")
    if not state_dir.startswith("/") or "//" in state_dir or os.path.normpath(state_dir) != state_dir or state_dir == "/":
        raise Refusal(f"state.dir {state_dir} in {config_path} must be an absolute path without a trailing slash, . or .. ({GUIDE})")
    return state_dir


def check(state_dir: str, es_uid: int) -> None:
    try:
        info = os.lstat(state_dir)
    except FileNotFoundError:
        raise Refusal(f"state.dir {state_dir} does not exist on this host: on a new host run `es state init` once before ES first starts ({GUIDE})") from None
    if stat.S_ISLNK(info.st_mode):
        raise Refusal(f"state.dir {state_dir} is a symbolic link on this host: name state.dir by a path with no link in it ({GUIDE})")
    if not stat.S_ISDIR(info.st_mode):
        raise Refusal(f"state.dir {state_dir} is not a folder on this host: name the folder of ES's installation database ({GUIDE})")
    folder = state_dir
    while os.path.dirname(folder) != folder:
        folder = os.path.dirname(folder)
        info = os.lstat(folder)
        where = f"{folder}, above state.dir {state_dir} on this host,"
        if stat.S_ISLNK(info.st_mode):
            raise Refusal(f"{where} is a symbolic link: name state.dir by a path with no link in it ({GUIDE})")
        if not stat.S_ISDIR(info.st_mode):
            raise Refusal(f"{where} is not a folder: name state.dir by a path of folders only ({GUIDE})")
        if info.st_uid not in (0, es_uid):
            raise Refusal(f"{where} belongs to user {info.st_uid}: give it to root or to user {es_uid}, the user ES runs as ({GUIDE})")
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            raise Refusal(f"{where} has mode {stat.S_IMODE(info.st_mode):04o}: remove its group and other write permission, or move state.dir ({GUIDE})")


def main(args: list[str]) -> int:
    try:
        if len(args) != 2 or not UID.match(args[1]):
            raise Refusal("usage: es_state_dir_host_check.py <es.json> <numeric UID ES runs as>")
        check(state_dir_of(args[0]), int(args[1]))
    except Refusal as refusal:
        print(f"ES start refused: {refusal}", file=sys.stderr)
        return 1
    except OSError as err:
        print(f"ES start refused: cannot check state.dir on this host: {err} ({GUIDE})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
