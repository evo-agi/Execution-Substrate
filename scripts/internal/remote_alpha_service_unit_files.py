# The one definition of unit_file_problem.
#
# The host firewall loads this file. The hardening helpers, the Vault
# service-user migration and the Linux setup run on the host as a single file,
# so each carries a copy of the functions below.
# TestRemoteAlphaServiceUnitFileCopiesMatch keeps every copy identical to this
# one; change it here and then in the copies.
import errno
import os
import re
import shlex
import stat as statmod


def shell_word(path):
    # Nothing in a file's name reaches the terminal as it is.
    if path.isprintable():
        return shlex.quote(path)
    return "$'" + "".join(chr(byte) if 32 <= byte < 127 and byte not in b"\\'" else f"\\x{byte:02x}" for byte in os.fsencode(path)) + "'"


def foreign_on_the_way(path):
    """The first folder, link or file from / to path that another account than
    root can change, or "", and the last link before it, or "". Nothing at path
    is right too. A folder counts as its name shows it, and as its entry "."
    does: somebody who goes in can come into a file system that is mounted then."""
    names = [name for name in path.split("/") if name]
    at, sticky, link, links = "/", "", "", 0
    while True:
        try:
            info = os.lstat(at)
        except (FileNotFoundError, NotADirectoryError):
            return sticky, link
        kind = statmod.S_IFMT(info.st_mode)
        looks = [info, os.stat(os.path.join(at, "."))] if kind == statmod.S_IFDIR else [info]
        # A link has no mode of its own, and /dev/null stands for no file.
        writable = [look for look in looks if look.st_mode & 0o022 and kind not in (statmod.S_IFLNK, statmod.S_IFCHR)]
        # What root has in a sticky folder is safe there, a new name is not.
        sticky = at if writable and all(look.st_mode & statmod.S_ISVTX for look in writable) and names else ""
        # Root in production; the test user in tests.
        if any(look.st_uid not in (0, os.geteuid()) for look in looks) or writable and not sticky:
            return at, link
        if kind == statmod.S_IFLNK:
            link = at
            links += 1
            if links > 40:
                raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)
            target = os.readlink(at)
            names = [name for name in target.split("/") if name] + names
            at = "/" if target.startswith("/") else os.path.dirname(at)
            continue
        if not names:
            return "", link
        # No link is left in at, so a ".." leads to the folder above it.
        at = os.path.normpath(os.path.join(at, names.pop(0)))


def foreign_dropin(folder):
    """The folder of drop-ins, or the first entry in it, that is a link or that
    another account than root can change, or ""."""
    def foreign(path):
        info = os.lstat(path)
        return statmod.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022

    try:
        found = foreign(folder)
    except (FileNotFoundError, NotADirectoryError):
        return ""
    try:
        if found or foreign(os.path.join(folder, ".")):
            return folder
        entries = sorted(os.listdir(folder))
    except NotADirectoryError:  # a file, which systemd leaves out
        return ""
    return next((path for path in (os.path.join(folder, name) for name in entries) if foreign(path)), "")


def unit_names(names, searched, kind):
    """The names of the unit, with those that it gets at systemd's next reload,
    and a@.service for a@b.service, whose files it takes too. A link from one
    unit's name to another gives both names to one unit."""
    links = set()
    for folder in searched:
        try:
            entries = os.listdir(folder)
        except (FileNotFoundError, NotADirectoryError):
            continue
        for entry in entries:
            path = os.path.join(folder, entry)
            if os.path.islink(path):
                links.add((entry, os.path.basename(os.path.normpath(os.readlink(path)))))
    names = list(names)
    instances = {f".{kind}", *(name.partition("@")[2] for name in names if "@" in name)}
    for name in names:
        start, sign, _ = name.partition("@")
        others = {f"{start}@{instance}" for instance in instances if sign}.union(*(pair for pair in links if name in pair))
        names += sorted(other for other in others.difference(names) if other.endswith(f".{kind}"))
    return names


def link_over_another_name(unit, searched):
    """The unit's file when it is a link that does not keep the unit's name on
    the way to its end, or "". An instance can have the template's file."""
    start, sign, _ = unit.partition("@")
    own = (unit, f"{start}@.{unit.rpartition('.')[2]}") if sign else (unit,)
    first = path = next((path for name in own for path in (f"{folder}/{name}" for folder in searched) if os.path.lexists(path)), "")
    for _ in range(41):
        if not os.path.islink(path):
            return ""
        folder, name = os.path.split(os.readlink(path))
        if name not in own:
            return first
        path = os.path.join(os.path.realpath(os.path.join(os.path.dirname(path), folder)), name)
    raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), first)


def more_than_wanted_by(path):
    """The first line below [Install] in a unit file or a drop-in that is not
    WantedBy= with names of targets only, or ""."""
    try:
        with open(path, "rb") as file:
            # systemd ends a line at each of these.
            lines = re.split(rb"[\n\r\0]", file.read())
    except (FileNotFoundError, NotADirectoryError):
        return ""
    install = False
    for line in lines:
        line = line.strip(b" \t")
        if not install:
            # systemd drops a byte order mark, and joins a line that ends in a
            # backslash with the next one, which can be empty.
            install = line.strip(b" \t\\\xef\xbb\xbf") == b"[Install]"
        elif re.fullmatch(rb"\[[\w .-]+\]", line):
            install = line == b"[Install]"
        elif line and line[:1] not in (b"#", b";"):
            setting, _, targets = line.partition(b"=")
            if setting.strip() != b"WantedBy" or not all(re.fullmatch(rb"[\w:.@%-]+\.target", target) for target in targets.split()):
                return os.fsdecode(line)
    return ""


def foreign_unit_file(unit, shown, searched, own_folder, own_file, or_remove_it, enables):
    says = dict(line.split("=", 1) for line in shown.split("\n") if "=" in line)
    # systemctl shows a list as words of a shell.
    names, dropins, searched = shlex.split(says.get("Names", "")), shlex.split(says.get("DropInPaths", "")), shlex.split(searched)
    if not names or not searched or "FragmentPath" not in says:
        return f"systemd does not say which files {unit} is made of"
    # This comes first, because the advice for anything else on the way to the
    # file would change the link, and systemctl disable needs it as it was.
    link = link_over_another_name(unit, searched) if enables else ""
    if link:
        return (
            f"{shell_word(link)} is a link that does not keep the name {unit} on the way to its file, so systemctl enable can enable another "
            f"unit instead, and can have done so before; read the file that it leads to, run systemctl disable {unit} while the link is "
            "there, then put the file itself in its place, and run this tool again"
        )
    kind = unit.rpartition(".")[2]
    names = unit_names(names, searched, kind)
    # systemd loads a file that is new there with its next reload.
    files = [says["FragmentPath"], *(f"{folder}/{name}" for folder in searched for name in names)]
    # A drop-in for a-.service is one for a-b.service too, and one in service.d
    # for every service; a-b@c.service also has those for a-@c.service.
    # Timers have the same.
    for name in list(names):
        start, sign, instance = name.partition("@")
        beginnings = [start[: at + 1] for at, letter in enumerate(start) if letter == "-"]
        names += [f"{beginning}.{kind}" for beginning in beginnings]
        names += [f"{beginning}@{instance}" for beginning in beginnings if sign]
    names.append(kind)
    folders = [own_folder, *map(os.path.dirname, dropins), *(f"{folder}/{name}.d" for folder in searched for name in names)]
    # Each entry in these is another unit, which systemd starts with this one.
    starts = [f"{folder}/{name}.{how}" for folder in searched for name in names for how in ("wants", "requires", "upholds")]
    for path in dict.fromkeys((*files, *map(os.path.dirname, folders), *starts)):
        found, link = foreign_on_the_way(path)
        if not found or path == own_file:
            continue
        why = f"{shell_word(found)} belongs to another account than root, or can be written by others, and systemd "
        if statmod.S_ISREG(os.lstat(found).st_mode):
            return (
                f"{why}runs what it says as root; read it, then replace it with a new file of root's that says only what you "
                "want, and run this tool again"
            )
        why += f"looks there for what {unit} runs"
        # Behind a link can be a folder that is not root's to take, such as a
        # home, but not when it is above or below one of systemd's own folders.
        if link and not any(os.path.commonpath((folder, found)) in (folder, found) for folder in searched):
            return (
                f"{why}, because the link {shell_word(link)} leads there; read what it leads to, then replace the link with a new "
                "file or folder of root's that has only what you want, and run this tool again"
            )
        return f"{why}; look for what root did not put there, then make it root's, so that only root can write it, and run this tool again"
    for folder in dict.fromkeys(folders):
        found = foreign_dropin(folder)
        if not found:
            continue
        why = f"{shell_word(found)} is a link, belongs to another account than root, or can be written by others, and systemd runs what "
        if found == folder:
            return f"{why}the files in it say as root; read them, then make it a folder of root's that only root can write, and run this tool again"
        return f"{why}it says as root; read it, then replace it with a new file of root's that says only what you want{or_remove_it}, and run this tool again"
    if enables:
        entries = [os.path.join(folder, name) for folder in folders if os.path.isdir(folder) for name in sorted(os.listdir(folder))]
        for path in dict.fromkeys((*files, *(entry for entry in entries if entry.endswith(".conf")))):
            line = "" if path == own_file else more_than_wanted_by(path)
            if line:
                return (
                    f"{shell_word(path)} says {shell_word(line)} below [Install], and this tool enables {unit} only when nothing but "
                    "WantedBy= with targets is there; take that line out, and run this tool again"
                )
    return ""


def unit_file_problem(unit, shown, searched, own_folder="", own_file="", or_remove_it="", enables=False):
    """What is wrong with the files that make up the unit, or "".

    systemd runs as root what the unit file and the drop-ins say, and looks for
    them in several folders. While these files and folders, and what is above
    them, are root's alone, nobody else can change them later in the run.

    shown is what systemctl show prints for Names, FragmentPath and DropInPaths
    of the unit, and searched for the UnitPath of systemd itself. own_folder is
    where the tool writes its drop-in, and own_file the unit file that it
    replaces with a new one and never puts back, so that this one may be
    anyone's and say anything, unless a link gives the unit a second name.

    enables says that the tool enables the unit. systemctl enable does what the
    unit's files say below [Install]. Alias= gives the unit another name there,
    for which systemd takes files too, and RequiredBy= makes another unit need
    it. A start with a target changes nothing in what the tool has looked at.
    When a link leads to the unit file over another name, systemctl enable can
    enable the unit of that name instead."""
    try:
        return foreign_unit_file(unit, shown, searched, own_folder, own_file, or_remove_it, enables)
    except OSError as exc:
        return f"cannot look at {shell_word(exc.filename)}: {exc.strerror}"
    except ValueError as exc:
        return f"cannot read what systemd says about {unit}: {exc}"
