# The one definition of unit_file_problem.
#
# The hardening helpers and the Vault service-user migration are staged to the
# host on their own, so each carries a copy of the functions below instead of
# loading this file. TestRemoteAlphaServiceUnitFileCopiesMatch keeps every copy
# identical to this one; change it here and then in the copies.
import errno
import os
import shlex
import stat as statmod


def shell_word(path):
    # Nothing in a file's name reaches the terminal as it is.
    if path.isprintable():
        return shlex.quote(path)
    return "$'" + "".join(chr(byte) if 32 <= byte < 127 and byte not in b"\\'" else f"\\x{byte:02x}" for byte in os.fsencode(path)) + "'"


def foreign_on_the_way(path):
    """The first folder, link or file from / to path that another account than
    root can change, or "". Nothing at path is right too."""
    names = [name for name in path.split("/") if name]
    at, sticky, links = "/", "", 0
    while True:
        try:
            info = os.lstat(at)
        except (FileNotFoundError, NotADirectoryError):
            return sticky
        kind = statmod.S_IFMT(info.st_mode)
        # A link has no mode of its own, and /dev/null stands for no file.
        writable = info.st_mode & 0o022 and kind not in (statmod.S_IFLNK, statmod.S_IFCHR)
        # What root has in a sticky folder is safe there, a new name is not.
        sticky = at if writable and info.st_mode & statmod.S_ISVTX and names else ""
        # Root in production; the test user in tests.
        if info.st_uid not in (0, os.geteuid()) or writable and not sticky:
            return at
        if kind == statmod.S_IFLNK:
            links += 1
            if links > 40:
                raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)
            target = os.readlink(at)
            names = [name for name in target.split("/") if name] + names
            at = "/" if target.startswith("/") else os.path.dirname(at)
            continue
        if not names:
            return ""
        # No link is left in at, so a ".." leads to the folder above it.
        at = os.path.normpath(os.path.join(at, names.pop(0)))


def foreign_dropin(folder):
    """The folder of drop-ins, or the first entry in it, that is a link or that
    another account than root can change, or ""."""
    def foreign(path):
        info = os.lstat(path)
        return statmod.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022

    try:
        if foreign(folder):
            return folder
        entries = sorted(os.listdir(folder))
    except (FileNotFoundError, NotADirectoryError):
        return ""
    return next((path for path in (os.path.join(folder, name) for name in entries) if foreign(path)), "")


def foreign_unit_file(unit, shown, searched, own_folder, or_remove_it):
    says = dict(line.split("=", 1) for line in shown.split("\n") if "=" in line)
    # systemctl shows a list as words of a shell.
    names, dropins, searched = shlex.split(says.get("Names", "")), shlex.split(says.get("DropInPaths", "")), shlex.split(searched)
    if not names or not searched or "FragmentPath" not in says:
        return f"systemd does not say which files {unit} is made of"
    # A drop-in for a-.service is one for a-b.service too, and one in service.d
    # for every service.
    names += [name[: at + 1] + ".service" for name in names for at, sign in enumerate(name) if sign == "-"] + ["service"]
    folders = [own_folder, *map(os.path.dirname, dropins), *(f"{folder}/{name}.d" for folder in searched for name in names)]
    for path in (says["FragmentPath"], *map(os.path.dirname, folders)):
        found = foreign_on_the_way(path)
        if not found:
            continue
        why = f"{shell_word(found)} belongs to another account than root, or can be written by others, and systemd "
        if statmod.S_ISREG(os.lstat(found).st_mode):
            return (
                f"{why}runs what it says as root; read it, then replace it with a new file of root's that says only what you "
                "want, and run this tool again"
            )
        return (
            f"{why}looks there for what {unit} runs; look for what root did not put there, then make it root's, so that "
            "only root can write it, and run this tool again"
        )
    for folder in dict.fromkeys(folders):
        found = foreign_dropin(folder)
        if not found:
            continue
        why = f"{shell_word(found)} is a link, belongs to another account than root, or can be written by others, and systemd runs what "
        if found == folder:
            return f"{why}the files in it say as root; read them, then make it a folder of root's that only root can write, and run this tool again"
        return f"{why}it says as root; read it, then replace it with a new file of root's that says only what you want{or_remove_it}, and run this tool again"
    return ""


def unit_file_problem(unit, shown, searched, own_folder, or_remove_it=""):
    """What is wrong with the files that make up the unit, or "".

    systemd runs as root what the unit file and the drop-ins say, and looks for
    them in several folders. While these files and folders, and what is above
    them, are root's alone, nobody else can change them later in the run.

    shown is what systemctl show prints for Names, FragmentPath and DropInPaths
    of the unit, and searched for the UnitPath of systemd itself. own_folder is
    where the tool writes its drop-in."""
    try:
        return foreign_unit_file(unit, shown, searched, own_folder, or_remove_it)
    except OSError as exc:
        return f"cannot look at {shell_word(exc.filename)}: {exc.strerror}"
    except ValueError as exc:
        return f"cannot read what systemd says about {unit}: {exc}"
