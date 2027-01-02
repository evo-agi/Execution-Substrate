# Runs scripts/internal/vault_setup.py at a terminal of its own and answers its
# questions.
#
#   terminal.py MODULE LAYOUT STEPS OUTPUT ARGUMENT...
#
# LAYOUT and STEPS are JSON: the Layout's fields that differ, and a list of
# [text to wait for, reply]. $KEY in a reply is the unseal key that the
# terminal showed last. The reply HANG UP closes the terminal, as a lost
# connection does, and a reply that starts with "! " is a shell command to run
# instead; $TOOL in it is the tool's process. What the tool prints goes to the
# file OUTPUT, apart from the terminal. When OUTPUT is empty, it goes to the
# terminal, as it does in an operator's window. Prints what happened as JSON.
# When STEPS is null, the tool runs without a terminal, and its output is this
# program's.
import contextlib
import ctypes
import importlib.util
import json
import os
import pty
import re
import select
import signal
import subprocess
import sys
import termios
import time

MODULE, LAYOUT, STEPS, OUTPUT, *ARGUMENTS = sys.argv[1:]


def dumpable(new=None):
    """Whether this process's memory can be dumped or read by its user."""
    prctl = ctypes.CDLL(None).prctl
    if new is not None:
        prctl(4, *[ctypes.c_ulong(value) for value in (new, 0, 0, 0)])
    return prctl(3, *[ctypes.c_ulong(0)] * 4) != 0


def watch_memory(module):
    """Make a service's part of check fail when its memory is open to the
    service's user. A new process starts out open here, as it does after a
    change of the user where fs.suid_dumpable is 1."""
    fork, try_service = os.fork, module.try_service

    def open_fork():
        pid = fork()
        if pid == 0:
            dumpable(1)
        return pid

    def watched(*arguments):
        if dumpable():
            raise module.Failure("the service's user can read the memory of the tool")
        return try_service(*arguments)

    module.os.fork, module.try_service = open_fork, watched


def add_group_member(module):
    """GROUP_MEMBER=GROUP:USER adds a user to a group for the tool alone."""
    group, _, user = os.environ.get("GROUP_MEMBER", "").partition(":")
    getgrgid = module.grp.getgrgid

    def changed(gid):
        entry = getgrgid(gid)
        return entry if entry.gr_name != group else module.grp.struct_group((*entry[:3], [*entry.gr_mem, user]))

    module.grp.getgrgid = changed


def cut_off(module):
    """CUT_OFF="before FUNCTION" or "after FUNCTION" kills the tool, as a loss
    of power does, when this function of it is called or has returned. With a
    number behind it, that is the call with this number, with the end of a path
    the one that gets this path, and else the first."""
    when, name, *which = os.environ.get("CUT_OFF", " ").split(" ")
    if name:
        work, calls = getattr(module, name), []

        def counted(*arguments):
            calls.append(arguments)
            its_turn = (any(str(argument).endswith(which[0]) for argument in arguments) if which and not which[0].isdecimal()
                        else len(calls) == int(*which or [1]))
            if when == "before" and its_turn:
                os.kill(os.getpid(), signal.SIGKILL)
            answer = work(*arguments)
            if when == "after" and its_turn:
                os.kill(os.getpid(), signal.SIGKILL)
            return answer

        setattr(module, name, counted)


def pause(module):
    """PAUSE=FUNCTION prints "paused" and waits a second when this function of
    the tool is called, so that a step can come in there. FUNCTION can be one of
    a class of it, as in Vault.make_root_token."""
    *owners, name = os.environ.get("PAUSE", "").split(".")
    if name:
        for owner in owners:
            module = getattr(module, owner)
        work = getattr(module, name)

        def after_a_pause(*arguments):
            print("paused", flush=True)
            time.sleep(1)
            return work(*arguments)

        setattr(module, name, after_a_pause)


def stranger(module):
    """STRANGER=[FUNCTION, METHOD, PATH, BODY] sends this request to Vault when
    this function of the tool is called with it, as somebody else with all
    rights could at that moment."""
    name, *request = json.loads(os.environ.get("STRANGER", "[null]"))
    if name:
        work = getattr(module, name)

        def with_stranger(vault, *arguments):
            vault.call(*request)
            return work(vault, *arguments)

        setattr(module, name, with_stranger)


def vanishing(module):
    """VANISHING=FILE removes this file when the tool has its name from the
    folder and has not looked at it yet. Vault does that with files of its own."""
    path = os.environ.get("VANISHING")
    if path:
        walk = module.os.walk

        def with_vanishing(top):
            for folder, folders, files in walk(top):
                if path in [os.path.join(folder, name) for name in files]:
                    os.unlink(path)
                yield folder, folders, files

        module.os.walk = with_vanishing


def tool():
    spec = importlib.util.spec_from_file_location("vault_setup", MODULE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    watch_memory(module)
    add_group_member(module)
    cut_off(module)
    pause(module)
    stranger(module)
    vanishing(module)
    return module.main(ARGUMENTS, module.Layout(**json.loads(LAYOUT)))


def child():
    if OUTPUT:
        fd = os.open(OUTPUT, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.dup2(fd, 1)
        os.dup2(fd, 2)
    code = 99
    try:
        code = tool()
        if dumpable():
            print("the memory of the tool can be dumped")
            code = 98
    except SystemExit as exc:
        code = exc.code
    finally:
        with contextlib.suppress(termios.error, OSError):  # the terminal is gone
            if not termios.tcgetattr(0)[3] & termios.ECHO:
                print("the terminal no longer shows what is typed")
                code = 97
            elif select.select([0], [], [], 0)[0]:
                print("the next program at the terminal gets what was typed for the tool")
                code = 96
            sys.stdout.flush()
            sys.stderr.flush()
        os._exit(code)


class Session:
    def __init__(self, terminal):
        self.terminal, self.seen, self.place, self.key = terminal, b"", 0, ""
        self.deadline = time.monotonic() + 100

    def read_more(self):
        if self.terminal is None:
            return False
        if time.monotonic() > self.deadline:
            raise TimeoutError("the tool did not end")
        if not select.select([self.terminal], [], [], 0.1)[0]:
            return True
        try:
            chunk = os.read(self.terminal, 4096)
        except OSError:
            chunk = b""
        self.seen += chunk
        return bool(chunk)

    def answer(self, question, reply):
        while question.encode() not in self.seen[self.place:]:
            if not self.read_more():
                raise EOFError(f"the tool ended before it asked: {question}")
        self.place = self.seen.index(question.encode(), self.place) + len(question)
        shown = re.findall(rb"\n    ([A-Za-z0-9+/]{43}=)\r?\n", self.seen[:self.place])
        self.key = shown[-1].decode() if shown else ""
        if reply == "HANG UP":
            os.close(self.terminal)
            self.terminal = None
            return
        if reply.startswith("! "):
            subprocess.run(reply[2:], shell=True, check=True, stdout=subprocess.DEVNULL, env={**os.environ, "TOOL": str(pid)})
            return
        # The tool turns the echo off before it asks, so an answer that comes
        # at once is as hidden as one that takes a while.
        os.write(self.terminal, reply.replace("$KEY", self.key).encode())


sys.dont_write_bytecode = True
if json.loads(STEPS) is None:
    sys.exit(tool())
pid, master = pty.fork()
if pid == 0:
    child()
session, problem = Session(master), ""
try:
    for step in json.loads(STEPS):
        session.answer(*step)
    while session.read_more():
        pass
except (EOFError, TimeoutError) as exc:
    problem = str(exc)
    os.kill(pid, signal.SIGKILL)
code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
json.dump({"code": code, "key": session.key, "terminal": session.seen.decode("latin-1"), "problem": problem}, sys.stdout)
