#!/usr/bin/env -S python3 -I
"""Set up, open and check the Vault that keeps the services' secrets.

usage: vault_setup.py init|configure|check [--account SERVICE=USER]...
       vault_setup.py unseal
       vault_setup.py configure --new-signing-key ags|egs... [--account ...]...
       vault_setup.py init|configure --addon NAME... [--account ...]...
       vault_setup.py configure --remove-addon NAME... [--account ...]...
       vault_setup.py put-secret|delete-secret SERVICE/SECRET

What Vault has to provide is said in .docs/system_overview/secret_store.md.
This tool is the one place that makes it so on a host. It runs as root and
talks to Vault only at 127.0.0.1, over TLS, trusting only the CA it made.

  init       Make a new, empty Vault with one unseal key, then do what
             configure does. The unseal key is shown once, at the terminal
             only, and has to be typed back before anything goes on. A Vault
             that ran before is stopped. Its data and its configuration stay
             where they are.
  configure  Bring the running Vault to what this tool says: the audit log,
             the engines, one signing key per signing service, and one role,
             one policy and one login certificate per service. Asks for the
             unseal key, makes a root token from it, and revokes that token at
             the end. Safe to repeat: it keeps keys and certificates. With
             --new-signing-key it also makes the service's next signing key.
  unseal     Open Vault after a restart. Asks for the unseal key.
  check      Say whether Vault runs as this tool set it up, and whether each
             service can do its work in it and is refused what is not its
             work. It tries a list of such things, as that service's account.
             Only configure, which has a root token, compares all rights.
             Asks for nothing and changes nothing.
  put-secret, delete-secret
             Store or delete a secret of ES or of an add-on. Asks for the
             secret and for the unseal key, makes a root token from the key,
             and revokes that token and every other one at the end.

An add-on is an optional service. --addon gives it the rights of a service
that reads its own secrets, and every later run knows it by its files.
--remove-addon takes its rights, its secrets and its files away again.

Nothing secret is printed, logged, written to a file or put on a command line,
except the private keys of the login certificates and of Vault's own
certificate, which are files by nature.

Exit status: 0 on success, 1 when something failed or is not as it should be,
2 on usage.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import ctypes
import dataclasses
import datetime
import fcntl
import functools
import grp
import hashlib
import http.client
import json
import os
import pwd
import re
import select
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import termios
import time
import urllib.parse


@dataclasses.dataclass(frozen=True)
class Service:
    name: str  # its role, its policy and its folder in Vault
    signs: bool  # it signs with keys of its own
    reads: bool  # it reads the secrets in its folder


SERVICES = (
    Service("ags", signs=True, reads=False),
    Service("egs", signs=True, reads=False),
    Service("es", signs=False, reads=True),
)
# The contract's rule for a role and for the name of a secret.
STORE_NAME = re.compile(r"(?=.{1,63}\Z)[a-z][a-z0-9]*(?:-[a-z0-9]+)*", re.ASCII)
SECRET = re.compile(r"[!-~](?:[ -~]{0,2046}[!-~])?", re.ASCII)  # a terminal cuts a line off at 4095
# check tries these two because nobody has them.
NO_SERVICE, NO_SECRET = "no-such-service", "no-such-secret"
ROLE_TOKEN_SECONDS = 60


@dataclasses.dataclass(frozen=True)
class Layout:
    """Everything the tool touches on a host. Tests use other places."""

    unit: str = "vault.service"
    # Read after the package's unit and after the drop-in of
    # scripts/remote_alpha_migrate_vault_service_user.sh (10-account.conf).
    dropin: str = "/etc/systemd/system/vault.service.d/50-execution-substrate.conf"
    # Vault's own folder: its configuration, certificate and key. Not
    # /etc/vault.d, which HashiCorp's package gives to Vault's account.
    server_dir: str = "/etc/execution-substrate/vault-server"
    # What the services get: Vault's CA, their login certificates and keys,
    # and for each one the settings for its configuration.
    services_dir: str = "/etc/execution-substrate/secret-store"
    # Whose secrets the Vault keeps. main adds the add-ons.
    services: tuple[Service, ...] = SERVICES
    data_parent: str = "/var/lib/execution-substrate-vault"
    # A folder in memory for the short life of the CA keys.
    scratch_parent: str = "/run"
    lock: str = "/run/execution-substrate-vault-setup.lock"
    port: int = 8200
    cluster_port: int = 8201
    certificate_days: int = 3650
    # From this many days before its end, check calls a certificate a problem
    # and configure replaces it.
    renew_days: int = 90
    systemctl: str = "/usr/bin/systemctl"
    journalctl: str = "/usr/bin/journalctl"
    openssl: str = "/usr/bin/openssl"
    cgroups: str = "/sys/fs/cgroup"
    # The user that runs the tool and owns what it writes.
    uid: int = 0
    wait_seconds: int = 60
    longest_answer: int = 64 << 20  # room for the names of two million tokens

    @property
    def config(self) -> str:
        return f"{self.server_dir}/vault.hcl"

    @property
    def address(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    @property
    def server_ca(self) -> str:
        return f"{self.services_dir}/vault-ca.pem"


SERVER_NAME = "127.0.0.1"
AUDIT_DEVICE = "stdout"
PROBE_TEXT = b"execution-substrate: this signature only shows that the setup of Vault works"
UNSEAL_KEY = re.compile(r"[A-Za-z0-9+/]{43}=", re.ASCII)
DATA_FOLDER = re.compile(r'^  path    = "([^"\n]+)"$', re.MULTILINE)
CONFIRMATION = "new vault"


class Failure(Exception):
    """One line for the operator: what is wrong, and the next step if there is one."""


class WrongKey(Failure):
    """Vault does not accept the unseal key."""


class Stopped(BaseException):
    """A signal asked the tool to stop."""


NOTED = (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP)
SIGNALS: list[str] = []


def note_signals() -> None:
    """Only note a signal, and go on. So no signal can come between a step and
    what has to follow it, such as going back or revoking a root token."""
    for each in NOTED:
        signal.signal(each, lambda number, _frame: SIGNALS.append(signal.Signals(number).name))
    # Ctrl-Z would leave everything half done, for as long as nobody goes on.
    signal.signal(signal.SIGTSTP, signal.SIG_IGN)


def stop_if_asked() -> None:
    """End the run if a signal came. This is called where the tool waits, and
    never from a cleanup."""
    if SIGNALS:
        raise Stopped(SIGNALS[0])


def keep_memory_private() -> None:
    """The unseal key passes through this process. No crash may write its
    memory to a file, and no other process of its user may look into it."""
    pr_set_dumpable = 4
    try:
        failed = ctypes.CDLL(None).prctl(pr_set_dumpable, *[ctypes.c_ulong(0)] * 4)
    except AttributeError:
        failed = True
    if failed:
        raise Failure("this system cannot keep the unseal key out of a memory dump")


def say(text: str, file=None) -> None:
    """Print a line, and never fail. The terminal can be gone, and what has to
    be done after that must still be done."""
    file = file or sys.stdout
    try:
        # Some of the text comes from other programs. It must not reach the
        # terminal as a control sequence or start a line of its own.
        print("".join(ch if " " <= ch <= "~" else "?" for ch in text), file=file, flush=True)
    except OSError:
        nowhere = os.open(os.devnull, os.O_WRONLY)
        os.dup2(nowhere, file.fileno())
        os.close(nowhere)


# --- commands and files -----------------------------------------------------


def run(argv: list[str], stdin: bytes | None = None, check: bool = True) -> subprocess.CompletedProcess:
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    # In a session of its own, Ctrl-C and a closed terminal do not reach the
    # program. Until it has that session, it is safe because it inherits that
    # these signals wait.
    before = signal.pthread_sigmask(signal.SIG_BLOCK, NOTED)
    try:
        done = subprocess.run(argv, input=stdin, stdin=subprocess.DEVNULL if stdin is None else None,
                              capture_output=True, env=env, timeout=120, check=False, start_new_session=True)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Failure(f"{argv[0]} {argv[1]} could not run or did not end: {type(exc).__name__}") from None
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, before)
    if check and done.returncode != 0:
        lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise Failure(f"{os.path.basename(argv[0])} {argv[1]} failed: {lines[-1][:300] if lines else 'no message'}")
    return done


def require_trusted_folder(L: Layout, path: str) -> None:
    """Nobody but root may be able to change path or a folder above it."""
    parts = [part for part in path.split("/") if part]
    for count in range(len(parts) + 1):
        folder = "/" + "/".join(parts[:count])
        info = os.lstat(folder)
        shared = info.st_mode & 0o022 and not (count < len(parts) and info.st_mode & stat.S_ISVTX)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, L.uid) or shared:
            raise Failure(f"{folder} must be a folder that belongs to root and that only root can change")


def follow(L: Layout, path: str) -> str:
    """Where path leads. Nobody but root may be able to turn a link on the way.
    It never ends when the links go round in a circle: os.stat tells before."""
    place, steps = "/", path.split("/")
    while steps:
        step = steps.pop(0)
        following = os.path.normpath(os.path.join(place, step))
        link = os.path.islink(following)
        if link or step == "..":  # what is left here plays no part below
            require_trusted_folder(L, place)
        if link:
            target = os.readlink(following)
            steps = target.split("/") + steps
            following = "/" if target.startswith("/") else place
        place = following
    return place


def require_trusted_file(L: Layout, path: str) -> None:
    """Nobody but root may be able to change the file path, put another in its
    place, or turn a link on the way to it."""
    os.stat(path)
    place = follow(L, path)
    require_trusted_folder(L, os.path.dirname(place))
    info = os.lstat(place)
    if info.st_uid not in (0, L.uid) or info.st_mode & 0o022:
        raise Failure(f"{place} must be a file that belongs to root and that only root can change")


def require_trusted_place(L: Layout, path: str) -> None:
    """Nobody but root may be able to put a file into the folder path, or to
    make that folder when it is not there."""
    with contextlib.suppress(FileNotFoundError):
        os.stat(path)
    place = follow(L, path)
    while not os.path.lexists(place):
        place = os.path.dirname(place)
    require_trusted_folder(L, place)


def require_trusted_code(L: Layout) -> None:
    """Whoever can change this code can take the unseal key at its next run.
    This finds no change that was made already. It refuses the places where
    one can be made, such as a checkout in someone's home folder."""
    own = os.path.abspath(__file__)
    try:
        for path in (own, os.path.join(os.path.dirname(os.path.dirname(own)), "vault_setup.sh")):
            require_trusted_file(L, path)
    except Failure as exc:
        raise Failure(f"run this from a copy that only root can change. {exc}") from None


def make_folder(L: Layout, path: str) -> None:
    os.makedirs(path, 0o755, exist_ok=True)
    require_trusted_folder(L, path)


def read_file(path: str) -> bytes | None:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Failure(f"{path} cannot be read: {exc.strerror}") from None


# The attribute that holds a file's access control list. Such a list can give
# more users rights than the file's mode shows.
ACCESS_LIST = "system.posix_acl_access"


def rights_problem(L: Layout, path: str, mode: int, gid: int, uid: int | None = None) -> str:
    uid = L.uid if uid is None else uid
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return f"{path} is missing"
    if (info.st_uid, info.st_gid) != (uid, gid):
        return f"{path} belongs to {info.st_uid}:{info.st_gid}, not to {uid}:{gid}"
    if stat.S_IMODE(info.st_mode) != mode:
        return f"{path} has the mode {stat.S_IMODE(info.st_mode):o}, not {mode:o}"
    if ACCESS_LIST in os.listxattr(path):
        return f"{path} has an access control list, which gives more users rights to it"
    return ""


def public_files_problem(L: Layout, *paths: str) -> str:
    """The first of paths that somebody besides root can change, or that not
    everyone can read, and what is wrong with it. Or ''."""
    return next(filter(None, (rights_problem(L, path, 0o644, os.getegid()) for path in paths)), "")


def set_rights(fd: int, mode: int, gid: int, uid: int) -> None:
    os.fchown(fd, uid, gid)
    if ACCESS_LIST in os.listxattr(fd):  # a folder can give one to all that is made in it
        os.removexattr(fd, ACCESS_LIST)
    os.fchmod(fd, mode)


def write_file(L: Layout, path: str, data: bytes, mode: int, gid: int | None = None) -> bool:
    """Make path hold data, with this mode and group. Returns whether that
    changed anything. The file never has other rights than these, and a reader
    sees the old content or the new."""
    gid = os.getegid() if gid is None else gid
    if read_file(path) == data and not rights_problem(L, path, mode, gid):
        return False
    folder, name = os.path.split(path)
    fd, temporary = tempfile.mkstemp(prefix=f".{name}.", dir=folder)
    try:
        with open(fd, "wb") as handle:
            set_rights(fd, mode, gid, L.uid)
            handle.write(data)
            handle.flush()
            os.fsync(fd)
        os.rename(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise
    sync_folder(folder)
    return True


def remove_file(path: str) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
        sync_folder(os.path.dirname(path))


def sync_folder(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def only_one_run(L: Layout):
    fd = os.open(L.lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure("another run of this script is under way: wait until it has ended") from None
        yield
    finally:
        os.close(fd)


# --- the terminal -----------------------------------------------------------


class Terminal:
    """The operator's terminal, opened by name. The unseal key goes to it and
    comes from it, so it reaches neither a pipe nor a log of the output."""

    def __init__(self) -> None:
        try:
            self.fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
        except OSError:
            raise Failure("this needs a terminal: run it by hand, with ssh -t if the host is remote") from None

    @staticmethod
    @contextlib.contextmanager
    def needed():
        """Whatever fails here fails because the terminal is gone."""
        try:
            yield
        except (OSError, termios.error):
            raise Failure("the terminal was closed") from None

    def write(self, text: str) -> None:
        with self.needed():
            os.write(self.fd, text.encode("ascii"))

    def ask(self, question: str) -> str:
        self.write(question)
        line = b""
        while not line.endswith(b"\n"):
            stop_if_asked()
            with self.needed():
                if not select.select([self.fd], [], [], 0.2)[0]:
                    continue
                chunk = os.read(self.fd, 1024)
            if not chunk:
                raise Failure("the terminal was closed")
            line += chunk
        return line.decode("utf-8", "replace").rstrip("\r\n")

    @contextlib.contextmanager
    def hidden(self):
        """Show nothing of what is typed or pasted in here. What came before is
        thrown away, and so is what nobody has read at the end."""
        with self.needed():
            before = termios.tcgetattr(self.fd)
            settings = termios.tcgetattr(self.fd)
            settings[3] &= ~termios.ECHO
            termios.tcsetattr(self.fd, termios.TCSAFLUSH, settings)
        try:
            yield settings
        finally:
            with contextlib.suppress(Failure), self.needed():
                termios.tcsetattr(self.fd, termios.TCSAFLUSH, before)

    def ask_hidden(self, question: str) -> str:
        """The line that was typed or pasted, and none when it was several."""
        with self.hidden() as settings:
            try:
                line = self.ask(question)
                with self.needed():
                    # A terminal that hands over whole lines hides an unfinished one.
                    settings[3] &= ~termios.ICANON
                    termios.tcsetattr(self.fd, termios.TCSANOW, settings)
                    return "" if select.select([self.fd], [], [], 0.2)[0] else line
            finally:
                with contextlib.suppress(Failure):
                    self.write("\n")

    def ask_unseal_key(self) -> str:
        while True:
            key = self.ask_hidden("Unseal key (not shown while you type or paste): ").strip()
            if UNSEAL_KEY.fullmatch(key):
                return key
            self.write("That does not look like an unseal key: it has 44 characters and ends with =\n")

    def ask_secret(self, name: str) -> str:
        while True:
            value = self.ask_hidden(f"Secret {name} (not shown while you type or paste): ")
            if SECRET.fullmatch(value):
                return value
            self.write("A secret is one line of 1 to 2048 ASCII letters, digits, signs and spaces, with no space at either end\n")

    def hand_over(self, key: str) -> None:
        """Show the new unseal key until the operator has shown that it is kept."""
        while True:
            # The alternate screen: what is on it leaves no trace in the
            # window's history once it is left.
            self.write("\x1b[?1049h\x1b[2J\x1b[H")
            try:
                self.ask("This is the unseal key of the new Vault:\n\n"
                         f"    {key}\n\n"
                         "Save it in your password manager now. Nobody can show it again later,\n"
                         "and without it everything in this Vault is lost.\n\n"
                         "Press Enter when it is saved. ")
            finally:
                with contextlib.suppress(Failure):
                    self.write("\x1b[2J\x1b[H\x1b[?1049l")
            if self.ask_hidden("Now copy it from the password manager and paste it here (not shown): ").strip() == key:
                return
            self.write("That is not the key. It is shown once more.\n")
            time.sleep(2)


# --- Vault ------------------------------------------------------------------


class Vault:
    def __init__(self, L: Layout) -> None:
        self.L = L
        self.token = ""

    def request(self, method: str, path: str, body: dict | None = None, token: str = "",
                login: tuple[str, str] | None = None) -> tuple[int, dict]:
        """One request. login is the certificate file and key file to show."""
        try:
            context = ssl.create_default_context(cafile=self.L.server_ca)
            if login is not None:
                context.load_cert_chain(*login)
        except (OSError, ssl.SSLError) as exc:
            raise Failure(f"the certificate files for Vault cannot be used: {getattr(exc, 'strerror', None) or exc}") from None
        connection = http.client.HTTPSConnection("127.0.0.1", self.L.port, timeout=30, context=context)
        try:
            headers = {"X-Vault-Request": "true"}
            if token or self.token:
                headers["X-Vault-Token"] = token or self.token
            connection.request(method, f"/v1/{path}", None if body is None else json.dumps(body), headers)
            response = connection.getresponse()
            data = response.read(self.L.longest_answer + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise Failure(f"Vault does not answer at {self.L.address}: {getattr(exc, 'strerror', None) or type(exc).__name__}. "
                          f"See: journalctl -u {self.L.unit}") from None
        finally:
            connection.close()
        try:
            # A question gets an answer, and other requests can end without one.
            document = json.loads(data) if data or method == "GET" else {}
        except ValueError:
            document = None
        if isinstance(document, dict):
            return response.status, document
        if response.status // 100 == 2:
            # Never "there is nothing": somebody can have made a list too long.
            raise Failure(f"Vault's answer to {method} {path.partition('?')[0]} cannot be read or is too long: see the runbook")
        return response.status, {}

    def call(self, method: str, path: str, body: dict | None = None, missing_ok: bool = False) -> dict:
        status, document = self.request(method, path, body)
        if status == 404 and missing_ok:
            return {}
        if status // 100 != 2:
            raise Failure(f"Vault refused {method} {path} with HTTP {status}: {'; '.join(map(str, document.get('errors') or []))[:300]}")
        return document

    def names(self, path: str) -> list[str]:
        """The names below path. Vault answers 404 when there are none."""
        document = self.call("GET", f"{path}?list=true", missing_ok=True)
        return document["data"]["keys"] if document else []

    def wait_for(self, path: str, wanted: int, what: str) -> None:
        deadline = time.monotonic() + self.L.wait_seconds
        while True:
            stop_if_asked()
            try:
                status = self.request("GET", path)[0]
                problem = f"HTTP {status}"
            except Failure as exc:
                status, problem = 0, str(exc)
            if status == wanted:
                return
            if time.monotonic() > deadline:
                raise Failure(f"{what} after {self.L.wait_seconds} seconds: {problem}")
            time.sleep(0.2)

    def answers(self) -> bool:
        try:
            return self.request("GET", "sys/seal-status")[0] == 200
        except Failure:
            return False

    def is_the_units_own(self) -> bool:
        """Whether the program at Vault's address is the unit's, started as the
        unit says now. Whoever has ever had Vault's private key could answer
        there instead, while the unit does not run or has another address."""
        unit = read_unit(self.L)
        return not start_difference(self.L, unit) and listens(self.L, unit.pid)

    def send_unseal_key(self, path: str, body: dict) -> tuple[int, dict]:
        """The only way in which the unseal key leaves this tool."""
        if not self.is_the_units_own():
            raise Failure(f"{self.L.unit} no longer runs at {self.L.address} as this script starts it, so somebody else could get the unseal key. "
                          "It was not sent: run this again")
        status, document = self.request("PUT", path, body)
        if status == 400 and "invalid key" in str(document.get("errors")):
            raise WrongKey("Vault does not accept this unseal key")
        return status, document

    def unseal(self, key: str) -> None:
        if self.call("GET", "sys/seal-status")["sealed"]:
            status, document = self.send_unseal_key("sys/unseal", {"key": key})
            if status != 200 or document.get("sealed") is not False:
                raise Failure(f"Vault stayed sealed after the unseal key (HTTP {status})")
        self.wait_for("sys/health", 200, "Vault is unsealed but not ready")

    def make_root_token(self, key: str) -> str:
        """Vault makes a root token for whoever has the unseal key. It hands
        the token out combined with a one-time code that only this caller got."""
        # Every user of the host can cancel this, without a login.
        disturbed = Failure("another program on this host disturbed Vault while it made a root token. "
                            "This says nothing about the unseal key: run this again")
        if self.request("DELETE", "sys/generate-root/attempt")[0] == 403:
            raise Failure("Vault makes no root token, because it was started with another configuration. "
                          f"Stop it with systemctl stop {self.L.unit}, then run this script's action configure")
        status, attempt = self.request("PUT", "sys/generate-root/attempt", {})
        if status == 400:
            raise disturbed
        if status != 200:
            raise Failure(f"Vault makes no root token (HTTP {status})")
        status, answer = self.send_unseal_key("sys/generate-root/update", {"key": key, "nonce": attempt["nonce"]})
        if status == 400:
            raise disturbed
        if status != 200 or not answer.get("complete"):
            raise Failure(f"Vault made no root token from the unseal key (HTTP {status})")
        encoded = answer["encoded_token"]
        try:
            mixed = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
        except binascii.Error:
            raise Failure("Vault answered with a root token that does not decode") from None
        return bytes(a ^ b for a, b in zip(mixed, attempt["otp"].encode("ascii"), strict=True)).decode("ascii")


@contextlib.contextmanager
def root_access(vault: Vault, token: str):
    """Use a root token and revoke it, whatever happens in between."""
    vault.token = token
    first = None
    try:
        yield
    except BaseException as exc:
        first = exc
        raise
    finally:
        try:
            status = vault.request("POST", "auth/token/revoke-self")[0]
        except Failure as exc:
            status = 0
            say(str(exc))
        if status != 204:
            if first is not None:
                say(f"what ended the run: {first}")
            raise Failure("the root token of this run could not be revoked: run this script's action configure, which revokes every old token")


# --- certificates -----------------------------------------------------------


def certificate_problem(L: Layout, files: tuple[str, str, str], san: str) -> str:
    """What is wrong with a certificate made by make_certificate, or ''.
    files are those of its CA, the certificate and its private key."""
    ca, certificate, key = files
    for path in files:
        if read_file(path) is None:
            return f"{path} is missing"
    if run([L.openssl, "verify", "-CAfile", ca, "-no-CApath", "-no-CAstore", certificate], check=False).returncode != 0:
        return f"{certificate} is not valid under {ca}"
    if run([L.openssl, "x509", "-noout", "-in", certificate, "-checkend", str(L.renew_days * 86400)], check=False).returncode != 0:
        return f"{certificate} ends in less than {L.renew_days} days"
    names = run([L.openssl, "x509", "-noout", "-in", certificate, "-ext", "subjectAltName"]).stdout.decode("ascii", "replace")
    if [line.strip() for line in names.splitlines()[1:]] != [san.replace("IP:", "IP Address:")]:
        return f"{certificate} does not name {san}"
    of_key = run([L.openssl, "pkey", "-in", key, "-pubout"], check=False).stdout
    if of_key != run([L.openssl, "x509", "-noout", "-in", certificate, "-pubkey"]).stdout:
        return f"{key} is not the key of {certificate}"
    return ""


def make_certificate(L: Layout, name: str, usage: str, san: str) -> tuple[bytes, bytes, bytes]:
    """Make a CA, one certificate from it and that certificate's private key,
    all as PEM. The CA's key is gone when this returns, so no other
    certificate can ever come from this CA."""
    config = ("[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nO = Execution Substrate\n"
              f"CN = {name}\n"
              "[ca]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign\n"
              "subjectKeyIdentifier = hash\n"
              "[leaf]\nbasicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\n"
              f"extendedKeyUsage = {usage}\nsubjectAltName = {san}\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n")
    new_key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    with tempfile.TemporaryDirectory(prefix="execution-substrate-vault-", dir=L.scratch_parent) as scratch:
        def path(file: str) -> str:
            return os.path.join(scratch, file)

        with open(path("openssl.cnf"), "w", encoding="ascii") as handle:
            handle.write(config)
        # The CA lasts longer than its certificate, which is made after it.
        run([L.openssl, "req", "-x509", *new_key, "-keyout", path("ca-key.pem"), "-out", path("ca.pem"), "-sha256",
             "-days", str(L.certificate_days + 1), "-config", path("openssl.cnf"), "-extensions", "ca"])
        run([L.openssl, "req", "-new", *new_key, "-keyout", path("key.pem"), "-out", path("request.pem"), "-sha256",
             "-config", path("openssl.cnf")])
        run([L.openssl, "x509", "-req", "-in", path("request.pem"), "-CA", path("ca.pem"), "-CAkey", path("ca-key.pem"),
             "-CAcreateserial", "-days", str(L.certificate_days), "-sha256", "-extfile", path("openssl.cnf"),
             "-extensions", "leaf", "-out", path("certificate.pem")])
        made = tuple(read_file(path(file)) or b"" for file in ("ca.pem", "certificate.pem", "key.pem"))
    return made


def login_files(L: Layout, service: Service) -> tuple[str, str, str]:
    base = f"{L.services_dir}/{service.name}"
    return f"{base}-ca.pem", f"{base}.pem", f"{base}-key.pem"


def login_san(service: Service) -> str:
    return f"URI:spiffe://execution.internal/secret-store-login/{service.name}"


def server_files(L: Layout) -> tuple[str, str, str]:
    return L.server_ca, f"{L.server_dir}/server.pem", f"{L.server_dir}/server-key.pem"


PRIVATE_KEY_MODE = 0o640


@functools.cache
def advise_restart(service: Service) -> None:
    """Said at once, because a run that ends early has changed the files too,
    and only once in a run."""
    say(f"restart {service.name} if it runs: it reads its settings, its login certificate and Vault's CA only when it starts"
        + (". When it signs with a key of an earlier Vault, run `scripts/remote_alpha_rotate_signing_keys.sh apply --new-store` "
           "instead" if service.signs else ""))


def ensure_certificate(L: Layout, files: tuple[str, str, str], name: str, usage: str, san: str, gid: int) -> bool:
    """Make sure a certificate, its key and its CA are there and good, and
    that only root and the group gid can read the key. Returns whether the
    certificate is a new one."""
    # With other rights than these, somebody may have read the key.
    problem = certificate_problem(L, files, san) or rights_problem(L, files[2], PRIVATE_KEY_MODE, gid)
    if problem:
        ca, certificate, key = make_certificate(L, name, usage, san)
        say(f"new certificate for {name}: {problem}")
    else:
        ca, certificate, key = (read_file(path) or b"" for path in files)
    write_file(L, files[2], key, PRIVATE_KEY_MODE, gid)
    write_file(L, files[1], certificate, 0o644)
    write_file(L, files[0], ca, 0o644)
    return bool(problem)


# --- the host ---------------------------------------------------------------


# What the drop-in sets besides the command, as systemctl show prints it.
UNIT_SETTINGS = {"LimitCORE": "0", "MemorySwapMax": "0", "LogRateLimitIntervalUSec": "1s", "LogRateLimitBurst": "1000000"}


@dataclasses.dataclass(frozen=True)
class Unit:
    active: bool
    enabled: bool
    pid: int  # Vault's process, or 0
    account: pwd.struct_passwd
    binary: str
    command: str  # the whole command, the program included
    names: tuple[str, ...]  # its own, and those of links to it
    searched: tuple[str, ...]  # the folders in which systemd looks for units; the first file with a name counts
    read: float  # when systemd last read its files, in seconds since 1970
    file: str  # the unit file
    dropins: tuple[str, ...]  # the files besides the unit file that change the unit
    reload_due: bool  # whether one of its files was changed since systemd read them
    started: float  # when Vault's process started, in seconds since 1970
    other_settings: tuple[str, ...]  # those of UNIT_SETTINGS that have another value


def seconds_since_1970(text: str) -> float:
    """The time in text, as systemctl prints it. 0 when there is none."""
    try:
        return datetime.datetime.strptime(text, "%a %Y-%m-%d %H:%M:%S.%f UTC").replace(tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:
        return 0


def find_account(name: str) -> pwd.struct_passwd:
    try:
        return pwd.getpwnam(name)
    except KeyError:
        raise Failure(f"the user {name} does not exist on this host") from None


def systemd_says(L: Layout, names: tuple[str, ...], *unit: str) -> dict[str, str]:
    """The settings names of a unit, or of systemd itself."""
    shown = run([L.systemctl, "show", *unit, "--no-pager", "--timestamp=us+utc", "--property=" + ",".join(names)])
    return dict(line.split("=", 1) for line in shown.stdout.decode("utf-8", "replace").splitlines() if "=" in line)


def read_unit(L: Layout) -> Unit:
    systemd = systemd_says(L, ("UnitPath", "UnitsLoadTimestamp", "UnitsLoadStartTimestamp"))
    values = systemd_says(L, ("LoadState", "ActiveState", "UnitFileState", "User", "ExecStart", "Names", "FragmentPath", "DropInPaths", "NeedDaemonReload",
                              "MainPID", "ExecMainStartTimestamp", *UNIT_SETTINGS), L.unit)
    command = re.search(r"path=(/\S+) ; argv\[\]=(.*?) ;", values.get("ExecStart", ""))
    if values.get("LoadState") != "loaded" or command is None:
        raise Failure(f"{L.unit} is not installed: install HashiCorp's package vault, as scripts/70_linux_setup.sh does")
    account = find_account(values.get("User") or "root")
    if account.pw_uid == 0:
        raise Failure(f"{L.unit} runs as root: it needs User=vault, as in HashiCorp's package")
    return Unit(active=values.get("ActiveState") == "active", enabled=values.get("UnitFileState") == "enabled",
                pid=int(values.get("MainPID") or 0), account=account, binary=command.group(1), command=command.group(2),
                names=tuple(values.get("Names", "").split()), searched=tuple(systemd.get("UnitPath", "").split()),
                file=values.get("FragmentPath", ""), dropins=tuple(values.get("DropInPaths", "").split()),
                # The first is empty until systemd reads its files again after its own start.
                read=seconds_since_1970(systemd.get("UnitsLoadTimestamp") or systemd.get("UnitsLoadStartTimestamp", "")),
                reload_due=values.get("NeedDaemonReload") != "no", started=seconds_since_1970(values.get("ExecMainStartTimestamp", "")),
                other_settings=tuple(name for name, value in UNIT_SETTINGS.items() if values.get(name) != value))


def sharing_problem(L: Layout, name: str, accounts: dict[str, pwd.struct_passwd]) -> str:
    """Who besides the account of name can read what only it and root should
    read, or ''. accounts are those of Vault and of the services."""
    if L.uid != 0:
        return ""  # the tests, where one account stands for all of them
    own = accounts[name]
    same = sorted(other for other, account in accounts.items() if other != name and account.pw_uid == own.pw_uid)
    if same:
        return f"{name} and {', '.join(same)} have the same user {own.pw_name}: each needs a user of its own"
    everyone = pwd.getpwall()
    try:
        group, members = own.pw_gid, set(grp.getgrgid(own.pw_gid).gr_mem)
    except KeyError:
        group, members = own.pw_gid, set()
    members |= {account.pw_name for account in everyone if account.pw_gid == group}
    members -= {account.pw_name for account in everyone if account.pw_uid in (0, own.pw_uid)}
    if members:
        return f"the group of the user {own.pw_name} has other members, who can read what is meant for {name}: {', '.join(sorted(members))}"
    return ""


def require_separate_accounts(L: Layout, unit: Unit, accounts: dict[str, pwd.struct_passwd]) -> None:
    everybody = {"vault": unit.account, **accounts}
    for name in everybody:
        problem = sharing_problem(L, name, everybody)
        if problem:
            raise Failure(problem)


def config_text(L: Layout, data: str) -> bytes:
    _, certificate, key = server_files(L)
    return f"""# Written by scripts/vault_setup.sh, whose action configure undoes other changes.
ui = false

# Vault cannot lock its memory with this kind of storage. The unit's
# MemorySwapMax=0 keeps the memory out of the swap space instead.
disable_mlock = true

# Whoever has the unseal key can have a root token made. The action configure
# does that, and revokes the token at its end. No root token is kept.
enable_unauthenticated_access = ["generate-root"]

storage "raft" {{
  path    = "{data}"
  node_id = "execution-substrate"
  # There are no other nodes to wait for. The default, 5, makes every unseal
  # take five seconds longer.
  performance_multiplier = 1
}}

listener "tcp" {{
  address         = "127.0.0.1:{L.port}"
  cluster_address = "127.0.0.1:{L.cluster_port}"
  tls_cert_file   = "{certificate}"
  tls_key_file    = "{key}"
  tls_min_version = "tls13"
}}

api_addr     = "{L.address}"
cluster_addr = "https://127.0.0.1:{L.cluster_port}"
""".encode("ascii")


def wanted_command(L: Layout, unit: Unit) -> str:
    return f"{unit.binary} server -config={L.config}"


def dropin_text(L: Layout, unit: Unit) -> bytes:
    return f"""# Written by scripts/vault_setup.sh.
[Unit]
ConditionFileNotEmpty=
ConditionFileNotEmpty={L.config}

[Service]
Environment=
EnvironmentFile=
ExecStart=
ExecStart={wanted_command(L, unit)}
LimitCORE=0
MemorySwapMax=0
# journald drops the lines of a unit above its limit, by default 10000 in 30
# seconds. Every user of the host can make Vault write so many, and the audit
# log is among them. An interval of 0 does not switch the limit off.
LogRateLimitIntervalSec=1s
LogRateLimitBurst=1000000
""".encode("ascii")


def current_data_folder(L: Layout) -> str:
    """The folder in which Vault stores everything. Only root may be able to
    put another one in its place, or another configuration or CA of Vault."""
    for folder in (L.server_dir, L.services_dir):
        if os.path.lexists(folder):  # configure makes one that is missing
            require_trusted_folder(L, folder)
    text = read_file(L.config)
    found = DATA_FOLDER.search(text.decode("utf-8", "replace")) if text is not None else None
    if found is None:
        raise Failure("this host has no Vault made by this script: run its action init")
    data = found.group(1)
    require_trusted_folder(L, os.path.dirname(data))
    if os.path.islink(data) or not os.path.isdir(data):
        raise Failure(f"{data} must be the folder with Vault's data, and no link. Put it back. "
                      "If it is lost, this script's action init makes a new, empty Vault")
    return data


def data_problem(L: Layout, unit: Unit, data: str) -> str:
    """What lets somebody besides Vault's user into the folder data, or ''."""
    return rights_problem(L, data, 0o700, unit.account.pw_gid, unit.account.pw_uid)


NEW_COPY = "Give Vault a new copy of its data, as the runbook says"


def foreign_data_problem(unit: Unit, data: str) -> str:
    """What in the folder data Vault did not make, or somebody else can
    change, or ''. Somebody who could write there may have left a link. It can
    lead to Vault's own files now, and to those of another Vault at the next
    start. Who only has one of the files open still is nowhere to be seen."""
    for folder, folders, files in os.walk(data):
        for path in sorted(os.path.join(folder, name) for name in (*folders, *files)):
            with contextlib.suppress(FileNotFoundError):  # Vault removes files while it runs
                info = os.lstat(path)
                if stat.S_ISLNK(info.st_mode) or info.st_uid != unit.account.pw_uid:
                    return f"{path} was not made by Vault, so somebody else could write there. Look where Vault's own file is"
                if info.st_mode & 0o022:
                    return f"{path} can be changed by others, so somebody may still have it open. {NEW_COPY}"
                if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
                    return f"{path} has another name too, and others may change it there. {NEW_COPY}"
    return ""


def require_own_data(unit: Unit, data: str) -> None:
    problem = foreign_data_problem(unit, data)
    if problem:
        raise Failure(problem)


def ensure_host_files(L: Layout, unit: Unit, data: str) -> None:
    """Vault's certificate, configuration and unit, and the rights on its data.
    start_problem says whether Vault has to be restarted to use them."""
    if data_problem(L, unit, data):
        fd = os.open(data, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            set_rights(fd, 0o700, unit.account.pw_gid, unit.account.pw_uid)
        finally:
            os.close(fd)
    require_own_data(unit, data)  # nobody else can put something there any more
    for folder in (L.server_dir, L.services_dir, os.path.dirname(L.dropin)):
        make_folder(L, folder)
    if ensure_certificate(L, server_files(L), "vault", "serverAuth", f"IP:{SERVER_NAME}", unit.account.pw_gid):
        for service in L.services:
            advise_restart(service)
    write_file(L, L.config, config_text(L, data), 0o640, unit.account.pw_gid)
    write_file(L, L.dropin, dropin_text(L, unit), 0o644)


# A line of the drop-in with which scripts/remote_alpha_migrate_vault_service_user.sh
# gives Vault its user.
ACCOUNT_LINE = re.compile(rb"\[Service\]|(User|Group|UMask)=[\w.-]*|", re.ASCII)


def says_only_the_account(path: str) -> bool:
    data = read_file(path)
    return data is not None and all(ACCOUNT_LINE.fullmatch(line) for line in data.splitlines())


def entries(folder: str) -> list[str]:
    """The names in a folder, which can be missing."""
    try:
        return sorted(os.listdir(folder))
    except FileNotFoundError:
        return []


def unit_folders(L: Layout, unit: Unit, what: str) -> list[str]:
    """The folders from which systemd takes what belongs to the unit, as
    systemd.unit(5) says: drop-ins when what is "d", else links to what it
    starts together with the unit. Most of them are not there. Of two files
    with one name, that in the earlier folder counts."""
    kind = L.unit.rpartition(".")[2]
    found = []
    for name in unit.names:
        # A drop-in for a-.service is one for a-b.service too.
        alike = [f"{name[:at + 1]}.{kind}" for at, sign in enumerate(name) if sign == "-"]
        found += [f"{folder}/{each}.{what}" for folder in unit.searched for each in (name, *reversed(alike))]
    return found + [f"{folder}/{kind}.{what}" for folder in unit.searched]


def foreign_problem(L: Layout, unit: Unit) -> str:
    """What somebody else has to do with how the unit starts Vault, or ''.
    This script neither repairs that nor writes it into its own files."""
    others = [path for path in unit.dropins if path != L.dropin and not says_only_the_account(path)]
    if others:
        return (f"{', '.join(others)} changes {L.unit} too, so Vault may do something else than this script set up. "
                "Look what it is for, remove it, and run systemctl daemon-reload")
    # What the unit is made of. configure puts the script's own drop-in right.
    parts = [("comes from", path) for path in (unit.file, *unit.dropins) if path != L.dropin]
    for how, path in (*parts, ("starts", unit.binary)):
        try:
            require_trusted_file(L, path)
        except Failure as exc:
            return f"{L.unit} {how} {path}, which others can change: {exc}"
    # Whoever can make a file in one of these decides what runs at the next start.
    if not (unit.searched and unit.names and unit.read):
        raise Failure(f"systemd does not say which files it has read for {L.unit}")
    started_too = [path for what in ("wants", "requires", "upholds") for path in unit_folders(L, unit, what)]
    for path in (*unit.searched, *unit_folders(L, unit, "d"), *started_too):
        try:
            require_trusted_place(L, path)
        except Failure as exc:
            return f"{L.unit} can get settings from {path}, which others can change: {exc}"
    for path in (f"{folder}/{name}" for folder in started_too for name in entries(folder)):
        if os.lstat(path).st_uid not in (0, L.uid):
            return f"{path} starts something together with {L.unit}, and does not belong to root. Look what it is for, and remove it"
    return ""


def last_change(path: str) -> float:
    """When path or the file it links to was changed last. No copy and no
    touch can set this time."""
    return max(os.lstat(path).st_ctime, os.stat(path).st_ctime)


def unread_problem(L: Layout, unit: Unit) -> str:
    """Which file the next start takes though systemd has not read it, or ''.
    NeedDaemonReload does not tell of a new folder, unit file or name. The
    times of the folders do not help: systemd itself puts files there."""
    first = {}
    for folder in unit.searched:
        for name in entries(folder):
            first.setdefault(name, f"{folder}/{name}")
    dropins = {}
    for folder in unit_folders(L, unit, "d"):
        for name in entries(folder):
            if name.endswith(".conf"):
                dropins.setdefault(name, f"{os.path.realpath(folder)}/{name}")
    new = [path for path in dropins.values() if path not in unit.dropins]
    for name, path in first.items():
        if name in unit.names:
            if os.path.realpath(path) != os.path.realpath(unit.file):
                new.append(path)
        elif name.endswith("." + L.unit.rpartition(".")[2]) and os.path.islink(path) and os.path.basename(os.readlink(path)) in unit.names:
            new.append(path)
    for path in (unit.file, *unit.dropins):
        with contextlib.suppress(FileNotFoundError):  # NeedDaemonReload tells of this
            if last_change(path) >= unit.read:
                new.append(path)
    # start_problem looks at the script's own drop-in.
    return next((f"{path} is new or was changed since systemd read its files, and the next start takes it. Look what it is for. "
                 "Remove it if it does not belong there, and run systemctl daemon-reload" for path in new if path != L.dropin), "")


def require_nothing_foreign(L: Layout, unit: Unit) -> None:
    problem = foreign_problem(L, unit)
    if problem:
        raise Failure(problem)


def other_settings(L: Layout, unit: Unit) -> list[str]:
    """What the unit has that the script's drop-in says differently."""
    return [*(["ExecStart"] if unit.command != wanted_command(L, unit) else []), *unit.other_settings]


# The starts of the names of variables that Vault itself, Go and the program
# loader read. The unit gives Vault none of them.
VARIABLES = ("VAULT_", "GO", "LD_")


def start_difference(L: Layout, unit: Unit) -> str:
    """What Vault's process has that this script does not give the unit, or ''.
    What systemctl shows is only what the next start takes: a file can be gone
    since Vault was started with it."""
    def shown(name: str) -> str:
        with open(f"/proc/{unit.pid}/{name}", encoding="utf-8", errors="surrogateescape") as handle:
            return handle.read()

    try:
        if shown("cmdline").split("\0") != [*wanted_command(L, unit).split(), ""]:
            return "was started with another command"
        # Not the path of exe: the unit can see the files at other paths.
        if not os.path.samefile(f"/proc/{unit.pid}/exe", unit.binary):
            return "was started with another program"
        if set(re.findall(r"^Uid:\t(.*)$", shown("status"), re.MULTILINE)[0].split()) != {str(unit.account.pw_uid)}:
            return "was started as another user"
        # Both would let the unseal key get to the disk.
        if not re.search(r"^Max core file size +0 +0 ", shown("limits"), re.MULTILINE):
            return "was started with another limit for core dumps"
        # Without cgroups of version 2, the kernel has no such file.
        group = "".join(re.findall(r"^0::(.*)$", shown("cgroup"), re.MULTILINE))
        if (read_file(f"{L.cgroups}{group}/memory.swap.max") or b"0\n") != b"0\n":
            return "was started with another limit for swap space"
        variables = sorted(line.partition("=")[0] for line in shown("environ").split("\0") if line.startswith(VARIABLES))
        if variables:
            return f"was started with the variable {variables[0]}"
    except OSError:
        return "has ended"
    return ""


def start_problem(L: Layout, unit: Unit) -> str:
    """Why Vault does not run with the files as they are now, or ''."""
    problem = foreign_problem(L, unit) or unread_problem(L, unit)
    if problem:
        return problem
    if other_settings(L, unit) or unit.reload_due or not unit.enabled or read_file(L.dropin) != dropin_text(L, unit):
        return f"{L.unit} has other settings: run configure"
    if not unit.active:
        return f"{L.unit} does not run: run unseal"
    # The folder changes when a file comes into it or goes, such as a drop-in
    # that Vault was started with.
    for path in (unit.file, *unit.dropins, L.config, *server_files(L)[1:], os.path.realpath(unit.binary), os.path.dirname(L.dropin)):
        with contextlib.suppress(FileNotFoundError):
            if last_change(path) >= unit.started:
                return f"it was started before {path} was changed: run configure"
    difference = start_difference(L, unit)
    return difference and f"it {difference}: run configure"


def listens(L: Layout, pid: int) -> bool:
    """Whether the process pid listens at Vault's address. Then no other can."""
    address = f"{int.from_bytes(bytes((127, 0, 0, 1)), sys.byteorder):08X}:{L.port:04X}"
    with open("/proc/net/tcp", encoding="ascii") as table:
        rows = [line.split() for line in table]
    sockets = {f"socket:[{row[9]}]" for row in rows if row[1] == address and row[3] == "0A"}  # 0A: it listens
    with contextlib.suppress(FileNotFoundError):  # the process has ended
        for name in os.listdir(f"/proc/{pid}/fd"):
            with contextlib.suppress(FileNotFoundError):  # it has closed this file
                if os.readlink(f"/proc/{pid}/fd/{name}") in sockets:
                    return True
    return False


def as_account(account: pwd.struct_passwd, task):
    """Run task in a process that has only the rights of account, and return
    what it returns, which must fit in JSON."""
    read_end, write_end = os.pipe()
    child = os.fork()
    if child == 0:
        with contextlib.suppress(BaseException), open(write_end, "w", encoding="ascii") as pipe:
            try:
                if os.geteuid() == 0:
                    os.initgroups(account.pw_name, account.pw_gid)
                    os.setgid(account.pw_gid)
                    os.setuid(account.pw_uid)
                # The other user must not find the unseal key in the copy of
                # the memory. A change of the user can undo this setting.
                keep_memory_private()
                answer = {"returned": task()}
            except Failure as exc:
                answer = {"failed": str(exc)}
            json.dump(answer, pipe)
        os._exit(0)
    os.close(write_end)
    with open(read_end, encoding="ascii") as pipe:
        text = pipe.read()
    os.waitpid(child, 0)
    answer = json.loads(text) if text else {"failed": f"the check stopped while it ran as {account.pw_name}"}
    if "failed" in answer:
        raise Failure(answer["failed"])
    return answer["returned"]


def require_readable(paths: list[str]) -> None:
    for path in paths:
        try:
            os.close(os.open(path, os.O_RDONLY | os.O_CLOEXEC))
        except OSError as exc:
            raise Failure(f"the user {pwd.getpwuid(os.geteuid()).pw_name} cannot read {path} ({exc.strerror}): look at the folders above it") from None


def read_unit_anew(L: Layout) -> Unit:
    """The unit as the next start takes it: systemd reads all its files first."""
    run([L.systemctl, "daemon-reload"])
    return read_unit(L)


def require_startable(L: Layout) -> None:
    """See that Vault can start as it should."""
    unit = read_unit_anew(L)
    require_nothing_foreign(L, unit)
    other = other_settings(L, unit)
    if other:
        raise Failure(f"{L.unit} does not start as {L.dropin} says: this systemd has other values for {', '.join(other)}")
    as_account(unit.account, lambda: require_readable([L.config, *server_files(L)[1:]]))


def restart_vault(L: Layout, vault: Vault) -> None:
    """Start Vault with the files as they are now. The unit has Type=notify, so
    its start fails when another program has Vault's port."""
    require_startable(L)
    run([L.systemctl, "stop", L.unit])
    run([L.systemctl, "reset-failed", L.unit], check=False)
    run([L.systemctl, "start", L.unit])
    run([L.systemctl, "enable", L.unit])
    vault.wait_for("sys/seal-status", 200, "Vault does not answer")


# --- what is inside Vault ---------------------------------------------------


def policy_text(service: Service, keys: list[str]) -> str:
    lines = [f'path "transit/sign/{key}" {{ capabilities = ["update"] }}\n' for key in keys]
    if service.reads:
        lines.append(f'path "secrets/data/{service.name}/*" {{ capabilities = ["read"] }}\n')
    return "".join(lines)


def policy_name(L: Layout, service: Service) -> str:
    """A service's login lasts up to a minute, and nobody can take it back. So
    the policy has another name for each login certificate: a login from before
    has no rights any more once the policy from then is gone."""
    ca = read_file(login_files(L, service)[0]) or b""
    return f"{service.name}-login-{hashlib.sha256(ca).hexdigest()[:16]}"


def policies_of(vault: Vault, service: Service) -> list[str]:
    """The service's policies in Vault, also those for logins from before, and
    one that has only the service's name."""
    ours = re.compile(rf"{service.name}(-login-[0-9a-f]{{16}})?", re.ASCII)
    return [name for name in vault.names("sys/policies/acl") if ours.fullmatch(name)]


def role_document(L: Layout, service: Service) -> dict:
    return {
        "certificate": (read_file(login_files(L, service)[0]) or b"").decode("ascii", "replace"),
        "allowed_uri_sans": [login_san(service).removeprefix("URI:")],
        "token_policies": [policy_name(L, service)],
        "token_no_default_policy": True,
        "token_type": "batch",
        "token_ttl": ROLE_TOKEN_SECONDS,
        "token_max_ttl": ROLE_TOKEN_SECONDS,
        "token_bound_cidrs": ["127.0.0.1"],
    }


def signing_keys(service: Service, names: list[str]) -> list[str]:
    """The service's keys among names, oldest first."""
    numbered = [(int(name.rsplit("-", 1)[1]), name) for name in names
                if re.fullmatch(rf"{service.name}-signing-[1-9][0-9]{{0,5}}", name, re.ASCII)]
    return [name for _, name in sorted(numbered)] if service.signs else []


def policy_in_vault(vault: Vault, name: str) -> str:
    return vault.call("GET", f"sys/policies/acl/{name}", missing_ok=True).get("data", {}).get("policy", "")


def ensure_policy(vault: Vault, name: str, text: str) -> None:
    if policy_in_vault(vault, name) != text:
        vault.call("PUT", f"sys/policies/acl/{name}", {"policy": text})
        say(f"policy {name} written")


VAULTS_POLICIES = ("default", "default-ceiling")
# Vault lets nobody write or delete these.
FIXED_POLICIES = ("root", "response-wrapping", "control-group")
NO_RIGHTS = "# No service has this policy, and it gives no rights.\n"


def empty_vaults_policies(vault: Vault) -> None:
    """Take all rights from the policies that Vault makes itself. A token that
    somebody left behind can have one, and Vault does not list every token."""
    for name in VAULTS_POLICIES:
        ensure_policy(vault, name, NO_RIGHTS)


# For the secrets engine and for each secret: Vault keeps as many values of a
# secret as the larger of the two numbers says.
KEEPS_ONE_VALUE = {"max_versions": 1, "cas_required": False, "delete_version_after": "0s"}


def ensure_engines(vault: Vault) -> None:
    ensure_audit_log(vault)
    for kind, table, name, body in (
        ("login method", "sys/auth", "cert", {"type": "cert"}),
        ("secrets engine", "sys/mounts", "transit", {"type": "transit"}),
        ("secrets engine", "sys/mounts", "secrets", {"type": "kv", "options": {"version": "2"}}),
    ):
        found = vault.call("GET", table)["data"].get(f"{name}/")
        if found is None:
            vault.call("POST", f"{table}/{name}", body)
            say(f"{kind} {name} added")
        elif found["type"] != body["type"] or (found["options"] or {}) != body.get("options", {}):
            raise Failure(f"Vault has a {kind} {name} of another kind: this script cannot go on while it is there")
    # Vault keeps the roles that it has read for a login. One that is replaced
    # in the same instant can stay in that memory and go on counting.
    if vault.call("GET", "auth/cert/config")["data"].get("role_cache_size") != -1:
        vault.call("POST", "auth/cert/config", {"role_cache_size": -1})
        say("login method cert set to read a role anew for each login")
    vault.wait_for("secrets/config", 200, "Vault's engine for secrets is not ready")
    found = vault.call("GET", "secrets/config")["data"]
    if {key: found.get(key) for key in KEEPS_ONE_VALUE} != KEEPS_ONE_VALUE:
        vault.call("POST", "secrets/config", KEEPS_ONE_VALUE)
        say("secrets engine secrets set to keep one value of each secret")
    for table in ("sys/auth", "sys/mounts"):
        for name, found in vault.call("GET", table)["data"].items():
            shown = {key: [] for key in found["config"] if key.startswith("audit_non_hmac_")}
            if shown:
                vault.call("POST", f"{table}/{name}tune", shown)
                say(f"{table}/{name} no longer shows fields in the audit log. {PLAIN_TEXT}")


PLAIN_TEXT = "What the journal holds from before can have tokens and secrets as plain text"


def ensure_audit_log(vault: Vault) -> None:
    """Vault's log of every request, with tokens and secrets as keyed hashes."""
    path, body = f"sys/audit/{AUDIT_DEVICE}", {"type": "file", "options": {"file_path": "stdout"}}
    found = vault.call("GET", "sys/audit")["data"].get(f"{AUDIT_DEVICE}/")
    if found is not None:
        if (found["type"], found["options"]) == (body["type"], body["options"]):
            return
        # With log_raw, for example, it shows everything.
        vault.call("DELETE", path)
        say(f"audit log {AUDIT_DEVICE} had other settings. {PLAIN_TEXT}")
    vault.call("PUT", path, body)
    say(f"audit log {AUDIT_DEVICE} added")


def recorded_keys(L: Layout, service: Service) -> list[dict] | None:
    """The names and public keys of the service's signing keys as its settings
    have them. None when there are no settings, or damaged ones."""
    try:
        keys = json.loads(read_file(settings_file(L, service)) or b"")["signing_keys"]
        names = [key["name"] for key in keys]
        if names == signing_keys(service, names) and bool(names) == service.signs and all(PUBLIC_KEY.fullmatch(key["public_key_hex"]) for key in keys):
            return keys
    except (ValueError, KeyError, TypeError):
        pass
    return None


def choose_signing_keys(L: Layout, vault: Vault, service: Service) -> list[str]:
    """The names of the service's signing keys. Its settings say which they
    are: a key that somebody else put into Vault is not one of them. The first
    key is made here, inside Vault, which never gives the private part out."""
    recorded = recorded_keys(L, service)
    if recorded is not None:
        # An old copy of the settings does not name a key that the service may
        # be using by now. It keeps the right to use it, and
        # require_newest_settings ends the run. So it does when that key is
        # gone, because nothing else shows that there was one.
        return signing_keys(service, sorted({*keys_it_may_use(vault, service), *(key["name"] for key in recorded)}))
    names = signing_keys(service, vault.names("transit/keys"))
    if names:
        say(f"{settings_file(L, service)} is missing or damaged, so nothing shows that Vault still has the same keys. "
            f"Compare the public keys in the new file with those that the readers of {service.name}'s signatures trust")
    elif service.signs:
        names = [f"{service.name}-signing-1"]
        make_signing_key(vault, names[0])
    return names


def make_signing_key(vault: Vault, name: str) -> None:
    vault.call("POST", f"transit/keys/{name}", {"type": "ed25519", "exportable": False, "allow_plaintext_backup": False})
    say(f"new signing key {name}")


def add_signing_key(L: Layout, vault: Vault, service: Service, known: set[str]) -> list[str]:
    """Make the service's next signing key, after everything else is as it
    should be. The earlier ones stay: the service signs with one of them until
    its configuration names the new one, and again if that is taken back.
    known are the signing keys that all services have by now."""
    keys = recorded_keys(L, service) or []
    name = f"{service.name}-signing-{int(keys[-1]['name'].rsplit('-', 1)[1]) + 1}"
    # From here on, a run that ends early leaves behind what it was making.
    write_file(L, settings_file(L, service), settings_text(L, service, keys, unfinished=name), 0o644)
    make_signing_key(vault, name)
    names = [key["name"] for key in keys] + [name]
    keys = look_at_signing_keys(L, vault, service, names)
    # Whoever came meanwhile could have put a key of their own there. As long as
    # the settings have only the note, nobody trusts it.
    unknown = strangers(L, vault, known | {name})
    if unknown:
        raise Failure(f"Vault holds something that this script did not make: {unknown[0]}. It came while the key {name} was made, "
                      "so the key can be somebody else's. The next configure deletes it")
    write_file(L, settings_file(L, service), settings_text(L, service, keys), 0o644)
    # Last, because it says that the key is finished: from here on the service
    # may sign with it, and no run deletes it any more.
    ensure_policy(vault, policy_name(L, service), policy_text(service, names))
    say(f"{service.name} still signs with the key that its configuration names")
    return names


def keys_it_may_use(vault: Vault, service: Service) -> list[str]:
    """What the service may sign with, as its policies in Vault say it."""
    return [key for name in policies_of(vault, service) for key in re.findall(r'"transit/sign/([^"]*)"', policy_in_vault(vault, name))]


def remove_unfinished_key(L: Layout, vault: Vault, service: Service) -> None:
    """Delete the key that a run of add_signing_key made and did not finish.
    The settings never gave out its public key, so nobody trusts it."""
    try:
        name = json.loads(read_file(settings_file(L, service)) or b"")["unfinished_signing_key"]
        ours = signing_keys(service, [name])
    except (ValueError, KeyError, TypeError):
        return
    # An old copy of the settings can name a key that was finished later. A run
    # that ended early leaves the policy that it wrote for the other keys of the
    # settings, letter by letter. Any other can let the service use the key.
    others = [key["name"] for key in recorded_keys(L, service) or []]
    if not ours or not others or name in others or {policy_in_vault(vault, policy) for policy in policies_of(vault, service)} != {policy_text(service, others)}:
        return
    if vault.call("GET", f"transit/keys/{name}", missing_ok=True):
        vault.call("POST", f"transit/keys/{name}/config", {"deletion_allowed": True})
        vault.call("DELETE", f"transit/keys/{name}")
        say(f"signing key {name} deleted: the run that made it did not finish")


def require_newest_settings(L: Layout, service: Service, names: list[str]) -> None:
    """names are the keys that choose_signing_keys has found."""
    recorded = recorded_keys(L, service)
    more = [name for name in names if name not in [key["name"] for key in recorded or []]]
    if recorded and more:
        raise Failure(f"{settings_file(L, service)} does not name {', '.join(more)}, with which {service.name} may sign in Vault, "
                      "so it is an old copy or that of another Vault, or somebody changed Vault. Put the newer file back, or see the runbook")


def look_at_signing_keys(L: Layout, vault: Vault, service: Service, names: list[str]) -> list[dict]:
    """The names and public keys for the service's settings, once each key is
    one that cannot leave Vault and that is still the same."""
    recorded = {key["name"]: key["public_key_hex"] for key in recorded_keys(L, service) or []}
    keys = []
    for name in names:
        found = vault.call("GET", f"transit/keys/{name}", missing_ok=True).get("data")
        if found is None:
            raise Failure(f"Vault does not have the key {name}, which {settings_file(L, service)} names. {ANOTHER_KEY}")
        shape = (found["type"], found["exportable"], found["allow_plaintext_backup"], found["imported_key"], sorted(found["keys"]))
        if shape != ("ed25519", False, False, False, ["1"]):
            raise Failure(f"the key {name} in Vault is not one that this script made: it must be an Ed25519 key with one version that cannot be exported")
        public_key = base64.b64decode(found["keys"]["1"]["public_key"]).hex()
        if recorded.get(name, public_key) != public_key:
            raise Failure(f"the key {name} in Vault is not the one that {settings_file(L, service)} names. {ANOTHER_KEY}")
        if found["auto_rotate_period"] or found["deletion_allowed"]:
            vault.call("POST", f"transit/keys/{name}/config", {"auto_rotate_period": 0, "deletion_allowed": False})
            say(f"key {name}: Vault no longer changes it by itself, and nobody can delete it")
        keys.append({"name": name, "public_key_hex": public_key})
    return keys


PUBLIC_KEY = re.compile(r"[0-9a-f]{64}", re.ASCII)
ANOTHER_KEY = "Somebody changed one of them: see the runbook before you go on"


def role_is_as_wanted(L: Layout, vault: Vault, service: Service) -> bool:
    found = vault.call("GET", f"auth/cert/certs/{service.name}", missing_ok=True).get("data", {})
    # Vault 2.2 fills these in itself. Everything else that role_document does
    # not name has to be empty.
    wanted = {"display_name": service.name, "ocsp_max_retries": 4, **role_document(L, service)}
    return all((found.get(key) or None) == (wanted.get(key) or None) for key in found | wanted)


def ensure_role(L: Layout, vault: Vault, service: Service) -> None:
    if role_is_as_wanted(L, vault, service):
        return
    # Vault keeps what a second write does not mention, so an old role goes.
    path = f"auth/cert/certs/{service.name}"
    vault.call("DELETE", path)
    vault.call("POST", path, role_document(L, service))
    say(f"role {service.name} written")


def ensure_login(L: Layout, vault: Vault, service: Service, account: pwd.struct_passwd) -> list[str]:
    """The service's login certificate, role and policy. Returns the names of
    the service's signing keys."""
    files = login_files(L, service)
    if ensure_certificate(L, files, service.name, "clientAuth", login_san(service), account.pw_gid):
        advise_restart(service)
    names = choose_signing_keys(L, vault, service)
    ensure_policy(vault, policy_name(L, service), policy_text(service, names))
    ensure_role(L, vault, service)
    for name in policies_of(vault, service):
        if name != policy_name(L, service):
            vault.call("DELETE", f"sys/policies/acl/{name}")
            say(f"policy {name} deleted: no login from before has its rights any more")
    return names


def addons(L: Layout, named: list[str], removed: list[str]) -> tuple[Service, ...]:
    """The optional services: those named now, and those that have a file from
    an earlier run, without the removed ones. Each reads the secrets in its
    folder."""
    taken = {"vault", NO_SERVICE, *FIXED_POLICIES, *VAULTS_POLICIES, *(service.name for service in SERVICES)}

    def fits(name: str) -> bool:
        # The files of x are x.pem, x-ca.pem, x-key.pem and x.json, so the
        # name x-ca would make one of them too. A policy is called
        # x-login- and 16 digits (policy_name), and could be one with that name.
        return bool(STORE_NAME.fullmatch(name)) and name not in taken and not re.search(r"(-ca|-key|-login-[0-9a-f]{16})\Z", name)

    for name in named:
        if not fits(name):
            raise ValueError(f"--addon {name}: take a name of 1 to 63 lower-case letters, digits and single hyphens that starts with a letter, "
                             f"does not end in -ca, -key or -login-<16 hexadecimal digits>, and is none of {', '.join(sorted(taken))}")
    # Any of the four files is enough: a login key that is left still opens
    # Vault, and a run can end between two files.
    files = re.compile(r"(.+?)(?:(?:-ca|-key)?\.pem|\.json)", re.ASCII)
    here = {found[1] for name in entries(L.services_dir) if (found := files.fullmatch(name)) and fits(found[1])}
    for name in removed:
        if name not in here or name in named:
            raise ValueError(f"--remove-addon {name}: this host has the add-ons {', '.join(sorted(here)) or '(none)'}")
    return tuple(Service(name, signs=False, reads=True) for name in sorted({*named, *here}.difference(removed)))


def secrets_below(vault: Vault, folder: str) -> list[str]:
    """The secrets below folder, as a request names them. Somebody with a root
    token can have made folders in it, and names that put-secret refuses."""
    found = []
    for name in vault.names(f"secrets/metadata/{folder}"):
        path = f"{folder}/{urllib.parse.quote(name.removesuffix('/'), safe='')}"
        found += secrets_below(vault, path) if name.endswith("/") else [path]
    return found


def remove_addon(L: Layout, vault: Vault, name: str) -> None:
    """Take away the add-on's rights, its secrets and its files."""
    service = Service(name, signs=False, reads=True)
    vault.call("DELETE", f"auth/cert/certs/{name}")
    for policy in policies_of(vault, service):
        vault.call("DELETE", f"sys/policies/acl/{policy}")
    for secret in secrets_below(vault, name):
        vault.call("DELETE", f"secrets/metadata/{secret}")
    left = secrets_below(vault, name)
    if left:
        raise Failure(f"Vault still holds secrets of the add-on {name}: {', '.join(left)}. Delete them with a root token, then run this again")
    # While one of these is there, the next run knows the add-on.
    for path in (settings_file(L, service), *login_files(L, service)):
        remove_file(path)
    say(f"the add-on {name} is gone, with its secrets")


def settings_file(L: Layout, service: Service) -> str:
    return f"{L.services_dir}/{service.name}.json"


def settings_text(L: Layout, service: Service, keys: list[dict], unfinished: str = "") -> bytes:
    _, certificate, key = login_files(L, service)
    settings = {
        "secret_store": {
            "type": "vault",
            "base_url": L.address,
            "server_name": SERVER_NAME,
            "root_ca_file": L.server_ca,
            "client_cert_file": certificate,
            "client_key_file": key,
            "role": service.name,
            "timeout_seconds": 5,
        },
        "signing_keys": keys,
    }
    if unfinished:
        settings["unfinished_signing_key"] = unfinished
    return (json.dumps(settings, indent=2) + "\n").encode("ascii")


def ask_about_tokens(vault: Vault, path: str, accessors: list[str]) -> tuple[list[dict], int]:
    """Ask Vault's auth/token/<path> about each token. Returns the answers, and
    how many tokens Vault still has without having answered for them. A token
    can end, or be used up, before its turn comes: every user of the host can
    have Vault make such tokens all the time. And an entry of Vault's list can
    have no token behind it. Vault then refuses the question."""
    answers = []
    for attempt in range(5):
        refused = []
        for accessor in accessors:
            status, document = vault.request("POST", f"auth/token/{path}", {"accessor": accessor})
            if status // 100 == 2:
                answers.append(document)
            else:
                refused.append(accessor)
        # HTTP 403 says that there is no such token. Vault also gives it when
        # the script's own token has gone, and then other_tokens fails.
        there = {each for each in refused if vault.request("POST", "auth/token/lookup-accessor", {"accessor": each})[0] != 403}
        accessors = sorted(there.intersection(other_tokens(vault))) if refused else []
        if not accessors:
            break
        time.sleep(0.2)
    return answers, len(accessors)


def revoke_other_tokens(vault: Vault) -> None:
    """The services' tokens are not stored, so every other token that Vault
    knows is left from an earlier run or was made by someone else. Whoever has
    one with all rights can make more of them meanwhile: strangers looks again."""
    others = other_tokens(vault)
    left = ask_about_tokens(vault, "revoke-accessor", others)[1]
    if left:
        raise Failure(f"Vault still has {left} old token{'s' if left > 1 else ''} that it did not revoke: run this script's action configure")
    if others:
        say(f"old tokens revoked: {len(others)}")


def other_tokens(vault: Vault) -> list[str]:
    own = vault.call("GET", "auth/token/lookup-self")["data"]["accessor"]
    return [accessor for accessor in vault.names("auth/token/accessors") if accessor != own]


def new_tokens(vault: Vault) -> tuple[int, list[str], int]:
    """How many tokens there are again after all were revoked, and apart from
    them the paths whose answer somebody has had Vault wrap meanwhile. Every
    user of the host can ask for that. The token for it opens that one answer.
    It is revoked here, because the answer can be a secret that has gone. Last,
    how many of these Vault did not revoke."""
    answers, unknown = ask_about_tokens(vault, "lookup-accessor", other_tokens(vault))
    wrapped = [token for token in (answer["data"] for answer in answers) if token["policies"] == ["response-wrapping"]]
    left = ask_about_tokens(vault, "revoke-accessor", [token["accessor"] for token in wrapped])[1]
    return len(answers) - len(wrapped) + unknown, [token["path"] for token in wrapped], left


# What Vault answers to every user of the host, without a login. It holds
# nothing secret.
FOR_EVERYBODY = ("identity/oidc/", "sys/decode-token", "sys/internal/", "sys/replication/", "sys/storage/raft/bootstrap/")
# What gives an answer another token. The answer can come from anywhere.
MOVES_ANSWERS = ("cubbyhole/", "sys/wrapping/")


def says_most(wrapped: list[str]) -> str:
    """Of the paths whose answers were wrapped, one that says by itself that
    somebody had a login or a token. Otherwise one that can hide that."""
    return min(wrapped, key=lambda path: 2 if path.startswith(FOR_EVERYBODY) else 1 if path.startswith(MOVES_ANSWERS) else 0)


def strangers(L: Layout, vault: Vault, keys: set[str]) -> list[str]:
    """What Vault holds besides what this script makes and what a new Vault
    2.2 has by itself. keys are the names of the services' signing keys."""
    roles = {service.name for service in L.services}
    found = [
        ("audit log", vault.call("GET", "sys/audit")["data"], {f"{AUDIT_DEVICE}/"}),
        ("login method", vault.call("GET", "sys/auth")["data"], {"token/", "cert/"}),
        ("secrets engine", vault.call("GET", "sys/mounts")["data"], {"cubbyhole/", "identity/", "sys/", "agent-registry/", "transit/", "secrets/"}),
        ("role", vault.names("auth/cert/certs"), roles),
        ("policy", vault.names("sys/policies/acl"), {*VAULTS_POLICIES, *FIXED_POLICIES, *(policy_name(L, service) for service in L.services)}),
        ("signing key", vault.names("transit/keys"), keys),
    ]
    tokens, wrapped, left = new_tokens(vault)
    if wrapped:
        say(f"answers of Vault that were wrapped during this run: {len(wrapped)}, one of them from {says_most(wrapped)}. Revoked: {len(wrapped) - left}")
    return [*([f"{tokens} new token{'s' if tokens > 1 else ''}"] if tokens else []),
            *([f"{left} wrapped answer{'s' if left > 1 else ''} that Vault did not revoke"] if left else []),
            *(f"{kind} {name.rstrip('/')}" for kind, names, known in found for name in sorted(names) if name not in known)]


# --- check ------------------------------------------------------------------


def try_service(L: Layout, service: Service, keys: dict[str, list[dict]]) -> dict:
    """Log in as the service and try what it may do, and a list of things that
    it may not. Those are made so that they change nothing where they are
    allowed by mistake."""
    vault = Vault(L)
    login = login_files(L, service)[1:]
    status, document = vault.request("POST", "auth/cert/login", {"name": service.name}, login=login)
    if status != 200:
        raise Failure(f"Vault refused the login with HTTP {status}: run this script's action configure")
    auth = document["auth"]
    token = auth["client_token"]
    wrong, signatures = [], {}
    # The services' client takes no other token.
    if auth["token_type"] != "batch" or auth["lease_duration"] != ROLE_TOKEN_SECONDS:
        wrong.append(f"its login gives a {auth['token_type']} token for {auth['lease_duration']} seconds, not a batch token for {ROLE_TOKEN_SECONDS}")
    # Vault names every policy of the token here, whoever gave it.
    if auth["policies"] != [policy_name(L, service)]:
        wrong.append(f"its login gives the policies {', '.join(auth['policies'] or ['(none)'])}, not only {policy_name(L, service)}")

    def expect(wanted: int, what: str, method: str, path: str, body: dict | None = None) -> dict:
        found, answer = vault.request(method, path, body, token=token)
        if found != wanted:
            wrong.append(f"{what}: HTTP {found}, not {wanted}")
        return answer

    for other in L.services:
        if other != service:
            found = vault.request("POST", "auth/cert/login", {"name": other.name}, login=login)[0]
            if found not in (400, 403):
                wrong.append(f"log in as {other.name}: HTTP {found}, not 400 or 403")
        for key in keys[other.name]:
            answer = expect(200 if other == service else 403, f"sign with {key['name']}", "POST", f"transit/sign/{key['name']}",
                            {"input": base64.b64encode(PROBE_TEXT).decode("ascii")})
            if other == service:
                signatures[key["name"]] = answer.get("data", {}).get("signature", "")
            expect(403, f"change the settings of {key['name']}", "POST", f"transit/keys/{key['name']}/config", {})
            expect(403, f"export {key['name']}", "GET", f"transit/export/signing-key/{key['name']}")
            expect(403, f"back {key['name']} up", "GET", f"transit/backup/{key['name']}")
        # No secret has this name, so 404 says that the service may read here.
        expect(404 if other == service and service.reads else 403, f"read a secret of {other.name}", "GET", f"secrets/data/{other.name}/{NO_SECRET}")
        expect(403, f"write a secret of {other.name}", "POST", f"secrets/data/{other.name}/{NO_SECRET}", {})
        expect(403, f"write the policy of {other.name}", "PUT", f"sys/policies/acl/{policy_name(L, other)}", {})
        expect(403, f"write the role {other.name}", "POST", f"auth/cert/certs/{other.name}", {"certificate": "none"})
    expect(403, "read a secret of nobody", "GET", f"secrets/data/{NO_SERVICE}/{NO_SECRET}")
    expect(403, "list the secrets", "GET", "secrets/metadata?list=true")
    expect(403, "list the audit logs", "GET", "sys/audit")
    expect(403, "look at its own token", "GET", "auth/token/lookup-self")
    return {"wrong": wrong, "signatures": signatures, "request_id": document["request_id"]}


def signature_is_good(L: Layout, public_key_hex: str, signature: str) -> bool:
    # The fixed start of an Ed25519 public key in DER (RFC 8410).
    der = bytes.fromhex("302a300506032b6570032100") + bytes.fromhex(public_key_hex)
    if not signature.startswith("vault:v1:"):
        return False
    with tempfile.TemporaryDirectory(prefix="execution-substrate-vault-", dir=L.scratch_parent) as scratch:
        for name, data in (("key", der), ("text", PROBE_TEXT), ("signature", base64.b64decode(signature.removeprefix("vault:v1:")))):
            with open(os.path.join(scratch, name), "wb") as handle:
                handle.write(data)
        return run([L.openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", f"{scratch}/key", "-rawin",
                    "-in", f"{scratch}/text", "-sigfile", f"{scratch}/signature"], check=False).returncode == 0


def audit_log_problem(L: Layout, request_id: str, since: int) -> str:
    """What is wrong with the audit log's line for one login, or ''."""
    for _ in range(25):
        stop_if_asked()
        lines = run([L.journalctl, "--unit", L.unit, "--since", f"@{since}", "--output", "cat", "--no-pager", "--quiet"]).stdout
        for line in lines.splitlines():
            tokens = re.findall(rb'"client_token":"([^"]*)"', line)
            if request_id.encode("ascii") in line and tokens:
                return "" if all(token.startswith(b"hmac-sha256:") for token in tokens) else "it shows tokens as plain text: run configure"
        time.sleep(0.2)
    return f"the journal of {L.unit} has no line for a login of this check: run configure"


def check(L: Layout, accounts: dict[str, pwd.struct_passwd]) -> bool:
    good = True

    def report(name: str, problem: str) -> None:
        nonlocal good
        good = good and not problem
        say(f"[{'fail' if problem else 'ok'}] {name}{': ' + problem if problem else ''}")

    def for_configure(problem: str) -> str:
        return problem and f"{problem}: run configure"

    since = int(time.time())
    unit = read_unit(L)
    data = current_data_folder(L)
    everybody = {"vault": unit.account, **accounts}
    report("Vault runs as this script set it up", start_problem(L, unit))
    report("Vault's configuration is as this script writes it", for_configure(
        "it was changed" if read_file(L.config) != config_text(L, data)
        else rights_problem(L, L.config, 0o640, unit.account.pw_gid) or public_files_problem(L, L.dropin)))
    report("Vault's data is for its user only", foreign_data_problem(unit, data) or for_configure(data_problem(L, unit, data)))
    report("Vault's certificate", for_configure(
        certificate_problem(L, server_files(L), f"IP:{SERVER_NAME}")
        or rights_problem(L, server_files(L)[2], PRIVATE_KEY_MODE, unit.account.pw_gid)
        or public_files_problem(L, *server_files(L)[:2])) or sharing_problem(L, "vault", everybody))

    vault = Vault(L)
    try:
        status = vault.request("GET", "sys/health")[0]
        problem = {200: "", 501: "it is empty: run init", 503: "it is sealed: run unseal"}.get(status, f"HTTP {status}")
    except Failure as exc:
        problem = str(exc)
    report("Vault is open", problem)
    if problem:
        return False

    keys = {}
    for service in L.services:
        recorded = recorded_keys(L, service)
        if recorded is None or read_file(settings_file(L, service)) != settings_text(L, service, recorded):
            report(f"{service.name}'s settings", f"{settings_file(L, service)} is missing or damaged: run configure"
                   + ("" if service in SERVICES else f", with --remove-addon {service.name} if it was to go"))
            return False
        problem = public_files_problem(L, settings_file(L, service))
        if problem:
            report(f"{service.name}'s settings", for_configure(problem))
        keys[service.name] = recorded
    logins = []
    for service in L.services:
        stop_if_asked()
        account = accounts[service.name]
        report(f"{service.name}'s login certificate", for_configure(
            certificate_problem(L, login_files(L, service), login_san(service))
            or rights_problem(L, login_files(L, service)[2], PRIVATE_KEY_MODE, account.pw_gid)
            or public_files_problem(L, *login_files(L, service)[:2])) or sharing_problem(L, service.name, everybody))
        try:
            answer = as_account(account, lambda service=service: try_service(L, service, keys))
        except Failure as exc:
            report(f"{service.name} can use Vault, as the user {account.pw_name}", str(exc))
            continue
        logins.append(answer["request_id"])
        for key in keys[service.name]:
            if not signature_is_good(L, key["public_key_hex"], answer["signatures"].get(key["name"], "")):
                answer["wrong"].append(f"the signature of {key['name']} does not fit the public key in {settings_file(L, service)}")
        report(f"{service.name} can do its work in Vault, and nothing else that was tried", "; ".join(answer["wrong"]))
    for request_id in logins[-1:]:
        report("the audit log is written, without tokens", audit_log_problem(L, request_id, since))
    return good


# --- the actions ------------------------------------------------------------


def open_with_key(vault: Vault, terminal: Terminal) -> tuple[str, str]:
    """Ask for the unseal key until Vault accepts it. Returns it with a root
    token, which the caller must revoke."""
    for attempt in range(3):
        key = terminal.ask_unseal_key()
        try:
            vault.unseal(key)
            return key, vault.make_root_token(key)
        except WrongKey as exc:
            if attempt == 2:
                raise
            say(str(exc))
    raise AssertionError("not reached")


def configure(L: Layout, accounts: dict[str, pwd.struct_passwd], terminal: Terminal, key: str = "", new_keys: tuple[str, ...] = (),
              removed: tuple[str, ...] = ()) -> bool:
    """key is given when init has just made this Vault and opened it. new_keys
    names the services that get another signing key, removed the add-ons that
    go."""
    unit, vault = read_unit_anew(L), Vault(L)
    data = current_data_folder(L)
    require_nothing_foreign(L, unit)
    require_own_data(unit, data)
    require_separate_accounts(L, unit, accounts)
    # Whoever can read Vault's private key can take its place and be given the
    # unseal key, so such a key is replaced before the question.
    if not (vault.is_the_units_own() and vault.answers()) or rights_problem(L, server_files(L)[2], PRIVATE_KEY_MODE, unit.account.pw_gid):
        ensure_host_files(L, unit, data)
        restart_vault(L, vault)
    if key:
        token = vault.make_root_token(key)
    else:
        key, token = open_with_key(vault, terminal)
    names = {}
    with root_access(vault, token):
        # Not before the key has been shown to be right: a restart seals Vault.
        ensure_host_files(L, unit, data)
        if start_problem(L, read_unit(L)):
            restart_vault(L, vault)
            vault.unseal(key)
        revoke_other_tokens(vault)
        empty_vaults_policies(vault)
        ensure_engines(vault)
        for name in removed:
            remove_addon(L, vault, name)
        # First the rights of all services, so that a wrong key, which ends the
        # run, does not leave one of them with more than it should have.
        for service in L.services:
            remove_unfinished_key(L, vault, service)
            names[service.name] = ensure_login(L, vault, service, accounts[service.name])
        for service in L.services:
            require_newest_settings(L, service, names[service.name])
            keys = look_at_signing_keys(L, vault, service, names[service.name])
            path, text = settings_file(L, service), settings_text(L, service, keys)
            if read_file(path) != text:
                advise_restart(service)
            write_file(L, path, text, 0o644)
        unknown = strangers(L, vault, {name for of_service in names.values() for name in of_service})
        if new_keys and unknown:
            # Whoever made that could have a hand in the new key.
            say("[fail] no new signing key was made")
        elif new_keys:
            for service in L.services:
                if service.name in new_keys:
                    names[service.name] = add_signing_key(L, vault, service, {name for of_service in names.values() for name in of_service})
    for name in unknown:
        say(f"[fail] Vault holds something that this script did not make: {name}")
    return check(L, accounts) and not unknown


def init(L: Layout, accounts: dict[str, pwd.struct_passwd], terminal: Terminal) -> bool:
    unit, vault = read_unit_anew(L), Vault(L)
    require_nothing_foreign(L, unit)
    require_separate_accounts(L, unit, accounts)
    names = [service.name for service in L.services[len(SERVICES):]]
    terminal.write(f"This makes a new, empty Vault for {', '.join(['AGS', 'EGS', 'ES', *names])} on this host.\n\n"
                   "  - A Vault that runs here now is stopped. Its data is not deleted.\n"
                   "  - AGS and EGS get new signing keys. What the old keys signed has to be\n"
                   "    signed again.\n"
                   "  - Secrets that you stored with put-secret have to be stored again.\n"
                   "  - You get one unseal key. Have your password manager open.\n\n")
    if terminal.ask(f'Type "{CONFIRMATION}" to go on: ').strip() != CONFIRMATION:
        raise Failure("nothing was changed")
    make_folder(L, L.data_parent)
    for folder in (L.server_dir, os.path.dirname(L.dropin)):
        make_folder(L, folder)
    before = {path: read_file(path) for path in (L.config, L.dropin)}
    data = f"{L.data_parent}/data-{datetime.datetime.now(datetime.timezone.utc):%Y%m%dT%H%M%SZ}"
    kept_config = f"{L.config}.before-{os.path.basename(data)}"
    os.mkdir(data, 0o700)
    stopped = False
    try:
        # Now, and not at the end: a host that loses its power has it too.
        if before[L.config] is not None:
            write_file(L, kept_config, before[L.config], 0o640, unit.account.pw_gid)
        ensure_host_files(L, unit, data)
        require_startable(L)
        stopped = True
        restart_vault(L, vault)
        made = vault.call("PUT", "sys/init", {"secret_shares": 1, "secret_threshold": 1})
        key = made["keys_base64"][0]
        terminal.hand_over(key)
    except BaseException:
        try:
            go_back(L, unit, before, data, stopped)
            remove_file(kept_config)
        except (Failure, OSError) as exc:
            say(f"[fail] going back did not work, look at {L.unit}: {exc}")
            if before[L.config] is not None:
                say(f"the configuration of the Vault from before is in {kept_config}")
        raise
    # These name the keys of the Vault from before.
    for service in L.services:
        remove_file(settings_file(L, service))
    # This token is revoked at once, and configure makes its own from the
    # unseal key: so the way that every later run takes is tried today.
    with root_access(vault, made["root_token"]):
        vault.unseal(key)
    return configure(L, accounts, terminal, key)


def go_back(L: Layout, unit: Unit, before: dict[str, bytes | None], data: str, stopped: bool) -> None:
    """Undo init while nobody has the new unseal key. unit and before are from
    before init, and stopped says whether it got as far as stopping Vault."""
    say("going back to how it was before")
    if stopped:
        run([L.systemctl, "stop", L.unit], check=False)
    if before[L.config] is None:
        remove_file(L.config)
    else:
        write_file(L, L.config, before[L.config], 0o640, unit.account.pw_gid)
    if before[L.dropin] is None:
        remove_file(L.dropin)
    else:
        write_file(L, L.dropin, before[L.dropin], 0o644)
    shutil.rmtree(data)
    run([L.systemctl, "daemon-reload"])
    if stopped and not unit.enabled:
        # Vault did not start with the host. Without this it would from now on,
        # with a configuration that nobody has looked at.
        run([L.systemctl, "disable", L.unit])
    if stopped and unit.active:
        run([L.systemctl, "reset-failed", L.unit], check=False)
        run([L.systemctl, "start", L.unit])
        say("the Vault from before runs again. It is sealed, as after every start")
    if unit.active and not stopped:
        say("the Vault from before was not stopped. check now asks for configure, because its files were written again")


def vault_as_set_up(L: Layout) -> Vault:
    """The Vault, once it is sure that whoever answers for it is the unit's and
    has what this script gave it, as far as that goes without a restart."""
    data = current_data_folder(L)
    unit, vault = read_unit_anew(L), Vault(L)
    # Whoever can read Vault's private key can take its place and be given the
    # unseal key.
    require_nothing_foreign(L, unit)
    require_own_data(unit, data)
    require_separate_accounts(L, unit, {})
    problem = rights_problem(L, server_files(L)[2], PRIVATE_KEY_MODE, unit.account.pw_gid) or data_problem(L, unit, data)
    if problem:
        raise Failure(f"{problem}: run this script's action configure")
    if unit.command != wanted_command(L, unit):
        raise Failure(f"{L.unit} starts a Vault with another configuration: run this script's action configure")
    return vault


def unseal(L: Layout, terminal: Terminal) -> None:
    vault = vault_as_set_up(L)
    if not (vault.is_the_units_own() and vault.answers()):
        restart_vault(L, vault)
    if vault.call("GET", "sys/seal-status")["sealed"]:
        for attempt in range(3):
            try:
                vault.unseal(terminal.ask_unseal_key())
                break
            except WrongKey as exc:
                if attempt == 2:
                    raise
                say(str(exc))


def change_secret(L: Layout, terminal: Terminal, name: str, store: bool) -> None:
    """Store or delete the secret name, which is SERVICE/SECRET."""
    service, value = next(each for each in L.services if each.name == name.partition("/")[0]), ""
    # Some paste the secret before this asks for it. From here on that does not
    # show, and nobody takes it.
    with terminal.hidden():
        vault = vault_as_set_up(L)
        if not (vault.is_the_units_own() and vault.answers()) or vault.call("GET", "sys/seal-status")["sealed"]:
            raise Failure("Vault is not open: run this script's action unseal")
        if store:
            # A run of configure that was cut off can have left files that do
            # not belong together. Vault's role is compared with one of them
            # below, which then says nothing about the others.
            files = login_files(L, service)
            problem = certificate_problem(L, files, login_san(service)) or rights_problem(L, files[2], PRIVATE_KEY_MODE, os.stat(files[2]).st_gid)
            if problem:
                raise Failure(f"{problem}: run this script's action configure")
            # Before the root token, which then does not wait for somebody to type.
            value = terminal.ask_secret(name)
        key, token = open_with_key(vault, terminal)
    with root_access(vault, token):
        if value == key:
            raise Failure("this secret is the unseal key of this Vault, so it was not stored: run this again with the secret")
        # Vault's log can have shown tokens until now. So they end before this
        # says what it held, also when it then stores nothing.
        revoke_other_tokens(vault)
        # Before the value is sent: with other settings Vault would write it
        # into the log, or keep the value before it.
        ensure_engines(vault)
        logs = sorted(vault.call("GET", "sys/audit")["data"].keys() - {f"{AUDIT_DEVICE}/"})
        # A run of configure that was cut off can have left the role from
        # before, or the policy of the logins from before.
        if store and (not role_is_as_wanted(L, vault, service) or policies_of(vault, service) != [policy_name(L, service)]):
            raise Failure(f"Vault does not have the login of {service.name} that this host has, or not that one alone, and another one could read "
                          "the secret, so it was not stored: run this script's action configure, then this again")
        if store and logs:
            raise Failure(f"Vault also writes to the audit log {logs[0].rstrip('/')}, which this script did not make and which could show the secret, "
                          "so it was not stored: see the runbook")
        there = vault.call("GET", f"secrets/metadata/{name}", missing_ok=True)
        if store:
            # Vault would keep the ten values before this one too. A secret's
            # own settings go before those of the engine.
            vault.call("POST", f"secrets/metadata/{name}", KEEPS_ONE_VALUE)
            vault.call("POST", f"secrets/data/{name}", {"data": {"value": value}})
            say(f"the secret {name} is stored, {len(value)} characters")
            kept = vault.call("GET", f"secrets/metadata/{name}")["data"]["versions"]
            if len(kept) != 1:
                raise Failure(f"Vault still keeps {len(kept)} values of the secret {name}: run this again")
        elif there:
            vault.call("DELETE", f"secrets/metadata/{name}")
            say(f"the secret {name} is deleted")
        # A service can have had Vault wrap the value from before meanwhile, and
        # a token for that outlives the value.
        revoke_other_tokens(vault)
        if store and there:
            say("the value from before is deleted")
        elif not store and not there:
            raise Failure(f"there is no secret {name}")


def parse_secret(L: Layout, name: str) -> str:
    service, _, secret = name.partition("/")
    readers = [each.name for each in L.services if each.reads]
    if service not in readers or not STORE_NAME.fullmatch(secret) or secret == NO_SECRET:
        raise ValueError(f"{name!r}: write it as SERVICE/SECRET, with one of the services {', '.join(readers)}, and a name of 1 to 63 "
                         f"lower-case letters, digits and single hyphens that starts with a letter and is not {NO_SECRET}")
    return name


def parse_accounts(L: Layout, values: list[str]) -> dict[str, pwd.struct_passwd]:
    names = {service.name: service.name for service in L.services}
    for value in values:
        service, separator, user = value.partition("=")
        if service not in names or not separator or not user:
            raise ValueError(f"--account {value}: write it as SERVICE=USER, with one of the services {', '.join(names)}")
        names[service] = user
    accounts = {}
    for service, user in names.items():
        try:
            accounts[service] = find_account(user)
        except Failure as exc:
            if service in (each.name for each in SERVICES):
                raise
            raise Failure(f"{exc}: name the user of the add-on {service} with --account {service}=USER, "
                          f"or take the add-on away with configure --remove-addon {service}") from None
    return accounts


def main(argv: list[str], L: Layout = Layout()) -> int:
    parser = argparse.ArgumentParser(prog="vault_setup.sh", description="Set up, open and check the Vault that keeps the services' secrets.")
    parser.add_argument("action", choices=("init", "configure", "unseal", "check", "put-secret", "delete-secret"))
    parser.add_argument("secret", nargs="?", metavar="SERVICE/SECRET", help="with put-secret and delete-secret: which one")
    parser.add_argument("--account", action="append", default=[], metavar="SERVICE=USER",
                        help="the user that a service runs as, when it is not named like the service")
    parser.add_argument("--new-signing-key", action="append", default=[], choices=[service.name for service in SERVICES if service.signs],
                        help="with configure: also make this service's next signing key")
    parser.add_argument("--addon", action="append", default=[], metavar="NAME",
                        help="with init or configure: also keep the secrets of this optional service. Later runs know it")
    parser.add_argument("--remove-addon", action="append", default=[], metavar="NAME",
                        help="with configure: take this optional service away again, with its secrets")
    arguments = parser.parse_args(argv)
    if arguments.new_signing_key and arguments.action != "configure":
        parser.error("--new-signing-key goes with configure only")
    if arguments.addon and arguments.action not in ("init", "configure") or arguments.remove_addon and arguments.action != "configure":
        parser.error("--addon goes with init and configure only, and --remove-addon with configure")
    of_secrets = arguments.action in ("put-secret", "delete-secret")
    if of_secrets != (arguments.secret is not None):
        parser.error("put-secret and delete-secret need SERVICE/SECRET, and no other action takes it")
    if os.geteuid() != L.uid:
        say("vault setup: run this as root, with sudo", sys.stderr)
        return 1
    os.umask(0o022)
    note_signals()
    try:
        keep_memory_private()
        require_trusted_code(L)
        # check changes nothing, so it runs beside another run.
        with contextlib.nullcontext() if arguments.action == "check" else only_one_run(L):
            try:
                L = dataclasses.replace(L, services=SERVICES + addons(L, arguments.addon, arguments.remove_addon))
                secret = parse_secret(L, arguments.secret) if of_secrets else ""
                # The others need nobody's user, and a missing one must not keep Vault shut.
                accounts = parse_accounts(L, arguments.account) if arguments.action in ("init", "configure", "check") else {}
            except ValueError as exc:
                parser.error(str(exc))
            if arguments.action == "check":
                good = check(L, accounts)
            else:
                terminal = Terminal()
                good = True
                if arguments.action == "init":
                    good = init(L, accounts, terminal)
                elif arguments.action == "configure":
                    good = configure(L, accounts, terminal, new_keys=tuple(arguments.new_signing_key), removed=tuple(arguments.remove_addon))
                elif of_secrets:
                    change_secret(L, terminal, secret, store=arguments.action == "put-secret")
                    return 0
                else:
                    unseal(L, terminal)
                    say("Vault is open. The action check says whether the services can use it")
                    return 0
    except Failure as exc:
        say(f"vault setup: {exc}", sys.stderr)
        return 1
    except Stopped as exc:
        say(f"vault setup: stopped by {exc}", sys.stderr)
        return 1
    except OSError as exc:
        say(f"vault setup: {exc.filename or 'the system'}: {exc.strerror}", sys.stderr)
        return 1
    say("Result: everything is as it should be" if good else "Result: something needs attention, see the lines with [fail]")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
