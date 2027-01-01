#!/usr/bin/env -S python3 -I
"""Start a Vault for one supported-local proof, with the keys AGS and EGS sign with.

usage: supported_local_secret_store.py PROOF_DIR PORT

What a service finds in this Vault is what scripts/vault_setup.sh makes on a
host: the same engines, roles, policies, login certificates and signing keys,
made by the same code. The rest suits a proof that is thrown away:

  - It keeps everything in memory. When it stops, its keys are gone, and the
    proof needs a new setup.
  - Nobody keeps an unseal key or a root token. This tool gets both when it
    makes the Vault, and forgets the first and revokes the second at its end.

It runs as the user that runs the proof, listens on 127.0.0.1 only, and writes:

  PROOF_DIR/secret-store/      its configuration, its certificate, and what the
                               services need to use it. ags.json and egs.json
                               there have the names and public keys of the
                               signing keys
  PROOF_DIR/logs/secret-store.log
  PROOF_DIR/secret-store.pid

Exit status: 0 on success, 1 when something failed, 2 on usage.
"""
from __future__ import annotations

import importlib.util
import os
import pwd
import shutil
import subprocess
import sys
import time


def load_vault_setup():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vault_setup.py")
    spec = importlib.util.spec_from_file_location("vault_setup", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


setup = load_vault_setup()
# Its advice is for a host whose services run already. A proof starts them
# after this tool.
setup.advise_restart = lambda service: None


def config_text(L, certificate: str, key: str) -> bytes:
    return f"""# Written by scripts/internal/supported_local_secret_store.py.
ui = false

# There is no unit here that could give Vault the right to lock its memory.
disable_mlock = true

storage "inmem" {{}}

listener "tcp" {{
  address         = "127.0.0.1:{L.port}"
  tls_cert_file   = "{certificate}"
  tls_key_file    = "{key}"
  tls_min_version = "tls13"
}}

api_addr = "{L.address}"
""".encode("ascii")


def start(L, proof_dir: str, binary: str) -> subprocess.Popen:
    account = pwd.getpwuid(os.geteuid())
    files = setup.server_files(L)
    setup.ensure_certificate(L, files, "secret store of a proof", "serverAuth", f"IP:{setup.SERVER_NAME}", account.pw_gid)
    setup.write_file(L, L.config, config_text(L, *files[1:]), 0o644)
    log = os.open(f"{proof_dir}/logs/secret-store.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        server = subprocess.Popen([binary, "server", f"-config={L.config}"], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                  cwd="/", start_new_session=True)
    finally:
        os.close(log)
    with open(f"{proof_dir}/secret-store.pid", "x", encoding="ascii") as handle:
        handle.write(f"{server.pid}\n")
    return server


def wait_until_it_answers(L, vault, server: subprocess.Popen) -> None:
    """Only the program that has the new certificate can answer here, so
    another one that has the port already is not taken for this one."""
    deadline = time.monotonic() + L.wait_seconds
    while not vault.answers():
        setup.stop_if_asked()
        if server.poll() is not None:
            raise setup.Failure(f"Vault ended with status {server.returncode}")
        if time.monotonic() > deadline:
            raise setup.Failure(f"Vault does not answer after {L.wait_seconds} seconds")
        time.sleep(0.1)


def fill(L, vault) -> None:
    """Make the Vault, open it, and bring it to what a host's Vault has."""
    made = vault.call("PUT", "sys/init", {"secret_shares": 1, "secret_threshold": 1})
    if vault.call("PUT", "sys/unseal", {"key": made["keys"][0]})["sealed"]:
        raise setup.Failure("Vault stayed sealed")
    vault.wait_for("sys/health", 200, "Vault is unsealed but not ready")
    account = pwd.getpwuid(os.geteuid())
    with setup.root_access(vault, made["root_token"]):
        setup.ensure_engines(vault)
        for service in setup.SERVICES:
            keys = setup.look_at_signing_keys(L, vault, service, setup.ensure_login(L, vault, service, account))
            setup.write_file(L, setup.settings_file(L, service), setup.settings_text(L, service, keys), 0o644)


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not os.path.isabs(argv[0]) or not argv[1].isascii() or not argv[1].isdigit() or not 0 < int(argv[1]) < 65536:
        print("usage: supported_local_secret_store.py PROOF_DIR PORT (an absolute path, and a port number)", file=sys.stderr)
        return 2
    proof_dir, port = argv[0].rstrip("/"), int(argv[1])
    folder = f"{proof_dir}/secret-store"
    L = setup.Layout(server_dir=folder, services_dir=folder, port=port, uid=os.geteuid(), scratch_parent="/dev/shm")
    os.umask(0o022)
    setup.note_signals()
    server = None
    try:
        setup.keep_memory_private()
        binary = shutil.which("vault")
        if binary is None:
            raise setup.Failure("vault is not on PATH")
        # New, and closed to other users: the services' login keys lie in it.
        os.mkdir(folder, 0o700)
        setup.require_trusted_folder(L, folder)
        os.makedirs(f"{proof_dir}/logs", exist_ok=True)
        server = start(L, proof_dir, binary)
        vault = setup.Vault(L)
        wait_until_it_answers(L, vault, server)
        fill(L, vault)
        setup.stop_if_asked()
        server = None
    except setup.Failure as exc:
        setup.say(f"supported-local secret store: {exc}. See {proof_dir}/logs/secret-store.log", sys.stderr)
        return 1
    except setup.Stopped as exc:
        setup.say(f"supported-local secret store: stopped by {exc}", sys.stderr)
        return 1
    except OSError as exc:
        setup.say(f"supported-local secret store: {exc.filename or 'the system'}: {exc.strerror}", sys.stderr)
        return 1
    finally:
        if server is not None:
            server.terminate()
            server.wait()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
