#!/usr/bin/env bash
# The one definition of remote_alpha_take_user_identity_lock.
#
# The helpers that need it are staged to the host on their own, so each
# carries a copy of the function below instead of sourcing this file.
# TestRemoteAlphaUserIdentityLockCopiesMatch keeps every copy identical to
# this one; change it here and then in the copies.

# remote_alpha_take_user_identity_lock LOCK_FILE
#
# Every tool that rewrites a service config in /etc/execution-substrate
# holds one lock for its whole run, from before its first read of a config:
# the user identity helper, the ES upgrade, the service upgrade (of ARS, AGS
# or EGS), the signing key rotation, the recovery reissue and the helpers
# with a copy of this function. Each of them reads a config and later
# replaces the whole file, so without the lock one of them can put back what
# another one changed in between, such as a revocation.
#
# The function takes that lock without waiting, on file descriptor 9 of the
# calling shell, which keeps it until the shell ends. It refuses, before
# anything has changed, while another run holds the lock, and a lock file
# that is a link, is not a regular file, belongs to another account or can
# be opened by one, as the other tools do.
remote_alpha_take_user_identity_lock() {
  # Judged before the open below, which would follow a link, make the file it
  # names, and wait at a named pipe.
  if [[ -L "$1" || (-e "$1" && ! -f "$1") ]]; then
    echo "remote alpha user identity lock: the lock file $1 is not a regular file owned by this user; nothing was changed" >&2
    return 1
  fi
  if ! (umask 077 && : >>"$1") || ! exec 9<>"$1"; then
    echo "remote alpha user identity lock: cannot open the lock file $1; nothing was changed" >&2
    return 1
  fi
  python3 -I - "$1" <<'REMOTE_ALPHA_USER_IDENTITY_LOCK_PY'
import fcntl
import os
import stat
import sys

path = sys.argv[1]
info = os.fstat(9)
mode = stat.S_IMODE(info.st_mode)
if info.st_uid != os.geteuid():
    sys.exit(f"remote alpha user identity lock: the lock file {path} is not a regular file owned by this user; nothing was changed")
if mode & 0o077:
    # flock needs only a descriptor open for reading, so an account that can
    # open the file can hold the lock and keep every tool that takes it out.
    sys.exit(
        f"remote alpha user identity lock: the lock file {path} can be opened by other accounts (mode {mode:04o}), "
        "and any of them could hold it and keep this step, the user identity helper, the ES upgrade, the service upgrade, "
        "the signing key rotation, the host updates, the ES config/TLS preparation, the ARS and EGS hardening, the "
        "recovery reissue and the SPIRE switch "
        f"out; nothing was changed. Once none of them runs (fuser -v {path} lists each process that has it open), "
        "remove it and run this again: the next run makes it 0600"
    )
try:
    fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(
        "remote alpha user identity lock: another run of this step, a run of the user identity helper "
        "(scripts/remote_alpha_user_identity.sh), of the ES upgrade (scripts/remote_alpha_upgrade_es.sh), of the "
        "service upgrade (scripts/remote_alpha_upgrade_service.sh), of the signing key rotation "
        "(scripts/remote_alpha_rotate_signing_keys.sh), of the host updates (scripts/remote_alpha_host_updates.sh), "
        "of the ES config/TLS preparation "
        "(scripts/remote_alpha_prepare_es_config_tls.sh), of the ARS or EGS hardening "
        "(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh), of the recovery "
        "reissue or of the SPIRE switch (scripts/remote_alpha_identity_services.sh), or a shell opened at step 6 of "
        f"the user identity runbook (Network access), holds {path}; nothing was "
        f"changed. Run this again once it has finished (fuser -v {path} lists each process that has it open)"
    )
REMOTE_ALPHA_USER_IDENTITY_LOCK_PY
}
