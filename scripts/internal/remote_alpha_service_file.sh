#!/usr/bin/env bash
# The one definition of remote_alpha_write_service_file.
#
# The helpers that need it are staged to the host on their own, so each
# carries a copy of the function below instead of sourcing this file.
# TestRemoteAlphaServiceFileCopiesMatch keeps every copy identical to this
# one; change it here and then in the copies.

# remote_alpha_write_service_file FILE GROUP
#
# Writes standard input to FILE, readable only by its owner, which is root in
# every caller, and by GROUP: mode 0640. Service configs hold signing keys and
# the service TLS folders hold private keys, so FILE gets them only this way.
#
# The content goes into a new file next to FILE, which has its group and mode
# before the first byte, and which then takes FILE's name in one step. So FILE
# never holds content that another account can open, a reader sees the old
# content or the new and never a part of it, and a descriptor opened on an
# older FILE never shows the new content. A link at FILE is replaced, not
# followed.
#
# When a step before the rename fails, the function returns non-zero, removes
# the new file and leaves FILE as it was. The last step syncs the folder, so
# that a power cut cannot bring the old file back. When only that step fails,
# FILE has its new content already: the function returns non-zero and says so.
# It refuses empty input, which is what a reader that failed leaves behind.
#
# Give it the content whole, with <"${file}" or <<<"${text}", and never through
# a pipe from another process: when only that process is stopped, the pipe ends
# early, and nothing here can tell a part of the content from all of it.
remote_alpha_write_service_file() {
  local group_id
  group_id="$(getent group "$2" | cut -d: -f3)" || group_id=""
  # The program below takes standard input, so the content moves to
  # descriptor 3 first.
  python3 -I - "$1" "${group_id}" 3<&0 <<'REMOTE_ALPHA_SERVICE_FILE_PY'
import contextlib
import os
import sys

path, group_id = sys.argv[1:3]
if not group_id.isdigit():
    sys.exit(f"remote alpha service file: the group for {path} does not exist or has no numeric ID; the file was not changed")
try:
    with open(3, "rb") as source:
        content = source.read()
except OSError as exc:
    sys.exit(f"remote alpha service file: cannot read what to write to {path}: {exc.strerror}; the file was not changed")
if not content:
    sys.exit(f"remote alpha service file: there is nothing to write to {path}; the file was not changed")
folder, name = os.path.split(path)
new_name = f".{name}.{os.urandom(8).hex()}.tmp"
try:
    folder_fd = os.open(folder, os.O_RDONLY)
    new_fd = os.open(new_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=folder_fd)
    try:
        with os.fdopen(new_fd, "wb") as new_file:
            os.fchown(new_fd, -1, int(group_id))
            os.fchmod(new_fd, 0o640)
            new_file.write(content)
            new_file.flush()
            os.fsync(new_fd)
        os.replace(new_name, name, src_dir_fd=folder_fd, dst_dir_fd=folder_fd)
    except BaseException:
        # A signal can arrive just after the new file took FILE's name.
        with contextlib.suppress(FileNotFoundError):
            os.unlink(new_name, dir_fd=folder_fd)
        raise
except OSError as exc:
    sys.exit(f"remote alpha service file: cannot write {path}: {exc.strerror}; the file was not changed")
try:
    os.fsync(folder_fd)
except OSError as exc:
    sys.exit(f"remote alpha service file: {path} was replaced, but its folder cannot be synced to disk: {exc.strerror}; a power cut may bring the old file back, so check the disk and run this again")
REMOTE_ALPHA_SERVICE_FILE_PY
}
