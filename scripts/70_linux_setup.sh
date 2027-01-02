#!/usr/bin/env bash
set -euo pipefail

# This script prepares a fresh Linux VM for the current one-host workload-zone
# baseline and then tries to qualify the repo's narrow supported Linux profile.
# It stays explicit on purpose:
# - no retry loops
# - no polling, except a bounded wait (up to 30 s) for Nomad's leader, which
#   the ACL bootstrap needs, and once more after Nomad's first start
# - no background waiting
# - one SSH key handoff for cloning, only when REPO_URL is an SSH URL (the
#   default clones the public repository over HTTPS and needs no key)
# - one Nomad service qualification attempt
#
# Supported host target:
# - Ubuntu/Debian-style Linux with apt-get and systemd
#
# NOTE: This script does not handle VM installation or the setup for SSH.
#
#       For Linux VM, run the following commands manually on Linux after installation:
#       ```bash
#       # Get IP
#       hostname -I
#       ```
#
#       For MacOS host, run the following commands manually on Mac after installation:
#       ```bash
#       # Start generating SSH key
#       ssh-keygen -t ed25519
#
#       # Copy public key to Linux VM
#       ssh-copy-id vm-user@vm-ip-address
#
#       # Verify SSH connection by logging in
#       ssh vm-user@vm-ip-address
#
#       # Terminate SSH connection
#       exit
#
#       # Copy this script to Linux VM and run it
#       scp 70_linux_setup.sh vm-user@vm-ip-address:/tmp
#       ssh vm-user@vm-ip-address
#       bash /tmp/70_linux_setup.sh
#
#       # Follow the script's prompts to complete the setup
#
#       # Enable Docker
#       sudo usermod -aG docker vm-user
#
#       # Refresh group membership
#       exit
#       ssh vm-user@vm-ip-address
#
#       # Verify Docker is working
#       docker info
#       ```
#
# This helper does not install the VM itself and it does not bypass root-owned
# service management. It uses sudo for package installation, Docker enablement,
# Nomad service configuration, and Nomad startup. If those steps fail, treat
# the host as not yet qualified rather than as a supported profile.

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "This setup script is for Linux VMs only." >&2
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  echo "This setup script currently supports apt-based Linux distributions only." >&2
  echo "Use Ubuntu or Debian, or adapt the package installation commands manually." >&2
  exit 1
fi

if ! command -v sudo >/dev/null 2>&1; then
  echo "sudo is required." >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd is required for the supported Linux profile." >&2
  exit 1
fi

# The public repository, over HTTPS: cloning it needs no key. An SSH URL
# (git@host:path or ssh://...), say for a fork, makes the setup hand over
# an SSH key first.
REPO_URL="${REPO_URL:-https://github.com/evo-agi/Execution-Substrate.git}"

# Whether git clones the URL over SSH: an ssh:// URL, or git's scp-like
# form, [user@]host:path, which has no :// and no / before its first colon.
repo_url_is_ssh() {
  local url=$1
  case "${url}" in
    ssh://*|git+ssh://*|ssh+git://*) return 0 ;;
    *://*) return 1 ;;
    *:*) [[ "${url%%:*}" != */* ]] ;;
    *) return 1 ;;
  esac
}

CLONE_PARENT="${CLONE_PARENT:-$HOME/Repositories}"
CLONE_DIR="${CLONE_DIR:-$CLONE_PARENT/Execution Substrate}"
HASHICORP_KEYRING="/usr/share/keyrings/hashicorp-archive-keyring.gpg"
HASHICORP_LIST="/etc/apt/sources.list.d/hashicorp.list"
NOMAD_CONFIG_DIR="/etc/nomad.d"
NOMAD_CONFIG_PATH="${NOMAD_CONFIG_DIR}/nomad.hcl"
NOMAD_CONFIG_BACKUP_PATH="${NOMAD_CONFIG_DIR}/nomad.hcl.execution-substrate.bak"
NOMAD_DATA_DIR="/opt/nomad/data"
NOMAD_HTTP_ADDR="${NOMAD_HTTP_ADDR:-https://127.0.0.1:4646}"
# Nomad's API and RPC use TLS 1.3 with a certificate this script issues (see
# nomad_tls_issue). Readers trust only this CA; ES also pins the server key.
NOMAD_TLS_DIR="${NOMAD_CONFIG_DIR}/tls"
NOMAD_CACERT="${NOMAD_TLS_DIR}/ca.pem"
# Nomad's gossip (serf) traffic is encrypted with the key in this keyring,
# which Nomad reads itself (see nomad_gossip_issue); nomad.hcl names no key.
NOMAD_GOSSIP_KEYRING="${NOMAD_DATA_DIR}/server/serf.keyring"
# A marker in Nomad's root-only data directory: a change that Nomad reads only
# when it starts (its TLS material, its gossip keyring, nomad.hcl) waits for a
# restart. Each such change writes it first, and the restart removes it, so a
# run cut off between the two leaves it and the next run restarts Nomad,
# although that run changes nothing itself (red-team RT66-2).
NOMAD_RESTART_PENDING="${NOMAD_DATA_DIR}/execution-substrate-restart-pending"
NOMAD_MANAGED_MARKER="# Managed by Execution Substrate scripts/70_linux_setup.sh for the single-node workload-zone baseline."
# The supported Nomad enforces ACLs: ES submits only with its own token and
# refuses a Nomad that accepts jobs without one. This script bootstraps the
# ACLs and keeps the management token root-only here; after cloning,
# scripts/nomad_acl_setup.sh creates ES's namespace, policies and tokens.
NOMAD_ACL_DIR="${NOMAD_ACL_DIR:-/etc/execution-substrate/nomad-acl}"
NOMAD_ACL_MANAGEMENT_TOKEN_FILE="${NOMAD_ACL_DIR}/management-token"
NOMAD_LEADER_WAIT_SECONDS=30
# nomad.service runs Nomad as root. While Nomad is down any local account can
# hold its port, so the management token and the bootstrap secret go only to
# a listener that root owns (an interim guard: HTTPS with a pinned server key
# replaces it).
NOMAD_SERVICE_UID=0
NOMAD_CONFIG_CHANGED=0
NOMAD_TLS_ISSUED=0
NOMAD_GOSSIP_ISSUED=0
# 1 until this script has bootstrapped the ACLs of a new Nomad: see
# NOMAD_FIRST_START_ONLY.
NOMAD_FIRST_START=0
NOMAD_SAVED_TOKEN=""
NOMAD_QUALIFY_TOKEN=""
GO_REQUIRED_VERSION="go1.26.12"
GO_DOWNLOAD_BASE_URL="https://go.dev/dl"
GO_PATH_PROFILE="/etc/profile.d/execution-substrate-go.sh"
GO_SELECTED_ARCHIVE=""
GO_SELECTED_SHA256=""
GO_TOOLCHAIN_ARCHIVE_CLEANUP_PATH=""
CURRENT_USER="$(id -un)"
DOCKER_GROUP_CHANGED=0
SUPPORTED_SUBSTRATE_READY=0

cleanup_tempfiles() {
  local path
  for path in "$@"; do
    rm -f "${path}"
  done
}

select_go_toolchain_archive() {
  local machine

  machine="$(uname -m)"
  case "${machine}" in
    x86_64|amd64)
      GO_SELECTED_ARCHIVE="go1.26.12.linux-amd64.tar.gz"
      GO_SELECTED_SHA256="625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f"
      ;;
    aarch64|arm64)
      GO_SELECTED_ARCHIVE="go1.26.12.linux-arm64.tar.gz"
      GO_SELECTED_SHA256="f9d17b1a3568a74cf5ff519f43de64dd6b90460fb0fc875324b3df8aba991428"
      ;;
    *)
      echo "unsupported Linux architecture for Go ${GO_REQUIRED_VERSION}: ${machine}" >&2
      exit 1
      ;;
  esac
}

cleanup_go_toolchain_archive() {
  if [[ -n "${GO_TOOLCHAIN_ARCHIVE_CLEANUP_PATH}" ]]; then
    rm -f -- "${GO_TOOLCHAIN_ARCHIVE_CLEANUP_PATH}"
  fi
}

clear_go_toolchain_archive_cleanup() {
  trap - EXIT
  trap - HUP
  trap - INT
  trap - TERM
  GO_TOOLCHAIN_ARCHIVE_CLEANUP_PATH=""
}

go_toolchain_archive_cleanup_exit() {
  local status="${1:-0}"

  cleanup_go_toolchain_archive
  clear_go_toolchain_archive_cleanup
  exit "${status}"
}

go_toolchain_archive_cleanup_signal() {
  local signal="${1}"

  cleanup_go_toolchain_archive
  clear_go_toolchain_archive_cleanup
  kill -s "${signal}" "$$"
  exit 128
}

require_go_toolchain_archive_cleanup_trap_ownership() {
  local signal

  for signal in EXIT HUP INT TERM; do
    if [[ -n "$(trap -p "${signal}")" ]]; then
      echo "pre-existing ${signal} trap prevents Go archive installation: standalone installer requires exclusive cleanup-trap ownership for the bounded Go archive installation step" >&2
      return 1
    fi
  done
}

register_go_toolchain_archive_cleanup() {
  local archive_path="${1}"

  GO_TOOLCHAIN_ARCHIVE_CLEANUP_PATH="${archive_path}"
  trap 'go_toolchain_archive_cleanup_exit "$?"' EXIT
  trap 'go_toolchain_archive_cleanup_signal HUP' HUP
  trap 'go_toolchain_archive_cleanup_signal INT' INT
  trap 'go_toolchain_archive_cleanup_signal TERM' TERM
}

finish_go_toolchain_archive_cleanup() {
  local status=$?

  cleanup_go_toolchain_archive
  clear_go_toolchain_archive_cleanup
  return "${status}"
}

install_go_toolchain() {
  local archive
  local expected_sha256
  local download_url
  local archive_path
  local observed_sha256
  local observed_version

  archive="${GO_SELECTED_ARCHIVE}"
  expected_sha256="${GO_SELECTED_SHA256}"
  if [[ -z "${archive}" || -z "${expected_sha256}" ]]; then
    echo "Go ${GO_REQUIRED_VERSION} archive selection preflight did not run" >&2
    exit 1
  fi

  require_go_toolchain_archive_cleanup_trap_ownership

  download_url="${GO_DOWNLOAD_BASE_URL}/${archive}"
  archive_path="$(mktemp)"
  register_go_toolchain_archive_cleanup "${archive_path}"
  echo "==> Installing official Go ${GO_REQUIRED_VERSION} from ${download_url}"
  if ! curl --fail --location --silent --show-error -o "${archive_path}" "${download_url}"; then
    echo "failed to download official Go archive ${archive}" >&2
    exit 1
  fi

  observed_sha256="$(sha256sum "${archive_path}" | awk '{print $1}')"
  if [[ "${observed_sha256}" != "${expected_sha256}" ]]; then
    echo "Go archive digest mismatch for ${archive}: expected ${expected_sha256} observed ${observed_sha256}" >&2
    exit 1
  fi

  sudo rm -rf /usr/local/go
  sudo mkdir -p /usr/local
  sudo tar -C /usr/local -xzf "${archive_path}"

  printf '%s\n' 'export PATH="/usr/local/go/bin:${PATH}"' | sudo tee "${GO_PATH_PROFILE}" >/dev/null
  sudo chmod 0644 "${GO_PATH_PROFILE}"
  export PATH="/usr/local/go/bin:${PATH}"

  observed_version="$(env GOTOOLCHAIN=local go version 2>/dev/null | awk '{print $3}' || true)"
  if [[ "${observed_version}" != "${GO_REQUIRED_VERSION}" ]]; then
    echo "unsupported Go toolchain: expected ${GO_REQUIRED_VERSION}, observed ${observed_version:-unavailable}" >&2
    exit 1
  fi
  finish_go_toolchain_archive_cleanup
}

ensure_user_in_docker_group() {
  if id -nG "${CURRENT_USER}" | tr ' ' '\n' | grep -qx "docker"; then
    echo "==> Reusing existing docker group membership for ${CURRENT_USER}"
    return 0
  fi

  echo "==> Adding ${CURRENT_USER} to the docker group"
  sudo usermod -aG docker "${CURRENT_USER}"
  DOCKER_GROUP_CHANGED=1
}

# BEGIN nomad_release (scripts/remote_alpha_host_updates.sh and the tests run these functions on their own)
# The one Nomad this repository supports: the release that CI tests ES
# against, from HashiCorp's archive, checked against the SHA-256 below, which
# comes from the release's own SHA256SUMS file. It is not HashiCorp's apt
# package: that package has no version here, restarts Nomad whenever apt
# upgrades it, and gives /etc/nomad.d, which root's Nomad reads, to another
# account each time.
NOMAD_RELEASE="2.1.1"
NOMAD_BINARY="/usr/local/bin/nomad"
NOMAD_UNIT_PATH="/etc/systemd/system/nomad.service"

# nomad_release_fetch <folder>: download the release for this machine into
# <folder>, check it, and unpack its nomad there.
nomad_release_fetch() {
  local dir=$1
  local arch
  local sha256

  case "$(uname -m)" in
    x86_64|amd64)
      arch="amd64"
      sha256="073084f7690fdaea756ff1eff8b669b25c3a6c17778f19ae0c47606973ed3f39"
      ;;
    aarch64|arm64)
      arch="arm64"
      sha256="ed7222af2f9b924262a8c4e053688ad9e7a7c82fa9485d6d147261072b3b8d50"
      ;;
    *)
      echo "nomad: no release of Nomad ${NOMAD_RELEASE} is pinned for $(uname -m)" >&2
      return 1
      ;;
  esac
  curl --fail --location --proto =https --silent --show-error -o "${dir}/nomad.zip" \
    "https://releases.hashicorp.com/nomad/${NOMAD_RELEASE}/nomad_${NOMAD_RELEASE}_linux_${arch}.zip" || return 1
  if [[ "$(sha256sum "${dir}/nomad.zip" | awk '{print $1}')" != "${sha256}" ]]; then
    echo "nomad: the archive of Nomad ${NOMAD_RELEASE} for ${arch} does not have its pinned SHA-256 ${sha256}" >&2
    return 1
  fi
  unzip -q "${dir}/nomad.zip" nomad -d "${dir}"
}

# nomad_service_unit: print nomad.service, with the settings of HashiCorp's
# own unit. Nomad runs as root, which its client needs.
nomad_service_unit() {
  cat <<EOF
# Managed by Execution Substrate scripts/70_linux_setup.sh.
[Unit]
Description=Nomad
Documentation=https://developer.hashicorp.com/nomad/docs
Wants=network-online.target
After=network-online.target

[Service]
User=root
Group=root
Type=notify
EnvironmentFile=-/etc/nomad.d/nomad.env
ExecStart=${NOMAD_BINARY} agent -config /etc/nomad.d
ExecReload=/bin/kill -HUP \$MAINPID
KillMode=process
KillSignal=SIGINT
Restart=on-failure
RestartSec=2
LimitNOFILE=65536
LimitNPROC=infinity
TasksMax=infinity
OOMScoreAdjust=-1000

[Install]
WantedBy=multi-user.target
EOF
}
# END nomad_release

# Root runs the Nomad at NOMAD_BINARY, so only root may be able to change the
# file, or a folder above it. remote_alpha_host_updates.sh refuses a host
# where that is not so.
nomad_binary_is_roots() {
  local path="${NOMAD_BINARY}"
  local type="f"
  local advice="Remove it (sudo rm ${path})"

  while :; do
    if [[ -e "${path}" || -L "${path}" ]] && [[ -z "$(find "${path}" -prune -type "${type}" -user 0 ! -perm -020 ! -perm -002)" ]]; then
      echo "nomad: ${path} is a link, or someone other than root can change it, and root runs ${NOMAD_BINARY}. ${advice} and rerun this script." >&2
      return 1
    fi
    [[ "${path}" != / ]] || return 0
    path="$(dirname -- "${path}")"
    type="d"
    advice="Put a folder there that only root can change (sudo chown root:root ${path} && sudo chmod go-w ${path})"
  done
}

# nomad_unit_files_are_roots [unit file]: fail, and say why, when someone other
# than root can change what systemd runs, as root, for nomad.service, or when
# systemctl enable would do more than start it with a target. The unit file
# named is one that this script is about to replace. The functions are those of
# scripts/internal/remote_alpha_service_unit_files.py, word for word, because
# this script runs before there is a clone; a test holds the two together.
nomad_unit_files_are_roots() {
  local shown
  local searched

  shown="$(systemctl show nomad.service -p Names -p FragmentPath -p DropInPaths)" || return 1
  searched="$(systemctl show -p UnitPath --value)" || return 1
  sudo python3 -I - nomad.service "${shown}" "${searched}" "${1:-}" <<'PY'
import errno
import os
import re
import shlex
import stat as statmod
import sys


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


unit, shown, searched, own_file = sys.argv[1:]
problem = unit_file_problem(unit, shown, searched, own_file=own_file, enables=True)
if problem:
    raise SystemExit(f"nomad: {problem}")
PY
}

# Install the pinned Nomad and its unit. A host that has another Nomad keeps
# it and the setup stops: an upgrade needs a backup of Nomad's state, which
# cannot go back to an older version, and a Nomad at another place is one that
# this script did not install.
install_nomad_release() {
  local installed
  local work

  nomad_binary_is_roots || return 1
  nomad_unit_files_are_roots "${NOMAD_UNIT_PATH}" || return 1
  if ! installed="$(command -v nomad)"; then
    echo "==> Installing Nomad ${NOMAD_RELEASE}"
    work="$(mktemp -d)"
    if ! nomad_release_fetch "${work}"; then
      rm -rf -- "${work}"
      return 1
    fi
    sudo install -o root -g root -m 0755 "${work}/nomad" "${NOMAD_BINARY}"
    rm -rf -- "${work}"
  elif [[ "${installed}" != "${NOMAD_BINARY}" ]]; then
    echo "nomad: this host already has a Nomad at ${installed}, and this script puts it at ${NOMAD_BINARY} only. Use a fresh host, or remove that Nomad with /etc/nomad.d and /opt/nomad, which ends every job it knows, and rerun this script." >&2
    return 1
  elif [[ "$(nomad version | head -n 1)" != "Nomad v${NOMAD_RELEASE}" ]]; then
    echo "nomad: this host already has $(nomad version | head -n 1) at ${installed}. Move it to Nomad ${NOMAD_RELEASE} with 'sudo scripts/remote_alpha_host_updates.sh upgrade-nomad', from a clone that root owns, and rerun this script." >&2
    return 1
  fi
  # A new file of root's, whoever's file was there.
  work="$(mktemp -d)" || return 1
  if ! nomad_service_unit >"${work}/nomad.service" ||
    ! sudo install -o root -g root -m 0644 "${work}/nomad.service" "${NOMAD_UNIT_PATH}"; then
    rm -rf -- "${work}"
    return 1
  fi
  rm -rf -- "${work}"
  sudo systemctl daemon-reload || return 1
  # systemd knows only now of what changed on disk since its last reload.
  nomad_unit_files_are_roots
}

# BEGIN nomad_tls (the tests run these functions on their own)
# Nomad's HTTPS identity: a server certificate for server.global.nomad,
# localhost, 127.0.0.1 and ::1, signed by a CA that signs nothing else. The CA's
# key exists only while the certificate is issued, so no other certificate can
# chain to ca.pem. ES pins the server certificate's public key as well.
NOMAD_TLS_SERVER_NAME="server.global.nomad"
NOMAD_TLS_VALID_DAYS=825
NOMAD_TLS_RENEW_DAYS=30

# nomad_tls_issue <dir>: write ca.pem, server.pem (0644) and server-key.pem
# (0600) into <dir>, owned by the user who runs it (root on a host).
nomad_tls_issue() {
  local dir=$1
  local work
  local status=0

  work="$(umask 077 && mktemp -d)" || return 1
  # Each step stops the subshell on failure (set -e does not apply inside a
  # subshell whose status is tested).
  (
    umask 077
    cd "${work}" || exit 1
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca-key.pem || exit 1
    openssl req -x509 -new -key ca-key.pem -sha256 -days "${NOMAD_TLS_VALID_DAYS}" \
      -subj "/CN=Execution Substrate Nomad CA" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
      -addext "keyUsage=critical,keyCertSign" \
      -addext "subjectKeyIdentifier=hash" \
      -out ca.pem || exit 1
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server-key.pem || exit 1
    openssl req -new -key server-key.pem -subj "/CN=${NOMAD_TLS_SERVER_NAME}" -out server.csr || exit 1
    printf '%s\n' \
      "basicConstraints=critical,CA:FALSE" \
      "keyUsage=critical,digitalSignature" \
      "extendedKeyUsage=serverAuth,clientAuth" \
      "subjectAltName=DNS:${NOMAD_TLS_SERVER_NAME},DNS:localhost,IP:127.0.0.1,IP:::1" \
      "subjectKeyIdentifier=hash" \
      "authorityKeyIdentifier=keyid" >server.ext || exit 1
    serial="$(openssl rand -hex 16)" || exit 1
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -set_serial "0x${serial}" \
      -days "${NOMAD_TLS_VALID_DAYS}" -sha256 -extfile server.ext -out server.pem 2>/dev/null || exit 1
    rm -f ca-key.pem || exit 1
    openssl verify -CAfile ca.pem -purpose sslserver server.pem >/dev/null || exit 1
    # A link at the folder or at a file's name is not followed: the folder is
    # refused, and mv -T replaces a link at a name with the new file.
    if [[ -L "${dir}" ]]; then
      echo "nomad tls: ${dir} is a link; refusing to write Nomad's key through it" >&2
      exit 1
    fi
    mkdir -p "${dir}" && chmod 0755 "${dir}" || exit 1
    chmod 0644 ca.pem server.pem && chmod 0600 server-key.pem || exit 1
    # Replace the key first and the CA last: a reader that sees the new CA
    # also finds the certificate it signed.
    mv -fT server-key.pem "${dir}/server-key.pem" || exit 1
    mv -fT server.pem "${dir}/server.pem" || exit 1
    mv -fT ca.pem "${dir}/ca.pem" || exit 1
  ) || status=$?
  rm -rf "${work}"
  return "${status}"
}

# nomad_tls_material_ok <dir>: succeed when <dir> holds, owned by the user
# who runs it, a server certificate for Nomad's names that ca.pem signed, the
# matching key (mode 0600), and at least NOMAD_TLS_RENEW_DAYS of validity.
nomad_tls_material_ok() {
  local dir=$1
  local file
  local check

  for file in ca.pem server.pem server-key.pem; do
    [[ -f "${dir}/${file}" && ! -L "${dir}/${file}" && -O "${dir}/${file}" ]] || return 1
  done
  [[ "$(stat -c '%a' "${dir}/server-key.pem")" == "600" ]] || return 1
  openssl verify -CAfile "${dir}/ca.pem" -purpose sslserver "${dir}/server.pem" >/dev/null 2>&1 || return 1
  openssl x509 -in "${dir}/server.pem" -noout -checkend "$((NOMAD_TLS_RENEW_DAYS * 86400))" >/dev/null 2>&1 || return 1
  # One name per call: openssl x509 honours only the last -checkip given.
  for check in "-checkhost ${NOMAD_TLS_SERVER_NAME}" "-checkhost localhost" "-checkip 127.0.0.1" "-checkip ::1"; do
    # shellcheck disable=SC2086 # option and name split on purpose
    [[ "$(openssl x509 -in "${dir}/server.pem" -noout ${check} 2>/dev/null)" == *" does match certificate" ]] || return 1
  done
  [[ "$(openssl x509 -in "${dir}/server.pem" -noout -pubkey 2>/dev/null)" == \
    "$(openssl pkey -in "${dir}/server-key.pem" -pubout 2>/dev/null)" ]] || return 1
}

# nomad_tls_spki_sha256 <certificate>: print the lowercase hex SHA-256 of the
# certificate's public key (SubjectPublicKeyInfo), the value ES pins in
# nomad.server_spki_sha256.
nomad_tls_spki_sha256() {
  local digest
  digest="$(openssl x509 -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r)" || return 1
  printf '%s\n' "${digest%% *}"
}

# nomad_tls_as_root <function> <args...>: run one of the functions above as
# root, so Nomad's key is created and read only by root.
nomad_tls_as_root() {
  sudo bash -c "set -euo pipefail; $(declare -p NOMAD_TLS_SERVER_NAME NOMAD_TLS_VALID_DAYS NOMAD_TLS_RENEW_DAYS); $(declare -f nomad_tls_issue nomad_tls_material_ok nomad_tls_spki_sha256); \"\$@\"" nomad-tls "$@"
}
# END nomad_tls

# nomad_needs_restart: record, before a change that Nomad reads only when it
# starts, that Nomad must restart (NOMAD_RESTART_PENDING); restart_nomad
# restarts it and removes the record. The record is written only as a new
# file: whatever is at its name is removed first (a link, not its target), and
# set -C creates the name exclusively, so a link the data folder's former
# owner left there is not followed.
nomad_needs_restart() {
  sudo sh -c 'umask 077 && rm -f -- "$1" && set -C && : >"$1"' sh "${NOMAD_RESTART_PENDING}" || return 1
  NOMAD_CONFIG_CHANGED=1
}

# restart_nomad: restart nomad.service when this run, or an earlier one that
# was cut off before its restart, changed what Nomad reads when it starts;
# then remove the record. A failed restart keeps the record for the next run.
restart_nomad() {
  if [[ "${NOMAD_CONFIG_CHANGED}" != "1" ]] && ! sudo test -e "${NOMAD_RESTART_PENDING}"; then
    return 0
  fi
  if ! sudo systemctl restart nomad; then
    echo "nomad: failed to restart nomad.service after its config changed" >&2
    return 1
  fi
  sudo rm -f -- "${NOMAD_RESTART_PENDING}"
}

# Keep Nomad's TLS material while it is sound and has at least
# NOMAD_TLS_RENEW_DAYS left; otherwise issue new material, which changes the
# key ES pins (nomad.server_spki_sha256) and restarts Nomad.
install_nomad_tls_material() {
  if nomad_tls_as_root nomad_tls_material_ok "${NOMAD_TLS_DIR}"; then
    echo "nomad tls: keeping the certificate in ${NOMAD_TLS_DIR}"
    return 0
  fi
  echo "==> Issuing Nomad's TLS certificate in ${NOMAD_TLS_DIR}"
  nomad_needs_restart
  nomad_tls_as_root nomad_tls_issue "${NOMAD_TLS_DIR}"
  NOMAD_TLS_ISSUED=1
}

# BEGIN nomad_gossip (the tests run these functions on their own)
# Nomad's gossip key. Without one, Nomad's serf port accepts any process that
# reaches it as a peer: a local account can start its own Nomad server, join,
# and be listed as a member and a raft non-voter (red-team RT60-1). Nomad
# reads the key from <data_dir>/server/serf.keyring, a JSON list of base64
# AES keys whose first is in use, when it starts. Written there before Nomad
# starts, the keyring is the only copy of the key, and nomad.hcl stays free
# of secrets.

# nomad_gossip_issue <keyring>: write a keyring holding one new 32-byte key,
# mode 0600 and owned by the user who runs it (root on a host), replacing any
# keyring file there, or a link there (not what it points to). A folder there
# is refused. The keyring's own folder is created 0700 if it is missing, and
# refused unless nomad_gossip_folder_ok accepts it, before anything is
# written. A hangup, interrupt or termination before the keyring is in place
# leaves no temporary file behind.
nomad_gossip_issue() {
  local keyring=$1
  local dir
  local tmp
  local key

  dir="$(dirname "${keyring}")"
  if [[ ! -e "${dir}" && ! -L "${dir}" ]]; then
    (umask 077 && mkdir -p "${dir}") || return 1
  fi
  nomad_gossip_folder_ok "${dir}" || return 1
  key="$(openssl rand -base64 32)" || return 1
  (LC_ALL=C; [[ "${key}" =~ ^[A-Za-z0-9+/]{43}=$ ]]) || return 1
  # The temporary file is in the keyring's folder, so the key never leaves it
  # and the rename below is atomic. mktemp -u only chooses its name; the file
  # is created below, after the traps that remove it.
  tmp="$(mktemp -u "${dir}/.serf.keyring.XXXXXX")" || return 1
  # A subshell holds the traps, so the caller's own traps stay as they are.
  # On a hangup, interrupt or termination each removes the temporary file and
  # ends the subshell with that signal's status (129, 130, 143). The file is
  # created only once all three are set, and from then on the subshell runs
  # no command substitution: a signal that reaches bash while it starts one
  # can keep the trap from running. With noclobber the file is created
  # exclusively (O_EXCL), 0600 under umask 077, and a regular file already
  # there is refused and kept; the key goes in only once the mode is checked.
  # GNU mv's -T (like GNU stat's -c) renames onto the path itself: without
  # it, a folder there would take the file in.
  if ! (
    trap 'rm -f -- "${tmp}"; exit 129' HUP
    trap 'rm -f -- "${tmp}"; exit 130' INT
    trap 'rm -f -- "${tmp}"; exit 143' TERM
    umask 077
    set -C
    : >"${tmp}" || exit 1
    if ! { stat -c '%a' "${tmp}" | grep -qx 600 && printf '["%s"]' "${key}" >|"${tmp}" && mv -fT "${tmp}" "${keyring}"; }; then
      rm -f -- "${tmp}"
      exit 1
    fi
  ); then
    return 1
  fi
}

# nomad_gossip_folder_ok <folder>: succeed when <folder> is a folder, not a
# link, owned by the user who runs it (root on a host), that neither its group
# nor others can write; otherwise say so and fail. Whoever can write in the
# keyring's folder can put a file of their own where the key is about to be
# written and read the key, make root write the key through a link, or replace
# the keyring once it has been checked (red-team RT66-1). Nomad makes the
# folder 0755 and the issuer 0700; a Nomad that once ran as another account
# may have left it that account's.
nomad_gossip_folder_ok() {
  local folder=$1

  if [[ -L "${folder}" || ! -d "${folder}" || ! -O "${folder}" ]] ||
    ! stat -c '%a' "${folder}" | grep -Eqx '[0-7]?[0-7][0145][0145]'; then
    echo "nomad gossip: ${folder} is not a folder of $(id -un)'s that only $(id -un) can write, so nothing was written there; a Nomad that ran as another account may have left it so: make it $(id -un)'s with mode 0700 and rerun" >&2
    return 1
  fi
}

# nomad_gossip_keyring_ok <keyring>: succeed when <keyring> is a regular file
# owned by the user who runs it, mode 0600, holding a JSON list of one or
# more base64 32-byte keys, in a folder that nomad_gossip_folder_ok accepts.
nomad_gossip_keyring_ok() {
  local keyring=$1

  nomad_gossip_folder_ok "$(dirname "${keyring}")" 2>/dev/null || return 1
  [[ -f "${keyring}" && ! -L "${keyring}" && -O "${keyring}" ]] || return 1
  [[ "$(stat -c '%a' "${keyring}")" == "600" ]] || return 1
  python3 -I - "${keyring}" <<'PY'
import base64
import binascii
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        keys = json.load(handle)
    sound = isinstance(keys, list) and len(keys) > 0 and all(
        isinstance(key, str) and len(base64.b64decode(key, validate=True)) == 32 for key in keys
    )
except (OSError, ValueError, binascii.Error):
    sound = False
raise SystemExit(0 if sound else 1)
PY
}

# nomad_gossip_as_root <function> <args...>: run one of the functions above as
# root, so Nomad's gossip key is created and read only by root.
nomad_gossip_as_root() {
  sudo bash -c "set -euo pipefail; $(declare -f nomad_gossip_folder_ok nomad_gossip_issue nomad_gossip_keyring_ok); \"\$@\"" nomad-gossip "$@"
}
# END nomad_gossip

# Keep Nomad's gossip keyring while it is sound; otherwise write a new one and
# restart Nomad, which then encrypts its gossip. A single server has no peer
# that still needs the old key.
install_nomad_gossip_keyring() {
  if nomad_gossip_as_root nomad_gossip_keyring_ok "${NOMAD_GOSSIP_KEYRING}"; then
    echo "nomad gossip: keeping the keyring in ${NOMAD_GOSSIP_KEYRING}"
    return 0
  fi
  echo "==> Writing Nomad's gossip keyring in ${NOMAD_GOSSIP_KEYRING}"
  nomad_needs_restart
  nomad_gossip_as_root nomad_gossip_issue "${NOMAD_GOSSIP_KEYRING}"
  NOMAD_GOSSIP_ISSUED=1
}

# nomad_folder_take_back <mode> <folder>: make <folder> (or keep it) a folder
# root owns, with <mode> and no ACL. HashiCorp's package gives Nomad's folders
# to the nomad account on each install or upgrade, and an account may set an
# ACL on a folder it owns. install -d takes the owner and the mode back but
# keeps the ACL. A default ACL overrides the umask of every file root then
# creates in the folder: a new nomad.hcl would be that account's to write
# from its creation, and a handle opened before a later chmod keeps writing.
# An access ACL keeps entries for the account on the folder itself. Both are
# the folder's system.posix_acl_* attributes, so removing them needs no acl
# package, and removing the access ACL keeps the mode install -d set. They
# are removed only after install -d has made root the owner: until then the
# former owner may set them again, and it can watch the folder for the
# removal. Once root owns the folder, no other account can set one. Each
# removal is reported, since only an account that owned the folder sets one;
# the setup stops when it cannot read or remove them.
nomad_folder_take_back() {
  sudo install -d -o root -g root -m "$1" "$2"
  sudo python3 -I - "$2" <<'PY'
import os
import sys

folder = sys.argv[1]
try:
    present = os.listxattr(folder)
    for name, acl in (("system.posix_acl_default", "default ACL"), ("system.posix_acl_access", "access ACL")):
        if name in present:
            os.removexattr(folder, name)
            print(f"nomad: removed the {acl} that was left on {folder}")
except OSError as error:
    sys.exit(f"nomad: cannot remove the ACLs of {folder}: {error}")
PY
}

# nomad_config_files_take_back <folder>: make each file in <folder> that
# Nomad's unit reads as root the caller's (root's, under sudo), with no write
# for group or others and no ACL. HashiCorp's nomad.service reads nomad.env
# as its EnvironmentFile and runs `nomad agent -config /etc/nomad.d`, which
# loads each *.hcl and *.json there, names that look hidden (".x.hcl") or
# temporary ("#x.hcl") included: it skips only folders and an editor's ".#"
# lock files, so those are all this skips. The package's postinst gives them
# all to the nomad account (chown -R) on each install or upgrade. Once the folder is root's
# (nomad_folder_take_back), no other account can add, rename or replace an
# entry in it, but one can still write a file it owns, or through a handle it
# opened before. So each such file is copied into a new file that is renamed
# over the old one, which an old handle no longer reaches. Its contents are
# kept, so Nomad's config does not change and needs no restart; each
# take-back is reported, so that the operator can check what the file sets;
# a name that is not plain printable ASCII is shown quoted and escaped, so
# that it cannot forge a line of the report.
# An entry with such a name that is neither a regular file nor a folder (a
# link, say) stops the setup. nomad.hcl is left to nomad_config_write, which
# writes it new. As there, Nomad does not load the temporary name, and
# nothing is synced: a run killed part way leaves the old file or the new
# one at the name, perhaps with the temporary name beside it, and a rerun
# removes that name first and takes back what is left.
nomad_config_files_take_back() {
  sudo python3 -I - "$1" <<'PY'
import os
import stat
import sys

folder = sys.argv[1]
uid, gid = os.getuid(), os.getgid()


def shown(path):
    # The former owner chose the names: one that is not plain printable
    # ASCII (a newline, say, which could forge a line of this report) is
    # shown quoted, with Python's escapes.
    return path if path.isascii() and path.isprintable() else ascii(path)


try:
    for name in sorted(os.listdir(folder)):
        if name == "nomad.hcl" or name.startswith(".#"):
            continue
        if name != "nomad.env" and not name.endswith((".hcl", ".json")):
            continue
        path = os.path.join(folder, name)
        st = os.lstat(path)
        if stat.S_ISDIR(st.st_mode):
            continue
        if not stat.S_ISREG(st.st_mode):
            sys.exit(f"nomad: {shown(path)} is not a regular file, and Nomad's unit reads it as root; "
                     "remove it, or put a regular file there, and rerun")
        mode = stat.S_IMODE(st.st_mode) & 0o755
        attributes = os.listxattr(path)
        acl = "system.posix_acl_access" in attributes or "system.posix_acl_default" in attributes
        if (st.st_uid, st.st_gid) == (uid, gid) and stat.S_IMODE(st.st_mode) == mode and not acl:
            continue
        source = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            opened = os.fstat(source)
            if (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
                sys.exit(f"nomad: {shown(path)} changed while it was taken back; rerun")
            chunks = []
            while chunk := os.read(source, 65536):
                chunks.append(chunk)
        finally:
            os.close(source)
        tmp = path + ".execution-substrate-new"
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        target = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            data = memoryview(b"".join(chunks))
            while data:
                data = data[os.write(target, data):]
            os.fchown(target, uid, gid)
            os.fchmod(target, mode)
        finally:
            os.close(target)
        os.rename(tmp, path)
        was = f"uid {st.st_uid}, gid {st.st_gid}, {stat.S_IMODE(st.st_mode):04o}" + (", with an ACL" if acl else "")
        print(f"nomad: took {shown(path)} back ({was}); Nomad's unit reads it as root, so check what it sets")
except OSError as error:
    sys.exit(f"nomad: cannot take back the files Nomad reads in {folder}: {error}")
PY
}

# nomad_config_write <path>: write standard input to <path> as a new file,
# root:root 0640, and rename it into place. HashiCorp's package gives
# /etc/nomad.d and everything in it to the nomad account on each install or
# upgrade; a link left at <path> is replaced, not followed, and a handle kept
# open on the old file no longer reaches the config. The folder holds no
# default ACL (nomad_folder_take_back), so the umask decides the mode at
# creation, and chmod sets 0640 whatever the umask. Nomad loads only *.hcl
# and *.json from the folder, so it never reads the temporary name.
nomad_config_write() {
  local tmp="$1.execution-substrate-new"
  if ! sudo sh -c 'umask 027 && rm -f -- "$1" && set -C && cat >"$1" && chmod 0640 -- "$1" && mv -fT -- "$1" "$2"' sh "${tmp}" "$1"; then
    sudo rm -f -- "${tmp}" || true
    echo "nomad: could not write $1" >&2
    return 1
  fi
}

# A new Nomad answers only this script until the script has bootstrapped its
# ACLs: nomad.hcl then asks each HTTPS client for a certificate of Nomad's CA.
# The only one is Nomad's own, whose key root alone can read. A run that stops
# before the bootstrap, or is cut off, leaves Nomad that way, and the next run
# goes on from there (finish_nomad_first_start).
NOMAD_OPEN_TO_CLIENTS="  verify_https_client    = false"
NOMAD_FIRST_START_ONLY="  verify_https_client    = true"

install_nomad_service_config() {
  local backup_suffix

  echo "==> Installing supported single-node Nomad service config"
  # Nomad runs as root, so only root may change what it reads or keeps
  # (audit INF-16): its config directory and data directory (Raft state and
  # the keyring) are root-owned.
  nomad_folder_take_back 0755 "${NOMAD_CONFIG_DIR}"
  nomad_config_files_take_back "${NOMAD_CONFIG_DIR}"
  nomad_folder_take_back 0700 "${NOMAD_DATA_DIR}"
  # The package leaves /etc/nomad.d to the nomad account, which can put a link
  # at the TLS folder; install -d would re-own and re-mode the link's target
  # and the issuer would write Nomad's key there. Now that only root can
  # change /etc/nomad.d, the link is removed and a folder made in its place.
  if sudo test -L "${NOMAD_TLS_DIR}"; then
    echo "nomad tls: ${NOMAD_TLS_DIR} is a link; replacing it with a folder"
    sudo rm -f -- "${NOMAD_TLS_DIR}"
  fi
  nomad_folder_take_back 0755 "${NOMAD_TLS_DIR}"
  install_nomad_tls_material
  install_nomad_gossip_keyring

  # A Nomad without state is new. This looks before it reads nomad.hcl, because
  # a second run at the same time may write that and start Nomad.
  if ! sudo test -e "${NOMAD_DATA_DIR}/server/raft"; then
    NOMAD_FIRST_START=1
  fi

  # nomad.hcl is read, and backed up, only when it is a regular file and not a
  # link; a link there is replaced by the new file without being followed.
  # The backup is copied onto its own name (-T): a link there is replaced,
  # even one to a folder, and a folder there stops the setup before it
  # records a restart or writes nomad.hcl (the folders are root's by then).
  local previous_config=""
  local config=""
  if sudo test -L "${NOMAD_CONFIG_PATH}"; then
    echo "nomad: ${NOMAD_CONFIG_PATH} is a link; replacing it with the config without following it"
  elif sudo test -f "${NOMAD_CONFIG_PATH}"; then
    if ! sudo grep -Fq "${NOMAD_MANAGED_MARKER}" "${NOMAD_CONFIG_PATH}"; then
      backup_suffix="$(date +%Y%m%d%H%M%S)"
      echo "Backing up existing Nomad config to ${NOMAD_CONFIG_BACKUP_PATH}.${backup_suffix}"
      if ! sudo cp -T --remove-destination -- "${NOMAD_CONFIG_PATH}" "${NOMAD_CONFIG_BACKUP_PATH}.${backup_suffix}"; then
        echo "nomad: could not back up ${NOMAD_CONFIG_PATH} to ${NOMAD_CONFIG_BACKUP_PATH}.${backup_suffix}; remove what is at that name and rerun" >&2
        return 1
      fi
    fi
    previous_config="$(sudo cat -- "${NOMAD_CONFIG_PATH}")"
  fi

  config="$(cat <<EOF
${NOMAD_MANAGED_MARKER}
data_dir = "${NOMAD_DATA_DIR}"
bind_addr = "127.0.0.1"

acl {
  enabled = true
}

server {
  enabled = true
  bootstrap_expect = 1
  # Gossip is encrypted with the key in ${NOMAD_GOSSIP_KEYRING}, which this
  # script writes (root, 0600) and Nomad reads when it starts.
  # Nomad keeps a finished job for 24 hours (its default is 4): status and
  # cancel answer from the job, and the reliable-submit retention window must
  # be longer. The job holds the caller's env and argv, so neither may carry
  # a secret (.docs/execution_lifecycle/contracts.md section 5).
  job_gc_threshold = "24h"
}

client {
  enabled = true
  servers = ["127.0.0.1"]
  # Nomad gives the node its host network from loopback, where it already
  # binds and advertises. ES jobs ask for no ports and need only that host
  # network to exist, and loopback exists whether the host is on Wi-Fi or a
  # cable. Without this line Nomad takes the default route's interface and
  # does not start while there is none (Wi-Fi not up yet); pinned to a wired
  # port, the node has no host network while the cable is out, and every ES
  # job fails to place ("missing network").
  network_interface = "lo"
  options = {
    "driver.allowlist" = "docker"
  }
}

# ES runs every task through its runtime helper on the Docker driver, so only
# that driver is enabled and the Docker plugin is limited (audit INF-02): no
# privileged containers, and only the capabilities the helper uses to prepare
# a run and drop to the workload user. ES's bind mounts need volumes enabled.
# Runtime profile images must survive image garbage collection.
plugin "docker" {
  config {
    allow_privileged = false
    allow_caps       = ["chown", "dac_override", "fowner", "kill", "setgid", "setuid", "setpcap"]

    volumes {
      enabled = true
    }

    gc {
      image = false
    }
  }
}

ports {
  http = 4646
  rpc  = 4647
  serf = 4648
}

advertise {
  http = "127.0.0.1:4646"
  rpc  = "127.0.0.1:4647"
  serf = "127.0.0.1:4648"
}

# HTTPS and RPC over TLS 1.3 only, with the certificate this script issues.
# Clients authenticate with ACL tokens, not certificates.
tls {
  http = true
  rpc  = true

  ca_file   = "${NOMAD_TLS_DIR}/ca.pem"
  cert_file = "${NOMAD_TLS_DIR}/server.pem"
  key_file  = "${NOMAD_TLS_DIR}/server-key.pem"

  verify_server_hostname = true
  verify_https_client    = false
  tls_min_version        = "tls13"
}
EOF
)"
  # A Nomad that ran without ACLs counts as new, and so does one whose first
  # start an earlier run did not finish.
  if [[ $'\n'"${previous_config}"$'\n' != *$'\nacl {\n  enabled = true\n}\n'* ||
    $'\n'"${previous_config}"$'\n' == *$'\n'"${NOMAD_FIRST_START_ONLY}"$'\n'* ]]; then
    NOMAD_FIRST_START=1
  fi
  if [[ "${NOMAD_FIRST_START}" == "1" ]]; then
    config="${config/"${NOMAD_OPEN_TO_CLIENTS}"/"${NOMAD_FIRST_START_ONLY}"}"
  fi
  if [[ "${config}" != "${previous_config}" ]]; then
    nomad_needs_restart
  fi
  printf '%s\n' "${config}" | nomad_config_write "${NOMAD_CONFIG_PATH}"
}

# BEGIN nomad_acl_bootstrap (the tests run these functions on their own)
# nomad_curl <curl args...>: HTTPS to Nomad only, TLS 1.3, trusting only
# Nomad's CA, with no proxy; waits at most 5 seconds to connect and 10
# seconds for the whole request. During Nomad's first start root shows Nomad's
# own certificate; sudo passes on standard input, but no other open file.
nomad_curl() {
  local -a curl=(curl)
  if [[ "${NOMAD_FIRST_START}" == "1" ]]; then
    curl=(sudo curl --cert "${NOMAD_TLS_DIR}/server.pem" --key "${NOMAD_TLS_DIR}/server-key.pem")
  fi
  "${curl[@]}" --noproxy '*' --proto =https --tlsv1.3 --cacert "${NOMAD_CACERT}" --capath /dev/null \
    --connect-timeout 5 --max-time 10 "$@"
}

# require_nomad_listener: every socket listening where NOMAD_HTTP_ADDR points
# (127.0.0.1, or a wildcard address, on its port) belongs to NOMAD_SERVICE_UID.
# It reads the kernel's TCP tables, whose addresses are hex words in host byte
# order; the supported hosts (x86_64, aarch64) are little-endian.
require_nomad_listener() {
  # The address check below matches in the C locale, where [0-9] is ASCII.
  local LC_ALL=C
  local port
  local -a tables=()
  local table

  if [[ ! "${NOMAD_HTTP_ADDR}" =~ ^https://127\.0\.0\.1:([0-9]{1,5})/?$ ]]; then
    echo "nomad acl: ${NOMAD_HTTP_ADDR} is not https://127.0.0.1:<port>, so its listener cannot be checked; nothing was sent" >&2
    return 1
  fi
  port="$(printf '%04X' "$((10#${BASH_REMATCH[1]}))")"
  for table in /proc/net/tcp /proc/net/tcp6; do
    [[ -r "${table}" ]] && tables+=("${table}")
  done
  if (( ${#tables[@]} == 0 )) || ! awk -v port="${port}" -v want="${NOMAD_SERVICE_UID}" '
    FNR == 1 { next }
    $4 == "0A" {
      split($2, endpoint, ":")
      if (endpoint[2] != port) next
      if (endpoint[1] == "0100007F" || endpoint[1] == "00000000" ||
          endpoint[1] == "00000000000000000000000000000000" ||
          endpoint[1] == "0000000000000000FFFF00000100007F") {
        found = 1
        if ($8 != want) other = 1
      }
    }
    END { exit !(found && !other) }
  ' "${tables[@]}"; then
    echo "nomad acl: the listener on ${NOMAD_HTTP_ADDR} is missing or not owned by Nomad's user (uid ${NOMAD_SERVICE_UID}); another local account may hold Nomad's port while Nomad is down, so nothing was sent" >&2
    return 1
  fi
}

# nomad_token_curl <token> <curl args...>: the token reaches curl as a
# configuration on its standard input, never through a command line, and only
# a listener that Nomad's user owns.
nomad_token_curl() {
  local token=$1
  shift
  require_nomad_listener || return 1
  nomad_curl --config - "$@" <<<"header = \"X-Nomad-Token: ${token}\""
}

# nomad_token_has_form <text>: <text> is one Nomad token.
nomad_token_has_form() {
  local LC_ALL=C
  [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
}

# nomad_management_token_write <path>: write standard input, a new token, to
# <path>, root-only (0600), unless something is there: that may hold the only
# copy of a token that Nomad knows. The name appears only when the contents
# are on the disk, so a failed or killed write leaves no part of a token
# there. The temporary name of a run that was cut off is removed first, also
# when it is a second name of <path>, which scripts/nomad_acl_setup.sh
# refuses. Runs do this one at a time, by a lock on Nomad's data directory,
# which only root can open.
nomad_management_token_write() {
  local status=0
  sudo flock -w 60 -E 75 -- "${NOMAD_DATA_DIR}" sh -c 'umask 077 && set -C && rm -f -- "$1" || exit 1
    test ! -e "$2" || exit 0
    cat >"$1" && sync -- "$1" && ln -T -- "$1" "$2" && rm -- "$1" && exit 0
    rm -f -- "$1"
    exit 1' sh "$1.execution-substrate-new" "$1" || status=$?
  if [[ "${status}" == "75" ]]; then
    echo "nomad acl: another process has locked ${NOMAD_DATA_DIR} for 60 seconds" >&2
  fi
  return "${status}"
}

# save_nomad_management_token: see to it that Nomad's management token file
# holds one secret, root-only and on the disk, and take the secret from there
# (NOMAD_SAVED_TOKEN). This runs before Nomad starts: a run that cannot save
# the secret does not start Nomad, and Nomad's ACLs are bootstrapped only with
# a secret that is saved. A secret that an earlier run saved is used again,
# and nothing here or in bootstrap_nomad_acl ever removes or replaces one. The
# caller turns errexit off in here (save_nomad_management_token || return 1),
# so each step says itself that a failure ends it.
save_nomad_management_token() {
  local file="${NOMAD_ACL_MANAGEMENT_TOKEN_FILE}"
  local stop="so this run did not start Nomad; fix the error above, then rerun"
  local secret=""

  if ! sudo test -d "${NOMAD_ACL_DIR}" && ! sudo install -d -o root -g root -m 0755 "${NOMAD_ACL_DIR}"; then
    echo "nomad acl: could not make ${NOMAD_ACL_DIR} for Nomad's management token, ${stop}" >&2
    return 1
  fi
  if ! secret="$(python3 -I -c 'import uuid; print(uuid.uuid4())')" || ! nomad_token_has_form "${secret}"; then
    echo "nomad acl: could not make a management token, ${stop}" >&2
    return 1
  fi
  # Not through a pipe from another process: if that one died, the write would
  # take what came through for the whole secret.
  if ! nomad_management_token_write "${file}" <<<"${secret}"; then
    echo "nomad acl: could not save Nomad's management token in ${file}, ${stop}" >&2
    return 1
  fi
  # Nomad gets what the file holds: the secret of an earlier run, or of a second
  # run at the same time, stays there.
  if ! secret="$(sudo cat "${file}")"; then
    echo "nomad acl: could not read ${file}, ${stop}" >&2
    return 1
  fi
  if ! nomad_token_has_form "${secret}"; then
    echo "nomad acl: ${file} does not hold one Nomad token, so this run did not start Nomad; put Nomad's management token there (root, 0600), or remove the file if Nomad's ACLs were never bootstrapped, then rerun" >&2
    return 1
  fi
  # The name must be on the disk too, also when an earlier run that was cut
  # off left the file, so this syncs the whole file system it is on.
  if ! sudo sync -f -- "${file}"; then
    echo "nomad acl: could not sync ${file} to the disk, ${stop}" >&2
    return 1
  fi
  NOMAD_SAVED_TOKEN="${secret}"
}

# nomad_takes_saved_token: Nomad knows the saved secret as a management token.
# It leaves Nomad's answer in its caller's status ("000" without one) and
# answer. Answers stay in memory: no file is needed once Nomad runs.
nomad_takes_saved_token() {
  answer="$(nomad_token_curl "${NOMAD_SAVED_TOKEN}" --silent --write-out '\n%{http_code}' "${NOMAD_HTTP_ADDR}/v1/acl/token/self")" || answer=$'\n000'
  status="${answer##*$'\n'}"
  [[ "${status}" == "200" && "${answer}" == *'"Type":"management"'* ]]
}

# wait_for_nomad_leader: Nomad needs a leader to answer; it elects one a few
# seconds after each start. Only this function waits, and its wait is bounded.
wait_for_nomad_leader() {
  local leader=""
  local deadline=$((SECONDS + NOMAD_LEADER_WAIT_SECONDS))

  # Nomad answers "" while it elects a leader; only a successful request that
  # names a leader counts.
  while ((SECONDS < deadline)); do
    if leader="$(nomad_curl --fail --silent "${NOMAD_HTTP_ADDR}/v1/status/leader" 2>/dev/null)" &&
      (LC_ALL=C; [[ "${leader}" =~ ^\"[^\"]+\"$ ]]); then
      return 0
    fi
    sleep 1
  done
  echo "nomad: no leader within ${NOMAD_LEADER_WAIT_SECONDS}s, so this run stops here" >&2
  return 1
}

# Bootstrap Nomad's ACLs once, with the secret that
# save_nomad_management_token saved, so a lost response never loses it, and a
# rerun reuses it. If the check of the saved token gets no answer, this stops
# and sends no bootstrap request.
bootstrap_nomad_acl() {
  local status
  local answer

  wait_for_nomad_leader || return 1
  require_nomad_listener || return 1

  if nomad_takes_saved_token; then
    NOMAD_QUALIFY_TOKEN="${NOMAD_SAVED_TOKEN}"
    echo "nomad acl: enforced; management token in ${NOMAD_ACL_MANAGEMENT_TOKEN_FILE} (root only)"
    return 0
  fi
  if [[ "${status}" == "000" ]]; then
    echo "nomad acl: the management token check got no answer; ${NOMAD_ACL_MANAGEMENT_TOKEN_FILE} is kept, and the script can be run again" >&2
    return 1
  fi
  if [[ "${status}" == "200" && "${answer}" == *'"AccessorID":"acls-disabled"'* ]]; then
    echo "nomad acl: Nomad still runs without ACLs; restart nomad.service so it reads the acl block" >&2
    return 1
  fi

  require_nomad_listener || return 1
  answer="$(nomad_curl --silent --write-out '\n%{http_code}' -X POST --data-binary @- \
    "${NOMAD_HTTP_ADDR}/v1/acl/bootstrap" <<<"{\"BootstrapSecret\":\"${NOMAD_SAVED_TOKEN}\"}")" || answer=$'\n000'
  status="${answer##*$'\n'}"
  if [[ "${status}" == "200" ]]; then
    NOMAD_QUALIFY_TOKEN="${NOMAD_SAVED_TOKEN}"
    echo "nomad acl: bootstrapped; management token in ${NOMAD_ACL_MANAGEMENT_TOKEN_FILE} (root only)"
    return 0
  fi
  if [[ "${status}" == "400" && "${answer,,}" == *'bootstrap already done'* ]]; then
    # A second run at the same time can have bootstrapped with the same saved
    # secret since the question above.
    if nomad_takes_saved_token; then
      NOMAD_QUALIFY_TOKEN="${NOMAD_SAVED_TOKEN}"
      echo "nomad acl: enforced; management token in ${NOMAD_ACL_MANAGEMENT_TOKEN_FILE} (root only)"
      return 0
    fi
    # Only an answer about the saved token shows that Nomad does not know it. A
    # second run at the same time can have restarted Nomad just now.
    if [[ "${status}" != "200" && "${status}" != "403" ]]; then
      echo "nomad acl: ACLs were bootstrapped before, but Nomad did not say whether it knows the token in ${NOMAD_ACL_MANAGEMENT_TOKEN_FILE} (HTTP ${status}); rerun this script" >&2
      return 1
    fi
    echo "nomad acl: ACLs were bootstrapped before and ${NOMAD_ACL_MANAGEMENT_TOKEN_FILE} does not hold that management token; put it there (root, 0600) or follow Nomad's ACL bootstrap reset procedure, then rerun" >&2
    return 1
  fi
  echo "nomad acl: bootstrap returned HTTP ${status}: $(printf '%.200s' "${answer%$'\n'*}")" >&2
  return 1
}

# finish_nomad_first_start: Nomad's ACLs are bootstrapped, so it restarts with
# the nomad.hcl that every later run writes, and answers any local client that
# has a token. The restart is recorded first: a run cut off here leaves either
# the old nomad.hcl or the record, and the next run restarts Nomad.
finish_nomad_first_start() {
  local config
  [[ "${NOMAD_FIRST_START}" == "1" ]] || return 0
  echo "==> Restarting Nomad after its first start"
  if ! config="$(sudo cat -- "${NOMAD_CONFIG_PATH}")" || ! nomad_needs_restart; then
    echo "nomad: could not finish Nomad's first start, so it still answers only root; fix the error above, then rerun" >&2
    return 1
  fi
  nomad_config_write "${NOMAD_CONFIG_PATH}" <<<"${config/"${NOMAD_FIRST_START_ONLY}"/"${NOMAD_OPEN_TO_CLIENTS}"}" || return 1
  restart_nomad || return 1
  NOMAD_FIRST_START=0
  wait_for_nomad_leader
}
# END nomad_acl_bootstrap

warn_existing_nomad_processes() {
  local ps_output

  ps_output="$(ps -eo pid,user,args | grep '[n]omad' || true)"
  if [[ -z "${ps_output}" ]]; then
    return 0
  fi

  echo "==> Existing Nomad processes detected"
  printf '%s\n' "${ps_output}"
  echo "The supported profile requires the root-managed nomad.service on 127.0.0.1:4646."
  echo "Stop leftover user-started nomad agents before treating this VM as supported."
}

docker_ready_for_operator() {
  if docker info >/dev/null 2>&1; then
    echo "docker: ready (docker info succeeded without sudo)"
    return 0
  fi

  if sudo docker info >/dev/null 2>&1; then
    echo "docker: daemon reachable, but the current login shell still needs re-login before repo scripts can call docker without sudo" >&2
    return 1
  fi

  echo "docker: daemon is not reachable even through sudo docker info" >&2
  return 1
}

# BEGIN nomad_cpu_visibility_diagnostics (the tests run this function on its own)
report_nomad_cpu_visibility_diagnostics() {
  local arch
  local virt
  local cpufreq_file_count
  local proc_cpu_mhz
  local dmi_current_speed="unavailable"

  if ! require_nomad_listener || ! NOMAD_TOKEN="${NOMAD_QUALIFY_TOKEN}" NOMAD_CACERT="${NOMAD_CACERT}" python3 -I - <<'PY' "${NOMAD_HTTP_ADDR}" >/dev/null 2>&1
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

HTTP_TIMEOUT_SECONDS = 10

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# HTTPS with TLS 1.3, trusting only Nomad's CA; no proxy and no redirects:
# a token reaches only the loopback Nomad.
nomad_tls = ssl.create_default_context(cafile=os.environ["NOMAD_CACERT"])
nomad_tls.minimum_version = ssl.TLSVersion.TLSv1_3
nomad_opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=nomad_tls), _NoRedirect()
)

base_url = sys.argv[1].rstrip("/")
if not base_url.startswith("https://"):
    raise SystemExit("nomad: the Nomad address must use https")
headers = {"X-Nomad-Token": os.environ.get("NOMAD_TOKEN", "")}
try:
    nodes = json.load(
        nomad_opener.open(
            urllib.request.Request(f"{base_url}/v1/nodes", headers=headers),
            timeout=HTTP_TIMEOUT_SECONDS,
        )
    )
except Exception:
    raise SystemExit(1)

ready = [node for node in nodes if node.get("Status") == "ready"]
if not ready:
    raise SystemExit(1)

for node in ready:
    node_id = (node.get("ID") or "").strip()
    if not node_id:
        raise SystemExit(1)
    try:
        node_path = urllib.parse.quote(node_id, safe="")
        request = urllib.request.Request(
            f"{base_url}/v1/node/{node_path}",
            headers=headers,
        )
        detail = json.load(nomad_opener.open(request, timeout=HTTP_TIMEOUT_SECONDS))
    except Exception:
        raise SystemExit(1)
    if not isinstance(detail, dict):
        raise SystemExit(1)
    attrs = detail.get("Attributes") or {}
    try:
        cpu_total_compute = int(str(attrs.get("cpu.totalcompute", "0")).strip() or "0")
    except Exception:
        cpu_total_compute = 0
    if cpu_total_compute > 0:
        raise SystemExit(1)
PY
  then
    return 0
  fi

  arch="$(uname -m)"
  virt="$(systemd-detect-virt 2>/dev/null || true)"
  cpufreq_file_count="$(find /sys/devices/system/cpu -maxdepth 3 -path '*/cpufreq/*' -type f 2>/dev/null | wc -l | tr -d '[:space:]')"
  if grep -qi 'cpu MHz' /proc/cpuinfo 2>/dev/null; then
    proc_cpu_mhz="present"
  else
    proc_cpu_mhz="absent"
  fi

  if command -v dmidecode >/dev/null 2>&1; then
    dmi_current_speed="$(sudo dmidecode -t processor 2>/dev/null | awk -F': *' '/Current Speed:/ {print $2; exit}')"
    if [[ -z "${dmi_current_speed}" ]]; then
      dmi_current_speed="unknown"
    fi
  fi

  echo "nomad: ready node(s) still report cpu.totalcompute=0 under the root-managed non-dev service" >&2
  echo "nomad: host cpu-frequency visibility: virtualization=${virt:-unknown} arch=${arch} cpufreq_files=${cpufreq_file_count} proc_cpu_mhz=${proc_cpu_mhz} dmi_current_speed=${dmi_current_speed}" >&2

  if [[ "${cpufreq_file_count}" == "0" && "${proc_cpu_mhz}" == "absent" ]]; then
    echo "nomad: this host does not expose CPU frequency data via cpufreq sysfs or /proc/cpuinfo; natural cpu.totalcompute can remain 0 even with root-managed nomad.service" >&2
  fi

  case "${dmi_current_speed}" in
    Unknown|unknown|"Not Specified"|unavailable)
      echo "nomad: SMBIOS processor Current Speed is not usable on this host; dmidecode/cpufrequtils can confirm the gap but do not unlock Nomad CPU fingerprinting by themselves" >&2
      ;;
  esac
}
# END nomad_cpu_visibility_diagnostics

qualify_supported_substrate() {
  local leader_path
  local agent_path
  local nodes_path

  save_nomad_management_token || return 1

  echo "==> Enabling and starting Nomad"
  if ! sudo systemctl enable --now nomad; then
    echo "nomad: failed to enable/start the root-managed nomad.service" >&2
    sudo systemctl status nomad --no-pager --full || true
    return 1
  fi
  # A running Nomad reads a changed config (such as the acl block), TLS
  # material or gossip keyring only when it restarts. Jobs keep running; the
  # client reattaches to them.
  if ! restart_nomad; then
    sudo systemctl status nomad --no-pager --full || true
    return 1
  fi

  if ! sudo systemctl is-active --quiet nomad; then
    echo "nomad: systemd unit is not active after enable/start" >&2
    sudo systemctl status nomad --no-pager --full || true
    return 1
  fi
  # Before Docker's checks: the run that adds the operator to the docker group
  # ends there.
  bootstrap_nomad_acl || return 1
  finish_nomad_first_start || return 1

  if ! sudo systemctl is-active --quiet docker; then
    echo "docker: systemd unit is not active" >&2
    return 1
  fi
  docker_ready_for_operator || return 1

  leader_path="$(mktemp)"
  agent_path="$(mktemp)"
  nodes_path="$(mktemp)"

  if ! nomad_curl --fail-with-body --silent --show-error "${NOMAD_HTTP_ADDR}/v1/status/leader" >"${leader_path}"; then
    echo "nomad: leader request failed for ${NOMAD_HTTP_ADDR}/v1/status/leader" >&2
    cleanup_tempfiles "${leader_path}" "${agent_path}" "${nodes_path}"
    return 1
  fi
  if ! nomad_token_curl "${NOMAD_QUALIFY_TOKEN}" --fail-with-body --silent --show-error "${NOMAD_HTTP_ADDR}/v1/agent/self" >"${agent_path}"; then
    echo "nomad: agent self request failed for ${NOMAD_HTTP_ADDR}/v1/agent/self" >&2
    cleanup_tempfiles "${leader_path}" "${agent_path}" "${nodes_path}"
    return 1
  fi
  if ! nomad_token_curl "${NOMAD_QUALIFY_TOKEN}" --fail-with-body --silent --show-error "${NOMAD_HTTP_ADDR}/v1/nodes" >"${nodes_path}"; then
    echo "nomad: node request failed for ${NOMAD_HTTP_ADDR}/v1/nodes" >&2
    cleanup_tempfiles "${leader_path}" "${agent_path}" "${nodes_path}"
    return 1
  fi

  if ! require_nomad_listener; then
    cleanup_tempfiles "${leader_path}" "${agent_path}" "${nodes_path}"
    return 1
  fi
  if ! NOMAD_TOKEN="${NOMAD_QUALIFY_TOKEN}" NOMAD_CACERT="${NOMAD_CACERT}" python3 -I - <<'PY' "${NOMAD_HTTP_ADDR}" "${leader_path}" "${agent_path}" "${nodes_path}"
import json
import os
import pathlib
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal

HTTP_TIMEOUT_SECONDS = 10

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# HTTPS with TLS 1.3, trusting only Nomad's CA; no proxy and no redirects:
# a token reaches only the loopback Nomad.
nomad_tls = ssl.create_default_context(cafile=os.environ["NOMAD_CACERT"])
nomad_tls.minimum_version = ssl.TLSVersion.TLSv1_3
nomad_opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=nomad_tls), _NoRedirect()
)

base_url = sys.argv[1].rstrip("/")
if not base_url.startswith("https://"):
    raise SystemExit("nomad: the Nomad address must use https")
headers = {"X-Nomad-Token": os.environ.get("NOMAD_TOKEN", "")}
leader = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
if not isinstance(leader, str) or not leader.strip():
    raise SystemExit("nomad: leader missing")

agent = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
if not isinstance(agent, dict):
    raise SystemExit("nomad: the /v1/agent/self answer is not a JSON object")
raw_config = agent.get("config")
config = raw_config if isinstance(raw_config, dict) else {}
if config.get("DevMode") is True:
    raise SystemExit("nomad: agent reports DevMode=true; this VM is not a supported profile")
# Nomad reports "true" or "false", as a string.
stats = agent.get("stats") if isinstance(agent.get("stats"), dict) else {}
serf = stats.get("serf") if isinstance(stats.get("serf"), dict) else {}
if serf.get("encrypted") != "true":
    raise SystemExit("nomad: the agent does not encrypt its gossip; it reads the keyring this script writes only when it starts, so restart nomad.service (sudo systemctl restart nomad) and rerun")

# Nomad reports the configured server GC thresholds in config.Server as Go
# duration strings; an empty string means Nomad's default. The supported
# setup keeps jobs for 24h and leaves evaluation collection at Nomad's
# 1 hour default.
JOB_RETENTION_NS = 24 * 3600 * 1_000_000_000
EVAL_RETENTION_FLOOR_NS = 3600 * 1_000_000_000
CONFIG_HINT = (
    "check /etc/nomad.d (nomad.hcl and any later *.hcl or *.json file there, "
    "or a later value in the same file) and restart nomad.service"
)
_DURATION_UNITS = {
    "ns": 1,
    "us": 1_000,
    "µs": 1_000,
    "μs": 1_000,
    "ms": 1_000_000,
    "s": 1_000_000_000,
    "m": 60_000_000_000,
    "h": 3_600_000_000_000,
}


def parse_duration_ns(text):
    sign = 1
    if text[0] in "+-":
        if text[0] == "-":
            sign = -1
        text = text[1:]
    if text == "":
        return None
    if text == "0":
        return 0
    total = 0
    while text:
        match = re.match(r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)", text)
        if match is None:
            return None
        number = match.group(0)
        text = text[match.end():]
        unit_match = re.match(r"[^0-9.]+", text)
        if unit_match is None:
            return None
        unit = unit_match.group(0)
        if unit not in _DURATION_UNITS:
            return None
        text = text[unit_match.end():]
        total += int(Decimal(number) * _DURATION_UNITS[unit])
    return sign * total


JSON_TYPE_NAMES = {
    type(None): "null",
    bool: "boolean",
    int: "number",
    float: "number",
    str: "string",
    list: "array",
    dict: "object",
}


def json_type_name(value):
    return JSON_TYPE_NAMES.get(type(value), "object")


def server_config_value(agent, field):
    config_value = agent.get("config")
    if "config" not in agent:
        raise SystemExit("nomad: the /v1/agent/self answer is missing config; " + CONFIG_HINT)
    if not isinstance(config_value, dict):
        raise SystemExit(
            f"nomad: the /v1/agent/self answer reports config as {json_type_name(config_value)} "
            f"{json.dumps(config_value)}, not an object; " + CONFIG_HINT
        )
    if "Server" not in config_value:
        raise SystemExit("nomad: the /v1/agent/self answer is missing config.Server; " + CONFIG_HINT)
    server = config_value.get("Server")
    if not isinstance(server, dict):
        raise SystemExit(
            f"nomad: the /v1/agent/self answer reports config.Server as {json_type_name(server)} "
            f"{json.dumps(server)}, not an object; " + CONFIG_HINT
        )
    if field not in server:
        raise SystemExit(f"nomad: the /v1/agent/self answer is missing config.Server.{field}; " + CONFIG_HINT)
    value = server[field]
    if not isinstance(value, str):
        raise SystemExit(
            f"nomad: the /v1/agent/self answer reports config.Server.{field} as {json_type_name(value)} "
            f"{json.dumps(value)}, not a string duration; " + CONFIG_HINT
        )
    return value


job_raw = server_config_value(agent, "JobGCThreshold")
if job_raw == "":
    raise SystemExit(
        "nomad: the running agent's job retention (config.Server.JobGCThreshold) is "
        "\"\" (unset; Nomad's default is 4h), not the documented 24h (24 hours); " + CONFIG_HINT
    )
job_ns = parse_duration_ns(job_raw)
if job_ns is None:
    raise SystemExit(
        f"nomad: the running agent reports config.Server.JobGCThreshold={json.dumps(job_raw)}, "
        "which is not a duration; " + CONFIG_HINT
    )
if job_ns != JOB_RETENTION_NS:
    raise SystemExit(
        f"nomad: the running agent's job retention (config.Server.JobGCThreshold) is {json.dumps(job_raw)}, "
        "not the documented 24h (24 hours); " + CONFIG_HINT
    )

eval_raw = server_config_value(agent, "EvalGCThreshold")
if eval_raw == "":
    eval_ns = EVAL_RETENTION_FLOOR_NS
else:
    eval_ns = parse_duration_ns(eval_raw)
    if eval_ns is None:
        raise SystemExit(
            f"nomad: the running agent reports config.Server.EvalGCThreshold={json.dumps(eval_raw)}, "
            "which is not a duration; " + CONFIG_HINT
        )
if eval_ns < EVAL_RETENTION_FLOOR_NS:
    raise SystemExit(
        f"nomad: the running agent's evaluation retention (config.Server.EvalGCThreshold) is {json.dumps(eval_raw)}, "
        "below the documented floor of 1h (1 hour, Nomad's default when unset); " + CONFIG_HINT
    )

try:
    nodes = json.loads(pathlib.Path(sys.argv[4]).read_text(encoding="utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError):
    raise SystemExit("nomad: the node list could not be read")
if not isinstance(nodes, list) or not all(isinstance(node, dict) for node in nodes):
    raise SystemExit("nomad: the node list is not a JSON list of objects")


def node_display_name(node):
    for key in ("Name", "ID"):
        value = node.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "unknown"


def detail_unavailable_reason(error):
    if isinstance(error, urllib.error.HTTPError):
        return f"HTTP {error.code}"
    reason = getattr(error, "reason", error)
    text = " ".join(str(reason).split())
    shown = []
    length = 0
    for character in text:
        piece = character if character.isprintable() else ascii(character)[1:-1]
        if length + len(piece) > 200:
            break
        shown.append(piece)
        length += len(piece)
    if shown:
        return "".join(shown)
    return type(error).__name__


ready = [node for node in nodes if node.get("Status") == "ready"]
if not ready:
    raise SystemExit("nomad: no ready client nodes")
if len(ready) > 1:
    names = ", ".join(node_display_name(node) for node in ready)
    raise SystemExit(
        f"nomad: {len(ready)} ready client nodes ({names}); ES supports exactly one: stop the others"
    )

reasons = []
schedulable = []
for node in ready:
    raw_id = node.get("ID")
    node_id = raw_id.strip() if isinstance(raw_id, str) else ""
    node_name = node_display_name(node)
    if not node_id:
        reasons.append(f"{node_name}=missing-id")
        continue
    try:
        node_path = urllib.parse.quote(node_id, safe="")
        request = urllib.request.Request(
            f"{base_url}/v1/node/{node_path}",
            headers=headers,
        )
        detail = json.load(nomad_opener.open(request, timeout=HTTP_TIMEOUT_SECONDS))
    except Exception as exc:
        reasons.append(f"{node_name}=detail-unavailable:{detail_unavailable_reason(exc)}")
        continue
    if not isinstance(detail, dict):
        reasons.append(f"{node_name}=detail-unavailable:not a JSON object")
        continue
    attrs = detail.get("Attributes")
    drivers = detail.get("Drivers")
    docker = None
    node_resources = detail.get("NodeResources")
    networks = None
    if isinstance(drivers, dict):
        docker = drivers.get("docker")
    if isinstance(node_resources, dict):
        networks = node_resources.get("Networks")
    if (
        (attrs is not None and not isinstance(attrs, dict))
        or (drivers is not None and not isinstance(drivers, dict))
        or (docker is not None and not isinstance(docker, dict))
        or (node_resources is not None and not isinstance(node_resources, dict))
        or (networks is not None and not isinstance(networks, list))
        or any(not isinstance(network, dict) for network in (networks or []))
    ):
        reasons.append(f"{node_name}=detail-unavailable:not a JSON object")
        continue
    attrs = attrs or {}
    docker = docker or {}
    networks = networks or []
    try:
        cpu_total_compute = int(str(attrs.get("cpu.totalcompute", "0")).strip() or "0")
    except Exception:
        cpu_total_compute = 0
    if cpu_total_compute <= 0:
        reasons.append(f"{node_name}=cpu.totalcompute:{cpu_total_compute}")
        continue
    if docker.get("Healthy") is not True:
        reasons.append(f"{node_name}=docker:{docker.get('HealthDescription') or 'unhealthy'}")
        continue
    # ES's jobs need a host-mode network on the node (network_interface above).
    if not any(isinstance(network, dict) and network.get("Mode") == "host" for network in networks):
        reasons.append(f"{node_name}=no-host-network")
        continue
    schedulable.append((node_name, cpu_total_compute))

if not schedulable:
    reason = "nomad: no ready client nodes with positive cpu.totalcompute, healthy docker driver and a host-mode network"
    if reasons:
        reason += "; " + ", ".join(reasons)
    raise SystemExit(reason)

details = ", ".join(f"{name}:cpu.totalcompute={cpu}" for name, cpu in schedulable)
print(f"nomad: leader={leader} mode=non-dev gossip=encrypted ready_nodes={len(ready)} schedulable_nodes={len(schedulable)} {details}")
PY
  then
    cleanup_tempfiles "${leader_path}" "${agent_path}" "${nodes_path}"
    return 1
  fi

  cleanup_tempfiles "${leader_path}" "${agent_path}" "${nodes_path}"
  SUPPORTED_SUBSTRATE_READY=1
}

# Install the weekly update window from the new clone, so that Ubuntu's daily
# security updates do not restart the services ES needs at any time of day.
# Its tool refuses to run as root from a folder another account can change, so
# it runs from a copy that only root can.
install_update_window() {
  local copy

  if [[ ! -f "${CLONE_DIR}/scripts/remote_alpha_host_updates.sh" ]]; then
    echo "update window: the clone has no scripts/remote_alpha_host_updates.sh, so it is not installed; install it from a later commit with 'sudo scripts/remote_alpha_host_updates.sh install-window'" >&2
    return 0
  fi
  echo "==> Installing the update window"
  copy="$(sudo mktemp -d /root/execution-substrate-setup.XXXXXX)"
  sudo cp -R --no-preserve=all -- "${CLONE_DIR}/scripts" "${copy}/"
  sudo chmod -R u=rwX,go=rX "${copy}/scripts"
  sudo bash "${copy}/scripts/remote_alpha_host_updates.sh" install-window
  sudo rm -rf -- "${copy}"
}

# Non-mutating Go archive selection must run before the first sudo invocation.
select_go_toolchain_archive
require_go_toolchain_archive_cleanup_trap_ownership

echo "==> Validating sudo access"
sudo -v

echo "==> Installing base packages"
sudo apt-get update
sudo apt-get install -y \
  ca-certificates \
  curl \
  git \
  gnupg \
  jq \
  lsb-release \
  openssh-client \
  openssl \
  python3 \
  software-properties-common \
  unzip \
  needrestart \
  unattended-upgrades \
  docker.io

install_go_toolchain

# Add the official HashiCorp apt repository so vault comes from a predictable
# source on Ubuntu/Debian systems.
echo "==> Configuring HashiCorp apt repository"
curl -fsSL https://apt.releases.hashicorp.com/gpg | \
  sudo gpg --dearmor -o "$HASHICORP_KEYRING"
echo \
  "deb [signed-by=$HASHICORP_KEYRING] https://apt.releases.hashicorp.com $(lsb_release -cs) main" | \
  sudo tee "$HASHICORP_LIST" >/dev/null

echo "==> Installing Vault"
sudo apt-get update
sudo apt-get install -y vault

install_nomad_release

echo "==> Enabling Docker"
sudo systemctl enable --now docker
ensure_user_in_docker_group
install_nomad_service_config
warn_existing_nomad_processes

echo "==> Qualifying supported substrate baseline"
if ! qualify_supported_substrate; then
  echo "supported-substrate: not yet qualified" >&2
  report_nomad_cpu_visibility_diagnostics || true
  echo "This VM still needs manual root investigation before it matches the repo's supported profile." >&2
  echo "Check nomad.service, stop leftover user-started Nomad agents, inspect 'sudo journalctl -u nomad --no-pager', and rerun this script." >&2
fi

# Cloning over SSH needs a key GitHub knows. Generate the default key only
# if the user does not already have one, and only for an SSH URL.
SSH_KEY_PATH="$HOME/.ssh/id_ed25519"
SSH_PUB_PATH="$SSH_KEY_PATH.pub"
REPO_URL_NEEDS_SSH_KEY=false
if repo_url_is_ssh "$REPO_URL"; then
  REPO_URL_NEEDS_SSH_KEY=true
fi

if [[ "$REPO_URL_NEEDS_SSH_KEY" == true ]]; then
  if [[ ! -f "$SSH_KEY_PATH" ]]; then
    echo "==> Generating SSH key at $SSH_KEY_PATH"
    mkdir -p "$HOME/.ssh"
    chmod 700 "$HOME/.ssh"
    ssh-keygen -t ed25519 -f "$SSH_KEY_PATH" -N "" -C "${USER}@$(hostname)"
  else
    echo "==> Reusing existing SSH key at $SSH_KEY_PATH"
  fi

  if [[ ! -f "$SSH_PUB_PATH" ]]; then
    echo "SSH public key is missing: $SSH_PUB_PATH" >&2
    exit 1
  fi

  echo
  echo "================================================================"
  echo "Add this SSH public key to GitHub before cloning the repository:"
  echo "================================================================"
  cat "$SSH_PUB_PATH"
  echo "================================================================"
  echo
  echo "After adding the key in GitHub:"
  echo "1. Open GitHub -> Settings -> SSH and GPG keys"
  echo "2. Add the public key shown above"
  echo "3. Return here"
  echo
  read -r -p "Press Enter after adding the key to GitHub..."
fi

mkdir -p "$CLONE_PARENT"

if [[ -e "$CLONE_DIR" ]]; then
  echo "Clone target already exists: $CLONE_DIR" >&2
  echo "Remove it or set CLONE_DIR to a different path, then rerun this script." >&2
  exit 1
fi

echo "==> Cloning repository"
if ! git clone "$REPO_URL" "$CLONE_DIR"; then
  echo "Repository clone failed." >&2
  if [[ "$REPO_URL_NEEDS_SSH_KEY" == true ]]; then
    echo "Check GitHub SSH access for $REPO_URL and rerun this script." >&2
  else
    echo "Check that $REPO_URL can be reached and rerun this script." >&2
  fi
  exit 1
fi

install_update_window

echo "==> Verifying required tools"
printf 'git: '; git --version
printf 'ssh: '; ssh -V 2>&1 | head -n 1
printf 'python3: '; python3 -I --version
printf 'openssl: '; openssl version
printf 'curl: '; curl --version | head -n 1
printf 'go: '; env GOTOOLCHAIN=local go version
printf 'vault: '; vault version | head -n 1
printf 'nomad: '; nomad version | head -n 1
printf 'docker: '; docker --version

NOMAD_SERVER_SPKI_SHA256="$(nomad_tls_spki_sha256 "${NOMAD_TLS_DIR}/server.pem" 2>/dev/null)" || NOMAD_SERVER_SPKI_SHA256="<unavailable: rerun this script>"

echo
echo "==> Next steps"
echo "1. Review the governed submit bring-up runbook:"
echo "   \"$CLONE_DIR/.runbooks/system/Governed Execution ES System Bring-Up.md\""
echo "2. Review the bounded useful credential flow runbook:"
echo "   \"$CLONE_DIR/.runbooks/execution/Governed Execution ES Submit Runtime Identity Vault Login Workload.md\""
echo "3. Keep the legacy compatibility runbook only for older reference-bridge validation:"
echo "   \"$CLONE_DIR/.runbooks/execution/Governed Execution ES Submit Runtime Identity Reference Workload.md\""
echo "4. Lock Nomad so only ES can submit: run 'sudo \"$CLONE_DIR/scripts/nomad_acl_setup.sh\"' (ES_USER=<ES's user> if ES does not run as root), set nomad.token_file in ES's config to ${NOMAD_ACL_DIR}/es-token, and export NOMAD_TOKEN_FILE=${NOMAD_ACL_DIR}/observer-token for readiness checks."
echo "   In ES's config set nomad.base_url to ${NOMAD_HTTP_ADDR}, nomad.server_name to ${NOMAD_TLS_SERVER_NAME}, nomad.root_ca_file to ${NOMAD_CACERT} and nomad.server_spki_sha256 to ${NOMAD_SERVER_SPKI_SHA256}; export NOMAD_ADDR=${NOMAD_HTTP_ADDR} and NOMAD_CACERT=${NOMAD_CACERT} for the scripts and the nomad CLI."
echo "   Start the Go platform with explicit configs and TLS material. After every Nomad start, run 'sudo \"$CLONE_DIR/scripts/nomad_acl_setup.sh\" placement' with the same ES_USER and OBSERVER_USER as above (and ES_CONFIG=<ES's config> if not /etc/execution-substrate/es.json): it checks that Nomad can place ES's jobs."
echo "5. Verify the VM still reports nomad-startup-mode: pre-managed, submit-ready-mode: natural, and supported-environment: supported through scripts/01_bringup.sh check."
echo "6. Treat script-managed local Nomad startup and any compute override as bounded fallback/troubleshooting, not the supported Linux environment story."
echo "7. Use the repo-owned proof bootstrap to start the proof-scoped Vault dev/test target used by the runbook."
echo "8. Run the publish -> submit -> log verification flow from the runbooks."
echo
echo "Environment notes:"
echo "- This script assumes an apt-based Linux VM."
echo "- The supported Linux profile is Docker healthy plus a root-managed non-dev nomad.service with positive natural cpu.totalcompute and no override."
echo "- Nomad takes the node's host network from loopback (network_interface = \"lo\"), so the setup works on Wi-Fi or a cable and assumes neither."
echo "- This script writes /etc/nomad.d/nomad.hcl for the single-node loopback Nomad service used by the current one-host workload-zone profile."
if [[ "${SUPPORTED_SUBSTRATE_READY}" == "1" ]]; then
  echo "- That Nomad config enables ACLs; the bootstrap management token is in ${NOMAD_ACL_MANAGEMENT_TOKEN_FILE} (root only). Keep it out of ES and operator scripts."
else
  echo "- That Nomad config enables ACLs, but this run did not qualify Nomad, so it makes no claim that ${NOMAD_ACL_MANAGEMENT_TOKEN_FILE} (root only) holds Nomad's management token."
fi
echo "- That Nomad config disables Docker image cleanup so local runtime-profile images survive completed allocations for repeated supported-local client runs."
echo "- That Nomad config enables only the Docker driver, refuses privileged containers and allows only the capabilities ES's runtime helper uses; it and Nomad's data directory are root-owned."
echo "- That Nomad config serves its API and RPC over TLS 1.3 only, with a certificate this script issued in ${NOMAD_TLS_DIR} (key root-only; the CA's key was destroyed after signing). A rerun keeps it until fewer than ${NOMAD_TLS_RENEW_DAYS} days remain, then issues a new one: update nomad.server_spki_sha256 and restart ES after that."
if [[ "${SUPPORTED_SUBSTRATE_READY}" == "1" ]]; then
  echo "- Nomad encrypts its gossip with the key in ${NOMAD_GOSSIP_KEYRING} (root-only), so no process without the key can join it as a peer. A rerun keeps the keyring while it is sound."
else
  echo "- Nomad's gossip key is in ${NOMAD_GOSSIP_KEYRING} (root-only), but this run did not qualify Nomad, so it makes no claim that Nomad encrypts its gossip with it. A rerun keeps the keyring while it is sound, and restarts Nomad while a change waits for a restart."
fi
echo "- If supported-substrate qualification failed above, do not treat this VM as supported yet."
echo "- If nomad.service could not start or remain healthy, fix that with root-managed host investigation instead of falling back to a user-started Nomad proof."
echo "- Some proof VMs may still need manual root investigation or bounded fallback when Nomad fingerprinting leaves cpu.totalcompute at 0."
echo "- A host that still reports cpu.totalcompute=0 under the root-managed non-dev service and exposes no usable CPU-frequency data via cpufreq sysfs, /proc/cpuinfo, or SMBIOS Current Speed is currently unsupported for the supported Linux profile."
echo "- The workload-visible Vault address must be reachable from bridge-networked containers."
if [[ "${NOMAD_FIRST_START}" == "1" ]]; then
  echo "- This run did not finish Nomad's first start, so Nomad may answer only root: fix the error above, then rerun."
fi
if [[ "${NOMAD_TLS_ISSUED}" == "1" ]]; then
  echo "- This run issued a new Nomad certificate: its key pin is ${NOMAD_SERVER_SPKI_SHA256}. Put it in nomad.server_spki_sha256 and restart ES."
fi
if [[ "${NOMAD_GOSSIP_ISSUED}" == "1" ]]; then
  echo "- This run wrote a new gossip keyring and restarted Nomad."
fi
if [[ "${DOCKER_GROUP_CHANGED}" == "1" ]]; then
  echo "- Docker group membership changed for ${CURRENT_USER}; log out and back in before running repo scripts without sudo."
fi
if [[ "${SUPPORTED_SUBSTRATE_READY}" == "1" ]]; then
  echo "- Supported substrate baseline: qualified."
else
  echo "- Supported substrate baseline: not yet qualified from this script run."
fi

if [[ "${SUPPORTED_SUBSTRATE_READY}" != "1" ]]; then
  exit 1
fi
