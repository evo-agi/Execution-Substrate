#!/bin/bash
# Renames OPERATOR_CERT and OPERATOR_KEY to CALLER_CERT and CALLER_KEY in
# your shell startup files. Since Execution Substrate trunk_dev 5912dc8
# (PR #119, merged 2026-12-12) the client helpers (scripts/01_bringup.sh,
# 10_health_check.sh, 20_publish.sh ... 71_diagnostics_summary.sh) read only
# the new names, so a terminal that still sets only the old ones gets
# "CALLER_CERT is not set" from them.
#
# Run it on your Mac, from any folder:
#
#   bash rename-caller-credential-vars.sh            # shows what would change
#   bash rename-caller-credential-vars.sh --apply    # changes it, with backups
#
# It checks ~/.zshenv, ~/.zprofile, ~/.zshrc, ~/.zlogin, ~/.bash_profile,
# ~/.bashrc and ~/.profile (and the zsh files in $ZDOTDIR, if you set it),
# plus any other files you name after the options. It renames only the whole
# names OPERATOR_CERT and OPERATOR_KEY (not, for example,
# REMOTE_ALPHA_OPERATOR_CERT_PATH), keeps the values, and keeps each file's
# permissions and any symlink. With --apply, each changed file is first
# copied to <file>.bak-caller-rename-<time>. Running it again changes
# nothing. It never touches the Linux box, whose own tools keep OPERATOR_CERT.
set -euo pipefail

apply="false"
named=()
for arg in "$@"; do
  case "${arg}" in
    --apply) apply="true" ;;
    -h|--help) sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown option: ${arg} (use --apply, or no option for a dry run)" >&2; exit 2 ;;
    *) named+=("${arg}") ;;
  esac
done

# The C locale makes sed and grep read every file as plain bytes: under a
# UTF-8 locale the sed that macOS ships stops with "illegal byte sequence"
# on a file that is not valid UTF-8, and a range such as [A-Za-z] can match
# more than the ASCII letters.
export LC_ALL=C

files=()
add_file() {
  local candidate="$1" seen
  for seen in ${files[@]+"${files[@]}"}; do
    [[ "${seen}" == "${candidate}" ]] && return 0
  done
  files+=("${candidate}")
}
for name in .zshenv .zprofile .zshrc .zlogin .bash_profile .bashrc .profile; do
  add_file "${HOME}/${name}"
done
if [[ -n "${ZDOTDIR:-}" && "${ZDOTDIR}" != "${HOME}" ]]; then
  for name in .zshenv .zprofile .zshrc .zlogin; do
    add_file "${ZDOTDIR}/${name}"
  done
fi
problems=0
for file in ${named[@]+"${named[@]}"}; do
  if [[ -f "${file}" ]]; then
    add_file "${file}"
  else
    echo "not found (skipped): ${file}"
    problems=$((problems + 1))
  fi
done

# A whole name: the character before and after it, if any, is not a letter,
# digit or underscore. One pass of sed can miss the second of two names that
# one character separates, so the rename runs twice.
whole_name='(^|[^A-Za-z0-9_])OPERATOR_(CERT|KEY)([^A-Za-z0-9_]|$)'
rename_expr="s/${whole_name}/\\1CALLER_\\2\\3/g"

new=""
trap '[[ -z "${new}" ]] || rm -f "${new}"' EXIT
stamp="$(date +%Y%m%d%H%M%S)"
checked_files=0
found_files=0
renamed_files=0
for file in "${files[@]}"; do
  [[ -f "${file}" ]] || continue
  checked_files=$((checked_files + 1))
  # Only a file that holds an old name is rewritten; no other file is
  # touched in any way.
  if ! grep -Eq "${whole_name}" "${file}"; then
    echo "unchanged: ${file}"
    continue
  fi
  found_files=$((found_files + 1))
  new="$(mktemp "${TMPDIR:-/tmp}/caller-rename.XXXXXX")"
  sed -E -e "${rename_expr}" -e "${rename_expr}" "${file}" > "${new}"
  echo "will change: ${file}"
  diff "${file}" "${new}" | sed -n 's/^< /    old: /p; s/^> /    new: /p' || true
  if [[ "${apply}" == "true" ]]; then
    if [[ ! -w "${file}" ]]; then
      echo "    NOT changed: you cannot write to this file"
      problems=$((problems + 1))
    else
      backup="${file}.bak-caller-rename-${stamp}"
      cp -p "${file}" "${backup}"
      # Writing through the existing file keeps its permissions and symlink.
      cat "${new}" > "${file}"
      renamed_files=$((renamed_files + 1))
      echo "    changed; backup: ${backup}"
    fi
  fi
  rm -f "${new}"
  new=""
done

echo
if (( found_files == 0 )); then
  echo "STATUS: nothing to rename in ${checked_files} startup file(s)."
elif [[ "${apply}" == "true" ]]; then
  echo "STATUS: renamed in ${renamed_files} file(s). Open a new terminal (or run: exec \"\$SHELL\" -l) so the helpers see CALLER_CERT and CALLER_KEY."
else
  echo "STATUS: dry run, ${found_files} file(s) would change. Run again with --apply to change them."
fi
if [[ -n "${OPERATOR_CERT:-}${OPERATOR_KEY:-}" ]]; then
  echo "note: this terminal still has OPERATOR_CERT or OPERATOR_KEY set; a new terminal will not, once the files are renamed."
fi
if (( problems > 0 )); then
  echo "STATUS: ${problems} problem(s) above; fix them and run this again." >&2
  exit 1
fi
