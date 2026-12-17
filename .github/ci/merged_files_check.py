#!/usr/bin/env python3
"""Check that the commit under test is the pull request's own files on its base.

    python3 -I -B .github/ci/merged_files_check.py EVENT_NAME EVENT_FILE BRANCH

EVENT_NAME and EVENT_FILE are what GitHub Actions gives a job in
GITHUB_EVENT_NAME and GITHUB_EVENT_PATH. BRANCH is the branch whose merges
this check guards; the workflow names trunk_dev. The check runs in the git
repository in the current directory. That repository has to hold the full
history, with the commit under test checked out.

Why: a merge queue of BRANCH tests, and then merges, a commit that GitHub
makes: the tip of BRANCH with the changes of the pull request on top. A
review sees the pull request's own changes. When BRANCH changed a file after
the pull request's base, and the pull request changed that file too, GitHub
merges the two versions of the file, and no review saw what came of it. A
sync of the pull request with BRANCH would show such a file in the pull
request and get it checked. This check stands in for that sync. It fails
unless the commit under test holds every file that the pull request changes
exactly as it is at the head of the pull request, and every other file
exactly as it is in the commit that the pull request was put on.

The rule, with P the commit under test, Q its first parent, H the head of the
pull request, and M the one merge base of Q and H: every path whose entry in
H differs from its entry in M (another mode, type or object, or there in only
one of the two) has to have in P its entry in H, or be absent from P where it
is absent from H. Every other path has to have in P its entry in Q. A rename
counts as a removal and an addition. So a path that both sides changed passes
only if P holds the pull request's version of it, which a merge gives only
when that version already holds the change of the other side.

Events:
- merge_group, a run for the merge queue: its base_ref has to be
  refs/heads/BRANCH; a merge group for any other branch fails with status 2,
  so that a queue on another branch has to come here first. P is HEAD, and it
  has to be the head_sha of the event. The ref of the event,
  refs/heads/gh-readonly-queue/BRANCH/pr-N-..., names the pull request N, and
  H is refs/pull/N/head, fetched from origin when the check runs. Whether
  GitHub takes a pull request out of the queue when its head moves is not
  stated in GitHub's documentation and not yet seen (unverified). If the head
  moved, H is the new head, and the check fails unless P holds the files of
  that head; it cannot tell the new head from the head that was reviewed.
- pull_request into BRANCH: P is HEAD, the test merge that GitHub made and
  the workflow checked out. Its second parent has to be the head of the pull
  request, and it is H. This run warns early: a pull request that is behind
  BRANCH and changed a file that BRANCH changed too fails here, as it would
  in the queue, unless its version of that file already holds the change of
  BRANCH.
- pull_request into any other branch, and push: there is nothing to check.
  The check says so and passes.
Any other event fails with status 2, so that a new trigger of the workflow
has to come here first.

A path in a message has every backslash doubled; every tab and newline
written as a backslash and t or n; every other control character of ASCII
(U+0000-U+001F, U+007F) as a backslash and xNN; every other character of the
Unicode categories Cc, Cf, Zl and Zp (the C1 controls, format characters such
as the bidirectional overrides, the line and paragraph separators) as a
backslash and uNNNN, or UNNNNNNNN above U+FFFF; and every byte that is not
UTF-8 as a backslash and xNN, with NN 80 or above. So each message stays on
one line, shows the path's characters in the order of its bytes, and an
escape names a character or a byte without doubt. GitHub's runner reads
%25, %0D and %0A in the text of an ::error:: line as %, CR and LF, so that
text has every %, CR and LF written so, and a git error of several lines
stays in its one ::error:: line.

Exit status: 0 when the check passes or has nothing to check; 1 when the
commit under test fails it, or the repository is not as the check needs
(shallow, HEAD not the event's commit, a git command failed); 2 when the
event or the arguments are not as described.
"""

import json
import re
import subprocess
import sys
import unicodedata

NAME = "merged files"
SHA = re.compile(r"[0-9a-f]{40}")
BRANCH_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")
# The next action when the commit does not pass, the same for every path.
NEXT = "sync the pull request with %s and get the sync checked"


class EventError(Exception):
    pass


class CheckError(Exception):
    pass


def emit(text):
    if text.startswith("::error::"):
        # The rest of an ::error:: line is the data of a workflow command:
        # the runner turns %25, %0D and %0A back into %, CR and LF.
        text = "::error::" + (
            text[len("::error::"):].replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def git(*arguments):
    """Run git with the arguments; return its standard output as bytes."""
    command = ["git"] + list(arguments)
    try:
        completed = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
    except OSError as error:
        raise CheckError("cannot run git: %s" % error.strerror)
    if completed.returncode != 0:
        raise CheckError(
            "%s ended with status %d: %s"
            % (
                " ".join(command),
                completed.returncode,
                completed.stderr.decode("utf-8", "replace").strip(),
            )
        )
    return completed.stdout


def commit(name):
    """Return the full SHA of the commit that name names."""
    return git("rev-parse", "--verify", "--end-of-options", name + "^{commit}").decode().strip()


def parents(sha):
    return git("rev-list", "--parents", "-n", "1", "--end-of-options", sha).decode().split()[1:]


def entries(sha):
    """Return every path of the tree of the commit, mapped to (mode, type, object)."""
    found = {}
    for record in git("ls-tree", "-r", "-z", "--full-tree", "--end-of-options", sha).split(b"\0"):
        if not record:
            continue
        head, path = record.split(b"\t", 1)
        mode, kind, obj = head.decode().split(" ")
        found[path] = (mode, kind, obj)
    return found


# Characters a path shows escaped: the controls (C0, DEL, C1), the format
# characters (such as the bidirectional overrides and the zero-width ones),
# and the line and paragraph separators.
ESCAPED_CATEGORIES = ("Cc", "Cf", "Zl", "Zp")


def shown(path):
    """Return path for a message, decoded as UTF-8, with every backslash,
    every character of ESCAPED_CATEGORIES and every byte that is not UTF-8
    escaped."""
    out = []
    for character in path.decode("utf-8", "surrogateescape"):
        code = ord(character)
        if character == "\\":
            out.append("\\\\")
        elif character == "\t":
            out.append("\\t")
        elif character == "\n":
            out.append("\\n")
        elif 0xDC80 <= code <= 0xDCFF:
            # surrogateescape keeps a byte that is not UTF-8 as U+DC80 + byte.
            out.append("\\x%02x" % (code - 0xDC00))
        elif code < 32 or code == 127:
            out.append("\\x%02x" % code)
        elif unicodedata.category(character) in ESCAPED_CATEGORIES:
            # As \uNNNN or \UNNNNNNNN: \xNN at 80 and above is a byte.
            out.append("\\u%04x" % code if code <= 0xFFFF else "\\U%08x" % code)
        else:
            out.append(character)
    return "".join(out)


def field(value, *keys):
    """Return value[keys[0]][keys[1]]...; an EventError names what is missing."""
    for key in keys:
        if not isinstance(value, dict) or key not in value:
            raise EventError("the event has no %s" % ".".join(keys))
        value = value[key]
    return value


def text(value, *keys):
    found = field(value, *keys)
    if not isinstance(found, str):
        raise EventError("%s of the event is not a string" % ".".join(keys))
    return found


def sha_of(value, *keys):
    found = text(value, *keys)
    if SHA.fullmatch(found) is None:
        raise EventError("%s of the event is not a commit SHA: %r" % (".".join(keys), found))
    return found


def differing(first, second):
    """Return the paths whose entries in the two trees differ."""
    return {path for path in set(first) | set(second) if first.get(path) != second.get(path)}


NOT_HELD = "the commit under test does not hold the pull request's version"
BEYOND = "the commit under test changes a file that the pull request does not change"


def judge(tested, base, head, merge_base):
    """Return the paths that the pull request changes, and what is wrong as
    (path, problem) pairs in path order, with the four trees as entries()."""
    own = differing(merge_base, head)
    problems = []
    for path in sorted(own | differing(base, tested)):
        if path in own:
            if tested.get(path) != head.get(path):
                problems.append((path, NOT_HELD))
        elif tested.get(path) != base.get(path):
            problems.append((path, BEYOND))
    return own, problems


def check(tested, base, head, branch, number):
    """Check tested (P) against base (Q) and head (H). Return the exit status."""
    bases = git("merge-base", "--all", base, head).decode().split()
    if len(bases) != 1:
        emit(
            "::error::%s: %s and the head %s of pull request #%s have %d merge bases, not one; %s"
            % (NAME, base, head, number, len(bases), NEXT % branch)
        )
        return 1
    merge_base = bases[0]
    own, problems = judge(entries(tested), entries(base), entries(head), entries(merge_base))
    for path, problem in problems:
        emit("%s: %s: %s" % (NAME, shown(path), problem))
    if problems:
        emit(
            "::error::%s: the commit under test is not pull request #%s's own files on %s "
            "(%d paths differ, first %s); %s"
            % (NAME, number, base, len(problems), shown(problems[0][0]), NEXT % branch)
        )
        return 1
    emit(
        "%s: commit %s is %s with the %d paths that pull request #%s changes since %s, "
        "as they are at its head %s"
        % (NAME, tested, base, len(own), number, merge_base, head)
    )
    return 0


def full_history():
    if git("rev-parse", "--is-shallow-repository").decode().strip() != "false":
        raise CheckError("the repository is shallow; check out the full history (fetch-depth: 0)")


def merge_group(event, branch):
    head_ref = text(event, "merge_group", "head_ref")
    base_ref = text(event, "merge_group", "base_ref")
    if base_ref != "refs/heads/" + branch:
        raise EventError(
            "merge_group.base_ref is %r, not 'refs/heads/%s'; teach this check the queue of "
            "that branch before the workflow runs for it" % (base_ref, branch)
        )
    match = re.fullmatch(
        r"refs/heads/gh-readonly-queue/%s/pr-([1-9][0-9]*)-([0-9a-f]{40})" % re.escape(branch),
        head_ref,
    )
    if match is None:
        raise EventError("merge_group.head_ref does not name a pull request: %r" % head_ref)
    number = match.group(1)
    full_history()
    tested = commit("HEAD")
    if tested != sha_of(event, "merge_group", "head_sha"):
        raise CheckError("HEAD %s is not the commit of the merge group" % tested)
    above = parents(tested)
    if not above:
        raise CheckError("the commit of the merge group %s has no parent" % tested)
    git("fetch", "--no-tags", "--quiet", "origin",
        "+refs/pull/%s/head:refs/merged-files-check/head" % number)
    head = commit("refs/merged-files-check/head")
    emit(
        "%s: merge group %s of pull request #%s on %s; its ref names %s; the head of the "
        "pull request is %s" % (NAME, tested, number, above[0], match.group(2), head)
    )
    return check(tested, above[0], head, branch, number)


def pull_request(event, branch):
    base_ref = text(event, "pull_request", "base", "ref")
    number = field(event, "pull_request", "number")
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise EventError("pull_request.number of the event is not a pull request number")
    if base_ref != branch:
        emit("%s: pull request #%d into %s, not %s; nothing to check"
             % (NAME, number, base_ref, branch))
        return 0
    head = sha_of(event, "pull_request", "head", "sha")
    full_history()
    tested = commit("HEAD")
    above = parents(tested)
    if len(above) != 2 or above[1] != head:
        raise CheckError(
            "HEAD %s is not a merge of the head %s of pull request #%d" % (tested, head, number)
        )
    emit("%s: test merge %s of pull request #%d on %s" % (NAME, tested, number, above[0]))
    return check(tested, above[0], head, branch, number)


def main(arguments):
    if len(arguments) != 3:
        raise EventError("usage: merged_files_check.py EVENT_NAME EVENT_FILE BRANCH")
    name, path, branch = arguments
    if BRANCH_NAME.fullmatch(branch) is None:
        raise EventError("BRANCH is not a branch name: %r" % branch)
    if name == "push":
        emit("%s: push run; no pull request, nothing to check" % NAME)
        return 0
    if name not in ("merge_group", "pull_request"):
        raise EventError("event %r is not one this check knows" % name)
    try:
        with open(path, "rb") as handle:
            event = json.loads(handle.read().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise EventError("cannot read the event file %s: %s" % (path, error))
    if name == "merge_group":
        return merge_group(event, branch)
    return pull_request(event, branch)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except EventError as error:
        emit("::error::%s, event: %s" % (NAME, error))
        sys.exit(2)
    except CheckError as error:
        emit("::error::%s: %s" % (NAME, error))
        sys.exit(1)
