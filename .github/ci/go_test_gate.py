#!/usr/bin/env python3
"""CI test gate for this Go module.

Usage, from the module root:

    python3 -I -B .github/ci/go_test_gate.py gate LIST [PACKAGES]
    python3 -I -B .github/ci/go_test_gate.py still-failing LIST [PACKAGES]
    python3 -I -B .github/ci/go_test_gate.py shard LIST PACKAGES SHARDS NAME RECORDS
    python3 -I -B .github/ci/go_test_gate.py combine LIST PACKAGES SHARDS RECORDS
    python3 -I -B .github/ci/go_test_gate.py check-list LIST PACKAGES

LIST is a text file naming the tests that cannot pass on a CI runner for host
reasons. It has two kinds of lines. An entry names a test that fails on the
runner. It is one line holding exactly a package import path, one space and
a test path:

    execution-substrate/es/app TestExample
    execution-substrate/es/app TestExample/rejects_a_missing_tool

A line for a test that skips itself on the runner is the word "skips-itself",
one space, and the same two things:

    skips-itself execution-substrate/es/app TestNeedsAService

A test path is a top-level test name, or the path that go test prints for a
subtest: that name and one or more further parts, joined by "/". go test
prints a space in a subtest name as "_", and it joins a subtest to its
parent with "/" whether or not the subtest's own name holds a "/". Empty
lines and lines whose first character is "#" are ignored. Every other line
must be of one of the two kinds.

A test name may hold only ASCII letters, digits and underscores, and every
further part of a test path the same plus "-", so an entry can never act as
a regular expression. A line applies only to the package it names, and it
stands for one test or one subtest of it:

  - the package must be a package of this module, and one that PACKAGES
    names when it is given;
  - go test must list the top-level test name exactly once for that package.
    A name defined in both the internal and the external test package of one
    directory is listed twice, and one entry would skip both;
  - no entry may lie inside another entry of the same package;
  - an entry for a whole test stands for that test with all of its subtests;
  - an entry for a subtest must stand for that subtest alone. go test reads
    a test path as the start of a path. The skip for TestA/x therefore also
    covers every test whose path starts with "TestA/x/": a subtest of x, and
    a subtest of TestA whose own name is "x/...". So a listed subtest must
    have no subtests of its own and no such neighbour. Otherwise the entry
    has to name a narrower subtest, or the whole test;
  - a line for a test that skips itself stands for exactly the test or
    subtest it names. It must not name an entry, lie inside one or hold
    one: what lies inside an entry does not run in the gate.

PACKAGES, when given, limits a mode to the packages that it names. It
is a package pattern relative to the module root: "./...", or "./" and one
or more directory names joined by "/", optionally with "/..." at the end,
such as ./scripts/... . A directory name holds only ASCII letters, digits,
"_", "-" and ".", starts with a letter, a digit or "_" and has no two "."
in a row, so the pattern stays inside the module, cannot be read as a flag
and has no "..." but the one at its end. The modes then work on exactly
the packages that "go list PACKAGES" prints, as they otherwise work on
those of "go list ./...", and every line of LIST must name one of them.
The workflow for macOS uses it to gate only the packages whose tests are
meant to run on macOS. Without PACKAGES the modes work on the whole module.

gate
    Checks the list, then runs every package of the module, or every
    package that PACKAGES names. A package with
    entries runs on its own with its own entries skipped. All other packages
    run with nothing skipped. For every package the gate then checks what
    go test reported:

      - Every top-level test that go test lists for the package and that is
        not an entry reported a verdict, and the testing package wrote the
        PASS line with which it closes a run of the tests. So a test binary
        that runs none of its tests, or only some, fails the gate.
      - The tests and subtests that skipped themselves are exactly the ones
        that LIST names with "skips-itself". A test that skips itself and
        is not listed fails the gate. So does a listed one that passes,
        fails or does not run: its line has to go. The log names every test
        that skipped itself, with what it wrote.

    The gate also writes which tests ran beside each listed subtest.

    A test that go test skips leaves no trace in its output. So a package
    with an entry for a subtest, once it has passed, runs a second time with
    the same entries skipped: the observed run described below. That run
    has to pass like the first, and the tests that go test skipped in it
    have to be exactly the entries of that package, each of them once. A
    skipped test that is not an entry is named, and so is an entry that was
    not skipped.

    Exits 0 only if every run and every check passes.

still-failing
    Checks the list, then judges every entry twice, in the package it names:
    in a run of that whole package with nothing skipped, and in a go test of
    its own. Exits 0 only if every entry fails in both and stands for itself
    alone. An entry that passes, skips itself or does not run in one of the
    two no longer belongs in the list. In a run of its own a test can fail
    only for want of what another test of its package leaves behind, and in
    the run of its package it can fail only because of what another listed
    test leaves behind. An entry for a subtest whose own run also starts
    another test covers more than itself. Each such entry is named, and the
    status is 1.

    An entry fails in a run only if the testing package reported its
    failure there. A test that was running when the test binary stopped
    has reported nothing: another test, a goroutine that an earlier test
    left behind or the time limit of go test may have stopped the binary,
    and the test might have passed. So a test that ends the process
    without reporting, for example with os.Exit or log.Fatal, cannot be
    listed.

    The run of a package has to come to its end: the testing package writes
    a closing line then. A run that does not was stopped. A listed test
    that panics reports its failure and ends the process, so it accounts
    for the stop if it reported its failure after the last test had started
    or gone on. The package then runs once more without the listed tests
    that did so, for the entries that have no verdict yet, and so on until
    a run comes to its end. A run that stops with no such listed test fails
    the step, whatever the entries reported before: something that the list
    does not name stopped it. The gate cannot tell a panic of a listed test
    from a stop that follows directly on its failure. In both the test
    reported its own failure, and the run without it shows whether the
    package still stops.

The observed run
    go test decides in one place whether -skip drops a test: in the function
    fullName in src/testing/match.go of the Go standard library. Every
    test and every subtest goes through it before it starts. For the
    observed run the gate copies that file and adds one call at the place
    where a test is dropped, and the function that the call names. The
    function appends the name of the dropped test to a file. go test gets
    the copy through -overlay, so the test binary of that one run is built
    with it. The installed toolchain is not changed, and no other run uses
    the copy.

    The copy is made from the file of the toolchain that runs the tests.
    That toolchain has to be the Go version in OBSERVED_GO_VERSION, and its
    file has to have the SHA-256 in MATCH_GO_SHA256. Otherwise the gate
    stops with status 1 before any test runs. So a new Go version needs a
    review of how its testing package skips tests, and new values here in
    the same change.

    This is what makes an entry for a subtest stand for that subtest alone.
    No pattern of go test skips TestA/x and not a neighbour named "x/...",
    and no run of x can show a neighbour that TestA starts only when x did
    not fail, for example after

        if !t.Run("x", ...) { return }

    In the gate x is skipped, so TestA goes on and reaches that neighbour,
    go test drops it with x, and the observed run writes its name down.
    What a test does not start is not skipped. A subtest that the listed x
    would start itself is part of x, and x does not run in the gate.

    The gate takes the record, like the output of go test, as the testing
    package wrote it. A test binary that a test starts with a -test.skip of
    its own writes into the same record, and the gate then fails. Nothing
    here is a defence against a test that forges the record or that output.

Times
    After every go test that runs tests, the gate names the slowest
    top-level tests of each package that go test reported on, with the
    seconds that go test reported for each, so the log shows where the time
    of a package went even when its run passed. It warns when a test binary
    ran for more than half of its time limit, TIME_LIMIT below: the warning
    is a line that GitHub shows on the page of the run, and it does not
    change the exit status.

Units
    The work of the two modes falls into units that do not depend on each
    other. The plan for a list and PACKAGES holds them in this order:

      gate:P                      for each package P with entries, in the
                                  order of the list: its run with its
                                  entries skipped, and the checks of it;
      observed:P                  for each such package that has an entry
                                  for a subtest: its observed run, and the
                                  checks of it;
      others                      when some packages have no entry: the go
                                  test of all of them, and the checks of
                                  each;
      still-failing-in-package:P  for each package with entries: the runs of
                                  that whole package, and the judgement of
                                  every entry in them;
      still-failing-alone:P       for each package with entries: the go test
                                  of each of its entries on its own, and the
                                  judgement of it.

    The mode gate runs the first three kinds, still-failing the other two,
    one unit after another. There a unit can depend on the one before it:
    gate makes no observed run of a package whose run failed, and
    still-failing makes no go test of an entry when no test of its package
    started. The mode shard runs every unit on its own.

shard
    Runs, on this host, the units that the file SHARDS gives to the shard
    NAME, and writes what came of them into the file NAME.json in the
    directory RECORDS, which it makes when it does not exist: the record.
    It checks the list first, as both modes do. The units are those of the
    plan for LIST and PACKAGES. A workflow runs every shard of SHARDS in a
    job of its own, side by side, and then combine. Exits 0 only if every
    unit of the shard passed. Writes the record also when a unit failed,
    but not when it stops early: with status 2, or with status 1 because a
    git or go command that it depends on failed, such as go list.

    SHARDS has one line for each shard: its name, one space, and its units,
    separated by single spaces. A name holds only lower-case letters,
    digits and "-", and does not start with "-". Exactly one line has the
    unit "*" as its only unit: its shard runs every unit of the plan that no
    other line names, so a package that gains entries is never left without
    a shard. No unit may appear twice, and a unit that the plan does not
    have is refused, so the file has to change when the plan loses a unit.
    Empty lines and lines that start with "#" are ignored.

    The record holds the tree of HEAD (git rev-parse HEAD^{tree}), the
    SHA-256 of LIST and of SHARDS, PACKAGES, the name of the shard, every
    unit of the plan in order, and for each unit that the shard ran whether
    it passed and how many seconds it took.

combine
    Checks that the shards together ran every unit of the plan exactly once
    and that every unit and every job before it passed. It reads the
    records in RECORDS and the environment variable GO_TEST_GATE_JOBS,
    which the workflow sets to what it says of the jobs that this job
    depends on (toJSON(needs)). It fails when that variable is missing or
    names a job that did not end with success; when RECORDS does not
    exist; when a file in RECORDS is not a record, or not the record that
    its name says; when SHARDS has a
    shard that has no record, or a record names a shard that SHARDS does
    not have; when a record was made for another tree than HEAD, another
    LIST, SHARDS or PACKAGES, or another plan than the other records; when
    a shard ran other units than SHARDS gives it; when a unit of the plan
    ran in no shard or in more than one; and when a unit failed. It runs
    no go command and no test. The plan is the one that every shard worked
    out on its own host, which have to agree.

    A job that a workflow skips counts as passed for a required check. So
    the job that runs combine has to run whatever happened to the jobs
    before it, and it is the one that a branch rule requires.

    One case passes without records: a run for a draft pull request whose
    jobs before this one were all skipped. A workflow may skip its gate on
    a draft, as go-macos.yml does, and run it when the pull request is
    marked ready for review. combine takes the draft only from what GitHub
    Actions says of the run: GITHUB_EVENT_NAME is pull_request, and the
    event payload at GITHUB_EVENT_PATH holds a pull_request whose draft is
    true. A merge queue run, a pull request that is not a draft, a payload
    that cannot be read, or a job that ran or ended otherwise than skipped
    takes the checks above, which then fail where a job did not succeed.

check-list
    Checks LIST without building or running a test, for the operating system
    and the architecture that GOOS and GOARCH name, which need not be those
    of this host. gate, still-failing and shard check LIST before they run
    a test, but only on the host that the list is for. go.yml uses this
    mode to check the list of go-macos.yml on Linux, so that a wrong line
    there fails within minutes, also on a draft pull request, which gets no
    macOS runner.

    It checks the lines as those modes do, and that every line names one of
    the packages that "go list PACKAGES" prints. In the place of the names
    that go test lists it reads the test files that the go command would
    build for GOOS and GOARCH: one of them has to hold a line that starts
    with "func NAME(t *testing.T)", where NAME is the top-level test name
    and any name may stand for t, or none, as gofmt writes every test. So it
    refuses a test that was renamed, removed or moved to another package,
    and TestMain, which go test does not list as a test when it takes a
    *testing.M. It does not see a name that is defined twice,
    a subtest that does not exist, or whether a test still fails or skips
    itself: that takes the test binary, and those modes see it.

Exit status: 0 on success, 1 when a Go command or a check of a run fails, 2
when the list, SHARDS or the command line is wrong. No test has run when
the status is 2.
"""

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

# One entry: a package import path, one space, a test path. Every part of the
# test path is letters, digits and underscores (a part after the first may
# also hold "-"), so it has no meaning as a regular expression beyond its own
# text.
# The package is accepted only if it is exactly one of the import paths that
# "go list ./..." (or "go list PACKAGES") prints, so it cannot be a package
# pattern either.
ENTRY = re.compile(
    r"([A-Za-z0-9_][A-Za-z0-9_./-]*) (Test[A-Za-z0-9_]+(?:/[A-Za-z0-9_-]+)*)"
)

# A line for a test that skips itself: this word, one space and an entry.
SELF_SKIP = "skips-itself"
SKIP_LINE = re.compile(re.escape(SELF_SKIP) + " " + ENTRY.pattern)

MODES = ("gate", "still-failing", "shard", "combine", "check-list")

# PACKAGES: "./..." or "./" and directory names joined by "/", optionally
# with "/..." at the end. See "PACKAGES" above.
WHOLE_MODULE = "./..."
DIRECTORY_NAME = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]|\.(?!\.))*"
PACKAGES = re.compile(
    r"\./(?:\.\.\.|%(name)s(?:/%(name)s)*(?:/\.\.\.)?)" % {"name": DIRECTORY_NAME}
)

USAGE = (
    "usage: go_test_gate.py gate|still-failing LIST [PACKAGES], "
    "go_test_gate.py shard LIST PACKAGES SHARDS NAME RECORDS, "
    "go_test_gate.py combine LIST PACKAGES SHARDS RECORDS or "
    "go_test_gate.py check-list LIST PACKAGES, where PACKAGES is a "
    "package pattern relative to the module root, such as ./scripts/..."
)

# The actions with which "go test -json" reports the end of a test.
VERDICTS = ("pass", "fail", "skip")

# The time limit that every go test of the gate that runs tests gives each
# test binary, in place of go test's default of 10 minutes. A test binary
# that runs longer panics with the stacks of its goroutines and the names of
# the tests still running. The slowest package is
# execution-substrate/scripts, and its slowest run is the one on macOS with
# nothing skipped. Since the gate runs in shards (ES PR #110), that run took
# 1086 to 1597 seconds, 1373 at the median, in the 16 runs of go-macos.yml of
# 2026-12-11 that ran every shard and passed (48689365261 to 48781126576);
# the slowest was run 48761307418. Before the shards its slowest run that
# ended took 1144 s (run 47455955600). In the same runs the other macOS runs
# of the package took at most 1354 s, and on Linux, in the 17 runs of go.yml
# of 2026-12-11 that ran in shards and passed (48689365268 to 48813257628),
# its runs took 868 to 1126 seconds. Comparable runs of one tree (the same run of the same
# step) have differed by up to 1.49 times on a runner that was slower
# throughout the job: 325 s against 483 s on macOS, on the same runner image
# (runs 45563767720 and 45569786235). They differed once by 1.88 times, from
# a stall of about 488 seconds inside one run on a runner that was not slower
# (run 47302594128). The limit assumes a runner 50 percent slower than the
# slowest run that ended, with one such stall on top: 1.5 times 1597 s, and
# 488 s, make 2884 s, inside the 3600 s of 60 minutes, about 2.25 times the
# slowest run that ended. That holds if a stall adds a fixed time. A stall
# that grows with the run would not fit (1.88 times 1.5 times 1597 s is
# 4503 s), and which of the two that one stall was is not known. A hung test
# binary still stops within 60 minutes, inside the job's own time limit in
# each workflow that runs the gate, so the log shows where it hung.
TIME_LIMIT = "60m"

# TIME_LIMIT in seconds. TIME_LIMIT is a whole number of minutes.
TIME_LIMIT_SECONDS = int(re.fullmatch(r"([1-9][0-9]*)m", TIME_LIMIT).group(1)) * 60

# After every go test that runs tests, the gate names the slowest top-level
# tests of each package that reported on, with the seconds that go test
# reported for each, so a log shows where the time of a package went even
# when its run passed. It names this many of them.
SLOWEST_SHOWN = 5

# A test binary that runs for more than this many seconds gets a warning,
# which GitHub shows on the page of the run, whatever came of the run. The
# limit is meant to be about twice the slowest run that ended, see
# TIME_LIMIT, so a run past half of it shows that the margin is going. The
# warning comes while the assumption of TIME_LIMIT can still hold, which it
# does up to a slowest run of (TIME_LIMIT - 488 s) / 1.5, 2075 seconds for
# 60 minutes.
WARN_AFTER_SECONDS = TIME_LIMIT_SECONDS // 2

# The observed run. See "The observed run" above.
#
# The Go version whose testing package was read for it, and the SHA-256 of
# src/testing/match.go in that version.
OBSERVED_GO_VERSION = "go1.26.12"
MATCH_GO_SHA256 = "f28418759ed48c72821b5ecc3700041b74151108557618f50d355ea98a1bbebe"
# The one place in that file where a test is dropped because -skip matches
# it, and the same place with the recording call added.
SKIP_BRANCH = "\tif skip && !partialSkip {\n\t\treturn name, false, false\n\t}\n"
RECORDING_SKIP_BRANCH = (
    "\tif skip && !partialSkip {\n"
    "\t\tgoTestGateRecordSkipped(name)\n"
    "\t\treturn name, false, false\n"
    "\t}\n"
)
# The environment variable that names the file for the dropped names. The
# test binary reads it once, when it starts, so a test that changes its
# environment does not switch the recording off. The file has to exist: a
# name that cannot be written ends the test binary.
SKIPPED_NAMES = "GO_TEST_GATE_SKIPPED_NAMES"
RECORDER = """
// Added by .github/ci/go_test_gate.py for its observed run. Not part of Go.
var goTestGateSkippedNames = os.Getenv("%s")

func goTestGateRecordSkipped(name string) {
	if goTestGateSkippedNames == "" {
		return
	}
	file, err := os.OpenFile(goTestGateSkippedNames, os.O_WRONLY|os.O_APPEND, 0)
	if err == nil {
		_, err = file.WriteString(name + "\\n")
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		panic("go_test_gate: cannot record the skipped test " + name + ": " + err.Error())
	}
}
""" % SKIPPED_NAMES


class ListError(Exception):
    """The list or the command line is wrong. Exit status 2."""


class GoError(Exception):
    """A Go command that the gate depends on failed. Exit status 1."""


def emit(text):
    """Write one line to the log, whatever the locale of the host is."""
    sys.stdout.buffer.write((text + "\n").encode("utf-8", "replace"))
    sys.stdout.buffer.flush()


def inside(path, other):
    """Report whether test path "path" starts with test path "other" and a "/".

    That holds for a subtest of "other" at any depth, and for a test beside
    "other" whose own name starts with the last part of "other" and a "/".
    go test tells them apart no more than this does.
    """
    return path.startswith(other + "/")


def nearest_above(path, tests):
    """Return the longest of the given test paths that "path" is inside of.

    Returns None when there is none.
    """
    parts = path.split("/")
    for length in range(len(parts) - 1, 0, -1):
        candidate = "/".join(parts[:length])
        if candidate in tests:
            return candidate
    return None


def read_entries(path):
    """Return the list's entries and its lines for tests that skip themselves.

    Both are (package, test path) pairs, in file order.
    """
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError as error:
        raise ListError("cannot read %s: %s" % (path, error.strerror))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ListError("%s is not valid UTF-8" % path)
    entries = []
    skips = []
    for number, line in enumerate(text.split("\n"), start=1):
        if line == "" or line.startswith("#"):
            continue
        match = ENTRY.fullmatch(line)
        kind = entries
        if match is None:
            match = SKIP_LINE.fullmatch(line)
            kind = skips
        if match is None:
            raise ListError(
                "%s line %d is not '<package> <TestName>[/<subtest>...]' and not "
                "'%s <package> <TestName>[/<subtest>...]': %r"
                % (path, number, SELF_SKIP, line)
            )
        entry = (match.group(1), match.group(2))
        for package, other in entries:
            if package != entry[0]:
                continue
            if other == entry[1] and kind is entries:
                raise ListError("%s line %d repeats an entry: %r" % (path, number, line))
            if kind is entries and (inside(entry[1], other) or inside(other, entry[1])):
                raise ListError(
                    "%s line %d: one of %r and %r lies inside the other; "
                    "an entry must not overlap another entry"
                    % (path, number, entry[1], other)
                )
        for package, other in skips:
            if package == entry[0] and other == entry[1] and kind is skips:
                raise ListError("%s line %d repeats a line: %r" % (path, number, line))
        for package, other in skips if kind is entries else entries:
            if package != entry[0]:
                continue
            if other == entry[1] or inside(entry[1], other) or inside(other, entry[1]):
                raise ListError(
                    "%s line %d: %r and %r overlap, and one of them is an entry; a "
                    "line for a test that skips itself must not name an entry, lie "
                    "inside one or hold one" % (path, number, entry[1], other)
                )
        kind.append(entry)
    return entries, skips


def by_package(entries):
    """Group test paths under their package, keeping list order."""
    grouped = {}
    for package, path in entries:
        grouped.setdefault(package, []).append(path)
    return grouped


def exact_paths(paths):
    """Return the narrowest pattern that go test has for the given test paths.

    go test splits a -run or -skip pattern at "|" into alternatives and each
    alternative at "/" into one expression per part of the test path. Every
    part is anchored here, so "^A$/^b$" does not match A itself and not a
    subtest of A with another name. It does match every test whose path
    starts with "A/b/": go test splits the path of a test at "/" as well
    and compares only as many parts as the pattern has. No pattern is
    narrower than that, which is why the gate has an observed run that
    shows what the pattern dropped. The reading of "|" is why entries of
    one package must not overlap: go test stops at the first alternative
    that matches even in part.
    """
    return "|".join(
        "/".join("^" + part + "$" for part in path.split("/")) for path in paths
    )


def show(command, variables=None):
    """Write a command to the log, after the variables set for it alone."""
    settings = [
        "%s=%s" % (name, shlex.quote(value)) for name, value in sorted((variables or {}).items())
    ]
    emit("+ " + " ".join(settings + [shlex.join(command)]))


def run(command):
    """Run a command with its output going to the log. Return its exit status."""
    show(command)
    return subprocess.run(command).returncode


def capture(command):
    """Run a command and return its exit status and its standard output."""
    show(command)
    done = subprocess.run(command, stdout=subprocess.PIPE)
    return done.returncode, done.stdout.decode("utf-8", "replace")


class Run:
    """What "go test -json" reported for one package in one run."""

    def __init__(self):
        # The verdict (pass, fail or skip) of every test and subtest that
        # reported one.
        self.verdicts = {}
        # The tests and subtests that started.
        self.started = set()
        # The tests and subtests that reported skip, each with what it wrote.
        self.skipped = {}
        # The tests that stopped to run in parallel later and have not gone on.
        self.waiting = set()
        # Whether the testing package wrote the PASS line that closes a run
        # of the tests. A test binary that never runs them does not write it.
        self.closed = False
        # Whether the testing package wrote that line or the FAIL line in its
        # place. A test binary that a test stops writes neither.
        self.finished = False
        # The events that name a test are counted. "began" is the number of
        # the last one with which a test started or went on, and "reported"
        # holds for every verdict the number of its event.
        self.events = 0
        self.began = 0
        self.reported = {}
        # How go test says the package ended: pass, fail, or skip for a
        # package without test files. None when it did not say.
        self.ended = None
        # The seconds that go test reported for every top-level test that
        # reported a verdict, and for the test binary as a whole, when it
        # said. A test binary that a test stops reports the latter too.
        self.seconds = {}
        self.binary_seconds = None


def said(outputs):
    """Return in one line what a test wrote, without the lines of go test."""
    lines = [line.strip() for line in "".join(outputs).split("\n")]
    lines = [line for line in lines if line and not line.startswith(("=== ", "--- "))]
    if not lines:
        return "it wrote nothing"
    more = " [and %d more lines]" % (len(lines) - 1) if len(lines) > 1 else ""
    return lines[0][:240] + more


def elapsed(event):
    """Return the seconds that a go test event reports, or None when it
    reports none."""
    value = event.get("Elapsed")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def report_times(runs):
    """Write to the log, for every package of one go test that reported on,
    its slowest top-level tests, and a warning when its test binary ran for
    more than WARN_AFTER_SECONDS."""
    for package in sorted(runs):
        if package == "":
            continue
        result = runs[package]
        if result.seconds:
            slowest = sorted(result.seconds.items(), key=lambda item: (-item[1], item[0]))
            emit(
                "slowest tests of %s in this run: %s"
                % (
                    package,
                    ", ".join("%s %.2f s" % (test, seconds) for test, seconds in slowest[:SLOWEST_SHOWN]),
                )
            )
        if result.binary_seconds is not None and result.binary_seconds > WARN_AFTER_SECONDS:
            emit(
                "::warning title=Test binary near its time limit::%s ran for %.0f s, more than "
                "half of the time limit of %s for a test binary; review TIME_LIMIT in "
                ".github/ci/go_test_gate.py" % (package, result.binary_seconds, TIME_LIMIT)
            )


def go_test_json(arguments, variables=None):
    """Run "go test -json" with the gate's TIME_LIMIT and the given arguments.

    Writes to the log what plain "go test" would: everything that belongs to
    no test, and the output of every top-level test that does not end with
    pass or skip, its subtests included. Then writes what report_times
    writes. Returns the exit status and a Run for every package that go test
    reported on, by import path. variables holds environment variables to
    set for this command alone.
    """
    command = ["go", "test", "-json", "-timeout=" + TIME_LIMIT] + arguments
    show(command, variables)
    environment = None
    if variables:
        environment = dict(os.environ)
        environment.update(variables)
    process = subprocess.Popen(command, stdout=subprocess.PIPE, env=environment)
    runs = {}
    pending = {}
    wrote = {}
    for raw in process.stdout:
        line = raw.decode("utf-8", "replace")
        try:
            event = json.loads(line)
        except ValueError:
            event = None
        if not isinstance(event, dict):
            emit(line.rstrip("\n"))
            continue
        package = event.get("Package")
        if not isinstance(package, str):
            package = ""
        result = runs.setdefault(package, Run())
        verdicts, started = result.verdicts, result.started
        test = event.get("Test")
        action = event.get("Action")
        output = event.get("Output")
        if not isinstance(output, str):
            output = ""
        if not isinstance(test, str) or test == "":
            if output:
                emit(output.rstrip("\n"))
            if output == "PASS\n":
                result.closed = True
            if output in ("PASS\n", "FAIL\n"):
                result.finished = True
            if action in VERDICTS:
                result.ended = action
                result.binary_seconds = elapsed(event)
            continue
        top = test.split("/")[0]
        started.add(test)
        result.events += 1
        if action in ("run", "cont"):
            result.began = result.events
        if output:
            pending.setdefault((package, top), []).append(output)
            wrote.setdefault((package, test), []).append(output)
        if action == "pause":
            result.waiting.add(test)
        if action == "cont":
            result.waiting.discard(test)
        if action in VERDICTS:
            verdicts[test] = action
            result.reported[test] = result.events
            own = wrote.pop((package, test), [])
            if action == "skip":
                result.skipped[test] = said(own)
            if test == top:
                seconds = elapsed(event)
                if seconds is not None:
                    result.seconds[test] = seconds
                kept = pending.pop((package, top), [])
                if action == "fail" and kept:
                    emit("".join(kept).rstrip("\n"))
    status = process.wait()
    for key in sorted(pending):
        # A test that began and reported no verdict: the test binary stopped.
        emit("".join(pending[key]).rstrip("\n"))
    report_times(runs)
    return status, runs


def one(runs, package):
    """Return what a go test run reported for the package, or an empty Run."""
    return runs.get(package) or Run()


def module_packages(pattern):
    """Return the import path of every package that the pattern names in the
    module in the current directory."""
    status, output = capture(["go", "list", pattern])
    if status != 0:
        raise GoError("go list %s failed" % pattern)
    packages = [line for line in output.split("\n") if line != ""]
    if not packages:
        raise GoError("go list %s named no package" % pattern)
    if len(set(packages)) != len(packages):
        raise GoError("go list %s named a package twice" % pattern)
    return packages


def top_level_tests(package):
    """Return the top-level test names that go test lists for the package.

    A name appears once for each definition. Returns None when the test
    binary could not be listed, for example because the package does not
    compile. Listing runs no test.
    """
    status, output = capture(["go", "test", "-list", "^Test", package])
    if status != 0:
        return None
    return [line for line in output.split("\n") if line.startswith("Test")]


def check_packages(lines, packages, pattern):
    """Raise ListError unless every package with a line is one of packages,
    the packages that the pattern names."""
    for package in lines:
        if package not in packages:
            if pattern == WHOLE_MODULE:
                raise ListError("listed package is not a package of this module: %s" % package)
            raise ListError(
                "listed package is not a package that %s names: %s" % (pattern, package)
            )


def check_list(grouped, declared, packages, pattern):
    """Check the lines against the module. Raise ListError on a wrong line.

    grouped holds the entries and declared the lines for tests that skip
    themselves, both by package. packages are the packages that the pattern
    names. Returns, for each package with a line, the top-level test names
    of its test binary, or None where that binary could not be listed.
    """
    lines = {}
    for kind in (grouped, declared):
        for package, paths in kind.items():
            lines.setdefault(package, []).extend(paths)
    check_packages(lines, packages, pattern)
    listings = {}
    for package, paths in lines.items():
        listed = top_level_tests(package)
        listings[package] = listed
        if listed is None:
            continue
        for path in paths:
            name = path.split("/")[0]
            count = listed.count(name)
            if count == 0:
                raise ListError(
                    "listed test is not defined in package %s: %s" % (package, name)
                )
            if count != 1:
                raise ListError(
                    "listed test %s is defined %d times in package %s (in its "
                    "internal and its external test package); one entry would "
                    "skip all of them" % (name, count, package)
                )
    return listings


def test_sources(package):
    """Return the text of every test file of the package, internal and
    external, that the go command would build for GOOS and GOARCH."""
    status, output = capture([
        "go", "list", "-f",
        '{{range .TestGoFiles}}{{$.Dir}}/{{.}}{{"\\n"}}{{end}}'
        '{{range .XTestGoFiles}}{{$.Dir}}/{{.}}{{"\\n"}}{{end}}',
        package,
    ])
    if status != 0:
        raise GoError("go list of the test files of %s failed" % package)
    sources = []
    for path in output.split("\n"):
        if path == "":
            continue
        try:
            with open(path, "rb") as handle:
                sources.append(handle.read())
        except OSError as error:
            raise GoError("cannot read %s: %s" % (path, error.strerror))
    return sources


def check_list_from_sources(entries, skips, list_path, pattern):
    """The mode check-list, as "check-list" describes. Returns 0."""
    packages = module_packages(pattern)
    lines = by_package(entries + skips)
    try:
        check_packages(lines, packages, pattern)
        for package, paths in lines.items():
            sources = test_sources(package)
            for path in paths:
                name = path.split("/")[0]
                start = re.compile(
                    rb"^func %s\((?:\w+ )?\*testing\.T\)" % name.encode("ascii"), re.MULTILINE
                )
                if not any(start.search(source) for source in sources):
                    raise ListError(
                        "listed test is not defined in package %s: %s" % (package, name)
                    )
    except ListError as error:
        raise ListError("%s: %s" % (list_path, error))
    emit(
        "test gate list passed: every line of %s names a test of a package that %s names "
        "(%d entries and %d tests that skip themselves)"
        % (list_path, pattern, len(entries), len(skips))
    )
    return 0


def check_gated_run(package, paths, skips, listed, result, list_path, beside=True):
    """Compare what go test reported for a gated run of a package with the list.

    paths holds the entries of the package and skips its lines for tests
    that skip themselves. Returns the problems found. Unless "beside" is
    false, writes one line per listed subtest saying which tests ran beside
    it: the tests with the same nearest test above them among those that
    ran. It then also writes every test that skipped itself. A part of a
    listed path need not be a test, because the name of a subtest may itself
    hold a "/". So only the top-level test of a listed subtest is required
    to have run here. The observed run requires the listed subtest itself to
    be reached, and still-failing requires it to start.
    """
    verdicts = result.verdicts
    if result.ended not in ("pass", "skip"):
        return ["%s: go test did not report that the package passed" % package]
    problems = []
    if result.ended == "pass" and not result.closed:
        problems.append(
            "%s: the test binary ended without the PASS line that the testing "
            "package writes when it has run the tests. A TestMain that does not "
            "call m.Run switches every test of its package off" % package
        )
    whole = {path for path in paths if "/" not in path}
    missing = sorted(
        {name for name in listed if name not in whole and name not in verdicts}
    )
    if missing:
        problems.append(
            "%s: tests that are not listed did not run: %s" % (package, ", ".join(missing))
        )
    for path in paths if beside else ():
        parent = nearest_above(path, verdicts)
        if parent is None:
            # A whole test, or a subtest of a test reported as missing above.
            continue
        neighbours = sorted(
            test for test in verdicts if nearest_above(test, verdicts) == parent
        )
        emit(
            "%s: %s ran without the listed %s; beside it ran: %s"
            % (
                package,
                parent,
                path[len(parent) + 1 :],
                ", ".join(
                    "%s %s" % (test[len(parent) + 1 :], verdicts[test]) for test in neighbours
                )
                or "nothing",
            )
        )
    if beside and result.skipped:
        emit("::group::%s: %d tests skipped themselves" % (package, len(result.skipped)))
        for test in sorted(result.skipped):
            emit("skips itself: %s %s: %s" % (package, test, result.skipped[test]))
        emit("::endgroup::")
    unlisted = sorted(test for test in result.skipped if test not in skips)
    for test in unlisted:
        emit(
            "::error::test skips itself and is not listed: %s %s (%s). A test that "
            "cannot run on this host needs the line '%s %s %s' in %s, with its "
            "reason in a comment. A test that can run here must not skip itself."
            % (package, test, result.skipped[test], SELF_SKIP, package, test, list_path)
        )
    stale = [path for path in skips if path not in result.skipped]
    for path in stale:
        emit(
            "::error::listed test no longer skips itself on this host (%s): %s %s. "
            "Delete its line from %s, or correct the line."
            % (
                "it passes" if verdicts.get(path) == "pass" else "it did not run",
                package,
                path,
                list_path,
            )
        )
    if unlisted or stale:
        problems.append(
            "%s: the tests that skipped themselves are not exactly the listed ones" % package
        )
    return problems


def recording_overlay(directory):
    """Write what the observed run needs into the directory.

    Returns the path of the overlay file for go test. It puts a copy of
    src/testing/match.go that records every test dropped by -skip in the
    place of the file of the toolchain. Raises GoError unless the toolchain
    is the one this was written against.
    """
    status, output = capture(["go", "env", "GOVERSION", "GOROOT"])
    answers = output.split("\n")
    if status != 0 or len(answers) != 3 or answers[2] != "" or not os.path.isabs(answers[1]):
        raise GoError("go env GOVERSION GOROOT failed")
    version, goroot = answers[0], answers[1]
    if version != OBSERVED_GO_VERSION:
        raise GoError(
            "the observed run is written against %s, and the go command is %s. Review "
            "how the testing package of that version skips tests, then set "
            "OBSERVED_GO_VERSION and MATCH_GO_SHA256 in go_test_gate.py"
            % (OBSERVED_GO_VERSION, version)
        )
    stock = os.path.join(goroot, "src", "testing", "match.go")
    try:
        with open(stock, "rb") as handle:
            raw = handle.read()
    except OSError as error:
        raise GoError("cannot read %s: %s" % (stock, error.strerror))
    found = hashlib.sha256(raw).hexdigest()
    if found != MATCH_GO_SHA256:
        raise GoError(
            "%s is not the file of %s that the observed run is written against: its "
            "SHA-256 is %s, not %s" % (stock, OBSERVED_GO_VERSION, found, MATCH_GO_SHA256)
        )
    text = raw.decode("utf-8")
    if text.count(SKIP_BRANCH) != 1:
        raise GoError("%s does not drop skipped tests in exactly one place" % stock)
    changed = os.path.join(directory, "match.go")
    with open(changed, "wb") as handle:
        handle.write((text.replace(SKIP_BRANCH, RECORDING_SKIP_BRANCH) + RECORDER).encode("utf-8"))
    overlay = os.path.join(directory, "overlay.json")
    with open(overlay, "w") as handle:
        json.dump({"Replace": {stock: changed}}, handle)
    return overlay


def observed_run(package, paths, skips, listed, overlay, record, list_path):
    """Run a package with entries once more and check what go test skipped.

    The test binary of this run writes the name of every test that -skip
    drops into the file "record". Returns the problems found: the run or
    its checks fail, or the names are not exactly the entries, each once.
    """
    with open(record, "wb"):
        pass
    emit("%s: observed run, with every test that -skip drops written down" % package)
    status, runs = go_test_json(
        ["-count=1", "-overlay", overlay, "-skip", exact_paths(paths), package],
        {SKIPPED_NAMES: record},
    )
    if status != 0:
        return ["the observed run of " + package]
    problems = [
        "observed run: " + problem
        for problem in check_gated_run(
            package, paths, skips, listed, one(runs, package), list_path, beside=False
        )
    ]
    try:
        with open(record, "rb") as handle:
            names = handle.read().decode("utf-8", "replace").split("\n")
    except OSError as error:
        return problems + [
            "the record of the observed run of %s cannot be read: %s"
            % (package, error.strerror)
        ]
    # Every name is written with a line end after it.
    if names.pop() != "":
        return problems + ["the record of the observed run of %s ends inside a name" % package]
    unlisted = sorted({name for name in names if name not in paths})
    for name in unlisted:
        entry = nearest_above(name, paths)
        if entry is None:
            # Not a test that an entry of this run can drop. A test binary
            # that a test starts with a -test.skip of its own writes into
            # the same record.
            emit(
                "::error::the gate skipped a test that is not listed: %s %s. No "
                "entry covers it. A test of this package ran a test binary with "
                "a -test.skip of its own." % (package, name)
            )
            continue
        emit(
            "::error::the gate skipped a test that is not listed: %s %s. The entry "
            "%s covers it as well, because go test reads a test path as the start "
            "of a path. An entry for a subtest must be the only test whose path "
            "starts with its own. In %s, name a narrower subtest, or list the "
            "whole test %s." % (package, name, entry, list_path, name.split("/")[0])
        )
    unskipped = [path for path in paths if path not in names]
    for path in unskipped:
        emit(
            "::error::the gate did not skip the listed %s %s: the observed run did "
            "not reach a test of that name, so the line skipped nothing. Correct "
            "the line in %s, or delete it." % (package, path, list_path)
        )
    repeated = sorted({name for name in names if names.count(name) != 1})
    if repeated:
        emit(
            "::error::the observed run of %s wrote down a skipped test more than "
            "once: %s" % (package, ", ".join(repeated))
        )
    if unlisted or unskipped or repeated:
        problems.append(
            "%s: the tests that go test skipped are not exactly the listed ones" % package
        )
    if not problems:
        emit(
            "%s: the observed run passed; go test skipped exactly the listed tests "
            "of this package (%d), each once" % (package, len(paths))
        )
    return problems


def gate(entries, skips, list_path, pattern):
    packages = module_packages(pattern)
    grouped = by_package(entries)
    declared = by_package(skips)
    listings = check_list(grouped, declared, packages, pattern)
    others = packages_without_entries(packages, grouped)

    scratch = None
    if any("/" in path for _, path in entries):
        scratch = tempfile.mkdtemp(prefix="go-test-gate-")
    try:
        overlay = None
        if scratch is not None:
            overlay = recording_overlay(scratch)
        failed = []
        for package, paths in grouped.items():
            listed = listings[package]
            if listed is None:
                # The run of this package below reports the reason.
                failed.append("go test -list for " + package)
            problems = gated_package(package, paths, declared, listed, list_path)
            if not problems and listed is not None and has_subtest(paths):
                problems = observed_run(
                    package,
                    paths,
                    declared.get(package, []),
                    listed,
                    overlay,
                    os.path.join(scratch, "skipped-names.txt"),
                    list_path,
                )
            failed.extend(problems)
        failed.extend(packages_without_entries_run(others, declared, listings, list_path))
    finally:
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)

    if failed:
        emit("::error::test gate failed: " + "; ".join(failed))
        return 1
    emit(
        "test gate passed: %d packages, %d of them with skipped entries (%d entries); "
        "%d tests skipped themselves, all of them listed"
        % (len(packages), len(grouped), len(entries), len(skips))
    )
    return 0


def has_subtest(paths):
    """Report whether one of the entries of a package is for a subtest."""
    return any("/" in path for path in paths)


def packages_without_entries(packages, grouped):
    """Return the packages that have no entry, in the order of go list."""
    others = [package for package in packages if package not in grouped]
    if len(others) + len(grouped) != len(packages):
        raise GoError("the packages with and without entries do not add up")
    return others


def gated_package(package, paths, declared, listed, list_path):
    """Run one package with its entries skipped, as "gate" describes, and
    check the run. listed is what check_list found for the package. Returns
    the problems found. The observed run is not part of this."""
    status, runs = go_test_json(["-count=1", "-skip", exact_paths(paths), package])
    if status != 0:
        return [package]
    if listed is None:
        return []
    return check_gated_run(
        package, paths, declared.get(package, []), listed, one(runs, package), list_path
    )


def packages_without_entries_run(others, declared, listings, list_path):
    """Run every package without entries in one go test and check each.
    listings holds what check_list found and gains the others. Returns the
    problems found."""
    failed = []
    for package in others:
        # The packages with a line were listed when the list was checked.
        if package not in listings:
            listings[package] = top_level_tests(package)
        if listings[package] is None:
            # The run below reports the reason.
            failed.append("go test -list for " + package)
    if not others:
        return failed
    status, runs = go_test_json(["-count=1"] + others)
    if status != 0:
        failed.append("the packages without entries")
    for package in others:
        result = one(runs, package)
        if result.ended == "fail" or listings[package] is None:
            # go test has said so above, and the status is not 0.
            continue
        failed.extend(
            check_gated_run(
                package, [], declared.get(package, []), listings[package], result, list_path
            )
        )
    return failed


def also_covered(path, started):
    """Return the tests that an entry covers besides the one it names.

    "started" holds the tests that started in a run of that entry alone. An
    entry for a whole test stands for the test and all of its subtests, and
    its one anchored part can start nothing else. An entry for a subtest
    stands for that subtest alone, so every other test that started inside
    its path is one that the same pattern skips in the gate.
    """
    if "/" not in path:
        return []
    return sorted(test for test in started if inside(test, path))


def subtests_note(path, verdicts, started):
    """Return a note on how the subtests of a listed whole test ended, or ""."""
    if "/" in path:
        return ""
    ended = [verdicts.get(test, "unfinished") for test in started if inside(test, path)]
    counts = [
        "%d %s" % (ended.count(how), how)
        for how in VERDICTS + ("unfinished",)
        if ended.count(how)
    ]
    return " (its subtests: %s)" % ", ".join(counts) if counts else ""


def judged(path, result):
    """Return how a listed test ended in a run: fail, pass, skip, or why not.

    Only a verdict that the testing package reported counts. A test that
    started and has none waited to run in parallel, or was running, when the
    test binary stopped. Whatever stopped it, the test did not report a
    failure of its own.
    """
    found = result.verdicts.get(path)
    if found is not None:
        return found
    if path in result.waiting:
        return "waiting"
    if path in result.started:
        return "unfinished"
    return "missing"


# How the judgements that are not "fail" read in a message.
NOT_FAILING = {
    "pass": "it passes",
    "skip": "it skips itself",
    "missing": "it did not run",
    "waiting": "it did not get to run: it waited to run in parallel when the test binary stopped",
    "unfinished": (
        "it reported no failure: the test binary stopped while it ran, and only a "
        "failure that the testing package reports counts"
    ),
}
# The same, in a few words, for the listed tests that a stopped run of their
# package left without a verdict.
NO_VERDICT = {
    "missing": "did not run",
    "waiting": "waited to run in parallel",
    "unfinished": "was running",
}


def in_the_run_of_its_package(package, paths):
    """Judge every entry of a package in a run of that whole package.

    Returns None when no test of the package started. Otherwise returns two
    values. The first holds the entries that do not fail there, each with
    how it ended. The second is None when the last run came to its end.
    When that run stopped with no listed test to account for it, the second
    holds the entries that it left without a verdict, each with its state,
    and the first does not hold them.

    The first run skips nothing. A run that does not come to its end was
    stopped: by a test that panicked or ended the process, by a goroutine
    that a test left behind, or by the time limit of go test. A listed test
    accounts for the stop if it reported its failure after the last test
    had started or gone on, as a panic does: it reports the test and ends
    the process. Then the package runs again without those listed tests,
    for the entries that have no verdict yet. That goes on until a run
    comes to its end, also when no entry is left to judge: only that run
    shows that nothing else stops the package.
    """
    not_failing = []
    left = list(paths)
    stopped = []
    while True:
        if stopped:
            emit(
                "::group::Run of %s without the %d listed tests that reported a failure "
                "as its test binary stopped: it has to come to its end, and %d listed "
                "tests have no verdict yet" % (package, len(stopped), len(left))
            )
            _, runs = go_test_json(["-count=1", "-skip", exact_paths(stopped), package])
        else:
            emit(
                "::group::Run of %s with nothing skipped, for its %d listed tests"
                % (package, len(paths))
            )
            _, runs = go_test_json(["-count=1", package])
        emit("::endgroup::")
        result = one(runs, package)
        if not result.started and not stopped:
            # For example a build failure. The output above has the reason.
            return None
        # The entries that this run left without a verdict.
        later = []
        for path in left:
            found = judged(path, result)
            if found in NO_VERDICT:
                later.append((path, found))
            elif found != "fail":
                not_failing.append((path, NOT_FAILING[found]))
        if result.finished:
            return not_failing + [(path, NOT_FAILING[found]) for path, found in later], None
        # The listed tests of this run that failed with no test starting or
        # going on after them. An entry that an earlier run judged can be
        # one of them.
        last = [
            path
            for path in paths
            if path not in stopped
            and result.verdicts.get(path) == "fail"
            and result.reported[path] > result.began
        ]
        if not last:
            return not_failing, [(path, NO_VERDICT[found]) for path, found in later]
        stopped.extend(last)
        left = [path for path, _ in later]


class Findings:
    """What the go tests of still-failing found, collected for its report."""

    def __init__(self):
        # (package, entry, how it ended) for entries that passed, skipped
        # themselves or did not run in a go test of their own.
        self.stale = []
        # The same for entries that did not fail in the run of their package.
        self.together = []
        # (package, entries left without a verdict) for each run of a whole
        # package that stopped with no listed test to account for it.
        self.cut_short = []
        # (package, entry, other tests) for each entry for a subtest whose
        # go test also started other tests under its path.
        self.wide = []
        # Go commands that failed.
        self.failed = []


def still_failing_in_package(package, paths, findings):
    """Judge every entry of a package in the runs of that whole package.

    Adds what it finds to findings. Returns False when no test of the
    package started.
    """
    judgement = in_the_run_of_its_package(package, paths)
    if judgement is None:
        findings.failed.append("no test of %s started" % package)
        return False
    not_failing, no_verdict = judgement
    findings.together.extend((package, path, reason) for path, reason in not_failing)
    if no_verdict is not None:
        findings.cut_short.append((package, no_verdict))
    return True


def still_failing_alone(package, paths, findings):
    """Judge every entry of a package in a go test of its own. Adds what it
    finds to findings."""
    for path in paths:
        # One go test for each entry: another listed test in the same
        # process could change what this one does.
        emit("::group::Expected failure of the listed %s %s" % (package, path))
        _, runs = go_test_json(["-count=1", "-run", exact_paths([path]), package])
        emit("::endgroup::")
        alone = one(runs, package)
        verdicts, started = alone.verdicts, alone.started
        if not started:
            # For example a build failure. The output above has the
            # reason, and the other entries of the package would meet it too.
            findings.failed.append("no listed test of %s started" % package)
            break
        found = judged(path, alone)
        if found == "fail":
            emit(
                "still fails: %s %s%s"
                % (package, path, subtests_note(path, verdicts, started))
            )
        else:
            findings.stale.append((package, path, NOT_FAILING[found]))
        others = also_covered(path, started)
        if others:
            findings.wide.append((package, path, others))


def report_findings(findings, list_path):
    """Write an error line for everything in findings. Returns 1 when there
    is something, else 0."""
    for package, path, reason in findings.stale:
        emit(
            "::error::listed test no longer fails on this host (%s): %s %s. "
            "Delete its line from %s, or correct the line."
            % (reason, package, path, list_path)
        )
    for package, path, reason in findings.together:
        emit(
            "::error::listed test does not fail in the run of its package (%s): %s %s. "
            "The gate skips a test that would not fail there. Delete its line from "
            "%s, or correct the line." % (reason, package, path, list_path)
        )
    for package, no_verdict in findings.cut_short:
        emit(
            "::error::the run of %s stopped before its end, and no listed test "
            "accounts for it: none reported a failure as the test binary stopped. A "
            "test that is not listed, a test that ended the process without reporting "
            "a failure, or the time limit of go test stopped it. The output of that "
            "run is above. The step passes only if the run of every listed package "
            "comes to its end. Listed tests that this run left without a verdict: %s."
            % (
                package,
                ", ".join("%s (%s)" % entry for entry in no_verdict) or "none",
            )
        )
    for package, path, others in findings.wide:
        emit(
            "::error::listed subtest is not the only test under its path: %s %s also "
            "covers %s. The gate skips them with it. An entry for a subtest must be "
            "the only test whose path starts with its own. In %s, name such a "
            "subtest, or list the whole test %s."
            % (package, path, ", ".join(others), list_path, path.split("/")[0])
        )
    if findings.failed:
        emit("::error::listed tests check failed: " + "; ".join(findings.failed))
    if (
        findings.stale
        or findings.together
        or findings.cut_short
        or findings.wide
        or findings.failed
    ):
        return 1
    return 0


def still_failing(entries, skips, list_path, pattern):
    packages = module_packages(pattern)
    grouped = by_package(entries)
    listings = check_list(grouped, by_package(skips), packages, pattern)

    findings = Findings()
    for package, paths in grouped.items():
        if listings[package] is None:
            # The runs of this package below report the reason.
            findings.failed.append("go test -list for " + package)
        # Alone, a listed test could fail only for want of what another test
        # of its package leaves behind.
        if still_failing_in_package(package, paths, findings):
            still_failing_alone(package, paths, findings)

    if report_findings(findings, list_path):
        return 1
    emit(
        "all %d listed tests still fail on this host, each in a run of its own "
        "and in the run of its package" % len(entries)
    )
    return 0


# The kinds of unit, in the order in which a plan holds them. See "Units".
GATE_UNIT = "gate"
OBSERVED_UNIT = "observed"
OTHERS_UNIT = "others"
IN_PACKAGE_UNIT = "still-failing-in-package"
ALONE_UNIT = "still-failing-alone"
# The one unit of SHARDS that stands for every unit that no other line names.
REST = "*"
# A shard name in SHARDS: lower-case letters, digits and "-", so that it can
# be a file name and a value of a workflow matrix as it is.
SHARD_NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
# The key of a record that says what kind of file it is.
RECORD_KIND = "go_test_gate shard record"
# The environment variable that holds, for combine, what the workflow says
# of the jobs before it.
JOBS = "GO_TEST_GATE_JOBS"
# What GitHub Actions says of the run: the name of the event that started it,
# and the file that holds the event's payload.
EVENT_NAME = "GITHUB_EVENT_NAME"
EVENT_PATH = "GITHUB_EVENT_PATH"


def draft_pull_request():
    """Whether the run is for a draft pull request, by the event that started
    it: a pull_request event whose payload says that the pull request is a
    draft. Anything else, a payload that is missing or cannot be read among
    them, is not."""
    if os.environ.get(EVENT_NAME) != "pull_request":
        return False
    path = os.environ.get(EVENT_PATH)
    if not path:
        return False
    try:
        with open(path, "rb") as handle:
            event = json.loads(handle.read().decode("utf-8"))
    except (OSError, ValueError):
        return False
    pull = event.get("pull_request") if isinstance(event, dict) else None
    return isinstance(pull, dict) and pull.get("draft") is True


def unit_plan(grouped, others):
    """Return every unit of both modes, in the order "Units" gives."""
    plan = []
    for package, paths in grouped.items():
        plan.append(GATE_UNIT + ":" + package)
        if has_subtest(paths):
            plan.append(OBSERVED_UNIT + ":" + package)
    if others:
        plan.append(OTHERS_UNIT)
    for package in grouped:
        plan.append(IN_PACKAGE_UNIT + ":" + package)
    for package in grouped:
        plan.append(ALONE_UNIT + ":" + package)
    return plan


def read_shards(path):
    """Return the lines of SHARDS as (name, units) pairs, in file order.

    Raises ListError on a line that is not as "shard" describes, a name
    used twice, a unit named twice, and unless exactly one line names "*".
    Whether each unit is one of the plan is checked against the plan.
    """
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError as error:
        raise ListError("cannot read %s: %s" % (path, error.strerror))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ListError("%s is not valid UTF-8" % path)
    shards = []
    named = set()
    for number, line in enumerate(text.split("\n"), start=1):
        if line == "" or line.startswith("#"):
            continue
        parts = line.split(" ")
        if len(parts) < 2 or "" in parts or SHARD_NAME.fullmatch(parts[0]) is None:
            raise ListError(
                "%s line %d is not '<shard name> <unit> [<unit>...]', with a shard "
                "name of lower-case letters, digits and '-': %r" % (path, number, line)
            )
        name, units = parts[0], parts[1:]
        if any(name == other for other, _ in shards):
            raise ListError("%s line %d repeats the shard %s" % (path, number, name))
        if REST in units and units != [REST]:
            raise ListError(
                "%s line %d: '%s' stands for every unit that no other line names "
                "and must be the only unit of its line" % (path, number, REST)
            )
        for unit in units:
            if unit in named:
                raise ListError("%s line %d names the unit %s again" % (path, number, unit))
            named.add(unit)
        shards.append((name, units))
    if [name for name, units in shards if units == [REST]] == []:
        raise ListError("%s has no line whose unit is '%s'" % (path, REST))
    return shards


def assign(shards, plan, path):
    """Return, for each shard of SHARDS, the units of the plan that it runs,
    in plan order. Raises ListError on a unit that the plan does not have."""
    claimed = {}
    for name, units in shards:
        for unit in units:
            if unit == REST:
                continue
            if unit not in plan:
                raise ListError(
                    "%s gives the shard %s the unit %s, which the plan for the list "
                    "does not have; the plan is: %s"
                    % (path, name, unit, ", ".join(plan) or "empty")
                )
            claimed[unit] = name
    rest = [name for name, units in shards if units == [REST]][0]
    assigned = {name: [] for name, _ in shards}
    for unit in plan:
        assigned[claimed.get(unit, rest)].append(unit)
    return assigned


def head_tree():
    """Return the tree of HEAD of the git repository in the current directory."""
    status, output = capture(["git", "rev-parse", "--verify", "HEAD^{tree}"])
    tree = output.strip()
    if status != 0 or re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", tree) is None:
        raise GoError("git rev-parse --verify HEAD^{tree} failed")
    return tree


def file_sha256(path):
    """Return the SHA-256 of a file that has already been read."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def shard(list_path, pattern, shards_path, name, records):
    entries, skips = read_entries(list_path)
    shards = read_shards(shards_path)
    if SHARD_NAME.fullmatch(name) is None or name not in [other for other, _ in shards]:
        raise ListError("%s has no shard %r" % (shards_path, name))
    tree = head_tree()
    packages = module_packages(pattern)
    grouped = by_package(entries)
    declared = by_package(skips)
    listings = check_list(grouped, declared, packages, pattern)
    others = packages_without_entries(packages, grouped)
    plan = unit_plan(grouped, others)
    mine = assign(shards, plan, shards_path)[name]
    emit("shard %s runs %d of the %d units of the plan: %s"
         % (name, len(mine), len(plan), ", ".join(mine) or "none"))

    ran = {}
    scratch = None
    overlay = None
    try:
        for unit in mine:
            kind, _, package = unit.partition(":")
            emit("::group::Unit %s" % unit)
            emit("::endgroup::")
            began = time.monotonic()
            problems = []
            findings = None
            paths = grouped.get(package, [])
            listed = listings.get(package)
            if kind != OTHERS_UNIT and listed is None:
                # The go tests below report the reason.
                problems.append("go test -list for " + package)
            if kind == GATE_UNIT:
                problems.extend(gated_package(package, paths, declared, listed, list_path))
            elif kind == OBSERVED_UNIT:
                if listed is not None:
                    if scratch is None:
                        scratch = tempfile.mkdtemp(prefix="go-test-gate-")
                        overlay = recording_overlay(scratch)
                    problems.extend(
                        observed_run(
                            package,
                            paths,
                            declared.get(package, []),
                            listed,
                            overlay,
                            os.path.join(scratch, "skipped-names.txt"),
                            list_path,
                        )
                    )
            elif kind == OTHERS_UNIT:
                problems.extend(
                    packages_without_entries_run(others, declared, listings, list_path)
                )
            elif kind == IN_PACKAGE_UNIT:
                findings = Findings()
                still_failing_in_package(package, paths, findings)
            else:
                findings = Findings()
                still_failing_alone(package, paths, findings)
            if findings is not None:
                findings.failed[:0] = problems
                problems = []
                if report_findings(findings, list_path):
                    problems.append("see the errors above")
            elif problems:
                emit("::error::unit %s failed: %s" % (unit, "; ".join(problems)))
            seconds = round(time.monotonic() - began, 1)
            ran[unit] = {"passed": not problems, "seconds": seconds}
            emit("unit %s %s in %.1f s" % (unit, "failed" if problems else "passed", seconds))
    finally:
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)

    record = {
        "kind": RECORD_KIND,
        "shard": name,
        "tree": tree,
        "list_sha256": file_sha256(list_path),
        "shards_sha256": file_sha256(shards_path),
        "packages": pattern,
        "plan": plan,
        "ran": ran,
    }
    os.makedirs(records, exist_ok=True)
    with open(os.path.join(records, name + ".json"), "w") as handle:
        json.dump(record, handle, indent=1, sort_keys=True)
    failed = [unit for unit in mine if not ran[unit]["passed"]]
    if failed:
        emit("::error::shard %s failed: units %s" % (name, ", ".join(failed)))
        return 1
    emit("shard %s passed: %d units" % (name, len(mine)))
    return 0


def read_record(path):
    """Return the record in the file, or None when it is not one."""
    try:
        with open(path, "rb") as handle:
            record = json.loads(handle.read().decode("utf-8"))
    except (OSError, ValueError):
        return None
    shape = {
        "kind": str,
        "shard": str,
        "tree": str,
        "list_sha256": str,
        "shards_sha256": str,
        "packages": str,
        "plan": list,
        "ran": dict,
    }
    if not isinstance(record, dict) or sorted(record) != sorted(shape):
        return None
    if any(not isinstance(record[key], kind) for key, kind in shape.items()):
        return None
    if record["kind"] != RECORD_KIND or not all(isinstance(unit, str) for unit in record["plan"]):
        return None
    for unit, outcome in record["ran"].items():
        if (
            not isinstance(outcome, dict)
            or sorted(outcome) != ["passed", "seconds"]
            or not isinstance(outcome["passed"], bool)
            or isinstance(outcome["seconds"], bool)
            or not isinstance(outcome["seconds"], (int, float))
        ):
            return None
    return record


def combine(list_path, pattern, shards_path, records):
    read_entries(list_path)
    shards = read_shards(shards_path)
    names = [name for name, _ in shards]

    raw = os.environ.get(JOBS)
    try:
        jobs = json.loads(raw) if raw is not None else None
    except ValueError:
        jobs = None
    # A draft whose gate the workflow skipped on purpose: every job before
    # this one was skipped, and the event says the pull request is a draft.
    if (isinstance(jobs, dict) and jobs
            and all(isinstance(job, dict) and job.get("result") == "skipped" for job in jobs.values())
            and draft_pull_request()):
        emit(
            "test gate shards: a draft pull request, so the jobs %s were skipped on purpose; "
            "the gate runs when the pull request is marked ready for review" % ", ".join(sorted(jobs))
        )
        return 0

    problems = []
    # The download of the records makes no directory when no shard uploaded
    # one, as when every shard failed or the run was cancelled. That is one
    # more problem, not a reason to stop: the checks below still name the
    # jobs that did not succeed and every shard that has no record.
    if os.path.isdir(records):
        entries = sorted(os.listdir(records))
    else:
        problems.append("the directory of the records does not exist: %s" % records)
        entries = []

    if not isinstance(jobs, dict) or not jobs:
        problems.append(
            "%s does not hold what the workflow says of the jobs before this one" % JOBS
        )
    else:
        for job in sorted(jobs):
            result = jobs[job].get("result") if isinstance(jobs[job], dict) else None
            if result != "success":
                problems.append("the job %s ended with %s, not success" % (job, result))

    tree = head_tree()
    expected = {
        "tree": tree,
        "list_sha256": file_sha256(list_path),
        "shards_sha256": file_sha256(shards_path),
        "packages": pattern,
    }
    found = {}
    for entry in entries:
        path = os.path.join(records, entry)
        record = read_record(path) if entry.endswith(".json") else None
        if record is None:
            problems.append("%s is not a record of a shard" % entry)
            continue
        if entry != record["shard"] + ".json":
            problems.append("%s holds the record of the shard %s" % (entry, record["shard"]))
            continue
        if record["shard"] not in names:
            problems.append("%s is the record of a shard that %s does not have"
                            % (entry, shards_path))
            continue
        for key, value in expected.items():
            if record[key] != value:
                problems.append(
                    "the record of the shard %s was made for %s %s, not %s"
                    % (record["shard"], key, record[key], value)
                )
        found[record["shard"]] = record
    for name in names:
        if name not in found:
            problems.append("no record of the shard %s" % name)

    plans = {tuple(record["plan"]) for record in found.values()}
    if len(plans) > 1:
        problems.append("the shards worked out different plans")
    plan = list(plans.pop()) if len(plans) == 1 else []
    if len(set(plan)) != len(plan):
        problems.append("the plan names a unit twice")

    # With one plan, every unit of it is checked, whatever else is wrong,
    # so that the log names every unit that did not run or pass.
    ran_in = {}
    if plan and len(set(plan)) == len(plan):
        assigned = None
        try:
            assigned = assign(shards, plan, shards_path)
        except ListError as error:
            problems.append(str(error))
        for name, record in sorted(found.items()):
            if assigned is not None and sorted(record["ran"]) != sorted(assigned[name]):
                problems.append(
                    "the shard %s ran %s, and %s gives it %s"
                    % (name, ", ".join(sorted(record["ran"])) or "nothing", shards_path,
                       ", ".join(assigned[name]) or "nothing")
                )
            for unit in record["ran"]:
                ran_in.setdefault(unit, []).append(name)
        for unit in plan:
            shards_of_unit = ran_in.get(unit, [])
            if len(shards_of_unit) == 0:
                problems.append("the unit %s ran in no shard" % unit)
            elif len(shards_of_unit) > 1:
                problems.append("the unit %s ran in %d shards: %s"
                                % (unit, len(shards_of_unit), ", ".join(shards_of_unit)))
            else:
                outcome = found[shards_of_unit[0]]["ran"][unit]
                emit("%s: %s in shard %s, %.1f min"
                     % (unit, "passed" if outcome["passed"] else "FAILED",
                        shards_of_unit[0], outcome["seconds"] / 60))
                if not outcome["passed"]:
                    problems.append("the unit %s failed in shard %s" % (unit, shards_of_unit[0]))
        for unit in sorted(ran_in):
            if unit not in plan:
                problems.append("the unit %s is not in the plan" % unit)

    if problems:
        for problem in problems:
            emit("::error::test gate shards: " + problem)
        return 1
    emit(
        "test gate shards passed: %d shards ran each of the %d units of the plan "
        "exactly once, and every unit and every job before this one passed"
        % (len(found), len(plan))
    )
    return 0


def main(arguments):
    if not arguments or arguments[0] not in MODES:
        raise ListError(USAGE)
    mode = arguments[0]
    if mode in ("gate", "still-failing"):
        if len(arguments) not in (2, 3):
            raise ListError(USAGE)
    elif len(arguments) != {"shard": 6, "combine": 5, "check-list": 3}[mode]:
        raise ListError(USAGE)
    pattern = arguments[2] if len(arguments) > 2 else WHOLE_MODULE
    if PACKAGES.fullmatch(pattern) is None:
        raise ListError(USAGE)
    if mode == "shard":
        return shard(arguments[1], pattern, arguments[3], arguments[4], arguments[5])
    if mode == "combine":
        return combine(arguments[1], pattern, arguments[3], arguments[4])
    entries, skips = read_entries(arguments[1])
    if mode == "check-list":
        return check_list_from_sources(entries, skips, arguments[1], pattern)
    if mode == "gate":
        return gate(entries, skips, arguments[1], pattern)
    return still_failing(entries, skips, arguments[1], pattern)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ListError as error:
        emit("::error::test gate list: %s" % error)
        sys.exit(2)
    except GoError as error:
        emit("::error::test gate: %s" % error)
        sys.exit(1)
