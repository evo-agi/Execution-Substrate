#!/usr/bin/env python3
"""Checks of go_test_gate.py against small throwaway Go modules.

Run from anywhere:

    python3 -I -B .github/ci/go_test_gate_selftest.py

Needs the go command. Each check writes a module named "synth" into a
temporary directory, runs the gate there exactly as the workflow runs it, and
compares the exit status and the set of test functions that really executed.
Every generated test function records that it ran by creating a marker file,
so "skipped" and "ran" are observed, not read from go test output. The name
of a marker file is the name of its test in hexadecimal digits, so two tests
whose names differ only in the case of a letter keep two files on a file
system that does not tell such names apart, as the default one of macOS. A
test binary that go test started for chosen tests, with -run, keeps its
marker files apart from those of a run of a whole package. So the checks of
the mode still-failing see what ran in the go test of one entry
and what ran in the run of its package.

The gate's observed run needs two things of the go command that comes first
on PATH. With a go command that lacks one of them the checks that have an
entry for a subtest fail, and the output says why.

  - It has to be the Go version that go_test_gate.py names in
    OBSERVED_GO_VERSION. The modules of the checks declare an older Go
    version, so the go command does not switch to another toolchain for
    them, as it does inside a module that asks for a newer one.
  - It has to be installed outside the module cache. The go command does
    not let -overlay replace a file beneath GOMODCACHE, and a toolchain that
    the go command downloaded itself lies there.

One group checks the mode check-list: that it judges a list for the system
that GOOS and GOARCH name, refuses a line for a package or a test that is not
there, and builds and runs no test.

Three groups check the modes shard and combine: that the shards of a
shard file run their units, that together they run the tests that the two
modes run, that a shard file that is not as the gate describes is refused
before any test runs, and that combine fails unless every job passed and
the records hold every unit of the plan exactly once, all passed, for the
tree, list, shard file and packages at hand. Their modules are git
repositories with one commit, because a record names the tree of HEAD.

One group checks go_test_as_root.py, the step that runs as root the tests
of one package that skip themselves without root. It runs that program
in a throwaway module exactly as the workflow runs it. A stand-in for sudo
comes first on PATH there; it writes down its arguments and runs the command
as the current user, so the checks need no privilege and prove none.

One group checks merged_files_check.py, the step that holds the commit
under test to the pull request's own files. Each check builds a throwaway
git repository with a branch trunk_dev and the branch of a pull request,
makes the commit under test as the merge queue or as GitHub's test merge
makes it, and runs that program in a full clone of the repository, with an
event file as GitHub Actions writes it. It also holds that program by its
SHA-256, as the last two groups hold the workflows.

The last two groups read ../workflows/go.yml and ../workflows/go-macos.yml
beside this file, and the shard files gate-shards.txt and
gate-shards-macos.txt. Each holds its workflow as a whole by its SHA-256, so
every edit of a workflow has to change its value in this file in the same
change, and checks some properties of the workflow that the gate's
guarantees depend on: among them that the required check runs after every
other job whatever happened to them, and that the shards of the matrix are
exactly those of the shard file. The group for go.yml also checks the steps
beside the gate: the builds without cgo and the vet for macOS, the check that
only three packages of the standard library use cgo and the check that the
builds without cgo have the packages that are tested, whose scripts it runs in
throwaway modules, the check of the list of go-macos.yml, and the formatting
check, whose script it runs with a stand-in for gofmt.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
GATE = os.path.join(HERE, "go_test_gate.py")
ROOT_STEP = os.path.join(HERE, "go_test_as_root.py")
WORKFLOW = os.path.join(HERE, os.pardir, "workflows", "go.yml")
# SHA-256 of that file as it was last reviewed. See
# test_the_workflow_file_is_the_text_that_was_reviewed.
WORKFLOW_SHA256 = "96a113392e748d2e4100e2262cb8bb306d69d49be6c0a1f2c6d95db8a97730a0"
# The workflow that runs the gate on macOS, and its SHA-256 as it was last
# reviewed. See MacOSWorkflowKeepsWhatTheGateDependsOn.
MACOS_WORKFLOW = os.path.join(HERE, os.pardir, "workflows", "go-macos.yml")
MACOS_WORKFLOW_SHA256 = "fd9fcd0631b50644e1a370ef02a8e9cbb99dd1ecbe890a9c5672bfc01c28f7fa"

PASS = "pass"
FAIL = "fail"
SKIP = "skip"
PANIC = "panic"
EXIT = "exit"

PREAMBLE = """package %(package)s

import (
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The bodies of some generated tests use this package.
var _ = strings.Repeat

func ran(t *testing.T) {
	t.Helper()
	directory := os.Getenv("GATE_SELFTEST_MARKS")
	if flag.Lookup("test.run").Value.String() != "" {
		// A go test for chosen tests, not a run of the whole package.
		directory = filepath.Join(directory, "chosen")
	}
	// In hexadecimal digits: the case of a letter must not decide whether
	// two tests share one file.
	name := "%(mark)s" + hex.EncodeToString([]byte(t.Name()))
	if err := os.WriteFile(filepath.Join(directory, name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}
"""

# What a generated test or subtest does after it has recorded that it ran.
BODY = {
    PASS: "",
    FAIL: 't.Fatal("deliberate failure")\n',
    SKIP: 't.Skip("deliberate skip")\n',
    PANIC: 'panic("deliberate panic")\n',
    EXIT: "os.Exit(3)\n",
}

# A test that leaves its marker without the os package. go test records the
# files and environment variables a test reads through that package and
# reruns the test when one of them changes. This test gives it no such
# reason, so only -count=1 makes it run again.
QUIET = """package %(package)s

import (
	"flag"
	"syscall"
	"testing"
)

func TestQuiet(t *testing.T) {
	directory, _ := syscall.Getenv("GATE_SELFTEST_MARKS")
	if flag.Lookup("test.run").Value.String() != "" {
		directory += "/chosen"
	}
	// The name of the file is "TestQuiet" in hexadecimal digits, after those
	// of the package, as in every other generated test.
	descriptor, err := syscall.Open(directory+"/%(mark)s546573745175696574", syscall.O_CREAT|syscall.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	syscall.Close(descriptor)
}
"""

# A test binary that lists its tests and runs none of them.
RUNS_NOTHING = """package a

import (
	"flag"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	flag.Parse()
	if flag.Lookup("test.list").Value.String() != "" {
		os.Exit(m.Run())
	}
	os.Exit(0)
}
"""
# The same for package b.
RUNS_NOTHING_B = RUNS_NOTHING.replace("package a\n", "package b\n", 1)

# A test binary whose TestMain never calls m.Run. It lists no test and runs
# none, and go test reports that the package passed.
NEVER_CALLS_RUN = """package %s

import "testing"

func TestMain(m *testing.M) {}
"""

# A test binary that runs none of its tests and writes a line of its own
# that starts like the PASS line of the testing package.
NEVER_CALLS_RUN_AND_WRITES_A_LINE = """package %s

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	os.Stdout.WriteString("PASS is the first word of this line\\n")
}
"""

# A test binary that runs its tests and ends with status 0 whatever they
# did. The testing package writes FAIL, not PASS, when one of them failed.
HIDES_ITS_FAILURES = """package %s

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	m.Run()
	os.Exit(0)
}
"""

# A test binary that runs its tests in a run of the whole package, and none
# of them in a go test for chosen tests.
RUNS_NOTHING_FOR_CHOSEN_TESTS = """package %s

import (
	"flag"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	flag.Parse()
	if flag.Lookup("test.run").Value.String() != "" {
		os.Exit(0)
	}
	os.Exit(m.Run())
}
"""

# A test binary that lists every test and runs only TestPortable.
RUNS_ONLY_ONE = """package %s

import (
	"flag"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	flag.Parse()
	if flag.Lookup("test.list").Value.String() == "" {
		flag.Set("test.run", "^TestPortable$")
	}
	os.Exit(m.Run())
}
"""

# Stand-ins for the go command. Each one runs the real go command with the
# same arguments and output, and changes only the exit status of one kind of
# call, to a status that the real command does not give on its own account
# in a module that is otherwise sound.
STAND_IN_GO = """#!/bin/sh
"$GATE_SELFTEST_GO" "$@"
status=$?
if %s; then
    exit %d
fi
exit "$status"
"""
# A failing "go test" ends with status 3 instead of 1.
ODD_STATUS_GO = STAND_IN_GO % ('[ "$1" = test ] && [ "$status" -eq 1 ]', 3)
# A "go test" that ran tests and passed ends with status 3 instead of 0.
PASSING_ODD_STATUS_GO = STAND_IN_GO % (
    '[ "$1" = test ] && [ "$2" != -list ] && [ "$status" -eq 0 ]',
    3,
)
# "go list" prints the packages and fails.
FAILING_LIST_GO = STAND_IN_GO % ('[ "$1" = list ]', 1)
# "go list -f" prints what it lists and fails, and every other "go list" is
# untouched.
FAILING_FILES_LIST_GO = STAND_IN_GO % ('[ "$1" = list ] && [ "$2" = -f ]', 1)
# "go test -list" fails, and every other "go test" is untouched.
FAILING_TEST_LIST_GO = STAND_IN_GO % ('[ "$1" = test ] && [ "$2" = -list ]', 1)
# "go test -list" fails for the package synth/a alone.
FAILING_TEST_LIST_OF_A_GO = STAND_IN_GO % (
    '[ "$1" = test ] && [ "$2" = -list ] && [ "$4" = synth/a ]', 1)
# The real go command with a time limit of five seconds for every test binary.
# A -timeout on the command line, as the gate passes one, wins over GOFLAGS,
# so the stand-in also puts five seconds in its place.
SHORT_TIME_LIMIT_GO = """#!/bin/sh
GOFLAGS="${GOFLAGS:+$GOFLAGS }-timeout=5s"
export GOFLAGS
for argument do
    shift
    case "$argument" in
        -timeout=*) argument=-timeout=5s ;;
    esac
    set -- "$@" "$argument"
done
exec "$GATE_SELFTEST_GO" "$@"
"""
# "go test -json" writes one line that is not JSON before its events.
NOISY_GO = """#!/bin/sh
if [ "$1" = test ] && [ "$2" = -json ]; then
    echo "a line that is not JSON"
fi
exec "$GATE_SELFTEST_GO" "$@"
"""

# "go env" prints its answers and fails.
FAILING_ENV_GO = STAND_IN_GO % ('[ "$1" = env ]', 1)
# The real go command with a module cache that holds its own toolchain, as
# when the go command downloaded that toolchain itself. The modules of the
# checks need no module from the cache.
TOOLCHAIN_IN_THE_MODULE_CACHE_GO = """#!/bin/sh
GOMODCACHE=$(dirname "$("$GATE_SELFTEST_GO" env GOROOT)")
export GOMODCACHE
exec "$GATE_SELFTEST_GO" "$@"
"""

# "go env GOVERSION GOROOT" names another Go version, and the real GOROOT.
OTHER_VERSION_GO = """#!/bin/sh
if [ "$1" = env ] && [ "$2" = GOVERSION ]; then
    echo %s
    exec "$GATE_SELFTEST_GO" env GOROOT
fi
exec "$GATE_SELFTEST_GO" "$@"
"""
# "go env GOVERSION GOROOT" names the real Go version, and as GOROOT the
# directory testdata/goroot of the module.
OTHER_GOROOT_GO = """#!/bin/sh
if [ "$1" = env ] && [ "$2" = GOVERSION ]; then
    "$GATE_SELFTEST_GO" env GOVERSION
    echo "$PWD/testdata/goroot"
    exit 0
fi
exec "$GATE_SELFTEST_GO" "$@"
"""
# Every go command runs without "-overlay" and the argument after it, so the
# test binary of the observed run is built with the stock testing package.
NO_OVERLAY_GO = """#!/bin/sh
drop=
for argument in "$@"; do
    shift
    if [ -n "$drop" ]; then
        drop=
    elif [ "$argument" = -overlay ]; then
        drop=1
    else
        set -- "$@" "$argument"
    fi
done
exec "$GATE_SELFTEST_GO" "$@"
"""

# A test whose subtest "reg" starts a subtest of its own, "custody", after
# the point where "reg" can fail.
STARTS_ITS_SUBTEST_LATE = """
func TestLate(t *testing.T) {
	ran(t)
	t.Run("reg", func(t *testing.T) {
		ran(t)
		%s
		t.Run("custody", func(t *testing.T) {
			ran(t)
		})
	})
	t.Run("other", func(t *testing.T) {
		ran(t)
	})
}
"""

# Two tests that share state. The second fails only after the first has run
# in the same process. On its own it passes.
SHARED_STATE = """
var polluted bool

func TestHostBound(t *testing.T) {
	ran(t)
	polluted = true
	t.Fatal("deliberate failure that leaves state behind")
}

func TestStale(t *testing.T) {
	ran(t)
	if polluted {
		t.Fatal("fails only after TestHostBound in the same process")
	}
}
"""

# A test that stops when its subtest "reg" fails. Its second subtest, whose
# own name is "reg/custody", starts only when "reg" did not fail.
STOPS_AFTER_REG = """
func TestStop(t *testing.T) {
	ran(t)
	if !t.Run("reg", func(t *testing.T) {
		ran(t)
		%s
	}) {
		return
	}
	t.Run("reg/custody", func(t *testing.T) {
		ran(t)
		t.Fatal("deliberate failure in the subtest that the entry hides")
	})
}
"""

# A test whose second subtest, "reg/custody", starts only when "reg" got
# past the point where it can fail.
STARTS_AFTER_REG_GOT_THROUGH = """
func TestShared(t *testing.T) {
	ran(t)
	through := false
	t.Run("reg", func(t *testing.T) {
		ran(t)
		%s
		through = true
	})
	if through {
		t.Run("reg/custody", func(t *testing.T) {
			ran(t)
		})
	}
	t.Run("other", func(t *testing.T) {
		ran(t)
	})
}
"""

# A test with a failing subtest "reg" and a neighbour "reg/custody". Between
# them a subtest takes the variable of the observed run out of the
# environment, as a test does that clears its environment.
CLEARS_THE_VARIABLE = """
func TestClears(t *testing.T) {
	ran(t)
	t.Run("reg", func(t *testing.T) {
		ran(t)
		t.Fatal("deliberate failure")
	})
	t.Run("clears", func(t *testing.T) {
		ran(t)
		os.Unsetenv("GO_TEST_GATE_SKIPPED_NAMES")
	})
	t.Run("reg/custody", func(t *testing.T) {
		ran(t)
	})
}
"""

# A test whose subtest "meddles" does something to the record of the observed
# run, which no test has a reason to do. Other subtests stand before and
# after it.
MEDDLES_WITH_THE_RECORD = """
func TestMeddles(t *testing.T) {
	ran(t)
%(before)s	t.Run("meddles", func(t *testing.T) {
		ran(t)
		record := os.Getenv("GO_TEST_GATE_SKIPPED_NAMES")
		if record == "" {
			return
		}
		%(deed)s
	})
%(after)s}
"""
REMOVES_THE_RECORD = """if err := os.Remove(record); err != nil {
			t.Fatal(err)
		}"""
ENDS_THE_RECORD_INSIDE_A_NAME = """file, err := os.OpenFile(record, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.WriteString("TestMeddles/half"); err != nil {
			t.Fatal(err)
		}
		file.Close()"""

# A test that runs its own test binary once more, with a -test.run and a
# -test.skip of its own, as tests with helper processes do.
RUNS_ITS_OWN_BINARY = """package a

import (
	"os"
	"os/exec"
	"testing"
)

func TestSpawns(t *testing.T) {
	ran(t)
	if os.Getenv("GATE_SELFTEST_CHILD") != "" {
		return
	}
	command := exec.Command(os.Args[0], "-test.run=%s", "-test.skip=%s")
	command.Env = append(os.Environ(), "GATE_SELFTEST_CHILD=1")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%%v: %%s", err, output)
	}
}
"""

# A test that fails when it runs alone and passes in the run of its package,
# because a test before it leaves behind what it needs.
PASSES_ONLY_AFTER_ANOTHER_TEST = """
var prepared bool

func TestAPrepares(t *testing.T) {
	ran(t)
	prepared = true
}

func TestListed(t *testing.T) {
	ran(t)
	if !prepared {
		t.Fatal("fails only when it runs without TestAPrepares")
	}
}
"""

# A test with a parallel subtest "reg". In a go test for chosen tests the
# test ends the process while "reg" still waits to go on, so "reg" starts
# there and never gets to its body. In a run of the whole package it passes.
STOPS_BEFORE_ITS_PARALLEL_SUBTEST = """
func TestP(t *testing.T) {
	ran(t)
	t.Run("reg", func(t *testing.T) {
		t.Parallel()
		ran(t)
	})
	if flag.Lookup("test.run").Value.String() != "" {
		os.Exit(1)
	}
}
"""

# Three tests in this order. TestHostBound fails and leaves state behind.
# TestStops ends the test binary. TestAfter fails only after TestHostBound
# in the same process.
STOPS_BETWEEN_TWO_THAT_SHARE_STATE = """
var polluted bool

func TestHostBound(t *testing.T) {
	ran(t)
	polluted = true
	t.Fatal("deliberate failure that leaves state behind")
}

func TestStops(t *testing.T) {
	ran(t)
	%s
}

func TestAfter(t *testing.T) {
	ran(t)
	if polluted {
		t.Fatal("fails only after TestHostBound in the same process")
	}
}
"""

# A parallel test that fails, and after it a test that panics while the
# first still waits to go on.
STOPS_BEFORE_A_PARALLEL_TEST = """
func TestParallel(t *testing.T) {
	t.Parallel()
	ran(t)
	t.Fatal("deliberate failure")
}

func TestStops(t *testing.T) {
	ran(t)
	panic("deliberate panic")
}
"""

# A test with a parallel subtest "stops" that panics when it goes on, and a
# subtest "fails" that has failed before that.
STOPS_AFTER_A_SUBTEST_FAILED = """
func TestP(t *testing.T) {
	ran(t)
	t.Run("stops", func(t *testing.T) {
		t.Parallel()
		ran(t)
		panic("deliberate panic")
	})
	t.Run("fails", func(t *testing.T) {
		ran(t)
		t.Fatal("deliberate failure")
	})
}
"""

# Two parallel tests that are both running before either of them ends. In a
# go test for chosen tests, and in one that skips a test, each fails at once.
RUN_SIDE_BY_SIDE = """
var aRuns = make(chan struct{})
var bRuns = make(chan struct{})

func failsAtOnce() bool {
	return flag.Lookup("test.run").Value.String() != "" ||
		flag.Lookup("test.skip").Value.String() != ""
}

func TestSideA(t *testing.T) {
	t.Parallel()
	ran(t)
	if failsAtOnce() {
		t.Fatal("deliberate failure")
	}
	close(aRuns)
	<-bRuns
	%s
}

func TestSideB(t *testing.T) {
	t.Parallel()
	ran(t)
	if failsAtOnce() {
		t.Fatal("deliberate failure")
	}
	close(bRuns)
	<-aRuns
	%s
}
"""
# A test binary that lets two parallel tests run at a time on every host.
TWO_AT_A_TIME = """package a

import (
	"flag"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	flag.Parse()
	flag.Set("test.parallel", "2")
	os.Exit(m.Run())
}
"""

# A parallel test that ends the test binary after it has gone on.
STOPS_AFTER_IT_WENT_ON = """
func TestListed(t *testing.T) {
	t.Parallel()
	ran(t)
	os.Exit(3)
}
"""

# A test with a subtest that passes, a parallel subtest, and a subtest that
# panics while the parallel one still waits to go on.
PANICS_WHILE_A_SUBTEST_WAITS = """
func TestWhole(t *testing.T) {
	ran(t)
	t.Run("first", func(t *testing.T) { ran(t) })
	t.Run("waits", func(t *testing.T) {
		t.Parallel()
		ran(t)
	})
	t.Run("stops", func(t *testing.T) {
		ran(t)
		panic("deliberate panic")
	})
}
"""

# A parallel test TestListed that fails in a go test of its own. In the run
# of its package it is running, and has not failed, when the parallel test
# TestUnlisted stops the test binary: %s is how.
STOPPED_BY_A_TEST_BESIDE_IT = """
var listedRuns = make(chan struct{})

func TestListed(t *testing.T) {
	t.Parallel()
	ran(t)
	if flag.Lookup("test.run").Value.String() != "" {
		t.Fatal("fails only in a go test of its own")
	}
	close(listedRuns)
	select {}
}

func TestUnlisted(t *testing.T) {
	t.Parallel()
	ran(t)
	<-listedRuns
	%s
}
"""

# A test that fails in a go test of its own. In the run of its package it is
# running, and has not failed, when a goroutine that the test before it left
# behind ends the process.
STOPPED_BY_WHAT_AN_EARLIER_TEST_LEFT_BEHIND = """
var listedRuns = make(chan struct{})

func TestAStarts(t *testing.T) {
	ran(t)
	go func() {
		<-listedRuns
		os.Exit(3)
	}()
}

func TestListed(t *testing.T) {
	ran(t)
	if flag.Lookup("test.run").Value.String() != "" {
		t.Fatal("fails only in a go test of its own")
	}
	close(listedRuns)
	select {}
}
"""

# A parallel subtest "listed" that fails in a go test of its own. In the run
# of its package it is running, and has not failed, when the parallel
# subtest "sibling" panics.
STOPPED_BY_ITS_SIBLING = """
var listedRuns = make(chan struct{})

func TestGroup(t *testing.T) {
	ran(t)
	t.Run("listed", func(t *testing.T) {
		t.Parallel()
		ran(t)
		if flag.Lookup("test.run").Value.String() != "" {
			t.Fatal("fails only in a go test of its own")
		}
		close(listedRuns)
		select {}
	})
	t.Run("sibling", func(t *testing.T) {
		t.Parallel()
		ran(t)
		<-listedRuns
		panic("deliberate panic")
	})
}
"""

# A test that fails in a go test of its own and never ends in the run of its
# package, so that only the time limit of go test stops that run.
NEVER_ENDS_IN_THE_RUN_OF_ITS_PACKAGE = """
func TestListed(t *testing.T) {
	ran(t)
	if flag.Lookup("test.run").Value.String() != "" {
		t.Fatal("fails only in a go test of its own")
	}
	select {}
}
"""

# A test with a subtest "listed", which does what %s says. After that the
# test itself panics, with no other test started in between.
PANICS_AFTER_ITS_SUBTEST = """
func TestP(t *testing.T) {
	ran(t)
	t.Run("listed", func(t *testing.T) {
		ran(t)
		%s
	})
	panic("deliberate panic")
}
"""

# Three tests in this order. TestFirst fails, and in a run that skips a test
# it panics instead. TestStops panics. TestAfter fails.
FAILS_AND_PANICS_IN_A_LATER_RUN = """
func TestFirst(t *testing.T) {
	ran(t)
	if flag.Lookup("test.skip").Value.String() != "" {
		panic("deliberate panic in a run that skips a test")
	}
	t.Fatal("deliberate failure")
}

func TestStops(t *testing.T) {
	ran(t)
	panic("deliberate panic")
}

func TestAfter(t *testing.T) {
	ran(t)
	t.Fatal("deliberate failure")
}
"""

# Tests that skip themselves in three ways: with nothing written, with one
# line, and with several lines of which the first is long.
SKIPS_IN_THREE_WAYS = """
func TestSilent(t *testing.T) {
	ran(t)
	t.SkipNow()
}

func TestOneLine(t *testing.T) {
	ran(t)
	t.Skip("requires a service")
}

func TestLong(t *testing.T) {
	ran(t)
	t.Log(strings.Repeat("x", 300))
	t.Log("second line")
	t.Skip("third line")
}
"""

# A test that skips itself after its subtest has skipped itself.
SKIPS_AROUND_A_SKIP = """
func TestBoth(t *testing.T) {
	ran(t)
	t.Run("inner", func(t *testing.T) {
		ran(t)
		t.Skip("inner skip")
	})
	t.Skip("outer skip")
}
"""

# A test that passes once in a module and skips itself from then on.
SKIPS_FROM_THE_SECOND_RUN = """package a

import (
	"os"
	"testing"
)

func TestLater(t *testing.T) {
	ran(t)
	if _, err := os.Stat("later.marker"); err == nil {
		t.Skip("this is not the first run")
	}
	if err := os.WriteFile("later.marker", nil, 0o600); err != nil {
		t.Fatal(err)
	}
}
"""

# A test that passes once in a module and fails from then on.
PASSES_ONCE = """package a

import (
	"os"
	"testing"
)

func TestOnce(t *testing.T) {
	ran(t)
	if _, err := os.Stat("once.marker"); err == nil {
		t.Fatal("this is not the first run")
	}
	if err := os.WriteFile("once.marker", nil, 0o600); err != nil {
		t.Fatal(err)
	}
}
"""

# A test binary that runs every test in its first run in a module, and from
# then on only TestPreflight. Listing the tests does not count as a run.
RUNS_LESS_THE_SECOND_TIME = """package a

import (
	"flag"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	flag.Parse()
	if flag.Lookup("test.list").Value.String() == "" {
		if _, err := os.Stat("second.marker"); err == nil {
			flag.Set("test.run", "^TestPreflight$")
		} else if err := os.WriteFile("second.marker", nil, 0o600); err != nil {
			panic(err)
		}
	}
	os.Exit(m.Run())
}
"""

# A module with one listed failing test, portable tests around it, the same
# test name passing in a second package, and a package without tests.
BASE = {
    "a": {"TestListed": FAIL, "TestPortable": PASS},
    "b": {"TestListed": PASS, "TestOther": PASS},
    "c": {},
}
BASE_RAN = {"synth/a.TestPortable", "synth/b.TestListed", "synth/b.TestOther"}

# A test with subtests. One subtest fails for a host reason, like the listed
# test of BASE. A list in Python stands for subtests, in order.
PREFLIGHT = [
    ("rejects wrong tool", PASS),
    ("rejects missing tool", FAIL),
    ("accepts exact tool", PASS),
]
PREFLIGHT_RAN = {
    "synth/a.TestPreflight",
    "synth/a.TestPreflight/rejects_wrong_tool",
    "synth/a.TestPreflight/accepts_exact_tool",
}
LISTED_SUBTEST = "synth/a TestPreflight/rejects_missing_tool\n"

# How the gate words its refusal of a line that is of neither kind.
NOT_AN_ENTRY = (
    "is not '<package> <TestName>[/<subtest>...]' and not "
    "'skips-itself <package> <TestName>[/<subtest>...]'"
)
# What the gate says of a line for a test that skips itself and an entry
# that are the same test, or of which one lies inside the other.
OVERLAPS_AN_ENTRY = (
    "overlap, and one of them is an entry; a line for a test that skips itself must "
    "not name an entry, lie inside one or hold one"
)


def import_path(directory):
    return "synth" if directory == "" else "synth/" + directory


def mark(directory):
    """The start of the name of every marker file of a package: its import
    path and a "." in hexadecimal digits. The test name follows, the same way."""
    return (import_path(directory) + ".").encode("utf-8").hex()


def marked(name):
    """The test that left the marker file name: "<import path>.<test path>"."""
    return bytes.fromhex(name).decode("utf-8")


def function(name, what, depth=0):
    """Return the Go source of one generated test, or of one subtest."""
    indent = "\t" * depth
    if depth == 0:
        text = "\nfunc %s(t *testing.T) {\n" % name
    else:
        text = '%st.Run("%s", func(t *testing.T) {\n' % (indent, name)
    text += indent + "\tran(t)\n"
    if isinstance(what, list):
        for child, outcome in what:
            text += function(child, outcome, depth + 1)
    elif BODY[what]:
        text += indent + "\t" + BODY[what]
    return text + indent + ("}\n" if depth == 0 else "})\n")


def test_file(package, directory, tests):
    source = PREAMBLE % {"package": package, "mark": mark(directory)}
    for name, what in tests.items():
        source += function(name, what)
    return source


def raw_test_file(directory, body):
    """Return a test file of the package in that directory with a body written by hand."""
    package = "synth" if directory == "" else os.path.basename(directory)
    return PREAMBLE % {"package": package, "mark": mark(directory)} + body


def write_module(root, packages, files):
    """Write module "synth".

    packages maps a directory to {test name: outcome or subtests}. files maps
    a path inside the module to the text of one more file.
    """
    with open(os.path.join(root, "go.mod"), "w") as handle:
        handle.write("module synth\n\ngo 1.21\n")
    for directory, tests in packages.items():
        target = os.path.join(root, directory)
        os.makedirs(target, exist_ok=True)
        package = "synth" if directory == "" else os.path.basename(directory)
        with open(os.path.join(target, "code.go"), "w") as handle:
            handle.write("package %s\n" % package)
        if tests:
            with open(os.path.join(target, "code_test.go"), "w") as handle:
                handle.write(test_file(package, directory, tests))
    for path, text in (files or {}).items():
        target = os.path.join(root, path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w") as handle:
            handle.write(text)


class Ran(set):
    """The tests that ran in one run of the gate, by their marker files.

    For the mode still-failing the set holds the tests that ran in a go test
    for one entry, and "whole" holds the tests that ran in a run of a whole
    package. For the mode gate the set holds every test that ran.
    """

    whole = frozenset()


def run_gate(mode, packages, listing, files=None, arguments=None, runs=1, go=None, gate=None,
             variables=None):
    """Run the gate in a new module. Return (exit status, tests that ran, output).

    The tests that ran are a Ran. With runs above 1 the gate runs again in
    the same module, and the result
    is that of the last run alone. go is the text of a script that stands in
    for the go command; it finds the real one in GATE_SELFTEST_GO. An
    argument "{list}" stands for the path of the list file. gate is the text
    of a gate to run in the place of go_test_gate.py. variables are
    environment variables to set for the gate.
    """
    with tempfile.TemporaryDirectory() as root:
        module = os.path.join(root, "module")
        marks = os.path.join(root, "marks")
        chosen = os.path.join(marks, "chosen")
        os.makedirs(module)
        os.makedirs(chosen)
        write_module(module, packages, files)
        list_path = os.path.join(root, "list.txt")
        with open(list_path, "wb") as handle:
            handle.write(listing if isinstance(listing, bytes) else listing.encode("utf-8"))
        environment = dict(os.environ)
        environment["GATE_SELFTEST_MARKS"] = marks
        environment.update(variables or {})
        if go is not None:
            tools = os.path.join(root, "bin")
            os.makedirs(tools)
            with open(os.path.join(tools, "go"), "w") as handle:
                handle.write(go)
            os.chmod(os.path.join(tools, "go"), 0o755)
            environment["GATE_SELFTEST_GO"] = shutil.which("go") or ""
            environment["PATH"] = tools + os.pathsep + environment.get("PATH", "")
        program = GATE
        if gate is not None:
            program = os.path.join(root, "go_test_gate.py")
            with open(program, "w") as handle:
                handle.write(gate)
        if arguments is None:
            arguments = [mode, list_path]
        arguments = [list_path if argument == "{list}" else argument for argument in arguments]
        for _ in range(runs):
            for directory in (chosen, marks):
                for name in os.listdir(directory):
                    if os.path.join(directory, name) != chosen:
                        os.unlink(os.path.join(directory, name))
            done = subprocess.run(
                [sys.executable, "-I", "-B", program] + arguments,
                cwd=module,
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        whole = {
            marked(name)
            for name in os.listdir(marks)
            if os.path.join(marks, name) != chosen
        }
        ran = Ran(marked(name) for name in os.listdir(chosen))
        if mode == "still-failing":
            ran.whole = whole
        else:
            ran |= whole
        return done.returncode, ran, done.stdout.decode("utf-8", "replace")


class GateCase(unittest.TestCase):
    mode = "gate"

    def check(self, packages, listing, status, ran, files=None, runs=1, go=None, whole=None):
        """Run the gate and require its exit status and the tests that ran.

        whole, when given, holds the tests that have to have run in the runs
        of whole packages of the mode still-failing.
        """
        got_status, got_ran, output = run_gate(
            self.mode, packages, listing, files=files, runs=runs, go=go
        )
        self.assertEqual(got_status, status, output)
        self.assertEqual(got_ran, ran, output)
        if whole is not None:
            self.assertEqual(got_ran.whole, whole, output)
        self.time_limited(output)
        return output

    def time_limited(self, output):
        """Require every go test of the gate that runs tests to give each test
        binary the gate's time limit of 100 minutes, not go test's default.
        Return how many such go tests the gate started."""
        runs = re.findall(r"(?m)^\+ (?:\S+=\S+ )*go test -json(.*)$", output)
        for rest in runs:
            self.assertTrue(rest.startswith(" -timeout=100m -count=1 "), output)
        return len(runs)

    def refused(self, listing, reason, packages=BASE, files=None, before_any_go_command=False):
        """The list is refused in both modes, for the stated reason, with no test run."""
        for mode in ("gate", "still-failing"):
            with self.subTest(mode=mode):
                status, ran, output = run_gate(mode, packages, listing, files=files)
                self.assertEqual(status, 2, output)
                self.assertEqual(ran, set(), output)
                self.assertRegex(output, r"(?m)^::error::test gate list: .*" + re.escape(reason))
                if before_any_go_command:
                    # Refused on its text alone, not because of what go reports.
                    self.assertNotIn("+ go ", output)

    def stale(self, output, *lines):
        """Require exactly the given entries to be named as no longer failing."""
        named = re.findall(
            r"^::error::listed test no longer fails on this host \((.*)\): (\S+ \S+)\. Delete",
            output,
            re.M,
        )
        self.assertEqual(sorted(named), sorted(lines), output)

    def together(self, output, *lines):
        """Require exactly the given entries to be named as not failing in the run
        of their package."""
        named = re.findall(
            r"^::error::listed test does not fail in the run of its package \((.*)\): "
            r"(\S+ \S+)\. The gate skips a test that would not fail there\. Delete its "
            r"line from \S+, or correct the line\.$",
            output,
            re.M,
        )
        self.assertEqual(sorted(named), sorted(lines), output)
        self.assertEqual(
            len(named),
            output.count("::error::listed test does not fail in the run of its package"),
            output,
        )

    def cut_short(self, output, *lines):
        """Require exactly the given runs of whole packages to be named as stopped
        before their end with no listed test to account for it, in that order.
        A line is (package, the listed tests that the run left without a
        verdict, as the message names them)."""
        named = re.findall(
            r"^::error::the run of (\S+) stopped before its end, and no listed test "
            r"accounts for it: none reported a failure as the test binary stopped\. A "
            r"test that is not listed, a test that ended the process without reporting "
            r"a failure, or the time limit of go test stopped it\. The output of that "
            r"run is above\. The step passes only if the run of every listed package "
            r"comes to its end\. Listed tests that this run left without a verdict: "
            r"(.*)\.$",
            output,
            re.M,
        )
        self.assertEqual(named, list(lines), output)
        self.assertEqual(len(named), output.count("::error::the run of "), output)

    def package_runs(self, output, *commands):
        """Require exactly the given runs of whole packages, in that order. A
        command is what follows "go test -json -timeout=100m -count=1 "."""
        found = re.findall(r"(?m)^\+ go test -json -timeout=100m -count=1 ((?!-run ).*)$", output)
        self.assertEqual(found, list(commands), output)
        self.assertEqual(output.count("::group::Run of "), len(commands), output)

    def skips_unlisted(self, output, *lines):
        """Require exactly the given tests to be named as skipping themselves
        without a line. A line is (package and test, what the test wrote
        without the place in its file)."""
        named = re.findall(
            r"^::error::test skips itself and is not listed: (\S+ \S+) \((?:\S+\.go:\d+: )?"
            r"(.*)\)\. A test that cannot run on this host needs the line '(.*)' in \S+, "
            r"with its reason in a comment\. A test that can run here must not skip "
            r"itself\.$",
            output,
            re.M,
        )
        for test, _, line in named:
            self.assertEqual(line, "skips-itself " + test, output)
        self.assertEqual(
            sorted((test, wrote) for test, wrote, _ in named), sorted(lines), output
        )
        self.assertEqual(
            len(named), output.count("::error::test skips itself and is not listed"), output
        )

    def skips_ended(self, output, *lines):
        """Require exactly the given lines to be named as tests that no longer
        skip themselves. A line is (how the test ended, package and test)."""
        named = re.findall(
            r"^::error::listed test no longer skips itself on this host \((.*)\): "
            r"(\S+ \S+)\. Delete its line from \S+, or correct the line\.$",
            output,
            re.M,
        )
        self.assertEqual(sorted(named), sorted(lines), output)
        self.assertEqual(
            len(named), output.count("::error::listed test no longer skips itself"), output
        )

    def skips_shown(self, output, *lines):
        """Require the log to show exactly the given tests as having skipped
        themselves in the first run of their package, in that order. A line is
        (package, test, what the test wrote without the place in its file)."""
        shown = re.findall(
            r"(?m)^skips itself: (\S+) (\S+): (?:\S+\.go:\d+: )?(.*)$", output
        )
        self.assertEqual(shown, list(lines), output)
        counts = {}
        for package, _, _ in lines:
            counts[package] = counts.get(package, 0) + 1
        self.assertEqual(
            re.findall(r"(?m)^::group::(\S+): (\d+) tests skipped themselves$", output),
            [(package, str(count)) for package, count in counts.items()],
            output,
        )

    def wide(self, output, *lines):
        """Require exactly the given entries to be named as covering other tests."""
        named = re.findall(
            r"^::error::listed subtest is not the only test under its path: (\S+ \S+) also "
            r"covers (.*?)\. The gate skips them with it\. An entry for a subtest must be "
            r"the only test whose path starts with its own\. In \S+, name such a "
            r"subtest, or list the whole test (\S+)\.$",
            output,
            re.M,
        )
        self.assertEqual(sorted(named), sorted(lines), output)

    def unlisted(self, output, *lines):
        """Require exactly the given tests to be named as skipped although not listed.

        A line is (package and test, the entry that covers it, its top-level
        test), or (package and test, None, None) where no entry covers it.
        """
        named = re.findall(
            r"^::error::the gate skipped a test that is not listed: (\S+ \S+)\. (?:The "
            r"entry (\S+) covers it as well, because go test reads a test path as the "
            r"start of a path\. An entry for a subtest must be the only test whose path "
            r"starts with its own\. In \S+, name a narrower subtest, or list the whole "
            r"test (\S+)\.|No entry covers it\. A test of this package ran a test binary "
            r"with a -test\.skip of its own\.)$",
            output,
            re.M,
        )
        named = [(test, entry or None, top or None) for test, entry, top in named]
        self.assertEqual(sorted(named, key=repr), sorted(lines, key=repr), output)
        self.assertEqual(
            len(named), output.count("::error::the gate skipped a test that is not listed"), output
        )

    def unskipped(self, output, *lines):
        """Require exactly the given entries to be named as not skipped by the gate."""
        named = re.findall(
            r"^::error::the gate did not skip the listed (\S+ \S+): the observed run did "
            r"not reach a test of that name, so the line skipped nothing\. Correct the "
            r"line in \S+, or delete it\.$",
            output,
            re.M,
        )
        self.assertEqual(sorted(named), sorted(lines), output)
        self.assertEqual(
            len(named), output.count("::error::the gate did not skip the listed"), output
        )

    def observed(self, output, *packages):
        """Require an observed run of exactly the given packages, in that order.

        What the gate wrote for those runs must be gone when it has ended.
        """
        runs = re.findall(
            r"(?m)^\+ GO_TEST_GATE_SKIPPED_NAMES=(\S+) go test -json -timeout=100m -count=1 "
            r"-overlay (\S+) -skip \S+ (\S+)$",
            output,
        )
        self.assertEqual([package for _, _, package in runs], list(packages), output)
        self.assertEqual(output.count("-overlay"), len(packages), output)
        self.assertEqual(
            output.count("+ go env GOVERSION GOROOT\n"), min(1, len(packages)), output
        )
        for record, overlay, _ in runs:
            self.assertEqual(os.path.dirname(record), os.path.dirname(overlay), output)
            self.assertFalse(os.path.exists(os.path.dirname(record)), output)


class GateScopesEachEntryToItsPackage(GateCase):
    def test_skips_only_the_listed_test_in_the_listed_package(self):
        output = self.check(BASE, "synth/a TestListed\n", 0, BASE_RAN)
        self.assertIn("test gate passed: 3 packages", output)

    def test_same_name_failing_in_an_unlisted_package_fails_the_gate(self):
        # The regression the first audit asked for: the first gate skipped the
        # name in every package, so this failing test never ran and it passed.
        packages = {"a": {"TestListed": FAIL}, "b": {"TestListed": FAIL}}
        output = self.check(packages, "synth/a TestListed\n", 1, {"synth/b.TestListed"})
        self.assertIn("--- FAIL: TestListed", output)
        self.assertIn("FAIL\tsynth/b", output)

    def test_entries_of_one_listed_package_do_not_reach_another_listed_package(self):
        listing = "synth/a TestA\nsynth/b TestB\n"
        failing = {"a": {"TestA": FAIL}, "b": {"TestB": FAIL, "TestA": FAIL}}
        self.check(failing, listing, 1, {"synth/b.TestA"})
        passing = {"a": {"TestA": FAIL}, "b": {"TestB": FAIL, "TestA": PASS}}
        self.check(passing, listing, 0, {"synth/b.TestA"})

    def test_packages_with_the_same_last_path_element_keep_their_own_entries(self):
        # The real module has five packages named "app". An entry belongs to
        # an import path, not to a package name.
        listing = "synth/x/app TestA\nsynth/y/app TestB\n"
        failing = {
            "x/app": {"TestA": FAIL, "TestB": FAIL},
            "y/app": {"TestB": FAIL, "TestA": PASS},
        }
        self.check(failing, listing, 1, {"synth/x/app.TestB", "synth/y/app.TestA"})
        passing = {
            "x/app": {"TestA": FAIL, "TestB": PASS},
            "y/app": {"TestB": FAIL, "TestA": PASS},
        }
        self.check(passing, listing, 0, {"synth/x/app.TestB", "synth/y/app.TestA"})

    def test_root_package_entry_does_not_reach_a_subpackage(self):
        listing = "synth TestListed\n"
        failing = {"": {"TestListed": FAIL, "TestRoot": PASS}, "a": {"TestListed": FAIL}}
        self.check(failing, listing, 1, {"synth.TestRoot", "synth/a.TestListed"})
        passing = {"": {"TestListed": FAIL, "TestRoot": PASS}, "a": {"TestListed": PASS}}
        self.check(passing, listing, 0, {"synth.TestRoot", "synth/a.TestListed"})

    def test_subpackage_entry_does_not_reach_the_root_package(self):
        packages = {"": {"TestListed": FAIL}, "a": {"TestListed": FAIL}}
        self.check(packages, "synth/a TestListed\n", 1, {"synth.TestListed"})

    def test_module_whose_only_package_has_entries(self):
        packages = {"": {"TestListed": FAIL, "TestRoot": PASS}}
        self.check(packages, "synth TestListed\n", 0, {"synth.TestRoot"})

    def test_unlisted_failure_in_a_listed_package_fails_the_gate(self):
        packages = {"a": {"TestListed": FAIL, "TestPortable": FAIL}, "b": {"TestOther": PASS}}
        output = self.check(
            packages, "synth/a TestListed\n", 1, {"synth/a.TestPortable", "synth/b.TestOther"}
        )
        # The log shows the failing test as plain go test would.
        self.assertIn("--- FAIL: TestPortable", output)
        self.assertIn("deliberate failure", output)

    def test_names_that_only_resemble_an_entry_are_not_skipped(self):
        for name in ("TestListedV2", "TestXTestListed", "TestLISTED", "TestListe"):
            with self.subTest(name=name):
                packages = {"a": {"TestListed": FAIL, name: FAIL}}
                self.check(packages, "synth/a TestListed\n", 1, {"synth/a." + name})

    def test_subtest_named_like_an_entry_is_not_skipped(self):
        packages = {"a": {"TestListed": FAIL, "TestParent": [("TestListed", FAIL)]}}
        self.check(
            packages,
            "synth/a TestListed\n",
            1,
            {"synth/a.TestParent", "synth/a.TestParent/TestListed"},
        )

    def test_compile_error_fails_the_gate(self):
        broken = "package %s\n\nimport \"testing\"\n\nfunc TestBroken(t *testing.T) { undefined() }\n"
        for directory in ("a", "b"):
            with self.subTest(package=directory):
                status, _, output = run_gate(
                    "gate",
                    BASE,
                    "synth/a TestListed\n",
                    files={directory + "/broken_test.go": broken % directory},
                )
                self.assertEqual(status, 1, output)

    def test_failed_go_list_fails_the_gate(self):
        for mode in ("gate", "still-failing"):
            with self.subTest(mode=mode):
                status, ran, output = run_gate(
                    mode, BASE, "synth/a TestListed\n", files={"go.mod": "not a go.mod file\n"}
                )
                self.assertEqual(status, 1, output)
                self.assertEqual(ran, set(), output)
            with self.subTest(mode=mode, go="prints the packages and fails"):
                # The packages it printed are not taken as the whole module.
                status, ran, output = run_gate(
                    mode, BASE, "synth/a TestListed\n", go=FAILING_LIST_GO
                )
                self.assertEqual(status, 1, output)
                self.assertEqual(ran, set(), output)
                self.assertIn("::error::test gate: go list ./... failed", output)

    def test_failed_go_test_list_fails_the_gate(self):
        # Without the names that a listed package defines, the list cannot be
        # checked against it, whatever the tests then do.
        for mode, ran in (("gate", BASE_RAN), ("still-failing", {"synth/a.TestListed"})):
            with self.subTest(mode=mode):
                status, got_ran, output = run_gate(
                    mode, BASE, "synth/a TestListed\n", go=FAILING_TEST_LIST_GO
                )
                self.assertEqual(status, 1, output)
                self.assertEqual(got_ran, ran, output)
                self.assertIn("go test -list for synth/a", output)
        # The same for a package without entries: without its names nothing
        # shows that every test of it ran.
        clean = {"a": {"TestPortable": PASS}, "b": {"TestOther": PASS}}
        output = self.check(
            clean, "", 1, {"synth/a.TestPortable", "synth/b.TestOther"}, go=FAILING_TEST_LIST_GO
        )
        self.assertIn(
            "::error::test gate failed: go test -list for synth/a; go test -list for synth/b\n",
            output,
        )

    def test_go_test_that_ends_with_a_status_other_than_1_fails_the_gate(self):
        # Any status but 0 is a failure, in a package with entries and in one
        # without. A failing test ends the go command with status 3 here.
        listing = "synth/a TestListed\n"
        with_entries = {"a": {"TestListed": FAIL, "TestPortable": FAIL}}
        without_entries = {"a": {"TestListed": FAIL}, "b": {"TestOther": FAIL}}
        for packages in (with_entries, without_entries):
            with self.subTest(packages=packages):
                status, ran, output = run_gate("gate", packages, listing, go=ODD_STATUS_GO)
                self.assertEqual(status, 1, output)
                self.assertNotIn("synth/a.TestListed", ran, output)
                self.assertIn("test gate failed: ", output)
        # The same where only the status of the go command shows that the
        # run failed: every test passes and go test says so, and the go
        # command ends with status 3. Once in the run of a package with
        # entries, once in the run of the packages without entries.
        for packages, listing, problem in (
            ({"a": {"TestListed": FAIL, "TestPortable": PASS}}, "synth/a TestListed\n", "synth/a"),
            (
                {"a": {"TestPortable": PASS}, "b": {"TestOther": PASS}},
                "",
                "the packages without entries",
            ),
        ):
            with self.subTest(packages=packages, only="status"):
                status, ran, output = run_gate(
                    "gate", packages, listing, go=PASSING_ODD_STATUS_GO
                )
                self.assertEqual(status, 1, output)
                self.assertIn("synth/a.TestPortable", ran, output)
                self.assertNotIn("--- FAIL", output)
                self.assertIn("::error::test gate failed: " + problem + "\n", output)

    def test_test_that_skips_itself_has_run(self):
        # A test that calls t.Skip reported a verdict. It is not one of the
        # "tests that are not listed did not run". Whether it may skip
        # itself is the subject of GateHoldsEverySkipToTheList.
        packages = {"a": {"TestListed": FAIL, "TestSkips": SKIP, "TestPortable": PASS}}
        for status, listing in (
            (1, "synth/a TestListed\n"),
            (0, "synth/a TestListed\nskips-itself synth/a TestSkips\n"),
        ):
            with self.subTest(listing=listing):
                output = self.check(
                    packages, listing, status, {"synth/a.TestSkips", "synth/a.TestPortable"}
                )
                self.assertNotIn("did not run", output)

    def test_line_that_is_not_json_does_not_end_the_reading_of_a_run(self):
        output = self.check(BASE, "synth/a TestListed\n", 0, BASE_RAN, go=NOISY_GO)
        self.assertIn("a line that is not JSON\n", output)

    def test_module_without_packages_fails_the_gate(self):
        # "go list ./..." succeeds and names nothing. A gate that ran nothing
        # must not pass.
        for mode in ("gate", "still-failing"):
            with self.subTest(mode=mode):
                status, ran, output = run_gate(mode, {}, "")
                self.assertEqual(status, 1, output)
                self.assertEqual(ran, set(), output)
                self.assertIn("::error::test gate: go list ./... named no package", output)

    def test_list_without_entries_skips_nothing(self):
        for listing in ("", "# nothing is environment-only\n\n"):
            with self.subTest(listing=listing):
                self.check(BASE, listing, 1, BASE_RAN | {"synth/a.TestListed"})
        clean = {"a": {"TestPortable": PASS}, "b": {"TestOther": PASS}}
        self.check(clean, "", 0, {"synth/a.TestPortable", "synth/b.TestOther"})

    def test_every_run_executes_the_tests_again(self):
        # Without -count=1 the second run would print "(cached)" for both
        # packages and no test would execute.
        files = {
            "a/quiet_test.go": QUIET % {"package": "a", "mark": mark("a")},
            "b/quiet_test.go": QUIET % {"package": "b", "mark": mark("b")},
        }
        packages = {"a": {"TestListed": FAIL}, "b": {}}
        output = self.check(
            packages,
            "synth/a TestListed\n",
            0,
            {"synth/a.TestQuiet", "synth/b.TestQuiet"},
            files=files,
            runs=2,
        )
        self.assertNotIn("(cached)", output)


class GateSkipsExactlyTheListedSubtest(GateCase):
    def test_other_subtests_of_the_same_test_stay_in_the_gate(self):
        packages = {"a": {"TestPreflight": PREFLIGHT, "TestPortable": PASS}}
        output = self.check(
            packages, LISTED_SUBTEST, 0, PREFLIGHT_RAN | {"synth/a.TestPortable"}
        )
        self.assertIn(
            "synth/a: TestPreflight ran without the listed rejects_missing_tool; "
            "beside it ran: accepts_exact_tool pass, rejects_wrong_tool pass\n",
            output,
        )
        self.assertEqual(output.count("ran without the listed"), 1, output)
        self.observed(output, "synth/a")
        self.assertIn(
            "synth/a: the observed run passed; go test skipped exactly the listed tests "
            "of this package (1), each once\n",
            output,
        )
        self.assertNotIn("::error::", output)

    def test_failing_sibling_of_a_listed_subtest_fails_the_gate(self):
        subtests = [
            ("rejects wrong tool", PASS),
            ("rejects missing tool", FAIL),
            ("accepts exact tool", FAIL),
        ]
        output = self.check({"a": {"TestPreflight": subtests}}, LISTED_SUBTEST, 1, PREFLIGHT_RAN)
        self.assertIn("--- FAIL: TestPreflight/accepts_exact_tool", output)

    def test_whole_test_entry_would_hide_the_failing_sibling(self):
        # The reason for subtest entries: the same regression under an entry
        # for the whole test passes the gate.
        subtests = [("rejects missing tool", FAIL), ("accepts exact tool", FAIL)]
        self.check({"a": {"TestPreflight": subtests}}, "synth/a TestPreflight\n", 0, set())

    def test_same_subtest_name_under_another_test_is_not_skipped(self):
        packages = {
            "a": {"TestPreflight": PREFLIGHT, "TestProof": [("rejects missing tool", FAIL)]}
        }
        self.check(
            packages,
            LISTED_SUBTEST,
            1,
            PREFLIGHT_RAN | {"synth/a.TestProof", "synth/a.TestProof/rejects_missing_tool"},
        )

    def test_same_test_path_in_another_package_is_not_skipped(self):
        packages = {"a": {"TestPreflight": PREFLIGHT}, "b": {"TestPreflight": PREFLIGHT}}
        self.check(
            packages,
            LISTED_SUBTEST,
            1,
            PREFLIGHT_RAN
            | {name.replace("synth/a.", "synth/b.") for name in PREFLIGHT_RAN}
            | {"synth/b.TestPreflight/rejects_missing_tool"},
        )

    def test_subtest_names_that_only_resemble_an_entry_are_not_skipped(self):
        # go test names the second subtest called "rejects missing tool" in
        # one test "rejects_missing_tool#01".
        for name in (
            "rejects missing tool v2",
            "x rejects missing tool",
            "Rejects missing tool",
            "rejects missing too",
            "rejects missing tool",
        ):
            with self.subTest(name=name):
                subtests = [("rejects missing tool", FAIL), (name, FAIL)]
                printed = name.replace(" ", "_")
                if printed == "rejects_missing_tool":
                    printed += "#01"
                self.check(
                    {"a": {"TestPreflight": subtests}},
                    LISTED_SUBTEST,
                    1,
                    {"synth/a.TestPreflight", "synth/a.TestPreflight/" + printed},
                )

    def test_entry_for_a_subtest_of_a_subtest(self):
        subtests = [
            ("outer-one", [("inner", FAIL), ("other", PASS)]),
            ("outer-two", [("inner", PASS)]),
        ]
        listing = "synth/a TestDeep/outer-one/inner\n"
        ran = {
            "synth/a.TestDeep",
            "synth/a.TestDeep/outer-one",
            "synth/a.TestDeep/outer-one/other",
            "synth/a.TestDeep/outer-two",
            "synth/a.TestDeep/outer-two/inner",
        }
        output = self.check({"a": {"TestDeep": subtests}}, listing, 0, ran)
        self.assertIn(
            "synth/a: TestDeep/outer-one ran without the listed inner; "
            "beside it ran: other pass\n",
            output,
        )
        subtests[1] = ("outer-two", [("inner", FAIL)])
        self.check({"a": {"TestDeep": subtests}}, listing, 1, ran)

    def test_whole_test_and_subtest_entries_in_one_package(self):
        packages = {"a": {"TestListed": FAIL, "TestPreflight": PREFLIGHT, "TestPortable": PASS}}
        for listing in (
            "synth/a TestListed\n" + LISTED_SUBTEST,
            LISTED_SUBTEST + "synth/a TestListed\n",
        ):
            with self.subTest(listing=listing):
                self.check(packages, listing, 0, PREFLIGHT_RAN | {"synth/a.TestPortable"})

    def test_two_listed_subtests_of_one_test(self):
        subtests = PREFLIGHT + [("needs the host", FAIL)]
        listing = LISTED_SUBTEST + "synth/a TestPreflight/needs_the_host\n"
        self.check({"a": {"TestPreflight": subtests}}, listing, 0, PREFLIGHT_RAN)

    def test_entry_for_a_subtest_that_does_not_exist_skips_nothing(self):
        # The subtest that the line was meant for runs, and fails the gate.
        ran = PREFLIGHT_RAN | {"synth/a.TestPreflight/rejects_missing_tool"}
        self.check({"a": {"TestPreflight": PREFLIGHT}}, "synth/a TestPreflight/no_such\n", 1, ran)

    def test_entry_that_skips_nothing_is_named(self):
        # A part of a listed path need not be a test, because the name of a
        # subtest may hold a "/". So the line cannot be refused before the
        # tests run, and every test passes. The observed run shows that the
        # line skipped nothing.
        for line in ("TestPreflight/absent/inner", "TestPreflight/no_such"):
            with self.subTest(line=line):
                output = self.check(
                    {"a": {"TestPreflight": [("other", PASS)]}},
                    "synth/a %s\n" % line,
                    1,
                    {"synth/a.TestPreflight", "synth/a.TestPreflight/other"},
                )
                self.assertIn(
                    "synth/a: TestPreflight ran without the listed %s; "
                    "beside it ran: other pass\n" % line.split("/", 1)[1],
                    output,
                )
                self.unskipped(output, "synth/a " + line)
                self.unlisted(output)
                self.assertIn(
                    "::error::test gate failed: synth/a: the tests that go test skipped "
                    "are not exactly the listed ones\n",
                    output,
                )

    def test_tests_that_ran_beside_a_listed_subtest_are_the_nearest_ones(self):
        # The line names what ran at the level of the listed subtest, not
        # the subtests further down.
        subtests = [
            ("solo", FAIL),
            ("group", [("inner", PASS), ("other", PASS)]),
            ("last", SKIP),
        ]
        output = self.check(
            {"a": {"TestDeep": subtests}},
            "synth/a TestDeep/solo\nskips-itself synth/a TestDeep/last\n",
            0,
            {
                "synth/a.TestDeep",
                "synth/a.TestDeep/group",
                "synth/a.TestDeep/group/inner",
                "synth/a.TestDeep/group/other",
                "synth/a.TestDeep/last",
            },
        )
        self.assertIn(
            "synth/a: TestDeep ran without the listed solo; "
            "beside it ran: group pass, last skip\n",
            output,
        )
        only = {"a": {"TestDeep": [("solo", FAIL)]}}
        output = self.check(only, "synth/a TestDeep/solo\n", 0, {"synth/a.TestDeep"})
        self.assertIn(
            "synth/a: TestDeep ran without the listed solo; beside it ran: nothing\n", output
        )

    def test_subtest_whose_own_name_holds_a_slash_can_be_listed(self):
        # The four subtests are called "reg/identity" and so on by t.Run.
        # There is no test TestP/reg and none TestP/gov.
        subtests = [
            ("reg/identity", PASS),
            ("reg/custody", FAIL),
            ("gov/identity", PASS),
            ("gov/custody", PASS),
        ]
        ran = {
            "synth/a.TestP",
            "synth/a.TestP/reg/identity",
            "synth/a.TestP/gov/identity",
            "synth/a.TestP/gov/custody",
        }
        listing = "synth/a TestP/reg/custody\n"
        output = self.check({"a": {"TestP": subtests}}, listing, 0, ran)
        self.assertIn(
            "synth/a: TestP ran without the listed reg/custody; "
            "beside it ran: gov/custody pass, gov/identity pass, reg/identity pass\n",
            output,
        )
        subtests[3] = ("gov/custody", FAIL)
        output = self.check({"a": {"TestP": subtests}}, listing, 1, ran)
        self.assertIn("--- FAIL: TestP/gov/custody", output)
        # The same line where a subtest "reg" exists beside "reg/custody".
        beside = [("reg", PASS), ("reg/custody", FAIL), ("other", PASS)]
        output = self.check(
            {"a": {"TestP": beside}},
            listing,
            0,
            {"synth/a.TestP", "synth/a.TestP/reg", "synth/a.TestP/other"},
        )
        self.assertIn(
            "synth/a: TestP/reg ran without the listed custody; beside it ran: nothing\n", output
        )


class GateGivesEveryTestBinaryItsTimeLimit(GateCase):
    # Every go test of the gate that runs tests passes -timeout=100m, so go
    # test's default of 10 minutes does not stop a slow package. check()
    # holds every run of every case to that. This case has each kind of run
    # of the mode gate; the runs of the mode still-failing are matched with
    # the limit in package_runs and in the go test of each entry.
    def test_every_run_of_the_gate_has_the_time_limit(self):
        packages = {"a": {"TestPreflight": PREFLIGHT, "TestPortable": PASS}, "b": {"TestOther": PASS}}
        output = self.check(
            packages,
            LISTED_SUBTEST,
            0,
            PREFLIGHT_RAN | {"synth/a.TestPortable", "synth/b.TestOther"},
        )
        self.observed(output, "synth/a")
        # The run of synth/a with its entry skipped, its observed run, and
        # the run of the package without entries.
        self.assertEqual(self.time_limited(output), 3, output)
        # Each of those runs names the slowest tests of its package.
        times = re.findall(r"(?m)^slowest tests of (\S+) in this run: (.*)$", output)
        self.assertEqual(sorted(package for package, _ in times), ["synth/a", "synth/a", "synth/b"], output)
        for package, named in times:
            self.assertRegex(named, r"^Test\w+ \d+\.\d\d s(, Test\w+ \d+\.\d\d s)*$")
            tests = re.findall(r"(Test\w+) \d+\.\d\d s", named)
            expected = {"synth/a": ["TestPortable", "TestPreflight"], "synth/b": ["TestOther"]}
            self.assertEqual(sorted(tests), expected[package], named)
        self.assertNotIn("::warning", output)


def run_go_test_json(events, arguments=("synth/a",), status=0):
    """Call go_test_json of the gate, in a Python of its own, with a stand-in
    for go first on PATH that writes the given events of "go test -json" and
    exits with the given status. Return the exit status that go_test_json
    returned and what the gate wrote."""
    with tempfile.TemporaryDirectory() as directory:
        bin_dir = os.path.join(directory, "bin")
        os.mkdir(bin_dir)
        events_path = os.path.join(directory, "events.json")
        with open(events_path, "w", encoding="utf-8") as handle:
            handle.write("".join(json.dumps(event) + "\n" for event in events))
        go = os.path.join(bin_dir, "go")
        with open(go, "w", encoding="utf-8") as handle:
            handle.write('#!/bin/sh\ncat "$GATE_SELFTEST_EVENTS"\nexit %d\n' % status)
        os.chmod(go, 0o755)
        environment = dict(os.environ)
        environment["PATH"] = bin_dir + os.pathsep + environment.get("PATH", "")
        environment["GATE_SELFTEST_EVENTS"] = events_path
        code = (
            "import importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('go_test_gate', sys.argv[1])\n"
            "gate = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(gate)\n"
            "status, runs = gate.go_test_json(sys.argv[2:])\n"
            "print('go_test_json returned %d' % status)\n"
        )
        done = subprocess.run(
            [sys.executable, "-I", "-B", "-c", code, GATE] + list(arguments),
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=directory,
        )
        if done.returncode != 0:
            raise AssertionError(done.stderr.decode("utf-8", "replace"))
        output = done.stdout.decode("utf-8")
        found = re.findall(r"(?m)^go_test_json returned (\d+)$", output)
        if len(found) != 1:
            raise AssertionError(output)
        return int(found[0]), output


def verdict(package, test, action, seconds):
    """Return the event with which go test reports a verdict."""
    event = {"Action": action, "Package": package}
    if test is not None:
        event["Test"] = test
    if seconds is not None:
        event["Elapsed"] = seconds
    return event


class GateReportsWhereTheTimeWent(unittest.TestCase):
    """After every go test that runs tests, the gate names the slowest
    top-level tests of each package, and warns when a test binary ran for
    more than half of its time limit, without changing the exit status."""

    def test_the_slowest_top_level_tests_of_each_package_are_named(self):
        events = [
            # The packages are named in the order of their import paths.
            verdict("synth/b", "TestZ", "pass", 0.0),
            verdict("synth/b", None, "pass", 1.0),
            # Equal times are named in the order of the names.
            verdict("synth/a", "TestC", "fail", 3.25),
            {"Action": "run", "Package": "synth/a", "Test": "TestB"},
            {"Action": "run", "Package": "synth/a", "Test": "TestB/x"},
            # A subtest is never named, however slow.
            verdict("synth/a", "TestB/x", "pass", 9.0),
            verdict("synth/a", "TestB", "pass", 3.25),
            verdict("synth/a", "TestA", "pass", 0.5),
            # An event that names no package is named with none.
            {"Action": "pass", "Test": "TestQ", "Elapsed": 4.0},
            verdict("synth/a", "TestD", "skip", 0.01),
            verdict("synth/a", "TestE", "pass", 2),
            verdict("synth/a", "TestF", "pass", 1.0),
            # A test that reports no number of seconds is not named.
            verdict("synth/a", "TestG", "pass", None),
            verdict("synth/a", "TestH", "pass", True),
            verdict("synth/a", "TestI", "pass", "7"),
            verdict("synth/a", None, "fail", 10.0),
            # A package without test files names nothing.
            verdict("synth/c", None, "skip", 0.0),
        ]
        status, output = run_go_test_json(events, ("synth/a", "synth/b", "synth/c"), status=1)
        self.assertEqual(status, 1, output)
        self.assertEqual(
            re.findall(r"(?m)^slowest tests of .*$", output),
            [
                "slowest tests of synth/a in this run: TestB 3.25 s, TestC 3.25 s, "
                "TestE 2.00 s, TestF 1.00 s, TestA 0.50 s",
                "slowest tests of synth/b in this run: TestZ 0.00 s",
            ],
        )
        self.assertNotIn("::warning", output)

    def test_a_test_binary_past_half_of_its_time_limit_gets_a_warning(self):
        warning = (
            "::warning title=Test binary near its time limit::synth/a ran for %s s, more than "
            "half of the time limit of 100m for a test binary; review TIME_LIMIT in "
            ".github/ci/go_test_gate.py"
        )
        for action, seconds, shown in (
            ("pass", 3000, None),
            ("pass", 3000.0, None),
            ("pass", 3000.01, "3000"),
            ("pass", 3001.4, "3001"),
            ("fail", 6000.2, "6000"),
            ("pass", None, None),
            ("pass", True, None),
            ("pass", "4000", None),
        ):
            with self.subTest(action=action, seconds=seconds):
                events = [
                    verdict("synth/a", "TestA", action, 1.0),
                    verdict("synth/a", None, action, seconds),
                ]
                status, output = run_go_test_json(events)
                self.assertEqual(status, 0, output)
                warnings = re.findall(r"(?m)^::warning.*$", output)
                self.assertEqual(warnings, [] if shown is None else [warning % shown], output)

    def test_the_seconds_of_a_test_binary_are_those_of_its_verdict(self):
        # A test binary that its time limit stopped inside its first test
        # has no test that reported seconds, and still gets the warning. An
        # event of the package without seconds that comes after the verdict
        # does not take the verdict's seconds away: go test writes the
        # verdict last, but the gate does not count on that order.
        warning = (
            "::warning title=Test binary near its time limit::synth/a ran for %s s, more than "
            "half of the time limit of 100m for a test binary; review TIME_LIMIT in "
            ".github/ci/go_test_gate.py"
        )
        stopped = [
            {"Action": "run", "Package": "synth/a", "Test": "TestHang"},
            {
                "Action": "output",
                "Package": "synth/a",
                "Test": "TestHang",
                "Output": "panic: test timed out after 1h40m0s\n",
            },
            verdict("synth/a", None, "fail", 6000.4),
        ]
        later = [
            verdict("synth/a", "TestA", "pass", 1.0),
            verdict("synth/a", None, "pass", 4000.0),
            {"Action": "output", "Package": "synth/a", "Output": "after the verdict\n"},
        ]
        for name, events, status, shown in (
            ("stopped", stopped, 1, "6000"),
            ("later", later, 0, "4000"),
        ):
            with self.subTest(name):
                code, output = run_go_test_json(events, status=status)
                self.assertEqual(code, status, output)
                self.assertEqual(
                    re.findall(r"(?m)^::warning.*$", output), [warning % shown], output
                )
        self.assertNotIn("slowest tests of", run_go_test_json(stopped, status=1)[1])

    def test_the_warning_comes_at_half_of_the_time_limit(self):
        spec = importlib.util.spec_from_file_location("go_test_gate", GATE)
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        self.assertEqual(gate.TIME_LIMIT, "100m")
        self.assertEqual(gate.TIME_LIMIT_SECONDS, 6000)
        self.assertEqual(gate.WARN_AFTER_SECONDS, 3000)
        self.assertEqual(gate.SLOWEST_SHOWN, 5)


class GateShowsEveryTestItSkipped(GateCase):
    """The gate must skip the entries of a package and no other test.

    go test reads a test path as the start of a path. The skip for TestP/reg
    also covers every test whose path starts with "TestP/reg/", and a
    skipped test leaves no trace in the output of go test. The observed run
    of the gate writes down every test that go test skips, and the gate
    fails unless those are exactly the entries.
    """

    def test_neighbours_named_like_subtests_of_the_listed_subtest(self):
        # "reg/custody" and "reg/identity" are subtests of TestP, not of
        # "reg". go test skips them with "reg". Whether the hidden one
        # passes or holds a regression, the gate fails and names both.
        for custody in (PASS, FAIL):
            with self.subTest(custody=custody):
                subtests = [
                    ("reg", FAIL),
                    ("reg/custody", custody),
                    ("reg/identity", PASS),
                    ("other", PASS),
                ]
                output = self.check(
                    {"a": {"TestP": subtests}},
                    "synth/a TestP/reg\n",
                    1,
                    {"synth/a.TestP", "synth/a.TestP/other"},
                )
                self.assertIn(
                    "synth/a: TestP ran without the listed reg; beside it ran: other pass\n",
                    output,
                )
                self.unlisted(
                    output,
                    ("synth/a TestP/reg/custody", "TestP/reg", "TestP"),
                    ("synth/a TestP/reg/identity", "TestP/reg", "TestP"),
                )
                self.unskipped(output)
                self.assertIn(
                    "::error::test gate failed: synth/a: the tests that go test skipped "
                    "are not exactly the listed ones\n",
                    output,
                )
                self.assertNotIn("test gate passed", output)

    def test_neighbour_that_starts_only_when_the_listed_subtest_did_not_fail(self):
        # TestStop returns when its subtest "reg" fails, and only otherwise
        # starts its subtest "reg/custody". The listed "reg" fails here, so
        # no run of "reg" can show "reg/custody": the still-failing step
        # passes. In the gate "reg" is skipped, TestStop goes on, and go
        # test skips "reg/custody" with it. The observed run names it.
        failing = {"a/stop_test.go": raw_test_file("a", STOPS_AFTER_REG % BODY[FAIL])}
        listing = "synth/a TestStop/reg\n"
        status, ran, output = run_gate("still-failing", {"a": {}}, listing, files=failing)
        self.assertEqual(status, 0, output)
        self.assertEqual(ran, {"synth/a.TestStop", "synth/a.TestStop/reg"}, output)
        output = self.check({"a": {}}, listing, 1, {"synth/a.TestStop"}, files=failing)
        self.unlisted(output, ("synth/a TestStop/reg/custody", "TestStop/reg", "TestStop"))
        self.unskipped(output)
        # The hidden subtest is real: where "reg" passes it runs, and fails.
        passing = {"a/stop_test.go": raw_test_file("a", STOPS_AFTER_REG % BODY[PASS])}
        self.check(
            {"a": {}},
            "",
            1,
            {"synth/a.TestStop", "synth/a.TestStop/reg", "synth/a.TestStop/reg/custody"},
            files=passing,
        )

    def test_subtest_added_under_an_existing_entry(self):
        # What the third audit planted on the real tree: one more subtest
        # whose name begins with the name of the listed subtest and "/".
        subtests = PREFLIGHT + [("rejects missing tool/planted second subtest", FAIL)]
        output = self.check({"a": {"TestPreflight": subtests}}, LISTED_SUBTEST, 1, PREFLIGHT_RAN)
        self.unlisted(
            output,
            (
                "synth/a TestPreflight/rejects_missing_tool/planted_second_subtest",
                "TestPreflight/rejects_missing_tool",
                "TestPreflight",
            ),
        )
        self.unskipped(output)

    def test_entry_that_names_no_test_and_covers_two(self):
        # No subtest is called "reg". Two are called "reg/custody" and
        # "reg/identity", and go test skips both for the line.
        subtests = [("reg/custody", FAIL), ("reg/identity", PASS), ("other", PASS)]
        output = self.check(
            {"a": {"TestP": subtests}},
            "synth/a TestP/reg\n",
            1,
            {"synth/a.TestP", "synth/a.TestP/other"},
        )
        self.unlisted(
            output,
            ("synth/a TestP/reg/custody", "TestP/reg", "TestP"),
            ("synth/a TestP/reg/identity", "TestP/reg", "TestP"),
        )
        self.unskipped(output, "synth/a TestP/reg")

    def test_neighbour_of_a_subtest_whose_own_name_holds_a_slash(self):
        routes = [
            ("get/v1", FAIL),
            ("get/v1/jobs", FAIL),
            ("get/v1/jobs/id", PASS),
            ("get/v2", PASS),
        ]
        output = self.check(
            {"a": {"TestRoutes": routes}},
            "synth/a TestRoutes/get/v1\n",
            1,
            {"synth/a.TestRoutes", "synth/a.TestRoutes/get/v2"},
        )
        self.unlisted(
            output,
            ("synth/a TestRoutes/get/v1/jobs", "TestRoutes/get/v1", "TestRoutes"),
            ("synth/a TestRoutes/get/v1/jobs/id", "TestRoutes/get/v1", "TestRoutes"),
        )

    def test_only_the_entries_that_cover_other_tests_are_named(self):
        subtests = [("reg", FAIL), ("reg/custody", PASS), ("gov", FAIL), ("other", PASS)]
        output = self.check(
            {"a": {"TestP": subtests, "TestListed": FAIL}, "b": {"TestListed": FAIL}},
            "synth/a TestP/reg\nsynth/a TestP/gov\nsynth/a TestListed\nsynth/b TestListed\n",
            1,
            {"synth/a.TestP", "synth/a.TestP/other"},
        )
        self.unlisted(output, ("synth/a TestP/reg/custody", "TestP/reg", "TestP"))
        self.unskipped(output)

    def test_what_a_test_does_not_start_is_not_skipped(self):
        # TestShared starts "reg/custody" only when "reg" got past the point
        # where it fails on this host. With "reg" skipped, and with "reg"
        # failing, TestShared does not start it. No test is skipped that the
        # list does not name, so both steps pass, as they would if go test
        # could skip "reg" alone. Where "reg" passes, "reg/custody" runs.
        shared = STARTS_AFTER_REG_GOT_THROUGH
        failing = {"a/shared_test.go": raw_test_file("a", shared % BODY[FAIL])}
        listing = "synth/a TestShared/reg\n"
        output = self.check(
            {"a": {}}, listing, 0, {"synth/a.TestShared", "synth/a.TestShared/other"}, files=failing
        )
        self.observed(output, "synth/a")
        status, ran, output = run_gate("still-failing", {"a": {}}, listing, files=failing)
        self.assertEqual(status, 0, output)
        self.assertEqual(ran, {"synth/a.TestShared", "synth/a.TestShared/reg"}, output)
        passing = {"a/shared_test.go": raw_test_file("a", shared % BODY[PASS])}
        self.check(
            {"a": {}},
            "",
            0,
            {
                "synth/a.TestShared",
                "synth/a.TestShared/reg",
                "synth/a.TestShared/reg/custody",
                "synth/a.TestShared/other",
            },
            files=passing,
        )

    def test_subtests_of_a_listed_subtest_are_part_of_it(self):
        # "reg" does not run in the gate, so its own subtests do not start
        # and are not skipped. The still-failing step is what makes such an
        # entry name the subtest that fails (ListedSubtestStandsForItselfAlone).
        subtests = [("reg", [("custody", FAIL), ("identity", PASS)]), ("other", PASS)]
        output = self.check(
            {"a": {"TestP": subtests}},
            "synth/a TestP/reg\n",
            0,
            {"synth/a.TestP", "synth/a.TestP/other"},
        )
        self.observed(output, "synth/a")

    def test_only_a_package_with_an_entry_for_a_subtest_has_an_observed_run(self):
        packages = {
            "a": {"TestPreflight": PREFLIGHT, "TestListed": FAIL},
            "b": {"TestListed": FAIL, "TestOther": PASS},
            "c": {"TestPreflight": PREFLIGHT[:2]},
            "d": {"TestOther": PASS},
        }
        ran = PREFLIGHT_RAN | {
            "synth/b.TestOther",
            "synth/c.TestPreflight",
            "synth/c.TestPreflight/rejects_wrong_tool",
            "synth/d.TestOther",
        }
        listing = (
            LISTED_SUBTEST
            + "synth/a TestListed\n"
            + "synth/b TestListed\n"
            + "synth/c TestPreflight/rejects_missing_tool\n"
        )
        output = self.check(packages, listing, 0, ran)
        self.observed(output, "synth/a", "synth/c")
        self.assertIn(
            "synth/a: the observed run passed; go test skipped exactly the listed tests "
            "of this package (2), each once\n",
            output,
        )
        # A list without an entry for a subtest needs no observed run, and
        # the gate does not ask which toolchain it runs on.
        output = self.check(BASE, "synth/a TestListed\n", 0, BASE_RAN)
        self.observed(output)

    def test_observed_run_has_to_pass(self):
        # TestOnce passes in the first run of the package and fails in the
        # observed run. A run that fails is not taken as a record of what
        # was skipped.
        files = {"a/once_test.go": PASSES_ONCE}
        output = self.check(
            {"a": {"TestPreflight": PREFLIGHT}},
            LISTED_SUBTEST,
            1,
            PREFLIGHT_RAN | {"synth/a.TestOnce"},
            files=files,
        )
        self.observed(output, "synth/a")
        self.assertIn("--- FAIL: TestOnce", output)
        self.assertIn("::error::test gate failed: the observed run of synth/a\n", output)
        self.unskipped(output)
        self.unlisted(output)

    def test_toolchain_beneath_the_module_cache_stops_the_gate(self):
        # The go command does not build a test binary with a changed copy of
        # a file that lies beneath GOMODCACHE, and a toolchain that it
        # downloaded itself lies there. The first run of the package passes.
        # The observed run cannot be made, so the gate fails and shows what
        # the go command said. The step for the listed failures makes no
        # observed run and is not affected.
        output = self.check(
            {"a": {"TestPreflight": PREFLIGHT}},
            LISTED_SUBTEST,
            1,
            PREFLIGHT_RAN,
            go=TOOLCHAIN_IN_THE_MODULE_CACHE_GO,
        )
        self.observed(output, "synth/a")
        self.assertIn("src/testing/match.go. Files beneath GOMODCACHE (", output)
        self.assertIn("must not be replaced.\n", output)
        self.assertIn("::error::test gate failed: the observed run of synth/a\n", output)
        self.assertNotIn("the observed run passed", output)
        status, _, output = run_gate(
            "still-failing",
            {"a": {"TestPreflight": PREFLIGHT}},
            LISTED_SUBTEST,
            go=TOOLCHAIN_IN_THE_MODULE_CACHE_GO,
        )
        self.assertEqual(status, 0, output)
        self.assertNotIn("-overlay", output)

    def test_observed_run_has_to_run_every_test_that_is_not_listed(self):
        # TestPortable runs in the first run of the package. In the observed
        # run the test binary leaves it out. The entry is skipped there as
        # listed, and still the run does not show that nothing else was
        # skipped: a test that did not run reached none of its subtests.
        packages = {"a": {"TestPreflight": PREFLIGHT, "TestPortable": PASS}}
        output = self.check(
            packages,
            LISTED_SUBTEST,
            1,
            PREFLIGHT_RAN | {"synth/a.TestPortable"},
            files={"a/main_test.go": RUNS_LESS_THE_SECOND_TIME},
        )
        self.observed(output, "synth/a")
        self.assertIn(
            "::error::test gate failed: observed run: synth/a: tests that are not listed "
            "did not run: TestPortable\n",
            output,
        )
        self.unskipped(output)
        self.unlisted(output)

    def test_every_run_of_the_gate_observes_again(self):
        # Without -count=1 go test could replay the stored result of the
        # observed run of the first gate run. A replayed run skips nothing
        # and writes nothing down.
        files = {"a/quiet_test.go": QUIET % {"package": "a", "mark": mark("a")}}
        output = self.check(
            {"a": {"TestPreflight": PREFLIGHT}},
            LISTED_SUBTEST,
            0,
            PREFLIGHT_RAN | {"synth/a.TestQuiet"},
            files=files,
            runs=2,
        )
        self.observed(output, "synth/a")
        self.assertNotIn("(cached)", output)

    def test_test_binary_built_without_the_recording_fails_the_gate(self):
        # If go test did not build the test binary with the changed file,
        # nothing would be written down. The gate then fails for every
        # entry, so a recording that does not work cannot pass for a run
        # that skipped nothing else.
        packages = {"a": {"TestPreflight": PREFLIGHT, "TestListed": FAIL}}
        listing = LISTED_SUBTEST + "synth/a TestListed\n"
        status, ran, output = run_gate("gate", packages, listing, go=NO_OVERLAY_GO)
        self.assertEqual(status, 1, output)
        self.assertEqual(ran, PREFLIGHT_RAN, output)
        self.unskipped(
            output, "synth/a TestPreflight/rejects_missing_tool", "synth/a TestListed"
        )
        self.unlisted(output)

    def test_another_toolchain_is_refused_before_any_test_runs(self):
        packages = {"a": {"TestPreflight": PREFLIGHT}}
        # A go command that names another Go version and has the real Go
        # root, so the file is the one whose hash the gate holds. That file
        # is often the same in two Go versions, and then only the comparison
        # of the version stops the gate. It has to be exact: another patch
        # release of the same Go line is another version, and so is a
        # version whose name only starts like the held one, or the reverse.
        with open(GATE) as handle:
            held = re.findall(
                r'(?m)^OBSERVED_GO_VERSION = "(go\d+\.\d+)\.(\d+)"$', handle.read()
            )
        self.assertEqual(len(held), 1, held)
        line, patch = held[0][0], int(held[0][1])
        for version in (
            "go1.0.0",
            "%s.%d" % (line, patch + 1),
            "%s.%d" % (line, patch + 10),
            "%s.%d0" % (line, patch),
            line,
            "%s.%drc1" % (line, patch),
        ):
            with self.subTest(version=version):
                status, ran, output = run_gate(
                    "gate", packages, LISTED_SUBTEST, go=OTHER_VERSION_GO % version
                )
                self.assertEqual(status, 1, output)
                self.assertEqual(ran, set(), output)
                self.assertIn(
                    "::error::test gate: the observed run is written against %s.%d, and "
                    "the go command is %s. Review " % (line, patch, version),
                    output,
                )
        # The same Go version with another src/testing/match.go.
        real = subprocess.run(
            ["go", "env", "GOROOT"], stdout=subprocess.PIPE, check=True
        ).stdout.decode("utf-8").strip()
        with open(os.path.join(real, "src", "testing", "match.go")) as handle:
            changed = handle.read() + "\n// One more line.\n"
        status, ran, output = run_gate(
            "gate",
            packages,
            LISTED_SUBTEST,
            files={"testdata/goroot/src/testing/match.go": changed},
            go=OTHER_GOROOT_GO,
        )
        self.assertEqual(status, 1, output)
        self.assertEqual(ran, set(), output)
        self.assertRegex(
            output,
            r"(?m)^::error::test gate: \S+/testdata/goroot/src/testing/match\.go is not the "
            r"file of go\S+ that the observed run is written against: its SHA-256 is ",
        )
        # A go command that fails when asked is not taken at its word.
        status, ran, output = run_gate("gate", packages, LISTED_SUBTEST, go=FAILING_ENV_GO)
        self.assertEqual(status, 1, output)
        self.assertEqual(ran, set(), output)
        self.assertIn("::error::test gate: go env GOVERSION GOROOT failed\n", output)
        # A list without an entry for a subtest does not depend on that file.
        for go in (OTHER_VERSION_GO % "go1.0.0", OTHER_GOROOT_GO, FAILING_ENV_GO):
            with self.subTest(go=go):
                status, ran, output = run_gate("gate", BASE, "synth/a TestListed\n", go=go)
                self.assertEqual(status, 0, output)
                self.assertEqual(ran, BASE_RAN, output)

    def test_held_file_has_to_drop_skipped_tests_in_exactly_one_place(self):
        # The gate adds its call by replacing one exact piece of text. The
        # SHA-256 that it holds is that of a file with exactly one such
        # place, so this cannot happen with the gate as it is. It is for the
        # day that value is set for the file of another Go version. A file
        # without that place would be built with no call in it, and a file
        # with two of them with a call that the review did not see. The gate
        # stops before any test runs.
        with open(GATE) as handle:
            gate = handle.read()
        held = re.findall(r'(?m)^MATCH_GO_SHA256 = "([0-9a-f]{64})"$', gate)
        self.assertEqual(len(held), 1, held)
        real = subprocess.run(
            ["go", "env", "GOROOT"], stdout=subprocess.PIPE, check=True
        ).stdout.decode("utf-8").strip()
        with open(os.path.join(real, "src", "testing", "match.go")) as handle:
            stock = handle.read()
        place = "\tif skip && !partialSkip {\n\t\treturn name, false, false\n\t}\n"
        self.assertEqual(stock.count(place), 1)
        again = (
            "\nfunc again(skip, partialSkip bool, name string) (string, bool, bool) {\n"
            + place
            + "\treturn name, true, false\n}\n"
        )
        packages = {"a": {"TestPreflight": PREFLIGHT}}
        for places, changed in (
            (0, stock.replace(place, place.replace("skip &&", "skip && true &&"))),
            (1, stock + "\n// One more line.\n"),
            (2, stock + again),
        ):
            with self.subTest(places=places):
                self.assertEqual(changed.count(place), places)
                digest = hashlib.sha256(changed.encode("utf-8")).hexdigest()
                status, ran, output = run_gate(
                    "gate",
                    packages,
                    LISTED_SUBTEST,
                    files={"testdata/goroot/src/testing/match.go": changed},
                    go=OTHER_GOROOT_GO,
                    gate=gate.replace(held[0], digest),
                )
                if places == 1:
                    # The gate takes the file whose hash it holds. The go
                    # command still builds with its own file, so the overlay
                    # replaces nothing and no entry is written down.
                    self.assertEqual(status, 1, output)
                    self.assertEqual(ran, PREFLIGHT_RAN, output)
                    self.unskipped(output, "synth/a TestPreflight/rejects_missing_tool")
                    continue
                self.assertEqual(status, 1, output)
                self.assertEqual(ran, set(), output)
                self.assertRegex(
                    output,
                    r"(?m)^::error::test gate: \S+/testdata/goroot/src/testing/match\.go does "
                    r"not drop skipped tests in exactly one place$",
                )

    def test_test_that_changes_its_environment_does_not_stop_the_recording(self):
        # The test binary reads the name of the record once, when it starts.
        files = {"a/clears_test.go": raw_test_file("a", CLEARS_THE_VARIABLE)}
        output = self.check(
            {"a": {}},
            "synth/a TestClears/reg\n",
            1,
            {"synth/a.TestClears", "synth/a.TestClears/clears"},
            files=files,
        )
        self.unlisted(output, ("synth/a TestClears/reg/custody", "TestClears/reg", "TestClears"))
        self.unskipped(output)

    def test_test_binary_started_by_a_test_writes_into_the_same_record(self):
        # A test that runs its own test binary hands it the environment. If
        # it also hands it a -test.skip, what that binary skips is written
        # down too. The gate does not guess which names came from where.
        packages = {"a": {"TestP": [("reg", FAIL), ("other", PASS)]}}
        ran = {"synth/a.TestP", "synth/a.TestP/other", "synth/a.TestSpawns"}
        listing = "synth/a TestP/reg\n"
        files = {"a/spawn_test.go": RUNS_ITS_OWN_BINARY % ("^TestSpawns$", "^TestSpawns$")}
        output = self.check(packages, listing, 1, ran, files=files)
        self.unlisted(output, ("synth/a TestSpawns", None, None))
        self.unskipped(output)
        files = {"a/spawn_test.go": RUNS_ITS_OWN_BINARY % ("^TestP$", "^TestP$/^reg$")}
        output = self.check(packages, listing, 1, ran, files=files)
        self.unlisted(output)
        self.unskipped(output)
        self.assertIn(
            "::error::the observed run of synth/a wrote down a skipped test more than "
            "once: TestP/reg\n",
            output,
        )
        # Without a -test.skip of its own that binary writes nothing down.
        files = {"a/spawn_test.go": RUNS_ITS_OWN_BINARY % ("^TestP$/^other$", "")}
        output = self.check(packages, listing, 0, ran, files=files)
        self.observed(output, "synth/a")

    def test_record_that_a_test_meddled_with_is_not_taken(self):
        reg = function("reg", FAIL, 1)
        deeds = (
            # The record is removed after "reg/custody" was written down and
            # before "reg" is. The next name cannot be written, which ends
            # the test binary. A record that started again at that point
            # would hold "reg" alone.
            (
                function("reg/custody", FAIL, 1),
                REMOVES_THE_RECORD,
                reg,
                "the observed run of synth/a",
            ),
            # The record ends with text that has no line end after it.
            (
                reg,
                ENDS_THE_RECORD_INSIDE_A_NAME,
                "",
                "the record of the observed run of synth/a ends inside a name",
            ),
        )
        for before, deed, after, problem in deeds:
            with self.subTest(problem=problem):
                body = MEDDLES_WITH_THE_RECORD % {"before": before, "deed": deed, "after": after}
                output = self.check(
                    {"a": {}},
                    "synth/a TestMeddles/reg\n",
                    1,
                    {"synth/a.TestMeddles", "synth/a.TestMeddles/meddles"},
                    files={"a/meddles_test.go": raw_test_file("a", body)},
                )
                self.assertIn("::error::test gate failed: " + problem + "\n", output)


class GateHoldsEverySkipToTheList(GateCase):
    """A test that skips itself needs a line of its own in the list.

    A test that calls t.Skip takes itself out of the gate. The tests and
    subtests that skip themselves in the gate therefore have to be exactly
    the ones that the list names with "skips-itself". A skip without a line
    fails the gate, and so does a line whose test no longer skips itself.
    """

    def test_test_that_skips_itself_without_a_line_fails_the_gate(self):
        # A broken test with one t.Skip line passed the gate before. Now it
        # fails, in a package with entries, in one without, and in the root
        # package.
        cases = (
            ({"a": {"TestListed": FAIL, "TestSkips": SKIP, "TestPortable": PASS}}, "synth/a"),
            ({"a": {"TestListed": FAIL}, "b": {"TestSkips": SKIP, "TestOther": PASS}}, "synth/b"),
            ({"": {"TestSkips": SKIP}, "a": {"TestListed": FAIL}}, "synth"),
        )
        for packages, where in cases:
            with self.subTest(package=where):
                status, ran, output = run_gate("gate", packages, "synth/a TestListed\n")
                self.assertEqual(status, 1, output)
                self.assertIn(where + ".TestSkips", ran, output)
                self.skips_unlisted(output, (where + " TestSkips", "deliberate skip"))
                self.skips_ended(output)
                self.skips_shown(output, (where, "TestSkips", "deliberate skip"))
                self.assertIn(
                    "::error::test gate failed: %s: the tests that skipped themselves are "
                    "not exactly the listed ones\n" % where,
                    output,
                )
                self.assertNotIn("test gate passed", output)
                # With its line the same module passes, and the log still
                # names the test and what it wrote.
                listing = "synth/a TestListed\nskips-itself %s TestSkips\n" % where
                status, ran, output = run_gate("gate", packages, listing)
                self.assertEqual(status, 0, output)
                self.assertIn(where + ".TestSkips", ran, output)
                self.skips_shown(output, (where, "TestSkips", "deliberate skip"))
                self.assertNotIn("::error::", output)
                self.assertIn(
                    "test gate passed: %d packages, 1 of them with skipped entries "
                    "(1 entries); 1 tests skipped themselves, all of them listed\n"
                    % len(packages),
                    output,
                )

    def test_line_does_not_reach_another_package(self):
        packages = {"a": {"TestSkips": SKIP}, "b": {"TestSkips": SKIP}}
        output = self.check(
            packages, "skips-itself synth/a TestSkips\n", 1, {"synth/a.TestSkips", "synth/b.TestSkips"}
        )
        self.skips_unlisted(output, ("synth/b TestSkips", "deliberate skip"))
        self.skips_ended(output)
        output = self.check(
            packages,
            "skips-itself synth/a TestSkips\nskips-itself synth/b TestSkips\n",
            0,
            {"synth/a.TestSkips", "synth/b.TestSkips"},
        )
        self.skips_shown(
            output, ("synth/a", "TestSkips", "deliberate skip"), ("synth/b", "TestSkips", "deliberate skip")
        )
        self.assertIn("; 2 tests skipped themselves, all of them listed\n", output)

    def test_names_that_only_resemble_a_line_are_not_covered(self):
        for name in ("TestSkipsV2", "TestXTestSkips", "TestSKIPS", "TestSkip"):
            with self.subTest(name=name):
                packages = {"a": {"TestSkips": SKIP, name: SKIP}}
                output = self.check(
                    packages,
                    "skips-itself synth/a TestSkips\n",
                    1,
                    {"synth/a.TestSkips", "synth/a." + name},
                )
                self.skips_unlisted(output, ("synth/a " + name, "deliberate skip"))

    def test_subtest_that_skips_itself_needs_a_line_of_its_own(self):
        # Beside a listed subtest: the broken subtest of the red team.
        packages = {
            "a": {"TestPreflight": [("rejects missing tool", FAIL), ("accepts exact tool", SKIP)]}
        }
        ran = {"synth/a.TestPreflight", "synth/a.TestPreflight/accepts_exact_tool"}
        output = self.check(packages, LISTED_SUBTEST, 1, ran)
        self.skips_unlisted(output, ("synth/a TestPreflight/accepts_exact_tool", "deliberate skip"))
        # The first run of the package failed its check, so no observed run.
        self.assertNotIn("-overlay", output)
        listing = LISTED_SUBTEST + "skips-itself synth/a TestPreflight/accepts_exact_tool\n"
        output = self.check(packages, listing, 0, ran)
        self.observed(output, "synth/a")
        self.skips_shown(output, ("synth/a", "TestPreflight/accepts_exact_tool", "deliberate skip"))
        # A line for the test above it does not stand for the subtest.
        packages = {"a": {"TestParent": [("needs a service", SKIP), ("other", PASS)]}}
        ran = {
            "synth/a.TestParent",
            "synth/a.TestParent/needs_a_service",
            "synth/a.TestParent/other",
        }
        output = self.check(packages, "skips-itself synth/a TestParent\n", 1, ran)
        self.skips_unlisted(output, ("synth/a TestParent/needs_a_service", "deliberate skip"))
        self.skips_ended(output, ("it passes", "synth/a TestParent"))
        self.check(packages, "skips-itself synth/a TestParent/needs_a_service\n", 0, ran)

    def test_test_that_skips_itself_after_its_subtest_did(self):
        # Both report a skip, so both need a line. Two such lines may lie
        # inside each other, unlike two entries.
        files = {"a/both_test.go": raw_test_file("a", SKIPS_AROUND_A_SKIP)}
        ran = {"synth/a.TestBoth", "synth/a.TestBoth/inner"}
        outer = "skips-itself synth/a TestBoth\n"
        inner = "skips-itself synth/a TestBoth/inner\n"
        for listing in (outer + inner, inner + outer):
            with self.subTest(listing=listing):
                output = self.check({"a": {}}, listing, 0, ran, files=files)
                self.skips_shown(
                    output,
                    ("synth/a", "TestBoth", "outer skip"),
                    ("synth/a", "TestBoth/inner", "inner skip"),
                )
        output = self.check({"a": {}}, outer, 1, ran, files=files)
        self.skips_unlisted(output, ("synth/a TestBoth/inner", "inner skip"))
        output = self.check({"a": {}}, inner, 1, ran, files=files)
        self.skips_unlisted(output, ("synth/a TestBoth", "outer skip"))

    def test_line_whose_test_no_longer_skips_itself_fails_the_gate(self):
        # The reason for the skip has ended, or the line names nothing. In a
        # package with entries and in one without.
        packages = {
            "a": {"TestListed": FAIL, "TestSkips": PASS, "TestPortable": PASS},
            "b": {"TestSkips": PASS},
        }
        ran = {"synth/a.TestSkips", "synth/a.TestPortable", "synth/b.TestSkips"}
        for line, how in (
            ("synth/a TestSkips", "it passes"),
            ("synth/b TestSkips", "it passes"),
            ("synth/a TestSkips/no_such", "it did not run"),
            ("synth/b TestSkips/no_such", "it did not run"),
        ):
            with self.subTest(line=line):
                listing = "synth/a TestListed\nskips-itself %s\n" % line
                output = self.check(packages, listing, 1, ran)
                self.skips_ended(output, (how, line))
                self.skips_unlisted(output)
                self.assertIn(
                    "::error::test gate failed: %s: the tests that skipped themselves are "
                    "not exactly the listed ones\n" % line.split(" ")[0],
                    output,
                )
        # A listed test that fails is a failing test like any other.
        packages["b"]["TestSkips"] = FAIL
        output = self.check(packages, "synth/a TestListed\nskips-itself synth/b TestSkips\n", 1, ran)
        self.assertIn("--- FAIL: TestSkips", output)

    def test_skip_inside_an_entry_needs_no_line(self):
        # What lies inside an entry does not run in the gate.
        packages = {"a": {"TestListed": [("skips", SKIP), ("fails", FAIL)], "TestPortable": PASS}}
        output = self.check(packages, "synth/a TestListed\n", 0, {"synth/a.TestPortable"})
        self.skips_shown(output)
        self.assertIn("; 0 tests skipped themselves, all of them listed\n", output)

    def test_log_says_what_a_test_wrote_when_it_skipped_itself(self):
        files = {"a/three_test.go": raw_test_file("a", SKIPS_IN_THREE_WAYS)}
        listing = "".join(
            "skips-itself synth/a %s\n" % name for name in ("TestSilent", "TestOneLine", "TestLong")
        )
        ran = {"synth/a.TestSilent", "synth/a.TestOneLine", "synth/a.TestLong"}
        output = self.check({"a": {}}, listing, 0, ran, files=files)
        shown = dict(re.findall(r"(?m)^skips itself: synth/a (\S+): (.*)$", output))
        self.assertEqual(sorted(shown), ["TestLong", "TestOneLine", "TestSilent"], output)
        self.assertEqual(shown["TestSilent"], "it wrote nothing", output)
        self.assertRegex(shown["TestOneLine"], r"^three_test\.go:\d+: requires a service$")
        # The first line, cut to 240 characters, and how many lines follow.
        self.assertRegex(shown["TestLong"], r"^three_test\.go:\d+: x+ \[and 2 more lines\]$")
        self.assertEqual(len(shown["TestLong"]), 240 + len(" [and 2 more lines]"), output)
        # The same words stand in the error for a skip without a line.
        output = self.check({"a": {}}, "", 1, ran, files=files)
        self.skips_unlisted(
            output,
            ("synth/a TestSilent", "it wrote nothing"),
            ("synth/a TestOneLine", "requires a service"),
            ("synth/a TestLong", shown["TestLong"].split(": ", 1)[1]),
        )

    def test_observed_run_holds_the_skips_too(self):
        # TestLater passes in the first run of the package and skips itself
        # in the observed run. A run in which a test skipped itself without
        # a line is not taken as a record of what the gate skipped.
        output = self.check(
            {"a": {"TestPreflight": PREFLIGHT}},
            LISTED_SUBTEST,
            1,
            PREFLIGHT_RAN | {"synth/a.TestLater"},
            files={"a/later_test.go": SKIPS_FROM_THE_SECOND_RUN},
        )
        self.observed(output, "synth/a")
        self.skips_unlisted(output, ("synth/a TestLater", "this is not the first run"))
        self.assertIn(
            "::error::test gate failed: observed run: synth/a: the tests that skipped "
            "themselves are not exactly the listed ones\n",
            output,
        )
        # With a line, the first run of the package is the one that fails.
        output = self.check(
            {"a": {"TestPreflight": PREFLIGHT}},
            LISTED_SUBTEST + "skips-itself synth/a TestLater\n",
            1,
            PREFLIGHT_RAN | {"synth/a.TestLater"},
            files={"a/later_test.go": SKIPS_FROM_THE_SECOND_RUN},
        )
        self.assertNotIn("-overlay", output)
        self.skips_ended(output, ("it passes", "synth/a TestLater"))

    def test_step_for_the_listed_failures_runs_nothing_for_these_lines(self):
        # The mode still-failing checks the lines against the
        # module like the gate and judges the entries alone.
        packages = {"a": {"TestListed": FAIL, "TestSkips": SKIP}, "b": {"TestSkips": SKIP}}
        listing = "synth/a TestListed\nskips-itself synth/a TestSkips\nskips-itself synth/b TestSkips\n"
        status, ran, output = run_gate("still-failing", packages, listing)
        self.assertEqual(status, 0, output)
        self.assertEqual(ran, {"synth/a.TestListed"}, output)
        self.assertEqual(ran.whole, {"synth/a.TestListed", "synth/a.TestSkips"}, output)
        self.assertIn("all 1 listed tests still fail on this host", output)


class GateChecksWhatReallyRan(GateCase):
    def test_package_without_entries_that_runs_none_of_its_tests_fails_the_gate(self):
        # go test reports that such a package passed. The gate asks which of
        # the tests that go test lists reported a verdict, in every package.
        packages = {"a": {"TestListed": FAIL, "TestPortable": PASS}, "b": {"TestOther": PASS}}
        output = self.check(
            packages,
            "synth/a TestListed\n",
            1,
            {"synth/a.TestPortable"},
            files={"b/main_test.go": RUNS_NOTHING_B},
        )
        self.assertIn("synth/b: tests that are not listed did not run: TestOther", output)
        self.assertNotIn("synth/a: ", output.split("::error::test gate failed: ")[1])
        # The same with a list that has no entries.
        output = self.check(
            {"b": {"TestOther": PASS}},
            "# nothing is listed\n",
            1,
            set(),
            files={"b/main_test.go": RUNS_NOTHING_B},
        )
        self.assertIn("synth/b: tests that are not listed did not run: TestOther", output)

    def test_package_that_runs_only_some_of_its_tests_fails_the_gate(self):
        packages = {"a": {"TestListed": FAIL}, "b": {"TestPortable": PASS, "TestOther": PASS}}
        output = self.check(
            packages,
            "synth/a TestListed\n",
            1,
            {"synth/b.TestPortable"},
            files={"b/main_test.go": RUNS_ONLY_ONE % "b"},
        )
        self.assertIn(
            "::error::test gate failed: synth/b: tests that are not listed did not run: "
            "TestOther\n",
            output,
        )

    def test_test_binary_that_never_runs_the_tests_fails_the_gate(self):
        # With a TestMain that does not call m.Run, go test lists no test
        # for the package, runs none and reports that the package passed.
        # No name shows what is missing. The testing package writes its
        # PASS line only when it has run the tests, and that line is not
        # there.
        packages = {"a": {"TestListed": FAIL, "TestPortable": PASS}, "b": {"TestOther": PASS}}
        output = self.check(
            packages,
            "synth/a TestListed\n",
            1,
            {"synth/a.TestPortable"},
            files={"b/main_test.go": NEVER_CALLS_RUN % "b"},
        )
        self.assertIn(
            "::error::test gate failed: synth/b: the test binary ended without the PASS "
            "line that the testing package writes when it has run the tests. ",
            output,
        )
        # In a package with entries the list is refused: go test lists none
        # of the tests that its lines name.
        self.refused(
            "synth/a TestListed\n",
            "listed test is not defined in package synth/a: TestListed",
            files={"a/main_test.go": NEVER_CALLS_RUN % "a"},
        )
        # Only the line "PASS" of the testing package counts, not a line
        # that starts with that word.
        output = self.check(
            packages,
            "synth/a TestListed\n",
            1,
            {"synth/a.TestPortable"},
            files={"b/main_test.go": NEVER_CALLS_RUN_AND_WRITES_A_LINE % "b"},
        )
        self.assertIn("PASS is the first word of this line\n", output)
        self.assertIn(
            "::error::test gate failed: synth/b: the test binary ended without the PASS line",
            output,
        )

    def test_test_binary_that_hides_its_failing_tests_fails_the_gate(self):
        # The TestMain of the package ends the test binary with status 0
        # although a test failed. go test then reports that the package
        # passed, and the failing test has its verdict like every other. The
        # testing package closed the run with FAIL, not with PASS, and that
        # is what the gate goes by. Once in a package without entries, once
        # in one with.
        for directory, ran in (
            ("b", {"synth/a.TestPortable", "synth/b.TestOther", "synth/b.TestFails"}),
            ("a", {"synth/a.TestPortable", "synth/a.TestFails", "synth/b.TestOther"}),
        ):
            with self.subTest(package=directory):
                packages = {
                    "a": {"TestListed": FAIL, "TestPortable": PASS},
                    "b": {"TestOther": PASS},
                }
                packages[directory]["TestFails"] = FAIL
                status, got, output = run_gate(
                    "gate",
                    packages,
                    "synth/a TestListed\n",
                    files={directory + "/main_test.go": HIDES_ITS_FAILURES % directory},
                )
                self.assertEqual(status, 1, output)
                self.assertEqual(got, ran, output)
                self.assertIn("ok  \tsynth/" + directory, output)
                self.assertIn(
                    "::error::test gate failed: synth/%s: the test binary ended without the "
                    "PASS line" % directory,
                    output,
                )

    def test_package_whose_test_files_hold_no_test_passes(self):
        # Such a package has nothing to run, and the testing package still
        # writes its PASS line. A package without test files passes too.
        files = {"b/helper_test.go": "package b\n"}
        packages = {"a": {"TestListed": FAIL, "TestPortable": PASS}, "b": {}, "c": {}}
        output = self.check(packages, "synth/a TestListed\n", 0, {"synth/a.TestPortable"}, files=files)
        self.assertIn("test gate passed: 3 packages", output)

    def test_listed_package_that_runs_none_of_its_tests_fails_the_gate(self):
        packages = {"a": {"TestListed": FAIL, "TestPortable": PASS}, "b": {"TestOther": PASS}}
        output = self.check(
            packages,
            "synth/a TestListed\n",
            1,
            {"synth/b.TestOther"},
            files={"a/main_test.go": RUNS_NOTHING},
        )
        self.assertIn("synth/a: tests that are not listed did not run: TestPortable\n", output)

    def test_parent_of_a_listed_subtest_is_a_test_that_has_to_run(self):
        # A subtest entry exempts only that subtest. Its top-level test is
        # reported with the other tests that did not run, and only there.
        packages = {"a": {"TestPreflight": PREFLIGHT, "TestPortable": PASS}}
        output = self.check(
            packages, LISTED_SUBTEST, 1, set(), files={"a/main_test.go": RUNS_NOTHING}
        )
        self.assertIn(
            "synth/a: tests that are not listed did not run: TestPortable, TestPreflight\n",
            output,
        )
        self.assertNotIn("nothing shows", output)


class GateRefusesAListItCannotTakeLiterally(GateCase):
    def test_entries_that_are_not_one_plain_package_and_test_path(self):
        lines = (
            "synth/a Test.*",
            "synth/a TestList.*",
            "synth/a TestFoo|TestListed",
            "synth/a ^TestListed$",
            "synth/a (TestListed)",
            "synth/a TestListe[d]",
            "synth/a Listed",
            "synth/a testListed",
            "synth/a Test",
            "synth/a Test/sub",
            "synth/a TestListed ",
            " synth/a TestListed",
            "synth/a  TestListed",
            "synth/a\tTestListed",
            "synth/a TestListed TestPortable",
            "synth/a TestListed # reason",
            "synth/a",
            "TestListed",
            "./a TestListed",
            "synth/a TestListed\r",
            " # indented comment",
            " ",
            "synth/a TestListed\u00a0",
            "synth/a TestListed/",
            "synth/a TestListed//sub",
            "synth/a TestListed/sub/",
            "synth/a /sub",
            "synth/a TestListed/sub.*",
            "synth/a TestListed/^sub$",
            "synth/a TestListed/su|b",
            "synth/a TestListed/(sub)",
            "synth/a TestListed/s[u]b",
            "synth/a TestListed/sub name",
            "synth/a TestListed/sub#01",
            "synth/a TestListed/sub\\d",
            "synth/a TestListed/s\u00fcb",
        )
        for line in lines:
            with self.subTest(line=line):
                self.refused("# header\n" + line + "\n", NOT_AN_ENTRY, before_any_go_command=True)
        # No character with a meaning in a go test pattern, and no other
        # character outside the plain sets, is taken in any of the three
        # places of an entry.
        plain = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
        for character in map(chr, range(0x20, 0x7F)):
            for where, allowed, line in (
                ("package", plain + "./-", "syn%sth/a TestListed"),
                ("test", plain + "/", "synth/a TestList%sed"),
                ("subtest", plain + "/-", "synth/a TestListed/su%sb"),
            ):
                if character in allowed:
                    continue
                with self.subTest(where=where, character=character):
                    self.refused(
                        line % character + "\n", NOT_AN_ENTRY, before_any_go_command=True
                    )
        with self.subTest(line="invalid UTF-8"):
            self.refused(
                b"synth/a TestListed\n# \xff\n", "is not valid UTF-8", before_any_go_command=True
            )

    def test_package_patterns_and_unknown_packages(self):
        # The last three are the start of a package's import path, not a package.
        packages = ("synth/...", "synth/zzz", "synth/a/..", "other/a", "a", "synth", "synth/", "syn")
        for package in packages:
            with self.subTest(package=package):
                self.refused(
                    package + " TestListed\n",
                    "listed package is not a package of this module: " + package,
                )

    def test_entry_whose_test_is_not_defined_in_that_package(self):
        for line in (
            "synth/a TestMissing",
            "synth/b TestPortable",
            "synth/c TestListed",
            "synth/a TestMissing/sub",
        ):
            with self.subTest(line=line):
                package, path = line.split(" ")
                reason = "listed test is not defined in package %s: %s" % (
                    package,
                    path.split("/")[0],
                )
                self.refused(line + "\n", reason)
                # The entries of every listed package are checked, not only
                # those of the first.
                if package != "synth/b":
                    self.refused("synth/b TestOther\n" + line + "\n", reason)

    def test_name_defined_in_the_internal_and_the_external_test_package(self):
        # One directory can hold a test of the same name twice: in package a
        # and in package a_test. One entry would skip both, so the gate would
        # pass with the second one failing.
        both = {
            "a/code.go": "package a\n",
            "a/internal_test.go": test_file("a", "a", {"TestListed": FAIL}),
            "a/external_test.go": test_file("a_test", "a", {"TestListed": FAIL}),
        }
        for line in ("synth/a TestListed", "synth/a TestListed/sub"):
            with self.subTest(line=line):
                reason = "listed test TestListed is defined 2 times in package synth/a"
                self.refused(line + "\n", reason, packages={}, files=both)
                self.refused(
                    "synth/b TestOther\n" + line + "\n",
                    reason,
                    packages={"b": {"TestOther": FAIL}},
                    files=both,
                )
        # Unlisted, both definitions run and both fail.
        status, ran, output = run_gate("gate", {}, "", files=both)
        self.assertEqual(status, 1, output)
        self.assertEqual(ran, {"synth/a.TestListed"}, output)
        self.assertEqual(output.count("--- FAIL: TestListed"), 2, output)

    def test_repeated_entry(self):
        for line in ("synth/a TestListed", "synth/a TestListed/sub"):
            with self.subTest(line=line):
                self.refused(
                    line + "\n" + line + "\n",
                    "line 2 repeats an entry",
                    before_any_go_command=True,
                )

    def test_entry_inside_another_entry(self):
        # go test stops at the first part of a pattern that matches even
        # partly. With the subtest named first, the whole test would run
        # with all of its subtests skipped.
        for listing in (
            "synth/a TestListed\nsynth/a TestListed/sub\n",
            "synth/a TestListed/sub\nsynth/a TestListed\n",
            "synth/a TestListed/sub/deeper\nsynth/a TestPortable\nsynth/a TestListed/sub\n",
        ):
            with self.subTest(listing=listing):
                self.refused(
                    listing, "an entry must not overlap another entry", before_any_go_command=True
                )

    def test_lines_for_tests_that_skip_themselves_are_taken_as_literally(self):
        lines = (
            "skips-itself",
            "skips-itself ",
            "skips-itself synth/a",
            "skips-itself  synth/a TestListed",
            "skips-itself\tsynth/a TestListed",
            " skips-itself synth/a TestListed",
            "Skips-itself synth/a TestListed",
            "skips-itself: synth/a TestListed",
            "skips_itself synth/a TestListed",
            "skips synth/a TestListed",
            "skip synth/a TestListed",
            "skips-itself synth/a TestListed ",
            "skips-itself synth/a TestListed # reason",
            "skips-itself synth/a TestListed requires docker",
            "skips-itself synth/a Test.*",
            "skips-itself synth/a ^TestListed$",
            "skips-itself synth/a TestListed/su|b",
            "skips-itself synth/a TestListed/sub#01",
            "skips-itself synth/a testListed",
            "skips-itself skips-itself synth/a TestListed",
            "synth/a skips-itself TestListed",
            "synth/a TestListed skips-itself",
            "fails synth/a TestListed",
        )
        for line in lines:
            with self.subTest(line=line):
                self.refused("# header\n" + line + "\n", NOT_AN_ENTRY, before_any_go_command=True)
        with self.subTest(line="repeated"):
            for line in ("skips-itself synth/a TestPortable", "skips-itself synth/a TestPortable/sub"):
                self.refused(
                    line + "\n" + line + "\n", "line 2 repeats a line", before_any_go_command=True
                )
        # One test cannot be listed as failing and as skipping itself, and
        # what lies inside an entry does not run in the gate.
        for first, second in (
            ("synth/a TestListed", "skips-itself synth/a TestListed"),
            ("synth/a TestListed", "skips-itself synth/a TestListed/sub"),
            ("synth/a TestListed/sub", "skips-itself synth/a TestListed"),
            ("synth/a TestListed/sub", "skips-itself synth/a TestListed/sub"),
            ("synth/a TestListed/sub", "skips-itself synth/a TestListed/sub/deeper"),
            ("synth/a TestListed/sub/deeper", "skips-itself synth/a TestListed/sub"),
        ):
            for listing in (first + "\n" + second + "\n", second + "\n" + first + "\n"):
                with self.subTest(listing=listing):
                    self.refused(
                        "skips-itself synth/b TestOther\n" + listing,
                        "line 3: ",
                        before_any_go_command=True,
                    )
                    self.refused(listing, OVERLAPS_AN_ENTRY, before_any_go_command=True)
        # Checked against the module like an entry.
        self.refused(
            "skips-itself synth/zzz TestListed\n",
            "listed package is not a package of this module: synth/zzz",
        )
        for line in ("synth/a TestMissing", "synth/c TestListed", "synth/a TestMissing/sub"):
            with self.subTest(line=line):
                package, path = line.split(" ")
                reason = "listed test is not defined in package %s: %s" % (
                    package,
                    path.split("/")[0],
                )
                self.refused("skips-itself " + line + "\n", reason)
                self.refused("synth/a TestListed\nskips-itself " + line + "\n", reason)
        both = {
            "a/code.go": "package a\n",
            "a/internal_test.go": test_file("a", "a", {"TestSkips": SKIP}),
            "a/external_test.go": test_file("a_test", "a", {"TestSkips": PASS}),
        }
        self.refused(
            "skips-itself synth/a TestSkips\n",
            "listed test TestSkips is defined 2 times in package synth/a",
            packages={},
            files=both,
        )

    def test_lines_of_both_kinds_that_only_look_alike_are_accepted(self):
        # The same name in another package, and names that only start alike.
        packages = {
            "a": {"TestListed": FAIL, "TestListedToo": SKIP},
            "b": {"TestListed": SKIP},
        }
        listing = (
            "synth/a TestListed\n"
            "skips-itself synth/a TestListedToo\n"
            "skips-itself synth/b TestListed\n"
        )
        for listing in (listing, "".join(reversed(listing.splitlines(True)))):
            with self.subTest(listing=listing):
                self.check(packages, listing, 0, {"synth/a.TestListedToo", "synth/b.TestListed"})

    def test_entries_that_only_look_nested_are_accepted(self):
        packages = {
            "a": {"TestListed": [("sub", FAIL), ("subway", FAIL)], "TestListedToo": FAIL},
            "b": {"TestListed": FAIL},
        }
        listing = (
            "synth/a TestListed/sub\n"
            "synth/a TestListed/subway\n"
            "synth/a TestListedToo\n"
            "synth/b TestListed\n"
        )
        self.check(packages, listing, 0, {"synth/a.TestListed"})

    def test_bad_command_lines(self):
        for arguments in (
            [],
            ["gate"],
            ["check", "list.txt"],
            ["environment-only", "list.txt"],
            ["gate", "list.txt", "extra"],
            ["gate", "{list}", "extra"],
            ["still-failing", "{list}", "{list}"],
            ["gate", "{list}", "./b", "./c"],
            ["still-failing", "{list}", "./...", "extra"],
            ["shard", "{list}"],
            ["shard", "{list}", "./...", "shards.txt", "rest"],
            ["shard", "{list}", "./...", "shards.txt", "rest", "records", "extra"],
            ["combine", "{list}", "./...", "shards.txt"],
            ["combine", "{list}", "./...", "shards.txt", "records", "extra"],
            ["check-list"],
            ["check-list", "{list}"],
            ["check-list", "{list}", "./...", "extra"],
        ):
            with self.subTest(arguments=arguments):
                status, ran, output = run_gate("gate", BASE, "", arguments=arguments)
                self.assertEqual(status, 2, output)
                self.assertEqual(ran, set(), output)
                self.assertIn("::error::test gate list: usage: ", output)

    def test_missing_list_file(self):
        for mode in ("gate", "still-failing"):
            with self.subTest(mode=mode):
                status, ran, output = run_gate(
                    mode, BASE, "", arguments=[mode, "no-such-list.txt"]
                )
                self.assertEqual(status, 2, output)
                self.assertEqual(ran, set(), output)


# A module whose packages lie at two depths, for the checks of PACKAGES. The
# packages a and d hold a test that fails, so a run that reaches either of
# them without a line for it fails.
NESTED = {
    "a": {"TestListed": FAIL, "TestPortable": PASS},
    "b": {"TestB": PASS},
    "b/c": {"TestC": PASS, "TestSkips": SKIP},
    "d": {"TestD": FAIL, "TestDPortable": PASS},
}


class GateCoversOnlyTheNamedPackages(unittest.TestCase):
    """PACKAGES limits both modes to the packages that it names."""

    def test_the_gate_runs_exactly_the_packages_that_the_pattern_names(self):
        status, ran, output = run_gate(
            "gate",
            NESTED,
            "skips-itself synth/b/c TestSkips\n",
            arguments=["gate", "{list}", "./b/..."],
        )
        self.assertEqual(status, 0, output)
        self.assertEqual(ran, {"synth/b.TestB", "synth/b/c.TestC", "synth/b/c.TestSkips"}, output)
        self.assertIn("+ go list ./b/...\n", output)
        self.assertNotIn("+ go list ./...\n", output)
        self.assertIn("test gate passed: 2 packages, 0 of them with skipped entries", output)

    def test_a_pattern_without_the_dots_names_one_package(self):
        status, ran, output = run_gate("gate", NESTED, "", arguments=["gate", "{list}", "./b"])
        self.assertEqual(status, 0, output)
        self.assertEqual(ran, {"synth/b.TestB"}, output)
        self.assertIn("test gate passed: 1 packages", output)

    def test_without_the_pattern_and_with_the_whole_module_every_package_runs(self):
        listing = "synth/a TestListed\nsynth/d TestD\nskips-itself synth/b/c TestSkips\n"
        everything = {
            "synth/a.TestPortable",
            "synth/b.TestB",
            "synth/b/c.TestC",
            "synth/b/c.TestSkips",
            "synth/d.TestDPortable",
        }
        for arguments in (["gate", "{list}"], ["gate", "{list}", "./..."]):
            with self.subTest(arguments=arguments):
                status, ran, output = run_gate("gate", NESTED, listing, arguments=arguments)
                self.assertEqual(status, 0, output)
                self.assertEqual(ran, everything, output)
                self.assertIn("+ go list ./...\n", output)
                self.assertIn("test gate passed: 4 packages", output)
        # The packages outside a pattern are the ones that would fail.
        status, ran, output = run_gate("gate", NESTED, "", arguments=["gate", "{list}"])
        self.assertEqual(status, 1, output)

    def test_listed_tests_still_fail_judges_the_entries_inside_the_pattern(self):
        status, ran, output = run_gate(
            "still-failing", NESTED, "synth/d TestD\n", arguments=["still-failing", "{list}", "./d"]
        )
        self.assertEqual(status, 0, output)
        self.assertEqual(ran, {"synth/d.TestD"}, output)
        self.assertEqual(ran.whole, {"synth/d.TestD", "synth/d.TestDPortable"}, output)
        self.assertIn("+ go list ./d\n", output)
        self.assertIn("all 1 listed tests still fail on this host", output)

    def test_a_line_for_a_package_outside_the_pattern_is_refused(self):
        for mode in ("gate", "still-failing"):
            for listing in ("synth/a TestListed\n", "skips-itself synth/b/c TestSkips\n"):
                with self.subTest(mode=mode, listing=listing):
                    status, ran, output = run_gate(
                        mode, NESTED, listing, arguments=[mode, "{list}", "./d"]
                    )
                    self.assertEqual(status, 2, output)
                    self.assertEqual(ran, set(), output)
                    self.assertRegex(
                        output,
                        r"(?m)^::error::test gate list: listed package is not a package that "
                        r"\./d names: synth/(a|b/c)$",
                    )

    def test_a_pattern_that_names_no_package_fails_with_no_test_run(self):
        for mode in ("gate", "still-failing"):
            for pattern, reason in (
                # A directory that holds no Go package.
                ("./notes/...", "go list ./notes/... named no package"),
                # A directory that does not exist.
                ("./none/...", "go list ./none/... failed"),
                ("./none", "go list ./none failed"),
            ):
                with self.subTest(mode=mode, pattern=pattern):
                    status, ran, output = run_gate(
                        mode,
                        NESTED,
                        "",
                        files={"notes/notes.txt": "no Go here\n"},
                        arguments=[mode, "{list}", pattern],
                    )
                    self.assertEqual(status, 1, output)
                    self.assertEqual(ran, set(), output)
                    self.assertIn("::error::test gate: " + reason, output)
                    self.assertNotIn("+ go test", output)

    def test_a_pattern_that_is_not_a_relative_one_is_refused_before_any_go_command(self):
        for pattern in (
            "",
            "...",
            "./",
            "all",
            "std",
            "synth/b",
            "b/...",
            "/b/...",
            "../b",
            "./../b",
            "./b/../d",
            "./.b",
            "./-b",
            "-run=x",
            "./b c",
            "./b//c",
            "./b/",
            "./b/c...",
            "./b/....",
            "./b\n",
        ):
            for mode, after in (
                ("gate", []),
                ("still-failing", []),
                ("shard", ["shards.txt", "rest", "records"]),
                ("combine", ["shards.txt", "records"]),
                ("check-list", []),
            ):
                with self.subTest(mode=mode, pattern=pattern):
                    status, ran, output = run_gate(
                        mode, NESTED, "", arguments=[mode, "{list}", pattern] + after
                    )
                    self.assertEqual(status, 2, output)
                    self.assertEqual(ran, set(), output)
                    self.assertIn("::error::test gate list: usage: ", output)
                    self.assertNotIn("+ go ", output)


# Test files that the go command builds only for one operating system, and an
# external test package, for the checks of the mode check-list. The package
# "only_linux" has no file for any other system.
FOR_ONE_SYSTEM = {
    "b/mac_darwin_test.go": "package b\n\nimport \"testing\"\n\nfunc TestOnMac(t *testing.T) {}\n",
    "b/tagged_test.go": "//go:build linux\n\npackage b\n\nimport \"testing\"\n\n"
                        "func TestOnLinux(t *testing.T) {}\n",
    "b/outside_test.go": "package b_test\n\nimport \"testing\"\n\nfunc TestOutside(t *testing.T) {}\n",
    "b/only_linux/code_linux.go": "package only_linux\n",
    "b/only_linux/code_test.go": "//go:build linux\n\npackage only_linux\n\nimport \"testing\"\n\n"
                                 "func TestPort(t *testing.T) {}\n",
}


class ListIsCheckedForAnotherHost(unittest.TestCase):
    """The mode check-list checks a list for the system that GOOS and GOARCH
    name, and builds and runs no test."""

    def checked(self, listing, status, system="darwin", pattern="./b/...", packages=NESTED,
                files=FOR_ONE_SYSTEM, go=None):
        """Run the mode, require its exit status and that no test was built or
        run, and return its output."""
        got, ran, output = run_gate(
            "check-list", packages, listing, files=files, arguments=["check-list", "{list}", pattern],
            go=go, variables={"GOOS": system, "GOARCH": "arm64"},
        )
        self.assertEqual(got, status, output)
        self.assertEqual(ran | ran.whole, set(), output)
        self.assertNotIn("+ go test", output)
        self.assertEqual("test gate list passed: " in output, status == 0, output)
        return output

    def refused(self, listing, reason, **options):
        """The list is refused for that reason, in a line that names the list."""
        output = self.checked(listing, 2, **options)
        self.assertRegex(
            output, r"(?m)^::error::test gate list: \S+/list\.txt: " + re.escape(reason) + "$")

    def test_lines_that_name_a_test_of_a_named_package_pass(self):
        output = self.checked(
            "synth/b TestB\nskips-itself synth/b/c TestSkips\nsynth/b/c TestC/some_subtest\n"
            "synth/b TestOutside\n", 0)
        self.assertRegex(
            output, r"(?m)^test gate list passed: every line of \S+/list\.txt names a test of a "
                    r"package that \./b/\.\.\. names \(3 entries and 1 tests that skip themselves\)$")
        self.checked("skips-itself synth/b TestOutside\nsynth/d TestD\n", 0, pattern="./...")
        self.checked("", 0)

    def test_a_line_for_a_package_outside_the_pattern_is_refused(self):
        for listing in ("synth/a TestListed\n", "skips-itself synth/a TestListed\n"):
            with self.subTest(listing=listing):
                self.refused(listing, "listed package is not a package that ./b/... names: synth/a")
        for listing in ("synth/none TestB\n", "skips-itself synth/none TestB\n"):
            with self.subTest(listing=listing):
                self.refused(listing, "listed package is not a package of this module: synth/none",
                             pattern="./...")

    def test_a_line_whose_test_the_package_does_not_have_is_refused(self):
        files = dict(FOR_ONE_SYSTEM)
        files["b/more_test.go"] = (
            "package b\n\nimport \"testing\"\n\ntype suite struct{}\n\n"
            "func (suite) TestMethod(t *testing.T) {}\n\n"
            "// func TestInAComment(t *testing.T) {}\n\n"
            "func helperTestInside(t *testing.T) {}\n\n"
            "func TestMain(m *testing.M) { m.Run() }\n\n"
            "func Testdata() string { return \"\" }\n\n"
            "func TestWithoutAName(*testing.T) {}\n\n"
            "func TestWithAnotherName(test *testing.T) {}\n")
        for name in (
            "TestGone", "TestGone/some_subtest",
            # The test of another package, and names that only resemble one.
            "TestC", "TestBB", "TestOutsid", "Test_B", "Testb",
            "TestMethod", "TestInAComment", "TestInside",
            # Functions that go test does not list as tests.
            "TestMain", "Testdata",
        ):
            for kind in ("", "skips-itself "):
                with self.subTest(name=name, kind=kind):
                    self.refused("%ssynth/b %s\n" % (kind, name),
                                 "listed test is not defined in package synth/b: " + name.split("/")[0],
                                 files=files)
        self.checked("synth/b TestWithoutAName\nsynth/b TestWithAnotherName\n", 0, files=files)
        # Every line is checked, not only the first of a package.
        self.refused("synth/b TestB\nsynth/b TestGone\n",
                     "listed test is not defined in package synth/b: TestGone")

    def test_the_files_and_packages_are_those_of_the_named_system(self):
        self.checked("synth/b TestOnMac\n", 0)
        self.refused("synth/b TestOnMac\n", "listed test is not defined in package synth/b: TestOnMac",
                     system="linux")
        self.checked("synth/b TestOnLinux\nsynth/b/only_linux TestPort\n", 0, system="linux")
        self.refused("synth/b TestOnLinux\n",
                     "listed test is not defined in package synth/b: TestOnLinux")
        self.refused("synth/b/only_linux TestPort\n",
                     "listed package is not a package that ./b/... names: synth/b/only_linux")

    def test_a_package_that_does_not_compile_is_checked(self):
        # No test binary is built, so what the vet for macOS reports about a
        # package does not hide what is wrong with the list.
        files = dict(FOR_ONE_SYSTEM)
        files["b/broken_test.go"] = "package b\n\nvar broken int = \"text\"\n"
        self.checked("synth/b TestB\n", 0, files=files)
        self.refused("synth/b TestGone\n", "listed test is not defined in package synth/b: TestGone",
                     files=files)

    def test_a_line_that_is_not_of_a_kind_is_refused_before_any_go_command(self):
        for listing in ("synth/b\n", "synth/b TestB \n", "skips-itself  synth/b TestB\n",
                        "synth/b TestB\nsynth/b TestB\n"):
            with self.subTest(listing=listing):
                output = self.checked(listing, 2)
                self.assertIn("::error::test gate list: ", output)
                self.assertNotIn("+ go ", output)

    def test_a_go_command_that_fails_fails_the_check(self):
        output = self.checked("synth/b TestB\n", 1, go=FAILING_LIST_GO)
        self.assertIn("::error::test gate: go list ./b/... failed", output)
        output = self.checked("synth/b TestB\n", 1, go=FAILING_FILES_LIST_GO)
        self.assertIn("::error::test gate: go list of the test files of synth/b failed", output)
        output = self.checked("", 1, pattern="./notes/...", files={"notes/notes.txt": "no Go here\n"})
        self.assertIn("::error::test gate: go list ./notes/... named no package", output)


class ListedTestsMustStillFail(GateCase):
    mode = "still-failing"

    def test_passes_when_every_listed_test_fails(self):
        packages = {
            "a": {"TestListed": FAIL, "TestPortable": PASS, "TestPreflight": PREFLIGHT},
            "b": {"TestListed": FAIL, "TestOther": FAIL},
        }
        listing = "synth/a TestListed\n" + LISTED_SUBTEST + "synth/b TestListed\n"
        output = self.check(
            packages,
            listing,
            0,
            {
                "synth/a.TestListed",
                "synth/a.TestPreflight",
                "synth/a.TestPreflight/rejects_missing_tool",
                "synth/b.TestListed",
            },
            whole={
                "synth/a.TestListed",
                "synth/a.TestPortable",
                "synth/a.TestPreflight",
                "synth/a.TestPreflight/rejects_wrong_tool",
                "synth/a.TestPreflight/rejects_missing_tool",
                "synth/a.TestPreflight/accepts_exact_tool",
                "synth/b.TestListed",
                "synth/b.TestOther",
            },
        )
        self.stale(output)
        self.together(output)
        self.wide(output)
        self.assertIn("still fails: synth/a TestListed\n", output)
        self.assertIn("still fails: synth/a TestPreflight/rejects_missing_tool\n", output)
        self.assertIn("still fails: synth/b TestListed\n", output)
        self.assertIn(
            "all 3 listed tests still fail on this host, each in a run of its own and in "
            "the run of its package\n",
            output,
        )
        self.assertNotIn("::error::", output)
        # One run of each listed package as a whole, with nothing skipped.
        self.package_runs(output, "synth/a", "synth/b")
        self.assertIn(
            "::group::Run of synth/a with nothing skipped, for its 2 listed tests\n", output
        )
        # One go test for each entry, also for two entries of one package.
        self.assertEqual(
            re.findall(r"(?m)^\+ go test -json -timeout=100m -count=1 -run (\S+) (\S+)$", output),
            [
                ("'^TestListed$'", "synth/a"),
                ("'^TestPreflight$/^rejects_missing_tool$'", "synth/a"),
                ("'^TestListed$'", "synth/b"),
            ],
            output,
        )

    def test_listed_test_is_judged_without_the_other_listed_tests(self):
        # TestStale fails only after TestHostBound in the same process. In
        # the gate, where TestHostBound is skipped, it would pass. So its
        # line is stale, and only a run without TestHostBound shows that.
        files = {"a/shared_test.go": raw_test_file("a", SHARED_STATE)}
        for listing in (
            "synth/a TestHostBound\nsynth/a TestStale\n",
            "synth/a TestStale\nsynth/a TestHostBound\n",
        ):
            with self.subTest(listing=listing):
                output = self.check(
                    {"a": {}},
                    listing,
                    1,
                    {"synth/a.TestHostBound", "synth/a.TestStale"},
                    files=files,
                )
                self.stale(output, ("it passes", "synth/a TestStale"))
                # In the run of the package both fail.
                self.together(output)
                self.assertIn("still fails: synth/a TestHostBound\n", output)
        # Unlisted, TestStale passes the gate, as the stale line says.
        status, ran, output = run_gate(
            "gate", {"a": {}}, "synth/a TestHostBound\n", files=files
        )
        self.assertEqual(status, 0, output)
        self.assertEqual(ran, {"synth/a.TestStale"}, output)

    def test_whole_listed_test_reports_how_its_subtests_ended(self):
        # An entry for a whole test stands for all of its subtests. The log
        # shows how many of them the entry keeps out of the gate although
        # they pass.
        subtests = [
            ("hostbound", FAIL),
            ("portable one", PASS),
            ("deep/name", PASS),
            ("group", [("inner", SKIP)]),
        ]
        output = self.check(
            {"a": {"TestWhole": subtests, "TestListed": FAIL}},
            "synth/a TestWhole\nsynth/a TestListed\n",
            0,
            {
                "synth/a.TestWhole",
                "synth/a.TestWhole/hostbound",
                "synth/a.TestWhole/portable_one",
                "synth/a.TestWhole/deep/name",
                "synth/a.TestWhole/group",
                "synth/a.TestWhole/group/inner",
                "synth/a.TestListed",
            },
        )
        self.assertIn(
            "still fails: synth/a TestWhole (its subtests: 3 pass, 1 fail, 1 skip)\n", output
        )
        self.assertIn("still fails: synth/a TestListed\n", output)
        self.wide(output)
        # A subtest that panics reports its failure, and so does the listed
        # test above it. A parallel subtest that still waited to go on then
        # has no verdict.
        output = self.check(
            {"a": {}},
            "synth/a TestWhole\n",
            0,
            {"synth/a.TestWhole", "synth/a.TestWhole/first", "synth/a.TestWhole/stops"},
            files={"a/whole_test.go": raw_test_file("a", PANICS_WHILE_A_SUBTEST_WAITS)},
        )
        self.assertIn(
            "still fails: synth/a TestWhole (its subtests: 1 pass, 1 fail, 1 unfinished)\n",
            output,
        )

    def test_list_without_entries(self):
        output = self.check(BASE, "", 0, set())
        self.assertIn("all 0 listed tests still fail on this host", output)

    def test_listed_test_that_passes_is_named(self):
        output = self.check(
            BASE,
            "synth/b TestListed\n",
            1,
            {"synth/b.TestListed"},
            whole={"synth/b.TestListed", "synth/b.TestOther"},
        )
        self.stale(output, ("it passes", "synth/b TestListed"))
        self.together(output, ("it passes", "synth/b TestListed"))

    def test_listed_test_that_skips_itself_is_named(self):
        packages = {"a": {"TestListed": SKIP}}
        output = self.check(packages, "synth/a TestListed\n", 1, {"synth/a.TestListed"})
        self.stale(output, ("it skips itself", "synth/a TestListed"))
        self.together(output, ("it skips itself", "synth/a TestListed"))

    def test_only_the_entries_that_no_longer_fail_are_named(self):
        packages = {
            "a": {"TestListed": FAIL, "TestNowPasses": PASS, "TestSkips": SKIP},
            "b": {"TestListed": PASS},
        }
        listing = (
            "synth/a TestListed\nsynth/a TestNowPasses\nsynth/a TestSkips\nsynth/b TestListed\n"
        )
        output = self.check(
            packages,
            listing,
            1,
            {
                "synth/a.TestListed",
                "synth/a.TestNowPasses",
                "synth/a.TestSkips",
                "synth/b.TestListed",
            },
        )
        no_longer = (
            ("it passes", "synth/a TestNowPasses"),
            ("it skips itself", "synth/a TestSkips"),
            ("it passes", "synth/b TestListed"),
        )
        self.stale(output, *no_longer)
        self.together(output, *no_longer)
        self.assertIn("still fails: synth/a TestListed\n", output)

    def test_listed_subtest_that_passes_is_named(self):
        output = self.check(
            {"a": {"TestPreflight": PREFLIGHT}},
            "synth/a TestPreflight/accepts_exact_tool\n",
            1,
            {"synth/a.TestPreflight", "synth/a.TestPreflight/accepts_exact_tool"},
        )
        self.stale(output, ("it passes", "synth/a TestPreflight/accepts_exact_tool"))
        self.together(output, ("it passes", "synth/a TestPreflight/accepts_exact_tool"))

    def test_listed_subtest_that_does_not_run_is_named(self):
        # A failing sibling makes the parent fail. The entry itself still has
        # to fail.
        output = self.check(
            {"a": {"TestPreflight": PREFLIGHT, "TestListed": FAIL}},
            "synth/a TestPreflight/no_such\n" + LISTED_SUBTEST + "synth/a TestListed\n",
            1,
            {
                "synth/a.TestPreflight",
                "synth/a.TestPreflight/rejects_missing_tool",
                "synth/a.TestListed",
            },
        )
        self.stale(output, ("it did not run", "synth/a TestPreflight/no_such"))
        self.together(output, ("it did not run", "synth/a TestPreflight/no_such"))
        # TestListed is the last test of the package and fails. The run of
        # the package came to its end, so no test stopped it, and there is
        # no second run for the entry that did not run.
        self.package_runs(output, "synth/a")

    def test_listed_subtest_that_does_not_run_under_a_failing_parent_is_named(self):
        output = self.check(
            {"a": {"TestPreflight": [("first", FAIL)]}},
            "synth/a TestPreflight/first/no_such\n",
            1,
            {"synth/a.TestPreflight", "synth/a.TestPreflight/first"},
        )
        self.stale(output, ("it did not run", "synth/a TestPreflight/first/no_such"))
        self.together(output, ("it did not run", "synth/a TestPreflight/first/no_such"))

    def test_listed_subtest_is_judged_by_its_own_verdict(self):
        # The parent fails because of the other listed subtest. That does not
        # make a passing listed subtest count as failing.
        output = self.check(
            {"a": {"TestPreflight": PREFLIGHT}},
            LISTED_SUBTEST + "synth/a TestPreflight/accepts_exact_tool\n",
            1,
            {
                "synth/a.TestPreflight",
                "synth/a.TestPreflight/rejects_missing_tool",
                "synth/a.TestPreflight/accepts_exact_tool",
            },
        )
        self.stale(output, ("it passes", "synth/a TestPreflight/accepts_exact_tool"))
        self.together(output, ("it passes", "synth/a TestPreflight/accepts_exact_tool"))
        self.assertIn("still fails: synth/a TestPreflight/rejects_missing_tool\n", output)

    def test_listed_test_that_stops_the_test_binary_does_not_hide_the_next(self):
        # A panic ends the test binary. Every entry has a run of its own, so
        # the entries after it are judged all the same. The run of the
        # package does not get to them, so the package runs once more,
        # without the listed test that panicked.
        packages = {"a": {"TestStops": PANIC, "TestAfter": FAIL, "TestLast": PASS}}
        listing = "synth/a TestStops\nsynth/a TestAfter\nsynth/a TestLast\n"
        everything = {"synth/a.TestStops", "synth/a.TestAfter", "synth/a.TestLast"}
        output = self.check(packages, listing, 1, everything, whole=everything)
        self.stale(output, ("it passes", "synth/a TestLast"))
        self.together(output, ("it passes", "synth/a TestLast"))
        self.cut_short(output)
        self.package_runs(output, "synth/a", "-skip '^TestStops$' synth/a")
        self.assertIn(
            "::group::Run of synth/a without the 1 listed tests that reported a failure "
            "as its test binary stopped: it has to come to its end, and 2 listed tests "
            "have no verdict yet\n",
            output,
        )
        self.assertIn("still fails: synth/a TestStops\n", output)
        self.assertIn("still fails: synth/a TestAfter\n", output)
        packages = {"a": {"TestStops": PANIC, "TestAfter": FAIL}}
        output = self.check(
            packages,
            "synth/a TestStops\nsynth/a TestAfter\n",
            0,
            {"synth/a.TestStops", "synth/a.TestAfter"},
        )
        self.stale(output)
        self.together(output)
        self.package_runs(output, "synth/a", "-skip '^TestStops$' synth/a")
        # A listed subtest panics. "first" failed before "stops" started,
        # so it does not account for the stop, and the second run does not
        # leave it out.
        packages = {"a": {"TestP": [("first", FAIL), ("stops", PANIC)], "TestAfter": FAIL}}
        listing = "synth/a TestP/first\nsynth/a TestP/stops\nsynth/a TestAfter\n"
        everything = {
            "synth/a.TestP",
            "synth/a.TestP/first",
            "synth/a.TestP/stops",
            "synth/a.TestAfter",
        }
        output = self.check(packages, listing, 0, everything, whole=everything)
        self.package_runs(output, "synth/a", "-skip '^TestP$/^stops$' synth/a")

    def test_two_listed_tests_that_stop_the_test_binary_one_after_the_other(self):
        # TestStops panics in the first run of the package, and TestStopsToo
        # in the second. The third run leaves out both. If it left out only
        # the second, TestStops would end it again, and TestAfter would
        # never be judged.
        packages = {"a": {"TestStops": PANIC, "TestStopsToo": PANIC, "TestAfter": FAIL}}
        listing = "synth/a TestStops\nsynth/a TestStopsToo\nsynth/a TestAfter\n"
        everything = {"synth/a.TestStops", "synth/a.TestStopsToo", "synth/a.TestAfter"}
        output = self.check(packages, listing, 0, everything, whole=everything)
        self.stale(output)
        self.together(output)
        self.package_runs(
            output,
            "synth/a",
            "-skip '^TestStops$' synth/a",
            "-skip '^TestStops$|^TestStopsToo$' synth/a",
        )
        self.assertIn(
            "::group::Run of synth/a without the 2 listed tests that reported a failure "
            "as its test binary stopped: it has to come to its end, and 1 listed tests "
            "have no verdict yet\n",
            output,
        )

    def test_only_the_listed_test_that_stopped_the_test_binary_is_left_out(self):
        # TestAfter fails only after TestHostBound in the same process, and
        # TestStops between them panics. The second run of the package
        # leaves out TestStops alone. If it also left out TestHostBound,
        # which failed before, TestAfter would pass there.
        listing = "synth/a TestHostBound\nsynth/a TestStops\nsynth/a TestAfter\n"
        everything = {"synth/a.TestHostBound", "synth/a.TestStops", "synth/a.TestAfter"}
        body = STOPS_BETWEEN_TWO_THAT_SHARE_STATE % BODY[PANIC].strip()
        output = self.check(
            {"a": {}},
            listing,
            1,
            everything,
            files={"a/stops_test.go": raw_test_file("a", body)},
            whole=everything,
        )
        self.together(output)
        self.cut_short(output)
        self.stale(output, ("it passes", "synth/a TestAfter"))
        self.package_runs(output, "synth/a", "-skip '^TestStops$' synth/a")

    def test_listed_test_that_waited_when_the_test_binary_stopped_is_judged_in_the_next_run(self):
        # TestParallel stops to run in parallel later, and TestStops panics
        # before it goes on.
        output = self.check(
            {"a": {}},
            "synth/a TestParallel\nsynth/a TestStops\n",
            0,
            {"synth/a.TestParallel", "synth/a.TestStops"},
            files={"a/parallel_test.go": raw_test_file("a", STOPS_BEFORE_A_PARALLEL_TEST)},
            whole={"synth/a.TestParallel", "synth/a.TestStops"},
        )
        self.package_runs(output, "synth/a", "-skip '^TestStops$' synth/a")
        self.assertIn(
            "::group::Run of synth/a without the 1 listed tests that reported a failure "
            "as its test binary stopped: it has to come to its end, and 1 listed tests "
            "have no verdict yet\n",
            output,
        )

    def test_listed_test_that_failed_before_another_went_on_did_not_stop_the_test_binary(self):
        # "stops" waits to run in parallel, "fails" fails, and then "stops"
        # goes on and panics. "fails" reported after the last test had
        # started and before the last one went on. Only "stops" accounts
        # for the stop, so the second run leaves out "stops" alone.
        everything = {"synth/a.TestP", "synth/a.TestP/stops", "synth/a.TestP/fails"}
        output = self.check(
            {"a": {}},
            "synth/a TestP/stops\nsynth/a TestP/fails\n",
            0,
            everything,
            files={"a/parallel_test.go": raw_test_file("a", STOPS_AFTER_A_SUBTEST_FAILED)},
            whole=everything,
        )
        self.package_runs(output, "synth/a", "-skip '^TestP$/^stops$' synth/a")
        self.assertIn("still fails: synth/a TestP/stops\n", output)

    def test_package_runs_again_until_a_run_comes_to_its_end(self):
        # The only test of the package is listed and panics. It has its
        # verdict after the first run. The package still runs once more
        # without it. That run has no test left, and it comes to its end.
        output = self.check(
            {"a": {"TestListed": PANIC}},
            "synth/a TestListed\n",
            0,
            {"synth/a.TestListed"},
            whole={"synth/a.TestListed"},
        )
        self.package_runs(output, "synth/a", "-skip '^TestListed$' synth/a")
        self.assertIn(
            "::group::Run of synth/a without the 1 listed tests that reported a failure "
            "as its test binary stopped: it has to come to its end, and 0 listed tests "
            "have no verdict yet\n",
            output,
        )
        # "listed" fails, and then the test above it, which is not listed,
        # panics with no test started in between. In the first run "listed"
        # looks like the test that stopped the test binary. The run without
        # it stops as well, and there no listed test accounts for it.
        everything = {"synth/a.TestP", "synth/a.TestP/listed"}
        body = PANICS_AFTER_ITS_SUBTEST % BODY[FAIL].strip()
        output = self.check(
            {"a": {}},
            "synth/a TestP/listed\n",
            1,
            everything,
            files={"a/parent_test.go": raw_test_file("a", body)},
            whole=everything,
        )
        self.cut_short(output, ("synth/a", "none"))
        self.together(output)
        self.stale(output)
        self.assertIn("still fails: synth/a TestP/listed\n", output)
        self.assertNotIn("all 1 listed tests still fail", output)
        self.package_runs(output, "synth/a", "-skip '^TestP$/^listed$' synth/a")
        # The same with a subtest "listed" that passes. Only a test that
        # reported a failure can account for a stop, so no second run is
        # made.
        output = self.check(
            {"a": {}},
            "synth/a TestP/listed\n",
            1,
            everything,
            files={"a/parent_test.go": raw_test_file("a", PANICS_AFTER_ITS_SUBTEST % "")},
            whole=everything,
        )
        self.cut_short(output, ("synth/a", "none"))
        self.together(output, ("it passes", "synth/a TestP/listed"))
        self.stale(output, ("it passes", "synth/a TestP/listed"))
        self.package_runs(output, "synth/a")

    def test_listed_test_that_an_earlier_run_judged_accounts_for_a_later_stop(self):
        # TestFirst fails in the first run, where TestStops panics. In the
        # second run, without TestStops, TestFirst panics. It has its
        # verdict already, and it still accounts for that stop, so the third
        # run leaves out both and judges TestAfter.
        everything = {"synth/a.TestFirst", "synth/a.TestStops", "synth/a.TestAfter"}
        output = self.check(
            {"a": {}},
            "synth/a TestFirst\nsynth/a TestStops\nsynth/a TestAfter\n",
            0,
            everything,
            files={"a/later_test.go": raw_test_file("a", FAILS_AND_PANICS_IN_A_LATER_RUN)},
            whole=everything,
        )
        self.package_runs(
            output,
            "synth/a",
            "-skip '^TestStops$' synth/a",
            "-skip '^TestStops$|^TestFirst$' synth/a",
        )

    def test_two_listed_tests_that_ran_side_by_side(self):
        listing = "synth/a TestSideA\nsynth/a TestSideB\n"
        everything = {"synth/a.TestSideA", "synth/a.TestSideB"}
        fails = BODY[FAIL].strip()
        # Both fail. The run of the package came to its end.
        files = {
            "a/main_test.go": TWO_AT_A_TIME,
            "a/side_test.go": raw_test_file("a", RUN_SIDE_BY_SIDE % (fails, fails)),
        }
        output = self.check({"a": {}}, listing, 0, everything, files=files, whole=everything)
        self.package_runs(output, "synth/a")
        # TestSideA panics while TestSideB is running. TestSideA reported
        # its failure. TestSideB reported nothing, so it is judged in a
        # second run, without TestSideA, and fails there.
        files["a/side_test.go"] = raw_test_file(
            "a", RUN_SIDE_BY_SIDE % (BODY[PANIC].strip(), "select {}")
        )
        output = self.check({"a": {}}, listing, 0, everything, files=files, whole=everything)
        self.package_runs(output, "synth/a", "-skip '^TestSideA$' synth/a")
        # TestSideA ends the process while TestSideB is running. Neither
        # reported a failure, so the run shows of neither that it fails
        # there, and no listed test accounts for the stop.
        files["a/side_test.go"] = raw_test_file(
            "a", RUN_SIDE_BY_SIDE % (BODY[EXIT].strip(), "select {}")
        )
        output = self.check({"a": {}}, listing, 1, everything, files=files, whole=everything)
        self.cut_short(
            output, ("synth/a", "TestSideA (was running), TestSideB (was running)")
        )
        self.together(output)
        self.stale(output)
        self.package_runs(output, "synth/a")

    def test_test_binary_stopped_by_a_test_that_is_not_listed(self):
        # TestStops, which is not listed, stops the run of the package after
        # TestListed failed and before TestAfter started. No listed test
        # accounts for the stop, so the step fails, and TestAfter is named
        # as left without a verdict. No further run is made.
        for how in (PANIC, EXIT):
            with self.subTest(how=how):
                packages = {"a": {"TestListed": FAIL, "TestStops": how, "TestAfter": FAIL}}
                output = self.check(
                    packages,
                    "synth/a TestListed\nsynth/a TestAfter\n",
                    1,
                    {"synth/a.TestListed", "synth/a.TestAfter"},
                    whole={"synth/a.TestListed", "synth/a.TestStops"},
                )
                self.cut_short(output, ("synth/a", "TestAfter (did not run)"))
                self.together(output)
                self.stale(output)
                self.package_runs(output, "synth/a")
            with self.subTest(how=how, entries="all have failed before"):
                # The only entry reported its failure before TestStops
                # started. The run was stopped all the same, and that
                # fails the step.
                output = self.check(
                    {"a": {"TestListed": FAIL, "TestStops": how}},
                    "synth/a TestListed\n",
                    1,
                    {"synth/a.TestListed"},
                    whole={"synth/a.TestListed", "synth/a.TestStops"},
                )
                self.cut_short(output, ("synth/a", "none"))
                self.together(output)
                self.stale(output)
                self.assertIn("still fails: synth/a TestListed\n", output)
                self.assertNotIn("all 1 listed tests still fail", output)
                self.package_runs(output, "synth/a")

    def test_listed_test_that_ran_when_something_else_stopped_the_test_binary(self):
        # In each module the entry fails in a go test of its own. In the
        # run of its package it is running, and has not failed, when
        # something that is not listed stops the test binary. The run does
        # not show that the entry fails there, so the step fails.
        beside = {"synth/a.TestListed", "synth/a.TestUnlisted"}
        group = {"synth/a.TestGroup", "synth/a.TestGroup/listed"}
        cases = (
            (
                "a test beside it ends the process",
                STOPPED_BY_A_TEST_BESIDE_IT % BODY[EXIT].strip(),
                "TestListed",
                {"synth/a.TestListed"},
                beside,
            ),
            (
                "a test beside it panics",
                STOPPED_BY_A_TEST_BESIDE_IT % BODY[PANIC].strip(),
                "TestListed",
                {"synth/a.TestListed"},
                beside,
            ),
            (
                "a goroutine that an earlier test left behind ends the process",
                STOPPED_BY_WHAT_AN_EARLIER_TEST_LEFT_BEHIND,
                "TestListed",
                {"synth/a.TestListed"},
                {"synth/a.TestAStarts", "synth/a.TestListed"},
            ),
            (
                "the sibling of a listed subtest panics",
                STOPPED_BY_ITS_SIBLING,
                "TestGroup/listed",
                group,
                group | {"synth/a.TestGroup/sibling"},
            ),
        )
        for what, body, test, alone, whole in cases:
            with self.subTest(what=what):
                output = self.check(
                    {"a": {}},
                    "synth/a %s\n" % test,
                    1,
                    alone,
                    files={
                        "a/main_test.go": TWO_AT_A_TIME,
                        "a/stopped_test.go": raw_test_file("a", body),
                    },
                    whole=whole,
                )
                self.cut_short(output, ("synth/a", "%s (was running)" % test))
                self.together(output)
                self.stale(output)
                self.assertIn("still fails: synth/a %s\n" % test, output)
                self.assertNotIn("all 1 listed tests still fail", output)
                self.package_runs(output, "synth/a")

    def test_run_of_the_package_that_the_time_limit_of_go_test_stops(self):
        # The entry fails in a go test of its own and never ends in the run
        # of its package. The time limit of go test stops that run, and no
        # test has a verdict then. The step fails.
        output = self.check(
            {"a": {}},
            "synth/a TestListed\n",
            1,
            {"synth/a.TestListed"},
            files={
                "a/never_test.go": raw_test_file("a", NEVER_ENDS_IN_THE_RUN_OF_ITS_PACKAGE)
            },
            go=SHORT_TIME_LIMIT_GO,
            whole={"synth/a.TestListed"},
        )
        self.assertIn("panic: test timed out after 5s", output)
        self.cut_short(output, ("synth/a", "TestListed (was running)"))
        self.together(output)
        self.stale(output)
        self.assertIn("still fails: synth/a TestListed\n", output)
        self.assertNotIn("all 1 listed tests still fail", output)
        self.package_runs(output, "synth/a")

    def test_listed_test_that_passes_in_the_run_of_its_package_is_named(self):
        # Alone, TestListed fails for want of what TestAPrepares leaves
        # behind. In the gate TestAPrepares runs, so the gate skips a test
        # that would pass there. Only the run of the package shows that.
        output = self.check(
            {"a": {}},
            "synth/a TestListed\n",
            1,
            {"synth/a.TestListed"},
            files={"a/order_test.go": raw_test_file("a", PASSES_ONLY_AFTER_ANOTHER_TEST)},
            whole={"synth/a.TestAPrepares", "synth/a.TestListed"},
        )
        self.together(output, ("it passes", "synth/a TestListed"))
        self.stale(output)
        self.assertIn("still fails: synth/a TestListed\n", output)
        self.assertNotIn("all 1 listed tests still fail", output)

    def test_listed_parallel_subtest_that_did_not_get_to_run_is_named(self):
        # In its own go test the listed subtest starts, stops to run in
        # parallel later, and the test binary ends before it goes on. Its
        # body did not run, so nothing shows that it fails. In the run of
        # the package it passes.
        output = self.check(
            {"a": {}},
            "synth/a TestP/reg\n",
            1,
            {"synth/a.TestP"},
            files={"a/parallel_test.go": raw_test_file("a", STOPS_BEFORE_ITS_PARALLEL_SUBTEST)},
            whole={"synth/a.TestP", "synth/a.TestP/reg"},
        )
        self.stale(
            output,
            (
                "it did not get to run: it waited to run in parallel when the test binary "
                "stopped",
                "synth/a TestP/reg",
            ),
        )
        self.together(output, ("it passes", "synth/a TestP/reg"))

    def test_package_that_does_not_compile_fails_without_naming_entries(self):
        broken = "package a\n\nimport \"testing\"\n\nfunc TestBroken(t *testing.T) { undefined() }\n"
        status, ran, output = run_gate(
            "still-failing", BASE, "synth/a TestListed\n", files={"a/broken_test.go": broken}
        )
        self.assertEqual(status, 1, output)
        self.assertEqual(ran, set(), output)
        self.stale(output)
        self.assertIn("::error::listed tests check failed: ", output)

    def test_package_whose_listed_tests_do_not_start_fails_without_naming_entries(self):
        # The test binary lists the tests and then runs nothing, so no entry
        # can be judged. The package is reported once, and the entries of
        # the next package are still judged.
        status, ran, output = run_gate(
            "still-failing",
            {"a": {"TestListed": FAIL, "TestOther": FAIL}, "b": {"TestListed": PASS}},
            "synth/a TestListed\nsynth/a TestOther\nsynth/b TestListed\n",
            files={"a/main_test.go": RUNS_NOTHING},
        )
        self.assertEqual(status, 1, output)
        self.assertEqual(ran, {"synth/b.TestListed"}, output)
        self.assertEqual(ran.whole, {"synth/b.TestListed"}, output)
        self.stale(output, ("it passes", "synth/b TestListed"))
        self.together(output, ("it passes", "synth/b TestListed"))
        self.assertIn(
            "::error::listed tests check failed: no test of synth/a started\n", output
        )
        # A test binary that runs nothing only in the go test of one entry.
        status, ran, output = run_gate(
            "still-failing",
            {"a": {"TestListed": FAIL, "TestOther": FAIL}, "b": {"TestListed": PASS}},
            "synth/a TestListed\nsynth/a TestOther\nsynth/b TestListed\n",
            files={"a/main_test.go": RUNS_NOTHING_FOR_CHOSEN_TESTS % "a"},
        )
        self.assertEqual(status, 1, output)
        self.assertEqual(ran, {"synth/b.TestListed"}, output)
        self.assertEqual(
            ran.whole, {"synth/a.TestListed", "synth/a.TestOther", "synth/b.TestListed"}, output
        )
        self.stale(output, ("it passes", "synth/b TestListed"))
        self.together(output, ("it passes", "synth/b TestListed"))
        self.assertIn(
            "::error::listed tests check failed: no listed test of synth/a started\n", output
        )

    def test_listed_test_that_ends_the_process_is_not_seen_failing(self):
        # A test that ends the process reports no verdict. Nothing tells it
        # from a test that was running when something else stopped the test
        # binary. So it does not count as failing, in a go test of its own
        # or in the run of its package, and it cannot be listed.
        unfinished = (
            "it reported no failure: the test binary stopped while it ran, and only a "
            "failure that the testing package reports counts"
        )
        listing = "synth/a TestListed\n"
        cases = (
            ({"a": {"TestListed": EXIT}}, None),
            # A parallel test that ends the process after it has gone on.
            # It is not one that still waited.
            ({"a": {}}, {"a/parallel_test.go": raw_test_file("a", STOPS_AFTER_IT_WENT_ON)}),
        )
        for packages, files in cases:
            with self.subTest(parallel=files is not None):
                output = self.check(
                    packages,
                    listing,
                    1,
                    {"synth/a.TestListed"},
                    files=files,
                    whole={"synth/a.TestListed"},
                )
                self.stale(output, (unfinished, "synth/a TestListed"))
                self.together(output)
                self.cut_short(output, ("synth/a", "TestListed (was running)"))
                self.assertNotIn("still fails: ", output)
                self.package_runs(output, "synth/a")
        # A listed subtest that ends the process, after a listed subtest
        # that failed.
        everything = {"synth/a.TestP", "synth/a.TestP/first", "synth/a.TestP/stops"}
        output = self.check(
            {"a": {"TestP": [("first", FAIL), ("stops", EXIT)]}},
            "synth/a TestP/first\nsynth/a TestP/stops\n",
            1,
            everything,
            whole=everything,
        )
        self.stale(output, (unfinished, "synth/a TestP/stops"))
        self.together(output)
        self.cut_short(output, ("synth/a", "TestP/stops (was running)"))
        self.assertIn("still fails: synth/a TestP/first\n", output)
        self.package_runs(output, "synth/a")

    def test_every_run_executes_the_listed_tests_again(self):
        # Without -count=1 the second run would replay the stored result of
        # the first, and the entry would be judged by a test that did not run.
        output = self.check(
            {"a": {}},
            "synth/a TestQuiet\n",
            1,
            {"synth/a.TestQuiet"},
            files={"a/quiet_test.go": QUIET % {"package": "a", "mark": mark("a")}},
            runs=2,
            whole={"synth/a.TestQuiet"},
        )
        self.stale(output, ("it passes", "synth/a TestQuiet"))
        self.assertNotIn("(cached)", output)

    def test_runs_only_the_listed_tests(self):
        packages = {
            "a": {"TestListed": FAIL, "TestListedV2": FAIL, "TestPreflight": PREFLIGHT},
            "b": {"TestListed": FAIL},
        }
        # The go test of the entry runs the entry alone. The run of the
        # package runs every test of that package, and no other package.
        self.check(
            packages,
            "synth/a TestListed\n",
            0,
            {"synth/a.TestListed"},
            whole={
                "synth/a.TestListed",
                "synth/a.TestListedV2",
                "synth/a.TestPreflight",
                "synth/a.TestPreflight/rejects_wrong_tool",
                "synth/a.TestPreflight/rejects_missing_tool",
                "synth/a.TestPreflight/accepts_exact_tool",
            },
        )


class ListedSubtestStandsForItselfAlone(GateCase):
    """An entry for a subtest must be the only test under its path.

    go test reads a test path as the start of a path. The skip for TestP/reg
    also covers every test whose path starts with "TestP/reg/". The gating
    step fails when it skips such a test (GateShowsEveryTestItSkipped). This
    step refuses the entry when its own run starts one. That also holds for
    the subtests of the listed subtest itself, which do not start in the
    gate: the entry has to name the narrowest test that fails.
    """

    mode = "still-failing"

    def test_neighbours_named_like_subtests_of_the_listed_subtest(self):
        # "reg/custody" and "reg/identity" are subtests of TestP, not of
        # "reg". Whether the hidden one passes or holds a regression, the
        # entry is refused.
        for custody in (PASS, FAIL):
            with self.subTest(custody=custody):
                subtests = [
                    ("reg", FAIL),
                    ("reg/custody", custody),
                    ("reg/identity", PASS),
                    ("other", PASS),
                ]
                output = self.check(
                    {"a": {"TestP": subtests}},
                    "synth/a TestP/reg\n",
                    1,
                    {
                        "synth/a.TestP",
                        "synth/a.TestP/reg",
                        "synth/a.TestP/reg/custody",
                        "synth/a.TestP/reg/identity",
                    },
                )
                self.wide(
                    output,
                    ("synth/a TestP/reg", "TestP/reg/custody, TestP/reg/identity", "TestP"),
                )
                self.stale(output)
                self.assertIn("still fails: synth/a TestP/reg\n", output)
                self.assertNotIn("all 1 listed tests still fail", output)

    def test_neighbour_of_a_nested_listed_subtest(self):
        # The entry names the subtest "custody" of the subtest "reg". TestP
        # also has a subtest of its own that is called "reg/custody/deep".
        subtests = [
            ("reg", [("custody", FAIL)]),
            ("reg/custody/deep", FAIL),
            ("other", PASS),
        ]
        output = self.check(
            {"a": {"TestP": subtests}},
            "synth/a TestP/reg/custody\n",
            1,
            {
                "synth/a.TestP",
                "synth/a.TestP/reg",
                "synth/a.TestP/reg/custody",
                "synth/a.TestP/reg/custody/deep",
            },
        )
        self.wide(
            output, ("synth/a TestP/reg/custody", "TestP/reg/custody/deep", "TestP")
        )

    def test_subtest_added_under_an_existing_entry(self):
        # What the third audit planted on the real tree: one more subtest
        # whose name begins with the name of the listed subtest and "/".
        subtests = PREFLIGHT + [("rejects missing tool/planted second subtest", FAIL)]
        output = self.check(
            {"a": {"TestPreflight": subtests}},
            LISTED_SUBTEST,
            1,
            {
                "synth/a.TestPreflight",
                "synth/a.TestPreflight/rejects_missing_tool",
                "synth/a.TestPreflight/rejects_missing_tool/planted_second_subtest",
            },
        )
        self.wide(
            output,
            (
                "synth/a TestPreflight/rejects_missing_tool",
                "TestPreflight/rejects_missing_tool/planted_second_subtest",
                "TestPreflight",
            ),
        )

    def test_listed_subtest_with_subtests_of_its_own(self):
        # From their names, subtests of the listed subtest cannot be told
        # from neighbours named like them. So the entry has to name the
        # subtest that fails and has no subtests.
        subtests = [("reg", [("custody", FAIL), ("identity", PASS)]), ("other", PASS)]
        packages = {"a": {"TestP": subtests}}
        output = self.check(
            packages,
            "synth/a TestP/reg\n",
            1,
            {
                "synth/a.TestP",
                "synth/a.TestP/reg",
                "synth/a.TestP/reg/custody",
                "synth/a.TestP/reg/identity",
            },
        )
        self.wide(
            output, ("synth/a TestP/reg", "TestP/reg/custody, TestP/reg/identity", "TestP")
        )
        output = self.check(
            packages,
            "synth/a TestP/reg/custody\n",
            0,
            {"synth/a.TestP", "synth/a.TestP/reg", "synth/a.TestP/reg/custody"},
        )
        self.wide(output)
        self.assertIn("still fails: synth/a TestP/reg/custody\n", output)

    def test_entry_that_names_no_test_and_covers_two(self):
        # No subtest is called "reg". Two are called "reg/custody" and
        # "reg/identity", and the gate would skip both.
        subtests = [("reg/custody", FAIL), ("reg/identity", PASS), ("other", PASS)]
        output = self.check(
            {"a": {"TestP": subtests}},
            "synth/a TestP/reg\n",
            1,
            {"synth/a.TestP", "synth/a.TestP/reg/custody", "synth/a.TestP/reg/identity"},
        )
        self.stale(output, ("it did not run", "synth/a TestP/reg"))
        self.wide(
            output, ("synth/a TestP/reg", "TestP/reg/custody, TestP/reg/identity", "TestP")
        )

    def test_subtest_whose_own_name_holds_a_slash(self):
        # Accepted where the entry stands for that subtest alone, as in the
        # gating step. A subtest "reg" beside it starts in the run, because
        # the entry lies inside its path, and is not covered by the entry.
        listing = "synth/a TestP/reg/custody\n"
        subtests = [
            ("reg/identity", PASS),
            ("reg/custody", FAIL),
            ("gov/identity", PASS),
            ("gov/custody", PASS),
        ]
        output = self.check(
            {"a": {"TestP": subtests}},
            listing,
            0,
            {"synth/a.TestP", "synth/a.TestP/reg/custody"},
        )
        self.wide(output)
        self.assertIn("still fails: synth/a TestP/reg/custody\n", output)
        beside = [("reg", PASS), ("reg/custody", FAIL), ("other", PASS)]
        output = self.check(
            {"a": {"TestP": beside}},
            listing,
            0,
            {"synth/a.TestP", "synth/a.TestP/reg", "synth/a.TestP/reg/custody"},
        )
        self.wide(output)
        # Refused where a neighbour's name goes on from the listed name.
        routes = [
            ("get/v1", FAIL),
            ("get/v1/jobs", FAIL),
            ("get/v1/jobs/id", PASS),
            ("get/v2", PASS),
        ]
        output = self.check(
            {"a": {"TestRoutes": routes}},
            "synth/a TestRoutes/get/v1\n",
            1,
            {
                "synth/a.TestRoutes",
                "synth/a.TestRoutes/get/v1",
                "synth/a.TestRoutes/get/v1/jobs",
                "synth/a.TestRoutes/get/v1/jobs/id",
            },
        )
        self.wide(
            output,
            (
                "synth/a TestRoutes/get/v1",
                "TestRoutes/get/v1/jobs, TestRoutes/get/v1/jobs/id",
                "TestRoutes",
            ),
        )

    def test_only_the_entries_that_cover_other_tests_are_named(self):
        subtests = [("reg", FAIL), ("reg/custody", PASS), ("gov", FAIL), ("other", PASS)]
        output = self.check(
            {"a": {"TestP": subtests, "TestListed": FAIL}},
            "synth/a TestP/reg\nsynth/a TestP/gov\nsynth/a TestListed\n",
            1,
            {
                "synth/a.TestP",
                "synth/a.TestP/reg",
                "synth/a.TestP/reg/custody",
                "synth/a.TestP/gov",
                "synth/a.TestListed",
            },
        )
        self.wide(output, ("synth/a TestP/reg", "TestP/reg/custody", "TestP"))
        self.stale(output)

    def test_subtests_that_a_listed_subtest_does_not_reach_are_part_of_it(self):
        # The listed "reg" fails before it starts its own subtest "custody",
        # so the run of the entry does not show that subtest. It is part of
        # "reg": nothing but "reg" is lost with it, as for a whole listed
        # test, and the rest of TestLate stays in the gate.
        failing = {"a/late_test.go": raw_test_file("a", STARTS_ITS_SUBTEST_LATE % BODY[FAIL])}
        listing = "synth/a TestLate/reg\n"
        for mode, ran in (
            ("gate", {"synth/a.TestLate", "synth/a.TestLate/other"}),
            ("still-failing", {"synth/a.TestLate", "synth/a.TestLate/reg"}),
        ):
            with self.subTest(mode=mode):
                status, got_ran, output = run_gate(mode, {"a": {}}, listing, files=failing)
                self.assertEqual(status, 0, output)
                self.assertEqual(got_ran, ran, output)
        # On the day "reg" no longer fails, the step names the entry twice:
        # it passes, and it is not the only test under its path.
        passing = {"a/late_test.go": raw_test_file("a", STARTS_ITS_SUBTEST_LATE % BODY[PASS])}
        status, got_ran, output = run_gate("still-failing", {"a": {}}, listing, files=passing)
        self.assertEqual(status, 1, output)
        self.assertEqual(
            got_ran,
            {"synth/a.TestLate", "synth/a.TestLate/reg", "synth/a.TestLate/reg/custody"},
            output,
        )
        self.stale(output, ("it passes", "synth/a TestLate/reg"))
        self.wide(output, ("synth/a TestLate/reg", "TestLate/reg/custody", "TestLate"))


# A module for the checks of the shards: packages with entries for whole
# tests and for a subtest, and packages without entries. Every entry fails,
# so both modes pass on it.
SHARDED = {
    "a": {"TestListed": FAIL, "TestPortable": PASS, "TestPreflight": PREFLIGHT},
    "b": {"TestListed": FAIL, "TestOther": PASS},
    "c": {"TestPlain": PASS},
    "d/e": {"TestDeep": PASS},
}
SHARDED_LIST = "synth/a TestListed\n" + LISTED_SUBTEST + "synth/b TestListed\n"
# The plan for that module and list, in the order of "Units".
SHARDED_PLAN = [
    "gate:synth/a",
    "observed:synth/a",
    "gate:synth/b",
    "others",
    "still-failing-in-package:synth/a",
    "still-failing-in-package:synth/b",
    "still-failing-alone:synth/a",
    "still-failing-alone:synth/b",
]
SHARDED_SHARDS = (
    "# three shards\n"
    "one gate:synth/a still-failing-alone:synth/b\n"
    "\n"
    "two observed:synth/a others still-failing-in-package:synth/a\n"
    "rest *\n"
)
# What the workflow says of the jobs before the required check when all of
# them succeeded.
JOBS_PASSED = {"check": {"result": "success", "outputs": {}},
               "shard": {"result": "success", "outputs": {}}}
GIT = ["git", "-c", "user.name=gate", "-c", "user.email=gate@example.invalid",
       "-c", "commit.gpgsign=false", "-c", "maintenance.auto=false", "-c", "gc.auto=0"]


class Sharded:
    """What came of running shards of the gate and then combine."""

    def __init__(self):
        # For each shard that ran: exit status, output, and the tests that
        # ran in it: in runs of whole packages, and in go tests for chosen
        # tests.
        self.status = {}
        self.output = {}
        self.whole = {}
        self.chosen = {}
        # The records, by shard, as the shards wrote them.
        self.records = {}
        self.combined = None
        self.combine_output = ""


def run_shards(packages, listing, shards, names=None, jobs=JOBS_PASSED, tamper=None,
               pattern="./...", gate=None, go=None, event=None):
    """Run each named shard of the shard file text in a new module that is a
    git repository with one commit, then combine. names defaults to every
    shard of the file. jobs is what GO_TEST_GATE_JOBS holds, None for no
    such variable. tamper, when given, is called with the directory of the
    records, the module and the list file before combine runs. go, as for
    run_gate, is the text of a script that stands in for the go command in
    the shards. event is what GitHub Actions says of the run for combine: a
    pair of GITHUB_EVENT_NAME and the payload, a dict written as JSON, a
    str written as it is, None for no file at GITHUB_EVENT_PATH, or
    NO_EVENT_PATH for no such variable. Without
    event, combine sees neither variable, also when this self-check itself
    runs in a workflow. Returns a Sharded."""
    result = Sharded()
    with tempfile.TemporaryDirectory() as root:
        module = os.path.join(root, "module")
        os.makedirs(module)
        write_module(module, packages, None)
        for command in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "synth"]):
            subprocess.run(GIT + command, cwd=module, check=True, stdout=subprocess.DEVNULL)
        list_path = os.path.join(root, "list.txt")
        with open(list_path, "w") as handle:
            handle.write(listing)
        shards_path = os.path.join(root, "shards.txt")
        with open(shards_path, "w") as handle:
            handle.write(shards)
        records = os.path.join(root, "records")
        program = GATE
        if gate is not None:
            program = os.path.join(root, "go_test_gate.py")
            with open(program, "w") as handle:
                handle.write(gate)
        tools = None
        if go is not None:
            tools = os.path.join(root, "bin")
            os.makedirs(tools)
            with open(os.path.join(tools, "go"), "w") as handle:
                handle.write(go)
            os.chmod(os.path.join(tools, "go"), 0o755)
        if names is None:
            names = [line.split(" ")[0] for line in shards.split("\n")
                     if line and not line.startswith("#")]
        for name in names:
            marks = os.path.join(root, "marks-" + name)
            chosen = os.path.join(marks, "chosen")
            os.makedirs(chosen)
            own = os.path.join(root, "record-" + name)
            environment = dict(os.environ)
            environment["GATE_SELFTEST_MARKS"] = marks
            if tools is not None:
                environment["GATE_SELFTEST_GO"] = shutil.which("go") or ""
                environment["PATH"] = tools + os.pathsep + environment.get("PATH", "")
            done = subprocess.run(
                [sys.executable, "-I", "-B", program, "shard", list_path, pattern,
                 shards_path, name, own],
                cwd=module, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )
            result.status[name] = done.returncode
            result.output[name] = done.stdout.decode("utf-8", "replace")
            result.whole[name] = {
                marked(entry) for entry in os.listdir(marks) if entry != "chosen"
            }
            result.chosen[name] = {marked(entry) for entry in os.listdir(chosen)}
            # As the workflow does: each shard uploads its record, and the
            # required check downloads all of them into one directory.
            if os.path.isdir(own):
                os.makedirs(records, exist_ok=True)
                for entry in os.listdir(own):
                    with open(os.path.join(own, entry), "rb") as handle:
                        result.records[name] = json.loads(handle.read().decode("utf-8"))
                    shutil.copy(os.path.join(own, entry), os.path.join(records, entry))
        os.makedirs(records, exist_ok=True)
        if tamper is not None:
            tamper(records, module, list_path)
        environment = dict(os.environ)
        environment.pop("GO_TEST_GATE_JOBS", None)
        if jobs is not None:
            environment["GO_TEST_GATE_JOBS"] = jobs if isinstance(jobs, str) else json.dumps(jobs)
        environment.pop("GITHUB_EVENT_NAME", None)
        environment.pop("GITHUB_EVENT_PATH", None)
        if event is not None:
            name, payload = event
            if name is not None:
                environment["GITHUB_EVENT_NAME"] = name
            if payload is not NO_EVENT_PATH:
                environment["GITHUB_EVENT_PATH"] = os.path.join(root, "event.json")
            if payload is not None and payload is not NO_EVENT_PATH:
                with open(environment["GITHUB_EVENT_PATH"], "w") as handle:
                    handle.write(payload if isinstance(payload, str) else json.dumps(payload))
        done = subprocess.run(
            [sys.executable, "-I", "-B", program, "combine", list_path, pattern, shards_path,
             records],
            cwd=module, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        result.combined = done.returncode
        result.combine_output = done.stdout.decode("utf-8", "replace")
    return result


def edit_record(name, change):
    """Return a tamper function that changes the record of one shard."""
    def tamper(records, module, list_path):
        path = os.path.join(records, name + ".json")
        with open(path) as handle:
            record = json.load(handle)
        change(record)
        with open(path, "w") as handle:
            json.dump(record, handle)
    return tamper


class ShardsRunEveryUnitOnce(unittest.TestCase):
    """The mode shard runs the units that the shard file gives a shard, and
    together the shards run what the two modes run."""

    def test_every_unit_of_a_package_whose_test_list_failed_fails(self):
        # As in the modes gate and still-failing: without the names that a
        # listed package defines, the list cannot be checked against it,
        # whatever its tests then do. So each unit of that package fails,
        # also when its runs pass, and the units of the other packages pass.
        result = run_shards(SHARDED, SHARDED_LIST, "rest *\n", go=FAILING_TEST_LIST_OF_A_GO)
        output = result.output["rest"]
        self.assertEqual(result.status["rest"], 1, output)
        self.assertIn("go test -list for synth/a", output)
        ran = result.records["rest"]["ran"]
        self.assertEqual(sorted(ran), sorted(SHARDED_PLAN), output)
        failed = [unit for unit in SHARDED_PLAN if unit.endswith(":synth/a")]
        self.assertEqual(
            failed,
            ["gate:synth/a", "observed:synth/a", "still-failing-in-package:synth/a",
             "still-failing-alone:synth/a"],
        )
        for unit in SHARDED_PLAN:
            with self.subTest(unit=unit):
                self.assertEqual(ran[unit]["passed"], unit not in failed, output)
        self.assertEqual(result.combined, 1, result.combine_output)
        for unit in failed:
            self.assertIn("::error::test gate shards: the unit %s failed in shard rest" % unit,
                          result.combine_output)

    def shards_ran(self, result, units):
        for name, mine in units.items():
            self.assertIn(
                "shard %s runs %d of the %d units of the plan: %s\n"
                % (name, len(mine), len(SHARDED_PLAN), ", ".join(mine) or "none"),
                result.output[name],
            )

    def test_shards_run_their_units_and_together_what_both_modes_run(self):
        result = run_shards(SHARDED, SHARDED_LIST, SHARDED_SHARDS)
        everything = "".join(result.output.values())
        self.assertEqual(result.status, {"one": 0, "two": 0, "rest": 0}, everything)
        self.shards_ran(result, {
            "one": ["gate:synth/a", "still-failing-alone:synth/b"],
            "two": ["observed:synth/a", "others", "still-failing-in-package:synth/a"],
            "rest": ["gate:synth/b", "still-failing-in-package:synth/b",
                     "still-failing-alone:synth/a"],
        })
        for name, record in result.records.items():
            self.assertEqual(record["plan"], SHARDED_PLAN)
            self.assertEqual(record["shard"], name)
            self.assertTrue(all(outcome["passed"] for outcome in record["ran"].values()))
        self.assertEqual(result.combined, 0, result.combine_output)
        self.assertIn(
            "test gate shards passed: 3 shards ran each of the 8 units of the plan exactly "
            "once, and every unit and every job before this one passed\n",
            result.combine_output,
        )
        self.assertNotIn("::error::", everything + result.combine_output)
        # Every go test that runs tests gives each test binary the time limit.
        for output in result.output.values():
            for rest in re.findall(r"(?m)^\+ (?:\S+=\S+ )*go test -json(.*)$", output):
                self.assertTrue(rest.startswith(" -timeout=100m -count=1 "), output)
        # Together the shards ran the tests that the two modes run.
        _, gate_ran, gate_output = run_gate("gate", SHARDED, SHARDED_LIST)
        _, still_ran, still_output = run_gate("still-failing", SHARDED, SHARDED_LIST)
        self.assertIn("test gate passed", gate_output)
        self.assertIn("all 3 listed tests still fail", still_output)
        self.assertEqual(set().union(*result.whole.values()), set(gate_ran) | set(still_ran.whole))
        self.assertEqual(set().union(*result.chosen.values()), set(still_ran))
        # And each shard ran exactly the tests of its own units.
        self.assertEqual(result.chosen["two"], set())
        self.assertEqual(result.chosen["one"], {"synth/b.TestListed"})
        self.assertEqual(
            result.whole["one"], {"synth/a.TestPortable", "synth/a.TestPreflight",
                                  "synth/a.TestPreflight/rejects_wrong_tool",
                                  "synth/a.TestPreflight/rejects_missing_tool",
                                  "synth/a.TestPreflight/accepts_exact_tool"} -
            {"synth/a.TestPreflight/rejects_missing_tool"})

    def test_the_rest_shard_takes_every_unit_no_line_names(self):
        result = run_shards(SHARDED, SHARDED_LIST, "rest *\n")
        self.assertEqual(result.status, {"rest": 0}, result.output["rest"])
        self.shards_ran(result, {"rest": SHARDED_PLAN})
        self.assertEqual(result.combined, 0, result.combine_output)

    def test_a_shard_with_no_unit_writes_an_empty_record(self):
        shards = "all " + " ".join(SHARDED_PLAN) + "\nrest *\n"
        result = run_shards(SHARDED, SHARDED_LIST, shards)
        self.assertEqual(result.status, {"all": 0, "rest": 0})
        self.shards_ran(result, {"all": SHARDED_PLAN, "rest": []})
        self.assertEqual(result.records["rest"]["ran"], {})
        self.assertEqual(result.whole["rest"], set())
        self.assertEqual(result.combined, 0, result.combine_output)

    def test_units_run_on_their_own_in_a_shard(self):
        # gate makes no observed run after a failed run of its package; a
        # shard runs the observed run all the same, and both fail.
        packages = {"a": {"TestPreflight": PREFLIGHT, "TestBroken": FAIL}}
        result = run_shards(
            packages, LISTED_SUBTEST, "one gate:synth/a\ntwo observed:synth/a\nrest *\n"
        )
        self.assertEqual(result.status["one"], 1, result.output["one"])
        self.assertEqual(result.status["two"], 1, result.output["two"])
        self.assertIn("synth/a.TestBroken", result.whole["two"])
        self.assertFalse(result.records["two"]["ran"]["observed:synth/a"]["passed"])
        self.assertEqual(result.combined, 1)
        self.assertIn("::error::test gate shards: the unit gate:synth/a failed in shard one\n",
                      result.combine_output)
        self.assertIn("::error::test gate shards: the unit observed:synth/a failed in shard two\n",
                      result.combine_output)

    def test_a_failing_unit_fails_its_shard_and_combine(self):
        packages = dict(SHARDED, c={"TestPlain": FAIL})
        result = run_shards(packages, SHARDED_LIST, SHARDED_SHARDS)
        self.assertEqual(result.status, {"one": 0, "two": 1, "rest": 0})
        self.assertIn("::error::unit others failed: the packages without entries\n",
                      result.output["two"])
        self.assertIn("::error::shard two failed: units others\n", result.output["two"])
        self.assertEqual(result.combined, 1)
        self.assertIn("::error::test gate shards: the unit others failed in shard two\n",
                      result.combine_output)

    def test_a_still_failing_unit_reports_its_findings(self):
        packages = dict(SHARDED, b={"TestListed": PASS, "TestOther": PASS})
        result = run_shards(packages, SHARDED_LIST, SHARDED_SHARDS)
        self.assertEqual(result.status["one"], 1, result.output["one"])
        self.assertIn(
            "::error::listed test no longer fails on this host (it passes): synth/b TestListed.",
            result.output["one"],
        )
        self.assertEqual(result.status["rest"], 1, result.output["rest"])
        self.assertIn(
            "::error::listed test does not fail in the run of its package (it passes): "
            "synth/b TestListed.",
            result.output["rest"],
        )
        self.assertEqual(result.combined, 1)


class ShardFileIsTakenLiterally(unittest.TestCase):
    """A shard file that is not as the gate describes stops the shard with
    status 2 before any test runs."""

    def refused(self, shards, reason, name="rest"):
        result = run_shards(SHARDED, SHARDED_LIST, shards, names=[name])
        output = result.output[name]
        self.assertEqual(result.status[name], 2, output)
        self.assertEqual(result.whole[name] | result.chosen[name], set(), output)
        self.assertNotIn(name, result.records)
        self.assertRegex(output, r"(?m)^::error::test gate list: .*" + re.escape(reason))
        self.assertNotIn("go test -json", output)
        return result

    def test_no_rest_shard(self):
        self.refused("one gate:synth/a\n", "has no line whose unit is '*'", name="one")

    def test_two_rest_shards(self):
        self.refused("rest *\nmore *\n", "names the unit * again")

    def test_rest_beside_another_unit(self):
        self.refused("rest * gate:synth/a\n", "must be the only unit of its line")

    def test_a_shard_named_twice(self):
        self.refused("rest *\nrest gate:synth/a\n", "repeats the shard rest")

    def test_a_unit_named_twice(self):
        self.refused("one gate:synth/a\ntwo gate:synth/a\nrest *\n",
                     "names the unit gate:synth/a again")

    def test_a_unit_that_the_plan_does_not_have(self):
        for unit in ("observed:synth/b", "gate:synth/c", "gate:synth/a/", "gate", "Others",
                     "still-failing:synth/a", "gate:synth/a gate:synth/z"):
            with self.subTest(unit=unit):
                self.refused("one %s\nrest *\n" % unit, "which the plan for the list does not have")

    def test_a_line_that_is_not_a_name_and_units(self):
        for line in ("one", "One gate:synth/a", "-one gate:synth/a", "one  gate:synth/a",
                     "one gate:synth/a ", "o_ne gate:synth/a", " one gate:synth/a"):
            with self.subTest(line=line):
                self.refused(line + "\nrest *\n", "is not '<shard name> <unit> [<unit>...]'")

    def test_a_shard_that_the_file_does_not_have(self):
        for name in ("other", "Rest", "*"):
            with self.subTest(name=name):
                self.refused("rest *\n", "has no shard %r" % name, name=name)


# For run_shards: a run whose GITHUB_EVENT_PATH is not set.
NO_EVENT_PATH = object()
JOBS_SKIPPED = {"check": {"result": "skipped", "outputs": {}},
                "shard": {"result": "skipped", "outputs": {}}}
DRAFT = ("pull_request", {"action": "synchronize", "pull_request": {"number": 1, "draft": True}})


class CombinePassesADraftOnlyWhenItsGateWasSkipped(unittest.TestCase):
    """combine passes a run with no records only when every job before it
    was skipped and the event is a pull request that GitHub marks as a
    draft. Everything else takes the usual checks."""

    def combined(self, jobs, event, names=()):
        return run_shards(SHARDED, SHARDED_LIST, SHARDED_SHARDS, names=list(names), jobs=jobs,
                          event=event)

    def test_a_draft_whose_jobs_were_all_skipped_passes(self):
        # The jobs in the other order than the message names them: the
        # message sorts them, whatever order GitHub writes them in.
        result = self.combined(dict(reversed(list(JOBS_SKIPPED.items()))), DRAFT)
        self.assertEqual(result.combined, 0, result.combine_output)
        self.assertEqual(
            result.combine_output,
            "test gate shards: a draft pull request, so the jobs check, shard were skipped on "
            "purpose; the gate runs when the pull request is marked ready for review\n",
        )

    def test_skipped_jobs_of_any_other_run_are_refused(self):
        ready = {"pull_request": {"number": 1, "draft": False}}
        for label, event in (
            ("not a draft", ("pull_request", ready)),
            ("no draft key", ("pull_request", {"pull_request": {"number": 1}})),
            ("draft as a string", ("pull_request", {"pull_request": {"draft": "true"}})),
            ("draft as a number", ("pull_request", {"pull_request": {"draft": 1}})),
            ("draft outside pull_request", ("pull_request", {"draft": True})),
            ("pull_request not an object", ("pull_request", {"pull_request": True})),
            ("payload not an object", ("pull_request", "[true]")),
            ("payload not JSON", ("pull_request", "{")),
            ("no payload file", ("pull_request", None)),
            ("no payload path", ("pull_request", NO_EVENT_PATH)),
            ("merge queue", ("merge_group", {"merge_group": {"head_sha": "0" * 40}})),
            ("a draft's payload under another event", ("push", DRAFT[1])),
            ("pull_request_target", ("pull_request_target", DRAFT[1])),
            ("no event name", (None, DRAFT[1])),
            ("no event at all", None),
        ):
            with self.subTest(label=label):
                result = self.combined(JOBS_SKIPPED, event)
                self.assertEqual(result.combined, 1, result.combine_output)
                found = re.findall(r"(?m)^::error::test gate shards: (.*)$", result.combine_output)
                self.assertIn("the job check ended with skipped, not success", found)
                self.assertIn("the job shard ended with skipped, not success", found)
                self.assertNotIn("a draft pull request", result.combine_output)

    def test_a_draft_whose_jobs_did_not_all_skip_takes_the_usual_checks(self):
        for state in ("success", "failure", "cancelled", None):
            with self.subTest(state=state):
                jobs = dict(JOBS_SKIPPED, shard={"result": state, "outputs": {}})
                result = self.combined(jobs, DRAFT)
                self.assertEqual(result.combined, 1, result.combine_output)
                self.assertIn("::error::test gate shards: the job check ended with skipped, not success",
                              result.combine_output)
                self.assertNotIn("a draft pull request", result.combine_output)
        for jobs, problem in (
            ({}, "GO_TEST_GATE_JOBS does not hold what the workflow says of the jobs before this one"),
            ({"check": "skipped"}, "the job check ended with None, not success"),
            ({"check": {"result": "skipped"}, "shard": "skipped"}, "the job shard ended with None, not success"),
        ):
            with self.subTest(jobs=jobs):
                result = self.combined(jobs, DRAFT)
                self.assertEqual(result.combined, 1, result.combine_output)
                self.assertIn("::error::test gate shards: " + problem, result.combine_output)
                self.assertNotIn("a draft pull request", result.combine_output)

    def test_a_draft_is_refused_a_wrong_shard_file_as_any_run(self):
        # combine reads the list and the shard file before it looks at the
        # draft, so a draft whose shard file is wrong ends with status 2 too.
        for shards, reason in (("rest *\nrest gate:synth/a\n", "repeats the shard rest"),
                               ("one gate:synth/a\n", "has no line whose unit is '*'")):
            with self.subTest(shards=shards):
                result = run_shards(SHARDED, SHARDED_LIST, shards, names=[], jobs=JOBS_SKIPPED, event=DRAFT)
                self.assertEqual(result.combined, 2, result.combine_output)
                self.assertRegex(result.combine_output, r"(?m)^::error::test gate list: .*" + re.escape(reason))
                self.assertNotIn("a draft pull request", result.combine_output)

    def test_a_draft_is_refused_a_wrong_list_as_any_run(self):
        # The same holds for the list: a draft whose list is wrong ends with
        # status 2, and combine names the list's problem, not the draft.
        for listing, why in (("synth/a Test.*\n", "a pattern in place of a test name"),
                             ("synth/a TestListed\nsynth/a TestListed\n", "a repeated entry")):
            with self.subTest(why=why):
                result = run_shards(SHARDED, listing, SHARDED_SHARDS, names=[], jobs=JOBS_SKIPPED, event=DRAFT)
                self.assertEqual(result.combined, 2, result.combine_output)
                self.assertRegex(result.combine_output, r"(?m)^::error::test gate list: ")
                self.assertNotIn("a draft pull request", result.combine_output)

    def test_a_draft_whose_gate_ran_and_passed_passes_on_its_records(self):
        result = run_shards(SHARDED, SHARDED_LIST, SHARDED_SHARDS, event=DRAFT)
        self.assertEqual(result.combined, 0, result.combine_output)
        self.assertIn("test gate shards passed", result.combine_output)
        self.assertNotIn("a draft pull request", result.combine_output)


class CombineChecksThatEveryUnitRanOnce(unittest.TestCase):
    """combine passes only if every job passed and the records hold every
    unit of the plan exactly once, all passed, for this tree and list."""

    def refused(self, *problems, **arguments):
        result = run_shards(SHARDED, SHARDED_LIST, SHARDED_SHARDS, **arguments)
        self.assertEqual(result.combined, 1, result.combine_output)
        found = re.findall(r"(?m)^::error::test gate shards: (.*)$", result.combine_output)
        for problem in problems:
            self.assertIn(problem, found, result.combine_output)
        self.assertNotIn("test gate shards passed", result.combine_output)
        return found

    def test_a_job_that_did_not_succeed(self):
        for state in ("failure", "cancelled", "skipped", None):
            with self.subTest(state=state):
                jobs = dict(JOBS_PASSED, shard={"result": state, "outputs": {}})
                self.refused("the job shard ended with %s, not success" % state, jobs=jobs)

    def test_no_word_on_the_jobs(self):
        for jobs in (None, "", "[]", "{}", "not json", '{"check": "success"}'):
            with self.subTest(jobs=jobs):
                result = run_shards(SHARDED, SHARDED_LIST, SHARDED_SHARDS, jobs=jobs)
                self.assertEqual(result.combined, 1, result.combine_output)
                self.assertRegex(result.combine_output,
                                 r"(?m)^::error::test gate shards: (GO_TEST_GATE_JOBS does not "
                                 r"hold|the job check ended with None)")

    def test_a_shard_without_a_record(self):
        found = self.refused("no record of the shard two", names=["one", "rest"])
        for unit in ("observed:synth/a", "others", "still-failing-in-package:synth/a"):
            self.assertIn("the unit %s ran in no shard" % unit, found)

    def test_no_record_at_all(self):
        found = self.refused("no record of the shard one", names=[])
        self.assertIn("no record of the shard rest", found)

    def test_no_directory_of_records(self):
        # As in a cancelled run: no shard uploaded a record, so the download
        # made no directory. combine still names the jobs and the shards.
        def removed(records, module, list_path):
            shutil.rmtree(records)
        jobs = dict(JOBS_PASSED, shard={"result": "cancelled", "outputs": {}})
        found = self.refused("the job shard ended with cancelled, not success",
                             "no record of the shard one", "no record of the shard two",
                             "no record of the shard rest",
                             names=[], jobs=jobs, tamper=removed)
        self.assertEqual(
            len([p for p in found if p.startswith("the directory of the records does not exist: ")]),
            1, found)

    def test_a_unit_that_two_shards_ran(self):
        def twice(record):
            record["ran"]["gate:synth/b"] = {"passed": True, "seconds": 1}
        found = self.refused("the unit gate:synth/b ran in 2 shards: one, rest",
                             tamper=edit_record("one", twice))
        self.assertTrue(any(problem.startswith("the shard one ran ") for problem in found), found)

    def test_a_unit_that_no_shard_ran(self):
        def dropped(record):
            del record["ran"]["others"]
        self.refused("the unit others ran in no shard", tamper=edit_record("two", dropped))

    def test_a_unit_that_failed(self):
        def failed(record):
            record["ran"]["others"]["passed"] = False
        self.refused("the unit others failed in shard two", tamper=edit_record("two", failed))

    def test_a_unit_outside_the_plan(self):
        def extra(record):
            record["ran"]["gate:synth/c"] = {"passed": True, "seconds": 1}
        self.refused("the unit gate:synth/c is not in the plan", tamper=edit_record("two", extra))

    def test_records_with_different_plans(self):
        def shorter(record):
            record["plan"] = record["plan"][:-1]
        self.refused("the shards worked out different plans", tamper=edit_record("rest", shorter))

    def test_a_plan_that_all_records_share_and_the_shards_do_not_cover(self):
        def longer(record):
            record["plan"] = record["plan"] + ["gate:synth/z"]
        tamper_all = lambda records, module, list_path: [
            edit_record(name, longer)(records, module, list_path) for name in ("one", "two", "rest")]
        self.refused("the unit gate:synth/z ran in no shard", tamper=tamper_all)

    def test_a_record_of_another_tree(self):
        def commit(records, module, list_path):
            with open(os.path.join(module, "new.go"), "w") as handle:
                handle.write("package synth\n")
            for command in (["add", "-A"], ["commit", "-q", "-m", "more"]):
                subprocess.run(GIT + command, cwd=module, check=True)
        found = self.refused(tamper=commit)
        self.assertEqual(len([p for p in found if " was made for tree " in p]), 3, found)

    def test_a_record_of_another_list(self):
        def edit(records, module, list_path):
            with open(list_path, "a") as handle:
                handle.write("# a comment changes the list\n")
        found = self.refused(tamper=edit)
        self.assertEqual(len([p for p in found if " was made for list_sha256 " in p]), 3, found)

    def test_a_record_of_another_shard_file_or_pattern(self):
        def other_shards(record):
            record["shards_sha256"] = "0" * 64
        found = self.refused(tamper=edit_record("two", other_shards))
        self.assertEqual(
            [p for p in found if " was made for " in p],
            ["the record of the shard two was made for shards_sha256 %s, not %s"
             % ("0" * 64, p.split(", not ")[-1]) for p in found if " was made for " in p],
        )
        self.assertEqual(len([p for p in found if " was made for shards_sha256 " in p]), 1)

        def other_pattern(record):
            record["packages"] = "./a"
        self.refused("the record of the shard two was made for packages ./a, not ./...",
                     tamper=edit_record("two", other_pattern))

    def test_a_record_under_another_name_or_of_an_unknown_shard(self):
        def rename(records, module, list_path):
            os.rename(os.path.join(records, "two.json"), os.path.join(records, "three.json"))
        found = self.refused("three.json holds the record of the shard two", tamper=rename)
        self.assertIn("no record of the shard two", found)

        def unknown(record):
            record["shard"] = "four"
        def rename_to_four(records, module, list_path):
            edit_record("two", unknown)(records, module, list_path)
            os.rename(os.path.join(records, "two.json"), os.path.join(records, "four.json"))
        found = self.refused(tamper=rename_to_four)
        self.assertTrue(any("is the record of a shard that" in p for p in found), found)

    def test_a_file_that_is_not_a_record(self):
        broken = {
            "notes.txt": "{}",
            "empty.json": "",
            "list.json": "[]",
            "extra.json": None,
        }
        for entry, text in broken.items():
            with self.subTest(entry=entry):
                def plant(records, module, list_path, entry=entry, text=text):
                    if text is None:
                        with open(os.path.join(records, "two.json")) as handle:
                            record = json.load(handle)
                        record["extra"] = 1
                        text = json.dumps(record)
                        os.unlink(os.path.join(records, "two.json"))
                    with open(os.path.join(records, entry), "w") as handle:
                        handle.write(text)
                self.refused("%s is not a record of a shard" % entry, tamper=plant)

    def test_a_record_whose_fields_have_the_wrong_kind(self):
        changes = {
            "passed as a string": lambda r: r["ran"]["others"].update(passed="true"),
            "seconds as a boolean": lambda r: r["ran"]["others"].update(seconds=True),
            "another kind": lambda r: r.update(kind="something else"),
            "a plan of numbers": lambda r: r.update(plan=[1, 2]),
            "an outcome with more keys": lambda r: r["ran"]["others"].update(more=1),
        }
        for what, change in changes.items():
            with self.subTest(what=what):
                self.refused("two.json is not a record of a shard", tamper=edit_record("two", change))


STAND_IN_SUDO = """#!/bin/sh
# Stands in for sudo in the checks of go_test_as_root.py. It writes down its
# arguments and runs the command as the current user.
printf '%s\\n' "$*" >> "$ROOT_STEP_SELFTEST_CALLS"
[ "$1" = -n ] && [ "$2" = -- ] || exit 97
shift 2
exec "$@"
"""

# Refuses as sudo does when it would have to ask for a password.
REFUSING_SUDO = """#!/bin/sh
printf '%s\\n' "$*" >> "$ROOT_STEP_SELFTEST_CALLS"
echo "sudo: a password is required" >&2
exit 1
"""

ROOT_STEP_TESTS = """package synth

import (
	"os"
	"testing"
)

// The step empties the environment and runs in the directory of the package.
func TestPasses(t *testing.T) {
	if env := os.Environ(); len(env) != 1 || env[0] != "PATH=/usr/bin:/bin" {
		t.Fatalf("the environment is %q", env)
	}
	if _, err := os.Stat("code.go"); err != nil {
		t.Fatal(err)
	}
}

func TestAlsoPasses(t *testing.T) {
	t.Run("part", func(t *testing.T) { t.Skip("a subtest may skip") })
}

func TestSkips(t *testing.T) { t.Skip("cannot here") }

func TestFails(t *testing.T) { t.Fatal("fails") }

func TestNotListed(t *testing.T) { t.Fatal("this test must not run") }
"""


def run_root_step(listing, arguments=None, sudo=STAND_IN_SUDO):
    """Run go_test_as_root.py in a new module. Return (exit status, output, sudo calls).

    An argument "{list}" stands for the path of the list file. Every sudo
    call is one line: the arguments that the stand-in for sudo was given.
    """
    with tempfile.TemporaryDirectory() as root:
        module = os.path.join(root, "module")
        tools = os.path.join(root, "bin")
        os.makedirs(module)
        os.makedirs(tools)
        write_module(module, {"": {}}, {"root_test.go": ROOT_STEP_TESTS})
        list_path = os.path.join(root, "list.txt")
        with open(list_path, "w") as handle:
            handle.write(listing)
        calls = os.path.join(root, "calls.txt")
        with open(calls, "w"):
            pass
        with open(os.path.join(tools, "sudo"), "w") as handle:
            handle.write(sudo)
        os.chmod(os.path.join(tools, "sudo"), 0o755)
        environment = dict(os.environ)
        environment["ROOT_STEP_SELFTEST_CALLS"] = calls
        environment["PATH"] = tools + os.pathsep + environment.get("PATH", "")
        if arguments is None:
            arguments = ["{list}", "synth"]
        arguments = [list_path if argument == "{list}" else argument for argument in arguments]
        done = subprocess.run(
            [sys.executable, "-I", "-B", ROOT_STEP] + arguments,
            cwd=module,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        with open(calls) as handle:
            made = handle.read().splitlines()
        return done.returncode, done.stdout.decode("utf-8", "replace"), made


class RootStepRunsExactlyTheListedTests(unittest.TestCase):
    """go_test_as_root.py: the listed tests of one package, once, through sudo."""

    def test_listed_tests_that_pass_are_run_once_through_sudo(self):
        status, output, calls = run_root_step(
            "synth TestFails\n"
            "skips-itself synth TestPasses\n"
            "skips-itself synth TestAlsoPasses\n"
            "skips-itself synth/other TestElsewhere\n"
        )
        self.assertEqual(status, 0, output)
        self.assertIn("--- PASS: TestPasses (", output)
        self.assertIn("--- PASS: TestAlsoPasses (", output)
        self.assertIn("tests as root passed: 2 of synth", output)
        # Only what the list names for this package with "skips-itself" ran:
        # not the entry, not the test of another package, not an unlisted test.
        for name in ("TestFails", "TestNotListed", "TestSkips", "TestElsewhere"):
            self.assertNotIn("--- PASS: " + name, output)
            self.assertNotIn("--- FAIL: " + name, output)
        self.assertEqual(len(calls), 1, calls)
        self.assertRegex(
            calls[0],
            r"^-n -- /usr/bin/env -i PATH=/usr/bin:/bin \S+/package\.test "
            r"-test\.run \^\(TestPasses\|TestAlsoPasses\)\$ -test\.v -test\.count=1 -test\.timeout=10m$",
        )

    def test_a_listed_test_that_skips_itself_as_root_fails_the_step(self):
        status, output, calls = run_root_step(
            "skips-itself synth TestPasses\nskips-itself synth TestSkips\n"
        )
        self.assertEqual(status, 1, output)
        self.assertIn("::error::tests as root: TestSkips did not pass as root: SKIP", output)
        self.assertNotIn("TestPasses did not pass", output)
        self.assertNotIn("tests as root passed", output)
        self.assertEqual(len(calls), 1, calls)

    def test_a_listed_test_that_fails_as_root_fails_the_step(self):
        status, output, calls = run_root_step("skips-itself synth TestFails\n")
        self.assertEqual(status, 1, output)
        self.assertIn("::error::tests as root: TestFails did not pass as root: FAIL", output)
        self.assertIn("::error::tests as root: the test binary ended with status 1", output)

    def test_a_listed_test_that_the_package_does_not_have_fails_before_sudo(self):
        status, output, calls = run_root_step(
            "skips-itself synth TestPasses\nskips-itself synth TestAbsent\n"
        )
        self.assertEqual(status, 1, output)
        self.assertIn("the list names tests that synth does not have: TestAbsent", output)
        self.assertEqual(calls, [])

    def test_a_list_without_a_line_for_the_package_is_an_error(self):
        # Otherwise a list that lost its lines would turn the step into one
        # that runs nothing and passes.
        for listing in ("", "synth TestFails\n", "skips-itself synth/other TestElsewhere\n"):
            with self.subTest(listing=listing):
                status, output, calls = run_root_step(listing)
                self.assertEqual(status, 2, output)
                self.assertIn("so this step would run nothing", output)
                self.assertEqual(calls, [])

    def test_a_line_for_a_subtest_is_an_error(self):
        status, output, calls = run_root_step("skips-itself synth TestAlsoPasses/part\n")
        self.assertEqual(status, 2, output)
        self.assertIn("does not name a top-level test", output)
        self.assertEqual(calls, [])

    def test_a_list_that_the_gate_refuses_is_refused_here(self):
        status, output, calls = run_root_step("skips-itself synth TestPasses\nnot a line\n")
        self.assertEqual(status, 2, output)
        self.assertIn("::error::tests as root, list:", output)
        self.assertEqual(calls, [])

    def test_a_sudo_that_refuses_fails_the_step(self):
        status, output, calls = run_root_step("skips-itself synth TestPasses\n", sudo=REFUSING_SUDO)
        self.assertEqual(status, 1, output)
        self.assertIn("::error::tests as root: TestPasses reported no verdict", output)
        self.assertIn("::error::tests as root: the test binary ended with status 1", output)
        self.assertEqual(len(calls), 1, calls)

    def test_other_arguments_are_an_error(self):
        for arguments in ([], ["{list}"], ["{list}", "synth", "more"]):
            with self.subTest(arguments=arguments):
                status, output, calls = run_root_step("skips-itself synth TestPasses\n", arguments)
                self.assertEqual(status, 2, output)
                self.assertIn("usage: go_test_as_root.py LIST PACKAGE", output)
                self.assertEqual(calls, [])

    def test_only_one_passing_verdict_for_each_listed_test_is_accepted(self):
        spec = importlib.util.spec_from_file_location("go_test_as_root", ROOT_STEP)
        step = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(step)
        passed = "--- PASS: TestA (0.01s)\n"
        self.assertEqual(step.judge(["TestA"], 0, "=== RUN   TestA\n" + passed + "PASS\n"), [])
        # The verdict of a subtest is indented, and so is what a test logs.
        self.assertEqual(
            step.judge(["TestA"], 0, "    --- SKIP: TestA/part (0.00s)\n" + passed), []
        )
        self.assertEqual(
            step.judge(["TestA"], 0, "    --- PASS: TestA (0.00s)\n"), ["TestA reported no verdict"]
        )
        self.assertEqual(
            step.judge(["TestA"], 0, passed + passed), ["TestA did not pass as root: PASS, PASS"]
        )
        self.assertEqual(
            step.judge(["TestA"], 0, passed + "--- PASS: TestB (0.00s)\n"),
            ["TestB ran although the list does not name it"],
        )
        self.assertEqual(
            step.judge(["TestA"], 2, passed), ["the test binary ended with status 2"]
        )
        self.assertEqual(
            step.judge(["TestA", "TestB"], 0, passed + "--- SKIP: TestB (0.00s)\n"),
            ["TestB did not pass as root: SKIP"],
        )


MERGED_FILES = os.path.join(HERE, "merged_files_check.py")
# SHA-256 of that file as it was last reviewed. See
# test_the_check_is_the_text_that_was_reviewed.
MERGED_FILES_SHA256 = "be7abe035d3128948cb322379674d9611cb983e74db58845f435a2b6269f65f8"
# Ten lines, so that two sides can change lines far apart and git merges
# them without a conflict.
TEN_LINES = "".join("line %d\n" % number for number in range(1, 11))


def set_line(text, number, value):
    lines = text.split("\n")
    lines[number - 1] = value
    return "\n".join(lines)


def git_in(directory, *arguments):
    done = subprocess.run(GIT + list(arguments), cwd=directory, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return done.stdout.decode("utf-8").strip()


def apply_files(directory, files):
    """Write the files: a path maps to its text, to ("+x", text) for an
    executable file, to None to remove it, or to ("mv", new path) to rename
    it with git mv."""
    for path, value in files.items():
        full = os.path.join(directory, path)
        if value is None:
            git_in(directory, "rm", "-q", "--", path)
            continue
        if isinstance(value, tuple) and value[0] == "mv":
            git_in(directory, "mv", "--", path, value[1])
            continue
        executable = isinstance(value, tuple)
        if executable:
            value = value[1]
        os.makedirs(os.path.dirname(full) or directory, exist_ok=True)
        with open(full, "w") as handle:
            handle.write(value)
        os.chmod(full, 0o755 if executable else 0o644)
        git_in(directory, "add", "--", path)


def commit_files(directory, files, message):
    apply_files(directory, files)
    git_in(directory, "commit", "-q", "--allow-empty", "-m", message)
    return git_in(directory, "rev-parse", "HEAD")


class MergedFilesRepository:
    """What one case of merged_files_check.py ran on, and what came of it."""

    def __init__(self):
        self.status = None
        self.output = ""
        self.tested = None
        self.trunk = None
        self.head = None
        self.start = None


def run_merged_files(base, trunk, pull, made="squash", after=None, event_name=None,
                     event=None, moved_head=None, shallow=0, before=None, pull_ref=True,
                     directory=None, number=7, origin_gone=False):
    """Build a repository and run merged_files_check.py in a full clone of it.

    base is the files of the first commit on trunk_dev. trunk and pull are
    lists of file changes, each one commit, for trunk_dev and for the pull
    request's branch, both starting at base. made says how the commit under
    test comes about: "squash" as the merge queue makes it (git merge
    --squash, one parent: trunk_dev), "merge" as GitHub makes a pull
    request's test merge (parents trunk_dev and the head), "octopus" as a
    merge of trunk_dev, the head and one more commit, "root" as the files of
    the squash in a commit without a parent. after, when
    given, changes files of that commit again, keeping its parents, as a
    GitHub that merged otherwise would. before, when given, is called with
    the work tree before the commit under test is made, and returns the
    trunk_dev and head SHAs to use. moved_head, when given, is a change that
    moves refs/pull/7/head of origin on after the commit was made. The
    event is that of event_name for the commit, unless event is given:
    then it is called with (tested, trunk, head) and returns the event.
    pull_ref False leaves origin without refs/pull/N/head. directory, when
    given, is the folder of the clone, relative to its top, that the check
    runs in. number is the pull request's number N. shallow, when not 0, is
    the depth of the clone, which then holds only the commit under test and
    that many commits below it, less one. origin_gone points origin of the
    clone at a folder that does not exist, so that a fetch fails with an
    error of several lines. Returns a MergedFilesRepository."""
    result = MergedFilesRepository()
    with tempfile.TemporaryDirectory() as root:
        work = os.path.join(root, "work")
        os.makedirs(work)
        git_in(work, "init", "-q", "-b", "trunk_dev")
        start = commit_files(work, base, "base")
        result.start = start
        git_in(work, "checkout", "-q", "-b", "pull", start)
        for index, change in enumerate(pull):
            commit_files(work, change, "pull %d" % index)
        git_in(work, "checkout", "-q", "trunk_dev")
        for index, change in enumerate(trunk):
            commit_files(work, change, "trunk %d" % index)
        trunk_tip = git_in(work, "rev-parse", "trunk_dev")
        head = git_in(work, "rev-parse", "pull")
        if before is not None:
            trunk_tip, head = before(work)
        git_in(work, "checkout", "-q", "--detach", trunk_tip)
        if made == "squash":
            git_in(work, "merge", "-q", "--squash", head)
            git_in(work, "commit", "-q", "--allow-empty", "-m", "squash (#7)")
        elif made == "root":
            # The files of the squash, in a commit without a parent.
            git_in(work, "merge", "-q", "--squash", head)
            root_commit = git_in(work, "commit-tree", git_in(work, "write-tree"), "-m", "root")
            git_in(work, "reset", "-q", "--hard")
            git_in(work, "checkout", "-q", "--detach", root_commit)
        elif made == "octopus":
            side = commit_files(work, {"side": "side\n"}, "side")
            git_in(work, "checkout", "-q", "--detach", trunk_tip)
            git_in(work, "merge", "-q", "--no-ff", "--no-edit", head, side)
        else:
            git_in(work, "merge", "-q", "--no-ff", "--no-edit", head)
        if after is not None:
            apply_files(work, after)
            git_in(work, "commit", "-q", "--amend", "--allow-empty", "--no-edit")
        tested = git_in(work, "rev-parse", "HEAD")
        result.tested, result.trunk, result.head = tested, trunk_tip, head
        # Branches keep every commit that origin needs in its bare clone.
        git_in(work, "branch", "-f", "tested", tested)
        git_in(work, "branch", "-f", "head", head)
        pull_head = head
        if moved_head is not None:
            git_in(work, "checkout", "-q", "--detach", head)
            pull_head = commit_files(work, moved_head, "pull moved")
            git_in(work, "branch", "-f", "moved", pull_head)
        origin = os.path.join(root, "origin.git")
        git_in(root, "clone", "-q", "--bare", work, origin)
        if pull_ref:
            git_in(origin, "update-ref", "refs/pull/%d/head" % number, pull_head)
        queue = "refs/heads/gh-readonly-queue/trunk_dev/pr-%d-%s" % (number, head)
        git_in(origin, "update-ref", queue, tested)
        checkout = os.path.join(root, "checkout")
        if shallow:
            git_in(root, "clone", "-q", "--depth", str(shallow), "--branch",
                   queue[len("refs/heads/"):], "file://" + origin, checkout)
        else:
            git_in(root, "clone", "-q", "--no-checkout", origin, checkout)
            git_in(checkout, "fetch", "-q", "origin", queue)
        git_in(checkout, "checkout", "-q", "--detach", tested)
        if origin_gone:
            git_in(checkout, "remote", "set-url", "origin", os.path.join(root, "gone"))
        if event_name is None:
            event_name = "merge_group" if made == "squash" else "pull_request"
        if event is not None:
            payload = event(tested, trunk_tip, head)
        elif event_name == "merge_group":
            payload = {"action": "checks_requested", "merge_group": {
                "head_sha": tested, "head_ref": queue, "base_sha": trunk_tip,
                "base_ref": "refs/heads/trunk_dev"}}
        else:
            payload = {"action": "synchronize", "number": number, "pull_request": {
                "number": number, "base": {"ref": "trunk_dev", "sha": trunk_tip},
                "head": {"ref": "pull", "sha": head}}}
        event_path = os.path.join(root, "event.json")
        with open(event_path, "wb") as handle:
            if isinstance(payload, bytes):
                handle.write(payload)
            elif isinstance(payload, str):
                handle.write(payload.encode("utf-8"))
            else:
                handle.write(json.dumps(payload).encode("utf-8"))
        done = subprocess.run(
            [sys.executable, "-I", "-B", MERGED_FILES, event_name, event_path, "trunk_dev"],
            cwd=os.path.join(checkout, directory or ""), stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        result.status = done.returncode
        result.output = done.stdout.decode("utf-8", "replace")
    return result


class MergedFilesCheckHoldsTheCommitToThePullRequestsFiles(unittest.TestCase):
    """merged_files_check.py: the commit under test is the pull request's own
    files, as they are at its head, on the commit it was put on."""

    NEXT = "sync the pull request with trunk_dev and get the sync checked"

    def assertPasses(self, result):
        self.assertEqual(result.status, 0, result.output)
        self.assertNotIn("::error::", result.output)

    def assertFailsOn(self, result, *problems):
        self.assertEqual(result.status, 1, result.output)
        found = [line[len("merged files: "):] for line in result.output.split("\n")
                 if line.startswith("merged files: ") and ": the commit under test " in line]
        self.assertEqual(found, list(problems), result.output)
        errors = [line for line in result.output.split("\n") if line.startswith("::error::")]
        self.assertEqual(len(errors), 1, result.output)
        self.assertTrue(errors[0].endswith("; " + self.NEXT), errors[0])
        first = problems[0].rsplit(": the commit under test ", 1)[0]
        self.assertIn("(%d paths differ, first %s)" % (len(problems), first), errors[0])

    NOT_HELD = "%s: the commit under test does not hold the pull request's version"
    BEYOND = "%s: the commit under test changes a file that the pull request does not change"

    def test_the_queue_commit_of_the_pull_requests_files_on_a_moved_branch_passes(self):
        result = run_merged_files(
            {"a": "a\n", "b": "b\n", "dir/kept": "kept\n"},
            [{"a": "a on trunk_dev\n", "t": "new on trunk_dev\n"}],
            [{"b": "b of the pull request\n", "dir/c": "c\n"}, {"dir/c": "c, second commit\n"}],
        )
        self.assertPasses(result)
        self.assertIn(
            "merged files: commit %s is %s with the 2 paths that pull request #7 changes since "
            % (result.tested, result.trunk), result.output)
        # The pull request's paths are counted from the merge base, the
        # first commit, not from the tip of trunk_dev.
        self.assertIn("changes since %s, as they are at its head %s\n"
                      % (result.start, result.head), result.output)
        self.assertIn("its ref names %s; the head of the pull request is %s"
                      % (result.head, result.head), result.output)

    def test_a_pull_request_number_of_several_digits_is_read_whole(self):
        for made in ("squash", "merge"):
            with self.subTest(made=made):
                result = run_merged_files(
                    {"a": "a\n", "b": "b\n"}, [{"a": "a2\n"}], [{"b": "b2\n"}], made=made,
                    number=116)
                self.assertPasses(result)
                self.assertIn(" with the 1 paths that pull request #116 changes since ",
                              result.output)

    def test_the_test_merge_of_a_pull_request_into_the_branch_passes(self):
        result = run_merged_files(
            {"a": "a\n", "b": "b\n"},
            [{"a": "a on trunk_dev\n"}],
            [{"b": "b of the pull request\n"}],
            made="merge",
        )
        self.assertPasses(result)
        self.assertIn("merged files: test merge %s of pull request #7 on %s"
                      % (result.tested, result.trunk), result.output)

    def test_a_queue_commit_made_with_the_merge_method_passes_on_its_first_parent(self):
        # The queue of trunk_dev squashes; a merge commit, with the head as
        # its second parent, is checked against its first parent all the same.
        result = run_merged_files(
            {"a": "a\n", "b": "b\n"}, [{"a": "a on trunk_dev\n"}], [{"b": "b2\n"}],
            made="merge", event_name="merge_group")
        self.assertPasses(result)
        self.assertIn("merge group %s of pull request #7 on %s;" % (result.tested, result.trunk),
                      result.output)

    def test_a_file_that_both_sides_changed_fails_in_the_queue_and_in_the_test_merge(self):
        for made in ("squash", "merge"):
            with self.subTest(made=made):
                result = run_merged_files(
                    {"f": TEN_LINES, "g": "g\n"},
                    [{"f": set_line(TEN_LINES, 1, "first line on trunk_dev")}],
                    [{"f": set_line(TEN_LINES, 10, "last line of the pull request"),
                      "g": "g of the pull request\n"}],
                    made=made,
                )
                self.assertFailsOn(result, self.NOT_HELD % "f")

    def test_files_that_the_two_sides_changed_side_by_side_in_one_folder_pass(self):
        # Paths are files, not folders: a folder that both sides changed,
        # each in a file of its own, is no file that both changed.
        result = run_merged_files(
            {"dir/x": "x\n", "dir/y": "y\n", "dir/sub/z": "z\n"},
            [{"dir/x": "x on trunk_dev\n", "dir/sub/t": "t\n"}],
            [{"dir/y": "y of the pull request\n", "dir/sub/z": None}],
        )
        self.assertPasses(result)
        self.assertIn(" with the 2 paths that pull request #7 changes since ", result.output)

    def test_a_file_that_both_sides_changed_the_same_way_passes(self):
        # The pull request's version holds the change of trunk_dev, so the
        # merge is the pull request's version.
        both = set_line(TEN_LINES, 1, "the same first line")
        result = run_merged_files(
            {"f": TEN_LINES},
            [{"f": both}],
            [{"f": set_line(both, 10, "last line of the pull request")}],
        )
        self.assertPasses(result)

    def test_a_change_beyond_the_pull_request_fails(self):
        result = run_merged_files(
            {"a": "a\n", "b": "b\n"}, [{"a": "a on trunk_dev\n"}], [{"b": "b2\n"}],
            after={"extra": "not in the pull request\n", "a": "a changed again\n"},
        )
        self.assertFailsOn(result, self.BEYOND % "a", self.BEYOND % "extra")

    def test_a_file_of_the_pull_request_with_other_bytes_or_another_mode_fails(self):
        for after in ({"b": "b, other bytes\n"}, {"b": ("+x", "b2\n")}):
            with self.subTest(after=after):
                result = run_merged_files(
                    {"a": "a\n", "b": "b\n"}, [], [{"b": "b2\n"}], after=after)
                self.assertFailsOn(result, self.NOT_HELD % "b")
        # The pull request changes only the mode of a file.
        result = run_merged_files(
            {"a": "a\n", "s": "script\n"}, [], [{"s": ("+x", "script\n")}],
            after={"s": "script\n"})
        self.assertFailsOn(result, self.NOT_HELD % "s")
        self.assertPasses(run_merged_files(
            {"a": "a\n", "s": "script\n"}, [{"a": "a2\n"}], [{"s": ("+x", "script\n")}]))

    def test_a_file_that_the_pull_request_removes_or_renames_must_be_absent(self):
        for change in ({"b": None}, {"b": ("mv", "d")}):
            with self.subTest(change=change):
                self.assertPasses(run_merged_files(
                    {"a": "a\n", "b": "b\n"}, [{"a": "a2\n"}], [change]))
                result = run_merged_files(
                    {"a": "a\n", "b": "b\n"}, [{"a": "a2\n"}], [change], after={"b": "b\n"})
                self.assertFailsOn(result, self.NOT_HELD % "b")

    def test_the_head_is_fetched_from_origin_so_a_moved_head_fails(self):
        result = run_merged_files(
            {"a": "a\n", "b": "b\n"}, [], [{"b": "b2\n"}], moved_head={"b": "b3\n"})
        self.assertFailsOn(result, self.NOT_HELD % "b")
        self.assertNotIn("the head of the pull request is %s\n" % result.head, result.output)

    def test_a_file_of_trunk_dev_that_the_commit_drops_fails(self):
        # "Every other path has its entry in Q" also holds for a removal.
        for dropped in ("t", "a"):
            with self.subTest(dropped=dropped):
                result = run_merged_files(
                    {"a": "a\n", "b": "b\n", "t": "t\n"}, [{"a": "a on trunk_dev\n"}],
                    [{"b": "b2\n"}], after={dropped: None})
                self.assertFailsOn(result, self.BEYOND % dropped)

    def test_a_file_that_only_trunk_dev_changed_keeps_its_trunk_dev_entry(self):
        # "Every other path has its entry in Q", not the entry of the merge
        # base: a commit that undoes the change of trunk_dev (bytes, removal,
        # mode) fails.
        for trunk, after in (({"a": "a on trunk_dev\n"}, {"a": "a\n"}),
                             ({"a": None}, {"a": "a\n"}),
                             ({"a": ("+x", "a\n")}, {"a": "a\n"})):
            for made in ("squash", "merge"):
                with self.subTest(trunk=trunk, made=made):
                    result = run_merged_files(
                        {"a": "a\n", "b": "b\n"}, [trunk], [{"b": "b2\n"}], made=made,
                        after=after)
                    self.assertFailsOn(result, self.BEYOND % "a")

    def test_an_error_of_several_lines_stays_in_its_one_error_line(self):
        # GitHub's runner reads %0A in the text of an ::error:: line as a
        # line break of the annotation, so git's error of several lines
        # stays in it, and nothing of it goes to lines of its own.
        result = run_merged_files({"a": "a\n"}, [], [{"a": "a2\n"}], origin_gone=True)
        self.assertEqual(result.status, 1, result.output)
        lines = result.output.rstrip("\n").split("\n")
        self.assertEqual(len(lines), 1, result.output)
        self.assertTrue(lines[0].startswith("::error::merged files: git fetch "), lines[0])
        self.assertIn("%0A", lines[0])
        self.assertNotIn("\r", lines[0])

    def test_a_git_command_that_fails_fails_the_check_and_names_it(self):
        result = run_merged_files({"a": "a\n"}, [], [{"a": "a2\n"}], pull_ref=False)
        self.assertEqual(result.status, 1, result.output)
        errors = [line for line in result.output.split("\n") if line.startswith("::error::")]
        self.assertEqual(len(errors), 1, result.output)
        self.assertTrue(errors[0].startswith(
            "::error::merged files: git fetch --no-tags --quiet origin "
            "+refs/pull/7/head:refs/merged-files-check/head ended with status "), errors[0])

    def test_odd_path_names_are_judged_and_shown_on_one_line(self):
        # A name may hold a tab, a newline, a backslash, a quote, a colon and
        # a space, and letters outside ASCII. Bytes that are not UTF-8 are
        # left out: the file system of macOS refuses them.
        names = ["tab\tname", "new\nline", "back\\slash", "quote\"name", "colon: name",
                 "space name", "\u00e4-umlaut"]
        shown = {"tab\tname": "tab\\tname", "new\nline": "new\\nline",
                 "back\\slash": "back\\\\slash"}
        added = dict((name, "added\n") for name in names)
        result = run_merged_files({"a": "a\n"}, [{"a": "a2\n"}], [added])
        self.assertPasses(result)
        self.assertIn(" with the 7 paths that pull request #7 changes since ", result.output)
        both = dict((name, TEN_LINES) for name in names)
        result = run_merged_files(
            dict(both, a="a\n"),
            [dict((name, set_line(TEN_LINES, 1, "trunk_dev")) for name in names)],
            [dict((name, set_line(TEN_LINES, 10, "pull request")) for name in names)])
        ordered = sorted(names, key=lambda name: name.encode("utf-8"))
        self.assertFailsOn(result, *[self.NOT_HELD % shown.get(name, name) for name in ordered])

    def test_a_percent_sign_in_a_path_is_written_for_the_runner_in_the_error_line(self):
        # The log line shows the path as it is; the ::error:: line writes %
        # as %25, which GitHub's runner reads back as %. Unescaped, "a%0Ab"
        # would show in the annotation as two lines, "a" and "b".
        names = ["a%0Ab", "a%25b"]
        result = run_merged_files(
            dict((name, TEN_LINES) for name in names),
            [dict((name, set_line(TEN_LINES, 1, "trunk_dev")) for name in names)],
            [dict((name, set_line(TEN_LINES, 10, "pull request")) for name in names)])
        self.assertEqual(result.status, 1, result.output)
        self.assertIn("merged files: a%0Ab: the commit under test does not hold", result.output)
        self.assertIn("merged files: a%25b: the commit under test does not hold", result.output)
        errors = [line for line in result.output.split("\n") if line.startswith("::error::")]
        self.assertEqual(len(errors), 1, result.output)
        self.assertIn("(2 paths differ, first a%250Ab); sync the pull request with trunk_dev "
                      "and get the sync checked", errors[0])

    def test_the_text_of_an_error_line_is_written_as_the_runner_reads_it(self):
        # emit() writes %, CR and LF of an ::error:: line's text as %25, %0D
        # and %0A, which GitHub's runner reads back; other lines as they are.
        spec = importlib.util.spec_from_file_location("merged_files_check", MERGED_FILES)
        check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check)
        for text, written in (
            ("::error::a\rb\nc%0Ad", "::error::a%0Db%0Ac%250Ad\n"),
            ("merged files: a\rb%", "merged files: a\rb%\n"),
        ):
            with self.subTest(text=text):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    check.emit(text)
                self.assertEqual(out.getvalue(), written)

    def test_a_path_is_shown_with_each_byte_that_is_not_text_escaped(self):
        # File names that macOS refuses (bytes that are not UTF-8) cannot be
        # made in a test repository there, so the function that shows a path
        # is called directly.
        spec = importlib.util.spec_from_file_location("merged_files_check", MERGED_FILES)
        check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check)
        for path, shown in (
            (b"plain/name.go", "plain/name.go"),
            (b"back\\slash", "back\\\\slash"),
            (b"tab\tnew\nline", "tab\\tnew\\nline"),
            (b"\x00\x01\x08\x0b\x0d\x1b\x1f", "\\x00\\x01\\x08\\x0b\\x0d\\x1b\\x1f"),
            (b"del\x7f", "del\\x7f"),
            # C1 controls (U+0080-U+009F) as \\uNNNN, so that \\xNN at 80 and
            # above always names a byte that is not UTF-8; U+00A0 is no control.
            (b"nel\xc2\x85x \xc2\x80 \xc2\x9f \xc2\xa0", "nel\\u0085x \\u0080 \\u009f \u00a0"),
            (b"\x85-byte", "\\x85-byte"),
            # Format characters and the line and paragraph separators: a
            # right-to-left override would show the path in another order.
            ("rlo\u202egp.exe".encode("utf-8"), "rlo\\u202egp.exe"),
            ("zero\u200bwidth\ufeff".encode("utf-8"), "zero\\u200bwidth\\ufeff"),
            ("ls\u2028ps\u2029".encode("utf-8"), "ls\\u2028ps\\u2029"),
            ("\U000e0001tag".encode("utf-8"), "\\U000e0001tag"),
            (b"\xc3\xa4-umlaut \xe2\x82\xac", "\u00e4-umlaut \u20ac"),
            (b"latin1-\xe4", "latin1-\\xe4"),
            (b"cut-\xc3", "cut-\\xc3"),
            (b"\xff\x80", "\\xff\\x80"),
        ):
            with self.subTest(path=path):
                self.assertEqual(check.shown(path), shown)

    def test_the_check_reads_the_whole_tree_from_a_folder_of_the_clone(self):
        result = run_merged_files(
            {"a": "a\n", "dir/b": "b\n"}, [{"a": "a2\n"}], [{"dir/b": "b2\n"}],
            after={"a": "a3\n"}, directory="dir")
        self.assertFailsOn(result, self.BEYOND % "a")

    def test_the_check_is_the_text_that_was_reviewed(self):
        # The step runs the check as it is in the commit under test. Held as
        # a whole, two changes of it cannot merge without a conflict on this
        # line, so the check never judges an unreviewed merge of itself.
        with open(MERGED_FILES, "rb") as handle:
            found = hashlib.sha256(handle.read()).hexdigest()
        self.assertEqual(
            found, MERGED_FILES_SHA256,
            "%s is not the text that was reviewed. If the edit is intended, review the whole "
            "file and set MERGED_FILES_SHA256 in %s to %s"
            % (os.path.basename(MERGED_FILES), os.path.basename(__file__), found))

    def test_two_merge_bases_fail(self):
        def criss_cross(work):
            # x and y each merge the other's first commit: their merge bases
            # are both of those commits.
            start = git_in(work, "rev-list", "--max-parents=0", "HEAD")
            git_in(work, "checkout", "-q", "-b", "x", start)
            x1 = commit_files(work, {"x": "x\n"}, "x1")
            git_in(work, "checkout", "-q", "-b", "y", start)
            y1 = commit_files(work, {"y": "y\n"}, "y1")
            git_in(work, "checkout", "-q", "x")
            git_in(work, "merge", "-q", "--no-ff", "--no-edit", y1)
            git_in(work, "checkout", "-q", "y")
            git_in(work, "merge", "-q", "--no-ff", "--no-edit", x1)
            commit_files(work, {"b": "b of the pull request\n"}, "pull")
            return git_in(work, "rev-parse", "x"), git_in(work, "rev-parse", "y")

        result = run_merged_files({"a": "a\n", "b": "b\n"}, [], [], before=criss_cross)
        self.assertEqual(result.status, 1, result.output)
        self.assertIn(
            "::error::merged files: %s and the head %s of pull request #7 have 2 merge bases, "
            "not one; %s\n" % (result.trunk, result.head, self.NEXT), result.output)

    def test_a_merge_group_commit_without_a_parent_fails(self):
        result = run_merged_files({"a": "a\n"}, [], [{"a": "a2\n"}], made="root",
                                  event_name="merge_group")
        self.assertEqual(result.status, 1, result.output)
        self.assertIn("::error::merged files: the commit of the merge group %s has no parent\n"
                      % result.tested, result.output)

    def test_a_shallow_checkout_is_refused(self):
        # In the queue (squash) and in the test merge of a pull request; at
        # depth 1, where the commit under test has no parent in the clone,
        # and at depth 3, where its parents are there but not the history
        # below them.
        for made, depth in (("squash", 1), ("merge", 1), ("squash", 3), ("merge", 3)):
            with self.subTest(made=made, depth=depth):
                result = run_merged_files({"a": "a\n"}, [{"a": "a2\n"}, {"t": "t\n"}],
                                          [{"b": "b\n"}, {"b": "b2\n"}], made=made,
                                          shallow=depth)
                self.assertEqual(result.status, 1, result.output)
                self.assertIn("::error::merged files: the repository is shallow; check out the "
                              "full history (fetch-depth: 0)\n", result.output)

    def test_head_has_to_be_the_commit_that_the_event_names(self):
        def other_group(tested, trunk, head):
            return {"merge_group": {
                "head_sha": trunk, "head_ref": "refs/heads/gh-readonly-queue/trunk_dev/pr-7-" + head,
                "base_sha": trunk, "base_ref": "refs/heads/trunk_dev"}}
        result = run_merged_files({"a": "a\n"}, [], [{"a": "a2\n"}], event=other_group,
                                  event_name="merge_group")
        self.assertEqual(result.status, 1, result.output)
        self.assertIn("::error::merged files: HEAD %s is not the commit of the merge group\n"
                      % result.tested, result.output)

        # Q is the parent of the commit under test, not the event's base_sha:
        # with base_sha naming another commit the check still passes.
        def other_base(tested, trunk, head):
            return {"merge_group": {
                "head_sha": tested, "head_ref": "refs/heads/gh-readonly-queue/trunk_dev/pr-7-" + head,
                "base_sha": head, "base_ref": "refs/heads/trunk_dev"}}
        result = run_merged_files({"a": "a\n", "b": "b\n"}, [{"a": "a2\n"}], [{"b": "b2\n"}],
                                  event=other_base, event_name="merge_group")
        self.assertPasses(result)
        self.assertIn("merged files: commit %s is %s with" % (result.tested, result.trunk),
                      result.output)

        # The whole SHA counts: one that differs only in its last digit fails.
        def last_digit(tested, trunk, head):
            return {"merge_group": {
                "head_sha": tested[:-1] + ("0" if tested[-1] != "0" else "1"),
                "head_ref": "refs/heads/gh-readonly-queue/trunk_dev/pr-7-" + head,
                "base_sha": trunk, "base_ref": "refs/heads/trunk_dev"}}
        result = run_merged_files({"a": "a\n"}, [], [{"a": "a2\n"}], event=last_digit,
                                  event_name="merge_group")
        self.assertEqual(result.status, 1, result.output)
        self.assertIn("::error::merged files: HEAD %s is not the commit of the merge group\n"
                      % result.tested, result.output)

        # In a pull_request run too, Q is the first parent of the test merge,
        # not pull_request.base.sha.
        def other_base_sha(tested, trunk, head):
            return {"pull_request": {"number": 7, "base": {"ref": "trunk_dev", "sha": head},
                                     "head": {"sha": head}}}
        result = run_merged_files({"a": "a\n", "b": "b\n"}, [{"a": "a2\n"}], [{"b": "b2\n"}],
                                  made="merge", event=other_base_sha, event_name="pull_request")
        self.assertPasses(result)
        self.assertIn("merged files: commit %s is %s with" % (result.tested, result.trunk),
                      result.output)

        def other_head(tested, trunk, head):
            return {"pull_request": {"number": 7, "base": {"ref": "trunk_dev"},
                                     "head": {"sha": trunk}}}
        for made in ("merge", "squash"):
            with self.subTest(made=made):
                result = run_merged_files({"a": "a\n"}, [], [{"a": "a2\n"}], made=made,
                                          event=other_head, event_name="pull_request")
                self.assertEqual(result.status, 1, result.output)
                self.assertIn("::error::merged files: HEAD %s is not a merge of the head %s of "
                              "pull request #7\n" % (result.tested, result.trunk), result.output)
        # A merge of more than the head is no test merge of it.
        result = run_merged_files({"a": "a\n"}, [], [{"a": "a2\n"}], made="octopus")
        self.assertEqual(result.status, 1, result.output)
        self.assertIn("::error::merged files: HEAD %s is not a merge of the head %s of "
                      "pull request #7\n" % (result.tested, result.head), result.output)

    def test_push_runs_and_other_branches_have_nothing_to_check(self):
        result = run_merged_files({"a": "a\n"}, [], [{"a": "a2\n"}], event_name="push",
                                  event=lambda tested, trunk, head: "not read")
        self.assertPasses(result)
        self.assertIn("merged files: push run; no pull request, nothing to check\n", result.output)

        def into_main(tested, trunk, head):
            return {"pull_request": {"number": 7, "base": {"ref": "main"}, "head": {"sha": head}}}
        result = run_merged_files({"a": "a\n"}, [], [{"a": "a2\n"}], made="merge",
                                  event=into_main, event_name="pull_request", after={"a": "x\n"})
        self.assertPasses(result)
        self.assertIn("merged files: pull request #7 into main, not trunk_dev; nothing to check\n",
                      result.output)

        for base in ("feature/trunk_dev", "claude/fix", "trunk_dev2"):
            with self.subTest(base=base):
                result = run_merged_files(
                    {"a": "a\n"}, [], [{"a": "a2\n"}], made="merge", event_name="pull_request",
                    after={"a": "x\n"}, event=lambda tested, trunk, head: {"pull_request": {
                        "number": 7, "base": {"ref": base}, "head": {"sha": head}}})
                self.assertPasses(result)
                self.assertIn("merged files: pull request #7 into %s, not trunk_dev; nothing to "
                              "check\n" % base, result.output)

    def test_an_event_or_arguments_not_as_described_are_refused(self):
        sha = "0" * 40
        group = {"head_sha": sha, "base_sha": sha, "base_ref": "refs/heads/trunk_dev",
                 "head_ref": "refs/heads/gh-readonly-queue/trunk_dev/pr-7-" + sha}
        request = {"number": 7, "base": {"ref": "trunk_dev"}, "head": {"sha": sha}}
        cases = [
            ("workflow_dispatch", {}, "event 'workflow_dispatch' is not one this check knows"),
            ("merge_group", "{", "cannot read the event file "),
            # GitHub writes the event as UTF-8; other bytes are not read.
            ("merge_group", b'{"merge_group": {"head_ref": "\xff"}}', "cannot read the event file "),
            ("merge_group", {}, "the event has no merge_group.head_ref"),
            ("merge_group", {"merge_group": dict(group, head_ref="refs/heads/trunk_dev")},
             "merge_group.head_ref does not name a pull request: 'refs/heads/trunk_dev'"),
            ("merge_group", {"merge_group": dict(
                group, head_ref="refs/heads/gh-readonly-queue/trunk_dev/pr-07-" + sha)},
             "merge_group.head_ref does not name a pull request"),
            ("merge_group", {"merge_group": dict(group, head_sha="HEAD")},
             "merge_group.head_sha of the event is not a commit SHA: 'HEAD'"),
            ("merge_group", {"merge_group": dict(group, base_ref=None)},
             "merge_group.base_ref of the event is not a string"),
            # A merge group for any branch but trunk_dev is refused, also one
            # whose base_ref is only spelled otherwise, and one that a queue
            # of another branch made.
            ("merge_group", {"merge_group": dict(group, base_ref="trunk_dev")},
             "merge_group.base_ref is 'trunk_dev', not 'refs/heads/trunk_dev'; teach this check "
             "the queue of that branch before the workflow runs for it"),
            ("merge_group", {"merge_group": dict(group, base_ref="refs/heads/trunk_dev\n")},
             "merge_group.base_ref is 'refs/heads/trunk_dev\\n', not"),
            ("merge_group", {"merge_group": dict(group, base_ref="refs/heads/trunk_dev/")},
             "merge_group.base_ref is 'refs/heads/trunk_dev/', not"),
            ("merge_group", {"merge_group": dict(group, base_ref="refs/heads//trunk_dev")},
             "merge_group.base_ref is 'refs/heads//trunk_dev', not"),
            ("merge_group", {"merge_group": dict(
                group, base_ref="refs/heads/main",
                head_ref="refs/heads/gh-readonly-queue/main/pr-7-" + sha)},
             "merge_group.base_ref is 'refs/heads/main', not"),
            ("merge_group", {"merge_group": dict(
                group, head_ref="refs/heads/gh-readonly-queue/main/pr-7-" + sha)},
             "merge_group.head_ref does not name a pull request"),
            ("merge_group", {"merge_group": dict(
                group, head_ref="refs/heads/gh-readonly-queue/trunk_dev/pr-7-" + sha[1:])},
             "merge_group.head_ref does not name a pull request"),
            ("merge_group", {"merge_group": dict(
                group, head_ref="x" + group["head_ref"])},
             "merge_group.head_ref does not name a pull request"),
            ("merge_group", {"merge_group": dict(group, head_sha=sha + "0")},
             "merge_group.head_sha of the event is not a commit SHA"),
            ("merge_group", {"merge_group": dict(group, head_sha=sha + "x")},
             "merge_group.head_sha of the event is not a commit SHA"),
            ("pull_request", {"pull_request": dict(request, number=0)},
             "pull_request.number of the event is not a pull request number"),
            ("pull_request", {"pull_request": dict(request, head={"sha": "A" * 40})},
             "pull_request.head.sha of the event is not a commit SHA"),
            ("pull_request", {"pull_request": dict(request, number="7")},
             "pull_request.number of the event is not a pull request number"),
            ("pull_request", {"pull_request": dict(request, number=True)},
             "pull_request.number of the event is not a pull request number"),
            ("pull_request", {"pull_request": {"number": 7, "head": {"sha": sha}}},
             "the event has no pull_request.base.ref"),
            # base_ref is read under merge_group only, never from the top level.
            ("merge_group", {"base_ref": "refs/heads/trunk_dev",
                             "merge_group": dict(group, base_ref="refs/heads/main")},
             "merge_group.base_ref is 'refs/heads/main', not"),
            # A value on the way that is not an object.
            ("merge_group", {"merge_group": "head_ref"}, "the event has no merge_group.head_ref"),
            ("pull_request", {"pull_request": dict(request, base=["ref"])},
             "the event has no pull_request.base.ref"),
            ("pull_request", {"pull_request": dict(request, head="sha")},
             "the event has no pull_request.head.sha"),
        ]
        for event_name, payload, message in cases:
            with self.subTest(event_name=event_name, payload=payload):
                result = run_merged_files({"a": "a\n"}, [], [{"a": "a2\n"}], event_name=event_name,
                                          event=lambda tested, trunk, head: payload
                                          if isinstance(payload, (str, bytes))
                                          else json.dumps(payload))
                self.assertEqual(result.status, 2, result.output)
                self.assertIn("::error::merged files, event: " + message, result.output)
        # BRANCH names the queue whose refs the check reads, taken literally.
        # A ref of the queue of BRANCH passes the event checks and fails only
        # later, here for want of a repository (status 1); a ref of another
        # queue is refused (status 2).
        other = dict(group, base_ref="refs/heads/release/1.2")
        for head_ref, status in (
            ("refs/heads/gh-readonly-queue/release/1.2/pr-7-" + sha, 1),
            ("refs/heads/gh-readonly-queue/trunk_dev/pr-7-" + sha, 2),
            ("refs/heads/gh-readonly-queue/release/1x2/pr-7-" + sha, 2),
        ):
            with self.subTest(head_ref=head_ref), tempfile.TemporaryDirectory() as empty:
                path = os.path.join(empty, "event.json")
                with open(path, "w") as handle:
                    json.dump({"merge_group": dict(other, head_ref=head_ref)}, handle)
                done = subprocess.run(
                    [sys.executable, "-I", "-B", MERGED_FILES, "merge_group", path, "release/1.2"],
                    cwd=empty, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                self.assertEqual(done.returncode, status, done.stdout)
                if status == 2:
                    self.assertIn(b"::error::merged files, event: merge_group.head_ref does not "
                                  b"name a pull request", done.stdout)
                else:
                    self.assertIn(b"::error::merged files: ", done.stdout)
        for branch in ("trunk_dev", "release/1.2", "a"):
            with self.subTest(branch=branch):
                done = subprocess.run(
                    [sys.executable, "-I", "-B", MERGED_FILES, "push", "event.json", branch],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                self.assertEqual(done.returncode, 0, done.stdout)
        for arguments in ([], ["push", "event.json"], ["push", "event.json", "trunk_dev", "x"],
                          ["push", "event.json", "-trunk"], ["push", "event.json", "trunk dev"],
                          ["push", "event.json", ""], ["push", "event.json", ".trunk"]):
            with self.subTest(arguments=arguments):
                done = subprocess.run([sys.executable, "-I", "-B", MERGED_FILES] + arguments,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                self.assertEqual(done.returncode, 2, done.stdout)
                self.assertIn(b"::error::merged files, event: ", done.stdout)


def workflow_jobs(raw, keys_only=False):
    """Return the jobs of a workflow file: each job's id with the lines of its
    block, stripped, in file order. A job is a key indented by two spaces
    under the top-level key "jobs:", as the workflows of this repository
    write it; the hash of the whole file holds every other spelling. With
    keys_only, a job keeps only the lines that are keys of the job itself,
    indented by four spaces: a key of a step, or of another key of the job,
    is indented further, so the same text at another level does not count."""
    text = raw.decode("utf-8")
    jobs = []
    inside = False
    for line in text.split("\n"):
        if line == "jobs:":
            inside = True
            continue
        if not inside:
            continue
        if line and not line.startswith(" "):
            inside = False
            continue
        match = re.fullmatch(r"  ([A-Za-z_][\w-]*):", line)
        if match:
            jobs.append((match.group(1), []))
        elif jobs and (not keys_only or re.match(r"    [^ #]", line)):
            jobs[-1][1].append(line.strip())
    return jobs


def workflow_triggers(raw):
    """Return the lines of the block of the top-level key "on:", stripped,
    without blank lines and comments."""
    found = []
    inside = False
    for line in raw.decode("utf-8").split("\n"):
        if line == "on:":
            inside = True
            continue
        if inside and line and not line.startswith((" ", "#")):
            break
        if inside and line.strip() and not line.strip().startswith("#"):
            found.append(line.strip())
    return found


def commands_of(lines):
    """Return the commands of the "run:" lines among the given stripped lines,
    also of a step whose first key is run ("- run: ..."). The lines of a
    "run: |" block are not commands of their own; that step's command is
    "|"."""
    return [
        line[len(prefix):]
        for line in lines
        for prefix in ("run: ", "- run: ")
        if line.startswith(prefix)
    ]


def shard_names(path):
    """Return the shard names of a shard file, in file order."""
    with open(path, "rb") as handle:
        text = handle.read().decode("utf-8")
    return [
        line.split(" ")[0] for line in text.split("\n") if line and not line.startswith("#")
    ]


class WorkflowChecks:
    """What both workflows that run the gate share. The classes below set
    the workflow file, its reviewed SHA-256, its shard file, the name of its
    required check, its events, the shards that its job check runs, if any,
    and the time limit of each job in minutes."""

    @classmethod
    def setUpClass(cls):
        with open(cls.path, "rb") as handle:
            cls.raw = handle.read()
        cls.lines = [line.strip() for line in cls.raw.decode("utf-8").split("\n")]
        cls.jobs = workflow_jobs(cls.raw)
        cls.job = dict(cls.jobs)

    def test_the_workflow_file_is_the_text_that_was_reviewed(self):
        # The other checks of this group read single lines. They cannot see
        # every edit that switches a step off or weakens it: a step-level
        # "env:" or "shell:", a key written in another YAML style, a changed
        # trigger or permission. So the file is held as a whole. Any edit of
        # it fails here until its value in this file is changed in the same
        # change, which puts the edit in front of whoever reviews that change.
        found = hashlib.sha256(self.raw).hexdigest()
        self.assertEqual(
            found,
            self.digest,
            "%s is not the text that was reviewed. If the edit is intended, review the "
            "whole file and set %s in %s to %s"
            % (os.path.normpath(self.path), self.digest_name, os.path.basename(__file__), found),
        )

    def test_the_workflow_runs_on_its_events(self):
        # A merge queue of trunk_dev waits for the required checks of the
        # commit that it made. A workflow without merge_group never reports
        # its check there, and the queue takes every pull request out when
        # its time is up. Each class below names its events.
        self.assertEqual(workflow_triggers(self.raw), self.triggers)
        # The same block as the file writes it: each event at the level of
        # the events, only the filters that the class names under them (a
        # branch filter under push, the types of pull_request), and nothing
        # else before the blank line that ends the block.
        self.assertIn("\non:\n" + self.trigger_block + "\n", self.raw.decode("utf-8"))

    def test_no_default_shell_or_folder_changes_how_a_run_step_runs(self):
        # "defaults: run: shell:" at the level of the workflow or of a job,
        # or "shell:" or "working-directory:" in a step, changes what every
        # command of those steps does ("shell: true {0}" makes each one pass).
        # The keys are refused at any level in the spellings that these line
        # checks know: plain, quoted, in a flow mapping and, below, a line
        # that starts with an explicit key or an escaped quoted key. Any other
        # spelling is held only by the hash of the whole file (see
        # test_the_workflow_file_is_the_text_that_was_reviewed) until a YAML
        # parser replaces these line checks.
        key = re.compile("(?:^|[\\s{,])[\"']?(?:defaults|shell|working-directory)[\"']?\\s*:")
        self.assertEqual(
            [line for line in self.lines if not line.startswith("#") and key.search(line)], []
        )
        # Nor may a line start with a key in a spelling that does not show
        # its name: an explicit key ("? shell" on one line, ": value" on the
        # next) or a quoted key written with an escape ("s\\x68ell"). The
        # workflows use neither. Such a key inside a flow mapping, after
        # another key on its line, is left to the hash of the whole file.
        hidden = re.compile(r"^(?:- )?(?:\?(?:\s|$)|[\"'][^\"']*\\)")
        self.assertEqual(
            [line for line in self.lines if not line.startswith("#") and hidden.search(line)], []
        )

    def test_every_environment_variable_is_one_that_the_self_check_names(self):
        # A variable that bash reads when it starts changes what every
        # command of a run step does, as a default shell would: BASH_ENV
        # names a file that bash runs first (its value is expanded, so it
        # can run a command itself), and BASH_FUNC_python3%% defines a
        # function python3. Set for the workflow, a job or a step, either
        # turns "python3 ..." into a command that does nothing and passes.
        # So every env: block, at any level, names only the variables that
        # this class lists, and env: is written only as a plain block key.
        # As in the test above, that holds for the spellings that a line
        # shows. Any other spelling, a variable that a step writes to
        # GITHUB_ENV, and the values of the listed variables are held by the
        # hash of the whole file (some values also by tests of their own).
        lines = self.raw.decode("utf-8").split("\n")
        key = re.compile("(?:^|[\\s{,])[\"']?env[\"']?\\s*:")
        found = []
        for number, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("#") or not key.search(stripped):
                continue
            self.assertIn(stripped, ("env:", "- env:"), line)
            depth = len(line) - len(line.lstrip()) + (2 if stripped.startswith("- ") else 0)
            for below in lines[number + 1:]:
                if not below.strip() or below.strip().startswith("#"):
                    continue
                if len(below) - len(below.lstrip()) <= depth:
                    break
                found.append(below.strip().split(":")[0])
        self.assertEqual(sorted(set(found)), sorted(self.environment))

    def test_every_action_is_pinned_to_a_full_commit_sha(self):
        uses = [line for line in self.lines if line.startswith(("uses:", "- uses:"))]
        self.assertTrue(uses)
        for line in uses:
            with self.subTest(line=line):
                self.assertRegex(line, r"^(- )?uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\S+$")

    def test_the_jobs_are_the_check_the_shards_and_the_required_check(self):
        self.assertEqual([job for job, _ in self.jobs], ["check", "shard", "test"])

    def test_no_step_may_fail_and_only_the_named_jobs_are_conditional(self):
        # No line in the plain style allows a step to fail or makes a step
        # conditional. A job is conditional only as the class names it, as a
        # key of the job itself: the required check runs whatever happened
        # before it, and the jobs of a workflow that skips its gate on a
        # draft carry exactly that condition. Other spellings are caught by
        # the hash.
        keys = dict(workflow_jobs(self.raw, keys_only=True))
        for job, lines in self.jobs:
            for line in lines:
                with self.subTest(job=job, line=line):
                    self.assertFalse(line.startswith(("continue-on-error:", "- continue-on-error:")), line)
            with self.subTest(job=job):
                conditions = self.conditions.get(job, [])
                self.assertEqual([line for line in lines if line.startswith(("if:", "- if:"))], conditions)
                self.assertEqual([line for line in keys[job] if line.startswith("if:")], conditions)
        self.assertEqual(self.conditions["test"], ["if: always()"])

    def test_the_required_check_needs_every_other_job_and_runs_whatever_happened(self):
        # A job that a workflow skips counts as passed for a required check.
        # So the required check runs after every other job, whatever happened
        # to them, and combine fails unless each of them succeeded.
        lines = self.job["test"]
        self.assertEqual(lines[0], "name: " + self.required)
        self.assertEqual(lines[1], "needs: [%s]" % ", ".join(
            job for job, _ in self.jobs if job != "test"))
        self.assertEqual(lines[2], "if: always()")
        self.assertIn("GO_TEST_GATE_JOBS: ${{ toJSON(needs) }}", lines)
        # No other job may carry the name of the required check.
        for job, other in self.jobs:
            if job != "test":
                self.assertNotIn("name: " + self.required, other)

    def test_the_jobs_run_exactly_the_shards_of_the_shard_file(self):
        # The job check runs the shards of check_shards, in the order of the
        # shard file, and the matrix of the job shard runs the others, each
        # shard once.
        matrix = [line for line in self.job["shard"] if line.startswith("shard: [")]
        self.assertEqual(len(matrix), 1, self.job["shard"])
        names = matrix[0][len("shard: ["):-1].split(", ")
        in_check = [
            line[len("GATE_SHARD: "):] for line in self.job["check"] if line.startswith("GATE_SHARD:")
        ]
        self.assertEqual(in_check, self.check_shards)
        self.assertEqual(in_check + names, shard_names(self.shards))
        self.assertEqual(
            [line for line in self.job["shard"] if line.startswith("GATE_SHARD:")],
            ["GATE_SHARD: ${{ matrix.shard }}"],
        )
        self.assertIn("fail-fast: false", self.job["shard"])

    def assertStep(self, lines, uses, inputs):
        """Assert that the stripped lines of a job hold a step of the action
        uses whose "with:" is followed directly by these inputs, in this
        order, so an input written under another step does not count. It
        cannot see the level of the last input or an input after these: the
        hash of the file holds those, as it holds the action's version."""
        step = ["with:"] + inputs
        for start in range(1, len(lines) - len(step) + 1):
            if lines[start - 1].startswith("uses: %s@" % uses) and lines[start:start + len(step)] == step:
                return
        self.fail("no step of %s with the inputs %r in a row in %r" % (uses, inputs, lines))

    def test_every_shard_keeps_its_record_and_the_required_check_reads_them(self):
        def keep(name):
            return [
                "name: gate-record-" + name,
                "path: ${{ runner.temp }}/gate-record/",
                "if-no-files-found: error",
                "retention-days: 1",
            ]

        shard = self.job["shard"]
        self.assertStep(shard, "actions/upload-artifact", keep("${{ matrix.shard }}"))
        self.assertTrue(
            commands_of(shard)[-1].endswith(' "$GATE_SHARD" "$RUNNER_TEMP/gate-record"'),
            shard,
        )
        check = self.job["check"]
        self.assertEqual(
            [line for line in check if line.startswith("name: gate-record-")],
            ["name: gate-record-" + name for name in self.check_shards],
        )
        for name in self.check_shards:
            self.assertStep(check, "actions/upload-artifact", keep(name))
        test = self.job["test"]
        self.assertStep(
            test,
            "actions/download-artifact",
            ["pattern: gate-record-*", "merge-multiple: true", "path: ${{ runner.temp }}/gate-records"],
        )
        self.assertTrue(commands_of(test)[-1].endswith(' "$RUNNER_TEMP/gate-records"'), test)

    def test_every_job_has_its_time_limit(self):
        # Each job holds the limit that its comment derives from measured
        # runs. A job that runs units of the gate needs more than the gate's
        # TIME_LIMIT, so that a hung test binary is stopped by TIME_LIMIT,
        # with the stacks of its goroutines, and not by the job limit.
        # GitHub takes timeout-minutes as the limit of a job only as a key
        # of the job itself; under a step it limits that step alone, and the
        # job gets GitHub's default of 360 minutes. So the limit is read from
        # the keys of the job, and no other line of the file may set one: a
        # step's own limit is no job limit, and one below TIME_LIMIT would
        # stop a hung test binary before the gate prints its stacks.
        found = {
            job: [line for line in keys if line.startswith("timeout-minutes:")]
            for job, keys in workflow_jobs(self.raw, keys_only=True)
        }
        self.assertEqual(
            found, {job: ["timeout-minutes: %d" % minutes] for job, minutes in self.limits.items()}
        )
        self.assertEqual(
            [line for line in self.lines if line.startswith(("timeout-minutes:", "- timeout-minutes:"))],
            ["timeout-minutes: %d" % minutes for minutes in self.limits.values()],
        )
        spec = importlib.util.spec_from_file_location("go_test_gate", GATE)
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        running = [
            job
            for job, lines in self.jobs
            if any(c.startswith("python3 -I -B .github/ci/go_test_gate.py shard ") for c in commands_of(lines))
        ]
        self.assertEqual(running, ["check", "shard"] if self.check_shards else ["shard"])
        for job in running:
            with self.subTest(job=job):
                minutes = [int(line.split(": ")[1]) for line in found[job]]
                self.assertEqual(len(minutes), 1, found[job])
                self.assertGreater(minutes[0] * 60, gate.TIME_LIMIT_SECONDS)

    def test_the_go_build_cache_is_not_restored(self):
        setups = [line for line in self.lines if "uses: actions/setup-go@" in line]
        self.assertEqual(len(setups), 2)
        self.assertEqual(
            [line for line in self.lines if line.startswith("cache:")], ["cache: false"] * 2
        )


class WorkflowKeepsWhatTheGateDependsOn(WorkflowChecks, unittest.TestCase):
    path = WORKFLOW
    digest = WORKFLOW_SHA256
    digest_name = "WORKFLOW_SHA256"
    shards = os.path.join(HERE, "gate-shards.txt")
    required = "build, vet and test"
    # Pull requests, the merge queue, and each push to trunk_dev: on Linux
    # the push run is a second run of the commit that the queue merged.
    triggers = ["pull_request:", "merge_group:", "push:", "branches:", "- trunk_dev"]
    trigger_block = "  pull_request:\n  merge_group:\n  push:\n    branches:\n      - trunk_dev\n"
    # Every job but the required check runs on every event, drafts included.
    conditions = {"test": ["if: always()"]}
    check_shards = []
    limits = {"check": 30, "shard": 200, "test": 10}
    environment = ["AWS_EC2_METADATA_DISABLED", "ENVIRONMENT_ONLY_TESTS", "GATE_SHARD", "GATE_SHARDS",
                   "GOFLAGS", "GOTOOLCHAIN", "GO_TEST_GATE_JOBS"]

    def test_the_gate_commands_are_present_in_their_jobs(self):
        self.assertEqual(
            [c for c in commands_of(self.job["check"]) if "go_test_gate" in c],
            [
                "GOOS=darwin GOARCH=arm64 python3 -I -B .github/ci/go_test_gate.py check-list "
                ".github/ci/environment-only-tests-macos.txt ./scripts/...",
                "python3 -I -B .github/ci/go_test_gate_selftest.py",
            ],
        )
        self.assertEqual(
            [c for c in commands_of(self.job["shard"]) if "go_test_gate" in c],
            [
                'python3 -I -B .github/ci/go_test_gate.py shard "$ENVIRONMENT_ONLY_TESTS" '
                './... "$GATE_SHARDS" "$GATE_SHARD" "$RUNNER_TEMP/gate-record"',
            ],
        )
        self.assertEqual(
            commands_of(self.job["test"]),
            [
                'python3 -I -B .github/ci/go_test_gate.py combine "$ENVIRONMENT_ONLY_TESTS" '
                './... "$GATE_SHARDS" "$RUNNER_TEMP/gate-records"',
            ],
        )
        for name, value in (
            ("ENVIRONMENT_ONLY_TESTS", ".github/ci/environment-only-tests.txt"),
            ("GATE_SHARDS", ".github/ci/gate-shards.txt"),
        ):
            found = [line for line in self.lines if line.startswith(name + ":")]
            self.assertEqual(found, ["%s: %s" % (name, value)] * len(found))
        for job in ("check", "shard", "test"):
            self.assertIn(
                "ENVIRONMENT_ONLY_TESTS: .github/ci/environment-only-tests.txt", self.job[job]
            )
        for job in ("shard", "test"):
            self.assertIn("GATE_SHARDS: .github/ci/gate-shards.txt", self.job[job])

    def test_the_check_job_first_holds_the_commit_to_the_pull_requests_files(self):
        command = ('python3 -I -B .github/ci/merged_files_check.py "$GITHUB_EVENT_NAME" '
                   '"$GITHUB_EVENT_PATH" trunk_dev')
        self.assertEqual(
            [found for found in commands_of(self.lines) if "merged_files_check" in found],
            [command],
        )
        self.assertEqual(commands_of(self.job["check"])[0], command)
        # It is the first step after the checkout, before any action runs.
        # Every list item of the job counts, so a step without a name (one
        # that starts "- run:", "- uses:", "- id:" ...) cannot come between.
        self.assertEqual(
            [line for line in self.job["check"] if line.startswith("- ")][:2],
            ["- name: Check out", "- name: Merged files are the pull request's own"],
        )
        # The step is its name and its command, nothing more: no key of the
        # step (shell, env, if, continue-on-error, working-directory) can
        # change what the command does or means. What the job or the
        # workflow sets around it is refused by the tests of WorkflowChecks
        # in the forms that they name.
        start = self.job["check"].index("- name: Merged files are the pull request's own")
        step = [self.job["check"][start]]
        for line in self.job["check"][start + 1:]:
            if line.startswith("- "):
                break
            if line and not line.startswith("#"):
                step.append(line)
        self.assertEqual(
            step, ["- name: Merged files are the pull request's own", "run: " + command]
        )
        # The same step as the file writes it, indentation and all. YAML folds
        # a deeper line that follows the command into it, even one that starts
        # with "- ", and even after an empty line; a comment at the indentation
        # of the steps ends it. So the command is followed by an empty line and
        # such a comment.
        self.assertIn(
            "\n      - name: Merged files are the pull request's own\n        run: %s\n\n      # "
            % command,
            self.raw.decode("utf-8"),
        )
        # That step needs the whole history. The other jobs check out only
        # the commit under test.
        self.assertEqual(
            [line for line in self.lines if line.startswith("fetch-depth:")], ["fetch-depth: 0"]
        )
        self.assertIn("fetch-depth: 0", self.job["check"])
        # ... and it belongs to the checkout step, not to a later one.
        start = self.job["check"].index("- name: Check out")
        checkout = []
        for line in self.job["check"][start + 1:]:
            if line.startswith("- "):
                break
            checkout.append(line)
        self.assertIn("fetch-depth: 0", checkout)

    def test_the_tests_as_root_follow_the_self_check_and_no_test_step_calls_sudo(self):
        commands = commands_of(self.job["check"])
        as_root = [
            'python3 -I -B .github/ci/go_test_as_root.py "$ENVIRONMENT_ONLY_TESTS" execution-substrate/' + package
            for package in ("scripts", "ags/config")
        ]
        self.assertEqual(
            [command for command in commands_of(self.lines) if "go_test_as_root" in command],
            as_root,
        )
        self.assertEqual(commands[-3:], ["python3 -I -B .github/ci/go_test_gate_selftest.py"] + as_root)
        # go_test_as_root.py calls sudo for one command. The only step that
        # calls sudo itself installs the pinned bindfs package.
        bindfs = ("sudo apt-get update && sudo apt-get install -y --no-install-recommends "
                  "bindfs=1.14.7-1.1build2")
        self.assertEqual([command for command in commands_of(self.lines) if "sudo" in command], [bindfs])
        self.assertIn(bindfs, commands_of(self.job["shard"]))

    def test_the_list_that_is_checked_is_the_one_that_the_macos_workflow_reads(self):
        # The step reads the list and the packages that go-macos.yml gives
        # its gate, for the system and the architecture of its runner.
        with open(MACOS_WORKFLOW, "rb") as handle:
            macos = {line.strip() for line in handle.read().decode("utf-8").split("\n")}
        values = {
            name: [line[len(name) + 2:] for line in macos if line.startswith(name + ": ")]
            for name in ("ENVIRONMENT_ONLY_TESTS", "TESTED_PACKAGES")
        }
        self.assertEqual({name: len(found) for name, found in values.items()},
                         {"ENVIRONMENT_ONLY_TESTS": 1, "TESTED_PACKAGES": 1})
        self.assertIn("runs-on: macos-26", macos)
        self.assertEqual(
            [c for c in commands_of(self.lines) if " check-list " in c],
            ["GOOS=darwin GOARCH=arm64 python3 -I -B .github/ci/go_test_gate.py check-list %s %s"
             % (values["ENVIRONMENT_ONLY_TESTS"][0], values["TESTED_PACKAGES"][0])],
        )

    def test_the_module_is_built_as_released_and_type_checked_for_macos(self):
        # Every release build has cgo off and is for linux/amd64 or
        # linux/arm64, and the runner builds with cgo on for its own
        # architecture alone. Some test files of the module build only on
        # macOS. The Linux runner never compiles them in the other steps, so
        # a change that breaks their build would pass. The last of these
        # steps type-checks them. It does not run them.
        builds = [
            "go build ./...",
            "CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...",
            "CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...",
            "go vet ./...",
            "GOOS=darwin GOARCH=arm64 go vet ./...",
        ]
        for commands in (commands_of(self.lines), commands_of(self.job["check"])):
            self.assertEqual(
                [command for command in commands if "go vet" in command or "go build" in command], builds
            )

    def test_only_the_named_packages_may_use_cgo(self):
        # Runs the script of the step as the runner does, in throwaway
        # modules. The builds with cgo off do not refuse the command and the
        # packages with a second version: "./..." leaves out a package whose
        # files all use cgo, and the others build from their second version.
        script = self.step_script("Only net, os/user and runtime/cgo use cgo")
        self.assertEqual(
            script,
            "set -euo pipefail\n"
            "for arch in amd64 arm64; do\n"
            "  for cgo in 1 0; do\n"
            '    packages="$(CGO_ENABLED="$cgo" GOOS=linux GOARCH="$arch" go list -deps ./...)"\n'
            '    found="$(CGO_ENABLED=1 GOOS=linux GOARCH="$arch" go list -e -f \'{{if and .CgoFiles '
            '(not (eq .ImportPath "net" "os/user" "runtime/cgo"))}}{{.ImportPath}}{{end}}\' $packages)"\n'
            '    if [ -n "$found" ]; then\n'
            "      printf '%s\\n' \"$found\"\n"
            '      echo "::error::the packages above use cgo on linux/$arch and are not on the list of '
            'this step; every release build has cgo off"\n'
            "      exit 1\n"
            "    fi\n"
            "  done\n"
            "done\n",
        )
        cgo = 'package %s\n\n// int answer(void) { return 7; }\nimport "C"\n\nvar Answer = int(C.answer())\n'
        # Every module here has a command that uses the packages on the list.
        listed = {"cmd/service/main.go": 'package main\n\nimport (\n\t_ "net"\n\t_ "os/user"\n)\n\n'
                                         'func main() {}\n'}
        # A second module, for packages that this one only imports.
        other = {"go.mod": "module synth\n\ngo 1.21\n\nrequire other v1.0.0\n\nreplace other => ./other\n",
                 "other/go.mod": "module other\n\ngo 1.21\n"}
        error = ("::error::the packages above use cgo on linux/%s and are not on the list of this step; "
                 "every release build has cgo off\n")
        for name, files, status, output in (
            ("no cgo", {}, 0, ""),
            ("a command", {"cmd/tool/main.go": cgo % "main" + "\nfunc main() {}\n"},
             1, "synth/cmd/tool\n" + error % "amd64"),
            ("a package with a second version",
             {"stub/stub.go": cgo % "stub",
              "stub/stub_without_cgo.go": "//go:build !cgo\n\npackage stub\n\nvar Answer = 0\n"},
             1, "synth/stub\n" + error % "amd64"),
            ("a package of the standard library that is not on the list",
             {"loads/loads.go": 'package loads\n\nimport _ "plugin"\n'}, 1, "plugin\n" + error % "amd64"),
            ("a package that only a file for builds without cgo imports",
             {"loads/loads.go": "//go:build cgo\n\npackage loads\n",
              "loads/loads_without_cgo.go": '//go:build !cgo\n\npackage loads\n\nimport _ "plugin"\n'},
             1, "plugin\n" + error % "amd64"),
            ("a package with the name of one on the list", {"cgo/cgo.go": cgo % "cgo"},
             1, "synth/cgo\n" + error % "amd64"),
            ("a package of another module",
             dict(other, **{"uses/uses.go": 'package uses\n\nimport _ "other/driver"\n',
                            "other/driver/driver.go": cgo % "driver"}),
             1, "other/driver\n" + error % "amd64"),
            # A package that exists only without cgo uses none.
            ("a package of another module that has files only without cgo",
             dict(other, **{
                 "uses/uses.go": 'package uses\n\nimport _ "other/driver"\n',
                 "other/driver/driver.go": "package driver\n",
                 "other/driver/driver_without_cgo.go":
                     '//go:build !cgo\n\npackage driver\n\nimport _ "other/without"\n',
                 "other/without/without.go": "//go:build !cgo\n\npackage without\n"}), 0, ""),
            ("one architecture", {"arm/arm_arm64.go": cgo % "arm", "arm/arm.go": "package arm\n"},
             1, "synth/arm\n" + error % "arm64"),
            ("another system", {"mac/mac_darwin.go": cgo % "mac", "mac/mac.go": "package mac\n"}, 0, ""),
            # Not released: no test runs in a release build.
            ("only a test", {"tested/tested.go": "package tested\n",
                             "tested/tested_test.go": 'package tested\n\nimport _ "plugin"\n'}, 0, ""),
            ("a package that is not Go", {"broken/broken.go": "no Go here\n"}, None, None),
            ("a package that is not Go without cgo",
             {"broken/code.go": "package broken\n",
              "broken/broken.go": "//go:build !cgo\n\nno Go here\n"}, None, None),
        ):
            with self.subTest(name=name):
                self.step_ends(script, dict(listed, **files), status, output)

    def test_the_builds_without_cgo_have_the_packages_that_are_tested(self):
        # Runs the script of the step as the runner does, in throwaway
        # modules. Both builds without cgo pass on every module here but the
        # last two: "./..." leaves out a package that has no file for a build.
        script = self.step_script("The builds without cgo have the packages that are tested")
        self.assertEqual(
            script,
            "set -euo pipefail\n"
            'tested="$(CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go list ./...)"\n'
            "for arch in amd64 arm64; do\n"
            '  released="$(CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go list ./...)"\n'
            '  if [ "$released" != "$tested" ]; then\n'
            "    diff <(printf '%s\\n' \"$tested\") <(printf '%s\\n' \"$released\") || true\n"
            '    echo "::error::the build for linux/$arch without cgo does not have the packages of the '
            "build that is tested; above, < marks a package that only the tested build has and > one "
            'that only the build without cgo has"\n'
            "    exit 1\n"
            "  fi\n"
            "done\n",
        )
        command = "package main\n\nfunc main() {}\n"
        error = ("::error::the build for linux/%s without cgo does not have the packages of the build that "
                 "is tested; above, < marks a package that only the tested build has and > one that only "
                 "the build without cgo has\n")
        for name, files, status, output in (
            ("the same packages", {}, 0, ""),
            ("a command for amd64", {"cmd/tool/main.go": "//go:build amd64\n\n" + command},
             1, "2d1\n< synth/cmd/tool\n" + error % "arm64"),
            ("a command for arm64", {"cmd/tool/main_arm64.go": command},
             1, "1a2\n> synth/cmd/tool\n" + error % "arm64"),
            ("a command for builds with cgo", {"cmd/tool/main.go": "//go:build cgo\n\n" + command},
             1, "2d1\n< synth/cmd/tool\n" + error % "amd64"),
            ("a command for builds without cgo", {"cmd/tool/main.go": "//go:build !cgo\n\n" + command},
             1, "1a2\n> synth/cmd/tool\n" + error % "amd64"),
            # Its other files leave the package in every build.
            ("a file for one architecture", {"cmd/service/more_arm64.go": "package main\n"}, 0, ""),
            # No build for Linux has it, so none can lack it.
            ("a command for another system", {"cmd/tool/main_darwin.go": command}, 0, ""),
            ("a package that is not Go", {"broken/broken.go": "no Go here\n"}, None, None),
            ("a package that is not Go without cgo",
             {"broken/code.go": "package broken\n",
              "broken/broken.go": "//go:build !cgo\n\nno Go here\n"}, None, None),
        ):
            with self.subTest(name=name):
                self.step_ends(script, dict({"cmd/service/main.go": command}, **files), status, output)

    def step_ends(self, script, files, status, output):
        """Run the script of a step in a throwaway module of these files and
        require its exit status and what it writes. With the status None, a go
        command has to fail on the file broken.go, and the step with it."""
        with tempfile.TemporaryDirectory() as directory:
            write_module(directory, {}, files)
            done = subprocess.run(["bash", "-e", "-c", script], cwd=directory,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if status is None:
            # go list says what is wrong, and the step fails.
            self.assertNotEqual(done.returncode, 0, done.stdout)
            self.assertEqual(done.stdout, b"")
            self.assertIn(b"broken.go", done.stderr)
        else:
            self.assertEqual((done.returncode, done.stdout.decode("utf-8")), (status, output), done.stderr)

    def step_script(self, name):
        """Return the script of the named step, as the runner runs it: the
        lines of its "run: |" block without their indentation."""
        lines = self.raw.decode("utf-8").split("\n")
        self.assertEqual(lines.count("      - name: " + name), 1)
        self.assertIn("- name: " + name, self.job["check"])
        start = lines.index("      - name: " + name)
        self.assertEqual(lines[start + 1], "        run: |")
        script = []
        for line in lines[start + 2:]:
            if not line.startswith("          "):
                break
            script.append(line[len("          "):])
        return "\n".join(script) + "\n"

    def test_every_go_file_has_to_be_as_gofmt_writes_it(self):
        # gofmt -l exits with status 0 when it would change a file, so the
        # step fails when gofmt names one, and set -e fails it when gofmt
        # exits with an error, as it does for a file that does not parse.
        self.assertEqual(
            [line for line in self.lines if "gofmt -l" in line and not line.startswith("#")],
            ['unformatted="$(gofmt -l .)"'],
        )
        self.assertEqual(
            self.step_script("Check formatting"),
            "set -euo pipefail\n"
            'unformatted="$(gofmt -l .)"\n'
            'if [ -n "$unformatted" ]; then\n'
            "  printf '%s\\n' \"$unformatted\"\n"
            '  echo "gofmt would change the files above; run gofmt -w on them."\n'
            "  exit 1\n"
            "fi\n",
        )

    def test_the_formatting_step_fails_when_gofmt_names_a_file_or_fails(self):
        # Runs the script of the step as the runner does (bash -e, the default
        # shell of a step without "shell:" on Linux) with a stand-in for gofmt
        # first on PATH, which prints what it is told to and exits with the
        # status it is told to.
        script = self.step_script("Check formatting")
        with tempfile.TemporaryDirectory() as directory:
            step = os.path.join(directory, "step.sh")
            with open(step, "w", encoding="utf-8") as handle:
                handle.write(script)
            bin_dir = os.path.join(directory, "bin")
            os.mkdir(bin_dir)
            gofmt = os.path.join(bin_dir, "gofmt")
            with open(gofmt, "w", encoding="utf-8") as handle:
                handle.write(
                    "#!/bin/sh\n"
                    '[ "$*" = "-l ." ] || { echo "unexpected arguments: $*" >&2; exit 9; }\n'
                    'printf "%s" "$GOFMT_PRINTS"\n'
                    'exit "$GOFMT_EXITS"\n'
                )
            os.chmod(gofmt, 0o755)
            for prints, exits, status, shown in (
                ("", "0", 0, ""),
                ("ars/index/index.go\n", "0", 1, "ars/index/index.go\n"),
                ("a.go\nb/c.go\n", "0", 1, "a.go\nb/c.go\n"),
                ("", "2", 2, ""),
                ("a.go\n", "2", 2, ""),
            ):
                with self.subTest(prints=prints, exits=exits):
                    environment = dict(os.environ)
                    environment["PATH"] = bin_dir + os.pathsep + environment.get("PATH", "")
                    environment["GOFMT_PRINTS"] = prints
                    environment["GOFMT_EXITS"] = exits
                    done = subprocess.run(
                        ["bash", "-e", step],
                        cwd=directory,
                        env=environment,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                    )
                    output = done.stdout.decode("utf-8")
                    self.assertEqual(done.returncode, status, (output, done.stderr))
                    if status == 1:
                        self.assertEqual(
                            output,
                            shown + "gofmt would change the files above; run gofmt -w on them.\n",
                        )
                    else:
                        self.assertEqual(output, "", done.stderr)

    def test_every_job_runs_on_the_same_linux_image(self):
        self.assertEqual(
            [line for line in self.lines if line.startswith("runs-on:")],
            ["runs-on: ubuntu-24.04"] * 3,
        )


class MacOSWorkflowKeepsWhatTheGateDependsOn(WorkflowChecks, unittest.TestCase):
    """The workflow that runs the gate on macOS, for the packages that its
    TESTED_PACKAGES names, with a list of its own."""

    path = MACOS_WORKFLOW
    digest = MACOS_WORKFLOW_SHA256
    digest_name = "MACOS_WORKFLOW_SHA256"
    shards = os.path.join(HERE, "gate-shards-macos.txt")
    required = "test on macOS"
    # Pull requests and the merge queue only. trunk_dev moves only to a
    # commit on which the queue's run passed, and a push run would test it
    # again and take macOS runners from the next pull request in the queue.
    # A pull request runs also when it is marked ready for review, on top of
    # GitHub's default types, so that a draft's skipped gate runs then.
    triggers = ["pull_request:", "types: [opened, synchronize, reopened, ready_for_review]", "merge_group:"]
    trigger_block = "  pull_request:\n    types: [opened, synchronize, reopened, ready_for_review]\n  merge_group:\n"
    # The gate's jobs are skipped for a draft pull request only, and the
    # required check runs whatever happened.
    conditions = {"check": ["if: github.event.pull_request.draft != true"],
                  "shard": ["if: github.event.pull_request.draft != true"],
                  "test": ["if: always()"]}
    # The self-check runs in the job of this shard, after it, so that a run
    # takes one macOS runner fewer.
    check_shards = ["scripts-gate"]
    limits = {"check": 200, "shard": 200, "test": 10}
    environment = ["ENVIRONMENT_ONLY_TESTS", "GATE_SHARD", "GATE_SHARDS", "GOFLAGS", "GOTOOLCHAIN",
                   "GO_TEST_GATE_JOBS", "TESTED_PACKAGES"]

    def test_the_gate_commands_are_present_in_their_jobs_for_the_named_packages(self):
        shard = (
            'python3 -I -B .github/ci/go_test_gate.py shard "$ENVIRONMENT_ONLY_TESTS" '
            '"$TESTED_PACKAGES" "$GATE_SHARDS" "$GATE_SHARD" "$RUNNER_TEMP/gate-record"'
        )
        self.assertEqual(
            [c for c in commands_of(self.job["check"]) if "go_test_gate" in c],
            [shard, "python3 -I -B .github/ci/go_test_gate_selftest.py"],
        )
        self.assertEqual([c for c in commands_of(self.job["shard"]) if "go_test_gate" in c], [shard])
        self.assertEqual(
            commands_of(self.job["test"]),
            [
                'python3 -I -B .github/ci/go_test_gate.py combine "$ENVIRONMENT_ONLY_TESTS" '
                '"$TESTED_PACKAGES" "$GATE_SHARDS" "$RUNNER_TEMP/gate-records"',
            ],
        )
        for name, value in (
            ("ENVIRONMENT_ONLY_TESTS", ".github/ci/environment-only-tests-macos.txt"),
            ("TESTED_PACKAGES", "./scripts/..."),
            ("GATE_SHARDS", ".github/ci/gate-shards-macos.txt"),
        ):
            found = [line for line in self.lines if line.startswith(name + ":")]
            self.assertEqual(found, ["%s: %s" % (name, value)] * len(found))
        for job in ("check", "shard", "test"):
            self.assertIn(
                "ENVIRONMENT_ONLY_TESTS: .github/ci/environment-only-tests-macos.txt",
                self.job[job],
            )
            self.assertIn("TESTED_PACKAGES: ./scripts/...", self.job[job])
            self.assertIn("GATE_SHARDS: .github/ci/gate-shards-macos.txt", self.job[job])

    def test_the_job_check_keeps_the_record_of_its_shard_before_the_self_check(self):
        # The record is kept whatever the self-check then finds. A failure
        # of the tests of the shard stops the job before the self-check,
        # and either failure fails the job and so the required check.
        self.assertEqual(
            [line[len("- name: "):] for line in self.job["check"] if line.startswith("- name: ")],
            [
                "Check out",
                "Set up Go from go.mod",
                "Show toolchain",
                "Download modules",
                "Verify module downloads",
                "Test",
                "Keep the record of this shard",
                "Check the test gate",
            ],
        )

    def test_the_tests_run_on_macos_and_call_no_sudo(self):
        # The self-check and the shards run on macOS. The required check runs
        # no test and no go command.
        for job, image in (("check", "macos-26"), ("shard", "macos-26"), ("test", "ubuntu-24.04")):
            self.assertEqual(
                [line for line in self.job[job] if line.startswith("runs-on:")],
                ["runs-on: " + image],
            )
        self.assertEqual([command for command in commands_of(self.lines) if "sudo" in command], [])
        self.assertEqual(
            [command for command in commands_of(self.job["test"]) if "go " in command], []
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
