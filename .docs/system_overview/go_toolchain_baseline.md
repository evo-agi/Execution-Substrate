# Go Toolchain Baseline

## 1. Current Status

Go 1.26.12 is the current Execution Substrate minimum Go version and the
supported scripted build/proof toolchain. This document describes current
repository behavior only with the implementation that raises `go.mod` to
`go 1.26.12`, updates the supported scripts, and regenerates the tracked
Dockerfile.

The reliable-submit persistence tranche selects one database dependency for
private admission-local source only: `modernc.org/sqlite v1.54.0`, with the
exact `modernc.org/libc v1.74.1` transitive coupling. No PostgreSQL dependency,
runtime database service, global ES configuration, or submit wiring is selected
by this toolchain baseline.

## 2. Module Policy

The module declares:

```go
go 1.26.12
```

The repository deliberately commits no explicit `toolchain` directive. The Go
baseline remains exact Go 1.26.12. Reliable-submit SQLite dependency changes are
owned by the reliable-submit persistence tranche, not by a Go-version upgrade.

`github.com/cedar-policy/cedar-go v1.9.5` evaluates the rules of the owner policy
(`.docs/execution_lifecycle/contracts.md`, section 5D), and brings
`github.com/go-json-experiment/json` with it. Only `es/ownerpolicy` imports it. ES
decides by its answers, so an update of it is a change of ES's admission: the
continuous integration runs its own tests, with Cedar's shared conformance corpus,
against the version `go.mod` names.

## 3. Toolchain-Selection Policy

Supported build-bearing scripts invoke Go with `GOTOOLCHAIN=local` and check
that `go version` reports exactly `go1.26.12` before compiling repository Go
source. The supported scripts must not rely on hidden automatic toolchain
download.

An older local Go toolchain fails closed. A newer local Go toolchain is not
silently treated as the exact supported proof/build toolchain. Future Go patch
upgrades require a bounded baseline update that changes the module declaration,
script preflights, setup material, documentation, and validation evidence
together.

## 4. Supported Builds

The supported build surface includes host development/build commands,
CGO-free linux/amd64 builds, CGO-free linux/arm64 builds, and every command
package under `cmd/...`.

Remote Alpha payload builds preserve `CGO_ENABLED=0 GOOS=linux GOARCH=amd64`
for `cmd/es` and `cmd/es-runtime-support`. Supported-local proof paths preserve
their current CGO-free Linux build posture, including the documented arm64
proof build.

## 5. Setup And Docker Treatment

The supported Linux setup path installs exact official Go 1.26.12 archives under
`/usr/local/go` after SHA-256 verification. It supports only the documented
Linux amd64/x86_64 and arm64/aarch64 architecture mappings and fails closed for
unsupported Linux architectures.

The generated Control Plane build Dockerfile uses the exact official build
image `golang:1.26.12-alpine3.24` with `ENV GOTOOLCHAIN=local`. The tracked
`.out/Dockerfile` is generated output owned by
`scripts/generate_control_plane_dockerfile.sh`; it must not be hand-edited.
The Docker image is selected only as a build image. This tranche does not run,
pull, or deploy Docker images.

## 6. Offline Behavior

Warm-cache `GOPROXY=off` builds are supported when the exact Go 1.26.12
toolchain and current module dependencies are already available locally. A cold
cache requires explicit prior dependency and toolchain availability. This
baseline introduces no vendoring claim.

## 7. Compatibility And Runtime Limits

The Go 1 source compatibility promise does not replace repository validation.
Linux cross-build success is not Linux runtime proof. Process handling, signal
handling, filesystem ownership, TLS/SPIFFE behavior, and privilege-helper
runtime behavior still require later Linux runtime evidence.

## 8. Database Dependency Scope

The exact Go 1.26.12 baseline now supports the private reliable-submit SQLite
source using `modernc.org/sqlite v1.54.0` under the existing CGO-free build
requirements. The dependency is limited to
`es/admission/internal/reliablesubmit`; it is not runtime wiring, a public
storage API, a PostgreSQL client decision, or an external database operations
claim.

## 9. Rollback

Rollback of a Go baseline change still moves the `go.mod` baseline, script
preflights and setup material, generated Dockerfile, tests, and documentation
together. Rollback of the reliable-submit SQLite source is a separate
source/dependency rollback and must not imply runtime-state migration, schema
migration, or storage repair because the tranche remains unwired.

## 10. Continuous Integration

`.github/workflows/go.yml` runs on every pull request, on every commit that a
merge queue of `trunk_dev` tests, and on every push to `trunk_dev`, on a
GitHub-hosted `ubuntu-24.04` runner. It installs the Go
version that `go.mod` declares, with `GOTOOLCHAIN=local` and
`GOFLAGS=-mod=readonly`, restores no build or module cache, and runs
`go mod download`, `go mod verify`, `go build ./...`, `go vet ./...`, and the
tests of every package of the module. One more step runs
`GOOS=darwin GOARCH=arm64 go vet ./...`. It type-checks the files that build
only on macOS and runs no test. Another step fails when `gofmt -l .` names a
file or exits with an error, so every Go file of the repository, whatever its
build constraints, has to be as `gofmt` of that Go version writes it. One step
runs the tests of every package of the Cedar engine,
`github.com/cedar-policy/cedar-go`, from the module cache, on the version that
`go.mod` names. They hold the engine to the conformance corpus of the Cedar
project.

The runner builds, vets and tests with cgo on, and the CGO-free builds of
section 4 have it off. Four more steps are for those builds. Two run
`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...` and
`CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...`. The third fails when a
package of the module, or a package that one of them imports outside a test,
has a file that uses cgo on either architecture, unless it is `net`, `os/user`
or `runtime/cgo` of the standard library: the first two have a second version
that works without cgo, and a CGO-free build does not need the third. It
covers what the module imports with cgo on and what it imports with cgo off.
The two builds do not see every such package: with cgo off, `./...` leaves out
a package whose files all use cgo, and a package may have other files for that
case, which build and then fail when they run. The fourth fails when either
CGO-free build has other packages than the build with cgo on linux/amd64, the
one that the workflow vets and tests. Without it, `./...` would leave out a
command whose files all have a build constraint that a CGO-free build does not
meet, and the two builds would pass.

The tests run with cgo on, so they use the cgo code of `net` and `os/user`,
and a CGO-free build uses the other code of those two packages. `syscall`
works differently too: in a program that is linked with cgo,
`AllThreadsSyscall` and `AllThreadsSyscall6` always fail with `ENOTSUP`, and
the functions that set user and group IDs call the C library.
`es-runtime-support` drops its privileges with these functions, so a test that
calls that code in its own process fails on this runner. The `es/app` tests
check the drop in a container, with an `es-runtime-support` that they build
with cgo off.

Before the tests, the workflow installs Nomad 2.1.1, Vault 2.2.2 and
SPIRE 1.14.4 from release downloads that it checks against reviewed SHA-256
values, and pulls the container images that the tests run by reviewed digest.
It pulls them from `public.ecr.aws/docker/library`, the copy of the Docker
official images on Amazon ECR Public, which serves them under the same
digests, and tags each with the name that the tests use.
When ECR Public refuses a pull, the step asks `mirror.gcr.io/library`,
Google's cache of Docker Hub images, for the same digest. When both refuse,
it waits and tries again, five tries in all. Docker checks what it receives
against the digest, so neither registry can serve other content.
It reads the SPIRE value from `scripts/internal/spire_release.sha256`, the pin
file that `scripts/72_supported_local_setup.sh` and
`scripts/73_supported_local_proof.sh` check SPIRE against, so CI and those
scripts accept the same SPIRE file.
The step reads that file as text and sources no script, because it also
writes `GITHUB_PATH` and `GITHUB_ENV`: it runs nothing that the self-check
does not hold.
Like the scripts' reader, it refuses the file when any line is not a SHA-256,
two spaces and a file name, and wants exactly one line for the SPIRE file; an
`es/app` test runs the step's lines next to the scripts' reader on the same
pin files and wants the same answer.
So the `es/app` integration tests that start a Nomad agent with the Docker
driver, and the supported-local setup test that runs Vault and SPIRE, run on
that runner. The job sets `AWS_EC2_METADATA_DISABLED=true`: the runner's EC2
metadata endpoint does not answer, and Nomad's AWS fingerprinter would
otherwise fail the client of a test agent.

The tests run in shards, so that the workflow takes about as long as its
slowest shard and not as long as all of them together. The work of the test
gate falls into units, such as the run of one package with its entries
skipped, and `.github/ci/gate-shards.txt` gives each unit to one shard. Each
shard is a job of its own on its own runner, beside the others and beside the
job that builds, vets and runs the self-check. Each shard writes a record of
the units that it ran and how each ended. The job `build, vet and test`, the
check that the branch rules require, runs after every other job whatever
happened to them, because a job that a workflow skips counts as passed for a
required check. It fails unless every other job succeeded and the records show
that together the shards ran every unit of the gate exactly once, for the tree
and the list at hand, and that every unit passed. A unit that no other line
of the shard file names runs in the shard `rest`, so a package that gains
entries is never left without a shard.

When `trunk_dev` has a merge queue, the queue tests, and then merges, a commit
that GitHub makes: `trunk_dev` with the changes of one pull request on top. It
merges that commit only when the required checks pass on it, in the runs of
the event `merge_group`. A file that both `trunk_dev` and the pull request
changed after the pull request's base is merged in that commit from two
versions, and no review saw what came of it. So the job that builds and vets
first runs `.github/ci/merged_files_check.py`, which fails unless the commit
under test holds every file that the pull request changes exactly as it is at
the head of the pull request, and every other file exactly as it is in the
commit below it. A pull request that fails it needs a sync with `trunk_dev`,
and the sync needs a check. In a run for a pull request into `trunk_dev` the
step checks GitHub's test merge of the pull request the same way, so a pull
request that is behind `trunk_dev` and changed a file that `trunk_dev` changed
too fails there, unless its version of that file already holds the change of
`trunk_dev`. In a push run it has nothing to check, and a merge group for
any other branch fails it. The job checks out the whole history for it. The
self-check holds `merged_files_check.py` by its SHA-256, so two changes of it
cannot merge without a conflict.

`.github/ci/environment-only-tests.txt` is the single statement of what the
gated runs exclude and of which tests exclude themselves on that runner. The
gated runs are two of the three kinds of units of the mode `gate` of the gate:
the run of each package that has entries, with its entries skipped
(`gate:P`), and the run of the other packages (`others`). The third kind, the
observed run (`observed:P`), is described below. The list has two kinds of
lines. An entry names a test or subtest
that cannot pass on that runner for host reasons. `.github/ci/go_test_gate.py`
skips those entries, each only in the package it names. A `skips-itself` line
names a test or subtest that skips itself on that runner. The gated runs fail
the run unless the tests that skipped themselves are exactly the tests that
those lines name, so a test that skips itself on the runner needs a line, and a
line cannot outlive its reason. The log of the shard names every test that
skipped itself. For every package the gated runs also fail the run unless every
top-level test that `go test` lists for the package, and that is not an entry,
reported a verdict.

`go test` reads a test path as the start of a path, so the skip for a listed
subtest also covers every test whose path starts with the path of that entry,
and a skipped test leaves no trace in the output. The gate therefore runs a
package that has an entry for a subtest a second time, in the observed run,
with a test binary that writes down every test that `-skip` drops. It fails the
run unless those tests are exactly the entries of that package. For that one run
`go test -overlay` builds the test binary with a copy of
`src/testing/match.go` of the Go standard library, to which the gate adds the
call that writes the name down. The installed toolchain is not changed, and no
other run uses the copy. The gate makes the copy only from the file of the
exact Go version that it names, so a change of the Go baseline has to review
that file and change the gate in the same change. That run needs a Go
installation outside the module cache, as `actions/setup-go` makes one on the
runner: the `go` command does not let `-overlay` replace a file beneath
`GOMODCACHE`, so with a toolchain that the `go` command downloaded itself the
observed run fails and shows that error.

The units of the mode `still-failing` judge every entry twice: in a run of its
whole package with nothing skipped, and in a `go test` of its own. They fail
the run when an entry no longer fails on the runner in one of the two, so an
entry cannot outlive its reason. An entry fails there only if the testing
package reported its failure. A test that was running when the test binary stopped has reported
none, so a test that ends the process without reporting, for example with
`os.Exit` or `log.Fatal`, cannot be listed. The run of a package has to come
to its end. When a listed test panics, the package runs again without it.
They fail the run when a run stops and no listed test reported a failure as
it stopped: a test that is not listed, or the time limit of `go test`, stopped
it. They also fail the run when the run of an entry for a subtest starts
another test under the path of that entry.
Every `go test` of the gate that runs tests gives each test binary a time
limit of 60 minutes instead of the default of 10 of `go test`: the slowest
package, `execution-substrate/scripts`, took up to 1597 seconds, about
27 minutes, in its run on macOS with nothing skipped in the runs of 2026-12-11
after the gate began to run in shards (run 48761307418), and once went past an
earlier limit of 20 minutes. Comparable runs of one
tree have differed by up to 1.49 times on a runner that was slower throughout,
within 1 percent of the 1.5 times the limit assumes, and once by 1.88 times
from a stall of about 8 minutes inside one run. The limit assumes a runner 50
percent slower than the slowest run that ended, with one such stall on top;
`.github/ci/go_test_gate.py` names the runs and says when that holds. A test binary
that runs longer panics with the stacks of its goroutines inside the shard
job's own limit of 120 minutes, so the log shows where it hung. After every
`go test` that runs tests, the gate names the five slowest top-level tests of
each package with the seconds that `go test` reported for them, and it warns
on the page of the run when a test binary ran for more than half of its time
limit; the warning does not fail the run.
`.github/ci/go_test_gate_selftest.py` checks these behaviors on every run, in
the job beside the shards. It also holds the workflow file by its SHA-256, so
every edit of the workflow has to change that value in the same change.

A green run is validation evidence for the committed tree on that runner
image. It is not design authority. It is not a macOS run, a race-detector run,
a Linux runtime proof, a Remote Alpha proof, or a supported-local proof, and it
does not replace the exact-Go preflights of the supported scripts. The Nomad,
Vault and SPIRE that a test starts there are throwaway test instances, not a
deployment. It does not show that a test named in the list passes: on that
runner those tests fail or skip themselves.

A second workflow, `.github/workflows/go-macos.yml`, runs on every commit
that a merge queue of `trunk_dev` tests and on every pull request that is not
a draft, on a GitHub-hosted `macos-26` runner, because many tests of the
`execution-substrate/scripts` package also run on the operator's Mac, and a
change that breaks them only on macOS passes the Linux run. It has no push
run: the queue moves `trunk_dev` only to the very commit on which the
required checks passed, so a push run would test that commit again and take
macOS runners from the next pull request in the queue. If `trunk_dev` ever
takes merges without the queue again, the push trigger comes back in the same
change. The runner runs
the same major version of macOS as the operator's Mac, so the tests meet the
tools that this version of macOS ships, such as `/bin/bash`, `stat`, `chmod`
and `/usr/bin/openssl`. It sets up Go the
same way, runs `go mod download` and `go mod verify`, and then runs the units
of the gate for the packages that `./scripts/...` names in the shards of
`.github/ci/gate-shards-macos.txt`, with a list of its own:
`.github/ci/environment-only-tests-macos.txt`, under the same rules. The
self-check runs in the job of the shard `scripts-gate`, after its units, so
that a run of the workflow takes three macOS runners and not four: GitHub runs
only a few macOS jobs of an account at a time. `go_test_gate.py` takes that
package pattern as an optional third argument; without it the gate covers
every package of the module. The Linux workflow checks the macOS list as well,
in the job that builds and vets, with `go_test_gate.py check-list` for
`GOOS=darwin GOARCH=arm64`. That step fails when a line is not of one of the
two kinds, names a package that `./scripts/...` does not name, or names a test
that no test file of its package holds for macOS. So a wrong line fails within
minutes and without a macOS runner. The step builds and runs no test: whether
a listed test still fails, or still skips itself, shows only on macOS. Each
macOS shard job has a limit of 120 minutes, so a test binary that hangs there
also reaches the gate's limit of 60 minutes inside the job. The job
`test on macOS`, the check that the branch rules require, checks the records
of those shards in the same way; it runs on `ubuntu-24.04`, because it runs no
test and no `go` command.
On a draft pull request the jobs that run the gate are skipped, and the job
`test on macOS` passes without records: `go_test_gate.py combine` passes a
run whose jobs before it were all skipped only when GitHub Actions says that
the run is for a draft pull request, that is, the event is `pull_request` and
its payload marks the pull request as a draft. Marking the pull request ready
for review starts a run that runs the gate, and so does every push after
that; the merge queue runs the gate on the commit that it makes in any case.
So drafts take no macOS runner, of which GitHub gives an account only a few
at a time. The Linux workflow runs on drafts as on every other pull request.
The self-check holds that workflow file by its SHA-256 as well. A green macOS run
is validation evidence that the tests of those packages that its list does not
name pass on that runner image. It is not a run of the other packages on
macOS, and not a run on the operator's Mac.

## 11. Explicit Non-Claims

- no runtime behavior change;
- no CI claim beyond section 10;
- no vendoring;
- no system-wide toolchain manager;
- no Linux runtime proof;
- no PostgreSQL dependency;
- no external database service;
- no deployment performed.
