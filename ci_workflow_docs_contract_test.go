package executionsubstrate_test

import "testing"

// TestGoToolchainBaselineDocStatesTheBuildsWithoutCgoAndTheMacOSListCheck
// holds what the baseline doc says of the steps of the Linux workflow that
// cover the release builds and the list of the macOS workflow, and those
// steps themselves. TestGoToolchainBaselineDocsAndBuildContract holds the
// rest of that section, and that the CI self-check holds the workflow by its
// SHA-256; the self-check runs the steps' own logic.
func TestGoToolchainBaselineDocStatesTheBuildsWithoutCgoAndTheMacOSListCheck(t *testing.T) {
	continuousIntegration := compactDocSection(t, mustRead(t, ".docs/system_overview/go_toolchain_baseline.md"),
		"## 10. Continuous Integration", "## 11. Explicit Non-Claims")
	assertContainsAll(t, "Go baseline builds without cgo", continuousIntegration,
		"The runner builds, vets and tests with cgo on, and the CGO-free builds of section 4 have it off.",
		"Three more steps are for those builds.",
		"Two run `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...` and `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...`.",
		"The third fails when a package of the module, or a package that one of them imports outside a test, has a file that uses cgo on either architecture, unless it is `net`, `os/user` or `runtime/cgo` of the standard library: the first two have a second version that works without cgo, and a CGO-free build does not need the third.",
		"The two builds do not see every such package: with cgo off, `./...` leaves out a package whose files all use cgo, and a package may have other files for that case, which build and then fail when they run.",
		"The tests run with cgo on, so they use the cgo code of `net` and `os/user`, and a CGO-free build uses the other code of those two packages.",
	)
	assertContainsAll(t, "Go baseline check of the macOS list on Linux", continuousIntegration,
		"The Linux workflow checks the macOS list as well, in the job that builds and vets, with `go_test_gate.py check-list` for `GOOS=darwin GOARCH=arm64`.",
		"That step fails when a line is not of one of the two kinds, names a package that `./scripts/...` does not name, or names a test that no test file of its package holds for macOS.",
		"So a wrong line fails within minutes and without a macOS runner.",
		"The step builds and runs no test: whether a listed test still fails, or still skips itself, shows only on macOS.",
	)
	assertContainsAll(t, "Go CI workflow builds without cgo and checks the macOS list", mustRead(t, ".github/workflows/go.yml"),
		"        run: CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...\n",
		"        run: CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...\n",
		"      - name: Only net, os/user and runtime/cgo use cgo\n        run: |\n          set -euo pipefail\n          for arch in amd64 arm64; do\n",
		"        run: GOOS=darwin GOARCH=arm64 python3 -I -B .github/ci/go_test_gate.py check-list .github/ci/environment-only-tests-macos.txt ./scripts/...\n",
	)
}
