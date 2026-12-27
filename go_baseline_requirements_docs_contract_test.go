package executionsubstrate_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// goModRelease returns the Go release go.mod's go line names, such as
// 1.26.12.
func goModRelease(t *testing.T) string {
	t.Helper()
	goVersion := regexp.MustCompile(`(?m)^go (\d+\.\d+\.\d+)$`).FindStringSubmatch(mustRead(t, "go.mod"))
	if goVersion == nil {
		t.Fatal("go.mod has no go line with a full release")
	}
	return goVersion[1]
}

// goBaselineRequirement is one sentence that names the build baseline, go.mod's
// Go release, where the docs state that a tool or a rule requires it. The
// sentence is cut where it names the release: parts joined by the release is
// the sentence, with runs of white space as single spaces. It must occur once
// in the doc's section from start to end (the whole doc when start is empty).
type goBaselineRequirement struct {
	path, start, end string
	parts            []string
}

const remoteAlphaDoc = ".docs/system_overview/remote_supported_host_alpha.md"

// goBaselineRequirements are the sentences naming the baseline that no other
// docs test pins. TestMarkdownGoVersionsMatchGoMod makes every release a
// tracked Markdown file names go.mod's; these entries keep the sentences that
// name it from being dropped, so neither a Go update nor an edit can leave a
// requirement unstated with every test green. Because the parts leave the
// release out, a Go update changes the docs and go.mod, not this list.
var goBaselineRequirements = []goBaselineRequirement{
	{
		path: ".docs/standing_rules/execution_admission_and_custody.md",
		parts: []string{
			"The current Go build baseline is exact Go ",
			" as documented in `.docs/system_overview/go_toolchain_baseline.md`; supported build/proof scripts use `GOTOOLCHAIN=local` and do not add a database dependency or storage-family implementation.",
		},
	},
	{
		path: ".docs/system_overview/go_toolchain_baseline.md", start: "## 1. Current Status", end: "## 2. Module Policy",
		parts: []string{
			"This document describes current repository behavior only with the implementation that raises `go.mod` to `go ",
			"`, updates the supported scripts, and regenerates the tracked Dockerfile.",
		},
	},
	{
		path: remoteAlphaDoc, start: "## Remote ES Binary Deployment Surface", end: "## Historical Remote ES Writable-State Ownership Surface",
		parts: []string{
			"It builds `./cmd/es`, `./cmd/es-runtime-support` and the three config checks with `go build -trimpath -buildvcs=true` and `go",
			"`, and each binary's own Go build info must name a clean `go",
			"` build of its package at the commit with exactly the build's settings.",
		},
	},
	{
		path: remoteAlphaDoc, start: "## Remote ES Binary Deployment Surface", end: "## Historical Remote ES Writable-State Ownership Surface",
		parts: []string{
			"The stage step makes the upload folder, the payload folder's place, `0700` whatever the caller's umask, and only looks `go` up on `PATH`: it runs no `go` before the build has judged the program, and the build refuses a Go other than `go",
			"` itself.",
		},
	},
	{
		path: remoteAlphaDoc, start: "## Remote ES Binary Deployment Surface", end: "## Historical Remote ES Writable-State Ownership Surface",
		parts: []string{
			"- a shell command: `go build`, also after `env NAME=value`, `;`, `&&`, `||`, `(` or a backquote; `go -C <dir> build`; `go",
			" build`; `/usr/local/go/bin/go build`; `\"${GO}\" build` or `\"$go_program\" install`; `$(command -v go)`, `$(which go)`, `$(type -P go)` or `$(type -p go)` before `build`; continued over lines with a backslash; followed by a space, a quote of either kind, a backquote, `;`, `&`, `|`, `)` or the line's end;",
		},
	},
	{
		path: remoteAlphaDoc, start: "## Remote ES Binary Deployment Surface", end: "## Historical Remote ES Writable-State Ownership Surface",
		parts: []string{
			"- in Python, a shell string run by `os.system` (also with a space before the parenthesis), `os.popen`, `getoutput`, `getstatusoutput`, `create_subprocess_shell`, `shlex.split` or `shell=True` (also with spaces around `=`), that holds `go build`, also after `env NAME=value`, `GOOS=linux` or `cd dir &&`, or holds `go",
			" build`, `go -C x build`, a path ending in `/go`, `f\"{go} build\"`, `{GO}`, `{self.go_program}`, `{toolchain_go}`, `$GO` or `\"${GO}\"`;",
		},
	},
	{
		path: remoteAlphaDoc, start: "## Remote ES Upgrade And Nomad HTTPS", end: "## Remote Signing Key Rotation",
		parts: []string{
			"It requires Go `go",
			"` (`/usr/local/go/bin/go` by default; `--go` names another) and an output folder outside the clone.",
		},
	},
	{
		path: remoteAlphaDoc, start: "## Remote ES Upgrade And Nomad HTTPS", end: "## Remote Signing Key Rotation",
		parts: []string{
			"It builds `es`, `es-runtime-support` and `esconfigcheck` with `go build -trimpath -buildvcs=true`, checks that each binary's build info names `<sha>`, its package, `go",
			"` and `vcs.modified=false` and carries exactly the build's settings, and writes them, mode `0755`, and `provenance.json` with their SHA-256 into the new folder.",
		},
	},
	{
		path: remoteAlphaDoc, start: "## Remote ES Upgrade And Nomad HTTPS", end: "## Remote Signing Key Rotation",
		parts: []string{
			"- `es` or `es-runtime-support` does not name, in its own Go build info (the `.go.buildinfo` section that `go version -m` reads, read here without running anything), a clean `go",
			"` build of its package (`execution-substrate/cmd/es` or `execution-substrate/cmd/es-runtime-support`) at the commit (`vcs.revision=<commit>`, `vcs.modified=false`), or does not carry exactly the build settings `build` writes, each once: the service upgrade's list (section \"Remote Service Upgrade\"), checked by the same code.",
		},
	},
	{
		path: remoteAlphaDoc, start: "## Remote Service Upgrade", end: "## Claims Schema v2 Move",
		parts: []string{
			"It builds `./cmd/<service>` and `./scripts/internal/<service>configcheck` with `go build -trimpath -buildvcs=true` and the box's Go (`/usr/local/go/bin/go`; `--go` names another), which must be `go",
			"`, and writes them and `provenance.json` into a new folder outside the clone (schema `execution-substrate.remote-alpha.<service>-upgrade-payload.v1`: the commit, the Go version, `vcs_modified: false`, each file's SHA-256 and the time).",
		},
	},
	{
		path: remoteAlphaDoc, start: "## Remote Service Upgrade", end: "## Claims Schema v2 Move",
		parts: []string{
			"Each binary's own Go build info must name the commit, its package, `go",
			"` and `vcs.modified=false`, and carry exactly the build settings such a build writes (below).",
		},
	},
	{
		path: remoteAlphaDoc, start: "## Remote Service Upgrade", end: "## Claims Schema v2 Move",
		parts: []string{
			"`provenance.json` must have exactly its six fields, the named commit, `go",
			"` and `vcs_modified: false`, and each file's SHA-256 must match it.",
		},
	},
	{
		path: remoteAlphaDoc, start: "## Remote Service Upgrade", end: "## Claims Schema v2 Move",
		parts: []string{
			"The service binary's own Go build info, read from its `.go.buildinfo` section without running it as `go version -m` reads it (a test holds the two together), must name a clean `go",
			"` build of `execution-substrate/cmd/<service>` at the commit, and carry exactly the build settings that `build` writes, each once: `-buildmode=exe`, `-compiler=gc`, `-trimpath=true`, `CGO_ENABLED=0`, `GOARCH=amd64`, `GOOS=linux`, `GOAMD64=v1`, `vcs=git`, `vcs.revision`, `vcs.time` and `vcs.modified=false`.",
		},
	},
}

func TestDocsStateTheGoBaselineWhereTheyRequireIt(t *testing.T) {
	release := goModRelease(t)
	docs := map[string]string{}
	for _, entry := range goBaselineRequirements {
		if _, ok := docs[entry.path]; !ok {
			docs[entry.path] = mustRead(t, entry.path)
		}
		for _, problem := range goBaselineRequirementProblems(t, entry, docs[entry.path], release) {
			t.Error(problem)
		}
	}
}

// goBaselineRequirementProblems checks one entry against its doc's content.
func goBaselineRequirementProblems(t *testing.T, entry goBaselineRequirement, doc, release string) []string {
	t.Helper()
	if len(entry.parts) < 2 {
		return []string{fmt.Sprintf("goBaselineRequirements entry in %s names no release: %q", entry.path, entry.parts)}
	}
	section, where := compactText(doc), entry.path
	if entry.start != "" {
		section, where = compactDocSection(t, doc, entry.start, entry.end), fmt.Sprintf("%s section %q", entry.path, entry.start)
	}
	sentence := strings.Join(entry.parts, release)
	if n := strings.Count(section, sentence); n != 1 {
		return []string{fmt.Sprintf("%s holds %d copies of %q, want 1: keep the sentence that names go.mod's go %s there, or change goBaselineRequirements with it", where, n, sentence, release)}
	}
	return nil
}

func TestGoBaselineRequirementProblemsFindsEachKindOfProblem(t *testing.T) {
	const doc = "# T\n\n## A\n\nIt needs `go1.2.3`.\n\n## B\n\nIt needs `go1.2.3`.\n"
	needs := []string{"It needs `go", "`."}
	for _, tc := range []struct {
		name  string
		entry goBaselineRequirement
		doc   string
		want  string
	}{
		{"the sentence once in its section", goBaselineRequirement{path: "a.md", start: "## A", end: "## B", parts: needs}, doc, ""},
		{"the sentence wrapped over lines", goBaselineRequirement{path: "a.md", start: "## A", end: "## B", parts: needs}, "## A\n\nIt\n  needs\t`go1.2.3`.\n## B\n", ""},
		{"the sentence only in another section", goBaselineRequirement{path: "a.md", start: "## A", end: "## B", parts: needs}, "## A\n\n## B\n\nIt needs `go1.2.3`.\n",
			"a.md section \"## A\" holds 0 copies of \"It needs `go1.2.3`.\", want 1: keep the sentence that names go.mod's go 1.2.3 there, or change goBaselineRequirements with it"},
		{"another release", goBaselineRequirement{path: "a.md", start: "## A", end: "## B", parts: needs}, "## A\n\nIt needs `go1.2.4`.\n## B\n",
			"a.md section \"## A\" holds 0 copies of \"It needs `go1.2.3`.\", want 1: keep the sentence that names go.mod's go 1.2.3 there, or change goBaselineRequirements with it"},
		{"twice in the whole doc", goBaselineRequirement{path: "a.md", parts: needs}, doc,
			"a.md holds 2 copies of \"It needs `go1.2.3`.\", want 1: keep the sentence that names go.mod's go 1.2.3 there, or change goBaselineRequirements with it"},
		{"an entry that names no release", goBaselineRequirement{path: "a.md", parts: []string{"It needs `go1.2.3`."}}, doc,
			"goBaselineRequirements entry in a.md names no release: [\"It needs `go1.2.3`.\"]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(goBaselineRequirementProblems(t, tc.entry, tc.doc, "1.2.3"), "\n")
			if got != tc.want {
				t.Fatalf("goBaselineRequirementProblems() = %q, want %q", got, tc.want)
			}
		})
	}
}
