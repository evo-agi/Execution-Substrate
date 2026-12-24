package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

// Step 7 of the Revoke runbook copies this command to the box and runs it as
// root. A helper that root runs is staged in a fresh private folder or run
// from a copy root owns, never from a fixed name in a folder other accounts
// can write to: the staging rule of red-team re-check 14 of PR #50 (O14-1,
// .docs/system_overview/remote_supported_host_alpha.md). Audit 01 of PR #99
// (F99-2) found step 7 staging the command at a fixed name in /tmp and
// running it there with sudo. The tests below hold step 7 to the rule: they
// read its code blocks from the runbook, and run its root block, cut out
// byte for byte, with a stand-in for install that drops the change of owner,
// because the tests do not run as root.

const revokeRunbookPath = ".runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md"

const (
	step7Start = "### 7. Carry revocations over to claims schema v2\n"
	// The first line of the root block, which the tests run without sudo.
	step7RunLine = `sudo bash -s -- "$HOME/carryover-staging/revocationcarryover" "$EXPECTED_SHA256" <<'SH'`
)

// step7 returns step 7 of the Revoke runbook and its fenced code blocks.
// Step 7 ends at the next step's heading or the next section, whichever
// comes first.
func step7(t *testing.T) (string, []string) {
	t.Helper()
	section := testutil.Section(t, testutil.Read(t, revokeRunbookPath), step7Start, "\n## ")
	if next := strings.Index(section, "\n### "); next >= 0 {
		section = section[:next]
	}
	var blocks []string
	for _, m := range regexp.MustCompile("(?ms)^```bash\n(.*?)\n```$").FindAllStringSubmatch(section, -1) {
		blocks = append(blocks, m[1])
	}
	if len(blocks) != 3 {
		t.Fatalf("step 7 has %d bash blocks, want 3 (the Mac's build and copy, EXPECTED_SHA256, the root block)", len(blocks))
	}
	return section, blocks
}

// TestRevokeRunbookStep7StagesTheCommandInAFreshPrivateFolder pins how step 7
// moves the command to the box: built in a fresh private folder on the Mac,
// copied into a staging folder that mkdir makes private and that must not
// exist yet (no -p), and run only through the root block; nothing in step 7
// names /tmp.
func TestRevokeRunbookStep7StagesTheCommandInAFreshPrivateFolder(t *testing.T) {
	section, blocks := step7(t)
	testutil.ContainsNone(t, "step 7", section, "/tmp")

	mac := strings.Split(blocks[0], "\n")
	want := []string{
		`BUILD_DIR="$(mktemp -d)"`,
		`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=readonly go build -trimpath -o "$BUILD_DIR/revocationcarryover" ./scripts/internal/revocationcarryover &&`,
		`  shasum -a 256 "$BUILD_DIR/revocationcarryover" &&`,
		`  ssh <box> 'mkdir -m 0700 ~/carryover-staging' &&`,
		`  scp "$BUILD_DIR/revocationcarryover" <box>:carryover-staging/`,
		`rm -r "$BUILD_DIR"`,
	}
	if strings.Join(mac, "\n") != strings.Join(want, "\n") {
		t.Errorf("step 7's Mac block is\n%s\nwant\n%s", blocks[0], strings.Join(want, "\n"))
	}

	if !regexp.MustCompile(`^EXPECTED_SHA256='<[^'\n]+>'$`).MatchString(blocks[1]) {
		t.Errorf("step 7's second block is %q, want only EXPECTED_SHA256='<placeholder>'", blocks[1])
	}

	run := strings.Split(blocks[2], "\n")
	if run[0] != step7RunLine {
		t.Errorf("step 7's root block starts with\n%s\nwant\n%s", run[0], step7RunLine)
	}
	if tail := strings.Join(run[len(run)-2:], "\n"); tail != "SH\necho \"exit status: $?\"" {
		t.Errorf("step 7's root block ends with\n%s\nwant the end of the program (SH) and echo \"exit status: $?\"", tail)
	}

	// Leftovers are removed, and the staging folder is the one the Mac block
	// made, by name.
	testutil.ContainsAll(t, "step 7", testutil.Compact(section),
		"If an earlier run of this step left the folder, remove it with `ssh <box> 'rm -r ~/carryover-staging'` and run the block again.",
		"Once AGS is upgraded, remove the staging folder: `rm -r ~/carryover-staging`.",
		"3 when the block did not run the command",
	)

	// Red-team 14 of PR #99 (RT99-1, RT99-2): the run that counts is the one
	// between the ES and AGS upgrades, and a rollback gets its schema v1
	// digests from the command.
	testutil.ContainsAll(t, "step 7", testutil.Compact(section),
		"Only then upgrade ES. Then run the root block again, and upgrade AGS only once it exits 0 again:",
		"From that run until AGS is upgraded, add no revocation",
		"So before you roll back ES, run this step with `-rollback` after `\"$EXPECTED_SHA256\"`, with the command built from the commit ES runs before the rollback, until it exits 0,",
		"Do not derive a schema v1 digest by hand:",
	)

	// Check 04 of PR #99 (N04-1, N04-2): when the step runs, which commit
	// the command is built from, and that a rollback keeps that build for
	// the run after the ES rollback, whose commit has no carry-over command.
	testutil.ContainsAll(t, "step 7", testutil.Compact(section),
		"and run it again after the ES upgrade, before you upgrade AGS",
		"For a rollback from schema v2, run it with `-rollback` before and after you roll back ES",
		"From the Mac, in the clean checkout of the commit with claims schema v2 (for the move, the commit you will deploy; for a rollback, the commit ES runs before the rollback), build the command",
		"Keep the staging folder and `EXPECTED_SHA256` until the run after the ES rollback exits 0: the schema v1 commit has no `revocationcarryover`, so that run uses the copy built before the rollback.",
		"Once EGS has answered, it asks `systemctl` again:",
	)
	testutil.ContainsNone(t, "step 7", testutil.Compact(section), "Do this once")

	// Check 03 of PR #150 (O1): what keeps an artifact revoked once its
	// revocation lapsed. Red-team D of PR #122 (RT122-2): what "in effect"
	// rests on (TestInEffectIsSaidOfTheEGSThatESJSONNames).
	testutil.ContainsAll(t, "step 7", testutil.Compact(section),
		"the line then reads `lapse allowed:`. To keep the artifact revoked after such a lapse, revoke its new digest with step 2 as soon as its publisher publishes it again (the publish response gives the digest; ES admits the artifact until then), or stop the publisher first with step 8. Revoking the AGS signer stops it too, and every other artifact with it.",
		"in effect. The command reads `/etc/execution-substrate/es.json` and asks the EGS that this file names. It does not check that the running ES read this file, or that this EGS is the one `egs.service` runs; only root can make them differ. So rely on `in effect` only when `systemctl cat es.service` shows ES started with `-config /etc/execution-substrate/es.json` and nobody has changed that file since ES started.",
	)

	// Check 05 of PR #99, O05-2: "What do I need?" names the same commit.
	needs := testutil.Compact(testutil.Section(t, testutil.Read(t, revokeRunbookPath), "## What do I need?\n", "\n## "))
	testutil.ContainsAll(t, "What do I need?", needs,
		"a clean checkout of the Execution-Substrate commit with claims schema v2: for the move, the commit you will deploy; for a rollback, the commit ES runs before the rollback.",
	)
}

// step7SystemPath is where the root program finds its tools, after the
// stand-ins: /usr/bin and /bin hold them on the box and on a Mac.
var step7SystemPath = []string{"/usr/bin", "/bin"}

// step7Rig runs step 7's root program, cut from the runbook byte for byte,
// as the runbook does (bash -s, the staged file and EXPECTED_SHA256 first,
// then the command's arguments), but without sudo: a stand-in for install
// records its arguments and drops -o and -g with their values, and a wrapper
// around mktemp records each folder it makes, so the test can see which
// folder the program ran the command from and that the program removed it.
// (macOS's mktemp does not always make its folder under TMPDIR, so the test
// does not look for it there.)
type step7Rig struct {
	t          *testing.T
	program    string
	bash       string
	bin        string
	tmp        string
	installLog string
	mktempLog  string
}

func newStep7Rig(t *testing.T) *step7Rig {
	t.Helper()
	_, blocks := step7(t)
	lines := strings.Split(blocks[2], "\n")
	end := -1
	for i, line := range lines {
		if line == "SH" {
			end = i
			break
		}
	}
	if end < 1 {
		t.Fatalf("step 7's root block has no program between %q and SH", step7RunLine)
	}
	r := &step7Rig{t: t, program: strings.Join(lines[1:end], "\n") + "\n", bin: t.TempDir(), tmp: t.TempDir()}
	logs := t.TempDir()
	r.installLog = filepath.Join(logs, "install.log")
	r.mktempLog = filepath.Join(logs, "mktemp.log")
	var err error
	if r.bash, err = exec.LookPath("bash"); err != nil {
		t.Fatalf("step 7's root block needs bash: %v", err)
	}
	realInstall := executableIn("install", step7SystemPath)
	realMktemp := executableIn("mktemp", step7SystemPath)
	if realInstall == "" || realMktemp == "" {
		t.Fatalf("step 7's root block needs install and mktemp in %v", step7SystemPath)
	}
	writeExecutable(t, filepath.Join(r.bin, "mktemp"), `#!/bin/sh
dir=$('`+realMktemp+`' "$@") || exit $?
printf '%s\t%s\n' "$*" "$dir" >>"$MKTEMP_LOG"
printf '%s\n' "$dir"
`)
	writeExecutable(t, filepath.Join(r.bin, "install"), `#!/bin/sh
printf '%s\n' "$*" >>"$INSTALL_LOG"
n=$#
i=0
while [ "$i" -lt "$n" ]; do
  a=$1
  shift
  i=$((i + 1))
  case $a in
    -o | -g) shift; i=$((i + 1)) ;;
    *) set -- "$@" "$a" ;;
  esac
done
exec '`+realInstall+`' "$@"
`)
	// The box has GNU sha256sum. A Mac has shasum, which checks the same
	// "digest  path" lines; the check itself is real either way. Look where
	// the program will look, not in the test's own PATH: the macOS runner
	// has a sha256sum outside /usr/bin and /bin.
	if executableIn("sha256sum", step7SystemPath) == "" {
		writeExecutable(t, filepath.Join(r.bin, "sha256sum"), "#!/bin/sh\nexec shasum -a 256 \"$@\"\n")
	}
	return r
}

// executableIn returns the executable file name in the first of dirs that
// holds one, as a shell looking through those folders would find it, or ""
// when none does.
func executableIn(name string, dirs []string) string {
	for _, dir := range dirs {
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return path
		}
	}
	return ""
}

func writeExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

// fakeCommand writes a stand-in for the carry-over command that prints the
// path it runs from, the mode of its folder and its arguments, and exits
// with code. It returns the stand-in's path and its SHA-256.
func (r *step7Rig) fakeCommand(code string) (string, string) {
	r.t.Helper()
	content := "#!/bin/sh\n" +
		"echo \"ran $0\"\n" +
		"echo \"folder $(ls -ld \"$(dirname \"$0\")\" | cut -c1-10)\"\n" +
		"echo \"arguments: $*\"\n" +
		"exit " + code + "\n"
	staging := filepath.Join(r.t.TempDir(), "carryover-staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		r.t.Fatal(err)
	}
	path := filepath.Join(staging, "revocationcarryover")
	writeExecutable(r.t, path, content)
	sum := sha256.Sum256([]byte(content))
	return path, hex.EncodeToString(sum[:])
}

func (r *step7Rig) run(staged, expected string, args ...string) (int, string, string, []string) {
	r.t.Helper()
	return r.runWith(nil, staged, expected, args...)
}

// runWith runs the program with the stand-in folders first in PATH, ahead
// of the rig's own. It returns the folders mktemp made for the run, and
// checks that each was made with -d and is gone afterwards.
func (r *step7Rig) runWith(standIns []string, staged, expected string, args ...string) (int, string, string, []string) {
	r.t.Helper()
	for _, log := range []string{r.installLog, r.mktempLog} {
		if err := os.Truncate(log, 0); err != nil && !os.IsNotExist(err) {
			r.t.Fatal(err)
		}
	}
	cmd := exec.Command(r.bash, append([]string{"-s", "--", staged, expected}, args...)...)
	cmd.Dir = r.t.TempDir()
	path := append(append(append([]string{}, standIns...), r.bin), step7SystemPath...)
	cmd.Env = []string{"PATH=" + strings.Join(path, ":"), "TMPDIR=" + r.tmp, "INSTALL_LOG=" + r.installLog, "MKTEMP_LOG=" + r.mktempLog, "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(r.program)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			r.t.Fatalf("run step 7's root block: %v", err)
		}
		code = exitErr.ExitCode()
	}
	// The program removes its folder on every path.
	var dirs []string
	log, err := os.ReadFile(r.mktempLog)
	if err != nil && !os.IsNotExist(err) {
		r.t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(log), "\n"), "\n") {
		if line == "" {
			continue
		}
		args, dir, ok := strings.Cut(line, "\t")
		if !ok || args != "-d" || dir == "" {
			r.t.Fatalf("mktemp ran as %q, want mktemp -d", line)
		}
		dirs = append(dirs, dir)
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			r.t.Errorf("step 7's root block left the folder %s (%v)\nstdout:\n%s\nstderr:\n%s", dir, err, stdout.String(), stderr.String())
		}
	}
	return code, stdout.String(), stderr.String(), dirs
}

// TestRevokeRunbookStep7RunsOnlyARootCopyWithTheMacSHA256 runs step 7's root
// program: it installs the staged file with owner and group root and mode
// 0755 into a fresh folder only its owner can open, checks the installed
// copy's SHA-256 against EXPECTED_SHA256, runs that copy (never the staged
// file) with the arguments after EXPECTED_SHA256, exits with the command's
// exit status, and removes the folder. With another SHA-256, an empty one or
// no staged file, it runs nothing and exits 3. It leaves nothing behind
// either way. When mktemp fails it stops there, exit 3, before it installs
// anything: with an empty folder name, root's install would write
// /revocationcarryover.
func TestRevokeRunbookStep7RunsOnlyARootCopyWithTheMacSHA256(t *testing.T) {
	r := newStep7Rig(t)

	for _, code := range []int{0, 1, 2} {
		staged, sum := r.fakeCommand(strconv.Itoa(code))
		got, stdout, stderr, dirs := r.run(staged, sum, "-allow-lapse", "sha256:"+strings.Repeat("a", 64))
		if got != code {
			t.Errorf("exit status %d, want the command's %d\nstdout:\n%s\nstderr:\n%s", got, code, stdout, stderr)
		}
		m := regexp.MustCompile(`(?m)^ran (.+)$`).FindStringSubmatch(stdout)
		if m == nil {
			t.Fatalf("the command did not run\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
		ranFrom := m[1]
		if len(dirs) != 1 || ranFrom != filepath.Join(dirs[0], "revocationcarryover") {
			t.Errorf("ran %s, want the installed copy in the one fresh folder mktemp made (%v), not the staged file %s", ranFrom, dirs, staged)
		}
		requireLines(t, stdout,
			ranFrom+": OK",
			"folder drwx------",
			"arguments: -allow-lapse sha256:"+strings.Repeat("a", 64),
		)
		if !strings.HasPrefix(stdout, ranFrom+": OK\n") {
			t.Errorf("the SHA-256 check is not the first line, before the command runs:\n%s", stdout)
		}
		log, err := os.ReadFile(r.installLog)
		if err != nil {
			t.Fatal(err)
		}
		if want := "-o root -g root -m 0755 " + staged + " " + ranFrom + "\n"; string(log) != want {
			t.Errorf("install ran with\n%swant\n%s", log, want)
		}
	}

	staged, sum := r.fakeCommand("0")
	other := sha256.Sum256([]byte("another build"))
	// A file whose true SHA-256 line EXPECTED_SHA256 holds above a line of
	// its own: without --strict, sha256sum checks that file, warns about the
	// line it cannot read, and exits 0 (red-team D of PR #122, RT122-4).
	otherFile := filepath.Join(t.TempDir(), "another-file")
	writeFile(t, otherFile, []byte("another file\n"))
	otherFileSum := sha256.Sum256([]byte("another file\n"))
	// A mktemp that fails, as the box's would when /tmp is full or read-only.
	// (A missing TMPDIR does not make it fail everywhere: macOS's mktemp then
	// uses the user's own temporary folder.)
	failingMktemp := t.TempDir()
	writeExecutable(t, filepath.Join(failingMktemp, "mktemp"), "#!/bin/sh\necho 'mktemp: stand-in failure' >&2\nexit 1\n")
	for _, tc := range []struct {
		name, staged, expected, reason string
		standIns                       []string
	}{
		{"mktemp fails", staged, sum, "not run: mktemp failed", []string{failingMktemp}},
		{"another SHA-256", staged, hex.EncodeToString(other[:]), "not run: the installed copy's SHA-256 is not EXPECTED_SHA256", nil},
		{"its last hex character changed", staged, sum[:63] + otherHexCharacter(sum[63]), "not run: the installed copy's SHA-256 is not EXPECTED_SHA256", nil},
		{"EXPECTED_SHA256 empty", staged, "", "not run: the installed copy's SHA-256 is not EXPECTED_SHA256", nil},
		{"the placeholder left in", staged, "<the SHA-256 that shasum printed on the Mac>", "not run: the installed copy's SHA-256 is not EXPECTED_SHA256", nil},
		{"two lines, the first a true line for another file", staged, hex.EncodeToString(otherFileSum[:]) + "  " + otherFile + "\nx", "not run: the installed copy's SHA-256 is not EXPECTED_SHA256", nil},
		{"no staged file", filepath.Join(t.TempDir(), "revocationcarryover"), sum, "not run: the staged file could not be installed", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr, dirs := r.runWith(tc.standIns, tc.staged, tc.expected)
			if code != 3 {
				t.Errorf("exit status %d, want 3\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
			}
			if strings.Contains(stdout, "ran ") {
				t.Errorf("the command ran:\n%s", stdout)
			}
			requireLines(t, stderr, tc.reason)
			if tc.standIns != nil {
				if log, err := os.ReadFile(r.installLog); err == nil && len(log) != 0 {
					t.Errorf("install ran after mktemp failed: %s", log)
				}
			} else if len(dirs) != 1 {
				t.Errorf("mktemp made %d folders, want 1: %v", len(dirs), dirs)
			}
		})
	}
}

func otherHexCharacter(c byte) string {
	if c == '0' {
		return "1"
	}
	return "0"
}

// TestRevokeRunbookStep7NamesTheLinesTheCommandPrints holds the lines that
// step 7 tells the operator to look for to what the command prints: each
// must stand in step 7, and, with each <placeholder> standing for any text
// without spaces and "..." for the rest of the line, match a line the
// command printed in the runs below.
func TestRevokeRunbookStep7NamesTheLinesTheCommandPrints(t *testing.T) {
	var outputs []string
	collect := func(f *fixture, args ...string) {
		t.Helper()
		_, out, errOut := f.run(args...)
		if errOut != "" {
			t.Fatalf("stderr %q", errOut)
		}
		outputs = append(outputs, out)
	}

	// The move: digests to add, added but not served, EGS restarted after
	// ES, in effect, ES stopping while the command runs, ES not active, one
	// digest no registry holds.
	f := newFixture(t)
	f.revoke(operatorV1Digest, controlPlaneV1Digest)
	collect(f)
	f.writeRevoked(carriedOverRevocations...)
	collect(f)
	f.restartEGS()
	collect(f)
	f.restartES()
	collect(f)
	waitPaused, resume := f.pauseAfter(esUnit, 1)
	_, out, errOut := f.runWhilePaused(waitPaused, func() {
		f.setUnit(esUnit, "failed")
		resume()
	})
	if errOut != "" {
		t.Fatalf("stderr %q", errOut)
	}
	outputs = append(outputs, out)
	collect(f)
	f.revoke(append(carriedOverRevocations, unknownDigest)...)
	collect(f)
	collect(f, "-allow-lapse", operatorV2Digest)

	// A rollback: a schema v1 record in a rotation's backup and a schema v2
	// record revoked after the move.
	f = newFixture(t)
	backup := filepath.Join(f.backups, "20261208T000000Z-ags-v2")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(backup, backupIndexName), f.index())
	f.writeESConfig(filepath.Join(backup, backupESConfigName), f.keyID, f.keyHex)
	f.writeIndex(map[string]indexEntry{})
	identity := f.addV2Record(f.newV2Key("ags-v2"), "ags-v2", rollbackPayloadDigest, "data&x", rollbackIntentDigest, operatorPrincipal, "operator/local")
	f.revoke(operatorV1Digest, identity.ArtifactDigest)
	collect(f)
	collect(f, "-rollback")
	f.revoke(operatorV1Digest, identity.ArtifactDigest, deriveV1ArtifactDigest(rollbackPayloadDigest, "data&x", rollbackIntentDigest))
	collect(f, "-rollback")

	// A rotation's backup that trusts the published AGS key (red-team D of
	// PR #122, RT122-1): the command stops, with one line on stderr.
	f = newFixture(t)
	f.rotateFromThePublishedKey(t)
	f.revoke(operatorV1Digest)
	_, _, refusal := f.run()

	section, _ := step7(t)
	section = testutil.Compact(section)
	placeholder := regexp.MustCompile(`<[^>]+>`)
	matcherOf := func(line string) *regexp.Regexp {
		pattern := regexp.QuoteMeta(line)
		pattern = strings.Replace(pattern, regexp.QuoteMeta("..."), ".*", 1)
		pattern = placeholder.ReplaceAllStringFunc(pattern, func(string) string { return `\S+` })
		return regexp.MustCompile("(?m)^" + pattern + "$")
	}
	for _, line := range []string{
		"revocationcarryover: signing key backup <folder>: its es.json trusts a key anyone can sign with, so no record in it can be checked; move that folder out of <backups folder> and run this again",
	} {
		if !strings.Contains(section, "`"+line+"`") {
			t.Errorf("step 7 does not name the line `%s`", line)
			continue
		}
		if matcher := matcherOf(line); !matcher.MatchString(refusal) {
			t.Errorf("the command printed no line on stderr that step 7's `%s` names (pattern %s); stderr %q", line, matcher, refusal)
		}
	}
	for _, line := range []string{
		"to add: <digest> (carries over <old digest>, publisher <SPIFFE ID>, registry <name>)",
		"carried over: <old digest> -> <digest> ...",
		"already claims schema v2: <digest>",
		"not found: <digest> ...",
		"refused: -allow-lapse <digest>: not a revoked artifact digest that no registry holds",
		"not served: <digest> is in egs.json, but the list EGS serves does not hold it",
		"not in effect: es.service started before egs.service, so ES may hold an older list than EGS serves",
		"not in effect: <unit> is <state>, not active",
		"not in effect: <unit> restarted or changed state while this command ran, so the list EGS served may not be the one ES holds",
		"every revoked artifact digest is carried over to claims schema v2 and in effect",
		"to add: <schema v1 digest> (carries back <schema v2 digest>, publisher <SPIFFE ID>, registry <name>)",
		"carried back: <schema v2 digest> -> <schema v1 digest> ...",
		"already claims schema v1: <digest>",
		"every revoked artifact digest is carried back to claims schema v1 and in effect",
	} {
		if !strings.Contains(section, "`"+line+"`") {
			t.Errorf("step 7 does not name the line `%s`", line)
			continue
		}
		matcher := matcherOf(line)
		printed := false
		for _, out := range outputs {
			printed = printed || matcher.MatchString(out)
		}
		if !printed {
			t.Errorf("the command printed no line that step 7's `%s` names (pattern %s)", line, matcher)
		}
	}
}
