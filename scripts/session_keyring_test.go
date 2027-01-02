package scripts_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// What a script starts as another account starts in a new, empty session
// keyring. A session keyring goes along to every program that a process starts,
// also past a change of the account, and who has it can use the keys in it. So
// each script joins a new one while it is still root, and changes the account
// after that.
//
// The check is on the text. accountChangeShape finds every place in a file
// under scripts/, other than a Go test file, that names a way to change the
// account. Each must lie in a block of accountChangesAfterTheStep, or be a line
// of accountChangeMentions. Everything else fails, so a new place needs the
// step, a line here, and a row in accountChanges, whose tests run the scripts.
//
// What systemd or Docker starts for a script is not the script's child and has
// none of its keyrings, so their own ways to name an account are not looked for.

// accountChangesAfterTheStep lists, by file, the exact text from the step to
// the change of the account. The file must have each text exactly once.
var accountChangesAfterTheStep = map[string][]string{
	"scripts/internal/remote_alpha_spire_agent.py": {
		`            sys.executable, "-I", "-B", "-S", "-c", IN_NEW_SESSION_KEYRING,
            self.L.setpriv_bin,
`,
	},
	"scripts/internal/remote_alpha_upgrade_service.py": {
		`        sys.executable, "-I", "-c", IN_NEW_SESSION_KEYRING, program("SETPRIV", SETPRIV),
`,
	},
	"scripts/internal/vault_setup.py": {
		`                    join_new_session_keyring()
                    os.initgroups(account.pw_name, account.pw_gid)
                    os.setgid(account.pw_gid)
                    os.setuid(account.pw_uid)
`,
	},
	"scripts/remote_alpha_runtime_identity_helper_summary.sh": {
		`        try:
            join_new_session_keyring()
        except Exception:
            os._exit(12)
        try:
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
`,
		// run_command does before in the new process, ahead of sudo.
		`        proc = run_command(["sudo", "-u", "ds", "-H", "sh", "-lc", "sudo -n true >/dev/null 2>&1"], timeout=5, before=join_new_session_keyring)
`,
	},
	"scripts/internal/remote_alpha_harden_ags_service.sh":    {sudoAfterTheStep},
	"scripts/internal/remote_alpha_harden_ars_service.sh":    {sudoAfterTheStep},
	"scripts/internal/remote_alpha_harden_egs_service.sh":    {sudoAfterTheStep},
	"scripts/internal/remote_alpha_prepare_es_config_tls.sh": {sudoAfterTheStep},
	"scripts/internal/remote_alpha_vault_workload_auth_check.sh": {
		sudoAfterTheStep,
		`  remote_alpha_in_new_session_keyring python3 -I - "${socket_path}" "${target_user}" <<'PY' || printf 'unknown'
import os
import pwd
import socket
import sys

socket_path = sys.argv[1]
target_user = sys.argv[2]

if os.geteuid() != 0:
    print("unknown")
    raise SystemExit(0)

record = pwd.getpwnam(target_user)
try:
    os.setgroups([])
    os.setgid(record.pw_gid)
    os.setuid(record.pw_uid)
`,
		`  remote_alpha_in_new_session_keyring python3 -I - "${socket_path}" "${target_uid}" "${target_gid}" <<'PY' || printf 'unknown'
import os
import socket
import sys

socket_path = sys.argv[1]
target_uid = int(sys.argv[2])
target_gid = int(sys.argv[3])

if os.geteuid() != 0:
    print("unknown")
    raise SystemExit(0)

try:
    os.setgroups([])
    os.setgid(target_gid)
    os.setuid(target_uid)
`,
	},
}

const sudoAfterTheStep = `  remote_alpha_in_new_session_keyring sh -c '
    if sudo -u ds -H sh -lc "sudo -n true >/dev/null 2>&1"; then
`

// accountChangeMentions lists, by file, exact lines (without leading and
// trailing space) that name a way to change the account but start nothing. The
// file must have each line exactly as often as it is listed.
var accountChangeMentions = map[string][]string{
	// The capabilities that a container may keep.
	"scripts/70_linux_setup.sh": {
		`allow_caps       = ["chown", "dac_override", "fowner", "kill", "setgid", "setuid", "setpcap"]`,
	},
	"scripts/internal/nomad_acl.sh": {
		`HELPER_CAPABILITIES = {"chown", "dac_override", "fowner", "kill", "setgid", "setuid", "setpcap"}`,
	},
	"scripts/internal/remote_alpha_spire_agent.py": {
		// Comments, the path of the program, the check that it is there, and
		// the capabilities of the refresh unit.
		`account through setpriv (spire_view_main). Root hands it the bytes it reads,`,
		`setpriv_bin: str = "/usr/bin/setpriv"`,
		`# setpriv, then python_argv with SPIRE_VIEW_BOOT, which reads this file's`,
		`paths = [getattr(L, name) for name in ("spire_server_bin", "spire_agent_bin", "systemctl_bin", "setpriv_bin", "openssl_bin", "tmpfiles_bin")]`,
		`is set. The capability bounding set keeps only what setpriv needs to run`,
		`"CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_DAC_READ_SEARCH\n"`,
	},
	"scripts/internal/remote_alpha_upgrade_service.py": {
		// The path of the program, and its own errors.
		`SETPRIV = "/usr/bin/setpriv"`,
		`if as_account and proc.returncode != 0 and err.startswith((b"cannot join a new session keyring: ", b"setpriv: ")):`,
	},
}

// accountChangeShape matches the ways to change the account that the check
// knows. What stands between two words can be a space, a line that goes on, or
// the quotes and commas of a list. TestAccountChangeCheckFindsEachForm has a
// line for each, and the ways that the check doesn't see.
var accountChangeShape = func() *regexp.Regexp {
	const between = `[\s\\,"'\[\](){}]+`
	return regexp.MustCompile(strings.Join([]string{
		// setpriv in any spelling, also in the name of a variable.
		`(?i:setpriv)`,
		// Programs that start another one as another account.
		`(?:^|[^\w.-])(?:runuser|su|sg|newgrp|pkexec|doas|gosu|su-exec|chpst|setuidgid|s6-setuidgid|start-stop-daemon|capsh)(?:$|[^\w-])`,
		`--(?:userspec|chuid)\b`,
		`\bnsenter` + between + `(?:[^\n]*` + between + `)?-S\b`,
		// sudo with -u or --user after any other options.
		`(?:^|[^\w.-])sudo(?:` + between + `(?:-[A-Za-z]*[CDRTUcghprt]` + between + `[^\s"',]+|-[\w=-]+))*?` + between + `(?:-[A-Za-tv-z]*u|--user\b)`,
		// A scope of systemd-run is the script's own child.
		`\bsystemd-run(?:` + between + `-[^\s"',]+)*?` + between + `--scope\b`,
		// The system calls, in Python, Go and C, and as an option.
		`(?i:(?:^|[^a-z])(?:set(?:res|re|e|fs)?[ug]id|setgroups|initgroups)(?:$|[^a-z]))`,
		// The arguments of Python's subprocess, and what Go calls them.
		`\bextra_groups\b`,
		`[(,]\s*(?:user|group)=(?:$|[^=])`,
		`\*\*\{[^}]*["'](?:user|group)["']\s*:`,
		`\bCredential\b`,
	}, "|"))
}()

// sessionKeyringSteps are the names of the step. Each joins a new session
// keyring, and then starts, or is followed by, the change of the account.
var sessionKeyringSteps = regexp.MustCompile(`\b(?:IN_NEW_SESSION_KEYRING|join_new_session_keyring|remote_alpha_in_new_session_keyring)\b`)

// accountChangeProblems says what is wrong in the text of a file, and how many
// places in it change the account after the step.
func accountChangeProblems(text string, blocks, mentions []string) (problems []string, changes int) {
	covered := make([]bool, len(text))
	for _, block := range blocks {
		if !sessionKeyringSteps.MatchString(block) {
			problems = append(problems, fmt.Sprintf("this listed text has no step that joins a new session keyring:\n%s", block))
		}
		if count := strings.Count(text, block); count != 1 {
			problems = append(problems, fmt.Sprintf("the file has this listed text %d times, want once:\n%s", count, block))
			continue
		}
		start := strings.Index(text, block)
		for i := start; i < start+len(block); i++ {
			covered[i] = true
		}
		changes++
	}
	listed := map[string]int{}
	for _, line := range mentions {
		listed[line]++
	}
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		if _, ok := listed[strings.TrimSpace(line)]; ok {
			listed[strings.TrimSpace(line)]--
		}
	}
	for line, left := range listed {
		if left != 0 {
			problems = append(problems, fmt.Sprintf("accountChangeMentions lists this line %d time(s) more than the file has it:\n%s", left, line))
		}
	}
	seen := map[int]bool{}
	for from := 0; from < len(text); {
		match := accountChangeShape.FindStringIndex(text[from:])
		if match == nil {
			break
		}
		// A match can start and end with a byte around the name.
		start, end := from+match[0], from+match[1]
		for start < end-1 && strings.IndexByte(" \t\n\r(,", text[start]) >= 0 {
			start++
		}
		from = start + 1
		number := strings.Count(text[:start], "\n")
		if covered[start] || seen[number] || slices.Contains(mentions, strings.TrimSpace(lines[number])) {
			continue
		}
		seen[number] = true
		problems = append(problems, fmt.Sprintf("line %d names a way to change the account, outside the listed places:\n%s", number+1, lines[number]))
	}
	return problems, changes
}

// scriptsForAccountChanges returns the text of every file under scripts/ that
// the check reads, by its path in the repository.
func scriptsForAccountChanges(t *testing.T) map[string]string {
	t.Helper()
	root := filepath.Join(executionSubstrateRepoRoot, "scripts")
	files := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || strings.HasSuffix(entry.Name(), "_test.go") || strings.HasSuffix(entry.Name(), ".pyc") {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(executionSubstrateRepoRoot, path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	// A walk that finds nothing must not pass.
	if len(files) < 50 {
		t.Fatalf("the walk saw %d files under %s, want at least 50", len(files), root)
	}
	return files
}

func TestScriptsChangeTheAccountOnlyAfterANewSessionKeyring(t *testing.T) {
	files := scriptsForAccountChanges(t)
	for path, text := range files {
		problems, _ := accountChangeProblems(text, accountChangesAfterTheStep[path], accountChangeMentions[path])
		for _, problem := range problems {
			t.Errorf("%s: %s\nA program of another account starts in a new session keyring: join one first, list the place in accountChangesAfterTheStep, and add the script to accountChanges. A line that starts nothing goes into accountChangeMentions with the reason.", path, problem)
		}
	}
	for _, listed := range []map[string][]string{accountChangesAfterTheStep, accountChangeMentions} {
		for path := range listed {
			if _, ok := files[path]; !ok {
				t.Errorf("%s is listed and is not there", path)
			}
		}
	}
}

// Without the step in any one of the listed places, the check fails. So it does
// for a place that no list knows, in an old file and in a new one.
func TestAccountChangeCheckNeedsTheStepInEachPlace(t *testing.T) {
	files := scriptsForAccountChanges(t)
	for path, blocks := range accountChangesAfterTheStep {
		for i, block := range blocks {
			without := sessionKeyringSteps.ReplaceAllString(block, "nothing")
			text := strings.Replace(files[path], block, without, 1)
			if problems, _ := accountChangeProblems(text, blocks, accountChangeMentions[path]); len(problems) < 2 {
				t.Errorf("%s without the step in place %d: the check says %q, want the listed text and the change of the account", path, i+1, problems)
			}
			// Nor does it help to list the place without the step.
			listed := slices.Clone(blocks)
			listed[i] = without
			if problems, _ := accountChangeProblems(text, listed, accountChangeMentions[path]); len(problems) != 1 {
				t.Errorf("%s with place %d listed without the step: the check says %q, want one problem", path, i+1, problems)
			}
		}
		if problems, changes := accountChangeProblems(files[path], blocks, accountChangeMentions[path]); len(problems) != 0 || changes != len(blocks) {
			t.Errorf("%s as it is: %d of %d places, %q", path, changes, len(blocks), problems)
		}
		if problems, _ := accountChangeProblems(files[path]+"\nos.setuid(uid)\n", blocks, accountChangeMentions[path]); len(problems) != 1 {
			t.Errorf("%s with one more place: the check says %q, want one problem", path, problems)
		}
		// A second copy of a listed place is not looked at by anyone.
		if problems, _ := accountChangeProblems(files[path]+"\n"+blocks[0], blocks, accountChangeMentions[path]); len(problems) == 0 {
			t.Errorf("%s with a listed place twice: the check says nothing", path)
		}
	}
	for path, lines := range accountChangeMentions {
		if problems, _ := accountChangeProblems(files[path]+"\n"+lines[0]+"\n", accountChangesAfterTheStep[path], lines); len(problems) != 1 {
			t.Errorf("%s with a listed line once more: the check says %q, want one problem", path, problems)
		}
	}
}

// TestAccountChangeCheckFindsEachForm runs the check on text written for it, so
// that a check that misses a form fails here.
func TestAccountChangeCheckFindsEachForm(t *testing.T) {
	for _, text := range []string{
		`setpriv --reuid=es --regid=es --init-groups -- "$@"`,
		`exec /usr/bin/setpriv --reuid "${uid}" true`,
		`argv = [L.setpriv_bin, "--reuid=es"]`,
		`"${SETPRIV}" --reuid=es true`,
		`runuser -u es -- es state restore`,
		`/usr/sbin/runuser -l es`,
		`su es -c 'id -u'`,
		`su - es`,
		`if ! su -s /bin/sh es -c true; then`,
		`subprocess.run(["su", "es", "-c", "true"])`,
		`sg docker -c id`,
		`newgrp docker`,
		`pkexec --user es true`,
		`doas -u es true`,
		`gosu es true`,
		`su-exec es true`,
		`chpst -u es true`,
		`setuidgid es true`,
		`s6-setuidgid es true`,
		`start-stop-daemon --start --chuid es --exec /bin/true`,
		`start-stop-daemon --start -c es --exec /bin/true`,
		`capsh --user=es -- -c true`,
		`chroot --userspec=es:es / true`,
		`nsenter -t "${pid}" -S 1000 true`,
		`sudo -u ds true`,
		`sudo -n -u ds true`,
		`sudo -nu ds true`,
		`sudo -uds true`,
		`sudo -g docker -u ds true`,
		`sudo -H --preserve-env=PATH --user ds true`,
		`sudo --user=ds true`,
		`/usr/bin/sudo -u ds true`,
		`if sudo -u ds -H sh -lc 'sudo -n true >/dev/null 2>&1'; then`,
		"sudo \\\n  -n \\\n  -u ds true",
		`run(["sudo", "-n", "-u", "ds", "true"])`,
		"run([\n    \"sudo\",\n    \"-u\",\n    \"ds\",\n])",
		`systemd-run --quiet --scope --uid=es true`,
		`os.setuid(uid)`,
		`os.setgid(gid)`,
		`os.setreuid(uid, uid)`,
		`os.setresuid(uid, uid, uid)`,
		`os.seteuid(uid)`,
		`os.setegid(gid)`,
		`os.setgroups([])`,
		`os.initgroups("es", gid)`,
		`libc.setresgid(gid, gid, gid)`,
		`change = getattr(os, "setuid")`,
		`syscall.Setuid(uid)`,
		`unix.Setresuid(uid, uid, uid)`,
		`unshare --setuid 1000 true`,
		`subprocess.Popen(argv, user=uid, group=gid, extra_groups=[])`,
		"subprocess.run(\n    argv,\n    user=uid,\n)",
		`subprocess.run(argv, group="es")`,
		`as_account = {"user": uid, "group": gid, "extra_groups": []}`,
		`subprocess.run(argv, **{"user": uid})`,
		`cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1}}`,
	} {
		if problems, _ := accountChangeProblems(text, nil, nil); len(problems) != 1 {
			t.Errorf("the check says %q, want one problem for %q", problems, text)
		}
	}
	for _, text := range []string{
		// These change no account.
		`sudo systemctl restart es`,
		`sudo -n true`,
		`sudo -n id -u`,
		`sudo -n sort -u "${list}"`,
		`[[ "$(id -u)" == "0" ]]`,
		`group=$(sudo stat -c '%G' "${path}")`,
		`user="$(systemctl_property User)"`,
		`{"user": meta["user"], "group": meta["group"]}`,
		`if user == "root" and group == "root":`,
		`os.chown(path, uid, gid)`,
		`st.st_mode & stat.S_ISUID`,
		`nsenter -t "${pid}" -n python3 -I probe.py`,
		`# the result, and such; see sudo(8) and issue 12`,
		// What these start is a child of systemd or of Docker.
		`systemd-run --quiet --collect --uid=es --unit=x true`,
		`docker run --user 1000:1000 image`,
		// The check does not see these: a name that is put together, options
		// that are in a variable, a dictionary from elsewhere, other languages.
		`getattr(os, "set" + "uid")(uid)`,
		`sudo "${options[@]}" true`,
		`subprocess.run(argv, **as_account)`,
		`perl -e '$> = 1000; exec "true"'`,
	} {
		if problems, _ := accountChangeProblems(text, nil, nil); len(problems) != 0 {
			t.Errorf("the check says %q, want nothing for %q", problems, text)
		}
	}
}

// inNewSessionKeyring is the step for a program that the script starts. The
// Python tools have it as IN_NEW_SESSION_KEYRING, the shell scripts in
// remote_alpha_in_new_session_keyring. Each script has a copy of its own, so
// that none of them loads code from another file for it.
const inNewSessionKeyring = `
import ctypes, errno, os, sys
system = os.uname()
KEYCTL = {("Linux", "x86_64"): 250, ("Linux", "aarch64"): 219}[system.sysname, system.machine]
JOIN_SESSION_KEYRING = 1
libc = ctypes.CDLL(None, use_errno=True)
if libc.syscall(ctypes.c_long(KEYCTL), ctypes.c_long(JOIN_SESSION_KEYRING), None) < 0 and ctypes.get_errno() != errno.ENOSYS:
    sys.exit("cannot join a new session keyring: " + os.strerror(ctypes.get_errno()))
os.execvp(sys.argv[1], sys.argv[1:])
`

// joinNewSessionKeyring is what the step does first. A script that changes the
// account of a process of its own has only this, in join_new_session_keyring.
const joinNewSessionKeyring = `system = os.uname()
KEYCTL = {("Linux", "x86_64"): 250, ("Linux", "aarch64"): 219}[system.sysname, system.machine]
JOIN_SESSION_KEYRING = 1
libc = ctypes.CDLL(None, use_errno=True)
if libc.syscall(ctypes.c_long(KEYCTL), ctypes.c_long(JOIN_SESSION_KEYRING), None) < 0 and ctypes.get_errno() != errno.ENOSYS:
`

// inNewSessionKeyringElsewhere is for a test that loads the SPIRE agent helper
// as mod. Only Linux has session keyrings: on another system the step is a
// program that only becomes its arguments, without the variable that macOS
// gives to every Python.
const inNewSessionKeyringElsewhere = `if sys.platform != "linux":
    mod.IN_NEW_SESSION_KEYRING = "import os, sys; os.environ.pop('__CF_USER_TEXT_ENCODING', None); os.execvp(sys.argv[1], sys.argv[1:])"
`

// Every script that changes the account has the same step, and no other file
// has one.
func TestSessionKeyringStepIsTheSameEverywhere(t *testing.T) {
	const (
		python = "IN_NEW_SESSION_KEYRING = \"\"\"" + inNewSessionKeyring + "\"\"\"\n"
		shell  = "remote_alpha_in_new_session_keyring() {\n  python3 -I -c '" + inNewSessionKeyring + "' \"$@\"\n}\n"
	)
	function := "    " + strings.ReplaceAll(strings.TrimSuffix(joinNewSessionKeyring, "\n"), "\n", "\n    ") + "\n        raise "
	if !strings.Contains(inNewSessionKeyring, joinNewSessionKeyring) {
		t.Error("joinNewSessionKeyring is not how the step starts")
	}
	for path, text := range scriptsForAccountChanges(t) {
		copies := strings.Count(text, python) + strings.Count(text, shell) + strings.Count(text, function)
		want := 0
		if len(accountChangesAfterTheStep[path]) != 0 {
			want = 1
		}
		if copies != want || strings.Count(text, "keyctl") != 0 || strings.Count(text, "KEYCTL = ") != want {
			t.Errorf("%s has the step %d time(s) word for word, and the line KEYCTL = %d time(s), want %d", path, copies, strings.Count(text, "KEYCTL = "), want)
		}
	}
}

// TestOtherAccountsInTheScriptsDocs pins the rule in the Remote Alpha docs.
func TestOtherAccountsInTheScriptsDocs(t *testing.T) {
	doc := mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")
	assertContainsAll(t, "Other Accounts In The Scripts docs", compactDocSection(t, doc, "## Other Accounts In The Scripts", "## Non-Goals"),
		"What a script under `scripts/` starts as another account, a program or a process of its own, starts in a new, empty session keyring.",
		"A session keyring goes along to every program that a process starts, also past a change of the account, and who has it can use the keys in it.",
		"So the script joins a new one while it is still root, and changes the account after that.",
		"Where the kernel or a unit refuses a new one, nothing runs as the other account: a tool stops with `cannot join a new session keyring` and the reason, and a check that only looks answers `unknown`.",
		"Only a kernel without keyrings (`ENOSYS`) is an exception: it has none that could go along, so the script goes on.",
		"`TestScriptsChangeTheAccountOnlyAfterANewSessionKeyring` fails on every line under `scripts/` that names a way to change the account, such as `setpriv`, `runuser`, `sudo -u`, `os.setuid` or the `user=` of Python's `subprocess`, and that is not in its list of places.",
		"It lists the exact text from the step to the change of the account, and each line that only names one of them, with the reason.",
		"Other tests run each place with a key in the keyring of the one who starts the script.",
		"A program that systemd or Docker starts is not the script's child and gets no keyring from it, so the test does not look for those.",
		"It reads the text only: a name that is put together while the script runs, it does not see.",
	)
	assertContainsAll(t, "SPIRE data check docs", compactDocSection(t, doc, "## Remote SPIRE Agent Bootstrap Trust And Recovery Helper", "## Remote Alpha Host Firewall"),
		"Like every command that the helper runs as `spire`, it starts in a new, empty session keyring; where the kernel or the refresh unit refuses one, the command does not run.")
}
