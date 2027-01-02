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

// What a script starts as another account than root starts in a new, empty session
// keyring. A session keyring goes along to every program that a process starts,
// also past a change of the account, and who has it can use the keys in it. So
// each script joins a new one while it is still root, and changes the account
// after that. The last step is a look whether the process has exactly the rights
// of that account.
//
// The check is on the text. accountChangeShape finds every place in a file
// under scripts/, other than a Go test or compiled Python, that names one of the
// ways it knows to change the account. Each must lie in a block of accountChangesAfterTheStep, or be a line
// of accountChangeMentions. Everything else fails, so a new place needs the
// step, a line here, and a row in accountChanges, whose tests run the scripts.
//
// What systemd or Docker starts for a script is not the script's child and has
// none of its keyrings, so their own ways to name an account are not looked for.

// accountChangesAfterTheStep lists, by file, the exact text from the step to
// the look at the account. The file must have each text exactly once.
var accountChangesAfterTheStep = map[string][]string{
	"scripts/internal/remote_alpha_spire_agent.py": {
		`            sys.executable, "-I", "-B", "-S", "-c", IN_NEW_SESSION_KEYRING,
            self.L.setpriv_bin,
            f"--reuid={self.L.spire_user}",
            f"--regid={self.L.spire_group}",
            "--init-groups",
            "--inh-caps=-all",
            "--reset-env",
            "--",
            sys.executable, "-I", "-B", "-S", "-c", ONLY_THIS_ACCOUNT, str(uid), str(gid),
        ] + argv
`,
	},
	"scripts/internal/remote_alpha_upgrade_es.py": {
		`    account = [] if test_mode() else [sys.executable, "-I", "-c", IN_NEW_SESSION_KEYRING, shutil.which("setpriv") or "setpriv",
                                      f"--reuid={uid}", f"--regid={gid}", "--init-groups", "--inh-caps=-all", "--",
                                      sys.executable, "-I", "-c", ONLY_ES_USER, str(uid), str(gid)]
`,
	},
	"scripts/internal/remote_alpha_upgrade_service.py": {
		`        sys.executable, "-I", "-c", IN_NEW_SESSION_KEYRING, program("SETPRIV", SETPRIV),
        f"--reuid={account[0]}", f"--regid={account[1]}", "--clear-groups", "--inh-caps=-all", "--",
        sys.executable, "-I", "-c", ONLY_THIS_ACCOUNT, str(account[0]), str(account[1])]
`,
	},
	"scripts/internal/vault_setup.py": {
		`                    join_new_session_keyring()
                    drop_inheritable_capabilities()
                    os.initgroups(account.pw_name, account.pw_gid)
                    os.setgid(account.pw_gid)
                    os.setuid(account.pw_uid)
                # The other user must not find the unseal key in the copy of
                # the memory. A change of the user can undo this setting, so
                # this comes right after it.
                keep_memory_private()
                if changes:
                    require_only_this_account(account.pw_uid, account.pw_gid, os.getgrouplist(account.pw_name, account.pw_gid))
`,
	},
	"scripts/remote_alpha_runtime_identity_helper_summary.sh": {
		`        try:
            join_new_session_keyring()
            drop_inheritable_capabilities()
            os.setgroups(groups)
            os.setgid(gid)
            os.setuid(uid)
            require_only_this_account(uid, gid, groups)
        except Exception:
            os._exit(12)
`,
		// run_command does before in the new process, ahead of sudo.
		`        proc = run_command(["sudo", "-u", "ds", "-H", sys.executable, "-I", "-c", ONLY_THIS_ACCOUNT, str(record.pw_uid), str(record.pw_gid),
                            "/bin/sh", "-lc", 'sudo -n true >/dev/null 2>&1 || { grep -q "^NoNewPrivs:.0" /proc/self/status && exit 3; exit 4; }'], timeout=5,
                           before=lambda: (join_new_session_keyring(), drop_inheritable_capabilities()))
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
uid, gid, groups = record.pw_uid, record.pw_gid, os.getgrouplist(record.pw_name, record.pw_gid)
try:
    os.setgroups(groups)
    os.setgid(gid)
    os.setuid(uid)
    # As in remote_alpha_only_this_account.
    want = {"Uid:": {str(uid)}, "Gid:": {str(gid)}, "Groups:": set(map(str, groups)),
            **dict.fromkeys(("CapInh:", "CapPrm:", "CapEff:", "CapAmb:"), {"0" * 16})}
    with open("/proc/self/status") as status:
        has = {name: set(values) for name, *values in map(str.split, status) if name in want}
    if has != want:
        raise OSError(f"not exactly the account {uid}, but " + ", ".join(" ".join([name, *sorted(has[name])]) for name in want if has[name] != want[name]))
`,
		`  remote_alpha_in_new_session_keyring python3 -I - "${socket_path}" "${target_uid}" "${target_gid}" <<'PY' || printf 'unknown'
import os
import socket
import sys

socket_path = sys.argv[1]
uid, gid, groups = int(sys.argv[2]), int(sys.argv[3]), []

if os.geteuid() != 0:
    print("unknown")
    raise SystemExit(0)

try:
    os.setgroups(groups)
    os.setgid(gid)
    os.setuid(uid)
    # As in remote_alpha_only_this_account.
    want = {"Uid:": {str(uid)}, "Gid:": {str(gid)}, "Groups:": set(map(str, groups)),
            **dict.fromkeys(("CapInh:", "CapPrm:", "CapEff:", "CapAmb:"), {"0" * 16})}
    with open("/proc/self/status") as status:
        has = {name: set(values) for name, *values in map(str.split, status) if name in want}
    if has != want:
        raise OSError(f"not exactly the account {uid}, but " + ", ".join(" ".join([name, *sorted(has[name])]) for name in want if has[name] != want[name]))
`,
	},
}

const sudoAfterTheStep = `  remote_alpha_in_new_session_keyring sudo -u ds -H python3 -I -c "$(remote_alpha_only_this_account)" "${uid}" "${gid}" \
    /bin/sh -lc 'sudo -n true >/dev/null 2>&1 || { grep -q "^NoNewPrivs:.0" /proc/self/status && exit 3; exit 4; }' </dev/null >/dev/null || answer=$?
`

// accountChangeMentions lists, by file, exact lines (without leading and
// trailing space) that name a way to change the account but start nothing. The
// file must have each line exactly as often as it is listed.
var accountChangeMentions = map[string][]string{
	"scripts/internal/remote_alpha_harden_ags_service.sh":        {dropsInheritableCapabilities},
	"scripts/internal/remote_alpha_harden_ars_service.sh":        {dropsInheritableCapabilities},
	"scripts/internal/remote_alpha_harden_egs_service.sh":        {dropsInheritableCapabilities},
	"scripts/internal/remote_alpha_prepare_es_config_tls.sh":     {dropsInheritableCapabilities},
	"scripts/internal/remote_alpha_vault_workload_auth_check.sh": {dropsInheritableCapabilities},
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
	"scripts/remote_alpha_operator.sh": {
		// sudo -v only asks for the password and starts nothing.
		`sudo -v -p "Remote Alpha OS sudo password for summary path preparation: " || die_prepare "summary_path_sudo_authorization_failed"`,
		`sudo -v -p "Remote Alpha OS sudo password for config readability preparation: " || die_prepare "config_readability_sudo_authorization_failed"`,
		`sudo -v -p "Remote Alpha OS sudo password for SPIRE bundle-read preparation: " || die_prepare "spire_bundle_read_sudo_authorization_failed"`,
	},
	"scripts/internal/remote_alpha_upgrade_service.py": {
		// The path of the program, and its own errors.
		`SETPRIV = "/usr/bin/setpriv"`,
		`if as_account and proc.returncode != 0 and err.startswith((b"cannot join a new session keyring: ", b"setpriv: ", b"not exactly the account ", b"Traceback ")):`,
	},
}

// dropsInheritableCapabilities is how the step of the shell scripts ends. It
// starts the command as the same account.
const dropsInheritableCapabilities = `python3 -I -c "${step}" setpriv --inh-caps=-all -- "$@"`

// accountChangeShape matches the ways to change the account that the check
// knows. TestAccountChangeCheckFindsEachForm has a line for each, and says what
// the check doesn't see. No pattern can know every spelling, so for sudo it
// knows the harmless options, and every other one counts.
var accountChangeShape = func() *regexp.Regexp {
	const (
		comment = `#[^\n]*\n`
		// What can stand between two words: a space, a line that goes on, the
		// quotes, commas and brackets of a list, or two lists.
		between = `(?:[\s\\,"'\[\]+]|` + comment + `)+`
		// The rest of a command, also on the lines that it goes on to.
		onward = `(?:[^\n]|[\\,]\n)*?`
		// A variable for the program, in the shell and in a list.
		assignment = `\w+=(?:"[^"]*"|'[^']*'|\S*)|"\w+=[^"]*|'\w+=[^']*`
	)
	return regexp.MustCompile(strings.Join([]string{
		// setpriv in any spelling, also in the name of a variable.
		`(?i:setpriv)`,
		// Programs that start another one as another account.
		`(?:^|[^\w.-])(?:runuser|su|sg|newgrp|pkexec|doas|gosu|su-exec|chpst|setuidgid|s6-setuidgid|start-stop-daemon|capsh)(?:$|[^\w-])`,
		`--userspec\b`,
		`\bchroot\b` + onward + `--[ug]`,
		`\b(?:nsenter|unshare)\b` + onward + `[\s"']-\w*[GS]`,
		// sudo with any option but the harmless ones, or with a list of them
		// from elsewhere. -u, -g and --user are among the others, also behind
		// one that the check doesn't know.
		`(?:^|[^\w.-])sudo(?:` + between + `(?:-[EHKSknv]+|` + assignment + `))*` + between + `(?:-\w*[^\WEHKSknv]|--[a-z]|\*\w)`,
		// A scope of systemd-run is the script's own child.
		`\bsystemd-run\b` + onward + `--sc`,
		// The system calls, in Python, Go and C, and as an option.
		`(?i:(?:^|[^a-z])(?:set(?:res|re|e|fs)?[ug]id|setgroups|initgroups)(?:$|[^a-z]))`,
		// The arguments of Python's subprocess, and what Go calls them.
		`\bextra_groups\b`,
		// With a space before the sign it is only an argument after a bracket or
		// on a line of its own: "user, group = names" gives names to two values.
		`[(,](?:\s|` + comment + `)*(?:user|group)=[^=]`,
		`(?:\([^\n]*,|\(|, *(?:\n|` + comment + `))\s*(?:user|group)\s+=[^=]`,
		`\*\*\{[^}]*["'](?:user|group)["']\s*:`,
		`(?:kwargs|options)\[["'](?:user|group)["']\]\s*=[^=]`,
		`\bCredential\b`,
	}, "|"))
}()

// sessionKeyringSteps are the names of the step. Each joins a new session
// keyring, and then starts, or is followed by, the change of the account.
var sessionKeyringSteps = regexp.MustCompile(`\b(?:IN_NEW_SESSION_KEYRING|join_new_session_keyring|remote_alpha_in_new_session_keyring)\b`)

// looksAtTheAccount are the names of the look, and how its text starts.
var looksAtTheAccount = regexp.MustCompile(`\bONLY_(?:THIS_ACCOUNT|ES_USER)\b|\brequire_only_this_account\(|\$\(remote_alpha_only_this_account\)|\bwith open\("/proc/self/status"\)`)

// accountChangeProblems says what is wrong in the text of a file, and how many
// places in it change the account after the step.
func accountChangeProblems(text string, blocks, mentions []string) (problems []string, changes int) {
	covered := make([]bool, len(text))
	for _, block := range blocks {
		if !sessionKeyringSteps.MatchString(block) {
			problems = append(problems, fmt.Sprintf("this listed text has no step that joins a new session keyring:\n%s", block))
		}
		if !looksAtTheAccount.MatchString(block) {
			problems = append(problems, fmt.Sprintf("this listed text has no look at the account after the change:\n%s", block))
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
			t.Errorf("%s: %s\nA program of another account starts in a new session keyring, after a look at the account: join one first, look last, list the place in accountChangesAfterTheStep, and add the script to accountChanges. A line that starts nothing goes into accountChangeMentions with the reason.", path, problem)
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

// Without the step or the look in any one of the listed places, the check fails.
// So it does for a place that no list knows, in an old file and in a new one.
func TestAccountChangeCheckNeedsTheStepInEachPlace(t *testing.T) {
	files := scriptsForAccountChanges(t)
	for path, blocks := range accountChangesAfterTheStep {
		for i, block := range blocks {
			for name, step := range map[string]*regexp.Regexp{"step": sessionKeyringSteps, "look": looksAtTheAccount} {
				without := step.ReplaceAllString(block, "nothing")
				text := strings.Replace(files[path], block, without, 1)
				if problems, _ := accountChangeProblems(text, blocks, accountChangeMentions[path]); len(problems) < 2 {
					t.Errorf("%s without the %s in place %d: the check says %q, want the listed text and the change of the account", path, name, i+1, problems)
				}
				// Nor does it help to list the place without it.
				listed := slices.Clone(blocks)
				listed[i] = without
				if problems, _ := accountChangeProblems(text, listed, accountChangeMentions[path]); len(problems) != 1 {
					t.Errorf("%s with place %d listed without the %s: the check says %q, want one problem", path, i+1, name, problems)
				}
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
		`exec su`,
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
		`"${CHROOT}" --userspec=es:es / true`,
		`chroot --users=es / true`,
		`chroot --groups=docker / true`,
		`nsenter -t "${pid}" -S 1000 true`,
		`nsenter -t "${pid}" -S1000 true`,
		`nsenter -t "${pid}" -G 1000 true`,
		"run([\n    \"nsenter\",\n    \"-t\", pid,\n    \"-S\", \"1000\",\n])",
		`unshare -S 1000 true`,
		`unshare -mS1000 true`,
		`run(['unshare', '-S', '1000', 'true'])`,
		"unshare -m \\\n  -G 1000 true",
		`sudo -u ds true`,
		`sudo -n -u ds true`,
		`sudo -nu ds true`,
		`sudo -uds true`,
		`sudo -g docker -u ds true`,
		`sudo -g docker true`,
		`sudo --group es --user es true`,
		`sudo --us es true`,
		`sudo --chdir /tmp -u es true`,
		`sudo -p "Password for %u: " -u es true`,
		`sudo LC_ALL=C -u es true`,
		`sudo -n LC_ALL=C LANG="a b" X='a b' -u es true`,
		`run(["sudo", "LC_ALL=a b", "-u", "es", "true"])`,
		`run(['sudo', 'LC_ALL=a b', '-u', 'es', 'true'])`,
		`run(["sudo"] + ["-u", "es", "true"])`,
		`run(["sudo", *flags, "-u", "es", "true"])`,
		`run(["sudo", "-n", *flags, "true"])`,
		"run([\"sudo\",  # as the service\n     \"-u\", \"es\"])",
		`sudo -H --preserve-env=PATH --user ds true`,
		`sudo --user=ds true`,
		`/usr/bin/sudo -u ds true`,
		`if sudo -u ds -H sh -lc 'sudo -n true >/dev/null 2>&1'; then`,
		"sudo \\\n  -n \\\n  -u ds true",
		`run(["sudo", "-n", "-u", "ds", "true"])`,
		"run([\n    \"sudo\",\n    \"-u\",\n    \"ds\",\n])",
		`systemd-run --quiet --scope --uid=es true`,
		`systemd-run --uid es --scope true`,
		`systemd-run --uid es --sco true`,
		`os.setuid(uid)`,
		`os.setgid(gid)`,
		`os.setreuid(uid, uid)`,
		`os.setresuid(uid, uid, uid)`,
		`os.seteuid(uid)`,
		`libc.setfsuid(uid)`,
		`os.setegid(gid)`,
		`os.setgroups([])`,
		`os.initgroups("es", gid)`,
		`libc.setresgid(gid, gid, gid)`,
		`change = getattr(os, "setuid")`,
		`setuid`,
		`syscall.Setuid(uid)`,
		`unix.Setresuid(uid, uid, uid)`,
		`unshare --setuid 1000 true`,
		`subprocess.Popen(argv, user=uid, group=gid, extra_groups=[])`,
		"subprocess.run(\n    argv,\n    user=uid,\n)",
		"subprocess.run(argv,  # as the service\n    user=uid)",
		`subprocess.run(argv, user = uid)`,
		"subprocess.run(\n    argv,\n    user = uid,\n)",
		"subprocess.run(argv,  # as the service\n    group = gid)",
		`subprocess.Popen(user = uid, args=argv)`,
		`kwargs["user"] = uid`,
		`options['group']=gid`,
		`subprocess.run(argv, group="es")`,
		`subprocess.Popen(user=uid, args=argv)`,
		`as_account = {"user": uid, "group": gid, "extra_groups": []}`,
		`subprocess.run(argv, **{"user": uid})`,
		`subprocess.run(argv, **{"cwd": "/", 'group' : gid})`,
		`cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1}}`,
	} {
		if problems, _ := accountChangeProblems(text, nil, nil); len(problems) != 1 {
			t.Errorf("the check says %q, want one problem for %q", problems, text)
		}
	}
	for _, text := range []string{
		// These start as the same account, or as root. Root can read every key
		// anyway.
		`sudo systemctl restart es`,
		`sudo -n true`,
		`sudo LC_ALL=C python3 -u "${script}"`,
		`run(["sudo", "-n", "env", *variables, "true"])`,
		`sudo -n id -u`,
		`sudo -n sort -u "${list}"`,
		`[[ "$(id -u)" == "0" ]]`,
		`group=$(sudo stat -c '%G' "${path}")`,
		`user="$(systemctl_property User)"`,
		`{"user": meta["user"], "group": meta["group"]}`,
		`if user == "root" and group == "root":`,
		`same(user == owner, group == owners)`,
		`user, group = owner_names(st)`,
		`kwargs["user"] == "root"`,
		`os.chown(path, uid, gid)`,
		`st.st_mode & stat.S_ISUID`,
		`nsenter -t "${pid}" -n python3 -I probe.py`,
		`# the result, and such; see sudo(8) and issue 12`,
		`visu tools.su no-su su-fix true`,
		`visudo -c; tools.sudo -c; no-sudo --check`,
		// What these start is a child of systemd or of Docker.
		`systemd-run --quiet --collect --uid=es --unit=x true`,
		`docker run --user 1000:1000 image`,
		// The check does not see these: a name that is put together, a number in
		// its place, options that are in a variable, a dictionary from elsewhere,
		// an unusual order, other languages.
		`getattr(os, "set" + "uid")(uid)`,
		`libc.syscall(105, uid)`,
		`sudo "${options[@]}" true`,
		`sudo 2>/dev/null -u es true`,
		`subprocess.run(argv, **as_account)`,
		`as_account["user"] = uid`,
		`perl -e '$> = 1000; exec "true"'`,
	} {
		if problems, _ := accountChangeProblems(text, nil, nil); len(problems) != 0 {
			t.Errorf("the check says %q, want nothing for %q", problems, text)
		}
	}
	// Every option of sudo counts but the harmless ones, also one that sudo gets
	// later.
	const harmless = "EHKSknv"
	for option := 'A'; option <= 'z'; option++ {
		if option > 'Z' && option < 'a' {
			continue
		}
		want := 1
		if strings.ContainsRune(harmless, option) {
			want = 0
		}
		for _, text := range []string{"sudo -%c true", "sudo -n%c true", "sudo -%cn true", "sudo -%c -n true"} {
			text = fmt.Sprintf(text, option)
			if problems, _ := accountChangeProblems(text, nil, nil); len(problems) != want {
				t.Errorf("the check says %q, want %d problem(s) for %q", problems, want, text)
			}
			if problems, _ := accountChangeProblems(strings.Replace(text, " true", " -u es", 1), nil, nil); len(problems) != 1 {
				t.Errorf("the check says %q, want one problem for %q with -u es", problems, text)
			}
		}
	}
}

// inNewSessionKeyring is the step for a program that the script starts. The
// Python tools have it as IN_NEW_SESSION_KEYRING, the shell scripts in
// remote_alpha_in_new_session_keyring. Each script has a copy of its own, so
// that none of them loads code from another file for it.
const inNewSessionKeyring = `
import ctypes, os, sys
system = os.uname()
KEYCTL = {("Linux", "x86_64"): 250, ("Linux", "aarch64"): 219}[system.sysname, system.machine]
JOIN_SESSION_KEYRING = 1
libc = ctypes.CDLL(None, use_errno=True)
ring = libc.syscall(ctypes.c_long(KEYCTL), ctypes.c_long(JOIN_SESSION_KEYRING), None)
if ring <= 0:
    sys.exit("cannot join a new session keyring: " + (os.strerror(ctypes.get_errno()) if ring else "the answer is 0, which is no keyring's number"))
os.execvp(sys.argv[1], sys.argv[1:])
`

// onlyThisAccount is the look for a program that the script starts: the Python
// tools have it as ONLY_THIS_ACCOUNT, the shell scripts in
// remote_alpha_only_this_account.
const onlyThisAccount = `
import os, pwd, sys
uid, gid = int(sys.argv[1]), int(sys.argv[2])
groups = os.getgrouplist(pwd.getpwuid(uid).pw_name, gid)
want = {"Uid:": {str(uid)}, "Gid:": {str(gid)}, "Groups:": set(map(str, groups)),
        **dict.fromkeys(("CapInh:", "CapPrm:", "CapEff:", "CapAmb:"), {"0" * 16})}
with open("/proc/self/status") as status:
    has = {name: set(values) for name, *values in map(str.split, status) if name in want}
if has != want:
    sys.exit(f"not exactly the account {uid}, but " + ", ".join(" ".join([name, *sorted(has[name])]) for name in want if has[name] != want[name]))
os.execv(sys.argv[3], sys.argv[3:])
`

// withNoGroups makes the look for an account that gets no groups there.
var withNoGroups = strings.NewReplacer("import os, pwd, sys", "import os, sys", "groups = os.getgrouplist(pwd.getpwuid(uid).pw_name, gid)", "groups = []")

// inNewSessionKeyringElsewhere is for a test that loads a script as mod and
// runs it to its end. Only Linux has session keyrings, and the closed room in
// which a change is tried before its review answers "no such call". There the
// step is a program that only becomes its arguments, without the variable that
// macOS gives to every Python.
const inNewSessionKeyringElsewhere = `def no_keyrings():
    if sys.platform != "linux":
        return True
    import ctypes, errno
    number, get_id, of_this_session = {"x86_64": 250, "aarch64": 219}[os.uname().machine], 0, -3
    libc = ctypes.CDLL(None, use_errno=True)
    return libc.syscall(*map(ctypes.c_long, (number, get_id, of_this_session, 0))) < 0 and ctypes.get_errno() == errno.ENOSYS
if no_keyrings():
    mod.IN_NEW_SESSION_KEYRING = "import os, sys; os.environ.pop('__CF_USER_TEXT_ENCODING', None); os.execvp(sys.argv[1], sys.argv[1:])"
`

// withoutALookAtTheAccount is for such a test whose setpriv changes no account.
const withoutALookAtTheAccount = `mod.ONLY_THIS_ACCOUNT = "import os, sys; os.execv(sys.argv[3], sys.argv[3:])"
`

// Every script that changes the account has the same step and the same look, and
// no other file has one.
func TestSessionKeyringStepIsTheSameEverywhere(t *testing.T) {
	// What the step and the look do before they become their arguments. A script
	// that changes the account of a process of its own has only this.
	between := func(text, start, end string) string {
		return text[strings.Index(text, start):strings.Index(text, end)]
	}
	join, look := between(inNewSessionKeyring, "system = ", "os.execvp("), between(onlyThisAccount, "want = {", "os.execv(")
	inFunction := func(text, failure string) string {
		text = strings.Replace(strings.TrimSuffix(text, "\n"), "sys.exit(", "raise "+failure+"(", 1)
		return strings.ReplaceAll("\n"+text, "\n", "\n    ") + "\n"
	}
	steps := []string{
		"IN_NEW_SESSION_KEYRING = \"\"\"" + inNewSessionKeyring + "\"\"\"\n",
		"remote_alpha_in_new_session_keyring() {\n  local step=\"\"\n  IFS= read -r -d '' step <<'PY' || true" + inNewSessionKeyring + "PY\n  python3 -I -c \"${step}\" setpriv --inh-caps=-all -- \"$@\"\n}\n",
		inFunction(join, "OSError"), inFunction(join, "Failure"),
	}
	looks := []string{
		"ONLY_THIS_ACCOUNT = \"\"\"" + onlyThisAccount + "\"\"\"\n",
		"ONLY_THIS_ACCOUNT = \"\"\"" + withNoGroups.Replace(onlyThisAccount) + "\"\"\"\n",
		"ONLY_ES_USER = \"\"\"" + strings.Replace(onlyThisAccount, `f"not exactly the account {uid}, but "`, `"not exactly ES's user, but "`, 1) + "\"\"\"\n",
		"remote_alpha_only_this_account() {\n  cat <<'PY'" + onlyThisAccount + "PY\n}\n",
		inFunction(look, "OSError"), inFunction(look, "Failure"),
	}
	copies := func(text string, forms []string) (count int) {
		for _, form := range forms {
			count += strings.Count(text, form)
		}
		return count
	}
	for path, text := range scriptsForAccountChanges(t) {
		want := 0
		if len(accountChangesAfterTheStep[path]) != 0 {
			want = 1
		}
		if got := copies(text, steps); got != want || strings.Count(text, "keyctl") != 0 || strings.Count(text, "KEYCTL = ") != want {
			t.Errorf("%s has the step %d time(s) word for word, and the line KEYCTL = %d time(s), want %d", path, got, strings.Count(text, "KEYCTL = "), want)
		}
		// The sudo probes read one more line there.
		others := strings.Count(text, `grep -q "^NoNewPrivs:.0" /proc/self/status`)
		if got, all := copies(text, looks), strings.Count(text, "/proc/self/status")-others; got != all || min(got, 1) != want {
			t.Errorf("%s has the look %d time(s) word for word, and names /proc/self/status %d time(s)", path, got, all)
		}
	}
}

// TestOtherAccountsInTheScriptsDocs pins the rule in the Remote Alpha docs.
func TestOtherAccountsInTheScriptsDocs(t *testing.T) {
	doc := mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")
	assertContainsAll(t, "Other Accounts In The Scripts docs", compactDocSection(t, doc, "## Other Accounts In The Scripts", "## Non-Goals"),
		"What a script under `scripts/` starts as another account than root, a program or a process of its own, starts in a new, empty session keyring.",
		"A session keyring goes along to every program that a process starts, also past a change of the account, and who has it can use the keys in it.",
		"So the script joins a new one while it is still root, and changes the account after that.",
		"It also drops the inheritable capabilities, which a change of the account leaves.",
		"The process then looks in `/proc/self/status` whether it has exactly that account's user, group and groups, and no capability, before it starts a program or goes on.",
		"The config checker of the service upgrade and the socket probe for the uid 10000 run with one group, which the script names, and no others.",
		"Where the kernel or a unit refuses a new keyring, or the look finds something else, nothing runs as the other account: a tool stops with `cannot join a new session keyring` or `not exactly the account` and the reason, and a check that only looks answers `unknown`.",
		"That holds for every failure, also when the kernel says that it has no such call (`ENOSYS`): a system-call filter can say so too.",
		"An answer that is no keyring's number is a failure as well.",
		"In general a script can't notice a filter that reports success for a call that was not made. Only whoever starts the script can set one.",
		"Where a filter ends the process in place of an answer, a tool stops and says that, and a check that only looks answers `unknown`.",
		"A program that a tool starts as such an account has a session of its own, without the terminal of whoever runs the tool.",
		"A process that runs only the script's own code keeps it.",
		"The probes whether `ds` can become root are different: `ds`'s login shell gets no input from the terminal, but it can open it.",
		"Under `no_new_privs`, where no `sudo` works for `ds`, they answer `unknown`.",
		"`TestScriptsChangeTheAccountOnlyAfterANewSessionKeyring` reads every file under `scripts/` but the Go tests and compiled Python.",
		"It fails on a line that names one of the ways it knows to change the account, such as `setpriv`, `runuser`, `sudo -u`, `os.setuid` or the `user=` of Python's `subprocess`, and that is not in its list of places.",
		"It lists the exact text from the step to the look at the account, and each line that only names one of them, with the reason.",
		"Other tests run each place with a key in the keyring of the one who starts the script, and with an account that is not exactly the right one.",
		"The test reads the text only, and can't know every way to write a change of the account. The rows of `TestAccountChangeCheckFindsEachForm` are the ones that it knows.",
		"Some that it doesn't see stand there too: a name that is put together while the script runs, a system call's number in place of its name, options that are in a variable, a dictionary that is filled elsewhere, and other languages.",
		"A program that systemd or Docker starts is not the script's child and gets no keyring from it, so the test does not look for those.",
	)
	assertContainsAll(t, "SPIRE data check docs", compactDocSection(t, doc, "## Remote SPIRE Agent Bootstrap Trust And Recovery Helper", "## Remote Alpha Host Firewall"),
		"Like every command that the helper runs as `spire`, it starts in a new, empty session keyring; where the kernel or the refresh unit refuses one, the command does not run.",
		"What root starts as `spire` also has a session of its own, without the operator's terminal.",
		"When the check takes too long or prints too much, or a stop signal such as Ctrl-C comes, the helper ends its whole process group.")
}
