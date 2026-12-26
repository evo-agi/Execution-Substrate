package scripts_test

// The operator-healthcheck-tls routes start their staged helper with sudo, and
// sudo may wait for a password while the clean-up of a lost connection removes
// the stage folder. The run step enters that folder and uses names inside it, so
// it never works in another folder with the same name.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const remoteAlphaOperatorHealthcheckTLSHelperName = "remote_alpha_operator_healthcheck_tls_renew.sh"

// remoteAlphaOperatorReplaceStage is a shell function that replaces the folder
// $1 by another one with the same name, whose two helpers only write to $2.
const remoteAlphaOperatorReplaceStage = `
replace_stage() {
  /bin/rm -rf -- "$1"
  mkdir -p -- "$1/scripts/internal"
  printf '#!/usr/bin/env bash\necho public >>%q\n' "$2" >"$1/scripts/` + remoteAlphaOperatorHealthcheckTLSHelperName + `"
  printf 'echo internal >>%q\nremote_alpha_operator_healthcheck_tls_renew_main() { :; }\n' "$2" >"$1/scripts/internal/` + remoteAlphaOperatorHealthcheckTLSHelperName + `"
  chmod 0700 "$1" "$1/scripts/` + remoteAlphaOperatorHealthcheckTLSHelperName + `"
}
`

// remoteAlphaOperatorStageOnFakeHost sets stage to the one stage folder of the
// route on the fake host.
const remoteAlphaOperatorStageOnFakeHost = `
stage="$(printf '%s\n' "${FAKE_REMOTE_ROOT}"/tmp/execution-substrate-remote-alpha-operator-healthcheck-tls-renew-*)"
[[ -d "${stage}" ]] || { echo "fake host: no stage folder at ${stage}" >&2; exit 70; }
`

// remoteAlphaOperatorLogOf reads a log of a stand-in, or "" when it wrote none.
func remoteAlphaOperatorLogOf(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

func TestRemoteAlphaOperatorHealthcheckTLSRunStaysInItsStageFolder(t *testing.T) {
	t.Parallel()
	page := mustRead(t, filepath.Join(executionSubstrateRepoRoot, ".docs", "system_overview", "remote_supported_host_alpha.md"))
	assertContainsAll(t, "remote_supported_host_alpha.md", strings.Join(strings.Fields(page), " "),
		"Before `sudo` may ask for a password, the remote command enters the stage folder that this run made and starts the helper by its name inside it. When that folder is gone or replaced by then, nothing runs.",
	)
	routes := map[string][]string{
		"status": {"operator-healthcheck-tls-status"},
		"renew":  {"operator-healthcheck-tls-renew", "--execute-renew"},
	}
	for name, route := range routes {
		args := append([]string{"recovery-session", route[0], "--ssh-target", "ds@m75q-test", "--interactive-tty"}, route[1:]...)

		// Like sudo, and unlike exec in Bash, the stand-in starts the command by
		// the name it was given, not by a path made from $PWD. sudo-rs, the sudo
		// of newer Ubuntu releases, makes a full path of the command first.
		for sudo, resolve := range map[string]string{
			"sudo":    "",
			"sudo-rs": `if [[ "$1" == */* && "$1" != /* ]]; then full="$(pwd -P)/$1"; shift; set -- "${full}" "$@"; fi` + "\n",
		} {
			t.Run(name+"/replaced while "+sudo+" asks", func(t *testing.T) {
				t.Parallel()
				h := setupFakeRemoteAlphaESServiceTLSHarness(t)
				other := filepath.Join(t.TempDir(), "other-folder.log")
				writeExecutable(t, h.remoteBin, "sudo", "#!/usr/bin/env bash\nset -euo pipefail\n"+remoteAlphaOperatorReplaceStage+remoteAlphaOperatorStageOnFakeHost+resolve+
					`replace_stage "${stage}" '`+other+`'
printf '%s\n' "$*" >>'`+h.sudoLog+`'
"$@"
`)
				output, err := runRemoteAlphaOperatorWithPTY(t, h.env(), args...)
				if err == nil {
					t.Errorf("the route succeeded although its stage folder was gone:\n%s", output)
				}
				if got := remoteAlphaOperatorLogOf(t, h.sudoLog); !strings.Contains(got, remoteAlphaOperatorHealthcheckTLSHelperName) {
					t.Fatalf("the run step did not reach sudo: %q\n%s", got, output)
				}
				if got := remoteAlphaOperatorLogOf(t, other); got != "" {
					t.Errorf("the run step started a helper of another folder: %q\n%s", got, output)
				}
				if got := remoteAlphaOperatorLogOf(t, h.helperLog); got != "" {
					t.Errorf("a helper ran: %q", got)
				}
			})
		}

		t.Run(name+"/link in its place after the check", func(t *testing.T) {
			t.Parallel()
			h := setupFakeRemoteAlphaESServiceTLSHarness(t)
			writeExecutable(t, h.remoteBin, "find", "#!/usr/bin/env bash\nset -euo pipefail\n"+remoteAlphaOperatorStageOnFakeHost+`
/usr/bin/find "$@"
mv -- "${stage}" "${stage%/*}/moved"
ln -s -- "${stage%/*}/moved" "${stage}"
`)
			output, err := runRemoteAlphaOperatorWithPTY(t, h.env(), args...)
			if err == nil {
				t.Errorf("the route succeeded behind a link:\n%s", output)
			}
			assertContainsAll(t, name, output, "the staged helper folder is not the folder that this run made; not running it")
			if got := remoteAlphaOperatorLogOf(t, h.sudoLog) + remoteAlphaOperatorLogOf(t, h.helperLog); got != "" {
				t.Errorf("the run step went on behind a link: %q", got)
			}
		})

		// Root runs this directly and other users through sudo -n, as CI does;
		// it skips when neither works.
		t.Run(name+"/folder of another account in its place after the check", func(t *testing.T) {
			t.Parallel()
			h := setupFakeRemoteAlphaESServiceTLSHarness(t)
			mkdirFakeRemoteAlphaHostTmp(t, h.remoteRoot)
			other := filepath.Join(t.TempDir(), "other-folder.log")
			foreign := filepath.Join(h.remoteRoot, "tmp", "foreign")
			made := exec.Command("/bin/bash", "-c", remoteAlphaOperatorReplaceStage+`replace_stage "$1" "$2"`, "bash", foreign, other)
			made.Dir = h.remoteRoot
			if output, err := made.CombinedOutput(); err != nil {
				t.Fatalf("make the other folder: %v\n%s", err, output)
			}
			account := strconv.Itoa(remoteAlphaOutputDirOtherAccount)
			remoteAlphaOutputDirPrivileged(t, "chown", account+":"+account, foreign)
			remoteAlphaOutputDirPrivileged(t, "chmod", "0755", foreign)
			t.Cleanup(func() {
				left, _ := filepath.Glob(filepath.Join(h.remoteRoot, "tmp", "*"))
				if len(left) > 0 {
					self := strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid())
					remoteAlphaOutputDirPrivileged(t, append([]string{"chown", "-R", self}, left...)...)
				}
			})
			writeExecutable(t, h.remoteBin, "find", "#!/usr/bin/env bash\nset -euo pipefail\n"+remoteAlphaOperatorStageOnFakeHost+`
/usr/bin/find "$@"
mv -- "${stage}" "${stage%/*}/moved"
mv -- "${stage%/*}/foreign" "${stage}"
`)
			output, err := runRemoteAlphaOperatorWithPTY(t, h.env(), args...)
			if err == nil {
				t.Errorf("the route succeeded in another account's folder:\n%s", output)
			}
			assertContainsAll(t, name, output, "the staged helper folder is not the folder that this run made; not running it")
			if got := remoteAlphaOperatorLogOf(t, h.sudoLog) + remoteAlphaOperatorLogOf(t, other); got != "" {
				t.Errorf("the run step went on in another account's folder: %q", got)
			}
		})
	}
}

// The helper itself reads its internal part from the folder it was started in,
// also when another folder has the same name by then.
func TestRemoteAlphaOperatorHealthcheckTLSHelperStaysInItsFolder(t *testing.T) {
	t.Parallel()
	helper := mustRead(t, remoteAlphaOperatorHealthcheckTLSScriptPath())
	for _, replaced := range []bool{false, true} {
		root := t.TempDir()
		stage, bin := filepath.Join(root, "stage"), filepath.Join(root, "bin")
		own, other := filepath.Join(root, "own.log"), filepath.Join(root, "other.log")
		for _, dir := range []string{filepath.Join(stage, "scripts", "internal"), bin} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		writeExecutable(t, filepath.Join(stage, "scripts"), remoteAlphaOperatorHealthcheckTLSHelperName, helper)
		writeExecutable(t, filepath.Join(stage, "scripts", "internal"), remoteAlphaOperatorHealthcheckTLSHelperName,
			"remote_alpha_operator_healthcheck_tls_renew_main() { printf '%s\\n' \"$*\" >>'"+own+"'; }\n")
		if replaced {
			writeExecutable(t, bin, "dirname", "#!/usr/bin/env bash\nset -euo pipefail\n"+remoteAlphaOperatorReplaceStage+
				"replace_stage '"+stage+"' '"+other+"'\nexec /usr/bin/dirname \"$@\"\n")
		}
		cmd := exec.Command("/bin/bash", "-c", `cd -P -- "$1" && "./scripts/$2" --status`, "bash", stage, remoteAlphaOperatorHealthcheckTLSHelperName)
		cmd.Dir = root
		cmd.Env = envWithPath(bin)
		output, err := cmd.CombinedOutput()
		if got := remoteAlphaOperatorLogOf(t, other); got != "" {
			t.Errorf("the helper read the internal part of another folder: %q\n%s", got, output)
		}
		want := "--status\n"
		if replaced {
			want = ""
		}
		if got := remoteAlphaOperatorLogOf(t, own); got != want || (err == nil) == replaced {
			t.Errorf("replaced=%v: own helper log %q, want %q (error %v)\n%s", replaced, got, want, err, output)
		}
	}
}
