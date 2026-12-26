package scripts_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func LinuxSetupRulesScriptText(t *testing.T) string {
	t.Helper()
	return mustRead(t, repoPath(linuxSetupScript))
}

func LinuxSetupRulesFunction(t *testing.T, name string) string {
	t.Helper()
	return NomadCheckTimeLimitFunction(t, LinuxSetupRulesScriptText(t), name)
}

func LinuxSetupRulesBlock(t *testing.T, start string, end string) string {
	t.Helper()
	text := LinuxSetupRulesScriptText(t)
	if strings.Count(text, start) != 1 {
		t.Fatalf("setup script holds start marker %q %d times, want once", start, strings.Count(text, start))
	}
	from := strings.Index(text, start)
	rest := text[from:]
	if strings.Count(rest, end) != 1 {
		t.Fatalf("setup script holds end marker %q %d times after start, want once", end, strings.Count(rest, end))
	}
	return rest[:strings.Index(rest, end)]
}

func LinuxSetupRulesTail(t *testing.T, start string) string {
	t.Helper()
	text := LinuxSetupRulesScriptText(t)
	if strings.Count(text, start) != 1 {
		t.Fatalf("setup script holds start %q %d times, want once", start, strings.Count(text, start))
	}
	return text[strings.Index(text, start):]
}

func LinuxSetupRulesRunBash(t *testing.T, script string, stdin string, env ...string) (string, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "bash", "-c", script)
	command.Dir = t.TempDir()
	base := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + t.TempDir(),
		"TMPDIR=" + t.TempDir(),
		"LC_ALL=C",
	}
	command.Env = environmentWithValues(base, env...)
	command.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	if ctx.Err() != nil {
		t.Fatalf("bash timed out: %v\nstdout:\n%s\nstderr:\n%s", ctx.Err(), stdout.String(), stderr.String())
	}
	return stdout.String(), stderr.String(), err
}

func LinuxSetupRulesExitCode(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("not an exit error: %v", err)
	}
	return exitErr.ExitCode()
}

func LinuxSetupRulesRequireContains(t *testing.T, label string, got string, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Fatalf("%s: output lacks %q:\n%s", label, want, got)
	}
}

func LinuxSetupRulesWriteExecutable(t *testing.T, dir string, name string, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
	return path
}

func LinuxSetupRulesRequireOrder(t *testing.T, label string, log string, first string, second string) {
	t.Helper()
	firstIndex := strings.Index(log, first)
	secondIndex := strings.Index(log, second)
	if firstIndex < 0 {
		t.Fatalf("%s: log lacks %q:\n%s", label, first, log)
	}
	if secondIndex < 0 {
		t.Fatalf("%s: log lacks %q:\n%s", label, second, log)
	}
	if firstIndex >= secondIndex {
		t.Fatalf("%s: %q does not come before %q in:\n%s", label, first, second, log)
	}
}

func LinuxSetupRulesRequireArgsPair(t *testing.T, label string, args []string, first string, second string) {
	t.Helper()
	for i := 0; i+1 < len(args); i++ {
		if args[i] == first && args[i+1] == second {
			return
		}
	}
	t.Fatalf("%s: arguments %q lack the pair %q %q", label, args, first, second)
}

func LinuxSetupRulesMvFunction() string {
	return `mv() {
  local args=() arg
  for arg in "$@"; do
    if [[ "$arg" == "-fT" ]]; then
      args+=(-f)
    else
      args+=("$arg")
    fi
  done
  local n=${#args[@]}
  local src="${args[$((n - 2))]}"
  local dest="${args[$((n - 1))]}"
  if [[ -d "$dest" && ! -L "$dest" ]]; then
    printf 'mv: cannot overwrite directory\n' >&2
    return 1
  fi
  if [[ -n "${MV_LOG:-}" ]]; then
    printf '%s\n' "${src##*/}" >>"${MV_LOG}"
  fi
  "${REAL_MV}" "${args[@]}"
}
`
}

func LinuxSetupRulesStatFunction() string {
	return `stat() {
  case "$1" in
    -c)
      if [[ "$2" == "%a" ]]; then
        if "${REAL_STAT}" -c '%a' "$3" 2>/dev/null; then
          return 0
        fi
        "${REAL_STAT}" -f '%Lp' "$3"
        return 0
      fi
      "${REAL_STAT}" "$@"
      ;;
    *)
      "${REAL_STAT}" "$@"
      ;;
  esac
}
`
}

func LinuxSetupRulesReadLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func LinuxSetupRulesReadLines(t *testing.T, path string) []string {
	t.Helper()
	log := LinuxSetupRulesReadLog(t, path)
	if log == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(log, "\n"), "\n")
}

func LinuxSetupRulesGoFunctions(t *testing.T) string {
	t.Helper()
	names := []string{
		"select_go_toolchain_archive",
		"cleanup_go_toolchain_archive",
		"clear_go_toolchain_archive_cleanup",
		"go_toolchain_archive_cleanup_exit",
		"go_toolchain_archive_cleanup_signal",
		"require_go_toolchain_archive_cleanup_trap_ownership",
		"register_go_toolchain_archive_cleanup",
		"finish_go_toolchain_archive_cleanup",
	}
	var text strings.Builder
	for _, name := range names {
		text.WriteString(LinuxSetupRulesFunction(t, name))
		text.WriteString("\n")
	}
	return text.String()
}

func LinuxSetupRulesGoInstallScript(t *testing.T, body string) string {
	t.Helper()
	script := `set -euo pipefail
GO_REQUIRED_VERSION=go1.26.12
GO_DOWNLOAD_BASE_URL=https://go.dev/dl
GO_SELECTED_ARCHIVE=go1.26.12.linux-amd64.tar.gz
GO_SELECTED_SHA256="${EXPECTED_SHA}"
GO_PATH_PROFILE="${PROFILE_PATH}"
GO_TOOLCHAIN_ARCHIVE_CLEANUP_PATH=""
sudo() {
  printf 'sudo %s\n' "$*" >>"${LOG}"
  if [[ "${FAIL_STEP:-}" == "$1" ]]; then
    return 1
  fi
  case "$1" in
    rm)
      return 0
      ;;
    mkdir)
      return 0
      ;;
    tar)
      return 0
      ;;
    tee)
      cat >"${PROFILE_PATH}"
      return 0
      ;;
    chmod)
      chmod "$2" "${PROFILE_PATH}"
      return 0
      ;;
    *)
      return 0
      ;;
  esac
}
mktemp() {
  printf 'mktemp\n' >>"${LOG}"
  : >"${ARCHIVE_PATH}"
  printf '%s\n' "${ARCHIVE_PATH}"
}
curl() {
  printf 'curl %s\n' "$*" >>"${LOG}"
  if [[ "$*" != "--fail --location --silent --show-error -o "* ]]; then
    printf 'curl-bad-args\n' >>"${LOG}"
    return 64
  fi
  if [[ "${CURL_FAIL:-0}" == 1 ]]; then
    return 7
  fi
  return 0
}
sha256sum() {
  printf 'sha256sum %s\n' "$*" >>"${LOG}"
  if [[ "${SHA_FAIL:-0}" == 1 ]]; then
    return 1
  fi
  if [[ "${SHA_MISMATCH:-0}" == 1 ]]; then
    printf '%064d  %s\n' 0 "$1"
    return 0
  fi
  printf '%s  %s\n' "${EXPECTED_SHA}" "$1"
}
env() {
  printf 'env %s\n' "$*" >>"${LOG}"
  if [[ "$*" != "GOTOOLCHAIN=local go version" ]]; then
    printf 'env-bad-args\n' >>"${LOG}"
    return 64
  fi
  if [[ "${GO_VERSION:-go1.26.12}" == fail ]]; then
    return 1
  fi
  printf 'go version %s linux/amd64\n' "${GO_VERSION:-go1.26.12}"
}
`
	script += LinuxSetupRulesGoFunctions(t)
	script += LinuxSetupRulesFunction(t, "install_go_toolchain")
	script += "\n"
	script += body
	return script
}

func TestLinuxSetupRulesRefusesUnsupportedHosts(t *testing.T) {
	guard := LinuxSetupRulesBlock(t,
		"if [[ \"$(uname -s)\" != \"Linux\" ]]; then",
		"\n# The public repository, over HTTPS:")
	for _, test := range []struct {
		name  string
		uname string
		tools []string
		want  string
		exit  int
	}{
		{"not Linux", "Darwin", []string{"apt-get", "sudo", "systemctl"}, "Linux", 1},
		{"no apt-get", "Linux", []string{"sudo", "systemctl"}, "apt", 1},
		{"no sudo", "Linux", []string{"apt-get", "systemctl"}, "sudo", 1},
		{"no systemd", "Linux", []string{"apt-get", "sudo"}, "systemd", 1},
		{"Linux with apt-get, sudo and systemd", "Linux", []string{"apt-get", "sudo", "systemctl"}, "", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			bin := t.TempDir()
			for _, tool := range test.tools {
				LinuxSetupRulesWriteExecutable(t, bin, tool, "#!/bin/sh\nexit 0\n")
			}
			script := "set -euo pipefail\n" +
				"uname() {\n" +
				"  printf '%s\\n' \"${FAKE_UNAME_S}\"\n" +
				"}\n" +
				guard
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
				"FAKE_UNAME_S="+test.uname,
				"PATH="+bin,
			)
			if got := LinuxSetupRulesExitCode(t, err); got != test.exit {
				t.Fatalf("exit status = %d, want %d: stdout=%q stderr=%q", got, test.exit, stdout, stderr)
			}
			output := stdout + stderr
			if test.want == "" {
				if output != "" {
					t.Fatalf("accepted host printed %q", output)
				}
				return
			}
			LinuxSetupRulesRequireContains(t, test.name, output, test.want)
		})
	}
}

func TestLinuxSetupRulesCleansTempFiles(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "leader.json")
	second := filepath.Join(dir, "agent.json")
	kept := filepath.Join(dir, "kept.json")
	for _, path := range []string{first, second, kept} {
		if err := os.WriteFile(path, []byte("data\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := "set -euo pipefail\n" +
		LinuxSetupRulesFunction(t, "cleanup_tempfiles") +
		"\ncleanup_tempfiles \"$FIRST\" \"$SECOND\" \"$MISSING\"\n"
	stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
		"FIRST="+first,
		"SECOND="+second,
		"MISSING="+filepath.Join(dir, "missing"),
	)
	if err != nil {
		t.Fatalf("cleanup_tempfiles failed: %v stdout=%q stderr=%q", err, stdout, stderr)
	}
	for _, path := range []string{first, second} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("cleanup_tempfiles left %s: %v", path, err)
		}
	}
	data, err := os.ReadFile(kept)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "data\n" {
		t.Fatalf("cleanup_tempfiles changed %s to %q", kept, data)
	}
	if stdout != "" || stderr != "" {
		t.Fatalf("cleanup_tempfiles printed stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestLinuxSetupRulesDockerGroupAndReadiness(t *testing.T) {
	t.Run("ensure_user_in_docker_group", func(t *testing.T) {
		for _, test := range []struct {
			name       string
			groups     string
			wantFlag   string
			wantLog    string
			wantOutput string
			wantExit   int
		}{
			{"already a member", "operator sudo docker", "0", "", "Reusing existing docker group membership", 0},
			{"not a member", "operator sudo", "1", "usermod -aG docker operator", "", 0},
			{"group name only contains docker", "operator docker-root", "1", "usermod -aG docker operator", "", 0},
			{"group name ends with docker", "operator rootless-docker", "1", "usermod -aG docker operator", "", 0},
			{"group name in capitals", "operator DOCKER", "1", "usermod -aG docker operator", "", 0},
		} {
			t.Run(test.name, func(t *testing.T) {
				dir := t.TempDir()
				logPath := filepath.Join(dir, "sudo.log")
				script := "set -euo pipefail\n" +
					"id() {\n" +
					"  if [[ \"$*\" != \"-nG operator\" ]]; then\n" +
					"    return 1\n" +
					"  fi\n" +
					"  printf '%s\\n' \"${FAKE_GROUPS}\"\n" +
					"}\n" +
					"sudo() {\n" +
					"  printf '%s\\n' \"$*\" >>\"${SUDO_LOG}\"\n" +
					"}\n" +
					"CURRENT_USER=operator\n" +
					"DOCKER_GROUP_CHANGED=0\n" +
					LinuxSetupRulesFunction(t, "ensure_user_in_docker_group") +
					"\nif ! ensure_user_in_docker_group; then\n" +
					"  exit 7\n" +
					"fi\n" +
					"printf 'flag=%s\\n' \"${DOCKER_GROUP_CHANGED}\"\n"
				stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
					"FAKE_GROUPS="+test.groups,
					"SUDO_LOG="+logPath,
				)
				if got := LinuxSetupRulesExitCode(t, err); got != test.wantExit {
					t.Fatalf("exit status = %d, want %d: stdout=%q stderr=%q", got, test.wantExit, stdout, stderr)
				}
				LinuxSetupRulesRequireContains(t, test.name, stdout+stderr, "flag="+test.wantFlag+"\n")
				if test.wantOutput != "" {
					LinuxSetupRulesRequireContains(t, test.name, stdout+stderr, test.wantOutput)
				}
				data, err := os.ReadFile(logPath)
				if err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				log := strings.TrimSpace(string(data))
				if log != test.wantLog {
					t.Fatalf("sudo log = %q, want %q", log, test.wantLog)
				}
			})
		}
	})
	t.Run("docker_ready_for_operator", func(t *testing.T) {
		for _, test := range []struct {
			name       string
			direct     string
			sudo       string
			wantExit   int
			wantOutput string
			forbid     string
		}{
			{"docker works without sudo", "0", "1", 0, "docker: ready", "not reachable"},
			{"only sudo docker works", "1", "0", 1, "still needs re-login", "docker: ready"},
			{"docker is unreachable", "1", "1", 1, "not reachable", "docker: ready"},
		} {
			t.Run(test.name, func(t *testing.T) {
				dir := t.TempDir()
				logPath := filepath.Join(dir, "docker.log")
				script := "set -euo pipefail\n" +
					"docker() {\n" +
					"  if [[ \"${WITH_SUDO:-0}\" == 1 ]]; then\n" +
					"    return \"${DOCKER_SUDO_STATUS}\"\n" +
					"  fi\n" +
					"  return \"${DOCKER_DIRECT_STATUS}\"\n" +
					"}\n" +
					"sudo() {\n" +
					"  if [[ \"$1\" == docker ]]; then\n" +
					"    printf '%s\\n' \"$*\" >>\"${DOCKER_LOG}\"\n" +
					"    WITH_SUDO=1 docker \"${@:2}\"\n" +
					"    local status=$?\n" +
					"    WITH_SUDO=0\n" +
					"    return \"${status}\"\n" +
					"  fi\n" +
					"  \"$@\"\n" +
					"}\n" +
					LinuxSetupRulesFunction(t, "docker_ready_for_operator") +
					"\ndocker_ready_for_operator\n"
				stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
					"DOCKER_DIRECT_STATUS="+test.direct,
					"DOCKER_SUDO_STATUS="+test.sudo,
					"DOCKER_LOG="+logPath,
				)
				if got := LinuxSetupRulesExitCode(t, err); got != test.wantExit {
					t.Fatalf("exit status = %d, want %d: stdout=%q stderr=%q", got, test.wantExit, stdout, stderr)
				}
				output := stdout + stderr
				LinuxSetupRulesRequireContains(t, test.name, output, test.wantOutput)
				if strings.Contains(output, test.forbid) {
					t.Fatalf("%s output holds %q: %s", test.name, test.forbid, output)
				}
			})
		}
	})
}

func TestLinuxSetupRulesWarnsAboutExistingNomadProcesses(t *testing.T) {
	for _, test := range []struct {
		name      string
		processes string
		want      string
		notWant   string
	}{
		{"no nomad process", "", "", "Existing Nomad processes detected"},
		{"leftover nomad process", "123 root /usr/local/bin/nomad agent\n456 root /bin/bash\n",
			"123 root /usr/local/bin/nomad agent", "456 root"},
	} {
		t.Run(test.name, func(t *testing.T) {
			script := "set -euo pipefail\n" +
				"ps() {\n" +
				"  if [[ \"$*\" != \"-eo pid,user,args\" ]]; then\n" +
				"    return 1\n" +
				"  fi\n" +
				"  printf '%s' \"${FAKE_PS}\"\n" +
				"}\n" +
				LinuxSetupRulesFunction(t, "warn_existing_nomad_processes") +
				"\nwarn_existing_nomad_processes\n"
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
				"FAKE_PS="+test.processes,
			)
			if err != nil {
				t.Fatalf("warn_existing_nomad_processes failed: %v stdout=%q stderr=%q", err, stdout, stderr)
			}
			output := stdout + stderr
			if test.want != "" {
				LinuxSetupRulesRequireContains(t, test.name, output, test.want)
			}
			if test.notWant != "" && strings.Contains(output, test.notWant) {
				t.Fatalf("%s output holds %q: %s", test.name, test.notWant, output)
			}
			if test.want == "" && output != "" {
				t.Fatalf("no process row printed %q", output)
			}
		})
	}
}

func TestLinuxSetupRulesTokenFormAndRandomSecret(t *testing.T) {
	t.Run("nomad_token_has_form", func(t *testing.T) {
		valid := "9d934051-6f7e-4a81-b2c3-d4e5f6a7b8c9"
		for _, test := range []struct {
			name  string
			token string
			want  string
		}{
			{"one lower-case token", valid, "accepted"},
			{"upper-case token", "9D934051-6f7e-4a81-b2c3-d4e5f6a7b8c9", "refused"},
			{"too short", valid[:35], "refused"},
			{"trailing character", valid + "0", "refused"},
			{"trailing newline", valid + "\n", "refused"},
			{"not hexadecimal", "9d934051-6f7e-4a81-b2c3-d4e5f6a7b8cg", "refused"},
			{"empty", "", "refused"},
		} {
			t.Run(test.name, func(t *testing.T) {
				script := "set -euo pipefail\n" +
					LinuxSetupRulesFunction(t, "nomad_token_has_form") +
					"\nif nomad_token_has_form \"${TOKEN}\"; then\n" +
					"  echo accepted\n" +
					"else\n" +
					"  echo refused\n" +
					"  exit 1\n" +
					"fi\n"
				stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "", "TOKEN="+test.token)
				if test.want == "accepted" {
					if err != nil {
						t.Fatalf("nomad_token_has_form failed: %v stdout=%q stderr=%q", err, stdout, stderr)
					}
				} else if got := LinuxSetupRulesExitCode(t, err); got != 1 {
					t.Fatalf("exit status = %d, want 1: stdout=%q stderr=%q", got, stdout, stderr)
				}
				LinuxSetupRulesRequireContains(t, test.name, stdout+stderr, test.want)
			})
		}
	})
	t.Run("a new management token is random", func(t *testing.T) {
		secrets := make([]string, 0, 2)
		for i := 0; i < 2; i++ {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "keep"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			script := "set -euo pipefail\n" +
				"sudo() {\n" +
				"  if [[ \"$1\" == sync ]]; then\n" +
				"    return 0\n" +
				"  fi\n" +
				"  \"$@\"\n" +
				"}\n" +
				"nomad_management_token_write() {\n" +
				"  cat >\"$1\"\n" +
				"}\n" +
				LinuxSetupRulesFunction(t, "nomad_token_has_form") +
				LinuxSetupRulesFunction(t, "save_nomad_management_token") +
				"\nsave_nomad_management_token\n" +
				"printf '%s\\n' \"${NOMAD_SAVED_TOKEN}\"\n"
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
				"NOMAD_ACL_DIR="+dir,
				"NOMAD_ACL_MANAGEMENT_TOKEN_FILE="+filepath.Join(dir, "management-token"),
			)
			if err != nil {
				t.Fatalf("save_nomad_management_token failed: %v stdout=%q stderr=%q", err, stdout, stderr)
			}
			secret := strings.TrimSpace(stdout)
			if len(secret) != 36 || secret[14] != '4' {
				t.Fatalf("saved secret %q is not one UUID", secret)
			}
			secrets = append(secrets, secret)
		}
		if secrets[0] == secrets[1] {
			t.Fatalf("two hosts generated the same management token %q", secrets[0])
		}
	})
}

func TestLinuxSetupRulesWaitLeaderLimit(t *testing.T) {
	t.Run("stops after its limit", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "calls.log")
		script := "set -euo pipefail\n" +
			"nomad_curl() {\n" +
			"  printf 'call\\n' >>\"${CALL_LOG}\"\n" +
			"  printf '\"\"\\n'\n" +
			"}\n" +
			"sleep() {\n" +
			"  SECONDS=$((SECONDS + 1))\n" +
			"}\n" +
			"NOMAD_LEADER_WAIT_SECONDS=3\n" +
			// An ordinary variable, so the real clock doesn't move it too.
			"unset SECONDS\nSECONDS=0\n" +
			LinuxSetupRulesFunction(t, "wait_for_nomad_leader") +
			"\nif wait_for_nomad_leader; then\n" +
			"  echo accepted\n" +
			"  exit 0\n" +
			"fi\n" +
			"echo refused\n" +
			"exit 1\n"
		stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
			"CALL_LOG="+logPath,
			"NOMAD_HTTP_ADDR=https://127.0.0.1:4646",
		)
		if got := LinuxSetupRulesExitCode(t, err); got != 1 {
			t.Fatalf("exit status = %d, want 1: stdout=%q stderr=%q", got, stdout, stderr)
		}
		LinuxSetupRulesRequireContains(t, "stops after its limit", stdout+stderr, "refused")
		LinuxSetupRulesRequireContains(t, "stops after its limit", stderr, "no leader within 3s")
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(strings.Split(strings.TrimSpace(string(data)), "\n")); got != 3 {
			t.Fatalf("wait_for_nomad_leader tried %d times, want 3", got)
		}
	})
	t.Run("accepts a named leader", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "calls.log")
		script := "set -euo pipefail\n" +
			"nomad_curl() {\n" +
			"  printf 'call\\n' >>\"${CALL_LOG}\"\n" +
			"  printf '\"127.0.0.1:4647\"\\n'\n" +
			"}\n" +
			"sleep() {\n" +
			"  SECONDS=$((SECONDS + 1))\n" +
			"}\n" +
			"NOMAD_LEADER_WAIT_SECONDS=3\n" +
			// An ordinary variable, so the real clock doesn't move it too.
			"unset SECONDS\nSECONDS=0\n" +
			LinuxSetupRulesFunction(t, "wait_for_nomad_leader") +
			"\nif ! wait_for_nomad_leader; then\n" +
			"  exit 1\n" +
			"fi\n" +
			"echo accepted\n"
		stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
			"CALL_LOG="+logPath,
			"NOMAD_HTTP_ADDR=https://127.0.0.1:4646",
		)
		if err != nil {
			t.Fatalf("wait_for_nomad_leader failed: %v stdout=%q stderr=%q", err, stdout, stderr)
		}
		LinuxSetupRulesRequireContains(t, "accepts a named leader", stdout, "accepted")
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(strings.Split(strings.TrimSpace(string(data)), "\n")); got != 1 {
			t.Fatalf("wait_for_nomad_leader tried %d times for a named leader, want 1", got)
		}
	})
}

func TestLinuxSetupRulesFinishFirstStartClearsFirstStart(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "nomad.hcl")
	if err := os.WriteFile(config, []byte("data_dir = \"/x\"\n  verify_https_client    = true\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "steps.log")
	script := "set -euo pipefail\n" +
		"sudo() {\n" +
		"  \"$@\"\n" +
		"}\n" +
		"nomad_needs_restart() {\n" +
		"  printf 'record\\n' >>\"${STEPS}\"\n" +
		"  NOMAD_CONFIG_CHANGED=1\n" +
		"}\n" +
		"nomad_config_write() {\n" +
		"  cat >\"$1\"\n" +
		"}\n" +
		"restart_nomad() {\n" +
		"  printf 'restart\\n' >>\"${STEPS}\"\n" +
		"}\n" +
		"wait_for_nomad_leader() {\n" +
		"  printf 'wait\\n' >>\"${STEPS}\"\n" +
		"}\n" +
		"NOMAD_FIRST_START=1\n" +
		"NOMAD_FIRST_START_ONLY='  verify_https_client    = true'\n" +
		"NOMAD_OPEN_TO_CLIENTS='  verify_https_client    = false'\n" +
		"NOMAD_CONFIG_PATH=\"${CONFIG_PATH}\"\n" +
		LinuxSetupRulesFunction(t, "finish_nomad_first_start") +
		"\nfinish_nomad_first_start\n" +
		"printf 'first=%s\\n' \"${NOMAD_FIRST_START}\"\n"
	stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
		"CONFIG_PATH="+config,
		"STEPS="+logPath,
	)
	if err != nil {
		t.Fatalf("finish_nomad_first_start failed: %v stdout=%q stderr=%q", err, stdout, stderr)
	}
	LinuxSetupRulesRequireContains(t, "finish_nomad_first_start", stdout, "first=0\n")
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); got != "record\nrestart\nwait\n" {
		t.Fatalf("finish_nomad_first_start steps = %q, want record, restart and wait", got)
	}
	written, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	LinuxSetupRulesRequireContains(t, "finish_nomad_first_start", string(written), "verify_https_client    = false")
	if strings.Contains(string(written), "verify_https_client    = true") {
		t.Fatalf("finish_nomad_first_start left the first-start setting in nomad.hcl: %s", written)
	}
}

func TestLinuxSetupRulesGoToolchainSelectsExactArchives(t *testing.T) {
	const (
		amd64Archive = "go1.26.12.linux-amd64.tar.gz"
		amd64SHA     = "625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f"
		arm64Archive = "go1.26.12.linux-arm64.tar.gz"
		arm64SHA     = "f9d17b1a3568a74cf5ff519f43de64dd6b90460fb0fc875324b3df8aba991428"
	)
	for _, test := range []struct {
		name    string
		machine string
		want    string
		exit    int
	}{
		{"x86_64", "x86_64", "archive=" + amd64Archive + " sha=" + amd64SHA, 0},
		{"amd64", "amd64", "archive=" + amd64Archive + " sha=" + amd64SHA, 0},
		{"aarch64", "aarch64", "archive=" + arm64Archive + " sha=" + arm64SHA, 0},
		{"arm64", "arm64", "archive=" + arm64Archive + " sha=" + arm64SHA, 0},
		{"unsupported", "riscv64", "unsupported Linux architecture for Go go1.26.12: riscv64", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			script := "set -euo pipefail\n" +
				"GO_REQUIRED_VERSION=go1.26.12\n" +
				"uname() {\n" +
				"  printf '%s\\n' \"${FAKE_MACHINE}\"\n" +
				"}\n" +
				LinuxSetupRulesFunction(t, "select_go_toolchain_archive") +
				"\nselect_go_toolchain_archive\n" +
				"printf 'archive=%s sha=%s\\n' \"${GO_SELECTED_ARCHIVE}\" \"${GO_SELECTED_SHA256}\"\n"
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
				"FAKE_MACHINE="+test.machine,
			)
			if got := LinuxSetupRulesExitCode(t, err); got != test.exit {
				t.Fatalf("exit status = %d, want %d: stdout=%q stderr=%q", got, test.exit, stdout, stderr)
			}
			LinuxSetupRulesRequireContains(t, test.name, stdout+stderr, test.want)
		})
	}
}

func TestLinuxSetupRulesGoToolchainRejectsMissingPreflightAndTraps(t *testing.T) {
	for _, test := range []struct {
		name    string
		archive string
		sha     string
		want    string
	}{
		{
			"no archive selected", "", "625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f",
			"archive selection preflight did not run",
		},
		{
			"no digest selected", "go1.26.12.linux-amd64.tar.gz", "",
			"archive selection preflight did not run",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath := filepath.Join(dir, "log")
			script := "set -euo pipefail\n" +
				"GO_REQUIRED_VERSION=go1.26.12\n" +
				"GO_SELECTED_ARCHIVE=\"${SELECTED_ARCHIVE}\"\n" +
				"GO_SELECTED_SHA256=\"${SELECTED_SHA}\"\n" +
				"GO_DOWNLOAD_BASE_URL=https://go.dev/dl\n" +
				"mktemp() {\n" +
				"  printf 'mktemp\\n' >>\"${LOG}\"\n" +
				"  printf '%s\\n' \"${ROOT}/archive\"\n" +
				"}\n" +
				"curl() {\n" +
				"  printf 'curl\\n' >>\"${LOG}\"\n" +
				"  return 1\n" +
				"}\n" +
				LinuxSetupRulesGoFunctions(t) +
				LinuxSetupRulesFunction(t, "install_go_toolchain") +
				"\ninstall_go_toolchain\n"
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
				"SELECTED_ARCHIVE="+test.archive,
				"SELECTED_SHA="+test.sha,
				"LOG="+logPath,
				"ROOT="+dir,
			)
			if got := LinuxSetupRulesExitCode(t, err); got != 1 {
				t.Fatalf("exit status = %d, want 1: stdout=%q stderr=%q", got, stdout, stderr)
			}
			LinuxSetupRulesRequireContains(t, test.name, stdout+stderr, test.want)
			if _, err := os.Lstat(logPath); !os.IsNotExist(err) {
				data, readErr := os.ReadFile(logPath)
				if readErr != nil {
					t.Fatal(readErr)
				}
				t.Fatalf("preflight failure ran %q", data)
			}
		})
	}
	t.Run("pre-existing trap", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "log")
		trapPath := filepath.Join(dir, "trap")
		script := "set -euo pipefail\n" +
			"GO_REQUIRED_VERSION=go1.26.12\n" +
			"GO_SELECTED_ARCHIVE=go1.26.12.linux-amd64.tar.gz\n" +
			"GO_SELECTED_SHA256=625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f\n" +
			"GO_DOWNLOAD_BASE_URL=https://go.dev/dl\n" +
			"trap 'echo caller' TERM\n" +
			"mktemp() {\n" +
			"  printf 'mktemp\\n' >>\"${LOG}\"\n" +
			"  printf '%s\\n' \"${ROOT}/archive\"\n" +
			"}\n" +
			"curl() {\n" +
			"  printf 'curl\\n' >>\"${LOG}\"\n" +
			"  return 1\n" +
			"}\n" +
			LinuxSetupRulesGoFunctions(t) +
			LinuxSetupRulesFunction(t, "install_go_toolchain") +
			"\ninstall_go_toolchain\n"
		stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
			"LOG="+logPath,
			"ROOT="+dir,
			"TRAP_PATH="+trapPath,
		)
		if got := LinuxSetupRulesExitCode(t, err); got != 1 {
			t.Fatalf("exit status = %d, want 1: stdout=%q stderr=%q", got, stdout, stderr)
		}
		LinuxSetupRulesRequireContains(t, "pre-existing trap", stdout+stderr,
			"pre-existing TERM trap prevents Go archive installation")
		if _, err := os.Lstat(logPath); !os.IsNotExist(err) {
			data, readErr := os.ReadFile(logPath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			t.Fatalf("trap refusal ran %q", data)
		}
		if _, err := os.Lstat(trapPath); !os.IsNotExist(err) {
			t.Fatalf("trap test did not expect trap record: %v", err)
		}
	})
}

func TestLinuxSetupRulesGoToolchainInstallFailurePaths(t *testing.T) {
	const expectedSHA = "625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f"
	for _, test := range []struct {
		name      string
		env       []string
		wantLog   []string
		noLog     []string
		wantError string
	}{
		{
			"download fails",
			[]string{"CURL_FAIL=1"},
			[]string{"mktemp", "curl "},
			[]string{"sha256sum", "sudo rm", "sudo mkdir", "sudo tar", "sudo tee", "env "},
			"failed to download official Go archive",
		},
		{
			"digest command fails",
			[]string{"SHA_FAIL=1"},
			[]string{"sha256sum "},
			[]string{"sudo rm", "sudo mkdir", "sudo tar", "sudo tee", "env "},
			"",
		},
		{
			"digest mismatch",
			[]string{"SHA_MISMATCH=1"},
			[]string{"sha256sum "},
			[]string{"sudo rm", "sudo mkdir", "sudo tar", "sudo tee", "env "},
			"Go archive digest mismatch",
		},
		{
			"removing old go fails",
			[]string{"FAIL_STEP=rm"},
			[]string{"sudo rm -rf /usr/local/go"},
			[]string{"sudo mkdir", "sudo tar", "sudo tee", "env "},
			"",
		},
		{
			"making /usr/local fails",
			[]string{"FAIL_STEP=mkdir"},
			[]string{"sudo mkdir -p /usr/local"},
			[]string{"sudo tar", "sudo tee", "env "},
			"",
		},
		{
			"unpacking fails",
			[]string{"FAIL_STEP=tar"},
			[]string{"sudo tar -C /usr/local -xzf "},
			[]string{"sudo tee", "env "},
			"",
		},
		{
			"writing the profile fails",
			[]string{"FAIL_STEP=tee"},
			[]string{"sudo tee "},
			[]string{"sudo chmod", "env "},
			"",
		},
		{
			"chmod of the profile fails",
			[]string{"FAIL_STEP=chmod"},
			[]string{"sudo chmod 0644 "},
			[]string{"env "},
			"",
		},
		{
			"installed version is wrong",
			[]string{"GO_VERSION=go1.26.4"},
			[]string{"env GOTOOLCHAIN=local go version"},
			[]string{},
			"unsupported Go toolchain: expected go1.26.12",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath := filepath.Join(dir, "log")
			archivePath := filepath.Join(dir, "archive.tar.gz")
			profilePath := filepath.Join(dir, "profile.sh")
			script := LinuxSetupRulesGoInstallScript(t, "install_go_toolchain\n")
			env := append([]string{
				"EXPECTED_SHA=" + expectedSHA,
				"LOG=" + logPath,
				"ARCHIVE_PATH=" + archivePath,
				"PROFILE_PATH=" + profilePath,
			}, test.env...)
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "", env...)
			if err == nil {
				t.Fatalf("install_go_toolchain succeeded: stdout=%q stderr=%q", stdout, stderr)
			}
			if _, statErr := os.Lstat(archivePath); !os.IsNotExist(statErr) {
				t.Fatalf("failed Go install left the archive: %v", statErr)
			}
			data, readErr := os.ReadFile(logPath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			log := string(data)
			for _, want := range test.wantLog {
				if !strings.Contains(log, want) {
					t.Fatalf("log lacks %q:\n%s", want, log)
				}
			}
			for _, forbidden := range test.noLog {
				if strings.Contains(log, forbidden) {
					t.Fatalf("failed install also ran %q:\n%s", forbidden, log)
				}
			}
			if test.wantError != "" {
				LinuxSetupRulesRequireContains(t, test.name, stdout+stderr, test.wantError)
			}
		})
	}
}

func TestLinuxSetupRulesGoToolchainInstallsAndCleansUp(t *testing.T) {
	const expectedSHA = "625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f"
	dir := t.TempDir()
	logPath := filepath.Join(dir, "log")
	archivePath := filepath.Join(dir, "archive.tar.gz")
	profilePath := filepath.Join(dir, "profile.sh")
	trapsPath := filepath.Join(dir, "traps")
	cleanupPathFile := filepath.Join(dir, "cleanup-path")
	body := "install_go_toolchain\n" +
		"printf 'PATH_VALUE=%s\\n' \"${PATH}\"\n" +
		"trap -p HUP INT TERM >\"${TRAPS_PATH}\"\n" +
		"printf '%s' \"${GO_TOOLCHAIN_ARCHIVE_CLEANUP_PATH}\" >\"${CLEANUP_PATH_FILE}\"\n"
	script := "umask 002\n" + LinuxSetupRulesGoInstallScript(t, body)
	stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
		"EXPECTED_SHA="+expectedSHA,
		"LOG="+logPath,
		"ARCHIVE_PATH="+archivePath,
		"PROFILE_PATH="+profilePath,
		"TRAPS_PATH="+trapsPath,
		"CLEANUP_PATH_FILE="+cleanupPathFile,
	)
	if err != nil {
		t.Fatalf("install_go_toolchain failed: %v stdout=%q stderr=%q", err, stdout, stderr)
	}
	if _, err := os.Lstat(archivePath); !os.IsNotExist(err) {
		t.Fatalf("successful Go install left the archive: %v", err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(data)
	for _, pair := range [][2]string{
		{"mktemp", "curl "},
		{"curl ", "sha256sum "},
		{"sha256sum ", "sudo rm -rf /usr/local/go"},
		{"sudo rm -rf /usr/local/go", "sudo mkdir -p /usr/local"},
		{"sudo mkdir -p /usr/local", "sudo tar -C /usr/local -xzf "},
		{"sudo tar -C /usr/local -xzf ", "sudo tee "},
		{"sudo tee ", "sudo chmod 0644 "},
		{"sudo chmod 0644 ", "env GOTOOLCHAIN=local go version"},
	} {
		LinuxSetupRulesRequireOrder(t, "Go install success", log, pair[0], pair[1])
	}
	profile, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(profile) != "export PATH=\"/usr/local/go/bin:${PATH}\"\n" {
		t.Fatalf("Go profile = %q", profile)
	}
	info, err := os.Lstat(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("Go profile mode = %04o, want 0644", info.Mode().Perm())
	}
	pathLine := ""
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "PATH_VALUE=") {
			pathLine = strings.TrimPrefix(line, "PATH_VALUE=")
		}
	}
	if !strings.HasPrefix(pathLine, "/usr/local/go/bin:") {
		t.Fatalf("install_go_toolchain did not put /usr/local/go/bin first on PATH: %q", pathLine)
	}
	traps, err := os.ReadFile(trapsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(traps) != "" {
		t.Fatalf("install_go_toolchain left traps installed: %q", traps)
	}
	cleanupPath, err := os.ReadFile(cleanupPathFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(cleanupPath) != "" {
		t.Fatalf("install_go_toolchain left its archive cleanup path: %q", cleanupPath)
	}
}

func TestLinuxSetupRulesGoToolchainSignalsCleanArchive(t *testing.T) {
	t.Run("registers a cleanup trap for every signal", func(t *testing.T) {
		dir := t.TempDir()
		trapsPath := filepath.Join(dir, "traps")
		script := "set -euo pipefail\n" +
			"GO_TOOLCHAIN_ARCHIVE_CLEANUP_PATH=\"\"\n" +
			LinuxSetupRulesGoFunctions(t) +
			"register_go_toolchain_archive_cleanup \"${ARCHIVE_PATH}\"\n" +
			"trap -p EXIT HUP INT TERM >\"${TRAPS_PATH}\"\n"
		stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
			"ARCHIVE_PATH="+filepath.Join(dir, "archive.tar.gz"),
			"TRAPS_PATH="+trapsPath,
		)
		if err != nil {
			t.Fatalf("register_go_toolchain_archive_cleanup failed: %v stdout=%q stderr=%q",
				err, stdout, stderr)
		}
		traps := LinuxSetupRulesReadLog(t, trapsPath)
		for _, want := range []string{
			"go_toolchain_archive_cleanup_exit",
			"go_toolchain_archive_cleanup_signal HUP",
			"go_toolchain_archive_cleanup_signal INT",
			"go_toolchain_archive_cleanup_signal TERM",
		} {
			LinuxSetupRulesRequireContains(t, "cleanup traps", traps, want)
		}
	})
	for _, signal := range []syscall.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM} {
		t.Run(signal.String(), func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			archivePath := filepath.Join(dir, "archive.tar.gz")
			markerPath := filepath.Join(dir, "curl-started")
			curl := "#!/bin/sh\n" +
				"printf 'partial\\n' >> \"${ARCHIVE_PATH}\"\n" +
				": > \"${MARKER_PATH}\"\n" +
				"exec sleep 30\n"
			LinuxSetupRulesWriteExecutable(t, bin, "curl", curl)
			script := "set -euo pipefail\n" +
				"GO_REQUIRED_VERSION=go1.26.12\n" +
				"GO_DOWNLOAD_BASE_URL=https://go.dev/dl\n" +
				"GO_SELECTED_ARCHIVE=go1.26.12.linux-amd64.tar.gz\n" +
				"GO_SELECTED_SHA256=625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f\n" +
				"GO_PATH_PROFILE=\"${PROFILE_PATH}\"\n" +
				"GO_TOOLCHAIN_ARCHIVE_CLEANUP_PATH=\"\"\n" +
				"mktemp() {\n" +
				"  : >\"${ARCHIVE_PATH}\"\n" +
				"  printf '%s\\n' \"${ARCHIVE_PATH}\"\n" +
				"}\n" +
				LinuxSetupRulesGoFunctions(t) +
				LinuxSetupRulesFunction(t, "install_go_toolchain") +
				"\ninstall_go_toolchain\n"
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "bash", "-c", script)
			command.Dir = dir
			command.Env = environmentWithValues([]string{
				"PATH=" + bin + ":/usr/bin:/bin",
				"HOME=" + dir,
				"TMPDIR=" + dir,
				"LC_ALL=C",
			},
				"ARCHIVE_PATH="+archivePath,
				"MARKER_PATH="+markerPath,
				"PROFILE_PATH="+filepath.Join(dir, "profile.sh"),
			)
			command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			var stdout, stderr bytes.Buffer
			command.Stdout = &stdout
			command.Stderr = &stderr
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- command.Wait()
			}()
			markerSeen := false
			deadline := time.Now().Add(30 * time.Second)
			for !markerSeen && time.Now().Before(deadline) {
				select {
				case err := <-done:
					t.Fatalf("install_go_toolchain ended before curl held: %v stdout=%q stderr=%q",
						err, stdout.String(), stderr.String())
				default:
				}
				if _, err := os.Stat(markerPath); err == nil {
					markerSeen = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if !markerSeen {
				_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
				<-done
				t.Fatalf("install_go_toolchain never reached its download: stdout=%q stderr=%q",
					stdout.String(), stderr.String())
			}
			if _, err := os.Lstat(archivePath); err != nil {
				t.Fatalf("archive missing while download held: %v", err)
			}
			if err := syscall.Kill(-command.Process.Pid, signal); err != nil {
				t.Fatal(err)
			}
			var waitErr error
			select {
			case waitErr = <-done:
			case <-time.After(30 * time.Second):
				_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
				<-done
				t.Fatalf("install_go_toolchain did not end after %s: stdout=%q stderr=%q",
					signal, stdout.String(), stderr.String())
			}
			if ctx.Err() != nil {
				t.Fatalf("signal test timed out: %v", ctx.Err())
			}
			if waitErr == nil {
				t.Fatalf("install_go_toolchain succeeded after %s", signal)
			}
			if _, err := os.Lstat(archivePath); !os.IsNotExist(err) {
				t.Fatalf("signal %s left the archive behind: %v", signal, err)
			}
		})
	}
}

func TestLinuxSetupRulesNomadTLSMaterialRenewalBoundary(t *testing.T) {
	realMv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	realStat, err := exec.LookPath("stat")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dir30 := filepath.Join(dir, "tls30")
	dir31 := filepath.Join(dir, "tls31")
	tlsBlock := LinuxSetupRulesBlock(t, "# BEGIN nomad_tls ", "# END nomad_tls\n")
	prefix := "set -euo pipefail\n" + tlsBlock + LinuxSetupRulesMvFunction() + LinuxSetupRulesStatFunction()
	issue := prefix +
		"NOMAD_TLS_VALID_DAYS=30\n" +
		"nomad_tls_issue \"${DIR30}\"\n" +
		"NOMAD_TLS_VALID_DAYS=31\n" +
		"nomad_tls_issue \"${DIR31}\"\n"
	stdout, stderr, err := LinuxSetupRulesRunBash(t, issue, "",
		"DIR30="+dir30,
		"DIR31="+dir31,
		"REAL_MV="+realMv,
		"REAL_STAT="+realStat,
		"MV_LOG="+filepath.Join(dir, "mv-issue.log"),
	)
	if err != nil {
		t.Fatalf("nomad_tls_issue failed: %v stdout=%q stderr=%q", err, stdout, stderr)
	}
	time.Sleep(1500 * time.Millisecond)
	check := prefix +
		"if nomad_tls_material_ok \"${DIR30}\"; then\n" +
		"  echo thirty=kept\n" +
		"else\n" +
		"  echo thirty=replaced\n" +
		"fi\n" +
		"if nomad_tls_material_ok \"${DIR31}\"; then\n" +
		"  echo thirtyone=kept\n" +
		"else\n" +
		"  echo thirtyone=replaced\n" +
		"fi\n"
	stdout, stderr, err = LinuxSetupRulesRunBash(t, check, "",
		"DIR30="+dir30,
		"DIR31="+dir31,
		"REAL_MV="+realMv,
		"REAL_STAT="+realStat,
		"MV_LOG="+filepath.Join(dir, "mv-check.log"),
	)
	if err != nil {
		t.Fatalf("nomad_tls_material_ok failed: %v stdout=%q stderr=%q", err, stdout, stderr)
	}
	LinuxSetupRulesRequireContains(t, "30-day material", stdout, "thirty=replaced")
	LinuxSetupRulesRequireContains(t, "31-day material", stdout, "thirtyone=kept")
}

func TestLinuxSetupRulesNomadTLSIssueRefusesUnverifiedMaterial(t *testing.T) {
	realMv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	realOpenssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tlsDir := filepath.Join(dir, "tls")
	tlsBlock := LinuxSetupRulesBlock(t, "# BEGIN nomad_tls ", "# END nomad_tls\n")
	opensslFunction := `openssl() {
  local arg
  if [[ "${FAIL_VERIFY:-0}" == 1 ]]; then
    for arg in "$@"; do
      if [[ "$arg" == "verify" ]]; then
        printf 'openssl verify refused for test\n' >&2
        return 1
      fi
    done
  fi
  "${REAL_OPENSSL}" "$@"
}
`
	prefix := "set -euo pipefail\n" + tlsBlock + LinuxSetupRulesMvFunction() + opensslFunction
	env := []string{
		"TLS_DIR=" + tlsDir,
		"REAL_MV=" + realMv,
		"REAL_OPENSSL=" + realOpenssl,
	}
	first := prefix + "\nnomad_tls_issue \"${TLS_DIR}\"\n"
	if stdout, stderr, err := LinuxSetupRulesRunBash(t, first, "", env...); err != nil {
		t.Fatalf("initial nomad_tls_issue failed: %v stdout=%q stderr=%q", err, stdout, stderr)
	}
	old := map[string]string{}
	for _, name := range []string{"ca.pem", "server.pem", "server-key.pem"} {
		data, err := os.ReadFile(filepath.Join(tlsDir, name))
		if err != nil {
			t.Fatal(err)
		}
		old[name] = string(data)
	}
	work := t.TempDir()
	second := prefix + "\nFAIL_VERIFY=1\n" +
		"if nomad_tls_issue \"${TLS_DIR}\"; then\n" +
		"  echo accepted\n" +
		"  exit 0\n" +
		"fi\n" +
		"echo refused\n" +
		"exit 1\n"
	env = append(env, "TMPDIR="+work)
	stdout, stderr, err := LinuxSetupRulesRunBash(t, second, "", env...)
	if got := LinuxSetupRulesExitCode(t, err); got != 1 {
		t.Fatalf("exit status = %d, want 1: stdout=%q stderr=%q", got, stdout, stderr)
	}
	LinuxSetupRulesRequireContains(t, "verify refusal", stdout+stderr, "openssl verify refused for test")
	LinuxSetupRulesRequireContains(t, "verify refusal", stdout+stderr, "refused")
	for name, content := range old {
		data, err := os.ReadFile(filepath.Join(tlsDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != content {
			t.Fatalf("%s changed although verification failed", name)
		}
	}
	entries, err := os.ReadDir(work)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed nomad_tls_issue left work entries: %v", entries)
	}
}

func TestLinuxSetupRulesNomadTLSIssueReplacesKeyThenCertificateThenCA(t *testing.T) {
	realMv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tlsDir := filepath.Join(dir, "tls")
	mvLog := filepath.Join(dir, "mv.log")
	script := "set -euo pipefail\n" +
		LinuxSetupRulesBlock(t, "# BEGIN nomad_tls ", "# END nomad_tls\n") +
		LinuxSetupRulesMvFunction() +
		"\nnomad_tls_issue \"${TLS_DIR}\"\n"
	stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
		"TLS_DIR="+tlsDir,
		"REAL_MV="+realMv,
		"MV_LOG="+mvLog,
	)
	if err != nil {
		t.Fatalf("nomad_tls_issue failed: %v stdout=%q stderr=%q", err, stdout, stderr)
	}
	data, err := os.ReadFile(mvLog)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(data)); got != "server-key.pem\nserver.pem\nca.pem" {
		t.Fatalf("nomad_tls_issue replaced files in order %q, want key, certificate, CA", got)
	}
}

func TestLinuxSetupRulesNomadGossipRejectsMalformedKeyAndKeyring(t *testing.T) {
	realMv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	realStat, err := exec.LookPath("stat")
	if err != nil {
		t.Fatal(err)
	}
	gossipBlock := LinuxSetupRulesBlock(t, "# BEGIN nomad_gossip ", "# END nomad_gossip\n")
	for _, malformed := range []struct {
		name string
		key  string
	}{
		{"not base64", "not-a-base64-key"},
		{"23 bytes in base64", base64.StdEncoding.EncodeToString(make([]byte, 23))},
		{"48 bytes in base64", base64.StdEncoding.EncodeToString(make([]byte, 48))},
		{"44 characters outside base64", strings.Repeat("-", 43) + "="},
		{"text before the key", "key: " + base64.StdEncoding.EncodeToString(make([]byte, 32))},
	} {
		t.Run("malformed key from openssl/"+malformed.name, func(t *testing.T) {
			dir := t.TempDir()
			keyring := filepath.Join(dir, "server", "serf.keyring")
			script := "set -euo pipefail\n" +
				LinuxSetupRulesStatFunction() +
				LinuxSetupRulesMvFunction() +
				gossipBlock +
				"openssl() {\n" +
				"  printf '%s\\n' \"${FAKE_KEY}\"\n" +
				"}\n" +
				"if nomad_gossip_issue \"${KEYRING}\"; then\n" +
				"  echo accepted\n" +
				"  exit 0\n" +
				"fi\n" +
				"echo refused\n" +
				"exit 1\n"
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
				"KEYRING="+keyring,
				"FAKE_KEY="+malformed.key,
				"REAL_MV="+realMv,
				"REAL_STAT="+realStat,
			)
			if got := LinuxSetupRulesExitCode(t, err); got != 1 {
				t.Fatalf("exit status = %d, want 1: stdout=%q stderr=%q", got, stdout, stderr)
			}
			LinuxSetupRulesRequireContains(t, "malformed key", stdout+stderr, "refused")
			if _, err := os.Lstat(keyring); !os.IsNotExist(err) {
				t.Fatalf("malformed key wrote a keyring: %v", err)
			}
			entries, err := os.ReadDir(filepath.Dir(keyring))
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("malformed key left files in the keyring folder: %v", entries)
			}
		})
	}
	t.Run("keyring form", func(t *testing.T) {
		key := func(n int) string {
			return base64.StdEncoding.EncodeToString(make([]byte, n))
		}
		for _, test := range []struct {
			name    string
			content string
			sound   bool
			noTrace bool
		}{
			{"one 32-byte key", `["` + key(32) + `"]`, true, false},
			{"one 33-byte key", `["` + key(33) + `"]`, false, false},
			{"one 24-byte key", `["` + key(24) + `"]`, false, false},
			{"empty key list", `[]`, false, false},
			{"invalid base64 key", `["not a key!"]`, false, true},
		} {
			t.Run(test.name, func(t *testing.T) {
				dir := t.TempDir()
				server := filepath.Join(dir, "server")
				if err := os.Mkdir(server, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(server, 0o700); err != nil {
					t.Fatal(err)
				}
				keyring := filepath.Join(server, "serf.keyring")
				if err := os.WriteFile(keyring, []byte(test.content), 0o600); err != nil {
					t.Fatal(err)
				}
				script := "set -euo pipefail\n" +
					LinuxSetupRulesStatFunction() +
					gossipBlock +
					"if nomad_gossip_keyring_ok \"${KEYRING}\"; then\n" +
					"  echo accepted\n" +
					"  exit 0\n" +
					"fi\n" +
					"echo refused\n" +
					"exit 1\n"
				stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
					"KEYRING="+keyring,
					"REAL_STAT="+realStat,
				)
				if got := LinuxSetupRulesExitCode(t, err); (got == 0) != test.sound {
					t.Fatalf("exit status = %d, sound = %v: stdout=%q stderr=%q", got, test.sound, stdout, stderr)
				}
				if test.sound {
					LinuxSetupRulesRequireContains(t, test.name, stdout, "accepted")
				} else {
					LinuxSetupRulesRequireContains(t, test.name, stdout+stderr, "refused")
				}
				if test.noTrace && strings.Contains(stdout+stderr, "Traceback") {
					t.Fatalf("invalid base64 keyring printed a Python traceback: %s%s", stdout, stderr)
				}
			})
		}
	})
}

func TestLinuxSetupRulesNomadConfigWriteReplacesStaleTempName(t *testing.T) {
	realMv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	realChmod, err := exec.LookPath("chmod")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	mvScript := "#!/bin/bash\n" +
		`set -euo pipefail
args=()
for arg in "$@"; do
  if [[ "$arg" == "-fT" ]]; then
    args+=(-f)
  else
    args+=("$arg")
  fi
done
if [[ -n "${MV_LOG:-}" ]]; then
  src="${args[$((${#args[@]} - 2))]}"
  printf '%s\n' "${src##*/}" >>"${MV_LOG}"
fi
exec "${REAL_MV}" "${args[@]}"
`
	LinuxSetupRulesWriteExecutable(t, bin, "mv", mvScript)
	chmodScript := "#!/bin/bash\n" +
		`set -euo pipefail
args=()
for arg in "$@"; do
  if [[ "$arg" == "--" ]]; then
    continue
  fi
  args+=("$arg")
done
exec "${REAL_CHMOD}" "${args[@]}"
`
	LinuxSetupRulesWriteExecutable(t, bin, "chmod", chmodScript)
	target := filepath.Join(dir, "etc", "nomad.hcl")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("victim\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stale := target + ".execution-substrate-new"
	if err := os.Symlink(victim, stale); err != nil {
		t.Fatal(err)
	}
	script := "set -euo pipefail\n" +
		"umask 000\n" +
		"sudo() {\n" +
		"  \"$@\"\n" +
		"}\n" +
		LinuxSetupRulesFunction(t, "nomad_config_write") +
		"\nprintf '%s\\n' 'new-config' | nomad_config_write \"${TARGET}\"\n"
	stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
		"TARGET="+target,
		"REAL_MV="+realMv,
		"REAL_CHMOD="+realChmod,
		"MV_LOG="+filepath.Join(dir, "mv.log"),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	if err != nil {
		t.Fatalf("nomad_config_write failed: %v stdout=%q stderr=%q", err, stdout, stderr)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new-config\n" {
		t.Fatalf("nomad.hcl holds %q", data)
	}
	info, err := os.Lstat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("nomad.hcl mode = %04o, want 0640", info.Mode().Perm())
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale temporary name remains: %v", err)
	}
	victimData, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(victimData) != "victim\n" {
		t.Fatalf("nomad_config_write wrote through the stale link: %q", victimData)
	}
}

func TestLinuxSetupRulesConfigFilesTakeBackRefusesChangedInode(t *testing.T) {
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	config := filepath.Join(dir, "etc")
	if err := os.Mkdir(config, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(config, "extra.hcl")
	if err := os.WriteFile(path, []byte("# kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	script := "set -euo pipefail\n" +
		"sudo() {\n" +
		"  if [[ \"$1\" == python3 ]]; then\n" +
		"    shift\n" +
		"    python3 \"$@\"\n" +
		"    return $?\n" +
		"  fi\n" +
		"  \"$@\"\n" +
		"}\n" +
		"python3() {\n" +
		"  local program=\"${TMPDIR}/program.py\"\n" +
		"  cat >\"${program}\"\n" +
		"  \"${REAL_PYTHON}\" -I - \"${program}\" \"$3\" <<'PY'\n" +
		"import os\n" +
		"import sys\n" +
		"if not hasattr(os, \"listxattr\"):\n" +
		"    os.listxattr = lambda path: []\n" +
		"if not hasattr(os, \"removexattr\"):\n" +
		"    os.removexattr = lambda path, name: None\n" +
		"program_path = sys.argv[1]\n" +
		"folder = sys.argv[2]\n" +
		"source = open(program_path, encoding=\"utf-8\").read()\n" +
		"race_path = os.environ[\"RACE_PATH\"]\n" +
		"done = [False]\n" +
		"original_open = os.open\n" +
		"def racing_open(path, flags, *args, **kwargs):\n" +
		"    if path == race_path and not done[0]:\n" +
		"        done[0] = True\n" +
		"        os.rename(path, path + \".before\")\n" +
		"        with open(path, \"w\", encoding=\"utf-8\") as handle:\n" +
		"            handle.write(\"# replacement\\n\")\n" +
		"    return original_open(path, flags, *args, **kwargs)\n" +
		"os.open = racing_open\n" +
		"sys.argv = [\"-\", folder]\n" +
		"exec(compile(source, program_path, \"exec\"), {\"__name__\": \"__main__\"})\n" +
		"PY\n" +
		"}\n" +
		LinuxSetupRulesFunction(t, "nomad_config_files_take_back") +
		"\nif nomad_config_files_take_back \"${CONFIG}\"; then\n" +
		"  echo accepted\n" +
		"  exit 0\n" +
		"fi\n" +
		"echo refused\n" +
		"exit 1\n"
	stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
		"CONFIG="+config,
		"RACE_PATH="+path,
		"REAL_PYTHON="+realPython,
	)
	if got := LinuxSetupRulesExitCode(t, err); got != 1 {
		t.Fatalf("exit status = %d, want 1: stdout=%q stderr=%q", got, stdout, stderr)
	}
	LinuxSetupRulesRequireContains(t, "changed inode", stdout+stderr, "changed while it was taken back")
	LinuxSetupRulesRequireContains(t, "changed inode", stdout+stderr, "refused")
	before, err := os.ReadFile(path + ".before")
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != "# kept\n" {
		t.Fatalf("the original file changed to %q", before)
	}
}

func TestLinuxSetupRulesNomadCurlFlags(t *testing.T) {
	for _, test := range []struct {
		name       string
		firstStart string
		want       [][2]string
	}{
		{
			"ordinary request",
			"0",
			[][2]string{
				{"--noproxy", "*"},
				{"--proto", "=https"},
				{"--tlsv1.3", "--cacert"},
				{"--cacert", "CA_FILE"},
				{"--capath", "/dev/null"},
				{"--connect-timeout", "5"},
				{"--max-time", "10"},
			},
		},
		{
			"first-start request",
			"1",
			[][2]string{
				{"--cert", "TLS_DIR/server.pem"},
				{"--key", "TLS_DIR/server-key.pem"},
				{"--noproxy", "*"},
				{"--proto", "=https"},
				{"--cacert", "CA_FILE"},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			logPath := filepath.Join(dir, "curl-args")
			curl := "#!/bin/sh\n" +
				"printf '%s\\n' \"$@\" >\"${CURL_LOG}\"\n"
			LinuxSetupRulesWriteExecutable(t, bin, "curl", curl)
			sudo := "#!/bin/sh\n" +
				"exec \"$@\"\n"
			LinuxSetupRulesWriteExecutable(t, bin, "sudo", sudo)
			script := "set -euo pipefail\n" +
				LinuxSetupRulesFunction(t, "nomad_curl") +
				"\nnomad_curl --silent \"${TARGET_URL}\"\n"
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
				"PATH="+bin,
				"CURL_LOG="+logPath,
				"NOMAD_CACERT="+filepath.Join(dir, "ca.pem"),
				"NOMAD_TLS_DIR="+filepath.Join(dir, "tls"),
				"NOMAD_FIRST_START="+test.firstStart,
				"TARGET_URL=https://127.0.0.1:4646/v1/nodes",
			)
			if err != nil {
				t.Fatalf("nomad_curl failed: %v stdout=%q stderr=%q", err, stdout, stderr)
			}
			data, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			args := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			for _, pair := range test.want {
				second := pair[1]
				second = strings.ReplaceAll(second, "CA_FILE", filepath.Join(dir, "ca.pem"))
				second = strings.ReplaceAll(second, "TLS_DIR", filepath.Join(dir, "tls"))
				LinuxSetupRulesRequireArgsPair(t, test.name, args, pair[0], second)
			}
		})
	}
}

func TestLinuxSetupRulesRequireNomadListenerChecksAddress(t *testing.T) {
	for _, address := range []string{
		"http://127.0.0.1:4646",
		"https://localhost:4646",
		"https://127.0.0.2:4646",
		"https://127.0.0.1",
		"https://127.0.0.1:4646/path",
		"https://127.0.0.1:4646?x=1",
	} {
		t.Run(address, func(t *testing.T) {
			script := "set -euo pipefail\n" +
				LinuxSetupRulesFunction(t, "require_nomad_listener") +
				"\nrequire_nomad_listener\n"
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
				"NOMAD_HTTP_ADDR="+address,
				"NOMAD_SERVICE_UID=0",
			)
			if got := LinuxSetupRulesExitCode(t, err); got != 1 {
				t.Fatalf("exit status = %d, want 1: stdout=%q stderr=%q", got, stdout, stderr)
			}
			LinuxSetupRulesRequireContains(t, address, stdout+stderr,
				"is not https://127.0.0.1:<port>, so its listener cannot be checked; nothing was sent")
		})
	}
}

func TestLinuxSetupRulesQualifyTempFilesAndServiceChecks(t *testing.T) {
	for _, test := range []struct {
		name       string
		env        []string
		wantExit   int
		wantOutput string
		noLog      []string
	}{
		{"qualified", nil, 0, "READY=1", nil},
		{"cannot save management token", []string{"SAVE_FAIL=1"}, 1, "fake save refused",
			[]string{"systemctl enable"}},
		{"cannot enable Nomad", []string{"ENABLE_FAIL=1"}, 1,
			"failed to enable/start the root-managed nomad.service", []string{"restart"}},
		{"cannot restart Nomad", []string{"RESTART_FAIL=1"}, 1, "fake restart refused",
			[]string{"request "}},
		{"Nomad is not active", []string{"NOMAD_ACTIVE=0"}, 1,
			"nomad: systemd unit is not active after enable/start", []string{"request "}},
		{"Docker is not active", []string{"DOCKER_ACTIVE=0"}, 1,
			"docker: systemd unit is not active", []string{"request "}},
		{"Docker is not ready for the operator", []string{"DOCKER_READY_FAIL=1"}, 1,
			"fake docker refused", []string{"request "}},
		{"leader request fails", []string{"FAIL_AT=leader"}, 1, "leader request failed", nil},
		{"agent self request fails", []string{"FAIL_AT=agent"}, 1, "agent self request failed", nil},
		{"node request fails", []string{"FAIL_AT=nodes"}, 1, "node request failed", nil},
		{"listener check fails", []string{"LISTENER_FAIL=1"}, 1, "fake listener refused", nil},
		{"qualification program fails", []string{"PYTHON_FAIL=1"}, 1, "fake python refused", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			work := t.TempDir()
			logPath := filepath.Join(dir, "calls.log")
			script := "set -euo pipefail\n" +
				LinuxSetupRulesFunction(t, "cleanup_tempfiles") +
				LinuxSetupRulesFunction(t, "qualify_supported_substrate") +
				`sudo() {
  "$@"
}
mktemp() {
  local path
  while :; do
    path="${WORK}/tmp.${RANDOM}.${RANDOM}"
    if [[ ! -e "${path}" ]]; then
      break
    fi
  done
  : >"${path}"
  printf '%s\n' "${path}"
}
systemctl() {
  printf 'systemctl %s\n' "$*" >>"${CALL_LOG}"
  case "$*" in
    "enable --now nomad")
      if [[ "${ENABLE_FAIL:-0}" == 1 ]]; then
        return 1
      fi
      return 0
      ;;
    "is-active --quiet nomad")
      if [[ "${NOMAD_ACTIVE:-1}" == 1 ]]; then
        return 0
      fi
      return 1
      ;;
    "is-active --quiet docker")
      if [[ "${DOCKER_ACTIVE:-1}" == 1 ]]; then
        return 0
      fi
      return 1
      ;;
    *)
      return 0
      ;;
  esac
}
save_nomad_management_token() {
  if [[ "${SAVE_FAIL:-0}" == 1 ]]; then
    printf 'fake save refused\n' >&2
    return 1
  fi
  return 0
}
restart_nomad() {
  printf 'restart\n' >>"${CALL_LOG}"
  if [[ "${RESTART_FAIL:-0}" == 1 ]]; then
    printf 'fake restart refused\n' >&2
    return 1
  fi
  return 0
}
bootstrap_nomad_acl() {
  return 0
}
finish_nomad_first_start() {
  return 0
}
docker_ready_for_operator() {
  if [[ "${DOCKER_READY_FAIL:-0}" == 1 ]]; then
    printf 'fake docker refused\n' >&2
    return 1
  fi
  return 0
}
require_nomad_listener() {
  if [[ "${LISTENER_FAIL:-0}" == 1 ]]; then
    printf 'fake listener refused\n' >&2
    return 1
  fi
  return 0
}
nomad_curl() {
  local last=""
  local arg
  for arg in "$@"; do
    last="$arg"
  done
  printf 'request %s\n' "${last}" >>"${CALL_LOG}"
  case "${FAIL_AT:-}" in
    leader)
      [[ "${last}" != */v1/status/leader ]] || return 1
      ;;
    agent)
      [[ "${last}" != */v1/agent/self ]] || return 1
      ;;
    nodes)
      [[ "${last}" != */v1/nodes ]] || return 1
      ;;
  esac
  case "${last}" in
    */v1/status/leader)
      printf '"127.0.0.1:4647"\n'
      ;;
    */v1/agent/self)
      printf '%s\n' "${FAKE_AGENT}"
      ;;
    */v1/nodes)
      printf '%s\n' "${FAKE_NODES}"
      ;;
    *)
      return 1
      ;;
  esac
}
nomad_token_curl() {
  local token=$1
  shift
  nomad_curl "$@"
}
python3() {
  cat >/dev/null
  printf 'python %s\n' "$*" >>"${CALL_LOG}"
  if [[ "${PYTHON_FAIL:-0}" == 1 ]]; then
    printf 'fake python refused\n' >&2
    return 1
  fi
  return 0
}
SUPPORTED_SUBSTRATE_READY=0
if qualify_supported_substrate; then
  printf 'READY=%s\n' "${SUPPORTED_SUBSTRATE_READY:-}"
else
  exit 1
fi
`
			env := append([]string{
				"CALL_LOG=" + logPath,
				"TMPDIR=" + work,
				"WORK=" + work,
				"NOMAD_HTTP_ADDR=https://127.0.0.1:4646",
				"NOMAD_CACERT=" + filepath.Join(dir, "ca.pem"),
				"NOMAD_QUALIFY_TOKEN=9d934051-6f7e-4a81-b2c3-d4e5f6a7b8c9",
				"FAKE_AGENT={}",
				"FAKE_NODES=[]",
			}, test.env...)
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "", env...)
			if got := LinuxSetupRulesExitCode(t, err); got != test.wantExit {
				t.Fatalf("exit status = %d, want %d: stdout=%q stderr=%q", got, test.wantExit, stdout, stderr)
			}
			LinuxSetupRulesRequireContains(t, test.name, stdout+stderr, test.wantOutput)
			log := LinuxSetupRulesReadLog(t, logPath)
			for _, forbidden := range test.noLog {
				if strings.Contains(log, forbidden) {
					t.Fatalf("%s ran %q:\n%s", test.name, forbidden, log)
				}
			}
			entries, err := os.ReadDir(work)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("%s left temporary files: %v", test.name, entries)
			}
		})
	}
}

func TestLinuxSetupRulesDiagnosticsShellFields(t *testing.T) {
	diagnostics := LinuxSetupRulesFunction(t, "report_nomad_cpu_visibility_diagnostics")
	script := "set -euo pipefail\n" +
		"require_nomad_listener() {\n" +
		"  return 0\n" +
		"}\n" +
		"python3() {\n" +
		"  cat >/dev/null\n" +
		"  return 0\n" +
		"}\n" +
		"uname() {\n" +
		"  printf '%s\\n' \"${FAKE_ARCH}\"\n" +
		"}\n" +
		"systemd-detect-virt() {\n" +
		"  printf '%s\\n' \"${FAKE_VIRT}\"\n" +
		"}\n" +
		"find() {\n" +
		"  if [[ \"$*\" != \"/sys/devices/system/cpu -maxdepth 3 -path */cpufreq/* -type f\" ]]; then\n" +
		"    return 2\n" +
		"  fi\n" +
		"  local i=0\n" +
		"  while ((i < ${FAKE_CPUFREQ_COUNT:-0})); do\n" +
		"    printf 'file\\n'\n" +
		"    i=$((i + 1))\n" +
		"  done\n" +
		"}\n" +
		"grep() {\n" +
		"  if [[ \"$1\" != \"-qi\" || \"$2\" != \"cpu MHz\" || \"$3\" != \"/proc/cpuinfo\" ]]; then\n" +
		"    return 1\n" +
		"  fi\n" +
		"  if [[ \"${FAKE_PROC_MHZ:-absent}\" == \"present\" ]]; then\n" +
		"    return 0\n" +
		"  fi\n" +
		"  return 1\n" +
		"}\n" +
		"dmidecode() {\n" +
		"  printf '%s' \"${FAKE_DMI_OUTPUT}\"\n" +
		"}\n" +
		"sudo() {\n" +
		"  if [[ \"$1\" == dmidecode ]]; then\n" +
		"    dmidecode \"${@:2}\"\n" +
		"    return $?\n" +
		"  fi\n" +
		"  \"$@\"\n" +
		"}\n" +
		diagnostics +
		"\nreport_nomad_cpu_visibility_diagnostics\n"
	const hint = "does not expose CPU frequency data via cpufreq sysfs or /proc/cpuinfo"
	const smbios = "SMBIOS processor Current Speed is not usable on this host"
	for _, test := range []struct {
		name       string
		env        []string
		want       []string
		wantHint   bool
		wantSMBIOS bool
	}{
		{
			"no frequency source",
			[]string{
				"FAKE_ARCH=x86_64",
				"FAKE_VIRT=kvm",
				"FAKE_CPUFREQ_COUNT=0",
				"FAKE_PROC_MHZ=absent",
				"FAKE_DMI_OUTPUT=Current Speed: unknown\n",
			},
			[]string{
				"virtualization=kvm",
				"arch=x86_64",
				"cpufreq_files=0",
				"proc_cpu_mhz=absent",
				"dmi_current_speed=unknown",
			},
			true,
			true,
		},
		{
			"both frequency sources present",
			[]string{
				"FAKE_ARCH=aarch64",
				"FAKE_VIRT=none",
				"FAKE_CPUFREQ_COUNT=2",
				"FAKE_PROC_MHZ=present",
				"FAKE_DMI_OUTPUT=Current Speed: 3600 MHz\n",
			},
			[]string{
				"virtualization=none",
				"arch=aarch64",
				"cpufreq_files=2",
				"proc_cpu_mhz=present",
				"dmi_current_speed=3600 MHz",
			},
			false,
			false,
		},
		{
			"cpufreq absent but proc cpuinfo present",
			[]string{
				"FAKE_ARCH=x86_64",
				"FAKE_VIRT=kvm",
				"FAKE_CPUFREQ_COUNT=0",
				"FAKE_PROC_MHZ=present",
				"FAKE_DMI_OUTPUT=Current Speed: unknown\n",
			},
			[]string{"proc_cpu_mhz=present", "dmi_current_speed=unknown"},
			false,
			true,
		},
		{
			"proc cpuinfo absent but cpufreq present",
			[]string{
				"FAKE_ARCH=x86_64",
				"FAKE_VIRT=kvm",
				"FAKE_CPUFREQ_COUNT=2",
				"FAKE_PROC_MHZ=absent",
				"FAKE_DMI_OUTPUT=Current Speed: unknown\n",
			},
			[]string{"cpufreq_files=2", "proc_cpu_mhz=absent", "dmi_current_speed=unknown"},
			false,
			true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			env := append([]string{
				"NOMAD_HTTP_ADDR=https://127.0.0.1:4646",
				"NOMAD_QUALIFY_TOKEN=9d934051-6f7e-4a81-b2c3-d4e5f6a7b8c9",
				"NOMAD_CACERT=/unused-ca.pem",
			}, test.env...)
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "", env...)
			if err != nil {
				t.Fatalf("diagnostics failed: %v stdout=%q stderr=%q", err, stdout, stderr)
			}
			output := stdout + stderr
			for _, want := range test.want {
				LinuxSetupRulesRequireContains(t, test.name, output, want)
			}
			if strings.Contains(output, hint) != test.wantHint {
				t.Fatalf("%s hint present = %v, want %v:\n%s", test.name,
					strings.Contains(output, hint), test.wantHint, output)
			}
			if strings.Contains(output, smbios) != test.wantSMBIOS {
				t.Fatalf("%s SMBIOS message present = %v, want %v:\n%s", test.name,
					strings.Contains(output, smbios), test.wantSMBIOS, output)
			}
		})
	}
}

func LinuxSetupRulesExtractProgram(t *testing.T, functionName string) string {
	t.Helper()
	function := NomadCheckTimeLimitFunction(t, LinuxSetupRulesScriptText(t), functionName)
	return NomadCheckTimeLimitPythonProgram(t, function)
}

func LinuxSetupRulesRunQualifyCheckProgram(
	t *testing.T,
	program string,
	address string,
	caFile string,
	leader string,
	agent string,
	nodes string,
) (string, error) {
	t.Helper()
	dir := t.TempDir()
	paths := map[string]string{
		"leader.json": `"` + leader + `"`,
		"agent.json":  agent,
		"nodes.json":  nodes,
	}
	names := []string{"leader.json", "agent.json", "nodes.json"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(paths[name]), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{
		address,
		filepath.Join(dir, "leader.json"),
		filepath.Join(dir, "agent.json"),
		filepath.Join(dir, "nodes.json"),
	}
	return NomadCheckTimeLimitRunPython(t, program, args,
		"NOMAD_TOKEN="+NomadCheckTimeLimitToken,
		"NOMAD_CACERT="+caFile,
	)
}

func LinuxSetupRulesRunDiagnosticsCheckProgram(
	t *testing.T,
	program string,
	address string,
	caFile string,
) (string, error) {
	t.Helper()
	return NomadCheckTimeLimitRunPython(t, program, []string{address},
		"NOMAD_TOKEN="+NomadCheckTimeLimitToken,
		"NOMAD_CACERT="+caFile,
	)
}

func TestLinuxSetupRulesQualifyProgramChecks(t *testing.T) {
	program := LinuxSetupRulesExtractProgram(t, "qualify_supported_substrate")
	nodes := NomadCheckTimeLimitNodesBody()
	t.Run("DevMode agent", func(t *testing.T) {
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(t,
			NomadCheckTimeLimitDetailRight,
			nodes,
			NomadCheckTimeLimitReadyDetail,
		)
		agent := `{"config":{"DevMode":true,"Server":{"JobGCThreshold":"24h","EvalGCThreshold":""}},` +
			`"stats":{"serf":{"encrypted":"true"}}}`
		stdout, err := LinuxSetupRulesRunQualifyCheckProgram(t, program, server.URL, caFile,
			"127.0.0.1:4647", agent, nodes)
		if err == nil {
			t.Fatalf("qualify accepted a DevMode agent: %s", stdout)
		}
		LinuxSetupRulesRequireContains(t, "DevMode agent", stdout, "DevMode")
		if strings.Contains(stdout, "Traceback") {
			t.Fatalf("qualify printed a Python traceback: %s", stdout)
		}
	})
	t.Run("missing leader", func(t *testing.T) {
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(t,
			NomadCheckTimeLimitDetailRight,
			nodes,
			NomadCheckTimeLimitReadyDetail,
		)
		stdout, err := LinuxSetupRulesRunQualifyCheckProgram(t, program, server.URL, caFile,
			"", NomadCheckTimeLimitAgent, nodes)
		if err == nil {
			t.Fatalf("qualify accepted a missing leader: %s", stdout)
		}
		LinuxSetupRulesRequireContains(t, "missing leader", stdout, "leader missing")
		if strings.Contains(stdout, "Traceback") {
			t.Fatalf("qualify printed a Python traceback: %s", stdout)
		}
	})
	t.Run("plain HTTP address", func(t *testing.T) {
		material := NomadCheckTimeLimitIssueTLSMaterial(t)
		address, requests := NomadCheckTimeLimitProxyCounter(t)
		stdout, err := LinuxSetupRulesRunQualifyCheckProgram(t, program, address, material.CAFile,
			"127.0.0.1:4647", NomadCheckTimeLimitAgent, nodes)
		if err == nil {
			t.Fatalf("qualify accepted a plain HTTP address: %s", stdout)
		}
		LinuxSetupRulesRequireContains(t, "plain HTTP address", stdout, "must use https")
		if got := requests.Load(); got != 0 {
			t.Fatalf("qualify sent %d request(s) to a plain HTTP address", got)
		}
	})
}

func TestLinuxSetupRulesDiagnosticsProgramChecks(t *testing.T) {
	program := LinuxSetupRulesExtractProgram(t, "report_nomad_cpu_visibility_diagnostics")
	for _, test := range []struct {
		name  string
		nodes string
	}{
		{"no ready nodes", "[]"},
		{"ready node without ID", `[{"Status":"ready"}]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, caFile, _ := NomadCheckTimeLimitTLSStandIn(t,
				NomadCheckTimeLimitDetailRight,
				test.nodes,
				NomadCheckTimeLimitZeroCPUDetail,
			)
			stdout, err := LinuxSetupRulesRunDiagnosticsCheckProgram(t, program, server.URL, caFile)
			if err == nil {
				t.Fatalf("diagnostics program accepted %s: %s", test.name, stdout)
			}
			if strings.Contains(stdout, "Traceback") {
				t.Fatalf("diagnostics printed a Python traceback: %s", stdout)
			}
		})
	}
	t.Run("plain HTTP address", func(t *testing.T) {
		material := NomadCheckTimeLimitIssueTLSMaterial(t)
		address, requests := NomadCheckTimeLimitProxyCounter(t)
		stdout, err := LinuxSetupRulesRunDiagnosticsCheckProgram(t, program, address, material.CAFile)
		if err == nil {
			t.Fatalf("diagnostics accepted a plain HTTP address: %s", stdout)
		}
		LinuxSetupRulesRequireContains(t, "plain HTTP address", stdout, "must use https")
		if got := requests.Load(); got != 0 {
			t.Fatalf("diagnostics sent %d request(s) to a plain HTTP address", got)
		}
	})
}

func TestLinuxSetupRulesHashicorpAptRepositoryAndQualificationFailure(t *testing.T) {
	t.Run("HashiCorp apt repository", func(t *testing.T) {
		dir := t.TempDir()
		keyring := filepath.Join(dir, "hashicorp-archive-keyring.gpg")
		list := filepath.Join(dir, "hashicorp.list")
		logPath := filepath.Join(dir, "log")
		block := LinuxSetupRulesBlock(t,
			"echo \"==> Configuring HashiCorp apt repository\"",
			"\necho \"==> Installing Vault\"",
		)
		script := "set -euo pipefail\n" +
			"HASHICORP_KEYRING=\"${KEYRING_PATH}\"\n" +
			"HASHICORP_LIST=\"${LIST_PATH}\"\n" +
			"curl() {\n" +
			"  printf 'curl %s\\n' \"$*\" >>\"${LOG}\"\n" +
			"  printf 'fake-gpg-key\\n'\n" +
			"}\n" +
			"lsb_release() {\n" +
			"  printf 'lsb_release %s\\n' \"$*\" >>\"${LOG}\"\n" +
			"  printf 'noble\\n'\n" +
			"}\n" +
			"gpg() {\n" +
			"  if [[ \"$1\" != \"--dearmor\" || \"$2\" != \"-o\" ]]; then\n" +
			"    return 1\n" +
			"  fi\n" +
			"  cat >\"$3\"\n" +
			"}\n" +
			"sudo() {\n" +
			"  case \"$1\" in\n" +
			"    gpg)\n" +
			"      shift\n" +
			"      gpg \"$@\"\n" +
			"      ;;\n" +
			"    tee)\n" +
			"      cat >\"$2\"\n" +
			"      ;;\n" +
			"    *)\n" +
			"      \"$@\"\n" +
			"      ;;\n" +
			"  esac\n" +
			"}\n" +
			block
		stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
			"KEYRING_PATH="+keyring,
			"LIST_PATH="+list,
			"LOG="+logPath,
		)
		if err != nil {
			t.Fatalf("HashiCorp repository setup failed: %v stdout=%q stderr=%q", err, stdout, stderr)
		}
		keyData, err := os.ReadFile(keyring)
		if err != nil {
			t.Fatal(err)
		}
		if string(keyData) != "fake-gpg-key\n" {
			t.Fatalf("HashiCorp keyring holds %q", keyData)
		}
		listData, err := os.ReadFile(list)
		if err != nil {
			t.Fatal(err)
		}
		wantList := "deb [signed-by=" + keyring + "] https://apt.releases.hashicorp.com noble main\n"
		if string(listData) != wantList {
			t.Fatalf("HashiCorp apt list holds %q, want %q", listData, wantList)
		}
		log := LinuxSetupRulesReadLog(t, logPath)
		LinuxSetupRulesRequireContains(t, "HashiCorp repository", log,
			"curl -fsSL https://apt.releases.hashicorp.com/gpg")
		LinuxSetupRulesRequireContains(t, "HashiCorp repository", log, "lsb_release -cs")
	})
	t.Run("qualification failure", func(t *testing.T) {
		for _, test := range []struct {
			name        string
			qualify     string
			diagnostics string
			wantExit    int
			wantOutput  string
			noOutput    string
			wantLog     string
		}{
			{"qualification succeeds", "0", "0", 0, "==> Qualifying supported substrate baseline",
				"supported-substrate: not yet qualified", ""},
			{"qualification fails", "1", "0", 0,
				"supported-substrate: not yet qualified", "",
				"diagnostics\n"},
			{"diagnostics fail after qualification", "1", "1", 0,
				"This VM still needs manual root investigation before it matches the repo's supported profile.",
				"",
				"diagnostics\n"},
		} {
			t.Run(test.name, func(t *testing.T) {
				dir := t.TempDir()
				logPath := filepath.Join(dir, "log")
				block := LinuxSetupRulesBlock(t,
					"echo \"==> Qualifying supported substrate baseline\"",
					"\n# Cloning over SSH needs a key GitHub knows.",
				)
				script := "set -euo pipefail\n" +
					"qualify_supported_substrate() {\n" +
					"  return \"${QUALIFY_STATUS}\"\n" +
					"}\n" +
					"report_nomad_cpu_visibility_diagnostics() {\n" +
					"  printf 'diagnostics\\n' >>\"${LOG}\"\n" +
					"  if [[ \"${DIAG_STATUS:-0}\" == 1 ]]; then\n" +
					"    printf 'fake diagnostics failed\\n' >&2\n" +
					"    return 1\n" +
					"  fi\n" +
					"  return 0\n" +
					"}\n" +
					block
				stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "",
					"QUALIFY_STATUS="+test.qualify,
					"DIAG_STATUS="+test.diagnostics,
					"LOG="+logPath,
				)
				if got := LinuxSetupRulesExitCode(t, err); got != test.wantExit {
					t.Fatalf("exit status = %d, want %d: stdout=%q stderr=%q",
						got, test.wantExit, stdout, stderr)
				}
				output := stdout + stderr
				LinuxSetupRulesRequireContains(t, test.name, output, test.wantOutput)
				if test.noOutput != "" && strings.Contains(output, test.noOutput) {
					t.Fatalf("%s output holds %q:\n%s", test.name, test.noOutput, output)
				}
				if log := LinuxSetupRulesReadLog(t, logPath); log != test.wantLog {
					t.Fatalf("%s diagnostics log = %q, want %q", test.name, log, test.wantLog)
				}
			})
		}
	})
}

func TestLinuxSetupRulesTailSummaryAndExit(t *testing.T) {
	tail := LinuxSetupRulesTail(t, "echo \"==> Verifying required tools\"")
	prefix := `set -euo pipefail
git() {
  printf 'git version test\n'
}
ssh() {
  printf 'OpenSSH test\n' >&2
}
python3() {
  printf 'Python test\n'
}
openssl() {
  printf 'OpenSSL test\n'
}
curl() {
  printf 'curl test\n'
}
env() {
  if [[ "$1" != "GOTOOLCHAIN=local" || "$2" != "go" || "$3" != "version" ]]; then
    printf 'unexpected env arguments: %s\n' "$*" >&2
    return 1
  fi
  printf 'go version go1.26.12 linux/amd64\n'
}
vault() {
  printf 'Vault v2.2.2\n'
}
nomad() {
  printf 'Nomad v2.1.1\n'
}
docker() {
  printf 'Docker version test\n'
}
nomad_tls_spki_sha256() {
  printf '%s\n' "$1" >>"${SPKI_LOG}"
  if [[ "${SPKI_FAIL:-0}" == 1 ]]; then
    return 1
  fi
  printf 'spki-value\n'
}
`
	commonEnv := []string{
		"NOMAD_TLS_DIR=/tls-dir",
		"CLONE_DIR=/clone",
		"NOMAD_ACL_DIR=/acl",
		"NOMAD_HTTP_ADDR=https://127.0.0.1:4646",
		"NOMAD_TLS_SERVER_NAME=server.global.nomad",
		"NOMAD_CACERT=/tls-dir/ca.pem",
		"NOMAD_TLS_RENEW_DAYS=30",
		"NOMAD_GOSSIP_KEYRING=/gossip/serf.keyring",
		"NOMAD_ACL_MANAGEMENT_TOKEN_FILE=/acl/management-token",
		"CURRENT_USER=alice",
		"NOMAD_FIRST_START=0",
		"NOMAD_TLS_ISSUED=0",
		"NOMAD_GOSSIP_ISSUED=0",
		"DOCKER_GROUP_CHANGED=0",
		"SUPPORTED_SUBSTRATE_READY=1",
	}
	for _, test := range []struct {
		name     string
		env      []string
		wantExit int
		want     []string
		noOutput []string
		wantPin  bool
	}{
		{
			"qualified host",
			nil,
			0,
			[]string{
				"go: go version go1.26.12 linux/amd64",
				"- Supported substrate baseline: qualified.",
			},
			[]string{"not yet qualified from this script run", "did not finish Nomad's first start"},
			true,
		},
		{
			"unqualified host",
			[]string{"SUPPORTED_SUBSTRATE_READY=0"},
			1,
			[]string{
				"- Supported substrate baseline: not yet qualified from this script run.",
				"do not treat this VM as supported yet",
			},
			[]string{"- Supported substrate baseline: qualified."},
			true,
		},
		{
			"new TLS certificate announced",
			[]string{"NOMAD_TLS_ISSUED=1"},
			0,
			[]string{"- This run issued a new Nomad certificate: its key pin is spki-value."},
			nil,
			true,
		},
		{
			"new gossip keyring announced",
			[]string{"NOMAD_GOSSIP_ISSUED=1"},
			0,
			[]string{"- This run wrote a new gossip keyring and restarted Nomad."},
			nil,
			true,
		},
		{
			"docker group change announced",
			[]string{"DOCKER_GROUP_CHANGED=1"},
			0,
			[]string{
				"- Docker group membership changed for alice; log out and back in before running repo scripts without sudo.",
			},
			nil,
			true,
		},
		{
			"unfinished first start announced",
			[]string{"NOMAD_FIRST_START=1"},
			0,
			[]string{
				"- This run did not finish Nomad's first start, so Nomad may answer only root: fix the error above, then rerun.",
			},
			nil,
			true,
		},
		{
			"server pin unavailable",
			[]string{"SPKI_FAIL=1"},
			0,
			[]string{"nomad.server_spki_sha256 to <unavailable: rerun this script>"},
			nil,
			false,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			spkiLog := filepath.Join(t.TempDir(), "spki.log")
			env := append([]string{"SPKI_LOG=" + spkiLog}, environmentWithValues(commonEnv, test.env...)...)
			stdout, stderr, err := LinuxSetupRulesRunBash(t, prefix+tail, "", env...)
			if got := LinuxSetupRulesExitCode(t, err); got != test.wantExit {
				t.Fatalf("exit status = %d, want %d: stdout=%q stderr=%q",
					got, test.wantExit, stdout, stderr)
			}
			output := stdout + stderr
			for _, want := range test.want {
				LinuxSetupRulesRequireContains(t, test.name, output, want)
			}
			for _, forbidden := range test.noOutput {
				if strings.Contains(output, forbidden) {
					t.Fatalf("%s output holds %q:\n%s", test.name, forbidden, output)
				}
			}
			spkiLogData := LinuxSetupRulesReadLog(t, spkiLog)
			if test.wantPin {
				if spkiLogData != "/tls-dir/server.pem\n" {
					t.Fatalf("%s pin was computed for %q", test.name, spkiLogData)
				}
			}
		})
	}
}

func TestLinuxSetupRulesCloneAndSSHKeyFlow(t *testing.T) {
	defaults := LinuxSetupRulesBlock(t,
		"CLONE_PARENT=\"${CLONE_PARENT:-$HOME/Repositories}\"",
		"\nHASHICORP_KEYRING=",
	)
	cloneBlock := LinuxSetupRulesBlock(t,
		"# Cloning over SSH needs a key GitHub knows.",
		"\ninstall_update_window\n",
	)
	repoURL := "https://github.com/evo-agi/Execution-Substrate.git"
	sshRepoURL := "git@github.com:evo-agi/Execution-Substrate.git"
	for _, test := range []struct {
		name            string
		repoURL         string
		defaultClone    bool
		existingKey     bool
		existingPub     bool
		createCloneDir  bool
		gitStatus       string
		wantExit        int
		wantClone       bool
		wantKeygen      bool
		wantOutput      []string
		noOutput        []string
		checkSSHMode    bool
		checkKeyCreated bool
	}{
		{
			"public HTTPS clone uses the default folders",
			repoURL, true, false, false, false, "", 0, true, false, nil,
			[]string{"Add this SSH public key", "Generating SSH key"}, false, false,
		},
		{
			"SSH clone generates a key and hands it over",
			sshRepoURL, false, false, false, false, "", 0, true, true,
			[]string{"Generating SSH key", "ssh-ed25519 generated", "Add this SSH public key"},
			nil, true, true,
		},
		{
			"existing SSH key is reused",
			sshRepoURL, false, true, true, false, "", 0, true, false,
			[]string{"Reusing existing SSH key"},
			[]string{"Generating SSH key"}, false, false,
		},
		{
			"missing SSH public key stops the setup",
			sshRepoURL, false, true, false, false, "", 1, false, false,
			[]string{"SSH public key is missing"},
			[]string{"Add this SSH public key"}, false, false,
		},
		{
			"existing clone target stops before cloning",
			repoURL, false, false, false, true, "", 1, false, false,
			[]string{"Clone target already exists"},
			[]string{"==> Cloning repository"}, false, false,
		},
		{
			"HTTPS clone failure advises checking the URL",
			repoURL, false, false, false, false, "1", 1, true, false,
			[]string{"Repository clone failed", "Check that " + repoURL + " can be reached"},
			[]string{"Check GitHub SSH access"}, false, false,
		},
		{
			"SSH clone failure advises checking GitHub SSH access",
			sshRepoURL, false, false, false, false, "1", 1, true, true,
			[]string{"Repository clone failed", "Check GitHub SSH access for " + sshRepoURL},
			[]string{"Check that " + sshRepoURL}, false, false,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			keygenScript := "#!/bin/sh\n" +
				"printf '<%s>\\n' \"$@\" >\"${SSH_KEYGEN_LOG}\"\n" +
				"path=\"\"\n" +
				"while [ $# -gt 0 ]; do\n" +
				"  if [ \"$1\" = \"-f\" ]; then\n" +
				"    path=$2\n" +
				"    shift 2\n" +
				"    continue\n" +
				"  fi\n" +
				"  shift\n" +
				"done\n" +
				"printf 'generated-key\\n' >\"$path\"\n" +
				"printf 'ssh-ed25519 generated\\n' >\"$path.pub\"\n"
			LinuxSetupRulesWriteExecutable(t, bin, "ssh-keygen", keygenScript)
			home := filepath.Join(dir, "home")
			if err := os.Mkdir(home, 0o755); err != nil {
				t.Fatal(err)
			}
			if test.existingKey {
				sshDir := filepath.Join(home, ".ssh")
				if err := os.MkdirAll(sshDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sshDir, "id_ed25519"), []byte("existing-key\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if test.existingPub {
					if err := os.WriteFile(filepath.Join(sshDir, "id_ed25519.pub"),
						[]byte("ssh-ed25519 existing\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			cloneDir := filepath.Join(dir, "clone target")
			if test.createCloneDir {
				if err := os.MkdirAll(cloneDir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			expectedCloneDir := cloneDir
			if test.defaultClone {
				expectedCloneDir = filepath.Join(home, "Repositories", "Execution Substrate")
			}
			keyPath := filepath.Join(home, ".ssh", "id_ed25519")
			gitLog := filepath.Join(dir, "git.log")
			keygenLog := filepath.Join(dir, "keygen.log")
			script := "set -euo pipefail\n" +
				defaults + "\n" +
				"hostname() {\n" +
				"  printf 'testhost\\n'\n" +
				"}\n" +
				"git() {\n" +
				"  printf '%s\\n' \"$@\" >>\"${GIT_LOG}\"\n" +
				"  return \"${GIT_STATUS:-0}\"\n" +
				"}\n" +
				LinuxSetupRulesFunction(t, "repo_url_is_ssh") +
				cloneBlock
			env := []string{
				"HOME=" + home,
				"USER=alice",
				"REPO_URL=" + test.repoURL,
				"GIT_LOG=" + gitLog,
				"GIT_STATUS=" + test.gitStatus,
				"SSH_KEYGEN_LOG=" + keygenLog,
				"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
			}
			if !test.defaultClone {
				env = append(env, "CLONE_DIR="+cloneDir)
			}
			stdout, stderr, err := LinuxSetupRulesRunBash(t, script, "\n", env...)
			if got := LinuxSetupRulesExitCode(t, err); got != test.wantExit {
				t.Fatalf("exit status = %d, want %d: stdout=%q stderr=%q",
					got, test.wantExit, stdout, stderr)
			}
			output := stdout + stderr
			for _, want := range test.wantOutput {
				LinuxSetupRulesRequireContains(t, test.name, output, want)
			}
			for _, forbidden := range test.noOutput {
				if strings.Contains(output, forbidden) {
					t.Fatalf("%s output holds %q:\n%s", test.name, forbidden, output)
				}
			}
			keygenLines := LinuxSetupRulesReadLines(t, keygenLog)
			if test.wantKeygen {
				want := []string{
					"<-t>", "<ed25519>", "<-f>", "<" + keyPath + ">",
					"<-N>", "<>", "<-C>", "<alice@testhost>",
				}
				if strings.Join(keygenLines, "\n") != strings.Join(want, "\n") {
					t.Fatalf("ssh-keygen arguments = %q, want %q", keygenLines, want)
				}
			} else if len(keygenLines) != 0 {
				t.Fatalf("ssh-keygen ran unexpectedly: %q", keygenLines)
			}
			gitLines := LinuxSetupRulesReadLines(t, gitLog)
			if test.wantClone {
				want := []string{"clone", test.repoURL, expectedCloneDir}
				if strings.Join(gitLines, "\n") != strings.Join(want, "\n") {
					t.Fatalf("git arguments = %q, want %q", gitLines, want)
				}
			} else if len(gitLines) != 0 {
				t.Fatalf("git ran unexpectedly: %q", gitLines)
			}
			if test.checkSSHMode {
				info, err := os.Lstat(filepath.Join(home, ".ssh"))
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != 0o700 {
					t.Fatalf(".ssh mode = %04o, want 0700", info.Mode().Perm())
				}
			}
			if test.checkKeyCreated {
				keyData, err := os.ReadFile(keyPath)
				if err != nil {
					t.Fatal(err)
				}
				if string(keyData) != "generated-key\n" {
					t.Fatalf("generated key file holds %q", keyData)
				}
				pubData, err := os.ReadFile(keyPath + ".pub")
				if err != nil {
					t.Fatal(err)
				}
				if string(pubData) != "ssh-ed25519 generated\n" {
					t.Fatalf("generated public key holds %q", pubData)
				}
			}
			if test.defaultClone && test.wantClone {
				info, err := os.Stat(filepath.Join(home, "Repositories"))
				if err != nil || !info.IsDir() {
					t.Fatalf("default clone parent was not created: %v %v", info, err)
				}
			}
		})
	}
}
