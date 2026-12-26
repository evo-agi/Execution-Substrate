package scripts_test

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The Linux setup clones the public repository over HTTPS by default, which
// needs no key, and hands over an SSH key (generating one if need be and
// waiting for the user to add it to GitHub) only when REPO_URL is an SSH
// URL. Before, the default was an SSH URL under the repository's old owner,
// so every fresh host made a passphrase-less key and waited for it to be
// added to GitHub (backlog QA-SECOND-OWNER, INF-20).
func TestLinuxSetupClonesThePublicRepositoryOverHTTPSAndHandsOverAKeyOnlyForSSH(t *testing.T) {
	t.Parallel()
	text := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	if got := regexp.MustCompile(`(?m)^REPO_URL=.*$`).FindAllString(text, -1); len(got) != 1 ||
		got[0] != `REPO_URL="${REPO_URL:-https://github.com/evo-agi/Execution-Substrate.git}"` {
		t.Fatalf("REPO_URL is defined as %q, want once, defaulting to the public HTTPS URL", got)
	}
	function := regexp.MustCompile(`(?ms)^repo_url_is_ssh\(\) \{\n.*?^\}\n`).FindString(text)
	if function == "" {
		t.Fatal("70_linux_setup.sh does not define repo_url_is_ssh")
	}
	for url, ssh := range map[string]bool{
		"https://github.com/evo-agi/Execution-Substrate.git":      false,
		"https://user@github.com:443/evo-agi/Execution-Substrate": false,
		"http://example.test/repo.git":                            false,
		"file:///srv/git/repo.git":                                false,
		"git://example.test/repo.git":                             false,
		"/srv/git/repo.git":                                       false,
		"./repo:with-colon":                                       false,
		"git@github.com:evo-agi/Execution-Substrate.git":          true,
		"github.com:evo-agi/Execution-Substrate.git":              true,
		"ssh://git@github.com/evo-agi/Execution-Substrate.git":    true,
		"git+ssh://git@github.com/evo-agi/Execution-Substrate":    true,
		"ssh+git://git@github.com/evo-agi/Execution-Substrate":    true,
		"git@github.com:evo-agi/Execution-Substrate:main.git":     true,
	} {
		cmd := exec.Command("bash", "-c", function+`repo_url_is_ssh "$1"`, "_", url)
		cmd.Dir = t.TempDir()
		err := cmd.Run()
		if _, exited := err.(*exec.ExitError); err != nil && !exited {
			t.Fatal(err)
		}
		if got := err == nil; got != ssh {
			t.Errorf("repo_url_is_ssh %q = %v, want %v", url, got, ssh)
		}
	}
	// The key handoff, from making a key to waiting for the user, sits in
	// the block that only an SSH URL opens, and the clone comes after it.
	open := "\n" + `if [[ "$REPO_URL_NEEDS_SSH_KEY" == true ]]; then` + "\n"
	start := strings.Index(text, open)
	if start < 0 || strings.Count(text, open) != 1 || !strings.Contains(text[:start], "if repo_url_is_ssh \"$REPO_URL\"; then\n  REPO_URL_NEEDS_SSH_KEY=true\nfi\n") {
		t.Fatal("the key handoff is not opened once by repo_url_is_ssh's answer")
	}
	end := strings.Index(text[start:], "\nfi\n")
	if end < 0 {
		t.Fatal("the key handoff block does not close")
	}
	block, after := text[start:start+end], text[start+end:]
	for _, step := range []string{`ssh-keygen -t ed25519 -f "$SSH_KEY_PATH"`, "Add this SSH public key to GitHub", `read -r -p "Press Enter after adding the key to GitHub..."`} {
		if strings.Count(block, step) != 1 || strings.Contains(text[:start], step) || strings.Contains(after, step) {
			t.Errorf("%q is not once inside the SSH-only block", step)
		}
	}
	if !strings.Contains(after, `git clone "$REPO_URL" "$CLONE_DIR"`) {
		t.Error("the clone does not come after the key handoff")
	}
	// A failed clone points at SSH access only for an SSH URL.
	if advice := `  if [[ "$REPO_URL_NEEDS_SSH_KEY" == true ]]; then
    echo "Check GitHub SSH access for $REPO_URL and rerun this script." >&2
  else
    echo "Check that $REPO_URL can be reached and rerun this script." >&2
  fi
`; strings.Count(after, advice) != 1 {
		t.Error("the clone failure advice does not depend on the SSH answer")
	}
	// The runbook that sends the user to this helper says the same.
	runbook := mustRead(t, repoPath(".runbooks/execution/Governed Execution ES Local Runtime Identity Validation.md"))
	if !strings.Contains(runbook, "clones the repository once (over HTTPS by default; it pauses for GitHub SSH-key setup only when `REPO_URL` is an SSH URL)") {
		t.Error("the local runtime identity runbook does not say the helper clones over HTTPS and asks for a key only for an SSH URL")
	}
}
