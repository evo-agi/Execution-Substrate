package executionsubstrate_test

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const revocationRunbook = ".runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md"

// revocationScopeSentences are the sentences of the revocation runbook that
// say what an artifact revocation does not cover (the same payload bytes
// published again as another artifact), how far step 2 can reach, and how
// step 8 stops a publisher. Each must appear exactly once.
var revocationScopeSentences = []string{
	"This runbook stops ES from admitting one artifact, or everything that one AGS signing key signed, and stops a caller from publishing, on a host where EGS and ES run as systemd units (the Remote Alpha box).",
	"A revocation names one artifact digest, not the payload bytes, and ES has no revocation by payload digest.",
	"AGS derives the artifact digest from the payload digest, the artifact type, the intent digest and the publisher ([.docs/system_overview/contracts.md](../../.docs/system_overview/contracts.md), section 3), so the same bytes published again under another intent digest or artifact type, by the same publisher or another one, are a new artifact that this revocation does not name, and ES admits it wherever it accepts that type (as a mount, any type).",
	"Step 8 stops a publisher from doing that.",
	"No route or tool lists what a publisher has published, so step 2 can revoke only the copies whose artifact digests you know: those in the publisher's publish responses, and those that step 5's listing prints for runs already sent to Nomad, with each run's submitter.",
	"If a copy you cannot find must not run, revoking the AGS signer is today's only complete stop: it stops every artifact at once.",
	"- To stop a publisher in step 8: its SPIFFE path, such as `service/control-plane`.",
	"Each command below prints only the revocation lists, the allowed signers, a key ID, the problems it finds in those lists, a run's status, run ID and artifact digest, or AGS's publish allowlist.",
	"### 8. Stop a publisher",
	"A revoked artifact's publisher can publish the same bytes again as a new artifact (\"What is it?\").",
	"AGS lets a caller publish when an entry of `authorization.allowed_spiffe_path_prefixes` in `/etc/execution-substrate/ags.json` is the caller's SPIFFE path, or a prefix of that path that ends where a `/` follows ([.docs/system_overview/contracts.md](../../.docs/system_overview/contracts.md), section 3A).",
	"For a `user/<name>` caller, revoke the name with step 9 of [.runbooks/system/Governed Execution ES Remote Alpha User Identity.md](Governed%20Execution%20ES%20Remote%20Alpha%20User%20Identity.md) instead of this step: it removes every entry for the name from both allowlists and restarts AGS and ES.",
	"For any other caller, remove its entries with the blocks below.",
	"AGS reads `ags.json` only when it starts, so it keeps accepting the caller's publish requests until `ags.service` restarts.",
	"`ags.json` holds AGS's private signing key (`signer.private_key_hex`), and whoever has that key can sign any artifact ES admits: do not open `ags.json` in an editor, with `sudo -e` or with `cat`.",
	"The blocks print only the allowlist.",
	"From the Mac, open a root shell on the box with `ssh -t <box> sudo -i`, and in it hold the lock that every tool which writes `ags.json` holds, so that none of them changes the file until you are done:",
	"This is the command of step 6 of the User Identity runbook (\"Network access\"), which says what `umask 077` and `-o` do: it opens a shell that holds the lock until you leave it.",
	"If the command returns at once with exit status 1, one of those tools is running: wait for it to finish and try again.",
	"While the shell is open, those tools refuse to run and name a shell opened at step 6 of the User Identity runbook as a possible holder: this shell is one too.",
	"Set `CALLER` to the caller's SPIFFE path without `spiffe://execution.internal/`, then keep a copy of `ags.json` and remove every entry that lets the caller publish:",
	"Expect a line `removed '<entry>'` for each entry, then `the file keeps its owner and mode`, then the allowlist without them.",
	"An entry that is a prefix of the caller's path also lets every other caller below it publish, so removing it stops them too, and the block says so for each such entry.",
	"When no entry lets the caller publish, the block says so and changes nothing.",
	"It refuses, and changes nothing, when the removal would leave the allowlist empty, because AGS refuses to start with an empty allowlist: to stop every publisher, revoke the AGS signer with step 2 instead.",
	"Still in that shell, restart AGS:",
	"Expect `active`. The wait matters, as in step 3.",
	"If it prints anything else, `journalctl -u ags.service --since \"-1 min\" --no-pager` names what AGS refused: put the copy back with `cp -p /root/ags.json.before-publisher-stop /etc/execution-substrate/ags.json`, run the block again and check that it prints `active`.",
	"Then delete the copy with `rm /root/ags.json.before-publisher-stop`: it holds the signing key too, and it is no way to undo this step later, since putting it back would also undo every later change to `ags.json`, a user `revoke` among them.",
	"Leave the locked shell with `exit`.",
	"Then revoke with step 2 each copy the caller published whose artifact digest you know (\"What is it?\" says where to find them).",
	"This runbook gives no command to let the caller publish again.",
}

// revocationStep8Lines are the shell lines of step 8, as the runbook gives
// them, in order. The program between them is checked by
// ags/config/revocation_runbook_step8_test.go.
var revocationStep8Lines = []string{
	"(umask 077 && exec flock -n -o /run/execution-substrate-remote-alpha-user-identity.lock bash)",
	"CALLER='<caller path, such as service/control-plane>'",
	"cp -p /etc/execution-substrate/ags.json /root/ags.json.before-publisher-stop",
	`python3 -I - /etc/execution-substrate/ags.json "$CALLER" <<'PY'`,
	"systemctl restart ags.service",
	"sleep 5",
	"systemctl is-active ags.service",
}

// revocationScopeRefused are wordings the runbook must not carry: the
// earlier sentences that named one entry, or a step that had no way to find
// the copies.
var revocationScopeRefused = []string{
	"remove its entry from AGS's",
	"each copy it already published",
	"and ES admits it. ",
}

// TestRevocationRunbookSaysWhatARevocationDoesNotCover keeps the revocation
// runbook's limit true: the runbook says a revocation does not cover the same
// bytes published as another artifact, how far a revocation of known copies
// reaches, and how to stop a publisher, and the facts it relies on hold (the
// inputs of the artifact digest, AGS's publish allowlist, AGS reading its
// config only when it starts, the user revoke step, the shared lock).
// egs/contract's TestSignedTrustModelHoldsOnlyTheListsTheRevocationRunbookCovers
// fails when the signed trust model gains a field, such as a list of revoked
// payload digests.
func TestRevocationRunbookSaysWhatARevocationDoesNotCover(t *testing.T) {
	raw := mustRead(t, revocationRunbook)
	runbook := compactText(raw)
	for _, sentence := range revocationScopeSentences {
		if count := strings.Count(runbook, sentence); count != 1 {
			t.Errorf("%s carries %q %d times, want once", revocationRunbook, sentence, count)
		}
	}
	assertContainsNone(t, "revocation runbook earlier wording", runbook, revocationScopeRefused...)

	step8 := compactDocSection(t, raw, "### 8. Stop a publisher", "## What do the failures mean?")
	var lines []string
	inBlock, inProgram := false, false
	for _, line := range strings.Split(raw[strings.Index(raw, "### 8. Stop a publisher"):strings.Index(raw, "## What do the failures mean?")], "\n") {
		switch {
		case inProgram:
			inProgram = line != "PY"
		case strings.HasPrefix(line, "```"):
			inBlock = !inBlock
		case inBlock:
			lines = append(lines, line)
			inProgram = strings.HasSuffix(line, "<<'PY'")
		}
	}
	if strings.Join(lines, "\n") != strings.Join(revocationStep8Lines, "\n") {
		t.Errorf("step 8's shell lines are\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(revocationStep8Lines, "\n"))
	}
	if !strings.Contains(step8, "with `sudo -e` or with `cat`") {
		t.Errorf("step 8 lost its warning about ags.json")
	}

	contracts := compactText(mustRead(t, ".docs/system_overview/contracts.md"))
	assertContainsAll(t, "artifact digest inputs", contracts,
		"AGS derives `artifact_digest` separately from deterministic package identity inputs: `payload_digest`, `artifact_type`, `intent_digest`, and the publisher, which AGS takes from the verified caller identity of the publish request and never from the request body (claims schema `v2`, section 3).",
		"`artifact_digest` is the SHA-256 (labeled `sha256:`) of the canonical JSON `{\"schema_version\":\"v2\",\"payload_digest\":…,\"artifact_type\":…,\"intent_digest\":…,\"publisher_principal\":…}`")
	assertContainsAll(t, "AGS publish allowlist", compactText(mustRead(t, ".docs/system_overview/configuration.md")),
		"`authorization.allowed_spiffe_path_prefixes` must contain the SPIFFE path prefixes allowed to call `POST /v1/artifacts:publish`")
	userIdentity := compactText(mustRead(t, ".runbooks/system/Governed Execution ES Remote Alpha User Identity.md"))
	assertContainsAll(t, "user revoke step and shared lock", userIdentity,
		"### 9. Revoke",
		"removes every entry for `user/$NAME` from both allowlists",
		"### 6. Allow the identity",
		"(umask 077 && exec flock -n -o /run/execution-substrate-remote-alpha-user-identity.lock bash)",
		"the hand edit in step 6 and the removal of a publisher in step 8 of [Governed Execution ES Revoke An Artifact Or Signer](Governed%20Execution%20ES%20Revoke%20An%20Artifact%20Or%20Signer.md#8-stop-a-publisher), which opens a locked shell the same way.",
		"no locked shell from step 6 or from that runbook's step 8 is open")

	// AGS loads its config once, when it starts, and handles no signal that
	// would load it again, so a removed entry takes effect only at a restart.
	agsMain := mustRead(t, "cmd/ags/main.go")
	if strings.Count(agsMain, "config.Load(") != 1 || strings.Contains(agsMain, "SIGHUP") {
		t.Errorf("cmd/ags/main.go no longer loads its config exactly once at start; update step 8 of the revocation runbook")
	}
	err := filepath.WalkDir("ags", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") && strings.Contains(mustRead(t, filepath.ToSlash(path)), "config.Load(") {
			t.Errorf("%s loads AGS's config; step 8 of the revocation runbook says AGS loads it only when it starts", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk ags: %v", err)
	}
}
