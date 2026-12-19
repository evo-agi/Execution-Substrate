package executionsubstrate_test

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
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
	"Set `CALLER` to the caller's SPIFFE path without `spiffe://execution.internal/`, then remove every entry that lets the caller publish:",
	"Expect a line `removed '<entry>'` for each entry, then `the file keeps its owner and mode`, then the allowlist without them.",
	"An entry that is a prefix of the caller's path also lets every other caller below it publish, so each of them loses that entry too, and the block says so for each such entry; a caller below it that has an entry of its own can still publish.",
	"When no entry lets the caller publish, the block says so and changes nothing.",
	"It refuses, and changes nothing, for a `user/<name>` caller, which step 9 of the User Identity runbook revokes (above), and when the removal would leave the allowlist empty, because AGS refuses to start with an empty allowlist: to stop every publisher, revoke the AGS signer with step 2 instead.",
	"Still in that shell, restart AGS with this restart block:",
	"Expect `active`. The wait matters, as in step 3.",
	"If it prints anything else, do not put an older `ags.json` back: it would let the caller publish again.",
	"Stop AGS instead with `systemctl stop ags.service`, and check that `systemctl is-active es.service` still prints `active`.",
	"While AGS is stopped, no caller can publish, and ES goes on admitting what is already published, because ES never calls AGS: it reads artifacts from ARS and trust from EGS.",
	"If ES does not print `active`, it stopped too, and ES admits nothing until it runs again.",
	"`journalctl -u ags.service --since \"-10 min\" --no-pager` names what AGS refused.",
	"Fix that by hand in this shell, then run the restart block again and check that it prints `active`; if ES stopped, start it with `systemctl start es.service` after that.",
	"The tools that hold the lock do not help here.",
	"The AGS upgrade, the signing key rotation and the ES upgrade refuse to check or apply while AGS is stopped.",
	"The ES upgrade's `rollback` still runs: it restarts ES and Nomad, never AGS, and exits 1 because AGS does not answer.",
	"The User Identity helper, when it changes AGS's files, restarts AGS itself on `ags.json` as step 8 left it, so the caller stays stopped.",
	"Leave the locked shell with `exit`.",
	"After this step, the `rollback` of the AGS upgrade and of the signing key rotation refuse a backup made before it, because `ags.json` is neither what their apply wrote nor what it replaced.",
	"Putting back any older `ags.json` by hand, such as one from a backup, lets the caller publish again.",
	"Then revoke with step 2 each copy the caller published whose artifact digest you know (\"What is it?\" says where to find them).",
	"This runbook gives no command to let the caller publish again.",
}

// revocationStep8Lines are the shell lines of step 8, as the runbook gives
// them, in order. The program between them is checked by
// ags/config/revocation_runbook_step8_test.go.
var revocationStep8Lines = []string{
	"(umask 077 && exec flock -n -o /run/execution-substrate-remote-alpha-user-identity.lock bash)",
	"CALLER='<caller path, such as service/control-plane>'",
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
	// Step 8 fails closed: no step puts a copy of ags.json back, and a
	// removed prefix does not stop a caller with its own entry.
	"before-publisher-stop",
	"put the copy back",
	"so removing it stops them too",
	"cannot publish either",
	"AGS stays stopped until the restart block starts it",
	"because ES depends only on ARS and EGS",
	"the ES upgrade refuse to run while AGS is stopped",
}

// revocationStep8FailureStart and revocationStep8FailureEnd are the first
// and last of revocationScopeSentences in step 8's failure paragraph. The
// paragraph is exactly the sentences between them, so no sentence can be
// added to it, such as one that puts an older ags.json back.
const (
	revocationStep8FailureStart = "Expect `active`. The wait matters, as in step 3."
	revocationStep8FailureEnd   = "Leave the locked shell with `exit`."
)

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
	start := slices.Index(revocationScopeSentences, revocationStep8FailureStart)
	end := slices.Index(revocationScopeSentences, revocationStep8FailureEnd)
	if start < 0 || end < start {
		t.Fatalf("revocationScopeSentences lost step 8's failure paragraph")
	}
	failure := strings.Join(revocationScopeSentences[start:end+1], " ")
	paragraphs := 0
	for _, paragraph := range strings.Split(raw, "\n\n") {
		if strings.HasPrefix(paragraph, revocationStep8FailureStart) {
			paragraphs++
			if paragraph != failure {
				t.Errorf("step 8's failure paragraph is\n%s\nwant\n%s", paragraph, failure)
			}
		}
	}
	if paragraphs != 1 {
		t.Errorf("the runbook has %d paragraphs that begin %q, want 1", paragraphs, revocationStep8FailureStart)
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

	// Step 8's failure path stops AGS: ES goes on admitting what is already
	// published, because its config names ARS and EGS as its only
	// dependencies. After step 8, the AGS upgrade's and the signing key
	// rotation's rollback refuse a backup made before it, because each
	// restores only over the file its apply wrote or replaced.
	assertContainsAll(t, "ES dependencies", compactText(mustRead(t, "es/config/config.go")),
		"type DependenciesConfig struct { ArtifactRegistry DependencyConfig `json:\"artifact_registry\"` ExecutionGovernance DependencyConfig `json:\"execution_governance\"` }")
	assertContainsAll(t, "AGS upgrade rollback", mustRead(t, "scripts/internal/remote_alpha_upgrade_ags.py"),
		`if sha256_hex(now) not in (entry["sha256"], entry["new_sha256"]):`)
	assertContainsAll(t, "signing key rotation rollback", mustRead(t, "scripts/internal/remote_alpha_rotate_signing_keys.py"),
		`if sha256_hex(now) not in (entry["sha256"], entry["rotated_sha256"]):`)
	// While AGS is stopped, the AGS upgrade, the key rotation and the ES
	// upgrade refuse to check or apply, the ES upgrade's rollback starts only
	// Nomad and ES and then refuses because AGS does not answer, and the User
	// Identity helper restarts AGS when it changes AGS's files.
	assertContainsAll(t, "AGS upgrade needs AGS", mustRead(t, "scripts/internal/remote_alpha_upgrade_ags.py"),
		`problems.append("AGS must run and answer /health as ready before the upgrade")`)
	assertContainsAll(t, "key rotation needs AGS", mustRead(t, "scripts/internal/remote_alpha_rotate_signing_keys.py"),
		`problems.append("ARS, EGS, AGS and ES must all run,`)
	assertContainsAll(t, "ES upgrade needs AGS", mustRead(t, "scripts/internal/remote_alpha_upgrade_es.py"),
		`SERVICES = ("ars", "ags", "egs", "es",`,
		`block("services", "not every service is active")`)
	upgradeES := mustRead(t, "scripts/internal/remote_alpha_upgrade_es.py")
	assertContainsAll(t, "ES upgrade rollback without AGS", upgradeES,
		"    result = restore_host(args.backup_dir, say)\n    ok, after = health_after_restore()",
		`raise Refusal("ES's and AGS's /health do not both answer ready, or ES's contract does not answer 200, after the rollback")`,
		"    except Refusal as exc:\n        say(f\"remote alpha ES upgrade refused: {exc}\", sys.stderr)\n        return 1\n")
	// Each start names its unit as a literal, so a unit chosen at run time
	// fails here too.
	for _, started := range regexp.MustCompile(`"systemctl",\s*"(?:re)?start",\s*([^,\]]+)`).FindAllStringSubmatch(upgradeES, -1) {
		if started[1] != `"nomad"` && started[1] != `"es"` {
			t.Errorf("the ES upgrade starts %s; the revocation runbook's step 8 says its rollback starts only ES and Nomad", started[1])
		}
	}
	assertContainsAll(t, "User Identity helper restarts AGS", mustRead(t, "scripts/internal/remote_alpha_user_identity.py"),
		"if self.files[\"ags_config\"].changed or self.files[\"ags_ca\"].changed:\n            units.append(self.L.ags_unit)",
		"pid = restart_and_confirm(r, unit)")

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
