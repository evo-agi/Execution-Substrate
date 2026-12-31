package executionsubstrate_test

import (
	"fmt"
	"io/fs"
	"path/filepath"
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
	"- To stop a publisher in step 8: its SPIFFE path, such as `user/alice`.",
	"Each command below prints only the revocation lists, the allowed signers, a key ID, the problems it finds in those lists, a run's status, run ID and artifact digest, or AGS's publish allowlist.",
	"### 8. Stop a publisher",
	"A revoked artifact's publisher can publish the same bytes again as a new artifact (\"What is it?\").",
	"To stop it, take away its right to publish.",
	"AGS lets a caller publish when an entry of `authorization.allowed_spiffe_path_prefixes` in `/etc/execution-substrate/ags.json` is the caller's SPIFFE path, or a prefix of that path that ends where a `/` follows ([.docs/system_overview/contracts.md](../../.docs/system_overview/contracts.md), section 3A).",
	"For a `user/<name>` caller, revoke the name with step 9 of [.runbooks/system/Governed Execution ES Remote Alpha User Identity.md](Governed%20Execution%20ES%20Remote%20Alpha%20User%20Identity.md) instead of this step: it removes every entry for the name from both allowlists and restarts AGS and ES.",
	"For any other caller, remove its entries with the blocks below.",
	"AGS reads `ags.json` only when it starts, so it keeps accepting the caller's publish requests until `ags.service` restarts.",
	"Do not change `ags.json` in an editor: whoever writes it chooses the key that AGS signs with, and the blocks below change the allowlist and nothing else.",
	"They print only the allowlist.",
	"From the Mac, open a root shell on the box with `ssh -t <box> sudo -i`, and in it hold the lock that every tool which writes `ags.json` holds, so that none of them changes the file until you are done:",
	"This is the command of step 6 of the User Identity runbook (\"Network access\"), which says what `umask 077` and `-o` do: it opens a shell that holds the lock until you leave it.",
	"Run the next two blocks in that shell.",
	"If the command returns at once with exit status 1, one of those tools is running: wait for it to finish and try again.",
	"While the shell is open, those tools refuse to run and name a shell opened at step 6 of the User Identity runbook as a possible holder: this shell is one too.",
	"Set `CALLER` to the caller's SPIFFE path without `spiffe://execution.internal/`, then remove every entry that lets the caller publish:",
	"Expect a line `removed '<entry>'` for each entry, then `the file keeps its owner and mode`, then the allowlist without them.",
	"An entry that is a prefix of the caller's path also lets every other caller below it publish, so each of them loses that entry too, and the block says so for each such entry; a caller below it that has an entry of its own can still publish.",
	"When no entry lets the caller publish, the block says so and changes nothing.",
	"It refuses, and changes nothing, for a `user/<name>` caller, which step 9 of the User Identity runbook revokes (above), and when the removal would leave the allowlist empty, because AGS refuses to start with an empty allowlist: to stop every publisher, revoke the AGS signer with step 2 instead.",
	"The file is rewritten with two-space indentation; its content is otherwise the same but for the removed entries.",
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
	"The ES upgrade's `rollback` still runs: it restarts ES and Nomad, never AGS, and exits 1 because AGS is not active.",
	"The User Identity helper, when it changes AGS's files, restarts AGS itself on `ags.json` as step 8 left it, so the caller stays stopped.",
	"Leave the locked shell with `exit`.",
	"After this step, the `rollback` of the AGS upgrade and of the signing key rotation refuse a backup made before it, because `ags.json` is neither what their apply wrote nor what it replaced.",
	"Putting back any older `ags.json` by hand, such as one from a backup, lets the caller publish again.",
	"Then revoke with step 2 each copy the caller published whose artifact digest you know (\"What is it?\" says where to find them).",
	"This runbook gives no command to let the caller publish again.",
	"A revocation does not stop runs that ES already admitted. Step 5 cancels those. A revocation does not hide what such a run left either: ES still answers its status, logs and retained result to the caller that submitted it, as the record of what ran.",
}

// revocationStep8Lines are the shell lines of step 8, as the runbook gives
// them, in order. The program between them is checked by
// ags/config/revocation_runbook_step8_test.go.
var revocationStep8Lines = []string{
	"(umask 077 && exec flock -n -o /run/execution-substrate-remote-alpha-user-identity.lock bash)",
	"CALLER='<caller path, such as user/alice>'",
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
	// Every prose paragraph of step 8 is made of pinned sentences only, and
	// its headings are exactly step8Headings, so no sentence or heading can be
	// added to step 8, such as one that puts an older ags.json back. The
	// failure paragraph is also held to its order above.
	for _, problem := range step8TextProblems(raw) {
		t.Error(problem)
	}
	failureAt := strings.Index(raw, revocationStep8FailureStart)
	failureEnd := failureAt + strings.Index(raw[failureAt:], "\n")
	for name, edited := range map[string]string{
		"a paragraph of its own":       raw[:failureEnd] + "\n\nIf AGS still fails, put back the helper's backup of `ags.json`." + raw[failureEnd:],
		"a sentence after a paragraph": raw[:failureEnd] + " If AGS still does not start, put back the newest backup of `ags.json`." + raw[failureEnd:],
		"half of a pinned sentence":    raw[:failureEnd] + " Expect `active`." + raw[failureEnd:],
		"a line of a paragraph":        raw[:failureEnd] + "\nIf AGS still does not start, restore `ags.json` from a backup." + raw[failureEnd:],
		"a heading":                    raw[:failureEnd] + "\n\n#### If AGS still fails, put back the helper's backup of `ags.json`" + raw[failureEnd:],
		"a heading in a paragraph":     raw[:failureEnd] + "\n# Put back the helper's backup of `ags.json`" + raw[failureEnd:],
		"no heading":                   strings.Replace(raw, "### 8. Stop a publisher\n", "**8. Stop a publisher**\n", 1),
	} {
		if len(step8TextProblems(edited)) == 0 {
			t.Errorf("the check of step 8's paragraphs misses %s added to step 8", name)
		}
	}
	if !strings.Contains(step8, "Do not change `ags.json` in an editor") {
		t.Errorf("step 8 lost its warning about ags.json")
	}

	// A revocation leaves the lifecycle routes alone: ES reads its trust
	// only to prepare and submit.
	for _, path := range []string{"es/admission/lifecycle.go", "es/admission/results.go"} {
		assertContainsNone(t, path+" reads trust", mustRead(t, path), "rustModel", "recheckTrust")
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
	// restores only over the file its apply wrote or replaced. The rotation's
	// rollback also restores over its own copy, which for egs.json carries a
	// raised update_revision and for every other file, ags.json among them,
	// is the file the rotation replaced (read_backup checks its SHA-256).
	assertContainsAll(t, "ES dependencies", compactText(mustRead(t, "es/config/config.go")),
		"type DependenciesConfig struct { ArtifactRegistry DependencyConfig `json:\"artifact_registry\"` ExecutionGovernance DependencyConfig `json:\"execution_governance\"` }")
	assertContainsAll(t, "AGS upgrade rollback", mustRead(t, "scripts/internal/remote_alpha_upgrade_service.py"),
		// Also when that apply left ags.json alone.
		`        judged = [entry for entry, _ in entries if entry in judged or entry["path"] == SERVICE.config]`,
		`now = digest_of(host_bytes(entry["path"]))`,
		`if now not in (entry["sha256"], entry["new_sha256"]):`)
	assertContainsAll(t, "signing key rotation rollback", mustRead(t, "scripts/internal/remote_alpha_rotate_signing_keys.py"),
		`if sha256_hex(now) not in (entry["sha256"], entry["rotated_sha256"], sha256_hex(copy)):`,
		`if sha256_hex(copy) != entry["sha256"] or len(copy) != entry["size"]:`,
		`if config == "egs":
            copy, doc = egs_rollback_copy(copy, f"the backup copy of {path}")`)
	// While AGS is stopped, the AGS upgrade, the key rotation and the ES
	// upgrade refuse to check or apply, the ES upgrade's rollback starts only
	// Nomad and ES and then refuses because AGS is not active, and the User
	// Identity helper restarts AGS when it changes AGS's files.
	assertContainsAll(t, "AGS upgrade needs AGS", mustRead(t, "scripts/internal/remote_alpha_upgrade_service.py"),
		`problems.append(f"{SERVICE.label} must run and answer /health as ready before the upgrade")`,
		`    Service("ags", older_can_refuse_config=True),`)
	assertContainsAll(t, "key rotation needs AGS", mustRead(t, "scripts/internal/remote_alpha_rotate_signing_keys.py"),
		`problems.append("ARS, EGS, AGS and ES must all run,`)
	assertContainsAll(t, "ES upgrade needs AGS", mustRead(t, "scripts/internal/remote_alpha_upgrade_es.py"),
		`SERVICES = ("ars", "ags", "egs", "es",`,
		`block("services", "not every service is active")`)
	upgradeES := mustRead(t, "scripts/internal/remote_alpha_upgrade_es.py")
	assertContainsAll(t, "ES upgrade rollback without AGS", upgradeES,
		"        result = restore_host(args.backup_dir, say)\n",
		"    ok, after = health_after_restore()\n",
		"    if stopped:\n        return f\"not every service is active ({', '.join(stopped)})\"\n",
		"    if not ok:\n        raise Refusal(f\"{state_problem(after)}, after the rollback\")\n",
		"    except Refusal as exc:\n        say(f\"remote alpha ES upgrade refused: {exc}\", sys.stderr)\n        return 1\n")
	// Every line of the ES upgrade that names systemctl is on this exact list,
	// so any other start (another unit, a flag before the verb, several units,
	// enable --now, a full path) fails here until step 8's sentence is checked
	// again. A start that never names systemctl would still pass.
	esUpgradeSystemctlLines := []string{
		`"""systemctl stop, then proof that the unit is no longer running."""`,
		`run(["systemctl", "stop", name], timeout=120, check=True)`,
		`state = run(["systemctl", "is-active", name]).stdout.strip()`,
		`raise Refusal(f"{name} is {state!r} after systemctl stop")`,
		`proc = run(["systemctl", "is-active", *SERVICES])`,
		`return dict(zip(SERVICES, states)), f"systemctl is-active answered for {len(states)} of {len(SERVICES)} services: {why}"`,
		`proc = run(["systemctl", "show", "es.service", "-p", "User", "-p", "ExecStart"])`,
		`run(["systemctl", "reset-failed", "nomad"], timeout=120, check=False)`,
		`run(["systemctl", "start", "nomad"], timeout=120, check=True)`,
		`run(["systemctl", "reset-failed", "nomad"], timeout=120, check=False)`,
		`run(["systemctl", "start", "nomad"], timeout=120, check=True)`,
		`run(["systemctl", "reset-failed", "es"], timeout=120, check=False)`,
		`run(["systemctl", "start", "es"], timeout=120, check=True)`,
		`run(["systemctl", "reset-failed", "es"], timeout=120, check=False)`,
		`run(["systemctl", "start", "es"], timeout=120, check=True)`,
	}
	var systemctlLines []string
	for _, line := range strings.Split(upgradeES, "\n") {
		if strings.Contains(line, "systemctl") {
			systemctlLines = append(systemctlLines, strings.TrimSpace(line))
		}
	}
	if !slices.Equal(systemctlLines, esUpgradeSystemctlLines) {
		t.Errorf("the ES upgrade names systemctl on\n%s\nwant\n%s\nThe revocation runbook's step 8 says the ES upgrade's rollback starts only ES and Nomad: check that sentence, then update this list.",
			strings.Join(systemctlLines, "\n"), strings.Join(esUpgradeSystemctlLines, "\n"))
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

// step8Headings are the only headings of the revocation runbook's step 8,
// from its own heading to the next section's, "## What do the failures
// mean?".
var step8Headings = []string{"### 8. Stop a publisher"}

// step8Text returns the paragraphs of the revocation runbook's step 8 that
// are neither code blocks nor headings, and its headings, from the line that
// begins "### 8. " to "## What do the failures mean?".
func step8Text(raw string) (paragraphs, headings []string) {
	start, end := strings.Index(raw, "\n### 8. "), strings.Index(raw, "\n## What do the failures mean?\n")
	if start < 0 || end < start {
		return nil, nil
	}
	section := raw[start+1 : end]
	var current []string
	inBlock := false
	flush := func() {
		if len(current) != 0 {
			paragraphs = append(paragraphs, strings.Join(current, "\n"))
			current = nil
		}
	}
	for _, line := range strings.Split(section, "\n") {
		switch {
		case strings.HasPrefix(line, "```"):
			flush()
			inBlock = !inBlock
		case inBlock:
		case strings.HasPrefix(strings.TrimSpace(line), "#"):
			flush()
			headings = append(headings, strings.TrimSpace(line))
		case strings.TrimSpace(line) == "":
			flush()
		default:
			current = append(current, line)
		}
	}
	flush()
	return paragraphs, headings
}

// step8TextProblems says how the revocation runbook's step 8 differs from
// pinned text: for each prose paragraph that is not made of pinned
// sentences only, what is left once they are taken off, and any heading
// list other than step8Headings.
func step8TextProblems(raw string) []string {
	paragraphs, headings := step8Text(raw)
	var problems []string
	if !slices.Equal(headings, step8Headings) {
		problems = append(problems, fmt.Sprintf("step 8 has the headings %q, want exactly %q", headings, step8Headings))
	}
	for _, paragraph := range paragraphs {
		if rest := unpinnedRest(compactText(paragraph), revocationScopeSentences); rest != "" {
			problems = append(problems, fmt.Sprintf("step 8 says %q, which is none of its pinned sentences (revocationScopeSentences)", rest))
		}
	}
	return problems
}

// unpinnedRest takes pinned sentences off the front of text, the longest
// that fits each time, and returns what is left: empty when text is pinned
// sentences only.
func unpinnedRest(text string, sentences []string) string {
	for text != "" {
		best := ""
		for _, sentence := range sentences {
			if len(sentence) > len(best) && (text == sentence || strings.HasPrefix(text, sentence+" ")) {
				best = sentence
			}
		}
		if best == "" {
			return text
		}
		text = strings.TrimPrefix(strings.TrimPrefix(text, best), " ")
	}
	return ""
}
