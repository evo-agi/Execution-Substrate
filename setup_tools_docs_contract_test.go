package executionsubstrate_test

import (
	"strings"
	"testing"
)

// TestRemoteAlphaSetupToolsDocsHoldTheirChecks holds what the docs say about
// three rules of the Remote Alpha setup tools: the ES binary deployment
// passes only an ES that runs the payload's binary, the Vault migration asks
// only a plain http or https URL, and every tool that rewrites a service
// config holds one lock. The tests that the sentences name hold the tools to
// the same rules, so they have to exist.
func TestRemoteAlphaSetupToolsDocsHoldTheirChecks(t *testing.T) {
	remote := compactText(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"))
	configuration := compactText(mustRead(t, ".docs/system_overview/configuration.md"))
	runbook := compactText(mustRead(t, ".runbooks/system/Governed Execution ES Remote Alpha User Identity.md"))

	assertContainsAll(t, "ES binary deployment, the running binary", remote,
		"Preserve the apply summary, backup path, rollback notes, exact changed binary paths, preserved live `es.service` identity, and the `/health`, `GET /v1/executions:contract` and running-binary validation as the bounded post-apply evidence set.",
		"Apply also reads the program that the main process of `es.service` runs, from `/proc/<MainPID>/exe`, since a file can change on disk while the old program keeps running.",
		"When that program is not the payload's `es`, or apply cannot read it, `running_es_binary` is a blocker that says what to do next.",
		"When both binaries are already the payload's, apply installs nothing, makes no backup and restarts nothing, but makes the same checks, because an earlier apply can have installed them and ended before ES ran them.",
		"Its summary then has no `changed_paths` and `result.non_mutating=true`, and it passes only for an ES that runs the payload's `es` and is ready.",
		"With `--ssh-target --apply` the wrapper runs apply on the host in that case too.",
		"`scripts/remote_alpha_deploy_es_binaries_in_place_test.go` holds the running-binary check and the apply with nothing to install.",
	)
	assertContainsAll(t, "ES binary deployment, the running binary", configuration,
		"So is an `es.service` whose main process does not run the payload's `es`.",
		"When both binaries are already the payload's, apply installs nothing, makes no backup and restarts nothing, but makes the same checks.",
	)

	assertContainsAll(t, "whose apply summary the wrappers save", remote,
		"The wrapper saves `es-config-tls-apply-summary.json` only when this run's apply wrote it, also after failed checks: apply names the summary on its stdout once it has written it.",
		"With `--apply` the wrapper first removes an earlier run's apply summary and stdout from the output folder.",
		"So after an apply that was refused, for example because another tool holds the lock, the folder holds no apply summary.",
		"When the connection breaks during apply, the wrapper cannot see whether apply still runs, and its message names the path to look at on the host.",
		"It does so only when apply names the summary last on its stdout, which apply does once it has written it: without that line, a file at the path is incomplete or an earlier run's.",
		"With `--apply` the wrapper removes an earlier run's file of that name from the output folder before it stages anything, "+
			"so a run that stops, at whatever step, leaves none there.",
		"`scripts/remote_alpha_stage_es_binaries_apply_summary_test.go` holds this.",
		"When the connection broke while apply ran, an absent summary counts as an answer the host cannot give, because apply may still write it. The same holds when apply's stdout cannot be fetched.",
	)
	assertContainsAll(t, "whose apply summary the wrappers save", configuration,
		"The wrapper saves `es-config-tls-apply-summary.json` only when this run's apply wrote it, and with `--apply` first removes an earlier run's from the output folder.",
		"The wrapper saves `es-binary-deployment-apply-summary.json` only when this run's apply wrote it, and with `--apply` first removes an earlier run's from the output folder.",
	)
	assertContainsAll(t, "ES binary deployment cleanup and record", remote,
		"The wrapper removes an earlier run's `es-binary-deployment-helper-staging-record.json` from the "+
			"output folder before it checks commands or stages anything, in both check-only and apply modes; "+
			"if it cannot remove it, the run stops there and the error names the path.",
		"The wrapper writes the record to a new file beside its path and renames it into place, "+
			"with mode `0666` minus the umask, so the record is whole or absent: "+
			"if the record cannot be made, whether a small JSON file it is built from cannot be read "+
			"or the write fails, one stderr line names the record's path and the reason, with no traceback, "+
			"a run that would have ended `0` ends `1`, a run that already failed keeps its exit code, "+
			"the host cleanup and the removal of the temporary folder still run, "+
			"and the bytes of a record that is written are unchanged.",
		"`remote_cleanup_completed` is `true` only when every folder the run had to remove on the host "+
			"is gone, after the check ran and found it not there, after a success, failed deployment or failed later step; "+
			"`transient_staging_removed` follows it, with two exceptions where it stays `false`: "+
			"an artifact root kept on purpose for an unfetched summary, which is not a failed cleanup, "+
			"and an `--interactive-sudo` run that ends early, because a batch whose connection broke may still run and stage again.",
		"A run that stops at the noninteractive sudo check before it makes any folder on the host has nothing to clean up: "+
			"both fields are `true`, no cleanup batch runs and no cleanup line is printed, "+
			"and the other fields, including `remote_staged_path`, keep their values; "+
			"with `--interactive-sudo` the first host step already makes a folder.",
		"When the connection broke while apply ran without `--interactive-sudo` "+
			"(apply's exit status is 128 or more), or the wrapper itself was stopped before apply ended, "+
			"apply may still run and need its programs: "+
			"the cleanup removes the upload folder and any unkept artifact root, leaves root's staging folder, "+
			"says in one line `cleanup left <folder> on <host> because apply may still run`, "+
			"and both fields are `false`.",
		"Without a password the root-owned staging folder is checked with `sudo -n`, as it is removed; "+
			"only explicit \"there\" and \"not there\" answers count, "+
			"and any other status, such as sudo refusing, is \"cannot tell\" "+
			"(sudo's stdout or stderr does not change the answer).",
		"With `--interactive-sudo` the cleanup batch has no sudo and walks from `/` to the staging folder's parent: "+
			"an existing parent the user cannot search is \"cannot tell\", while a missing parent means the folder is gone. "+
			"Each interactive batch looks with sudo, at its end, at whether the staging folder is gone "+
			"and leaves that answer in the run's artifact folder, where the cleanup reads it before it removes that folder; "+
			"it opens the file of its answer once, before it makes the staging folder, "+
			"which takes the previous answer back, and a batch that cannot open it stops there. "+
			"A batch that is stopped while root still copies looks only after the copying has ended. "+
			"Each staging batch enters the run's own upload folder in `/tmp`, and an interactive one also its artifact folder, "+
			"and uses bare file names there (`remote_alpha_enter_run_folder`), "+
			"so a batch that still runs when the cleanup has removed them stops and does not start root's helper. "+
			"Only the exact answer \"gone\" counts as gone and the exact answer \"left\" as left; "+
			"an empty, cut-off or other answer counts as \"cannot tell\", and the answer is used only when the walk cannot tell. "+
			"With no answer file at all no interactive batch reached staging, so nothing is said about it, also when sudo refused its password.",
		"\"Cannot tell\" counts as not removed, sets the record false and prints one stderr line, "+
			"`cleanup cannot tell whether <folder> is gone on <host>`; "+
			"a folder left prints `cleanup left <folder> on <host>` once and sets it false too.",
		"When the cleanup batch cannot run (exit other than 0 and 3), "+
			"one more stderr line in both modes, on the way out and in the visible interactive cleanup, "+
			"names the host and the folders that may be left, and the record stays false.",
		"The exit status stays the one the deployment or failed step gave. "+
			"When the run stops before it makes any folder on the host, the cleanup counts as complete and no cleanup batch runs.",
		"In `--interactive-sudo` mode the interactive batch removes the root-owned staging folder itself, "+
			"its EXIT trap does not make the artifact folder again after the cleanup removed it, "+
			"and keeps the batch's exit status, and the cleanup checks that folder too.",
	)

	assertContainsAll(t, "Vault service-user migration, the health URL", remote,
		"The Vault health check asks the URL given with `--vault-health-url`, or else `/v1/sys/health` at the Vault config's `api_addr`, or at its first listener's address when it has no `api_addr`.",
		"That URL must be a plain `http` or `https` URL: a host, an optional port and an optional path, with no user name.",
		"Check-only reports any other as the blocker `vault_health_url`, and apply refuses it before it makes a backup or changes anything, also when an earlier preflight passed.",
		"When the Vault config is HCL, `#`, `//` and `/* */` start a comment only outside a quoted string, so an address keeps its `//`.",
		"That check trusts the CA file given with `--vault-health-cacert-path`. Without one it trusts the first `tls_client_ca_file` of the Vault config's listeners, or, when no listener names one or `--vault-health-url` is given, the `CA_CERT` of `healthcheck.env`.",
		"Give the flag when another CA signed Vault's own certificate. Each of the post-apply requests has a time limit.",
		"`scripts/remote_alpha_migrate_vault_health_url_test.go` holds this.",
	)
	assertContainsAll(t, "Vault service-user migration, the health URL", configuration,
		"The URL of that Vault check, from `--vault-health-url` or from the Vault config, must be a plain `http` or `https` URL with no user name; any other is the blocker `vault_health_url`, before anything changes.",
	)

	assertContainsAll(t, "the lock on the service configs", remote,
		"Every tool that rewrites a service config in `/etc/execution-substrate` holds this lock from its first read of a config to its last write of one, so none puts back what another changed in between: this helper, the ES upgrade, the service upgrade (of ARS, AGS or EGS), the signing key rotation, the recovery reissue, the ES config/TLS preparation, and the ARS and EGS hardening.",
		"The last three take it with `remote_alpha_take_user_identity_lock`, a function defined in `scripts/internal/remote_alpha_user_identity_lock.sh`; each carries a copy, because a helper staged to the host has only its own files there.",
		"`scripts/remote_alpha_service_config_lock_test.go` keeps the copies equal, and fails for a script in `scripts/` that names a service config, or the folder `/etc/execution-substrate`, until it lists the script as one that takes the lock or as one that needs none. It cannot see a script that gets the path from elsewhere, such as from an argument or from a systemd unit.",
		"Each request that such a tool makes with `curl` has a time limit, so a service that accepts a request and never answers fails its check, and the tool goes on to its end and lets go of the lock. The same test fails for a `curl` call without a limit.",
		"for their whole run, from before their first read of a config: every other tool that rewrites a service config takes the same lock (that section, \"Applying, rollback and evidence\").",
		"It rewrites `ars.json`, so it holds the user identity helper's lock for its whole run and refuses, changing nothing, while another tool holds it.",
		"It rewrites `egs.json`, so it holds the user identity helper's lock for its whole run and refuses, changing nothing, while another tool holds it.",
		"That run rewrites `es.json`, so it holds the user identity helper's lock until it ends and refuses, changing nothing, while another tool holds it; `--check-only` takes no lock.",
	)
	const lockSection = "(`.docs/system_overview/remote_supported_host_alpha.md`, \"Applying, rollback and evidence\")."
	assertContainsAll(t, "the lock on the service configs", configuration,
		"It rewrites `ars.json` under the user identity helper's lock "+lockSection,
		"It rewrites `egs.json` under the user identity helper's lock "+lockSection,
		"That run rewrites `es.json` under the user identity helper's lock "+lockSection,
	)
	assertContainsAll(t, "the lock on the service configs", runbook,
		"requires this helper, the ES upgrade, the service upgrade, the signing key rotation, the ES config/TLS preparation and the ARS and EGS hardening each to refuse a lock file another account owns.",
		"so that neither the helper, the ES upgrade, the ES config/TLS preparation, the recovery reissue nor the signing key rotation changes `es.json` meanwhile:",
		"is the one lock between this helper, the ES upgrade, the service upgrade (of ARS, AGS or EGS), the signing key rotation, the host updates (`scripts/remote_alpha_host_updates.sh`, each command but `check`), the ES config/TLS preparation, the ARS and EGS hardening, the recovery reissue, the SPIRE switch while it switches SPIRE off, the hand edit in step 6 and the removal of a publisher in step 8 of",
		"So each of these tools refuses a lock file that is not a regular file root owns, or that gives its group or other accounts any access (an ACL entry for another account counts: it shows in the group bits), and changes nothing.",
		"- **2026-12-23:** the ES config/TLS preparation (`scripts/remote_alpha_prepare_es_config_tls.sh`) and the ARS and EGS hardening (`scripts/remote_alpha_harden_ars_service.sh`, `scripts/remote_alpha_harden_egs_service.sh`) hold this helper's lock too, and each tool names them when it finds the lock held. Not run on the box yet.",
	)
	if !strings.Contains(remote, "### Applying, rollback and evidence ") {
		t.Error("remote_supported_host_alpha.md has no section \"Applying, rollback and evidence\", which the sentences above point to")
	}

	for path, tests := range map[string][]string{
		"scripts/remote_alpha_deploy_es_binaries_in_place_test.go": {
			"func TestRemoteAlphaESBinaryDeploymentApplyWithTheBinariesInPlaceJudgesTheRunningES(",
			"func TestRemoteAlphaESBinaryDeploymentApplyChecksTheRestartedMainProcess(",
		},
		"scripts/remote_alpha_migrate_vault_health_url_test.go": {
			"func TestRemoteAlphaVaultServiceUserMigrationRefusesAVaultAddressThatIsNotAPlainURL(",
			"func TestRemoteAlphaVaultServiceUserMigrationReadsHCLCommentsAndQuotedAddresses(",
			"func TestRemoteAlphaVaultServiceUserMigrationGivesCurlTheVaultCA(",
		},
		"scripts/remote_alpha_service_config_lock_test.go": {
			"func TestRemoteAlphaUserIdentityLockCopiesMatch(",
			"func TestEveryServiceConfigWriterTakesTheUserIdentityLock(",
			"func TestEveryServiceConfigWriterLimitsItsCurlCalls(",
		},
	} {
		named := mustRead(t, path)
		for _, want := range tests {
			if !strings.Contains(named, want) {
				t.Errorf("%s, which the docs name, no longer holds %q", path, want)
			}
		}
	}
}

// TestLinuxSetupDocsSayWhenNomadAnswersAndWhatItsTokenFileHolds holds what
// configuration.md says about scripts/70_linux_setup.sh and Nomad's ACLs; the
// TestLinuxSetup tests of es/app hold the script to it.
func TestLinuxSetupDocsSayWhenNomadAnswersAndWhatItsTokenFileHolds(t *testing.T) {
	configuration := mustRead(t, ".docs/system_overview/configuration.md")
	assertContainsAll(t, "a new Nomad's first start", compactDocSection(t, configuration, "### Nomad HTTPS", "### Nomad access control"),
		"a new Nomad answers only the setup until the setup has bootstrapped its ACLs.",
		"`scripts/70_linux_setup.sh` starts it with `verify_https_client = true` and shows Nomad's own certificate, whose key only root can read; then it writes `false` and restarts Nomad.",
		"If a run stops before that, every other client gets a TLS error (`certificate required`) until a rerun finishes.",
		"A Nomad that ran without ACLs counts as new.",
	)
	_, access, found := strings.Cut(configuration, "### Nomad access control")
	if !found {
		t.Fatal("configuration.md has no section on Nomad access control")
	}
	access, _, _ = strings.Cut(access, "\n### ")
	assertContainsAll(t, "Nomad's management token", compactText(access),
		"and bootstraps the ACL system, all before it checks Docker: a run that ends because the operator must log in again for the `docker` group has done this part.",
		"`/etc/execution-substrate/nomad-acl/management-token` before it starts Nomad, and reuses it on later runs.",
		"A run that cannot save the secret does not start Nomad.",
		"If the file was lost, the setup run that refuses has already saved a new secret there, which Nomad does not know: the file alone does not show that Nomad takes its token.",
	)
}
