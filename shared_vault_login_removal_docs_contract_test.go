package executionsubstrate_test

import "testing"

// sharedVaultLoginRemovalSentences are the sentences and table rows that the
// removal of the shared Vault login setup reworded and that no other test
// holds.
var sharedVaultLoginRemovalSentences = map[string][]string{
	".docs/execution_lifecycle/es_execution_admission_model.md": {
		"They must not redesign runtime identity, Vault handoff, retained results, lifecycle, Nomad integration, AGS, ARS, Control Plane, Infrastructure Manager, or Maintenance Agent behavior, and they must not run live Vault, SPIRE, reset/unseal, renewal, CP proof, IM refresh, support-bundle, binary deployment, or remote mutation helpers.",
		"They must not require new sanitization or interpretation of raw logs/result payloads, and they must not run live proof, remote validation, Vault, SPIRE, reset/unseal, renewal, CP proof, IM refresh, support-bundle, binary deployment, or remote mutation helpers.",
	},
	".docs/standing_rules/remote_alpha_operator_routes.md": {
		"It must not run or add destructive reset, Vault service-user execution, Infrastructure Manager execution, support-bundle collection, CP proof, or default noninteractive readiness validation.",
		"P0j must not run or add destructive reset, Vault service-user execution, Infrastructure Manager execution, support-bundle collection, CP proof, or default noninteractive readiness validation.",
		"P0k must require explicit `--ssh-target` plus `--dry-run`, must not require `--interactive-tty`, and must reject `--host-local`, `--interactive-tty`, `--execute-reset`, `--unseal-only`, `--apply`, `--interactive-sudo`, `--governed-smoke-command`, `--keep-staging-on-failure`, helper path overrides, Infrastructure Manager commands, arbitrary commands, unknown flags, duplicate flags, extra positional arguments, equals-form options, and all secret-like arguments.",
		"It must not stop Vault, move raft storage, run `vault operator init`, unseal Vault, refresh Infrastructure Manager evidence, collect support bundles, run CP proof, or validate default noninteractive readiness.",
		"It must never combine reset with Infrastructure Manager refresh, support-bundle collection, CP proof, governed smokes, preinstalled remote bundles, generic helper dispatch, or arbitrary commands.",
		"Stop conditions for the future route include no visible TTY, SSH host-auth prompts, any request to pass secrets as args/env/files, reset-helper broad raft path guard failures, exact phrase mismatch, any request to combine IM refresh, support-bundle collection, or CP proof in the same command, and failure to clean up the staged reset-capable helper.",
		"P0m may validate only with static and fake SSH/SCP tests; it must not run live SSH, sudo, Vault, reset, unseal, execute-reset, Infrastructure Manager refresh, support-bundle collection, CP proof, or network-dependent integration tests.",
		"It must never pass `--dry-run`, `--unseal-only`, Infrastructure Manager commands, support-bundle commands, CP proof commands, helper path overrides, or arbitrary commands in execute-reset mode.",
		"The separate P0u hold and the P0v noninteractive route retain their own contracts.",
		"P0u must not run live SSH, sudo, live remote OpenSSL, Vault, reset/unseal, Infrastructure Manager refresh, support-bundle collection, CP proof, SPIRE/Nomad mutation, service deployment, ES binary deployment, ES service restart, or network-dependent integration tests.",
		"It is not generic TLS deployment, provisioning, reconciliation, production readiness, IM authority, CP authority, Vault lifecycle, SPIRE lifecycle, Nomad lifecycle, ES service TLS renewal, ES governance TLS renewal, or a change to CP workflow/run-control authority.",
		"P0u must reject `--host-local`, `--dry-run`, `--check-only`, `--status`, `--scope`, `--apply`, `--execute-reset`, `--unseal-only`, `--interactive-sudo`, `--governed-smoke-command`, helper override flags, TLS/config/path overrides, output/summary overrides, arbitrary commands, unknown flags, duplicate flags, extra positional arguments, equals-form options, and all secret-like arguments.",
		"It is not generic TLS deployment, not Infrastructure Manager reconciliation, not Control Plane authority, not Vault/SPIRE/Nomad authority, not production readiness, and not Remote Alpha production, deployment, provisioning, or reconciliation architecture.",
		"The implementation is validated only through local/static/fake tests in this tranche; no live SSH, sudo, remote OpenSSL, Vault, reset/unseal, Infrastructure Manager refresh, support-bundle collection, CP proof, SPIRE/Nomad mutation, service deployment, ES submit, Docker/Nomad jobs, certificate mutation, profile mutation, env/state mutation, proof generation, or network-dependent integration test is part of this slice.",
		"`es-service-tls-status`, `es-governance-tls-status`, `operator-healthcheck-tls-status`, and binary deployment check are read-only monitor-eligible;",
		"`operator-healthcheck-tls-renew` remains blocked/status-only until a signing topology and operator/local identity renewal authority are documented; binary deployment apply is not a monitor auto-renewal route.",
	},
	".docs/system_overview/configuration.md": {
		"A Remote Supported-Host Alpha host may have a single-node Alpha/internal Vault as a system service.",
		"Its root token, unseal material and other privileged setup material must remain root-only on that host and must not be copied into repo proof workspaces, support-bundle summaries, Control Plane artifacts, or Infrastructure Manager `.out`.",
		"This helper must fail closed if its summary would persist Vault tokens, root tokens, unseal keys, JWT-SVIDs, PEM private keys, API keys, Codex credentials, or raw secret payloads, and must keep explicit non-claims as labels such as `not_vault_production_ready`, `not_governed_execution_proof`, `not_full_es_runtime_deroot`, `not_full_nomad_client_deroot`, and `not_spire_redesign`.",
	},
	".docs/system_overview/go_toolchain_baseline.md": {
		"Before the tests, the workflow installs Nomad 2.1.1 and SPIRE 1.14.4 from release downloads that it checks against reviewed SHA-256 values, and pulls the container images that the tests run by reviewed digest.",
	},
	".docs/system_overview/remote_supported_host_alpha.md": {
		"P0m does not run live SSH, sudo, Vault, reset, unseal, execute-reset, Infrastructure Manager refresh, support-bundle collection, CP proof, or network-dependent integration tests.",
		"P0u stages only `scripts/remote_alpha_operator_healthcheck_tls_renew.sh` and `scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh`, invokes only `--status` or `--execute-renew`, currently fails closed before mutation for renew with `unsupported_signing_topology` until a documented CA custody/signing design exists, keeps the canonical summary on the remote host at `/var/tmp/execution-substrate-remote-alpha/operator-healthcheck-tls-renew-summary.json`, does not copy the summary back to Mac `.out`, creates no operator summary, captures no transcript, handles no secrets, does not restart ES, and keeps IM refresh, support-bundle collection, CP proof, Vault/SPIRE/Nomad changes, reset/unseal, ES service TLS renewal, and ES governance TLS renewal separate.",
		"It is non-destructive: it does not stop Vault, move raft storage, init or unseal Vault, run Infrastructure Manager, or collect support bundles.",
		"It requires a visible local terminal before staging, allocates an interactive SSH TTY, stages only the public reset helper to a route-specific remote scratch path, invokes only `--execute-reset`, requires the existing exact confirmation phrase `RESET DISPOSABLE REMOTE ALPHA VAULT` only in the visible remote helper/Vault terminal, attempts staged-helper cleanup by default, writes no `.out` summary or operator summary, captures no transcript, and handles no secrets.",
		"- The former `vault-workload-auth-check` and `runtime-identity-summary` facade routes are retired.",
		"Status performs no renewal, service restart, IM refresh, CP proof, Vault/SPIRE/Nomad mutation, or production-readiness work.",
		"It is not generic TLS deployment, not IM reconciliation, not CP proof, not Vault/SPIRE/Nomad change, not ES service TLS renewal, not ES governance TLS renewal, and not production readiness.",
		"- P0s/P0t retain only the bounded dedicated ES TLS status routes; both renewal names are pre-contact holds.",
		"Vault service-user check/apply execution, runtime security check, live execute-reset validation, preinstalled helper bundles, generic helper dispatch, and all other staged `es-*` helper delegation remain not implemented and require later audited slices.",
		"Status is evidence only; it grants no generic TLS deployment, IM reconciliation, CP proof, Vault/SPIRE/Nomad change, EGS trust-model redesign, or production readiness.",
		"P0u adds the Mac-side `operator-healthcheck-tls-status --ssh-target <target> --interactive-tty` and `operator-healthcheck-tls-renew --ssh-target <target> --interactive-tty --execute-renew` routes over only the fixed operator healthcheck TLS public/internal helper pair; they are not generic TLS deployment, IM reconciliation, CP proof, Vault/SPIRE/Nomad change, ES service restart, or production readiness.",
		"In these topologies the facade itself does not prompt for, read, type, log, relay, persist, summarize, or accept the unseal key, root token, client token, Vault token, API key, private key, password, JWT-SVID payload, or secret payload.",
		"- Mac-side only: inventory, print IM commands, staged-wrapper delegation for existing repo-side staged helpers, P0j `recovery-session vault-unseal-existing --ssh-target <target> --interactive-tty`, and P0k `recovery-session vault-reset-disposable --ssh-target <target> --dry-run`, and P0m `recovery-session vault-reset-disposable --ssh-target <target> --execute-reset --interactive-tty`.",
		"P0i `recovery-session vault-unseal-existing --host-local`, and the independent owner-local Vault service-user migration.",
		"- Not v1 except the P0j unseal-existing route, the P0k reset dry-run planning route, the P0m explicit execute-reset operator route, the P0s/P0t dedicated ES TLS status routes with held renewal, and the P0u operator healthcheck TLS status/renew route: generic remote staging, arbitrary shell passthrough, service-user/IM/support-bundle/CP-proof bundling, or live execute-reset validation.",
		"It grants no current route, alias, ingestion, staging, discovery, aggregation, projection, or Tranche B prerequisite for the retired P0g compatibility surface.",
		"Mac-side interactive TTY unseal-existing over the existing reset helper, without reset, generic helper dispatch, transcripts, or generated evidence",
		"Mac-side disposable Vault reset dry-run planning over the existing reset helper, without destructive reset, init, unseal, IM, support-bundle collection, generic helper dispatch, transcripts, or generated evidence",
		"Mac-side disposable Vault reset execute-reset contract prep as docs/static-test only, with the P0k dry-run route as prerequisite, exact phrase confirmation, visible-terminal-only secret handling, no transcript capture, no IM/support-bundle/CP-proof bundling, and no implementation",
		"Mac-side disposable Vault reset execute-reset implementation with static and fake SSH/SCP validation only, no live reset, no secret handling, and no transcript capture",
		"Mac-side operator healthcheck TLS status/renew route over only the fixed operator healthcheck TLS public/internal helper pair, with static and fake validation only, no summary copy-back, no helper overrides, no ES restart, no Vault/SPIRE/Nomad/IM/CP bundling, and no production readiness claim",
		"12. later separate audit/live-validation slices before any live destructive execute-reset validation",
		"The operator's Vault unseal, Vault reset (dry run and execute) and operator healthcheck TLS routes stage their helpers in a folder named `<route prefix>-<run id>` directly under `/tmp`, such as `/tmp/execution-substrate-remote-alpha-vault-unseal-existing-<run id>`, made with `mkdir -m 0700` and no `-p`.",
		"It is not destructive reset, not Vault service-user execution, not Infrastructure Manager refresh or support-bundle collection, not CP proof, and not default noninteractive readiness validation.",
		"- never pass `--execute-reset`, Infrastructure Manager commands, helper path overrides, or arbitrary commands",
		"- never pass `--execute-reset`, `--unseal-only`, Infrastructure Manager commands, helper path overrides, or arbitrary commands",
		"It defined the destructive disposable reset contract before implementation; it did not implement `--execute-reset`, did not add a behavior route, and did not run live SSH, sudo, Vault, reset, unseal, Infrastructure Manager refresh, support-bundle collection, or CP proof.",
		"- never pass `--dry-run`, `--unseal-only`, Infrastructure Manager commands, support-bundle commands, CP proof commands, helper path overrides, or arbitrary commands",
		"- request to run Infrastructure Manager refresh, support-bundle collection, CP proof, governed smoke, or default noninteractive readiness validation in the same command",
		"The P0u hold and P0v remain separate.",
		"It does not run live SSH, sudo, live OpenSSL against the remote host, Vault, reset, unseal, Infrastructure Manager refresh, support-bundle collection, CP proof, SPIRE or Nomad mutation, ES binary deployment, ES service restart, or network-dependent integration tests.",
		"- the route touches Vault, SPIRE, Nomad, reset/unseal, IM refresh/support-bundle collection, CP proof, ES service restart, or generic deployment/provisioning/reconciliation",
		"It is not generic TLS deployment, not Infrastructure Manager reconciliation, not Control Plane authority, not Vault/SPIRE/Nomad authority, not production readiness, and not Remote Alpha production, deployment, provisioning, or reconciliation architecture.",
		"- binary deployment apply, CP proof, IM refresh, or support-bundle collection is treated as renewal authority",
		"No run logs in to Vault today, so nothing in ES uses the Vault of a Remote Alpha host, and such a host switches it off (section \"Remote SPIRE And Vault Off And On\").",
		"This section holds its posture, its reset and the move to its own service account.",
		"No script in this repository sets up a Vault login for runs or checks one.",
		"The login of a named workload comes with WI-3d (`.docs/system_overview/named_workload_identities.md`).",
		"Remote Alpha Vault must stay explicitly internal and non-productized:",
		"If init or unseal material cannot be handled that way, stop instead of widening evidence or secret persistence.",
		"The helper may print non-secret status such as service state, config path, selected raft path, timestamped backup path, and Vault initialized/sealed booleans.",
		"It may start the Vault service when needed, wait until the Vault CLI can read seal status, run `vault operator unseal` interactively, verify `sealed=false`, and print the Mac-side Infrastructure Manager refresh command.",
		"After a manual reset/rebootstrap, operators refresh Infrastructure Manager evidence from the Mac side:",
		"Without the chain Vault sees the box as its LAN address, and a role whose `token_bound_cidrs` admits only the container bridge (`172.17.0.0/16`) refuses the box's own login with a plain 403.",
		"- a role whose `token_bound_cidrs` is `172.17.0.0/16` admits only the default bridge.",
	},
	"PLANS.md": {
		"That helper must preserve the no-ES-Vault-token-brokerage rule; it does not claim `runtime_profile_ready`, `submit_ready`, Vault production readiness, governed execution proof, full ES/runtime de-root, full Nomad client de-root, or SPIRE redesign.",
		"It must not route to Remote Alpha helpers, run IM collection commands, stage generic remote helpers, invoke sudo or SSH, perform Vault reset/unseal behavior, or write generated artifacts.",
		"That tranche-local protection neither promotes it to permanent ES architecture nor creates an operator compatibility requirement.",
		"The current route rules for the Remote Alpha operator facade, P0i to P0m (Vault unseal and disposable reset) and P0s to P0v (TLS status, renewal and diagnostics), are in [`.docs/standing_rules/remote_alpha_operator_routes.md`](.docs/standing_rules/remote_alpha_operator_routes.md).",
	},
}

func TestDocsKeepTheSharedVaultLoginRemovalSentences(t *testing.T) {
	assertDocsHaveSentences(t, sharedVaultLoginRemovalSentences)
}
