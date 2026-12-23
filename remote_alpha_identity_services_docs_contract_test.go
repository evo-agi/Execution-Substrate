package executionsubstrate_test

import (
	"strings"
	"testing"
)

// identityServicesSection is the whole section on switching SPIRE and Vault on
// the Remote Alpha box off and on, one entry per heading, paragraph, bullet and
// numbered step.
var identityServicesSection = []string{
	"## Remote SPIRE And Vault Off And On",
	"Classification: **Bounded slice rule** for one operator-owned host helper. No ES run has a workload identity, so nothing on the host uses SPIRE or Vault, and a service that nothing uses is only something to attack. The helper switches the bundle refresh timer, `spire-agent.service`, `spire-server.service` and `vault.service` off, and on again, as one. Their data and configuration stay on the host as they are.",
	"Switched off means that systemd reports a service as `inactive` and `disabled`: it is stopped, and does not start at boot. A service that failed, or that is stopped but still starts at boot, is not switched off. Something else stopped it, and every check below treats that as a fault.",
	"Operator interface (run as root on the host):",
	"- `sudo scripts/remote_alpha_identity_services.sh status`",
	"- `sudo scripts/remote_alpha_identity_services.sh off` and `sudo scripts/remote_alpha_identity_services.sh off --apply`",
	"- `sudo scripts/remote_alpha_identity_services.sh on` and `sudo scripts/remote_alpha_identity_services.sh on --apply`",
	"- `--json` prints the report as JSON with schema `execution-substrate.remote-alpha.identity-services.v1`",
	"Without `--apply`, `off` and `on` check, print their plan and change nothing. Exit status: 0 for success, a plan, or a status that is all on, all off or without any of the services; 1 for a refusal, a failure or a status that is neither; 2 for a usage error or a caller that is not root. When all are on, `status` also says whether ES gives its runs an identity from them. `off` and `on` take the lock of the SPIRE agent helper, and either may run again after a failure: it does what is still missing.",
	"`off` refuses before it changes anything when:",
	"- the ES configuration names the SPIRE agent's socket, or cannot be read: that ES still gives its runs an identity, so upgrade it first",
	"- a running container still has a SPIRE folder mounted",
	"- a unit other than `es.service` needs one of the services",
	"- `es.service` names one of them in a file outside `/etc/systemd/system`, or in a line that goes on in the next one",
	"`off --apply` then:",
	"1. Copies each file of `es.service` that names one of the services into a new folder under `/var/backups/execution-substrate-identity-services`, takes the services out of its `[Unit]` dependencies, and has systemd read it. When a unit still needs one of them after that, it puts the files back and stops.",
	"2. Stops and disables the timer, the agent, the server and Vault, in that order. ES keeps running: a changed main process of `es.service` is a failure.",
	"`on --apply` enables and starts the server, the agent, the timer and Vault. An agent whose identity expired in the meantime gets a new one, as `remote_alpha_spire_agent.sh recover --apply` gives it. Vault starts sealed; `scripts/remote_alpha_operator.sh recovery-session vault-unseal-existing` unseals it. `es.service` does not get its dependency back, because ES does not need these services.",
	"What the other host tools do while the services are switched off:",
	"- the ES upgrade's `check` and `apply` go on, and refuse when the services are neither all on nor all switched off",
	"- the ES upgrade's `rollback` to an ES that still gives its runs an identity refuses until the services are on",
	"- the runtime/security boundary checker and the host firewall's `--probe` report them as switched off",
	"- `scripts/remote_alpha_spire_agent.sh status` says `switched off` and exits 0; its other modes refuse",
	"- the Vault reset and unseal helper and the Vault service-user migration refuse",
	"Each refusal names the command that brings the services into the state it needs.",
	"Non-claims: not a removal of SPIRE or Vault, not a change to a SPIRE entry, a Vault role or a secret, and not a decision on which of them a later version uses.",
}

// identityServicesSentences are what the pages say about the other host tools
// while SPIRE and Vault are switched off.
var identityServicesSentences = map[string][]string{
	".docs/system_overview/remote_supported_host_alpha.md": {
		"- ES runtime supervisor root-start posture",
		"- whether runs have a workload identity: the surfaces `spire_helper_private_socket_traversal`, `workload_visible_identity_endpoint_contract` and `workload_zone_handoff_posture`, read from the ES configuration",
		"- broad root selector posture, or that SPIRE is switched off",
		"- Vault service account posture, or that Vault is switched off",
		"- no run has a workload identity, so no run gets the raw SPIRE Workload API socket, an identity endpoint or a Vault login; an ES configuration that still names the SPIRE agent's socket belongs to an older ES, and the checker says so as a warning",
		"- without an ES configuration to read, these three surfaces are `not_evaluated`, not passed",
		"- SPIRE and Vault that are switched off (section \"Remote SPIRE And Vault Off And On\") are reported as switched off, not as a fault: `services` gives `active_state`, `unit_file_state` and `switched_off` for each service",
		"Vault must see the box's own connections from `VAULT_ADDRESS`; the drop counters must move. While Vault is switched off, its port must refuse the connection instead, which still shows that the firewall lets it through, and the source is not checked",
		"It reports `kept`, `REWRITTEN` (with the address Vault sees) or `unknown`, and `not checked` while Vault is switched off.",
		"The rule for Vault's port stays while Vault is off, so switching Vault on needs no change to the firewall.",
		"- one of `ars`, `ags`, `egs`, `es`, `nomad` and `docker` is not active, `vault`, `spire-server` and `spire-agent` are neither all on nor all switched off (section \"Remote SPIRE And Vault Off And On\"), or `es.service` does not run `/usr/local/lib/execution-substrate/bin/es -config /etc/execution-substrate/es.json` as `es`",
		"Both `--execute-reset` and `--unseal-only` refuse while Vault is switched off (section \"Remote SPIRE And Vault Off And On\"): they would start it without SPIRE, and only until the next boot.",
		"- report a Vault that is switched off (section \"Remote SPIRE And Vault Off And On\") as the blocker `vault_switched_off`; the apply path looks again before it changes a path, and refuses",
		"While both SPIRE services are switched off (section \"Remote SPIRE And Vault Off And On\"), `status` says so, looks at nothing else and exits 0, and `pin`, `recover` and `refresh` refuse.",
		"It also refuses a backup of an ES that still gives its runs an identity while SPIRE and Vault are not all on (section \"Remote SPIRE And Vault Off And On\"): every run of that ES would fail while its health answers ready.",
	},
	".docs/system_overview/configuration.md": {
		"The apply path refuses while Vault is switched off, because it restarts Vault.",
		"the root-start runtime supervisor posture, whether runs have a workload identity (none has), the broad root selector posture, Vault service account posture, whether SPIRE and Vault are switched off, Vault root/unseal/client-token leakage checks, the no-ES-Vault-token-brokerage rule, and the non-authority status of support/evidence artifacts.",
	},
}

func TestRemoteAlphaIdentityServicesAreDocumented(t *testing.T) {
	const heading = "\n## Remote SPIRE And Vault Off And On\n"
	_, section, found := strings.Cut(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"), heading)
	section, _, ends := strings.Cut(section, "\n## ")
	if !found || !ends {
		t.Fatalf("remote_supported_host_alpha.md has no section %q", strings.TrimSpace(heading))
	}
	blocks := markdownBlocks(heading + section)
	for i := range max(len(blocks), len(identityServicesSection)) {
		got, want := "", ""
		if i < len(blocks) {
			got = compactText(blocks[i])
		}
		if i < len(identityServicesSection) {
			want = identityServicesSection[i]
		}
		if got != want {
			t.Fatalf("the section differs from the reviewed text at entry %d:\n got: %q\nwant: %q\nupdate identityServicesSection in the same change", i, got, want)
		}
	}
	assertDocsHaveSentences(t, identityServicesSentences)
}
