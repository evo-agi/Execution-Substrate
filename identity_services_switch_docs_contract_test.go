package executionsubstrate_test

import (
	"strings"
	"testing"
)

// identityServicesSection is the whole section on switching SPIRE on
// the Remote Alpha box off and on, one entry per heading, paragraph, bullet and
// numbered step.
var identityServicesSection = []string{
	"## Remote SPIRE Off And On",
	"Classification: **Bounded slice rule** for one operator-owned host helper. No ES run has a workload identity, so nothing on the host uses SPIRE, and a service that nothing uses is only something to attack. The helper switches the bundle refresh timer, `spire-agent.service` and `spire-server.service` off, and on again, as one. Their data and configuration stay on the host as they are. It never stops, starts or changes Vault: Vault stays on, and the ES upgrade refuses a host on which it does not run.",
	"Switched off means that systemd reports each of the three as `inactive` and `disabled`, or does not know it, and that no SPIRE server or agent runs outside them. So each is stopped, and does not start at boot. One that failed, or that is stopped but still starts at boot, is not switched off. Something else stopped it, and every check below treats that as a fault, just as it does a SPIRE program that systemd does not know. The switch, the SPIRE agent helper, the ES upgrade and the runtime/security boundary checker judge this with the same code.",
	"Only a program that root or the account `spire` runs on the host itself counts as a SPIRE program. Any account, and a run in its container, can start a program under SPIRE's name. It cannot read SPIRE's data, so it must not hold up these tools. A SPIRE that someone runs in a container is not seen.",
	"Operator interface (run as root on the host):",
	"- `sudo scripts/remote_alpha_identity_services.sh status`",
	"- `sudo scripts/remote_alpha_identity_services.sh off` and `sudo scripts/remote_alpha_identity_services.sh off --apply`",
	"- `sudo scripts/remote_alpha_identity_services.sh on` and `sudo scripts/remote_alpha_identity_services.sh on --apply`",
	"- `--json` prints the report as JSON with schema `execution-substrate.remote-alpha.identity-services.v1`",
	"Without `--apply`, `off` and `on` check, print their plan and change nothing. Exit status: 0 for success, a plan, or a status that is all on, all off or without any of the services; 1 for a refusal, a failure or a status that is neither; 2 for a usage error or a caller that is not root. When all are on, `status` also says whether ES gives its runs an identity from them. A status that is off is 1 too while the ES configuration names the SPIRE agent's socket, because every run of that ES fails. `off` and `on` take the lock of the SPIRE agent helper, and either may run again after a failure: it does what is still missing. `off` also takes the lock of the user identity helper, so no other tool changes the ES configuration meanwhile.",
	"Run `off` after the ES binary deployment that ends the shared identity, not between `drop-retired-settings` and that deployment: until ES restarts, its runs still use SPIRE.",
	"`off` refuses before it changes anything when:",
	"- the ES configuration names the SPIRE agent's socket, or cannot be read: that ES still gives its runs an identity, so upgrade it first",
	"- `es.service` runs and may have started before the ES configuration last changed: that ES may still do what the old configuration said",
	"- a running container has a folder that lies in a SPIRE folder or holds one",
	"- a SPIRE server or agent runs that systemd does not know, or whose unit file is gone",
	"- a unit other than `es.service`, such as Vault's, needs or starts one of the services",
	"- `es.service` names one of them in a file outside `/etc/systemd/system` or with Windows line ends, or in a setting that goes on over several lines or ends in a backslash, or needs one although none of its files says so",
	"- `es.service` names SPIRE in any other setting, in whatever spelling, such as a wait for the agent's socket: ES may not start again without SPIRE",
	"- systemd cannot load `es.service`: ES could not start again either way",
	"What needs or starts a service it learns from systemd. With `--apply`, `off` and `on` first have systemd read every unit file again, because the commands that stop and start the services do that too. A plan does not, so it can miss what a changed file says. Reading alone can stop ES or Vault, when a changed file ties it to a service that is off: `off` and `on` then say so and go no further. systemd knows the units it has loaded. So `off` misses a stopped unit that nothing has loaded yet. It also takes a target that wants a service for the usual start at boot: a target whose own file says so starts SPIRE again at the next boot, and `status` then reports a fault. A script that `es.service` starts, and that waits for SPIRE itself, is not seen.",
	"`off --apply` then:",
	"1. Copies each file of `es.service` that names one of the services into a new folder under `/var/backups/execution-substrate-identity-services`, takes the services out of its `[Unit]` dependencies, and has systemd read it. When a unit still needs one of them after that, or systemd reads anything else in the dependencies of `es.service` differently, it puts the files back and stops.",
	"2. Stops and disables the timer, the agent and the server, in that order.",
	"3. Waits until systemd has no job left for ES and Vault, then checks that both kept running, each with the same main process, and that SPIRE is switched off as defined above. Anything else is a failure.",
	"`on` refuses when a running unit and one of the services exclude each other (`Conflicts=`), because starting the one would stop the other. `on --apply` enables and starts the server, the agent and the timer. Before each of the first two it removes the socket file that a killed SPIRE program left: the unit closes the first socket file it sees to other accounts, so the new one would stay open. An agent's socket that other accounts can open is a failure of `on`, and a fault in `status`. An agent whose identity expired in the meantime gets a new one, as `remote_alpha_spire_agent.sh recover --apply` gives it. Like `off`, it waits and checks at the end that ES and Vault kept running, because a third unit can stop them too. `es.service` does not get its dependency back, because current ES does not need these services. After a rollback to an ES that does, put its old unit file back by hand from the folder that `off` named, and have systemd read it (`systemctl daemon-reload`). Without that dependency ES can start before the agent, and its runs fail until the agent is up.",
	"What the other host tools do while SPIRE is switched off:",
	"- the ES upgrade's `check` and `apply` go on, and refuse when SPIRE is neither on nor switched off",
	"- the ES upgrade's `rollback` and `restore` to an ES that still gives its runs an identity refuse until SPIRE is on",
	"- the runtime/security boundary checker reports SPIRE as switched off, and so does `check` of the host updates, as a line that starts `ok`",
	"- `scripts/remote_alpha_spire_agent.sh status` says `switched off` and exits 0; its other modes refuse",
	"Each refusal names the command that brings the services into the state it needs.",
	"Non-claims: not a removal of SPIRE, not a change to a SPIRE entry, a Vault role or a secret, and not a decision on whether a later version uses SPIRE.",
}

// identityServicesSentences are what the pages say about the other host tools
// while SPIRE is switched off.
var identityServicesSentences = map[string][]string{
	".docs/system_overview/remote_supported_host_alpha.md": {
		"- ES runtime supervisor root-start posture",
		"- whether runs have a workload identity: the surfaces `spire_helper_private_socket_traversal`, `workload_visible_identity_endpoint_contract` and `workload_zone_handoff_posture`, read from the ES configuration",
		"- broad root selector posture, or that SPIRE is switched off",
		"whether containerd, Docker and Nomad run, and ES, AGS, ARS, EGS and Vault where the host has them, whether ES is ready, and whether Nomad can place ES's jobs now;",
		"what `status` of the SPIRE switch says (section \"Remote SPIRE Off And On\"): a SPIRE that is on or switched off is `ok`, and one that is neither needs attention;",
		"The host updates (section \"Host Updates\") hold it too, because they stop and start ES, and so does `off` of the SPIRE switch (section \"Remote SPIRE Off And On\"), because it goes by what the ES config says.",
		"- no run has a workload identity, so no run gets the raw SPIRE Workload API socket, an identity endpoint or a Vault login; an ES configuration that still names the SPIRE agent's socket belongs to an older ES, and the checker says so as a warning",
		"- without an ES configuration to read, or while an ES runs that may have started before its configuration last changed, these three surfaces are `not_evaluated`, not passed",
		"- SPIRE that is switched off (section \"Remote SPIRE Off And On\") is reported as switched off, not as a fault; `runtime_inventory.spire` gives the state of SPIRE, of each of its units, and each SPIRE program that runs outside them",
		"- one of `ars`, `ags`, `egs`, `es`, `vault`, `nomad` and `docker` is not active, SPIRE is neither on nor switched off (section \"Remote SPIRE Off And On\"), or `es.service` does not run `/usr/local/lib/execution-substrate/bin/es -config /etc/execution-substrate/es.json` as `es`",
		"It then removes a socket file that a killed agent left, starts `spire-agent.service` and `es.service` and requires the same health, identity, server record, workload SVID and unit checks as `pin`.",
		"While SPIRE is switched off (section \"Remote SPIRE Off And On\"), `status` says so, looks at nothing else and exits 0, and `pin`, `recover` and `refresh` refuse.",
		"It also refuses a backup of an ES that still gives its runs an identity while SPIRE is not on (section \"Remote SPIRE Off And On\"): every run of that ES would fail while its health answers ready.",
		"Any other `es.json` comes back as it was when `apply` made the backup, whatever the owner changed since. So a network grant that was taken out since is allowed again as soon as ES starts: keep that caller from submitting until you have taken the grant out again and restarted ES.",
	},
	".docs/system_overview/configuration.md": {
		"the root-start runtime supervisor posture, whether runs have a workload identity (none has), the broad root selector posture, whether SPIRE is switched off, Vault service account posture, Vault root/unseal/client-token leakage checks, the no-ES-Vault-token-brokerage rule, and the non-authority status of support/evidence artifacts.",
	},
}

func TestRemoteAlphaIdentityServicesAreDocumented(t *testing.T) {
	const heading = "\n## Remote SPIRE Off And On\n"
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
