# Governed Execution ES Secret Store Setup

## What is it?

This runbook gives a host the Vault that keeps the secrets of AGS, EGS and ES: the keys that AGS and EGS sign with, and the values that ES reads. It also covers opening that Vault after a restart of the host, checking it, repairing it, and going back to the Vault that ran before.

The script is `scripts/vault_setup.sh`. Its contract is section 7 of [.docs/system_overview/secret_store.md](../../.docs/system_overview/secret_store.md).

Vault encrypts what it stores. The **unseal key** opens it. There is one, `init` shows it once, and it belongs in your password manager and nowhere else. Vault forgets it at every restart, so after a restart of the host someone has to type it in again.

**Run steps 4, 5, 7, 8, 12 and 14 yourself, in your own terminal window.** Do not have an agent run them, and do not run them inside an agent's session: the unseal key is on the screen or typed in, and whoever reads it can open the Vault. In step 14 you type a secret in too. An agent can do the other steps.

## What do I need?

- **AGS and EGS sign through this Vault, once step 13 has moved them to its keys.** While it is sealed or stopped, they cannot sign: AGS publishes nothing, ES admits no run, and AGS, EGS and ES do not start.
- **The Vault that runs on the host now will be stopped.** Its data and its configuration stay where they are, and step 9 brings it back. It comes back sealed, so make sure that you still have its own unseal key. If AGS and EGS sign through it, they cannot sign from step 4 until step 13 has moved them to the new Vault.
- **Runs that read secrets from that Vault fail from then on.** Find out in step 3 whether the host has such runs. An older ES can bring them back later: read "Rolling ES back" below before you roll an ES upgrade back.
- **A user and a group for each.** Vault, AGS, EGS and ES each need a user of their own, with nobody else in that user's group. ES may still run as root. The script refuses other users before it changes anything.
- A Linux host with systemd, HashiCorp's package `vault` (`scripts/70_linux_setup.sh` installs it; tried with version 2.2.2), OpenSSL 3, and Python 3.10 or later at `/usr/bin/python3`.
- An SSH login to the host that may use `sudo`, and an Execution-Substrate checkout of the merged commit on your machine.
- Your password manager, open.
- 10 minutes, and 5 more for step 13.

## How to use it?

Run every command on your machine, in one shell: each step reads the variables of step 1. The commands on the host go through `ssh`.

### 1. Set the variables

```bash
BOX_SSH='<ssh alias of the host>'
ES_CHECKOUT='<path to the Execution-Substrate checkout of the merged commit>'
TOOL_DIR='/usr/local/lib/execution-substrate-vault-setup'   # on the host, only root can change it
```

Expect no output.

### 2. Put the script on the host

The script runs as root and handles the unseal key, so it runs only from a folder that nobody but root can change. Copy exactly the merged files there and compare them:

```bash
( cd "$ES_CHECKOUT" && git status --porcelain --untracked-files=no && git log -1 --format='%H %s' )
( cd "$ES_CHECKOUT" && shasum -a 256 scripts/vault_setup.sh scripts/internal/vault_setup.py )
ssh "$BOX_SSH" 'rm -rf ~/vault-setup-staging && mkdir -m 700 ~/vault-setup-staging'
scp -q "$ES_CHECKOUT/scripts/vault_setup.sh" "$ES_CHECKOUT/scripts/internal/vault_setup.py" "$BOX_SSH:vault-setup-staging/"
ssh "$BOX_SSH" "sudo install -d -o root -g root -m 0755 '$TOOL_DIR' '$TOOL_DIR/internal' &&
  sudo install -o root -g root -m 0755 ~/vault-setup-staging/vault_setup.sh '$TOOL_DIR/' &&
  sudo install -o root -g root -m 0644 ~/vault-setup-staging/vault_setup.py '$TOOL_DIR/internal/' &&
  sha256sum '$TOOL_DIR/vault_setup.sh' '$TOOL_DIR/internal/vault_setup.py'"
```

Expect no line from `git status`, the merged commit from `git log`, and two digests from your checkout. The two digests that the host prints must equal them. If they differ, stop.

### 3. Find out which users the services run as

```bash
ACCOUNTS="$(ssh "$BOX_SSH" 'for s in ags egs es; do u="$(systemctl show -p User --value $s.service)"; printf " --account %s=%s" $s "${u:-root}"; done')"
echo "$ACCOUNTS"
```

Expect one line like ` --account ags=ags --account egs=egs --account es=es`, or with `es=root`. Each service gets a private key for Vault that only root and its own user can read, so the names have to be right. A service that is not installed yet shows as `root`: write the name of the user it will run as in `ACCOUNTS` instead.

Then look whether the ES on the host gives its runs a login for Vault:

```bash
ssh "$BOX_SSH" "sudo grep -c '\"workload_vault_auth\"' /etc/execution-substrate/es.json"
```

`0` means that no run uses Vault, and nothing changes for runs. `1` means that runs can log in to the Vault of today. The new one has no login and no secrets for runs, and a run cannot reach it. So after step 4 every run that reads a secret from Vault fails, and all others work as before. If you need runs that read secrets, stop here.

### 4. Make the Vault

In your own terminal window, with your password manager open:

```bash
ssh -t "$BOX_SSH" "sudo '$TOOL_DIR/vault_setup.sh' init$ACCOUNTS"
```

1. It says what it is about to do. Type `new vault`.
2. The screen is cleared and shows the unseal key. Save it in the password manager, then press Enter. The screen is cleared again, so the key does not stay in the window's history.
3. Copy the key from the password manager and paste it. It is not shown. This proves that you have it.

Expect lines that say what was made, then a list in which every line starts with `[ok]`, and at the end:

```text
Result: everything is as it should be
```

You can stop with Ctrl-C at any time before you have pasted the key. The script then removes the new Vault and starts the one from before, if it ran. That one is sealed, as after every start. The same happens when the window is closed or the connection is lost. Then run step 4 again, or open the Vault from before with its own unseal key.

If the host loses its power before you have pasted the key, nobody has the key of the new Vault. Run step 4 again. It makes one more, and the folder of the unused one can be deleted (Notes).

If something fails after you have pasted the key, the new Vault stays. Fix what the last line names, then run step 8, not step 4.

If AGS and EGS signed through the Vault from before, their configurations name keys that the new one does not have. Do not restart them, because they would not start. Do steps 5 and 6, and then step 13 with `--new-store`.

### 5. Try the unseal key once more

This restarts Vault, so that you know today that the key in your password manager opens it:

```bash
ssh -t "$BOX_SSH" "sudo systemctl restart vault && sudo '$TOOL_DIR/vault_setup.sh' unseal"
```

Expect `Vault is open. The action check says whether the services can use it`.

### 6. Check

This asks for nothing and changes nothing, so an agent can run it at any time:

```bash
ssh "$BOX_SSH" "sudo '$TOOL_DIR/vault_setup.sh' check$ACCOUNTS"
```

Expect only lines that start with `[ok]`, and the `Result:` line above. It logs in to Vault as each service, as that service's user, and tries what the service has to be able to do, and a list of things that it must not be able to do. It cannot see every right that a service has. Step 8 compares them all, because it has the unseal key.

### 7. After every restart of the host

```bash
ssh -t "$BOX_SSH" "sudo '$TOOL_DIR/vault_setup.sh' unseal"
```

Expect `Vault is open. …`. Then run step 6.

AGS and EGS that sign through this Vault did not start while it was sealed, and ES does not start without EGS. Start them now. `reset-failed` makes systemd forget the starts that failed: after several of them within seconds it refuses the next one.

```bash
ssh "$BOX_SSH" "sudo systemctl reset-failed egs ags es; sudo systemctl restart egs ags && sleep 5 && sudo systemctl restart es && sleep 5 && systemctl is-active egs ags es"
```

Expect `active` three times. If one of them is not, `journalctl -u <service>` on the host says why. When only Vault was restarted, as in step 5, leave this out: a service that runs signs again as soon as Vault is open.

An add-on that reads its secrets when it starts, such as MAGS, did not start either. Start it in the same way, with `sudo systemctl reset-failed mags` and `sudo systemctl restart mags`.

### 8. Repair, or renew the certificates

Run this when `check` says so. The certificates last 10 years, and `check` fails from 90 days before the end of one.

```bash
ssh -t "$BOX_SSH" "sudo '$TOOL_DIR/vault_setup.sh' configure$ACCOUNTS"
```

It asks for the unseal key, puts right what is not as it should be, says what it changed, and checks everything. It keeps the signing keys, and certificates that are still good. It restarts Vault only when Vault does not run with the files as they are now. If it says `restart <service> if it runs`, restart that service, also when the run then failed or was cut off: the next run does not say it again. If you could not read what it said, because the connection or the power was gone, restart all three, and every add-on of step 14. When step 13 with `--new-store` is still to be done, do that instead: it restarts them. A host that an earlier version of this script set up, from before step 14 was there, needs this step once. Until then `check` fails with `its login gives the policies ags, not only ags-login-…`, and that is no sign that somebody changed Vault.

### 9. Go back to the Vault from before

Never go back to a Vault that you left because of step 11: whoever has its unseal key can still sign there.

The new Vault's data stays on the host. If AGS and EGS already sign through the new Vault, only a Vault that this script made can take its place, and they need step 13 afterwards.

If the Vault from before was set up in another way, such as by the scripts for Remote Alpha:

```bash
ssh "$BOX_SSH" "sudo rm /etc/systemd/system/vault.service.d/50-execution-substrate.conf && sudo systemctl daemon-reload && sudo systemctl restart vault && systemctl is-active vault"
```

Expect `active`. The Vault from before is sealed and takes its own unseal key. To use the new Vault again, run step 8: `configure` puts the file back.

If this script made the Vault from before too, its configuration was kept. Look which one it is:

```bash
ssh "$BOX_SSH" "sudo sh -c 'cd /etc/execution-substrate/vault-server && grep \"path \" vault.hcl*'"
```

Each line has the name of a file, and the data folder that this file is for. A folder's name has the time in it when its Vault was made, in UTC. The line of `vault.hcl` itself is the Vault that runs now. Choose the file with the folder of the Vault that you want back. This puts it back, removes the settings, which name the signing keys of the Vault that you leave, and restarts Vault. It keeps the configuration that you leave as `vault.hcl.left`:

```bash
ssh "$BOX_SSH" "sudo sh -c 'cd /etc/execution-substrate && cp vault-server/vault.hcl vault-server/vault.hcl.left && cp vault-server/vault.hcl.before-data-<time> vault-server/vault.hcl && rm secret-store/ags.json secret-store/egs.json secret-store/es.json && systemctl restart vault'"
```

Then run step 8 with the unseal key of the Vault from before. It says that the settings are missing and writes them again. If AGS and EGS had moved to the keys of the Vault that you leave, do step 12 and then step 13 with `--new-store`. EGS has the earlier AGS key on its list of revoked ones, so it takes a new key.

ES and the add-ons then have the secrets that the earlier Vault has, or none. Store them again as step 14 says.

### 10. If somebody else may have read a login key

Whoever has a service's private key in `/etc/execution-substrate/secret-store/` can log in to Vault as that service, from this host. This also goes for an add-on. Remove the certificate, then run step 8:

```bash
ssh "$BOX_SSH" "sudo rm /etc/execution-substrate/secret-store/<service>.pem"
```

`configure` makes a new key and a new certificate, and Vault takes only those from then on. It also says `policy <name> deleted: no login from before has its rights any more`: whoever logged in just before reads and signs nothing from then on. What was signed or read with the old key stays signed and read. So replace the secrets of this service where they were made, and store the new ones as step 14 says.

### 11. If somebody else may have the unseal key

A repair is not enough. With the unseal key, somebody can have copied the signing keys, or can have made a token for themselves that Vault does not list and `configure` cannot revoke. So make a new Vault: step 4. It makes new signing keys. Then do steps 5 and 6, and step 13 with `--new-store`. From then on ES accepts nothing that the old keys sign, and what AGS signed before has to be published again. Replace every secret that ES or an add-on read from the old Vault, such as the model key of MAGS, where it was made, too, and store the new ones as step 14 says. Also disable those that you replaced or deleted in the old Vault earlier, if they still work: its files can still hold them, and the unseal key opens those.

### 12. Make the next signing key

The first half of replacing the signing keys of AGS and EGS:

```bash
ssh -t "$BOX_SSH" "sudo '$TOOL_DIR/vault_setup.sh' configure --new-signing-key ags --new-signing-key egs$ACCOUNTS"
```

It does what step 8 does, and then makes one more key for each service that you name. `/etc/execution-substrate/secret-store/ags.json` and `egs.json` name the new keys last, with their public keys. Nothing else is different yet: AGS and EGS sign with the keys that their configurations name. Step 13 is the second half. Repeat it only if you want yet another key. A new key locks nobody out: whoever can log in as AGS or EGS, or has the unseal key, can sign with the new key too. Do step 10 or 11 for that. After a run that failed, was stopped or was cut off, look at `ags.json` and `egs.json` first, because the new key may be there already. Step 8 puts right what such a run left behind.

### 13. Move AGS and EGS to their newest signing keys

This writes the newest keys of `ags.json` and `egs.json` into the configurations of AGS, EGS and ES, revokes the AGS key that was in use, empties ARS's index and restarts the four services. What AGS signed before has to be published again. [Remote Signing Key Rotation](../../.docs/system_overview/remote_supported_host_alpha.md#remote-signing-key-rotation) says what it checks, what it changes and how to go back. It also says what else a host needs whose AGS and EGS still have their keys in their configuration files.

It runs from an Execution-Substrate checkout of the merged commit on the host, which only root can change:

```bash
ROTATE='<path of that checkout on the host>/scripts/remote_alpha_rotate_signing_keys.sh'
NEW_STORE=''   # or '--new-store', see below
ssh "$BOX_SSH" "sudo '$ROTATE' check $NEW_STORE"
```

Expect `"result": "ready"`. The entries under `changes` say what will happen. The script does not ask Vault for a signature, so run step 6 too: it says whether Vault is sealed. If AGS already signs through this Vault, and it is sealed when you run them, both commands of this step refuse with `ARS, EGS, AGS and ES must all run, …`. When AGS and EGS still have their keys in their configuration files, and with `--new-store`, a sealed Vault shows in this step only once the services are down. An agent can run both commands of this step, because no key is shown or asked for. Then:

```bash
UNIT="signing-key-rotation-$(date +%s)"
ssh "$BOX_SSH" "sudo systemd-run --quiet --collect --wait --unit=$UNIT -p KillMode=mixed -p TimeoutStopSec=300 '$ROTATE' apply $NEW_STORE"
ssh "$BOX_SSH" "sudo journalctl -u $UNIT -o cat"
```

The rotation goes on when the connection is lost. Then wait a minute and run the last command again: it shows what the rotation said. Expect `"result": "rotated"`. With any other result it has put the configurations back, or says what it could not put back.

**When to use `--new-store`.** After a new Vault (step 4), or after going back to an earlier one (step 9), AGS and EGS name keys that the Vault does not have. Then `check` says that a service `signs with <key>, which is not among the keys in <file>`. If you made or changed the Vault yourself, set `NEW_STORE='--new-store'` and run both commands again. The services may be down by then. If you did not, somebody else changed the file or Vault: look in the audit log (Notes) first.

### 14. Keep the secrets of an add-on, such as the model key of MAGS

An add-on is an optional service. Leave this step out when the host has none. The add-on needs a user of its own, like the other services. First give it a role:

```bash
ADD_ON='mags'
ACCOUNTS="$ACCOUNTS --account $ADD_ON=<the user that it runs as>"
ssh -t "$BOX_SSH" "sudo '$TOOL_DIR/vault_setup.sh' configure --addon $ADD_ON$ACCOUNTS"
```

It asks for the unseal key. Expect a new certificate and a new policy for the add-on, lines with `[ok]`, two of them for the add-on, and the `Result:` line of step 4. From now on every step treats the add-on like the other services, and `--addon` is not needed again. `ACCOUNTS` has to name its user each time, unless that user is called like the add-on. Steps 5 and 7 need no `ACCOUNTS`. What the add-on needs for its configuration, the group `secret_store`, is in `/etc/execution-substrate/secret-store/mags.json`.

Then store its secret. For MAGS that is the key of the model API, under the `key_name` of its configuration:

```bash
ssh -t "$BOX_SSH" "sudo '$TOOL_DIR/vault_setup.sh' put-secret mags/agent-runs"
```

It asks for the secret first and then for the unseal key, and shows neither. Paste the secret when it asks: what comes earlier is thrown away, and what you paste before the script has started can show in the window. A secret is one line, without a space at either end. Expect:

```text
the secret mags/agent-runs is stored, 108 characters
```

Compare the number of characters with that of the key. To replace the key later, run the same command with the new one: while Vault answers, MAGS uses it from its next request on. To take the key away, run it with `delete-secret` in place of `put-secret`: once Vault has told MAGS that the key is gone, MAGS refuses its runs. While Vault is sealed or stopped, MAGS goes on with the key that it read last. A key that somebody else may have read has to be disabled where it was made, because a copy of it still works there.

To take the add-on away again, stop it first. Then this deletes its role, its secrets and its files for Vault, also after a wrong name in the first command:

```bash
ssh -t "$BOX_SSH" "sudo '$TOOL_DIR/vault_setup.sh' configure --remove-addon mags$ACCOUNTS"
```

Here `ACCOUNTS` is the one of step 3, without the add-on. Expect `the add-on mags is gone, with its secrets`, and the `Result:` line. If the run was cut off or failed, run the same command again. Step 8 would give the add-on its rights back instead. When the command then says that this host has no such add-on, the removal was done: run step 8.

## Rolling ES back

The rollback of an ES upgrade (`scripts/remote_alpha_upgrade_es.sh rollback`) can bring back an older ES that gives its runs a login for Vault. That ES starts and answers as ready, and neither the rollback nor a health check says that its runs can no longer read a secret from Vault. So look first, in the folder that you are about to give to `--backup-dir`:

```bash
ssh "$BOX_SSH" "sudo grep -rlI '\"workload_vault_auth\"' '<backup folder>/files'"
```

No output: this does not concern you. If it names a file and your runs read secrets from Vault, there are two ways:

- Roll back all the same, do without those runs, and upgrade ES again soon.
- As long as AGS and EGS do not sign through the new Vault, bring the Vault from before back too: step 9, then open it with its own unseal key. After step 13 this way is closed, because they could not sign any more.

## What do the failures mean?

The script ends with exit status 0 when everything is as it should be, 1 when something is not, and 2 when the command was mistyped. A line that starts with `[fail]` or `vault setup:` says what is wrong.

| Line | What to do |
| --- | --- |
| `[fail] Vault is open: it is sealed: run unseal` | step 7 |
| `[fail] …: run configure` | step 8 |
| `[fail] …: run unseal` | step 7 |
| `[fail] <service> can do its work in Vault, and nothing else that was tried: …` | step 8. Someone has changed something in Vault: read the audit log (Notes) |
| `[fail] going back did not work, look at vault.service: …` | the line says what failed. Put that right, then run step 4 again. If this script made the Vault from before, the next line names its configuration: step 9 |
| `[fail] Vault holds something that this script did not make: …` | find out who made it. The script leaves it alone. If it is a signing key, the settings file of its service can also be an old copy: see the line `<file> does not name <key>, …`. If it is an audit log, it can hold tokens and secrets as plain text: see the line about `put-secret` below. When the line says `1 new token` or more, somebody else has all rights in Vault and made them while the script revoked the old ones: do step 11 |
| `[fail] no new signing key was made` | the next lines name what Vault holds that this script did not make. Find out who made it. When it is gone, do step 12 again |
| `Vault holds something that this script did not make: …. It came while the key <name> was made, …` | find out who made it, as in the lines above. Then do step 8, which deletes the key, and step 12 again |
| `<file> does not name <key>, with which <service> may sign in Vault, so it is an old copy or that of another Vault, or somebody changed Vault. …` | the service goes on signing. Put the newest file of this Vault back, for example from a backup, and do step 8. If you do not have it, remove the file with `sudo rm <file>` and do step 8: it writes the file again with every key that Vault has for the service. A key that Vault no longer has is lost, and a service that signs with it needs the next one: step 12, and step 13 with `--new-store`. Compare their public keys with those that the readers of its signatures trust, as the script says. If nobody put an old file there, somebody changed Vault: look in the audit log (Notes) |
| `Vault's answer to GET auth/token/accessors cannot be read or is too long: …` | Vault has millions of tokens. Every user of the host can have it make tokens that open one answer each and give no rights: look in the audit log (Notes) for what is asked with `wrap_ttl`, and stop the program that asks. Do not wait for the tokens to end: whoever asks for one says how long it lasts, and that can be years. Once the program is stopped, do step 4 |
| `Vault's answer to GET … cannot be read or is too long: …`, with another path | somebody with all rights in Vault has put more into it than the script reads. It cannot say what is in there, so do step 11 |
| `[fail] Vault runs as this script set it up: it was started with the variable …`<br>`vault.service no longer runs at … as this script starts it, …` | step 8. If the first line stays, systemd gives the variable to every service: look for it in `systemctl show-environment` and in `/etc/systemd/system.conf`, and take it out there |
| `[fail] the audit log is written, without tokens: …` | step 8. If it stays, look at `journalctl -u vault` |
| `… What the journal holds from before can have tokens and secrets as plain text` | someone changed Vault so that its log shows them, and the script has taken that back. The script had revoked the tokens before it wrote this line, also when it stored nothing then, and a service's own token ends after a minute. Replace the secrets that ES and the add-ons have read since, and those that were stored since, where they were made. The unseal key is not in the log |
| `the key <name> in Vault is not the one that <file> names. …`<br>`Vault does not have the key <name>, which <file> names. …`<br>`the key <name> in Vault is not one that this script made: …` | someone changed Vault or the file, and to change a key in Vault takes the unseal key or a root token. Find out who and when in the audit log (Notes). If you cannot, do step 11 |
| `<file> is missing or damaged, so nothing shows that Vault still has the same keys. …` | the file is there again, with the keys that Vault has now. If a service or somebody else already trusts these public keys, compare them. If they are other ones, do step 11 |
| `another program on this host disturbed Vault while it made a root token. …` | run the step again. If it stays, somebody on the host keeps asking Vault: `sudo ss -tnp dst 127.0.0.1:8200` names the program |
| `<name> and <name> have the same user <user>: …` | give each a user of its own, and correct `ACCOUNTS` (step 3) |
| `the group of the user <user> has other members, who can read what is meant for <name>: …` | take them out of the group: `sudo gpasswd -d <member> <group>`. They could read the private key until now, so then do step 10 for a service. For `vault`, `sudo rm /etc/execution-substrate/vault-server/server.pem` and step 8 |
| `<file> changes vault.service too, so Vault may do something else than this script set up. …` | `systemctl cat vault` shows what the file says. Find out who needs it. Then remove it, run `sudo systemctl daemon-reload`, and run the step again. If Vault ran with it, do step 8 |
| `vault.service comes from <file>, which others can change: …` | the line names the file or folder. Find out who could change it, and read with `systemctl cat vault` what the unit says now. Then give it back to root, with `sudo chown root:root <path>` and `sudo chmod go-w <path>`, and do step 8 |
| `vault.service starts <program>, which others can change: …` | the line names the file or folder. It can also be the folder of a link that leads to the program. If it is the program of HashiCorp's package, install the package again. If it is another program, find out who put it there. Remove `/etc/systemd/system/vault.service.d/50-execution-substrate.conf`, run `sudo systemctl daemon-reload`, and do step 8 |
| `vault.service can get settings from <folder>, which others can change: …` | the end of the line names the folder that is open. Somebody could have put a file there that systemd reads at the next start. So look at what is in it, and read with `systemctl cat vault` what the unit says now. Give the folder back to root, with `sudo chown root:root <folder>` and `sudo chmod go-w <folder>`, and do step 6: it also names a file that systemd has not read yet. Remove every `vault.service` or `.conf` file there that nobody needs. Then do step 8 |
| `<file> is new or was changed since systemd read its files, and the next start takes it. …` | read the file, because `systemctl cat vault` may not show it yet. An update of HashiCorp's package changes only `/usr/lib/systemd/system/vault.service`. If you do not know who made the file, find out, and remove it. Then do step 8, which also has systemd read its files again |
| `<link> starts something together with vault.service, and does not belong to root. …` | `ls -l <link>` says whose it is and what it starts. Find out who needs it, remove it, run `sudo systemctl daemon-reload`, and run the step again |
| `<folder> must be a folder that belongs to root and that only root can change` | find out who could change it. Then give it back to root, as in the line above, and do step 8. If it is `/var/lib/execution-substrate-vault`, somebody could have put other data in the place of Vault's. Step 8 names each signing key that is not the same any more |
| `<folder> must be the folder with Vault's data, and no link. Put it back. …` | somebody moved or deleted what Vault stores. Find it, move it back to this path with `sudo mv`, and do step 7. If it has to lie on another disk, mount that disk at `/var/lib/execution-substrate-vault`. If it is lost, do step 4 |
| `<file> was not made by Vault, so somebody else could write there. …` | do not restart Vault yet. `sudo sh -c 'ls -l /proc/$(systemctl show -p MainPID --value vault)/fd'` shows which files it has open. If Vault was not restarted since somebody could write there, these are its own, also when they have other names now. Then stop it, with `sudo systemctl stop vault`. Its data is `vault.db`, `raft/raft.db` and `raft/snapshots`: remove the file that the line names, and if it has one of these names, move Vault's own there with `sudo mv`. Then do step 8. It names the next such file, or each signing key that is not the same any more. If you cannot find Vault's own files, do step 4 |
| `<path> can be changed by others, so somebody may still have it open. …`<br>`<file> has another name too, and others may change it there. …` | it is not enough to close the file. Do what "If others could write to Vault's files" says, below this table |
| `vault.service does not start as … says: this systemd has other values for …`<br>`systemd does not say which files it has read for vault.service` | this systemd does not know these settings. It was tried with systemd 255 |
| `what ended the run: …` | the first thing that went wrong. Put that right, then do step 8, which also revokes the root token that is left |
| `Vault has a <kind> <name> of another kind: …` | someone made a part of Vault with the name that this script uses. Find out who needs it before you remove it, then step 8 |
| `Vault makes no root token, because it was started with another configuration. …` | the line says it: `sudo systemctl stop vault.service`, then step 8 |
| `systemctl start failed: …` | `journalctl -u vault` on the host says why. If it says `address already in use`, `sudo ss -tlnp 'sport = :8200'` names the program that has Vault's port. Stop it, find out who started it, and do not type the unseal key anywhere before it is gone. Then remove `/etc/execution-substrate/vault-server/server.pem` and run step 8, because the program may have Vault's private key |
| `Vault does not accept this unseal key` | you have three tries for each run. Look for the entry with the right date: each `init` makes a new key |
| `Vault does not answer at https://127.0.0.1:8200: …` | `journalctl -u vault` on the host says why |
| `run this from a copy that only root can change. …` | step 2 |
| `this needs a terminal: …` | use `ssh -t`, as in the steps |
| `another run of this script is under way: …` | wait for it. If its window is gone, `sudo fuser -v /run/execution-substrate-vault-setup.lock` names it |
| `<service> can use Vault, as the user <name>: …` | a wrong name in `ACCOUNTS` (step 3), or a folder above the files that this user cannot enter |
| `Vault is not open: run this script's action unseal` | step 7, and then step 14 again |
| `there is no secret <service>/<name>` | look at the name. Nothing was deleted. If a run of `delete-secret` was cut off before, it had deleted the secret, and this run has ended what was left of it |
| `this secret is the unseal key of this Vault, so it was not stored: …` | the first question is for the secret, and the second one for the unseal key. Run the command again |
| `Vault also writes to the audit log <name>, which this script did not make …` | somebody with all rights in Vault made this log, and it can hold tokens and secrets as plain text. `sudo journalctl -u vault -o cat \| grep sys/audit/` shows when, as long as the journal still has it. If you made it yourself, take it away with `vault audit disable <name>` and a root token of your own (`vault operator generate-root`), delete its file, and replace the secrets that were stored or read since. If you did not, do step 11 |
| `Vault does not have the login of <service> that this host has, or not that one alone, …` | a run of `configure` was cut off, or somebody changed Vault. Do step 8, then run the command again |
| `/etc/execution-substrate/secret-store/<service>.pem is missing: …`, or `… is not valid under <file>: …`, `… ends in less than 90 days: …`, `… is not the key of <file>: …`, `… has the mode …` or `… has an access control list, …` | a run of `configure` was cut off, the certificate has to be renewed, or others could read its private key. Nothing was stored. Do step 8, restart the service when step 8 says so, and then run the command again. If others could read the private key, they may have read the secrets of this service too: replace those, as step 10 says |
| `Vault still has <n> old tokens that it did not revoke: …` | step 8. If it stays, `journalctl -u vault` on the host says why. When a line before says that the secret is stored or deleted, it is, but Vault may still have wrapped answers with the value from before. Step 8 revokes them. Without such a line, nothing was stored or deleted |
| `Vault still keeps <n> values of the secret <service>/<name>: …` | run step 14's command again. If it stays, somebody changes the settings of this secret in Vault: look in the audit log (Notes) |
| `the user <name> does not exist on this host: name the user of the add-on <name> with --account …` | the add-on runs as a user of another name: step 14 says how `ACCOUNTS` names it. If the add-on's user is gone for good, take the add-on away, as at the end of step 14. If you know no such add-on, somebody put a file with this name, such as `<name>.pem`, into `/etc/execution-substrate/secret-store/`, where only the files of this script belong: move it to another folder |
| `Vault still holds secrets of the add-on <name>: …` | somebody else stores them again, or gave them names that the script cannot delete. The add-on has no rights any more. Look in the audit log (Notes) for who stored them, then run the command at the end of step 14 again |
| `answers of Vault that were wrapped during this run: <n>, one of them from <path>. Revoked: <n>` | nothing of ours has an answer wrapped, so find out who does that and why. The line names the path that says most. `secrets/data/mags/…` means that somebody used the login of MAGS, and `transit/sign/ags-signing-1` that of AGS: do step 10 for this service. `auth/cert/login` does not say whose login it was: do step 10 for each. `sys/wrapping/…` and `cubbyhole/…` can mean that somebody moved an answer to another token, and do not say where it came from. It can be a secret that a stolen login took. `sudo journalctl -u vault -o cat \| grep -o '"creation_path":"[^"]*"' \| sort \| uniq -c` lists the paths of all wrapped answers, as long as the journal still has them. If a path of a service is there, or if you cannot tell, do step 10: for this service, or for each. `sys/decode-token` and a path that begins with `sys/internal/`, `sys/replication/`, `sys/storage/raft/bootstrap/` or `identity/oidc/` are what every user of the host can ask for, also without a login, and hold nothing secret. For any other path somebody has a token with more rights than a service has: if that was not you, do step 11. Whoever has a login can also read without this, and then no line says so. Answers that are wrapped later, or again, stay in Vault until they end. Step 8 revokes those that it finds |
| `[fail] Vault holds something that this script did not make: <n> wrapped answers that Vault did not revoke` | step 8. If it stays, `journalctl -u vault` on the host says why |
| `<service>.json signs with <key>, which is not among the keys in <file>. …` (step 13) | step 13, "When to use `--new-store`" |
| `apply failed: …; result rolled_back_unhealthy; …` (step 13) | the old configurations are back, but a service does not answer. If AGS and EGS had their keys in their configuration files until now, put the old programs back, because the new programs refuse the old configurations. Step 6 says whether Vault is sealed. If it is, run the first command of step 7. Then start the services with the second command of step 7, and run step 13 again, with the new programs in place |
| `cannot tell which keys the rotation with the backup <folder> took from AGS and EGS: …` (step 13) | its `es.json` or `manifest.json` is damaged or gone, or somebody changed it. Put both back from a copy of the folder. If there is none, compare the last key in `/etc/execution-substrate/secret-store/ags.json` and `egs.json` with those that you know to be given up, and only then move the folder away, as the line says |
| `<service>.json would get <key> again, the key that the rotation with the backup <folder> replaced: …` (step 13) | this Vault is an earlier one that has no newer key for the service, or `/etc/execution-substrate/secret-store/<service>.json` is an old copy. Do step 12: it makes a newer key, or says that the file is old and what to do then. After that do step 13 again |

One more line comes from another script. `scripts/remote_alpha_host_firewall.sh --probe` still expects that a container can reach Vault, so it prints `FAIL vault` and `FAIL host to Vault source: unknown` once the new Vault runs. That is as it should be: containers cannot reach the new Vault. Every other line of the probe has to say `PASS`.

### If others could write to Vault's files

Whoever could write to one of these files may have it open still, and nothing shows that. So Vault gets new files with the same content, and the old ones stay beside them. The line that `check` printed names the data folder, `data-<time>`. Put this time in here, five times. Keep the `chmod 700`: without it others can open the new files too, while they are made.

```bash
ssh "$BOX_SSH" "sudo sh -c 'cd /var/lib/execution-substrate-vault && systemctl stop vault && chmod 700 data-<time> && rm -rf copy && cp -a --no-preserve=links data-<time> copy && chmod -R go= copy && mv data-<time> open-<time> && mv copy data-<time>'"
```

Then do step 8, which starts Vault and asks for the unseal key. If Vault does not accept the key, or if the script says that a signing key is another one or is missing, somebody has put other data there: do step 11. If everything is as it should be, the data is that of your Vault. It can still be an older state of it, so store the secrets that ES and the add-ons read again. Then delete the old files, with `sudo rm -r /var/lib/execution-substrate-vault/open-<time>`.

## Notes

- **A lost unseal key cannot be replaced.** As long as Vault is open, the services go on. After the next restart nobody can open it, and what it holds is lost. The services then need new signing keys from a new `init` (step 4), and step 13 with `--new-store` moves them there. Do both before that restart, at a time that suits you: until then the services work.
- **`init` never deletes a Vault.** The data of each one is in a folder with the time in its name, `/var/lib/execution-substrate-vault/data-<time>`. The configuration that named the last one is kept as `/etc/execution-substrate/vault-server/vault.hcl.before-data-<time>`. Delete old ones by hand once you are sure. The one in use is named in `/etc/execution-substrate/vault-server/vault.hcl`.
- **There is no root token to keep.** `configure`, `put-secret` and `delete-secret` have Vault make one from the unseal key and revoke it before they end.
- **The audit log** is in the journal of `vault.service`: `sudo journalctl -u vault -o cat | grep '"type":"response"'`. It names who asked for what and when. Tokens, secrets and signatures appear only as hashes. One signature takes four lines. The journal drops its oldest lines when it is full, and every user of the host can fill it. Copy the log to another host if you need it for longer.
- **Do not use the older Vault scripts** `scripts/remote_alpha_reset_disposable_vault.sh` and `scripts/remote_alpha_vault_workload_auth_bootstrap.sh` on this Vault. They are for the one that workloads log in to.

## Test Evidence

- **Automated, in CI on every pull request:** the workflow `go.yml` runs the tests in `scripts/vault_setup_test.go` and `scripts/vault_setup_addon_test.go` with a real Vault 2.2.2 and OpenSSL 3, at a terminal that the test controls, and with stand-ins for `systemctl` and `journalctl`. The tests of step 13 are in `scripts/remote_alpha_rotate_signing_keys_test.go` and the files beside it. Those of the script cover `init` from nothing and over an earlier Vault, stopping it at the unseal key, `unseal` after a restart, signals and a lost terminal at every question, wrong keys, a program that answers in Vault's place, `configure` when nothing has changed, the kinds of damage that `check` has to name and `configure` has to repair, signing keys that somebody replaced, the next signing key, an add-on with its secrets, things in Vault that the script did not make, data of Vault's that others can change with the commands for it from here, a Vault that was started with settings that are gone, a program that disturbs Vault, the renewal of certificates, and the refusals.
- **By hand, 2026-12-24:** steps 2 to 10 as they are written here, and the look into the backup folder, over SSH as a user with `sudo`, on a real systemd 255 with HashiCorp's unit file and an earlier Vault, in a container of a cloud session. AGS and EGS had users of their own there, and ES ran as root. Step 9 ran in both ways. In step 4 the SSH connection was cut at each question, and the script and Vault were killed at once, as in a loss of power.
- **By hand, 2026-12-25:** the commands under "If others could write to Vault's files", with step 8 and step 6 after them, on the same kind of system. An account without rights had both files open and other names for them, and what it wrote there afterwards did not reach Vault. In eight more runs it tried to open the new files while they were made, and got none of them. Without the `chmod 700` it got one in each of eight runs.
- **By hand, 2026-12-25:** steps 7, 9, 12 and 13 with ARS, EGS, AGS and ES running, on the same kind of system, with an artifact published and prepared after each. Vault was sealed while the services ran, and everything was stopped and started with a sealed Vault, as at a restart of the host. Step 13 ran after step 12, after a new Vault with services that could not start any more, and after going back to the earlier Vault. Once the SSH connection was cut while it ran. ES had no Nomad there, so no run was submitted.
- **By hand, 2026-12-28:** step 13 as the move into a Vault that was sealed, and with a Vault that was killed while it ran, each with the way out that the table names for `rolled_back_unhealthy`; and after step 9 without step 12, where it refused the replaced keys, also when files in the backup folder were damaged or deleted. On the same kind of system, with an artifact published and prepared after each way out. The second command of step 7 ran at ten moments, up to 15 seconds after the services had begun to fail.
- **Not run:** on a host of its own. Step 11 is step 4 over a Vault that this script made, and step 13 after it, and both ran. Step 14 ran only in the tests: not by hand, not over SSH and not on a real systemd.

## History

- **2026-12-24:** first version, with the script. Later that day: step 12, for the next signing key.
- **2026-12-25:** AGS and EGS sign through this Vault. New: step 13, which moves them to its keys, also after a new Vault, and the start of the services in step 7.
- **2026-12-28:** step 13 refuses a key that an earlier rotation replaced. Step 7 starts the services also when systemd has counted too many failed starts.
- **2026-12-31:** New: step 14, for an add-on and its secrets.
- **2027-01-01:** an add-on in every step: a stolen login key (step 10), a stolen unseal key (step 11), and opening Vault without the add-on's user. `put-secret` and `delete-secret` also revoke every token that Vault has stored, before they do anything and at their end. `put-secret` refuses a Vault that has another login for the service, or that writes to another audit log. A new login certificate ends the logins from before at once. New lines in the table of failures.
