# Governed Execution ES Secret Store Setup

## What is it?

This runbook gives a host the Vault that keeps the secrets of AGS, EGS and ES: the keys that AGS and EGS sign with, and the values that ES reads. It also covers opening that Vault after a restart of the host, checking it, repairing it, and going back to the Vault that ran before.

The script is `scripts/vault_setup.sh`. Its contract is section 7 of [.docs/system_overview/secret_store.md](../../.docs/system_overview/secret_store.md).

Vault encrypts what it stores. The **unseal key** opens it. There is one, `init` shows it once, and it belongs in your password manager and nowhere else. Vault forgets it at every restart, so after a restart of the host someone has to type it in again.

**Run steps 4, 5, 7 and 8 yourself, in your own terminal window.** Do not have an agent run them, and do not run them inside an agent's session: the unseal key is on the screen or typed in, and whoever reads it can open the Vault. An agent can do the other steps.

## What do I need?

- **No service uses this Vault yet.** AGS and EGS still sign with the keys in their configuration files. Until the version that changes this is installed, this runbook changes nothing for them.
- **The Vault that runs on the host now will be stopped.** Its data and its configuration stay where they are, and step 9 brings it back. It comes back sealed, so make sure that you still have its own unseal key.
- **Runs that read secrets from that Vault fail from then on.** Find out in step 3 whether the host has such runs. An older ES can bring them back later: read "Rolling ES back" below before you roll an ES upgrade back.
- A Linux host with systemd, HashiCorp's package `vault` (`scripts/70_linux_setup.sh` installs it; tried with version 2.2.2), OpenSSL 3, and Python 3.10 or later at `/usr/bin/python3`.
- An SSH login to the host that may use `sudo`, and an Execution-Substrate checkout of the merged commit on your machine.
- Your password manager, open.
- 10 minutes.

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

Expect one line like ` --account ags=ags --account egs=egs --account es=es`. Each service gets a private key for Vault that only root and its own user can read, so the names have to be right. A service that is not installed yet shows as `root`: write the name of the user it will run as in `ACCOUNTS` instead.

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

You can stop with Ctrl-C at any time before you have pasted the key. The script then removes the new Vault and starts the one from before, which is sealed, as after every start.

If something fails after you have pasted the key, the new Vault stays. Fix what the last line names, then run step 8, not step 4.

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

Expect only lines that start with `[ok]`, and the `Result:` line above. It logs in to Vault as each service, as that service's user, and tries what the service may do and what it may not.

### 7. After every restart of the host

```bash
ssh -t "$BOX_SSH" "sudo '$TOOL_DIR/vault_setup.sh' unseal"
```

Expect `Vault is open. …`. Then run step 6.

### 8. Repair, or renew the certificates

Run this when `check` says so. The certificates last 10 years, and `check` fails from 90 days before the end of one.

```bash
ssh -t "$BOX_SSH" "sudo '$TOOL_DIR/vault_setup.sh' configure$ACCOUNTS"
```

It asks for the unseal key, puts right what is not as it should be, says what it changed, and checks everything. It keeps the signing keys, and certificates that are still good. If it says `restart <service> if it runs`, restart that service.

### 9. Go back to the Vault from before

Only as long as no service uses the new Vault. The new Vault's data stays on the host:

```bash
ssh "$BOX_SSH" "sudo rm /etc/systemd/system/vault.service.d/50-execution-substrate.conf && sudo systemctl daemon-reload && sudo systemctl restart vault && systemctl is-active vault"
```

Expect `active`. The Vault from before is sealed and takes its own unseal key. To use the new Vault again, run step 8: `configure` puts the file back.

### 10. If somebody else may have read a login key

Whoever has a service's private key in `/etc/execution-substrate/secret-store/` can log in to Vault as that service, from this host. Remove the certificate, then run step 8:

```bash
ssh "$BOX_SSH" "sudo rm /etc/execution-substrate/secret-store/<service>.pem"
```

`configure` makes a new key and a new certificate, and Vault takes only those from then on. It cannot take back what was signed or read with the old one.

## Rolling ES back

The rollback of an ES upgrade (`scripts/remote_alpha_upgrade_es.sh rollback`) can bring back an older ES that gives its runs a login for Vault. That ES starts and answers as ready, and neither the rollback nor a health check says that its runs can no longer read a secret from Vault. So look first, in the folder that you are about to give to `--backup-dir`:

```bash
ssh "$BOX_SSH" "sudo grep -rlI '\"workload_vault_auth\"' '<backup folder>/files'"
```

No output: this does not concern you. If it names a file and your runs read secrets from Vault, there are two ways:

- Roll back all the same, do without those runs, and upgrade ES again soon.
- As long as no service uses the new Vault, bring the Vault from before back too: step 9, then open it with its own unseal key. Once AGS and EGS sign through the new Vault this way is closed, because they could not sign any more.

## What do the failures mean?

The script ends with exit status 0 when everything is as it should be, 1 when something is not, and 2 when the command was mistyped. A line that starts with `[fail]` or `vault setup:` says what is wrong.

| Line | What to do |
| --- | --- |
| `[fail] Vault is open: it is sealed: run unseal` | step 7 |
| `[fail] …: run configure` | step 8 |
| `[fail] <certificate> ends in less than 90 days` | step 8 |
| `[fail] <service> can do in Vault what it should, and no more: …` | step 8. If it stays, someone has changed something in Vault: read the audit log (Notes) |
| `[fail] Vault holds something that this script did not make: …` | find out who made it. The script leaves it alone |
| `[fail] the audit log is written: …` | step 8. If it stays, look at `journalctl -u vault` |
| `Vault has a <kind> <name> of another kind: …` | someone made a part of Vault with the name that this script uses. Find out who needs it before you remove it, then step 8 |
| `Vault makes no root token, because it was started with another configuration. …` | the line says it: `sudo systemctl stop vault.service`, then step 8 |
| `Vault does not accept this unseal key` | you have three tries for each run. Look for the entry with the right date: each `init` makes a new key |
| `Vault does not answer at https://127.0.0.1:8200: …` | `journalctl -u vault` on the host says why |
| `run this from a copy that only root can change. …` | step 2 |
| `this needs a terminal: …` | use `ssh -t`, as in the steps |
| `another run of this script is under way: …` | wait for it. If its window is gone, `sudo fuser -v /run/execution-substrate-vault-setup.lock` names it |
| `<service> can use Vault, as the user <name>: …` | a wrong name in `ACCOUNTS` (step 3), or a folder above the files that this user cannot enter |

One more line comes from another script. `scripts/remote_alpha_host_firewall.sh --probe` still expects that a container can reach Vault, so it prints `FAIL vault` and `FAIL host to Vault source: unknown` once the new Vault runs. That is as it should be: containers cannot reach the new Vault. Every other line of the probe has to say `PASS`.

## Notes

- **A lost unseal key cannot be replaced.** As long as Vault is open, the services go on. After the next restart nobody can open it, and what it holds is lost. The services then need new signing keys from a new `init` (step 4).
- **`init` never deletes a Vault.** The data of each one is in a folder with the time in its name, `/var/lib/execution-substrate-vault/data-<time>`. The configuration that named the last one is kept as `/etc/execution-substrate/vault-server/vault.hcl.before-data-<time>`. Delete old ones by hand once you are sure.
- **There is no root token to keep.** `configure` has Vault make one from the unseal key and revokes it before it ends.
- **The audit log** is in the journal of `vault.service`: `sudo journalctl -u vault -o cat | grep '"type":"response"'`. It names who asked for what and when. Tokens, secrets and signatures appear only as hashes. The journal drops lines when a unit writes more than its limit, by default 10,000 lines in 30 seconds. One signature takes four lines.
- **Do not use the older Vault scripts** `scripts/remote_alpha_reset_disposable_vault.sh` and `scripts/remote_alpha_vault_workload_auth_bootstrap.sh` on this Vault. They are for the one that workloads log in to.

## Test Evidence

- **Automated, in CI on every pull request:** the workflow `go.yml` runs the tests in `scripts/vault_setup_test.go` with a real Vault 2.2.2 and OpenSSL 3, at a terminal that the test controls, and with stand-ins for `systemctl` and `journalctl`. They cover `init` from nothing and over an earlier Vault, stopping it at the unseal key, `unseal` after a restart, wrong keys, `configure` when nothing has changed, 25 kinds of damage that `check` has to name and `configure` has to repair, things in Vault that the script did not make, the renewal of certificates, and the refusals.
- **By hand, 2026-12-24:** steps 3 to 10, without step 3's search for the users, and the look into the backup folder, on a real systemd 255 with HashiCorp's unit file, an earlier Vault, and a user of its own for each service, in a container of a cloud session.
- **Not run:** on a host of its own, and over SSH.

## History

- **2026-12-24:** first version, with the script.
