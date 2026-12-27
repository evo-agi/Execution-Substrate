# Governed Execution ES Revoke An Artifact Or Signer

## What is it?

This runbook stops ES from admitting one artifact, or everything that one AGS signing key signed, and stops a caller from publishing, on a host where EGS and ES run as systemd units (the Remote Alpha box).

ES refuses an artifact when EGS's signed runtime-trust list names it:

- `runtime_trust.artifact_policy.revoked_artifacts` names artifacts by their digest (`sha256:` and 64 lowercase hex characters). ES compares it with the artifact digest of the request and refuses with HTTP 403 and code `artifact_revoked`.
- `runtime_trust.signer_policy.revoked_signers` names AGS signing keys by key ID. ES compares it with the key ID in the artifact's evidence seal and refuses with HTTP 403 and code `signer_revoked`, even when `allowed_signers` also names that key.

Both lists live in EGS's config file, `/etc/execution-substrate/egs.json` on the box ([egs/contract/trustmodel.go](../../egs/contract/trustmodel.go), [es/admission/service.go](../../es/admission/service.go), function `enforceTrustModel`).

**A revocation takes effect once EGS restarts with the new list; ES needs no restart.** EGS reads its config file when it starts ([cmd/egs/main.go](../../cmd/egs/main.go)). ES asks EGS for its signed list at each prepare and submit and decides under that answer, and each submit asks EGS once more right before it hands its run to Nomad, so a request that the restarted EGS answers is refused (functions `currentTrustModel` and `recheckTrustBeforeRegister` in [es/admission/service.go](../../es/admission/service.go)). While EGS is down, ES refuses every request. Step 2 also raises `publication.update_revision` by one: ES refuses a changed list under a value it has already accepted, and then refuses every request until EGS serves a higher one ([.docs/system_overview/contracts.md](../../.docs/system_overview/contracts.md), section 8, "Trust floor"). ES keeps the highest value it has seen in its installation database, so an ES restarted meanwhile does not start until then either. The private reliable-submit path, which no production caller uses yet, never applies a new list while running: when EGS's list changes, it stops admitting and stays stopped until ES restarts and that path is commissioned or advanced again ([.docs/execution_lifecycle/reliable_submit_operational_handoff.md](../../.docs/execution_lifecycle/reliable_submit_operational_handoff.md), sections "Admission content, digest, token and view" and "Freshness").

**From two minutes after EGS is active again with the new list, ES sends Nomad no new run of the revoked artifact or signer, but a Nomad that was slow or did not answer can still record a run ES sent it before.** A submit that the old EGS answered just before its restart can still be handing its run to Nomad: ES waits for that answer and then for Nomad at most `dependencies.execution_governance.timeout_seconds` plus `nomad.timeout_seconds`, which ES refuses to set above 60 seconds together, and Nomad can still record a run after ES has stopped waiting, for as long as Nomad was slow or did not answer: Nomad sets no limit of its own (in a test, a Nomad stopped while ES sent it a run recorded that run 2 minutes 10 seconds after ES had answered 503). So step 5 starts two minutes after step 3, and runs again if Nomad was slow, restarted or did not answer at any time since step 2.

A revocation does not stop runs that ES already admitted. Step 5 cancels those. A revocation does not hide what such a run left either: ES still answers its status, logs and retained result to the caller that submitted it, as the record of what ran.

A revocation names one artifact digest, not the payload bytes, and ES has no revocation by payload digest. AGS derives the artifact digest from the payload digest, the artifact type, the intent digest and the publisher ([.docs/system_overview/contracts.md](../../.docs/system_overview/contracts.md), section 3), so the same bytes published again under another intent digest or artifact type, by the same publisher or another one, are a new artifact that this revocation does not name, and ES admits it wherever it accepts that type (as a mount, any type). Step 8 stops a publisher from doing that. No route or tool lists what a publisher has published, so step 2 can revoke only the copies whose artifact digests you know: those in the publisher's publish responses, and those that step 5's listing prints for runs already sent to Nomad, with each run's submitter. If a copy you cannot find must not run, revoking the AGS signer is today's only complete stop: it stops every artifact at once.

Revoking a signer revokes every artifact that key signed. ES checks every evidence seal against the one AGS key in its own `verification.provenance` before it reads these lists, so revoking that key stops every admission until AGS signs with a new key that both EGS's `allowed_signers` and ES's `verification.provenance` name. Use it as an emergency stop, not to remove one artifact.

## What do I need?

- SSH access to the box with `sudo` (the usual path from the Mac).
- For an artifact: its artifact digest, as printed by the publish step (`artifact_digest` in the publish response; see step 3 of [.runbooks/execution/Governed Execution ES Submit Static Script Workload.md](../execution/Governed%20Execution%20ES%20Submit%20Static%20Script%20Workload.md)). The evidence digest and the payload digest are different values and do not work here.
- For a signer: the key ID. For the key AGS signs with now, step 1 prints it.
- To stop a publisher in step 8: its SPIFFE path, such as `user/alice`.
- To find and stop the runs in step 5: the `nomad` command on the box, and the `docker` command there. Step 5 runs them as root, through `sudo`.
- For step 7 only (for the move to claims schema v2, or a rollback from it): on the Mac, Go and a clean checkout of the Execution-Substrate commit with claims schema v2: for the move, the commit you will deploy; for a rollback, the commit ES runs before the rollback.
- To confirm the refusal: the operator client certificate and the ES URL, exported as in steps 2 and 3 of [.runbooks/system/Governed Execution ES System Bring-Up.md](Governed%20Execution%20ES%20System%20Bring-Up.md), and a prepare request file for the revoked artifact (`PREPARE_JSON`, as in step 4 of the static-script runbook).

Each command below prints only the revocation lists, the allowed signers, a key ID, the problems it finds in those lists, a run's status, run ID and artifact digest, or AGS's publish allowlist. None prints a Nomad token or the value of any other field of the config files. Do not change `egs.json` in an editor: whoever writes it chooses the lists and the key that EGS signs with, and the commands below change one entry and nothing else.

## How to use it?

Unless a step says "From the Mac", run its commands in a shell on the box: from the Mac, open one with `ssh <box>` and paste each block into it, so that `sudo` can ask for a password if it needs one.

### 1. Look at the current lists

```bash
sudo python3 -I - /etc/execution-substrate/egs.json /etc/execution-substrate/ags.json <<'PY'
import json, sys
egs = json.load(open(sys.argv[1], encoding="utf-8")).get("runtime_trust") or {}
print("allowed_signers:  ", (egs.get("signer_policy") or {}).get("allowed_signers") or [])
print("revoked_signers:  ", (egs.get("signer_policy") or {}).get("revoked_signers") or [])
print("revoked_artifacts:", (egs.get("artifact_policy") or {}).get("revoked_artifacts") or [])
print("AGS signs now with key ID:", json.load(open(sys.argv[2], encoding="utf-8"))["signer"]["key_id"])
PY
```

Expect four lines. Keep them: step 2 prints the lists again after the change.

### 2. Add the revocation

Set `ACTION` to `add`, `KIND` to `artifact` or `signer`, and `VALUE` to the artifact digest or the key ID. Step 6 runs the same command with `ACTION=remove` or `ACTION=drop-invalid`.

```bash
ACTION=add
KIND=artifact
VALUE='sha256:<64 lowercase hex characters>'
sudo python3 -I - /etc/execution-substrate/egs.json "$ACTION" "$KIND" "$VALUE" <<'PY'
import json, os, re, sys, tempfile
path, action, kind, value = sys.argv[1:5]
# The white space EGS trims (Go's strings.TrimSpace); Python's strip() with no argument would also trim U+001C to U+001F.
SPACE = "\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
if os.path.islink(path):
    sys.exit(f"{path} is a symbolic link; run this command on the file it points to; nothing changed")
if action not in ("add", "remove", "drop-invalid"):
    sys.exit("ACTION must be add, remove or drop-invalid; nothing changed")
lists = {"artifact": ("artifact_policy", "revoked_artifacts"), "signer": ("signer_policy", "revoked_signers"),
         "allowed": ("signer_policy", "allowed_signers")}
if kind not in lists:
    sys.exit("KIND must be artifact, signer or allowed; nothing changed")
if kind == "allowed" and action != "drop-invalid":
    sys.exit("KIND=allowed takes only ACTION=drop-invalid: this runbook never adds or removes an allowed signer; nothing changed")
policy_key, list_key = lists[kind]
def well_formed(entry):
    if not isinstance(entry, str):
        return False
    if kind == "artifact":
        return re.fullmatch(r"sha256:[0-9a-f]{64}", entry) is not None
    return entry != "" and entry == entry.strip(SPACE)
if action == "add" and kind == "artifact" and not well_formed(value):
    sys.exit("an artifact digest is sha256: followed by 64 lowercase hex characters; nothing changed")
if action == "add" and kind == "signer" and not well_formed(value):
    sys.exit("give the key ID exactly, with no surrounding spaces; nothing changed")
name = value.strip(SPACE)
if action == "remove" and not name:
    sys.exit("VALUE is empty; to drop empty or non-string entries, use ACTION=drop-invalid; nothing changed")
with open(path, encoding="utf-8") as fh:
    doc = json.load(fh)
if not isinstance(doc, dict):
    sys.exit("the file is not a JSON object; repair it with the tool that wrote it; nothing changed")
trust = doc.get("runtime_trust")
trust = {} if trust is None else trust
if not isinstance(trust, dict):
    sys.exit("runtime_trust is not an object; repair the file with the tool that wrote it; nothing changed")
for part in ("signer_policy", "artifact_policy"):
    if trust.get(part) is not None and not isinstance(trust.get(part), dict):
        sys.exit(f"runtime_trust.{part} is not an object; repair the file with the tool that wrote it; nothing changed")
policy = trust.get(policy_key)
policy = {} if policy is None else policy
entries = policy.get(list_key)
entries = [] if entries is None else entries
if not isinstance(entries, list):
    sys.exit(f"runtime_trust.{policy_key}.{list_key} is not a list; repair the file with the tool that wrote it; nothing changed")
def key(entry):
    return entry.strip(SPACE) if isinstance(entry, str) else None
def keep_one(entries, name):
    # Of the copies of one value, keep the first well-formed one, else the first one.
    copies = [entry for entry in entries if key(entry) == name]
    keep = next((entry for entry in copies if well_formed(entry)), copies[0])
    out, kept = [], False
    for entry in entries:
        if key(entry) == name:
            if kept or entry != keep:
                continue
            kept = True
        out.append(entry)
    rest = list(copies)
    rest.remove(keep)
    return keep, rest, out
copies = [entry for entry in entries if key(entry) == name]
message = None
if action == "add":
    if copies == [value]:
        print(f"already revoked as {value!r}; the file is unchanged")
    elif copies:
        first = entries.index(copies[0])
        entries = [entry for index, entry in enumerate(entries) if index == first or key(entry) != value]
        entries[first] = value
        spelling = "the spelling ES matches" if kind == "artifact" else "its exact spelling"
        message = "replaced " + ", ".join(repr(entry) for entry in copies) + f" with {value!r}, {spelling}"
    else:
        entries.append(value)
        message = "added"
elif action == "remove":
    if not copies:
        print("not in the list; the file is unchanged")
    elif len(copies) == 1:
        entries = [entry for entry in entries if key(entry) != name]
        message = "removed"
    else:
        keep, rest, entries = keep_one(entries, name)
        # EGS and ES trim a key ID, so whichever copy of a signer is kept still revokes it.
        if kind == "signer" or well_formed(keep):
            message = f"listed {len(copies)} times; kept one copy, {keep!r}, so it stays revoked; run remove again to lift it"
        else:
            message = f"listed {len(copies)} times; kept one copy, {keep!r}, which is not a spelling ES matches; run remove again to drop it"
else:
    dropped = [entry for entry in entries if not isinstance(entry, str) or not entry.strip(SPACE)]
    entries = [entry for entry in entries if isinstance(entry, str) and entry.strip(SPACE)]
    for each in dict.fromkeys(key(entry) for entry in entries):
        if sum(1 for entry in entries if key(entry) == each) > 1:
            keep, rest, entries = keep_one(entries, each)
            dropped.extend(rest)
    if dropped:
        message = "dropped " + ", ".join(repr(entry) for entry in dropped)
    else:
        print("no empty, non-string or duplicate entries; the file is unchanged")
if message:
    # A running ES refuses changed lists under a sequence it has already
    # accepted, so every change raises publication.update_revision by one.
    publication = doc.get("publication")
    revision = publication.get("update_revision") if isinstance(publication, dict) else None
    if type(revision) is not int or not 0 < revision < 2**53 - 1:
        sys.exit("publication.update_revision is not a whole number from 1 to 9007199254740990, so it cannot be raised; repair the file with the tool that wrote it; nothing changed")
    publication["update_revision"] = revision + 1
    policy[list_key] = entries
    trust[policy_key] = policy
    doc["runtime_trust"] = trust
    st = os.stat(path)
    folder = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".egs.json.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(doc, out, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o7777)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    dfd = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    print(message + "; the file keeps its owner and mode")
    print(f"publication.update_revision raised from {revision} to {revision + 1}")
if kind == "allowed":
    print("allowed_signers:  ", policy.get("allowed_signers") or [])
print("revoked_signers:  ", (trust.get("signer_policy") or {}).get("revoked_signers") or [])
print("revoked_artifacts:", (trust.get("artifact_policy") or {}).get("revoked_artifacts") or [])
PY
```

Expect `added; the file keeps its owner and mode`, then `publication.update_revision raised from <n> to <n+1>`, then the two lists with your entry at the end. The file is rewritten with two-space indentation; its content is otherwise the same but for the raised `publication.update_revision`. A run that leaves the file unchanged leaves that value as it is. Nothing has taken effect yet.

### 3. Restart EGS

```bash
sudo systemctl restart egs.service
sleep 5
systemctl is-active egs.service
sudo journalctl -u egs.service --since "-1 min" --no-pager | tail -n 5
```

Expect `active`, and no `decode config` or `runtime_trust` error in the journal lines. The wait matters: a unit that exits on a bad config can still show `active` for a moment.

ES needs no restart: its next prepare or submit asks EGS for the new list. Requests that reach ES while EGS restarts fail with HTTP 503 and the code `trust_model_unavailable`, and can be sent again once EGS is up. Runs already in Nomad keep running.

Note the time this block finished: step 5 starts two minutes later, once ES sends Nomad no run that the old EGS answered ("What is it?"). Step 4 needs no wait.

### 4. Confirm the refusal

From the Mac, with the variables from "What do I need?" exported:

```bash
export PREPARE_JSON="/abs/path/execution.json"   # a prepare request for the revoked artifact
scripts/30_prepare.sh
```

Expect the prepare to fail with HTTP 403 and the code `artifact_revoked` (or `signer_revoked` for a revoked key). A prepare that still succeeds means EGS did not restart after step 2, the host runs an ES older than the rule in "What is it?", or the value in the list is not the artifact digest or the key ID of that artifact's seal (failure table). A prepare that fails with HTTP 503 and `trust_model_unavailable` means ES refuses what EGS serves now (failure table).

### 5. Cancel runs that must not finish

Start this step two minutes after step 3, not earlier: until then a submit that the old EGS answered can still hand Nomad a run of the revoked artifact ("What is it?"). If Nomad was slow, restarted or did not answer at any time since step 2, run this step again two minutes after Nomad answers normally again: until then it can still record a run that ES sent it before. For a revoked signer, or an artifact whose runs must not finish, run it once more an hour later as well: a Nomad that answers reads while it commits slowly does not look slow.

A revocation does not stop runs ES already admitted. ES has no route that lists runs, but each job it submits to Nomad records the run ID, the artifact digest and, for a run with mounts, the artifact digests of its mounts (task meta `run_id`, `artifact_digest` and `mount_artifact_digests`, the last one sorted and separated by commas) and the caller that submitted it, its run submitter (job meta `execution_substrate.run_submitter`; [es/admission/submit.go](../../es/admission/submit.go), functions `buildNomadJobSpec` and `nomadTaskMeta`). ES answers a run's status, logs, result and cancel only to its run submitter, so a run that another caller submitted cannot be cancelled from the Mac: it is stopped on the box, below. The jobs are named `exec-<run_id>` and live in the Nomad namespace `es-submit-v1`, and the box's Nomad gives a request without a token no access to them. The read-only observer token can list and read them, and cannot stop them. On the box that token belongs to root (the ES upgrade sets it up that way: `OBSERVER_USER` in [scripts/internal/remote_alpha_upgrade_es.py](../../scripts/internal/remote_alpha_upgrade_es.py)), so the block runs as root. On the box, run:

```bash
sudo bash -s <<'SH'
export NOMAD_ADDR=https://127.0.0.1:4646 NOMAD_CACERT=/etc/nomad.d/tls/ca.pem
IFS= read -r NOMAD_TOKEN < /etc/execution-substrate/nomad-acl/observer-token
[ -n "$NOMAD_TOKEN" ] || { echo "no observer token" >&2; exit 1; }
export NOMAD_TOKEN NOMAD_NAMESPACE=es-submit-v1
listing=$(nomad job status) || { echo "Nomad did not list the jobs" >&2; exit 1; }
count=0 rc=0
for job in $(printf '%s\n' "$listing" | grep -oE '^exec-run-[0-9a-f]{16}'); do
  count=$((count + 1))
  line=$(nomad job inspect -t '{{.Status}}{{range .TaskGroups}}{{range .Tasks}} {{index .Meta "run_id"}} {{index .Meta "artifact_digest"}}{{with index .Meta "mount_artifact_digests"}} {{.}}{{end}}{{end}}{{end}} {{with index .Meta "execution_substrate.run_submitter"}}{{.}}{{else}}no-submitter{{end}}' "$job") &&
    allocations=$(nomad job allocs -t '{{range .}} {{.ClientStatus}}{{end}}' "$job") || { echo "could not read $job" >&2; rc=1; continue; }
  echo "$line allocations:${allocations:- none}"
done
echo "ES jobs in Nomad: $count"
exit "$rc"
SH
```

Expect one line for each ES job Nomad still holds: its status (`pending`, `running` or `dead`), its run ID, its artifact digest, for a run with mounts its mount artifact digests separated by commas, its run submitter (`no-submitter` for a job an ES build from before run submitters submitted, during a rollback to one included), and `allocations:` with the client status of each of the job's allocations (`none` while Nomad has placed none), and then `ES jobs in Nomad:` with their number. If Nomad refuses the token or cannot be reached, the block prints Nomad's error and `Nomad did not list the jobs` and exits 1; that does not mean there is nothing to cancel, so fix the error and run it again. If it prints `could not read` for a job, it exits 1 too: run it again. The token stays in the environment of the root shell that runs the block: it is never on a command line, and it is gone when that shell ends. The block prints nothing else from the job; Nomad may also print a hint about its web UI. Cancel every `pending` or `running` run whose artifact digest or one of whose mount artifact digests is the revoked one. A `pending` run can still start until an hour after ES admitted it ([.docs/execution_lifecycle/contracts.md](../../.docs/execution_lifecycle/contracts.md), section 12A). A run that an ES older than this rule submitted lists no mount artifact digests even when it has mounts: while such runs may still be `pending` or `running`, take their mounts from the callers' records, or also cancel every `pending` or `running` run that lists none. Nomad does not record the signer: for a revoked signer, take the runs from the callers' records, or cancel every `pending` or `running` run.

The job's status is what Nomad has been asked to do; an allocation's client status is what the Nomad client that runs it reports. A job shows `dead` as soon as Nomad accepts a stop, while its workload can still run: Nomad gives it five seconds after the stop signal, or 30 seconds for a run on the `agent/v1` profile, and longer if the client cannot act on the stop. A run's workload has ended only once each status after `allocations:` on its line is `complete` or `failed` and the last block of this step shows no container of it. A `dead` job whose line shows `allocations: none` was stopped before Nomad placed it, or Nomad has already removed what it knew about it: list once more a few seconds later to see that it stays so. `lost` or `unknown` means Nomad has lost touch with the client that runs it: do not count that run as stopped until a later listing shows `complete` or `failed` for it, or the end of this step has shown that nothing of it runs.

A run whose submitter is the operator's own identity, `spiffe://execution.internal/operator/local`, can be cancelled through ES, from the Mac. Stop every other run on the box, as shown after the Mac command.

From the Mac, with the variables from "What do I need?" exported, cancel each run the operator submitted:

```bash
RUN_ID='<run id>' DO_CANCEL=1 WAIT_FOR_TERMINAL=0 scripts/50_lifecycle.sh
```

Expect the output to end with ES's answer to the cancel, which holds `"status": "cancel_requested"`: ES answered 200 and has asked Nomad to stop the job. The script reads the run's status and logs before it cancels, so if it stops with an error before that answer, no cancel was sent: run it again. A run that is already terminal needs no cancel; if it did not exit 0, the script says so and exits 1 without cancelling. If the script stops with `execution_not_found` for a run the block above listed, the operator did not submit it, or Nomad no longer knows how it ended: stop it on the box instead.

On the box, stop a run that another caller submitted, one run ID at a time (replace `<run id>`):

```bash
sudo bash -s -- '<run id>' <<'SH'
run_id=$1
[[ $run_id =~ ^run-[0-9a-f]{16}$ ]] || { echo "not a run ID: $run_id" >&2; exit 1; }
export NOMAD_ADDR=https://127.0.0.1:4646 NOMAD_CACERT=/etc/nomad.d/tls/ca.pem
IFS= read -r NOMAD_TOKEN < /etc/execution-substrate/nomad-acl/es-token
[ -n "$NOMAD_TOKEN" ] || { echo "no ES token" >&2; exit 1; }
export NOMAD_TOKEN NOMAD_NAMESPACE=es-submit-v1
nomad job stop -detach -yes "exec-$run_id" || { echo "Nomad did not stop exec-$run_id" >&2; exit 1; }
SH
```

It uses ES's own Nomad token, which may write ES's jobs and nothing else, and stops the job the way an ES cancel does (Nomad keeps the stopped job; nothing is purged). Expect one line, the ID of the evaluation Nomad made for the stop (a UUID such as `4e013278-eb8b-2dbf-f039-dc0a3301922d`), and exit 0: Nomad has accepted the stop. If it prints `not a run ID`, check the value; if it prints Nomad's error and `Nomad did not stop`, nothing was stopped: fix the error and run it again. Then run the listing block again until the run's line shows `dead` and each status after `allocations:` is `complete` or `failed`; `dead` alone shows only that Nomad accepted the stop. Then go on with the last block of this step.

A cancel or a stop is a request to stop, not proof that the workload has stopped. For a run cancelled from the Mac, run the same command with `DO_CANCEL=0 WAIT_FOR_TERMINAL=1` to wait until the status is terminal. After a cancel, it usually ends with `reached terminal state without an exit_code` or `reached terminal state with exit_code=` and a code that is not 0, and exits 1; a workload that finished with exit code 0 before the stop took effect ends with `lifecycle: execution completed successfully` and exits 0. Either way, what matters is that the status is terminal. It gives up after `TIMEOUT_SECONDS` (120 by default). A run with a `lost` or `unknown` allocation, or whose container Nomad lost sight of and which has recorded no end, stays `running` in ES, so the script gives up on it; once Nomad has removed the run, the script stops with `execution_not_found`. In both cases go on below. An ES from before this rule called such runs terminal: if the box runs one, check the run's line in the listing block as after a stop on the box, and go on below.

If the line of a stopped run still shows `lost` or `unknown`, look at the Nomad client first. On the box, `systemctl is-active nomad.service` must print `active`; if it does not, start Nomad with `sudo systemctl start nomad.service`. A client that is back reports how the workload ended: run the listing block again after a minute. If the line does not change, that client no longer knows the allocation, and will not start it. Then only a container that is still there can run the workload, and the next block shows it.

Once no line of a stopped run changes any more, ask Docker which containers still run, also when every line shows `complete` or `failed`, and when there was no run to cancel. Nomad reports `complete` or `failed` too when it lost its connection to Docker, for example because the Docker daemon died, and the container can run on. Nomad also removes a stopped run whose client was away, and then the listing no longer shows it. On the box:

```bash
sudo bash -s <<'SH'
containers=$(docker ps --no-trunc --format '{{.ID}} {{.Mounts}}') || { echo "Docker did not answer" >&2; exit 1; }
count=0
while read -r container mounts; do
  [[ $mounts =~ /(run-[0-9a-f]{16})/run(,|$) ]] || continue
  count=$((count + 1))
  echo "container ${container:0:12} of ${BASH_REMATCH[1]}"
done <<< "$containers"
echo "containers of ES runs: $count"
SH
```

Expect one line for each container of an ES run that runs on the box, with its container ID and its run ID, and then `containers of ES runs:` with their number. The block finds a run by the folder ES made for it, so it needs no answer from Nomad. A run without a line does not run on the box. If a run that must not finish has a line, its workload still runs: stop it with `sudo docker stop <container ID>`, and run the block again. Do the same for a container whose run ID the listing block does not show: Nomad no longer knows that run, so nothing else will stop it, and ES answers `execution_not_found` for it. If the block prints Docker's error and `Docker did not answer`, it exits 1. A container can run on while the Docker daemon is down: if `systemctl is-active docker.service` does not print `active`, start Docker with `sudo systemctl start docker.service`, and run the block again.

### 6. To undo a revocation

Run step 2 with `ACTION=remove` and the value to lift. Removal matches an entry the way EGS compares entries, ignoring white space around it, and accepts any spelling, so it also removes an entry that EGS refuses, such as a digest without its label. If the value is listed more than once, which EGS refuses, removal keeps one copy and says which, preferring the exact spelling: for a digest, `sha256:` and 64 lower-case hex characters; for a key ID, no white space around it. A key ID stays revoked whichever copy is kept, because EGS and ES trim white space around it. A digest stays revoked only when the copy kept is the exact spelling, and the message says whether it is. A second removal lifts it. Check the lists with step 1, and restart as in step 3. Lift a revocation only when you know why it was made.

`ACTION=drop-invalid`, with `VALUE=''`, repairs one list without lifting or granting anything. It drops the entries that are not text or are empty once white space is trimmed, which name nothing, and the extra copies of a value listed more than once, keeping the exact spelling when there is one. It prints each entry it drops. `KIND` names the list: `artifact` or `signer` for the two revocation lists, or `allowed` for `allowed_signers`, which EGS also refuses to start with when it holds such entries. `KIND=allowed` takes no other action: this runbook never adds or removes an allowed signer.

### 7. Carry revocations over to claims schema v2

For the move, run this step on a host whose ES and AGS still use claims schema v1, before you upgrade ES to a commit with claims schema v2 and before anything is published under schema v2, and run it again after the ES upgrade, before you upgrade AGS (the end of this step says when). For a rollback from schema v2, run it with `-rollback` before and after you roll back ES (the last paragraph of this step).

Claims schema v2 puts the publisher into the artifact digest ([.docs/system_overview/contracts.md](../../.docs/system_overview/contracts.md), section 3). ES then refuses every schema v1 record, so each artifact has to be published again, and it gets a new artifact digest. A revocation names an artifact digest, so a revoked artifact that its publisher publishes again would not be revoked under its new digest. The command `scripts/internal/revocationcarryover` finds, for each revoked digest, the record ARS holds for it, checks the record (the AGS seal, with the key that signed it, and that the digest is the schema v1 digest of the record's payload digest, artifact type and intent digest), and prints the schema v2 digest that the same publisher gets for the same artifact. It reads ARS's index and every AGS signing key backup a key rotation left in `/var/backups/execution-substrate-signing-keys`, because a rotation moves the index into its backup. It reads only `runtime_trust` from `egs.json`, and only `verification.provenance` and `dependencies.execution_governance` from `es.json`, prints no other field, and changes no file.

A digest added to `egs.json` is in effect once EGS restarts (step 3) for an ES that asks EGS at each request, and only once ES restarts after EGS for an older ES, which read the list only when it started. The command cannot tell which ES the host runs, so it asks `systemctl` whether `egs.service` and `es.service` are active and ES started after EGS, and asks the running EGS for the list it serves, with ES's client certificate, on the route ES reads (`GET /v2/trust-model`, with a fresh nonce). An EGS too old to serve that route answers 404; the command then exits 2 and says to upgrade EGS first. Once EGS has answered, it asks `systemctl` again: if EGS or ES restarted or changed state in between, the list it read may not be the one ES holds. It exits 0 only when every revoked digest in `egs.json` is carried over and in effect.

The command reads `/etc/execution-substrate/es.json` and asks the EGS that this file names. It does not check that the running ES read this file, or that this EGS is the one `egs.service` runs; only root can make them differ. So rely on `in effect` only when `systemctl cat es.service` shows ES started with `-config /etc/execution-substrate/es.json` and nobody has changed that file since ES started.

The carry-over covers the publisher whose record ARS holds. Under schema v2, another publisher's copy of the same payload, artifact type and intent is a different artifact with its own digest, and this revocation does not name it. If such a copy must not run either, revoke its digest with step 2 once it is published.

From the Mac, in the clean checkout of the commit with claims schema v2 (for the move, the commit you will deploy; for a rollback, the commit ES runs before the rollback), build the command for the box and copy it to the box (replace `<box>` with the box's SSH name). The block builds it in a fresh private folder, prints its SHA-256, makes a staging folder in your home folder on the box, and copies it there:

```bash
BUILD_DIR="$(mktemp -d)"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=readonly go build -trimpath -o "$BUILD_DIR/revocationcarryover" ./scripts/internal/revocationcarryover &&
  shasum -a 256 "$BUILD_DIR/revocationcarryover" &&
  ssh <box> 'mkdir -m 0700 ~/carryover-staging' &&
  scp "$BUILD_DIR/revocationcarryover" <box>:carryover-staging/
rm -r "$BUILD_DIR"
```

`mkdir -m 0700` without `-p` makes the staging folder private, and fails when anything of that name already exists; nothing is copied then. A helper that root runs is never staged at a fixed name in a folder other accounts can write to ([.docs/system_overview/remote_supported_host_alpha.md](../../.docs/system_overview/remote_supported_host_alpha.md), red-team re-check 14 of PR #50, O14-1). If an earlier run of this step left the folder, remove it with `ssh <box> 'rm -r ~/carryover-staging'` and run the block again.

On the box, set `EXPECTED_SHA256` to the 64 hex characters that `shasum` printed on the Mac:

```bash
EXPECTED_SHA256='<the SHA-256 that shasum printed on the Mac>'
```

Then run the command with the block below. It runs as root. It installs the staged file, owned by root, in a fresh folder that only root can open (`mktemp -d`), checks that the installed copy has the SHA-256 in `EXPECTED_SHA256`, runs that copy only if it does, removes the folder, and exits with the command's exit status. It never runs the staged file itself, which your account can change. Arguments after `"$EXPECTED_SHA256"` go to the command, such as `-allow-lapse <digest>` below. Each time this step says to run the command again, run this block again.

```bash
sudo bash -s -- "$HOME/carryover-staging/revocationcarryover" "$EXPECTED_SHA256" <<'SH'
staged=$1
expected=$2
shift 2
run_dir=$(mktemp -d) || { echo "not run: mktemp failed" >&2; exit 3; }
if ! install -o root -g root -m 0755 "$staged" "$run_dir/revocationcarryover"; then
  rm -r "$run_dir"
  echo "not run: the staged file could not be installed" >&2
  exit 3
fi
if ! printf '%s  %s\n' "$expected" "$run_dir/revocationcarryover" | sha256sum --strict -c -; then
  rm -r "$run_dir"
  echo "not run: the installed copy's SHA-256 is not EXPECTED_SHA256" >&2
  exit 3
fi
"$run_dir/revocationcarryover" "$@"
status=$?
rm -r "$run_dir"
exit "$status"
SH
echo "exit status: $?"
```

After the SHA-256 check's line, which ends in `: OK`, the command prints one line for each registry it read (`registry current:` and one for each backup, or `signing key backups: none`), one line for each revoked digest, a count line, and a verdict:

- `to add: <digest> (carries over <old digest>, publisher <SPIFFE ID>, registry <name>)`: add `<digest>` with step 2 (`ACTION=add`, `KIND=artifact`, `VALUE=<digest>`). Add every such digest, restart EGS as in step 3 and then ES with `sudo systemctl restart es.service`, and run the command again.
- `carried over: <old digest> -> <digest> ...`: that digest is already revoked.
- `already claims schema v2: <digest>`: the record is already in schema v2; nothing to carry over.
- `not found: <digest> ...`: no registry it read holds a record for that digest, so no schema v2 digest can be derived for it, and after the upgrade the entry matches nothing. If a key rotation backup that the command does not refuse (below) is kept elsewhere, put it back under `/var/backups/execution-substrate-signing-keys` (or pass its parent folder with `-signing-key-backups`) and run again. If no record exists anywhere, or only in a backup the command refuses, the revocation lapses at the upgrade: to accept that, run the block again with `-allow-lapse <digest>` after `"$EXPECTED_SHA256"` for each such digest; the line then reads `lapse allowed:`. To keep the artifact revoked after such a lapse, revoke its new digest with step 2 as soon as its publisher publishes it again (the publish response gives the digest; ES admits the artifact until then), or stop the publisher first with step 8. Revoking the AGS signer stops it too, and every other artifact with it.
- `refused: <digest> in registry <name>: <reason>`: the record fails a check (for example `content digest mismatch` or `signature verification failed`: the record was changed after AGS sealed it, or the registry holds a record sealed by another key). Do not carry it over by hand: find out why the registry holds that record before you go on. The form `refused: -allow-lapse <digest>: not a revoked artifact digest that no registry holds` means that a digest you named with `-allow-lapse` is not on a `not found` line, so it has no revocation that would lapse: for example, it is not in `revoked_artifacts`, a registry holds its record, or it is the schema v2 digest of a revocation already carried over. Name with `-allow-lapse` only the digests of `not found` lines, and run the block again.
- `not served: <digest> is in egs.json, but the list EGS serves does not hold it`: the digest was added after EGS last started. Restart EGS (step 3) and then ES (`sudo systemctl restart es.service`), and run the block again.
- `not in effect: es.service started before egs.service, so ES may hold an older list than EGS serves`: restart ES with `sudo systemctl restart es.service`, and run the block again. `not in effect: <unit> is <state>, not active`: start it with `sudo systemctl start <unit>`, EGS before ES; if it does not stay active, see "What do the failures mean?". `not in effect: <unit> restarted or changed state while this command ran, so the list EGS served may not be the one ES holds`: run the block again; if a unit keeps restarting, see "What do the failures mean?".

If the `es.json` of a key rotation's backup trusts a key anyone can sign with, the command prints none of these lines: it prints `revocationcarryover: signing key backup <folder>: its es.json trusts a key anyone can sign with, so no record in it can be checked; move that folder out of <backups folder> and run this again` on standard error and exits 2. A host's first key rotation leaves such a backup when the host trusted the AGS key the repository's example configurations published (`internal/knownkeys`; ES refuses to start with such a key): anyone could have sealed that backup's records, so the publisher a record names cannot be checked, and neither can the claims schema v2 digest that the command would derive from it. Move that folder out of `/var/backups/execution-substrate-signing-keys`, or delete it whole ([.docs/system_overview/remote_supported_host_alpha.md](../../.docs/system_overview/remote_supported_host_alpha.md), section "Remote Signing Key Rotation"), and run the block again; a revoked digest whose record only that backup held is then `not found`.

Expect the command's last line to be `every revoked artifact digest is carried over to claims schema v2 and in effect`, and the block's last line to be `exit status: 0`. Only then upgrade ES. Then run the root block again, and upgrade AGS only once it exits 0 again: that run shows that the upgraded ES started after EGS, and it catches a revocation added since the first run. From that run until AGS is upgraded, add no revocation (section "Claims Schema v2 Move" of [.docs/system_overview/remote_supported_host_alpha.md](../../.docs/system_overview/remote_supported_host_alpha.md), step 2). The exit status is 1 while a digest is still to add or a line is `not found`, `refused`, `not served` or `not in effect`, 2 when a config, the index, a backup, a unit's state or EGS's answer cannot be read, or a backup trusts a key anyone can sign with, and 3 when the block did not run the command: the staged file could not be installed, or the installed copy's SHA-256 is not `EXPECTED_SHA256` (copy it again from the Mac, and check the value you set). The reason is on standard error. Once AGS is upgraded, remove the staging folder: `rm -r ~/carryover-staging`.

After the upgrade, the schema v1 entries in `revoked_artifacts` match no artifact. Leave them: they record what was revoked, and they apply again if ES and AGS are rolled back to schema v1. A rollback drops every revocation added after the move, because those entries name schema v2 digests. So before you roll back ES, run this step with `-rollback` after `"$EXPECTED_SHA256"`, with the command built from the commit ES runs before the rollback, until it exits 0, in the order section "Claims Schema v2 Move" of [.docs/system_overview/remote_supported_host_alpha.md](../../.docs/system_overview/remote_supported_host_alpha.md) gives. The command then carries back: `to add: <schema v1 digest> (carries back <schema v2 digest>, publisher <SPIFFE ID>, registry <name>)` names the schema v1 digest of an artifact revoked under schema v2, derived by the rule ES on schema v1 applies; add it as above. `carried back: <schema v2 digest> -> <schema v1 digest> ...` means that digest is already revoked, and `already claims schema v1: <digest>` that the record is in schema v1, so its revocation applies again as it is. The last line reads `every revoked artifact digest is carried back to claims schema v1 and in effect`. A `not found` digest may be a schema v1 digest that lapsed at the move: name it with `-allow-lapse` if you accept that, as above. Keep the staging folder and `EXPECTED_SHA256` until the run after the ES rollback exits 0: the schema v1 commit has no `revocationcarryover`, so that run uses the copy built before the rollback. Then remove the staging folder: `rm -r ~/carryover-staging`. Do not derive a schema v1 digest by hand: the rule hashes the JSON that Go's `encoding/json` writes, which escapes `&`, `<`, `>`, U+2028 and U+2029, so a JSON text written by hand gives another digest for such an artifact type.

### 8. Stop a publisher

A revoked artifact's publisher can publish the same bytes again as a new artifact ("What is it?"). To stop it, take away its right to publish. AGS lets a caller publish when an entry of `authorization.allowed_spiffe_path_prefixes` in `/etc/execution-substrate/ags.json` is the caller's SPIFFE path, or a prefix of that path that ends where a `/` follows ([.docs/system_overview/contracts.md](../../.docs/system_overview/contracts.md), section 3A).

For a `user/<name>` caller, revoke the name with step 9 of [.runbooks/system/Governed Execution ES Remote Alpha User Identity.md](Governed%20Execution%20ES%20Remote%20Alpha%20User%20Identity.md) instead of this step: it removes every entry for the name from both allowlists and restarts AGS and ES.

For any other caller, remove its entries with the blocks below. AGS reads `ags.json` only when it starts, so it keeps accepting the caller's publish requests until `ags.service` restarts. Do not change `ags.json` in an editor: whoever writes it chooses the key that AGS signs with, and the blocks below change the allowlist and nothing else. They print only the allowlist.

From the Mac, open a root shell on the box with `ssh -t <box> sudo -i`, and in it hold the lock that every tool which writes `ags.json` holds, so that none of them changes the file until you are done:

```bash
(umask 077 && exec flock -n -o /run/execution-substrate-remote-alpha-user-identity.lock bash)
```

This is the command of step 6 of the User Identity runbook ("Network access"), which says what `umask 077` and `-o` do: it opens a shell that holds the lock until you leave it. Run the next two blocks in that shell. If the command returns at once with exit status 1, one of those tools is running: wait for it to finish and try again. While the shell is open, those tools refuse to run and name a shell opened at step 6 of the User Identity runbook as a possible holder: this shell is one too.

Set `CALLER` to the caller's SPIFFE path without `spiffe://execution.internal/`, then remove every entry that lets the caller publish:

```bash
CALLER='<caller path, such as user/alice>'
python3 -I - /etc/execution-substrate/ags.json "$CALLER" <<'PY'
import json, os, re, sys, tempfile
path, caller = sys.argv[1:3]
if os.path.islink(path):
    sys.exit(f"{path} is a symbolic link; run this command on the file it points to; nothing changed")
segment = r"[A-Za-z0-9._-]+"
if not re.fullmatch(f"{segment}(/{segment})*", caller) or any(part in (".", "..") for part in caller.split("/")):
    sys.exit("CALLER must be the caller's SPIFFE path without spiffe://execution.internal/, such as user/alice; nothing changed")
if caller.split("/")[0] == "user":
    sys.exit("revoke a user/<name> caller with step 9 of the User Identity runbook, which removes it from both allowlists; nothing changed")
def one_spelling(pairs):
    # AGS matches field names in any letter case and reads the last of two
    # spellings, so a file with two spellings at one level may not say what AGS reads.
    seen = set()
    for name, _ in pairs:
        if name.casefold() in seen:
            sys.exit(f"the file names {name!r} twice at one level, in some letter case; repair it with the tool that wrote it; nothing changed")
        seen.add(name.casefold())
    return dict(pairs)
def no_constant(name):
    sys.exit(f"the file holds {name}, which AGS refuses; repair it with the tool that wrote it; nothing changed")
with open(path, encoding="utf-8") as fh:
    doc = json.load(fh, object_pairs_hook=one_spelling, parse_constant=no_constant)
auth = doc.get("authorization") if isinstance(doc, dict) else None
entries = auth.get("allowed_spiffe_path_prefixes") if isinstance(auth, dict) else None
if not isinstance(entries, list) or not all(isinstance(entry, str) for entry in entries):
    sys.exit("the file has no authorization.allowed_spiffe_path_prefixes list of strings; repair it with the tool that wrote it; nothing changed")
def lets_publish(entry):
    return caller == entry or caller.startswith(entry + "/")
removed = [entry for entry in entries if lets_publish(entry)]
kept = [entry for entry in entries if not lets_publish(entry)]
if not removed:
    print(f"no entry lets {caller} publish; the file is unchanged")
elif not kept:
    sys.exit("removing " + ", ".join(repr(entry) for entry in removed) + " would leave the allowlist empty, and AGS refuses to start with an empty allowlist; to stop every publisher, revoke the AGS signer with step 2; nothing changed")
else:
    auth["allowed_spiffe_path_prefixes"] = kept
    st = os.stat(path)
    folder = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".ags.json.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(doc, out, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o7777)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    dfd = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    for entry in removed:
        if entry == caller:
            print(f"removed {entry!r}")
        else:
            print(f"removed {entry!r}, a prefix of {caller!r}: every other caller whose path starts with {entry + '/'!r} loses that entry too, and one with an entry of its own can still publish")
    print("the file keeps its owner and mode")
print("allowed_spiffe_path_prefixes:", kept if removed else entries)
PY
```

Expect a line `removed '<entry>'` for each entry, then `the file keeps its owner and mode`, then the allowlist without them. An entry that is a prefix of the caller's path also lets every other caller below it publish, so each of them loses that entry too, and the block says so for each such entry; a caller below it that has an entry of its own can still publish. When no entry lets the caller publish, the block says so and changes nothing. It refuses, and changes nothing, for a `user/<name>` caller, which step 9 of the User Identity runbook revokes (above), and when the removal would leave the allowlist empty, because AGS refuses to start with an empty allowlist: to stop every publisher, revoke the AGS signer with step 2 instead. The file is rewritten with two-space indentation; its content is otherwise the same but for the removed entries.

Still in that shell, restart AGS with this restart block:

```bash
systemctl restart ags.service
sleep 5
systemctl is-active ags.service
```

Expect `active`. The wait matters, as in step 3. If it prints anything else, do not put an older `ags.json` back: it would let the caller publish again. Stop AGS instead with `systemctl stop ags.service`, and check that `systemctl is-active es.service` still prints `active`. While AGS is stopped, no caller can publish, and ES goes on admitting what is already published, because ES never calls AGS: it reads artifacts from ARS and trust from EGS. If ES does not print `active`, it stopped too, and ES admits nothing until it runs again. `journalctl -u ags.service --since "-10 min" --no-pager` names what AGS refused. Fix that by hand in this shell, then run the restart block again and check that it prints `active`; if ES stopped, start it with `systemctl start es.service` after that. The tools that hold the lock do not help here. The AGS upgrade, the signing key rotation and the ES upgrade refuse to check or apply while AGS is stopped. The ES upgrade's `rollback` still runs: it restarts ES and Nomad, never AGS, and exits 1 because AGS is not active. The User Identity helper, when it changes AGS's files, restarts AGS itself on `ags.json` as step 8 left it, so the caller stays stopped. Leave the locked shell with `exit`.

After this step, the `rollback` of the AGS upgrade and of the signing key rotation refuse a backup made before it, because `ags.json` is neither what their apply wrote nor what it replaced. Putting back any older `ags.json` by hand, such as one from a backup, lets the caller publish again.

Then revoke with step 2 each copy the caller published whose artifact digest you know ("What is it?" says where to find them). This runbook gives no command to let the caller publish again.

## What do the failures mean?

| What you see | What it means | What to do |
| --- | --- | --- |
| Step 2 exits with "an artifact digest is sha256: followed by 64 lowercase hex characters" | The value is not `sha256:` and 64 lower-case hex characters, the only spelling ES matches | Copy the `artifact_digest` from the publish response; nothing was changed |
| Step 2 exits with "publication.update_revision is not a whole number from 1 to 9007199254740990, so it cannot be raised" | `publication.update_revision` is missing, not a whole number, or at EGS's largest value. EGS refuses to start with the first two | Repair the file with the tool that wrote it; nothing was changed |
| `egs.service` is not `active` after step 3; `journalctl -u egs.service` shows `decode config` or `runtime_trust...` | EGS refuses the file: invalid JSON, an unknown field, a duplicate entry, or a bad digest. Steps 2 and 6 write none of these, so another edit or tool changed the file | Run the check below. For an empty, non-string or duplicate entry in any of the three lists it names, run step 2 with `ACTION=drop-invalid` and `KIND` set to `artifact`, `signer` or `allowed` (step 6). For a revoked digest in a spelling EGS refuses, run step 2 with `ACTION=remove` and the entry as the check prints it between the quotes, leaving out any white space it shows at either end, as spaces or as escapes such as `\n`, `\t` or `\xa0`: `remove` ignores white space around an entry, and an escape is not the character it stands for. Then add the digest again with `ACTION=add` if it must stay revoked. Then repeat step 3. Invalid JSON, a list that is not a list, or an unknown field outside `runtime_trust` came from the tool that last wrote the file: repair it with that tool, not with an editor. ES cannot start until EGS is up |
| Step 4 fails with HTTP 503 and `trust_model_unavailable` | ES refuses what EGS serves now. `journalctl -u es.service` names the reason on a line that starts with `es admission: trust model unavailable:` | If it says EGS served an older sequence once, while EGS restarted, a request read EGS just before the change: repeat step 4. If that line repeats, or it says other lists under the sequence of ES's trust floor, a tool other than steps 2 and 6 changed the file and lowered `publication.update_revision` or did not raise it, or the file holds a field such as `Publication` or `Update_Revision` whose name differs from a real one only in letter case, which EGS reads in its place, so raising the value again changes nothing: run the check below, which names such a field, then repair the file with the tool that wrote it, with the value above the sequence the line names, not with an editor, and repeat step 3. If EGS does not answer, check that `egs.service` is `active` |
| After a restart, `es.service` does not stay active, and `journalctl -u es.service` shows `start app: EGS served trust sequence <n>, older than sequence <m>, ES's trust floor` | EGS serves lists under a value lower than one ES has seen: `egs.json` was put back from an older copy, or a tool lowered `publication.update_revision` | Put back the newest lists, the ones EGS served under `<m>` and every revocation added since, with the tool that wrote the file, set `publication.update_revision` above `<m>`, restart EGS, then start ES with `sudo systemctl start es.service`. Never raise the value over the older lists alone: that lifts every revocation they lack |
| Step 4 still succeeds | EGS did not restart after the change, the value does not match, `egs.json` holds a field whose name differs from a real one only in letter case (EGS reads it as that field, and for each value both of them hold, the later one wins, so it can hide the revocation from EGS while steps 1 and 2 show it), or the host runs an ES older than the rule in "What is it?", which reads the list only when it starts | Run the check below: an `unknown field` line names such a field; repair the file with the tool that wrote it, not with an editor, and repeat step 3. Otherwise repeat step 3 and compare the value with the artifact digest or the evidence seal's key ID. If both are right, restart ES with `sudo systemctl restart es.service` and repeat step 4 |
| Step 4 fails with `signer_not_allowed` instead | The artifact's key is not in `allowed_signers` at all | Nothing to revoke for that key; ES already refuses it |

To find the problems in the lists without showing any other field, run the check below. It also flags a digest in upper-case hex, which ES would never match.

```bash
sudo python3 -I - /etc/execution-substrate/egs.json <<'PY'
import json, re, sys
# The white space EGS trims (Go's strings.TrimSpace); Python's strip() with no argument would also trim U+001C to U+001F.
SPACE = "\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        doc = json.load(fh)
except json.JSONDecodeError as exc:
    sys.exit(f"not valid JSON: {exc.msg}: line {exc.lineno}, column {exc.colno}")
if not isinstance(doc, dict):
    sys.exit("the file is not a JSON object")
# EGS reads a field whose name differs from one it knows only in letter case as that field.
for name in sorted(set(doc) - {"http", "tls", "security", "signer", "secret_store", "runtime_trust", "publication"}):
    print("unknown field:", name)
publication = doc.get("publication")
if isinstance(publication, dict):
    for name in sorted(set(publication) - {"version", "update_revision"}):
        print("unknown field in publication:", name)
trust = doc.get("runtime_trust")
trust = {} if trust is None else trust
if not isinstance(trust, dict):
    sys.exit("runtime_trust is not an object")
known = {"signer_policy": {"allowed_signers", "revoked_signers"}, "artifact_policy": {"revoked_artifacts"}}
for name in sorted(set(trust) - set(known)):
    print("unknown field in runtime_trust:", name)
for part, fields in known.items():
    section = trust.get(part)
    section = {} if section is None else section
    if not isinstance(section, dict):
        print(f"runtime_trust.{part} is not an object")
        continue
    for name in sorted(set(section) - fields):
        print(f"unknown field in runtime_trust.{part}:", name)
    for field in sorted(fields):
        entries = section.get(field)
        entries = [] if entries is None else entries
        if not isinstance(entries, list):
            print(f"{field}: not a list")
            continue
        seen = set()
        for entry in entries:
            if not isinstance(entry, str):
                print(f"{field}: not a string: {entry!r}")
                continue
            if entry.strip(SPACE) in seen:
                print(f"{field}: duplicate: {entry!r}")
            seen.add(entry.strip(SPACE))
            if field == "revoked_artifacts":
                if not re.fullmatch(r"sha256:[0-9a-f]{64}", entry):
                    print(f"{field}: not sha256: and 64 lowercase hex characters: {entry!r}")
            elif not entry.strip(SPACE):
                print(f"{field}: empty entry: {entry!r}")
print("check finished")
PY
```

It prints one line for each problem in the lists and each unknown field name at the top of the file, under `publication` or under `runtime_trust`, then `check finished`. An unknown field whose name differs from a real one only in letter case, such as `Runtime_Trust` or `Revoked_Artifacts`, is the dangerous one: EGS starts with it and reads it as that field, so it can hide a revocation or keep the old `update_revision`. No line does not prove that EGS accepts the file: the journal in step 3 is the test.

## Notes

- EGS refuses upper-case hex in a digest, as step 2 does, and so does ES when it fetches EGS's list: ES compares the exact text, so an upper-case entry could never match an artifact. EGS refuses one when it starts, so after step 3 `egs.service` is not `active` (failure table) and ES never receives one. An EGS old enough to accept one has no v2 trust model either, and this ES does not start beside it: its journal shows `start app: fetch trust model v2: unexpected status 404`. Upgrade EGS before ES.
- Any later tool that rewrites `egs.json` (a key rotation, a hardening run) must keep both lists. After such a run, check them with step 1.
- A supported-local install keeps the same file at its proof root (`EGS_CONFIG`). Make the same change there with `EGS_CONFIG` as the path, stop the proof with step 7 of the bring-up runbook (`scripts/01_bringup.sh down`), and start it again with step 4, which starts EGS before ES.
- Steps 2 and 6 raise `publication.update_revision` by one whenever they change the file, because ES refuses changed lists under an unchanged value (`.docs/system_overview/configuration.md`, EGS). Change the lists only with them, or raise the value by one yourself with the tool that changed them.
- Never restore EGS to an older configuration and never lower `publication.update_revision`, for example by putting back an `egs.json` copied before a revocation. ES keeps as its trust floor the highest value it has seen, in its installation database: it refuses every request under a lower one, and a restarted ES does not start (failure table). Never get out of that by raising `publication.update_revision` over the older lists, which lifts every revocation they lack: put back the newest lists, then raise the value above the one the journal names. To undo a revocation, lift it with step 6 instead.
- After steps 2 and 6, write the new `publication.update_revision` down somewhere off the box. If ES's installation database is ever restored from a copy, or lost, its restore rule needs that value ([.docs/system_overview/configuration.md](../../.docs/system_overview/configuration.md), ES, "state").
- Step 7 is for the one move from claims schema v1 to v2. Before you run it, check that ES and AGS are still on schema v1: once ES runs schema v2 it refuses every schema v1 record, so the step has to come first.
- This procedure edits the lists the current code reads. It is interim: the planned owner-policy work moves revocations out of `egs.json`.

## Test Evidence

- **Automated, in CI on every pull request:**
  - In `es/admission/service_direct_test.go`, the `enforceTrustModel` cases check the three refusals this runbook relies on: `signer_not_allowed`, `signer_revoked` and `artifact_revoked`. `TestPrepareReturns403WhenSignerIsRevoked` and `TestPrepareReturns403WhenArtifactIsRevoked` in `es/app/app_integration_test.go` check them through a running ES and EGS.
  - `TestRuntimeTrustPolicyRefusesEntriesTheRevocationRunbookWarnsAbout` in `egs/contract/trustmodel_test.go` checks the entries the failure table says EGS refuses: a digest without its label, in upper-case hex, of 62, 63 or 66 hex characters, or of 64 characters that are not hex, a duplicate, an empty signer.
  - `TestEGSRefusesToStartOnEntriesTheRevocationRunbookWarnsAbout` in `egs/app/revocation_config_test.go` checks that EGS's start path (`config.Load`, then `app.New`) refuses a bad digest, an upper-case digest, a duplicate and an unknown field, with the journal text the failure table names. EGS's refusal of a digest names the entry.
  - `TestRevocationRunbookNoteOnUpperCaseDigestsMatchesEGS` in `egs/contract/trustmodel_test.go` checks every line before this section that mentions upper case: the note in Notes must be the one for what EGS does now, and the check's sentence and failure-table row 1 must hold either way.
  - `TestResolvedSubmitLegacyEquivalenceOneNomadRegistrationAndAuthorityRecovery` in `es/admission/resolved_execution_plan_test.go` checks that each Nomad job records the artifact digest in its task meta, which step 5 reads. `TestSubmitRecordsTheMountArtifactDigestsInTaskMeta` in `es/admission/submit_trust_recheck_test.go` checks that a run with mounts also records its mount artifact digests, sorted and each once, and a run without mounts no such key, and `TestRevocationRunbookStep5PrintsTheArtifactKeysSubmitWrites` that step 5's block prints all three keys.
  - `TestRevokeRunbookStep5BlocksListAndStopRunsOnARealNomad` in `es/app/revoke_runbook_step5_test.go` runs step 5's listing block, cut from this runbook, on a real Nomad 2.1.1 with ACLs holding three jobs shaped like ES's, and checks each line: a job with a run submitter and no mounts, one without a run submitter (`no-submitter`), and one with two mounts, whose mount artifact digests come, separated by a comma, between its artifact digest and its run submitter, and each line ends with `allocations: none`, as Nomad places none of them. With a stand-in for `nomad` first on `PATH` that refuses `job inspect` or `job allocs`, the block prints Nomad's error and `could not read` for each job, prints no line for it, and exits 1. It also runs the box stop block: it refuses the run IDs it must refuse and stops one run, which Nomad then keeps as stopped.
  - `TestRevokeRunbookStep5WaitsForTheWorkloadNotTheJobStatus` in the same file runs one job shaped like ES's, with two allocations, on a real Nomad 2.1.1 with ACLs and a Docker client, as a workload that ignores the stop signal, stops it with the box stop block and runs the listing block until the run's line says the workload has ended: the line never says so while Docker still runs the container, and it first shows the job `dead` with its allocations `running`, which is why step 5 waits for the allocations. Before the stop and after the end it runs step 5's last block: it prints a line with the container ID and the run ID for each of the two containers, then none for them; it does the same for a run that Nomad does not know; it prints no line for a container that is not of an ES run; the number it ends with is that of its lines; and it exits 1 without an answer from Docker.
  - The other tests in `es/admission/submit_trust_recheck_test.go` hold a submit at one of its calls to ARS or Nomad, serve a revocation of its artifact, one of its mounts or its signer, and then let it go on: ES refuses it with the code "What is it?" names and registers nothing with Nomad, after exactly two trust reads. A failed or older answer at the second read refuses it with HTTP 503, and the second read comes after the payload is staged and before the register. `TestSubmitRegistersRightAfterTheTrustRecheck` reads `Submit`'s source: the statement before the second read is the staged tree's revalidation and the one after it the register, so ES waits for nothing else between them.
  - `TestEGSAndNomadTimeoutsTogetherAreAtMostTheRevocationWaitAllows` in `es/config/config_test.go` checks that an ES that submits refuses a `dependencies.execution_governance.timeout_seconds` plus `nomad.timeout_seconds` above 60, which the two-minute wait relies on.
  - `egs/app/revocation_runbook_scripts_test.go` cuts the three Python programs that read `egs.json` (steps 1 and 2 and the check) from this runbook byte for byte, requires exactly four Python programs, step 8's included, and pins their command lines (any other command line in a fenced code block that names Python fails it), runs each with `python3 -I` against box-shaped config files at mode 0640, and loads each result with EGS's start path (`config.Load`, then `app.New`). For step 2 it checks, in 76 runs, the exit status and message this runbook names and, except in the run on a symbolic link, that the mode, owner and group are unchanged and no temporary file is left, the lists afterwards, and whether EGS starts; after each of those runs that exits 0, whichever branch it took, that its last two lines are the revoked lists exactly as step 1 prints them for the same file; where this runbook says a value stays revoked, it also checks the normalized lists EGS serves. Only two of those runs start from a file whose owner or group differs from that of a file step 2 creates, so only they show that step 2 keeps it: as root the test gives the file another owner and group, otherwise another group of the user running it, and with neither it skips itself, which fails CI's test gate. It also checks that `add` puts the entry at the end, that step 2 rewrites the file with two-space indentation and a final line break and changes no other field, and that the white space step 2 and the check trim (`SPACE`) is exactly what Go's `strings.TrimSpace` trims, the function EGS trims entries with. For step 1 it checks the four lines, and for the check every line it prints: an unknown field in each policy, at the top of the file and under `publication`, two at one level, names that differ from real ones only in letter case, with which EGS still starts, and a `publication` that is not an object, beside which the check still checks the lists. `TestRevocationRunbookCheckKnowsEGSsFieldNames` checks that the check's names for the top of the file and for `publication` are exactly the fields EGS's config decodes.
  - `scripts/internal/revocationcarryover/main_test.go` runs step 7's command on records that the AGS of `trunk_dev` `f173058` (claims schema v1) wrote into a real ARS (`testdata/registry_*.json`): it prints the schema v2 digests, computed independently, as `to add` and exits 1, then exits 0 with `carried over` lines once they are revoked. It checks that a record changed after sealing (publisher, network access, another record's seal, a recomputed content digest), a key or key ID that did not seal it, an index entry or evidence naming another artifact, a digest that is not the schema v1 digest of the record, a discovery record that does not match, a blob changed on disk, and an unknown schema or field are each `refused` and yield no digest; that a record a key rotation retired is found in the backup and checked with the backup's key, incomplete and index-less backups are skipped, and the same record in two registries yields one line, while two publishers' records of one schema v1 digest, one of them retired by a key rotation, each yield their own digest, and the command exits 0 only when both are revoked; that a revoked digest no registry holds is `not found` (exit 1) unless named with `-allow-lapse`, which refuses a digest a registry holds; that a schema v2 record is `already claims schema v2`; and that no output holds EGS's private key. Each run asks a real EGS (`egs/app`, started from the fixture's `egs.json` with EGS's own `config.Load`) and a stand-in `systemctl`.
  - `scripts/internal/revocationcarryover/published_key_backup_test.go` puts beside the host a key rotation's backup whose `es.json` trusts the published AGS key, as a host's first rotation leaves it (red-team pass D of PR #122), with the host's index retired into it: `TestRefusesABackupThatTrustsAKeyAnyoneCanSignWith` checks that, for that key, another known key, the published key in upper case and a key of small order, the command prints nothing on standard output and step 7's refusal on standard error, and exits 2, with and without `-rollback`; that once the folder is moved out, the revoked digest only it held is `not found` (exit 1), and `-allow-lapse` accepts its lapse (exit 0); and that when the host's own `es.json` trusts the published key, it exits 2 with ES's own refusal. `TestRefusesWhatESsLoaderRefusesInItsParts` checks that the command refuses everything ES refuses in a backup's `es.json`, a key anyone can sign with with step 7's refusal and everything else with ES's words.
  - `scripts/internal/revocationcarryover/revoke_runbook_step7_test.go` pins step 7's Mac block (a fresh `mktemp -d` build folder, a staging folder made with `mkdir -m 0700` and no `-p`) and that nothing in step 7 names `/tmp`. It cuts the root block's program from this runbook byte for byte and runs it with `bash -s` (without `sudo`, and with a stand-in for `install` that records its arguments and drops the change of owner): it installs the staged file with `-o root -g root -m 0755` in a fresh folder that only its owner can open, runs that copy and not the staged file, passes on the arguments after `EXPECTED_SHA256`, exits with the command's exit status (0, 1 and 2), and removes the folder; with another SHA-256, one changed hex character, an empty value, the placeholder left in, two lines whose first is a true line for another file, or no staged file, it runs nothing and exits 3; when `mktemp` fails (a stand-in that exits 1), it stops before it installs anything. Where `/usr/bin` and `/bin` hold no `sha256sum` (as on the macOS CI runner), a stand-in runs `shasum -a 256`, which checks the same lines and also has `--strict`. `TestRevokeRunbookStep7NamesTheLinesTheCommandPrints` requires each line step 7 names, from `to add` to `every revoked artifact digest is carried back to claims schema v1 and in effect`, to match a line the command printed.
  - `scripts/internal/revocationcarryover/in_effect_test.go` checks that the command exits 0 only when the revocations are in effect: digests added to `egs.json` with no restart are `not served` (exit 1), and stay so when only ES restarts; once EGS restarts they are served, but ES, started before EGS, is `not in effect` (exit 1), also when both report the same start time; once ES restarts too it exits 0. An ES that is `failed` or an EGS that is `inactive` is `not in effect`, and a stopped EGS is not asked. A unit that was never started (inactive with start time 0) is `not in effect`, not an error. With a stand-in `systemctl` that pauses after its first answer for `es.service`: an EGS that restarts between the first read and the command's request to EGS (so the list it reads is one ES never fetched), and an ES whose main process exits, are each `not in effect` (exit 1), not exit 0. With one that pauses after its second answer for `egs.service`, and in another run for `es.service`, an EGS that restarts then is not seen by any read, and the list read is the old EGS's (`not served`, exit 1), which holds only because each unit's second read comes after EGS answers. When the second read of either unit fails, it exits 2 and prints nothing on standard output. Every revoked digest in `egs.json` must be served, not only those the command derived: an `already claims schema v1` digest under `-rollback`, and a digest named with `-allow-lapse` listed first, added with no restart, are `not served` (exit 1). It checks that the command asks `systemctl show` for exactly `ActiveState` and `ExecMainStartTimestampMonotonic` of `egs.service` and `es.service`, in that order, twice per run, at `/usr/bin/systemctl`, and that it exits 2, printing nothing on standard output, for each of 28 inputs it cannot read: missing or wrong EGS client settings in `es.json`, ES's missing client key, a root CA file that cannot be read, a root CA file without a certificate, a caller EGS refuses (403), a server name EGS's certificate does not hold, an EGS that does not listen, an EGS without the v2 trust route (404), an answer with a field ES does not read, trailing data, an answer that ends before its `Content-Length`, more than 256 KiB, a list EGS would refuse, an answer to another nonce, in another format or under sequence 0, a v1 answer, a redirect, no `systemctl`, and unit states with a third property, a property twice, a line without a value, a start time that is not a number, or an active unit without a start time.
  - `scripts/internal/revocationcarryover/rollback_test.go` checks `-rollback`: for twelve artifact types, among them `data&x`, `data<x>`, U+2028, U+2029, `café`, a quote, a backslash and control characters, the schema v1 digest it prints for a schema v2 record is the one that `evidencev1.DeriveArtifactDigest` of `trunk_dev` `cf61f1e` (the last schema v1 rule, run with Go 1.26.5) returns; a hand-written JSON text gives another digest for nine of them. It exits 1 with `to add` until that digest is revoked, then exits 0 with `carried back`. On a host after the move (schema v1 records in a rotation's backup, the operator's artifact published again under schema v2, a new artifact revoked after the move), it says `already claims schema v1` once for each schema v1 digest, carries back the republished artifact to the operator's own schema v1 digest, counts a carried-over schema v2 digest that no registry holds as derived, and reports a digest with no record as `not found` unless named with `-allow-lapse`; it is not in effect until EGS and then ES restart; and the move's direction on the same host exits 0.
  - `scripts/internal/revocationcarryover/claims_schema_move_docs_test.go` pins step 2 of "Claims Schema v2 Move" (ES first, then step 7 again, and AGS only after its exit 0, with no revocation added in between) and the rollback paragraph (AGS rolled back first, then step 7 with `-rollback`, built from the commit ES runs before the rollback, until it exits 0, then ES, then the same build once more, and no hand-derived digest). `revoke_runbook_step7_test.go` also pins when step 7 runs and which commit the command is built from.
  - `TestRevocationRunbookSaysWhatARevocationDoesNotCover` in `revocation_scope_docs_contract_test.go` (the repository's root package) pins the sentences of "What is it?" and step 8 that say what a revocation does not cover and how to stop a publisher, and checks the facts they rest on: the inputs of the artifact digest in `.docs/system_overview/contracts.md` sections 3 and 5, AGS's publish allowlist in `.docs/system_overview/configuration.md`, that AGS loads its config once, at start (`cmd/ags/main.go`), step 9 of the User Identity runbook, that step 8's lock command is step 6's, and the ES upgrade's code its failure path describes. Every line of `scripts/internal/remote_alpha_upgrade_es.py` that names `systemctl` must be one of the eleven it holds now, so a rollback that starts AGS fails it, though a start that never names `systemctl` would not. Every prose paragraph of step 8 must be made of its pinned sentences only, and its one heading must be its own, so a sentence or a heading added to step 8 fails it, such as one that puts an older `ags.json` back; the check is itself checked on edits that add one and on an edit that removes the heading.
  - `TestSignedTrustModelHoldsOnlyTheListsTheRevocationRunbookCovers` in `egs/contract/revocation_scope_test.go` walks every JSON field of the trust model EGS signs, the v1 payload and the v2 model alike, reads the field paths of the bytes EGS signs for a model with every list filled, and fails on any field it does not list, whatever its name, tag or file, until this runbook says what the new field covers (a revocation by payload digest, for example). `TestTrustModelShapeProblemsFindsEachChange` in the same file checks that check on a model with one field more, a model that writes its own JSON, and signed bytes with one field more.
  - `ags/config/revocation_runbook_step8_test.go` cuts step 8's program from this runbook byte for byte, runs it with `python3 -I` against `ags.json` files, and loads each result with AGS's own `config.Load`. It checks that the program removes the caller's own entry, every copy of it and a prefix entry, with the line this runbook names for each, keeps an entry that only begins like the caller's path and a caller's own entry below a removed prefix, and accepts caller paths with `_`, `.` and upper-case letters; that it keeps the mode (0640, 0600 and 02640), owner and group, the folder's mode, owner and group, every other field and no temporary file, beside the config or in the temporary folder (`TMPDIR`; a program run the same way that leaves a file there must be seen there, so this check cannot pass because the program never saw `TMPDIR`), and replaces the file instead of writing into it; that it changes nothing, and exits 1, when it would empty the allowlist, for a `CALLER` that is not a SPIFFE path or names a `user/<name>` caller (`users/alice` is not one), a symbolic link, a field name written twice at one level in any letter case, a `NaN`, `Infinity` or `-Infinity`, no list of strings, or a write that fails; that a write that fails prints only Python's traceback of the error, and the same bytes with another, random signer public key in the file, which stands for every value of `ags.json` but the allowlist, so output that depends on it fails in any encoding; that it changes nothing when no entry matches; that it makes the temporary file beside the config, fsyncs it with all its bytes before `os.replace` puts it in place, and fsyncs the folder after (a harness records each `fsync` once it has returned, and each `os.replace` and `tempfile.mkstemp` call, and the check of that record is itself checked on a record that breaks each rule, a second temporary file included; the harness binds what it calls before the program starts, so a program that rebinds `json.dump` or `os.stat` cannot forge the record, and an `fsync` that fails and is ignored counts as none); that it matches caller paths and the `user` namespace in exact case, as AGS does; and that no output holds the signer's public key, in hex, as raw bytes or in base64.
  - `TestRevocationRunbookStep8CanWriteOnlyItsFolder` in `ags/config/revocation_runbook_step8_sandbox_test.go` runs step 8's program where the kernel refuses every write outside the config's folder: in new mount, network, System V IPC and PID namespaces (and a user namespace, when the test does not run as root), as the only process its `/proc` shows, with every mount read-only and without devices except the config's folder, every unix socket bound to a path that the test's network namespace lists covered, and no capabilities left. There the program still removes the caller's entry, still refuses a config it must refuse with the same output and exit 1, and still changes nothing when its write fails. Each of ten ways out works when a program runs outside and fails inside: a copy in another folder, on another file system, by a child process, by a thread after the program's last line, after the program makes the mounts writable again, through another process's working folder in `/proc` (a way out for root only), a device node, a TCP connection, a unix socket and System V shared memory. So a step 8 that needs to write a copy of `ags.json` anywhere but in the config's folder fails it. It does not see a write whose refusal the program ignores, a write to a FIFO that already exists outside the folder and has a reader (the data goes to the reader, not to a file), a unix socket bound after the program starts or in another network namespace, or what lives only in the kernel's memory, such as a keyring. For the first, `TestRevocationRunbookStep8UsesOnlyItsKnownIdentifiers` in `revocation_runbook_step8_identifiers_test.go` holds the program to exactly the identifiers it uses now (every name, attribute, argument, keyword and import of its syntax tree, and any keyword unpacking, `**`) and the five modules of its import line, so a step 8 that reaches native code, another module or another output (`ctypes`, `syslog`, `import stat`, `getattr`, `__import__`, `exec`, a new `os` function, a keyword reached through `**`) fails it until its lists change with the program; the check is itself checked on a program that adds each of those, on one with the same words in a string, which it allows, and on lists with a name too many or out of order. A refused write that the program tries in plain Python with listed names (`open`, `os.chmod`, `os.chown`, `os.unlink`) and ignores is recorded by the audit hook below, when the program tries it under the hook too. Where the kernel gives no such namespaces, or refuses them to the user running the test, the test skips itself and says so. CI's Linux runner refuses its user the mounts in them, so the test skips itself in CI's test gate, whose list names that skip, and CI runs it again as root in the step "Listed tests of ags/config pass as root", which fails unless it passes. CI's macOS runner does not run this package. `TestRevocationRunbookStep8WritesNoOtherFile` in `revocation_runbook_step8_test.go` is a second check: an audit hook (`sys.addaudithook`) records the files the program's Python code opens to write or create and its renames, links, copies, removals, changes of mode or owner, new folders, processes and sockets, in a run whose write succeeds and in one whose write fails, each with the test's environment and with an empty one, and the only steps it may record are, in order, the temporary file beside the config, then that file's `chown`, `chmod` and rename onto the config, or, when the write failed, its removal (the check of that record is itself checked on records that break each rule, a program that raises each event on the hook's list shows that event in the record, and the record says when the hook itself failed). The hook runs in the program's own interpreter and binds what it calls before the program starts, so, with only the listed identifiers, the program cannot change the record by rebinding: `TestRevocationRunbookStep8HarnessesSeeAProgramThatTampersWithThem` runs fifteen versions of step 8 with only listed identifiers that try (a copy, a copy hidden by rebinding `json.dump` or `os.path`, a `chmod`, `chown` or removal of another file, a `chmod` of the config's folder, a `chmod` of another file recorded as the temporary file's through a rebound `os.path.join`, an `fsync` forged through `json.dump` or `os.stat` for the durability harness, a folder `fsync` that fails and is ignored, and, on a failed write, the signer's public key spaced after the error, spaced in a traceback or reversed in one, or the error replaced by a message of the program's own), and each must show a problem. The hook does not see native code, what a child process writes, an action that raises no audit event or is not on its list, or anything after the program's last line.
  - What these step 8 tests cover: a step 8 that writes, changes the mode or owner of, or removes a file outside the config's folder, or skips an `fsync`, by mistake or through a plain edit. They do not cover a program written to act differently outside the tests: one that tells a harness's run from a plain one (the names `dir()` lists at module level differ, and so does the `repr` of a function a harness wraps), the sandbox from the box, or the test's config from the box's `/etc/execution-substrate/ags.json`. Every test runs step 8 somewhere other than the box, so no test can catch a program that acts only there. A change to step 8 is a change to code that decides which key AGS signs with and who may publish, and is reviewed as one; each new capability it takes is a visible change of the identifier list.
  - `TestARevokedArtifactCarriedOverStaysRevokedWhenPublishedAgain` in `ags/app/revocation_carry_over_integration_test.go` revokes the digest step 7 prints for the fixture's operator artifact, publishes the same request again through the real AGS, gets exactly that digest, and ES refuses it with `artifact_revoked`; another publisher's copy gets another digest, which ES admits.
- **Run outside the box, on 2026-11-27:**
  - The three Python blocks (steps 1 and 2 and the check), cut from this runbook byte for byte, ran as root against box-shaped config files (owner 1234:5678, mode 0640, a freshly generated EGS key), and each result was loaded with EGS's own `config.Load`, built with the key and file checks of the per-host signing keys change. 120 cases passed. Step 2 added an entry and left a second add unchanged; replaced a copy with white space around it by the exact spelling; refused a digest that is upper-case, 63 hex characters long or unlabeled, a padded or empty signer, a bad `ACTION` or `KIND`, a symbolic link, a list that is not a list (an empty object included), and a file, `runtime_trust` or policy that is not an object, even a policy other than the one `KIND` names; created `runtime_trust` when it was absent or null, and EGS then started; and kept the owner, the mode and every other field. `remove` lifted a single entry; kept one copy of a value listed two or three times, the well-formed copy even when a padded copy came first (EGS then started, and a second `remove` lifted it), and said that a padded key ID it kept stays revoked; matched an entry with white space around it, including a digest with a trailing line break, a leading tab or a leading no-break space, when given without that white space, while the escape the check prints for it matched nothing; removed a spelling EGS refuses; and refused an empty value. `drop-invalid` dropped empty, white-space-only, number, null and list entries and extra copies from one list only, and EGS then started; it left a malformed digest in place, and EGS still refused that file; it trims only the white space EGS trims, so it kept a key ID ending in U+001C, which EGS accepts as a key ID of its own; with `KIND=allowed` it repaired a duplicate (padded or not), empty or number entry in `allowed_signers` and left a lone padded entry, which EGS accepts, unchanged, and `KIND=allowed` refused `add` and `remove`. The check printed the expected lines for duplicates in each list (one padded with an ideographic space included), empty and non-string entries, an upper-case digest, a digest with a trailing line break (shown as `\n`), lists and sections of the wrong type (empty ones included), an unknown field, and invalid JSON, and no line for a key ID ending in U+001C or one made of U+001F alone, both of which EGS accepts. No output held the private key.
  - Step 5's Nomad block, cut from this runbook, ran against Nomad 2.1.1 (a server with ACLs on, the namespace `es-submit-v1`, a client token with the observer policy's rules in a root-owned 0400 file, and two jobs shaped like ES's), over plain HTTP instead of TLS, started by an ordinary user with `sudo`. It printed the status, run ID and digest of each job, `dead` for a stopped one, then `ES jobs in Nomad: 2`, and exited 0. That user could not read the token without `sudo`. With an unknown token, and with Nomad unreachable, it printed Nomad's error and `Nomad did not list the jobs` and exited 1; with a token that can list the jobs but not read them, it printed `could not read` for each job and exited 1; with an empty token file, it printed `no observer token` and exited 1; in a namespace with no jobs, it printed `ES jobs in Nomad: 0` and exited 0. In an earlier round, the command this step gave before (no token, no namespace) and the observer token in the `default` namespace were both refused with 403, and the observer token could not stop a job. The box's Nomad comes from HashiCorp's apt repository; its version is Unknown.
- **Run outside the box, on 2026-12-17:** step 5's `nomad job inspect` template, cut from this runbook before the mount digests met the run submitter in it, ran against Nomad 2.1.1 (a server only, over plain HTTP, without ACLs) holding two jobs shaped like ES's: for a job without mounts it printed nothing after the artifact digest, and for a job with two mounts it printed both mount artifact digests separated by a comma. The rest of the block did not change and did not run again. The template as it stands now, with the run submitter, was not run by hand; it runs in CI (above).
- **Run outside the box, on 2026-12-18 (red-team pass A of PR #127):** a real Nomad 2.1.1 server, stopped with `SIGSTOP` while ES sent it a run, recorded that run 2 minutes 10 seconds after ES had answered 503 (ES's Nomad timeout was 3 seconds). That is why step 5 runs again after Nomad was slow or did not answer, not only after a restart.
- **Run outside the box, on 2026-12-23:** a real Nomad 2.1.1, server and client apart, lost its client while a job shaped like ES's ran in Docker; the job was stopped, and the client came back without its state. The allocation stayed `lost`, the job was `dead`, and the container still ran a minute later: that is a run the last block of step 5 looks for. The block itself did not run there. A real Nomad also reported a run as `failed` with exit code 0 once the Docker daemon was killed, and as `complete` when it was killed while Nomad stopped the run, and both containers ran on (red-team pass and run-record measurements for PR #265).
- **Not run:** the steps above, as written, have not been run on the box. Step 8's blocks have not run on the box or with `sudo -i`. Step 7's Mac block has not been run from a Mac, and its root block has not been run on the box with `sudo`. Step 7's command has not asked the box's `systemctl` or EGS, and its `-rollback` mode has not run on the box.

## History

- **2026-11-27:** written, because no runbook said how to revoke an artifact or a signer, and a revocation takes effect only after EGS and then ES restart. Audit fixes the same day: lifting and checking no longer open the file (it holds EGS's private key), step 5's cancel is a working command, step 3 waits before it checks, and the reliable-submit sentence matches the code. Second audit fixes the same day: step 5 finds runs through Nomad with the observer token (ES does record the digest in each job), says what a sent cancel and the wait after it print, `remove` keeps one copy of a value listed more than once, `drop-invalid` drops entries that name nothing, and the reliable-submit sentence names what resumes that path. Third round the same day: step 5 runs as root, because the box's observer token is root's; `remove` keeps the copy in the spelling ES matches; `add` replaces a copy EGS refuses; `drop-invalid` also drops extra copies and, with `KIND=allowed`, repairs `allowed_signers`; the check reports empty containers of the wrong type. Fourth round the same day: a padded key ID is said to stay revoked, because EGS and ES trim it; the failure table says to leave out white space that the check shows as an escape; step 2 and the check trim only the white space EGS trims; step 2 refuses a policy that is not an object before it writes and treats a missing `runtime_trust` as empty; step 5 exits 1 when Nomad does not list or read the jobs, and prints how many it found. With #79, EGS and ES refuse a revoked digest in any spelling other than `sha256:` and 64 lower-case hex characters, and the note in Notes says so. With #85, CI runs the three Python programs of this runbook, and Test Evidence names that test.
- **2026-12-06:** step 7 added for the move to claims schema v2 (box-run finding F1: the publisher becomes part of the artifact digest), so that a revocation does not lapse when its artifact is published again (PR #99). Audit 01 of PR #99 the next day: step 7 stages the command in a fresh private folder in the home folder and runs a copy that root owns, after checking its SHA-256, instead of a fixed name in `/tmp` (the staging rule O14-1); the note after step 7 says that a rollback to schema v1 drops the revocations added after the move. Red-team 14 of PR #99 the same day: the command exits 0 only once the revocations are in effect (EGS serves each one, and ES started after EGS), because an exit 0 that only read `egs.json` let a revocation lapse when EGS had not restarted (RT99-1); the move upgrades ES first and runs step 7 again before AGS; and the rollback gets its schema v1 digests from the command's `-rollback` mode instead of a formula filled in by hand, which gives another digest for artifact types that Go's JSON escapes (RT99-2). Check 04 of PR #99 the same day: the command reads both units' state again after EGS answers, because an EGS restarted in between gave a false exit 0 (F04-1; checks 05 and 06 added the tests that each unit's second read comes after EGS answers); step 7 says when it runs, and that a rollback builds the command from the schema v2 commit and keeps that build for the run after the ES rollback (N04-1, N04-2).
- **2026-12-10:** the note on `publication.update_revision` says that ES's private reliable-submit path now reads it, as the sequence of EGS's v2 trust model, and that these steps must raise it before a host runs that path (reliable-submit `CP-ROLLBACK`). Audit 01 of PR #109 the same day: a note forbids restoring EGS to an older configuration or lowering the value, because that path's floor is the sequence it admitted, not a higher one it only saw.
- **2026-12-10:** step 5 for the run submitter rule (reliable-submit wiring PR 6): ES now answers a run's lifecycle routes only to the caller that submitted it, so the operator can cancel through ES only the runs it submitted. The listing prints each job's run submitter, and a new block stops any other caller's run on the box with ES's own Nomad token.
- **2026-12-11:** check 04 of PR #109: the note names only the older lists that ES's floor still allows; lists older than the floor are refused.
- **2026-12-12:** ES asks EGS for the list at each prepare and submit (backlog SEC-1), so a revocation takes effect once EGS restarts and step 3 no longer restarts ES. Step 2 raises `publication.update_revision` by one with every change, because a running ES now refuses changed lists under an unchanged value. Step 7's command still requires ES to have started after EGS, because it cannot tell an older ES from a newer one.
- **2026-12-17:** each submit asks EGS for the list once more right before it hands its run to Nomad, so a revocation served while a submit is under way stops that submit; a submit that the old EGS answered can still reach Nomad for up to two minutes, so step 5 starts two minutes after step 3 (Duet's wave-4 report on revocations in flight, backlog SEC1-i). Step 5 also lists the artifact digests of a run's mounts, which ES now records in the task meta, because it could not find a run that mounts a revoked artifact (SEC1-l). Step 7's command asks EGS for the list on the v2 trust route, with a fresh nonce, as ES has done since SEC-1, which removed ES's reader of the v1 route; an EGS without that route answers 404, and the command says to upgrade EGS.
- **2026-12-18:** red-team pass A of PR #127: Nomad can record a run for as long as it was slow or did not answer, not only shortly after ES stops waiting, so step 5 runs again after Nomad was slow, restarted or unreachable, and once more an hour later for a revoked signer or an artifact whose runs must not finish (RT127-2). The check names unknown fields at the top of the file and under `publication`, and the row "Step 4 still succeeds" names a field that differs from a real one only in letter case, which EGS reads in place of it (RT127-3). The row for HTTP 503 says that one older-sequence line while EGS restarts is a request that read EGS just before the change (RT127-5).
- **2026-12-18:** red-team pass B of PR #107: Nomad showed a stopped job `dead` about five seconds before its workload ended, so the listing prints each allocation's client status, and step 5 waits for `complete` or `failed` instead of `dead` (RT107-1); a `dead` job whose line shows `allocations: none` never ran (check 01 of PR #147).
- **2026-12-18:** red-team pass D of PR #122: step 7's command stopped on a key rotation's backup whose `es.json` trusts a key anyone can sign with, such as the published AGS key that a host's first rotation retires, with ES's refusal, which says to give the host its own key; it now names the backup and says to move it out, and step 7 says what follows (RT122-1). The root block checks `EXPECTED_SHA256` with `sha256sum --strict` (RT122-4).
- **2026-12-19:** "What is it?" says what a revocation does not cover: the same bytes published again as another artifact (RT127-4, part 1). Check 01 of PR #158: step 8 stops a publisher that is not a `user/<name>` caller, under the lock the tools that write `ags.json` share, with a block that prints only the allowlist and removes every entry that lets the caller publish, then restarts AGS, which reads its allowlist only when it starts; "What is it?" says that nothing lists what a publisher has published, so revoking the signer is the only complete stop.
- **2026-12-19, later:** check 02 of PR #158: step 8 fails closed. If AGS does not come back after the edit, it stays stopped until the cause is fixed, and no pre-edit copy of `ags.json` is kept, since putting one back would let the caller publish again. The block refuses a `user/<name>` caller and says that a caller with its own entry below a removed prefix can still publish.
- **2026-12-19, later still:** check 03 of PR #158: step 8's failure path checks that ES still runs, says what ES needs instead of AGS, and says which tools that hold the lock refuse to run while AGS is stopped.
- **2026-12-19, check 04 of PR #158:** step 8's failure path says that the ES upgrade's `rollback` runs while AGS is stopped, restarts ES and Nomad but not AGS, and exits 1.
- **2026-12-19:** ES keeps its trust floor, the highest `publication.update_revision` it has seen, in its installation database (reliable-submit wiring PR 7a, backlog RS-2), so a restarted ES refuses an EGS put back to older lists and does not start: the note forbids getting out of that by raising the value over the older lists, and asks for an off-box record of the value, which the database's restore rule needs; a failure row names the refusal; the row for HTTP 503 uses ES's new wording.
- **2026-12-23:** step 5 says what to do with a run that stays `lost` or `unknown`: get the Nomad client back, and if the client no longer knows the run, stop its container (backlog LOST-ALLOC). ES no longer reports such a run as terminal. Step 5 now ends with a block that asks Docker for the containers of all ES runs, whatever Nomad says about them, because Nomad reports a run as `complete` or `failed` when Docker died under it, and removes a run whose client was away (audit and red-team of PR #265).
- **2026-12-23:** "What is it?" says that a run's status, logs and result stay readable after its artifact is revoked. Step 7 says how to keep an artifact revoked after `-allow-lapse`, and that `in effect` rests on the running ES and `egs.service` being the ones `es.json` describes (RT122-2). No command changed.
- **2026-12-24:** step 5 says that a stopped run on the `agent/v1` profile has 30 seconds to end, not five (PR #287). No step's commands changed.
- **2026-12-24:** `ags.json` and `egs.json` hold no private key any more: AGS and EGS sign through the host's secret store. The notes on both files say what is left to protect. No step's commands changed.
