# Egress Lanes

This page is the contract for what a run may reach over the network: what a
lane is, what a runtime must guarantee before it runs anything on one, and what
the owner configures. It names no runtime, scheduler or firewall product, so
that more than one runtime can meet it.

Three pages belong to it:

- `.docs/system_overview/addons.md` says what ES and an add-on ask each other.
- `.docs/system_overview/model_access_governance.md` is the contract of MAGS,
  the Model Access Governance Service. It is the first add-on, and the way from
  a run to a model API.
- `.docs/system_overview/egress_lanes_on_a_host.md` says how a host keeps
  section 4, items 1 to 6, with the products that run there.

## 1. Status

`scripts/egress_lanes.sh` makes the closed networks and the rules of section 4
on a host and checks them. ES puts a run on the lane that a grant gives it, and
asks the host and the add-on before each start, as sections 4 (item 7), 5 and 6
say. `.docs/execution_lifecycle/contracts.md`, section 5B, has the grants and
what a caller gets when a lane is not ready.

The owner decided the main lines: a run reaches only what its lane lists, the
first lanes reach only a model API, vendor keys stay out of the run, and each run
has a hard spending cap. The rest is design. Section 9 lists what is still open.

The setup of the Remote Supported Host Alpha box does not make the closed
networks yet (`.docs/system_overview/runtime_identity_handoff.md`, section
11.10).

## 2. Terms

- **Egress lane**: a named answer to the question "what can this run reach
  over the network?". The owner lists lanes in ES configuration, and a grant
  rule gives a run at most one.
- **Endpoint**: the one address and port that a lane lets a run reach. A
  service that the owner runs listens there.
- **Runtime**: whatever starts and stops a run for ES on a host.
- **Add-on**: an optional service that ES checks before a run and that may ask
  ES about a run (`.docs/system_overview/addons.md`).
- **Run identity**: a signed value that the runtime gives one run, so that an
  add-on can ask ES which run is calling. It is no workload identity: it opens
  no Vault, and no service takes it as a caller.

## 3. What a lane lets a run reach

- A run without a lane has no network.
- A run on a lane reaches the lane's endpoint and nothing else: no other
  address on the internet or the local network, no service of the host, no other
  run, by name or by address, over any protocol.
- A lane without an endpoint is refused at startup, because a run that should
  reach nothing gets no lane.
- Inside a lane, looking up a name outside it fails, because a lookup can
  carry data out. The run gets the address of its endpoint as a setting.
- No lane reaches everything.
- ES needs no add-on. While one is down or not installed, ES starts and admits
  every run whose lane does not name it.

## 4. What a runtime must guarantee

A runtime may put a run on a lane only when all of the following hold on that
host. Each has a test that tries to break it from inside a run.

1. **Only the endpoint.** Every other connection fails. The test tries at
   least a public address, a public name, each address of the host on every port
   where the host serves something, the workload-zone Vault included, other
   ports at the endpoint's own address, the local network, the metadata
   address that cloud hosts offer, an endpoint of another lane, IPv6, and a
   protocol other than TCP.
2. **No change from inside.** Nothing a run does, as any user it can become,
   changes what it can reach. The test tries item 1 again with sockets bound
   to the lane's interface and, as a user that may, with added addresses and
   routes.
3. **Runs stay apart.** A run cannot reach another run, on its own lane or on
   any other. A runtime that cannot separate two runs on one lane gives each run
   its own copy of the lane. A run has one address on its lane from its start to
   its end, no other run has it meanwhile, and a run cannot send from an address
   that is not its own. Lanes with the same endpoint are one network to the
   runtime, and the same holds between all their runs.
4. **From the first instruction to the last.** The lane is in force before the
   run's first process starts and until its last one has ended. When part of
   the lane fails, the run reaches less, never more.
5. **Only its lanes reach an endpoint, and only its service answers there.**
   Nobody can connect to an endpoint but the runs on the lanes that name it: no
   other run, and no other program of the host. So the service there knows from
   the address where a connection came in what the owner allows it, without
   trusting anything the run sends. And no other program of the host can answer
   in the place of the service, also while that is down, and get what a run
   sends. The test tries both from outside every lane, as a program of the host.
6. **A second wall.** Rules on the host, separate from the code of the service
   at the endpoint and from the lane itself, let a lane reach only its
   endpoint. They also let that service reach only what it needs. For MAGS
   that is public addresses on port 443, the name resolver it uses, the one port
   of ES where it asks about a run, and the one port of its secret store. They
   come before every rule of the host that lets something else through, and are
   in force before the first run after a restart of the host.
7. **Proof before use.** ES can check that the lane is in place as configured,
   and checks it before each run that uses it.

When a check in item 7 fails, ES starts no run on that lane, and reports the
lane as not ready. It treats this as an unavailable dependency and not as a
refused grant. Runs without a network go on. There is no weaker mode and no
setting that skips a check.

## 5. What the owner configures

A lane in `admission_policy.workload_grants.egress_lanes` has a name, its
endpoint and the variables that its runs get:

```json
{
  "name": "claude-coding",
  "endpoints": [
    {"type": "addon", "address": "10.0.0.1:8080", "name": "mags", "scope": "anthropic-coding"}
  ],
  "env": [
    {"type": "static", "name": "ANTHROPIC_BASE_URL", "value": "http://10.0.0.1:8080"},
    {"type": "reference", "name": "ANTHROPIC_API_KEY", "value": "run_identity"}
  ]
}
```

- `endpoints` is required and has exactly one entry. It is a list because
  more than one is a change that may come (section 7).
- Each entry has a `type` and an `address`. The `type` says what listens there
  and which other fields the entry has. The `address` is one private IPv4
  address and one port. ES refuses a public address, a loopback address and a
  name.
- With `addon` it is an add-on. `name` is its entry in `addons`, and `scope` is
  what this lane asks of it (`.docs/system_overview/addons.md`, section 3). ES
  hands the scope on and does not know what it stands for. Two lanes may have
  the same scope. An add-on never learns the name of a lane.
- With `service` it is any other program. It asks ES nothing, and ES asks it
  nothing. The entry has no other field. ES starts a run without knowing
  whether the program works. A run whose program is down reaches less, never
  more.
- `env` lists the environment variables that every run on the lane gets, and
  may be left out. Each has a `type`, a `name` and a `value`, and the `type`
  says how to read the `value`. With `static` it is the text that every run
  gets. With `reference` it names what ES puts in when a run starts. One such
  name exists: `run_identity`, the identity of that run. ES does not know what
  a variable means. It does not compare a static value with the `address` of
  the endpoint: when they differ, the run cannot connect.
- The grant rule does not change: it names a lane, and admission still decides
  in names only.
- ES holds no list of model APIs, models or prices, and has no setting for
  them. They are settings of the add-on.

ES startup refuses:

- a lane with no entry in `endpoints`, or with more than one;
- an endpoint whose `type` is neither `addon` nor `service`, and one that
  lacks a field of its type or has a field of another;
- an endpoint that names an add-on that `addons` does not list;
- a variable that is listed twice, that ES or the runtime sets itself, or whose
  name is not a portable one;
- a variable without one of these three fields, or with a `type` that is
  neither `static` nor `reference`;
- a static value with `${` in it, because the runtime would put something else
  there;
- a `reference` to anything but `run_identity`, and one on a lane whose
  endpoint is not an `addon`, because nobody could then ask what the identity
  is;
- `reaches_workload_vault`, with any value. Lanes had this field before they had
  an endpoint. No run on a lane reaches the workload-zone Vault, so none gets a
  workload identity.

A run whose request sets a variable of its lane itself is refused with
`400 invalid_request`. The owner's list may hold variables that a caller may
never set, such as the address and the key of a client program.

ES refuses a grant rule that gives a lane to another runtime profile than
`agent/v1`, because a run on the default profile gets a workload identity. And it
refuses one that gives a lane with an add-on to a runtime profile that does not
keep both of these:

- The owner limits the run time, because the answer of ES about a run names its
  end.
- No process of the run can reach the scheduler, also not through a socket or a
  file that the scheduler puts into the run by itself, because the scheduler may
  accept the run identity.

## 6. What the run sees

- The variables of its lane, and nothing else about the lane.
- The run holds no vendor key. The run identity is worth nothing at a vendor,
  and an add-on accepts it only at the address of the scope that ES names for
  the run.
- Every process in the run can use the run identity. What the add-on allows the
  run, not secrecy inside the run, limits what the identity can do.
- The connection from the run to the endpoint is plain HTTP and stays on one
  host.
  A runtime in which it would cross a network must encrypt it, which is a
  change to this contract.

## 7. When a run needs to reach something else

A run that needs something outside the host, other than a model API, is a change
to this contract, with its own design and red-team. Two events bring the
question of a general filtering proxy at an endpoint back to the owner:

- a run needs something outside the host other than a model API;
- the red-team of MAGS asks for one.

A lane with more than one endpoint is such a change too, because the lookup
answers one add-on for each run.

The workload-zone Vault is no endpoint for runs. So no run on a lane gets a
workload identity, and no runtime profile that needs a credential can run on
one. How ES gives such a run its secrets without Vault is a design of its own.

## 8. What a lane does not stop

- Data can leave through the endpoint. A run can write anything it can read
  into a request to the service there.
- A runtime may answer the names of the runs on a lane. A run can then learn
  which other runs share its lane, but still cannot connect to them.
- A lane does not protect against someone who controls the host.

## 9. Still open

These are settled by the change that needs them:

- how the add-on and the scope of a run get into the decision record, which has
  the lane already (`.docs/execution_lifecycle/contracts.md`, section 5C), and
  how all three get into the run record, beside the run's submitter;
- how a run on a lane is delivered by a reliable submit.
