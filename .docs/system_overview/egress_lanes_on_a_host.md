# Egress Lanes on a Host

This page says how `scripts/egress_lanes.sh` keeps what
`.docs/system_overview/egress_lanes.md`, section 4, asks of a runtime, items 1
to 6, on a Linux host with Docker. That page is the contract; this one names
the products. ES does not use the lanes yet (WI-4d), and the tool is not part of
the setup of the Remote Alpha box yet (WI-4e).

## 1. Two walls

**The network.** For each endpoint there is one Docker network without a way
out. The endpoint is the host's own address on it. Lanes with the same endpoint
share the network. Docker lets no run on it connect to another one, and answers
no lookup of a name outside it.

That alone is not enough. On such a network a run reaches every port that the
host serves at the endpoint's address, and every program of the host reaches the
endpoint.

**The rules.** One nftables table, `es_egress_lanes`, comes before the rules of
Docker and of every other firewall. A packet that it drops is gone, whatever the
others say. It keeps these, also without Docker's own walls:

- From the bridge of an endpoint, only connections to that endpoint come in.
  Every other IP packet that arrives there is dropped, and none is forwarded
  from or to it. The host still answers ARP, so a run can find out which
  addresses the host has.
- Nothing connects to an endpoint from anywhere else, a program of the host
  included, and root too.
- No frame passes from one run to another.
- A connection to an endpoint opens only with an answer from the account of its
  service, and only a connection that opened so carries anything, in either
  direction. So no other program can wait there in its place, for example while
  the service is down, and collect what the runs send. All it can do is keep the
  service from starting, by listening there first. While nobody listens, a run
  is refused at once.
  The service has to open that address itself, as its account. A socket that
  root opened for it, such as one of a systemd socket unit, answers nobody.
  While its queue of new connections is full, further ones wait.
- The account of the service opens connections only to the host's name
  resolvers, to port 443 of public addresses, and to the ports at `127.0.0.1`
  that its settings name.

`TestEgressLanesHoldAsRoot` tries this with real connections, with both walls
and with the rules alone. It does not try a socket that root opened, a full
queue of the service, or ARP. The same tries on the Remote Alpha box, against
everything that it serves, come with WI-4e.

A table can drop what another one accepts, but not the other way round. A host
firewall that drops what comes in from unknown bridges has to let these bridges
through, and may leave the decision to this table.

## 2. Settings

`/etc/execution-substrate/egress-lanes.json` belongs to root:

```json
{
  "schema": {"name": "execution-substrate.egress-lanes", "version": "v1"},
  "services": [
    {
      "account": "mags",
      "endpoints": [{"address": "10.231.0.1", "port": 8080, "subnet": "10.231.0.0/24"}],
      "local_ports": [8200, 8445]
    }
  ]
}
```

- `account` is the user that the service runs as. It has to exist, cannot be
  root, and runs nothing else, because the rules know the service by it. For the
  same reason it has no line in `/etc/subuid`, and the unit of the service sets
  `NoNewPrivileges=yes`: no program that the service starts may become another
  user. Nor may another account become this one, so no line there holds its
  number.
- `endpoints` are the addresses where the service listens for runs. Each has a
  private network of its own, from `/16` to `/29`, which nothing else on the
  host or around it uses.
- `local_ports` are the ports at `127.0.0.1` that the service may reach, such as
  the one of ES where it asks about a run and the one of its secret store.

## 3. Commands

- `apply` brings the host to the settings and can be repeated. It loads the
  rules first and makes the networks after them. It changes no network that a
  run uses: it says so and stops, and the old rules stay in force.
- `check` changes nothing. It compares the rules in the kernel with what the
  kernel makes of the settings, and each network with its settings. More than
  one can run at the same time. While one runs, `apply` and `remove` stop
  before they change anything. Only root can open the lock for that,
  `/run/execution-substrate-egress-lanes.lock`.
- `remove` takes the networks, the rules and the unit away again.

The unit `execution-substrate-egress-lanes.service` loads the rules when the
host starts, before Docker and Nomad. `nftables.service` empties every table of
the host when it starts, reloads or stops. So `apply` gives that unit an
addition that loads the rules of the lanes again right after.

## 4. What it relies on

- A run has neither `NET_ADMIN` nor `NET_RAW`. ES gives neither to any run. With
  `NET_ADMIN` a run could take the address of another run on its network. What
  it can reach would stay the same.
- Docker is version 26 or newer. Some older releases ask the host's resolver for
  a run on a closed network (CVE-2024-29018). No rule here can see that, because
  Docker itself asks. `apply` and `check` refuse an older one.
- Nobody starts, stops, reloads or restarts `nftables.service` while a run is
  going. On Ubuntu, an update of the package `nftables` restarts it where it is
  on. Between the moment when it empties all tables and the one when the rules
  of the lanes are back, `check` says that they are missing, and a run reaches
  more, not less. This is the exception to item 4 of the contract's section 4.
  - A run can reach the other runs on its network, the other ports of the host
    at its endpoint and at the host's other addresses, and the endpoints of
    other lanes. It still has no way to another machine or to a run on another
    network.
  - Programs of the host and containers on no lane can reach the endpoint. A
    program of the host can answer there, and gets what a run sends in that
    moment.
  - Once the rules are back, a connection that began in that moment carries
    nothing more, also one to the service. Older ones to the service go on.
  - The rules of Docker were emptied too, and come back only when Docker starts
    again. Until then the rules of the lanes hold alone, `check` does not say
    so, and `apply` can make no network.
- Two settings of the kernel are as Linux ships them, because what they open
  passes no rule. `apply` and `check` refuse a host where one of them differs.
  TCP Fast Open is off for servers (`net.ipv4.tcp_fastopen`). With it, the first
  bytes of a run could arrive before any answer leaves. And the host takes no
  further addresses from the other side of an MPTCP connection (`ip mptcp
  limits`, `add_addr_accepted 0`). With them, the kernel connects to an address
  that the other side names, also for the service.
- No other tool of the host changes the mark of a connection to an endpoint (`ct
  mark`). The rules know by it which ones the service opened. Where the mark is
  lost, the connection carries nothing more.
- `/etc/subuid` is where the host keeps who may take which user numbers. The
  tool does not see those that come from a directory (`subid` in
  `/etc/nsswitch.conf`).
- The host's resolvers are those in `/etc/resolv.conf` at the time of `apply`.
  When they change, the service cannot ask the new ones until `apply` runs
  again, and `check` says that the rules differ.
- Who is root on the host can take everything here away, for example with
  `nft flush ruleset`. `check` finds that. It is the check that the contract
  asks for before each run (section 4, item 7).
