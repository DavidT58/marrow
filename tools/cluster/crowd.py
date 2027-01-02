#!/usr/bin/env python3
"""A crowd of relays around a few producers, on a private network that looks like a real one.

    crowd.py --marrow PATH [--small] [--relays N] [--producers 5|6] [--cycles N] [--seed N]
             [--slow-rate RATE] [--tx-every S] [--tx-bytes N] [--keep DIR]

Run it under tools/isolate/isolate.py offline. It makes its own user, network, mount and pid
namespaces inside, as cluster.py does: nothing reaches a public network, and keys and databases
are on a tmpfs that goes away with the run.

Network: 6 stock 10.5.3 producers of unequal stake (30, 22, 18, 14, 10, 6 %), 1 s slots, active
slot coefficient 0.05. Each node has a network namespace of its own, with its own address
(11.SIDE.x.y, port 3001) behind a veth link with its own one-way delay of 2 to 30 ms (netem).
So each node has its own source address, sockets and latency, as separate hosts do. Loopback
addresses in one namespace cannot give this: `marrow run` does not bind the source address of
its connections, so all of them would come from 127.0.0.1. The harness routes between the
namespaces, serves the DNS of the lab names and captures each node-to-node segment.

Each pool registers one or two relays (by address and by name) in the ledger. The relays take
the targets and the fetch concurrency of the Prime mainnet, Vector mainnet and Cardano mainnet
configuration files, PeerSharing true, and topology files of their shapes: bootstrap peers,
public roots, useLedgerAfterSlot, local roots (some not trustable) and legacy Producers. 50
relays: Marrow run and serve, stock 10.1.4, 10.5.3 and 11.2.4, and Dingo 0.103.3. One Marrow
and one stock relay have a slow link (--slow-rate).

Events (the choices come from --seed): a cold start of all relays, restarts of random relays,
relays that leave and new ones that join, a split of the crowd by pool stake for 10 minutes, a
stop of all producers for 25 minutes, and epoch changes. Payments with metadata go to random
relays through their node sockets all the time. --small: 12 relays and 15 minutes, with shorter
events. --cycles N: repeat the events of each hour N times.

The tip check runs 150 s after a heal or producer restart (45 s with --small).
The table gives the header delay in steady periods on normal links. The JSON
also counts slow links, late announcements and blocks outside each tip interval.

stdout: one JSON report. stderr: progress and a table by node kind. --keep DIR: the
configurations, topologies, node logs, captured events, samples and the report (never keys).
Exit status: 0 all checks pass, 1 a check fails, 125 the harness fails.
"""

import argparse
import collections
import concurrent.futures
import ctypes
import dataclasses
import fcntl
import hashlib
import heapq
import itertools
import json
import mmap
import multiprocessing
import os
import random
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "reference"), str(HERE.parent / "sync")]
import cluster  # noqa: E402  genesis, processes, pinned inputs and signals of a private network
import nodes  # noqa: E402  the Dingo settings of the sync lab
import peers  # noqa: E402  CBOR, block facts and chain observers
import reference  # noqa: E402  the pinned stock releases

MOUNT_MARK = "MARROW_CROWD_RUN"  # inside the namespaces: the folder for the run's tmpfs
MAGIC = 4242
F = 0.05
PORT, METRICS = 3001, 12798
HARNESS = "11.255."  # addresses of the harness: DNS, the followers and the veth gateways
DNS = "11.255.0.1"
SILENT = "11.255.0.2"  # an upstream that answers and then never sends a header
LONE = 2  # the pool whose producer stays up, without its keys, while all producers stop
STOCK = ("10.1.4", "10.5.3", "11.2.4")
CLI_RELEASE = "11.2.4"  # asks every kind of node for its tip and stake distribution
KINDS = ("marrow-run", "marrow-serve", "stock-10.1.4", "stock-10.5.3", "stock-11.2.4", "dingo")
POOL_KINDS = ("marrow-run", "stock-10.5.3", "marrow-serve", "stock-11.2.4", "marrow-run",
              "marrow-serve", "stock-10.1.4", "marrow-run", "marrow-serve", "marrow-run")
# The topology styles of the community relays of each kind. "vector" is a legacy Producers file,
# which only node 10 and `marrow run` read.
STYLES = {"marrow-run": ("prime", "vector", "cardano", "local"),
          "marrow-serve": ("prime", "cardano", "local"), "stock-10.1.4": ("vector", "prime"),
          "stock-10.5.3": ("prime", "local", "cardano"), "stock-11.2.4": ("cardano", "local"),
          "dingo": ("prime", "local", "cardano")}
JOINER_KINDS = ("marrow-run", "marrow-serve", "stock-10.5.3", "marrow-run")
WEIGHTS = (30, 22, 18, 14, 10, 6)
UNTRUSTING = {2, 5}  # pools whose relays do not mark their producer trustable
BOOTSTRAPPED = {0, 2, 5}  # pools whose relays use bootstrap peers
# The configuration file whose targets and concurrency each style takes.
OFFICIAL = {"prime": "prime-mainnet", "local": "prime-mainnet", "pool": "prime-mainnet",
            "backbone": "prime-mainnet", "vector": "vector-mainnet", "cardano": "cardano-mainnet"}
STOCK_TARGETS = {"TargetNumberOfRootPeers": 60, "TargetNumberOfKnownPeers": 150,
                 "TargetNumberOfEstablishedPeers": 30, "TargetNumberOfActivePeers": 20}
PRODUCER_TARGETS = {"TargetNumberOfRootPeers": 4, "TargetNumberOfKnownPeers": 4,
                    "TargetNumberOfEstablishedPeers": 4, "TargetNumberOfActivePeers": 4,
                    "TargetNumberOfKnownBigLedgerPeers": 0,
                    "TargetNumberOfEstablishedBigLedgerPeers": 0,
                    "TargetNumberOfActiveBigLedgerPeers": 0}
NETEM_LIMIT, SLOW_LIMIT = 10000, 1000  # packets that a link queues
GENESIS_LEAD = 45  # seconds from the genesis to slot 0: files and producers start in between
PIPELINE = 50  # ChainSync requests of a follower in flight
SAMPLE_EVERY = 10
TICKS = os.sysconf("SC_CLK_TCK")
CHAIN_SYNC, BLOCK_FETCH, TX_SUBMISSION, KEEP_ALIVE, PEER_SHARING = 2, 3, 4, 8, 10
PARSED = (CHAIN_SYNC, BLOCK_FETCH, TX_SUBMISSION, KEEP_ALIVE, PEER_SHARING)
PROTOCOL_NAMES = {0: "handshake", 2: "chainsync", 3: "blockfetch", 4: "txsubmission",
                  8: "keepalive", 10: "peersharing"}
SEQUENCE = 0xFFFFFFFF
LAG_GOAL = 5.0  # seconds: a relay has a block in time when it announces it this soon
GROWTH_RSS_MB, GROWTH_FDS, GROWTH_CONNS = 64, 32, 16
WARM_UP = 3600  # seconds in which the peer counts of every node kind still rise to their targets


def log(message):
    try:
        print(f"crowd {time.strftime('%T')}: {message}", file=sys.stderr, flush=True)
    except OSError:
        pass


def sh(*argv, netns=None, text=None):
    """Run a network tool; `netns` runs it inside that network namespace."""
    if netns:
        argv = ("nsenter", f"--net={netns}", "--", *argv)
    result = subprocess.run(argv, input=text, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise cluster.Failure(f"{' '.join(map(str, argv))}: {result.stderr.strip()[-500:]}")
    return result.stdout


def new_netns():
    """A file descriptor of a new network namespace."""
    held = []

    def make():
        os.unshare(os.CLONE_NEWNET)  # this thread only
        held.append(os.open("/proc/thread-self/ns/net", os.O_RDONLY))

    thread = threading.Thread(target=make)
    thread.start()
    thread.join()
    if not held:
        raise cluster.Failure("cannot make a network namespace")
    return held[0]


def side_of(ip):
    """1 or 2: the side of the split; 0 for the harness."""
    return 1 if ip.startswith("11.1.") else 2 if ip.startswith("11.2.") else 0


# The layout of the crowd


@dataclasses.dataclass
class Spec:
    name: str
    kind: str
    role: str  # producer, backbone, pool, community or joiner
    style: str  # producer, backbone, pool, prime, vector, cardano or local
    side: int
    ip: str
    delay: float  # seconds, one way, of its link
    pool: int | None = None
    slow: bool = False
    registered: str | None = None  # "ip" or "name" in the pool registration
    local: list = dataclasses.field(default_factory=list)  # (name, trustable)
    public: list = dataclasses.field(default_factory=list)
    bootstrap: list = dataclasses.field(default_factory=list)
    ledger_slot: int = -1
    silent: bool = False  # has the silent upstream as a local root


def mix(n):
    """How many of n relays are of each kind: about 72 % Marrow, half run and half serve."""
    few = max(1, round(0.06 * n))
    counts = {"stock-10.1.4": few, "stock-10.5.3": max(2, round(0.1 * n)), "stock-11.2.4": few,
              "dingo": few}
    marrow = n - sum(counts.values())
    if marrow < 4:
        raise ValueError(f"{n} relays are too few")
    counts["marrow-run"], counts["marrow-serve"] = (marrow + 1) // 2, marrow // 2
    return {kind: counts[kind] for kind in KINDS}


def minority(weights, share=0.3):
    """The pools of the smaller side of the split: two or more whose stake is nearest to `share`."""
    total = sum(weights)
    subsets = (c for size in range(2, len(weights) // 2 + 1)
               for c in itertools.combinations(range(len(weights)), size))
    return set(min(subsets, key=lambda c: abs(sum(weights[i] for i in c) / total - share)))


def layout(relays, producers, seed, joiners, late_slot):
    """The nodes of the crowd: kinds, addresses, links, delays and topologies."""
    rng = random.Random(seed)
    far = minority(WEIGHTS[:producers])
    specs = []

    def node(name, kind, role, style, side, **more):
        ip = f"11.{side}.{0 if role == 'producer' else 1}.{len(specs) + 1}"
        specs.append(Spec(name, kind, role, style, side, ip, rng.uniform(0.002, 0.03), **more))

    for i in range(producers):
        node(f"producer{i + 1}", "stock-10.5.3", "producer", "producer", 2 if i in far else 1,
             pool=i)
    counts, numbers = mix(relays), itertools.count(1)
    for side in (1, 2):  # the bootstrap relays, one on each side
        counts["stock-10.5.3"] -= 1
        node(f"r{next(numbers):02}", "stock-10.5.3", "backbone", "backbone", side)
    order = itertools.cycle(POOL_KINDS)
    for j in range(min(2 * producers, max(producers, round(relays / 5)))):
        # One stock node of each release stays for the community.
        for _ in POOL_KINDS:
            kind = next(order)
            if counts[kind] > (1 if kind.startswith("stock") else 0):
                break
        else:
            raise ValueError(f"{relays} relays are too few for the pool relays")
        counts[kind] -= 1
        pool = j % producers
        node(f"r{next(numbers):02}", kind, "pool", "pool", 2 if pool in far else 1, pool=pool,
             registered="name" if j % 3 == 1 else "ip")
    styles = {kind: itertools.cycle(values) for kind, values in STYLES.items()}
    while any(counts.values()):
        for kind in KINDS:
            if counts[kind]:
                counts[kind] -= 1
                on_one = sum(s.side == 1 for s in specs if s.role != "producer")
                on_two = sum(s.side == 2 for s in specs if s.role != "producer")
                node(f"r{next(numbers):02}", kind, "community", next(styles[kind]),
                     1 if on_one <= on_two else 2)
    for i in range(joiners):
        node(f"r{next(numbers):02}", JOINER_KINDS[i % len(JOINER_KINDS)], "joiner",
             ("prime", "cardano")[i % 2], 1 + i % 2)
    community = [s for s in specs if s.role == "community"]
    for wanted in (("marrow-serve", "marrow-run"), ("stock-10.5.3", "stock-11.2.4", "stock-10.1.4")):
        first = next((s for kind in wanted for s in community if s.kind == kind), None)
        if first:
            first.slow = True
    links(specs, producers, rng, late_slot)
    probes(specs)
    return specs


def links(specs, producers, rng, late_slot):
    """Fill the topology of each spec."""
    by_pool = [[s for s in specs if s.role == "pool" and s.pool == i] for i in range(producers)]
    registered = [s for s in specs if s.role == "pool"]
    backbones = [s.name for s in specs if s.role == "backbone"]
    community = [s for s in specs if s.role == "community"]
    trust = itertools.cycle((True, False))
    bootstrapped = itertools.cycle((True, False))
    for s in specs:
        if s.role == "producer":
            s.local = [(r.name, True) for r in by_pool[s.pool]]
        elif s.role == "pool":
            s.local = [(specs[s.pool].name, s.pool not in UNTRUSTING)]
            s.public = [by_pool[(s.pool + step) % producers][0].name for step in (1, 2)]
            s.bootstrap = backbones if s.pool in BOOTSTRAPPED else []
            s.ledger_slot = 0
        elif s.role == "backbone":
            near = [r.name for r in registered if r.side == 1]
            far = [r.name for r in registered if r.side == 2]
            s.public = list(dict.fromkeys(
                (rng.choice(near), rng.choice(far), rng.choice(registered).name)))
            s.ledger_slot = 0
        else:
            picks = [r.name for r in rng.sample(registered, 2)]
            if s.style == "vector":
                s.public = picks
            elif s.style == "prime":
                s.bootstrap, s.public, s.ledger_slot = backbones, picks, 0
            elif s.style == "cardano":
                s.bootstrap, s.ledger_slot = backbones, late_slot
            else:
                other = rng.choice([c for c in community if c is not s and not c.slow])
                s.local, s.public = [(other.name, next(trust))], picks
                s.bootstrap, s.ledger_slot = backbones if next(bootstrapped) else [], 0


def probes(specs):
    """The actors of the two peer faults that the events alone cannot show. Some relays get the
    silent upstream. Some community relays with bootstrap peers get the lone producer as a root
    that is not trustable, so that stock relays are controls of the relays of its own pool."""
    community = [s for s in specs if s.role == "community" and s.style != "vector" and not s.slow]
    lone, chosen = specs[LONE], set()
    for kind in ("marrow-run", "stock-10.5.3", "stock-11.2.4"):
        spec = next((s for s in community
                     if s.kind == kind and s.bootstrap and s.side == lone.side), None)
        if spec:
            spec.local.append((lone.name, False))
            chosen.add(spec.name)
    for kind, number in zip(KINDS, (2, 2, 1, 1, 1, 1)):
        for spec in [s for s in community if s.kind == kind and s.name not in chosen][:number]:
            spec.silent = True


def schedule(small, cycles):
    """(k, epoch length in slots, [(seconds after slot 0, event)]). A stop of all producers must
    be shorter than the 3k/f slots within which they can forge again, the split shorter than k
    blocks on its smaller side, and the epoch longer than the 4k/f slots that Dingo demands."""
    if small:
        events = [(60, "start"), (90, "load"), (210, "restart"), (270, "churn"), (330, "split"),
                  (420, "heal"), (540, "stop"), (660, "resume"), (840, "drain"), (900, "end")]
        return 6, 560, events
    events = [(120, "start"), (150, "load")]
    for cycle in range(cycles):
        base = 120 + cycle * 3600
        # The first epoch boundary (slot 2500) falls in the steady span after the stop.
        events += [(base + 300, "restart"), (base + 420, "churn"), (base + 540, "stop"),
                   (base + 2040, "resume"), (base + 2580, "split"), (base + 3180, "heal")]
    end = 120 + cycles * 3600
    events += [(end - 120, "drain"), (end, "end")]
    return 30, 2500, events


def topology_of(spec, specs):
    """The topology file of a node; `specs` by name."""
    def point(name):
        target = specs[name]
        by_name = spec.role != "producer" and target.role != "producer"
        return {"address": f"{name}.crowd.test" if by_name else target.ip, "port": PORT}

    if spec.style == "vector":
        return {"Producers": [{"addr": f"{n}.crowd.test", "port": PORT, "valency": 1}
                              for n in spec.public]}
    local = []
    for trustable in (True, False):
        if names := [n for n, t in spec.local if t == trustable]:
            local.append({"accessPoints": [point(n) for n in names], "advertise": False,
                          "trustable": trustable, "hotValency": len(names),
                          "warmValency": len(names)})
    if spec.silent:
        local.append({"accessPoints": [{"address": SILENT, "port": PORT}], "advertise": False,
                      "trustable": False, "hotValency": 1, "warmValency": 1})
    public = [{"accessPoints": [point(n) for n in spec.public], "advertise": True, "valency": 1}
              ] if spec.public else []
    return {"localRoots": local, "publicRoots": public,
            "bootstrapPeers": [point(n) for n in spec.bootstrap] or None,
            "useLedgerAfterSlot": spec.ledger_slot}


def registration(spec):
    if spec.registered == "name":
        return {"single host name": {"dnsName": f"{spec.name}.crowd.test", "port": PORT}}
    return {"single host address": {"IPv4": spec.ip, "port": PORT}}


def weigh(shelley, pools, weights):
    """Give the delegators of each pool of the genesis funds in proportion to its weight."""
    funds, delegators = shelley["initialFunds"], collections.defaultdict(list)
    for address in funds:
        if len(address) == 114:  # a base address: header, payment and stake key hashes
            if pool := shelley["staking"]["stake"].get(address[58:]):
                delegators[pool].append(address)
    total = sum(funds[a] for held in delegators.values() for a in held)
    for pool, weight in zip(pools, weights):
        for address in delegators[pool]:
            funds[address] = total * weight // (sum(weights) * len(delegators[pool]))


def official_settings(files):
    """The targets and concurrency of each configuration file ({profile: path})."""
    out = {}
    for name, path in files.items():
        text = path.read_text()
        if path.suffix == ".json":
            found = {}

            def walk(value):
                for key, item in value.items() if isinstance(value, dict) else ():
                    if key.startswith(("TargetNumberOf", "MaxConcurrency")):
                        found[key] = item
                    walk(item)

            walk(json.loads(text))
        else:
            found = {key: int(value) for key, value in
                     re.findall(r"(?m)^(TargetNumberOf\w+|MaxConcurrency\w+):\s*(\d+)", text)}
        out[name] = found
    return out


# The capture


def block_hash(wrapped):
    """The hash of the header of a block [era, [header, ...]], without its bodies."""
    _, _, at = peers.head(wrapped, 0)
    _, at = peers.decode(wrapped, at)
    _, _, at = peers.head(wrapped, at)
    _, end = peers.decode(wrapped, at)
    return peers.blake2b(wrapped[at:end]).hex()


def transaction_id(entry):
    """The id of a transaction [era, #6.24(transaction)] of TxSubmission."""
    raw = entry[1][2]
    start, end = peers.elements(raw)[0]
    return peers.blake2b(raw[start:end]).hex()


def shared_address(entry):
    """[address as stock reads it, address with the bytes reversed, port] of a PeerSharing
    address [0, word32, port] or [1, four word32, port]."""
    if entry[0] != 0:
        return ["ipv6", "ipv6", entry[-1]]
    return [socket.inet_ntoa(entry[1].to_bytes(4, "little")),
            socket.inet_ntoa(entry[1].to_bytes(4, "big")), entry[2]]


class Stream:
    """One direction of a TCP connection: its mux segments and mini-protocol messages."""

    __slots__ = ("nxt", "pending", "mux", "protocols", "broken", "hot", "warm")

    def __init__(self):
        self.nxt, self.pending, self.broken = None, {}, False
        self.mux, self.protocols = bytearray(), {}
        self.hot = self.warm = False  # this side runs ChainSync or KeepAlive as initiator


class Connection:
    __slots__ = ("id", "client", "server", "streams", "closed")

    def __init__(self, number, client, server):
        self.id, self.client, self.server, self.closed = number, client, server, False
        self.streams = {client: Stream(), server: Stream()}


class Dissector:
    """Turn the captured segments of node-to-node connections into events (a list per event,
    the kind first). `dropped(time, source, destination)`: the network drops the segment."""

    def __init__(self, emit, dropped=lambda t, src, dst: False):
        self.emit, self.dropped = emit, dropped
        self.links, self.count = {}, 0
        self.announced, self.headers, self.blocks = set(), set(), set()
        self.totals = collections.Counter()  # (address, "rx" or "tx", protocol): bytes

    def packet(self, t, src, sport, dst, dport, seq, flags, payload):
        if self.dropped(t, src, dst):
            return
        one, two = (src, sport), (dst, dport)
        key = (one, two) if one < two else (two, one)
        link = self.links.get(key)
        if flags & 0x12 == 0x02:  # SYN: a new connection
            if link:
                self.end(t, link, "reopened")
            self.count += 1
            link = self.links[key] = Connection(self.count, one, two)
            link.streams[one].nxt = seq + 1 & SEQUENCE
            self.emit(["o", t, link.id, src, sport, dst, dport])
            return
        if link is None:  # opened before the capture
            if not payload:
                return
            self.count += 1
            client, server = (one, two) if dport == PORT else (two, one)
            link = self.links[key] = Connection(self.count, client, server)
            self.emit(["o", t, link.id, client[0], client[1], server[0], server[1]])
        stream = link.streams[one]
        if flags & 0x02:  # SYN-ACK
            stream.nxt = seq + 1 & SEQUENCE
            return
        if payload and not stream.broken:
            self.segment(t, link, src, dst, stream, seq, payload)
        if flags & 0x05:  # FIN or RST
            self.end(t, link, "rst" if flags & 0x04 else "fin")

    def end(self, t, link, why):
        if link.closed:
            return
        link.closed = True
        self.emit(["c", t, link.id, why])
        for (host, port), stream in link.streams.items():
            if stream.hot:
                other = link.server if (host, port) == link.client else link.client
                self.emit(["h", t, link.id, host, other[0], 0])
                stream.hot = False

    def segment(self, t, link, src, dst, stream, seq, payload):
        if stream.nxt is None:
            stream.nxt = seq
        offset = seq - stream.nxt & SEQUENCE
        if 0 < offset < 0x80000000:  # ahead: keep it until the gap fills
            stream.pending[seq] = payload
            if len(stream.pending) > 2048:
                stream.broken = True
                self.emit(["gap", t, link.id, src])
            return
        if offset:  # a retransmission
            old = SEQUENCE + 1 - offset
            if old >= len(payload):
                return
            payload = payload[old:]
        while payload:
            stream.nxt = stream.nxt + len(payload) & SEQUENCE
            self.mux(t, link, src, dst, stream, payload)
            payload = stream.pending.pop(stream.nxt, None)

    def mux(self, t, link, src, dst, stream, payload):
        data = stream.mux
        data += payload
        while len(data) >= 8 and len(data) >= (size := 8 + (data[6] << 8 | data[7])):
            number = data[4] << 8 | data[5]
            mode, protocol = number >> 15, number & 0x7FFF
            self.totals[src, "tx", protocol] += size
            self.totals[dst, "rx", protocol] += size
            if protocol in PARSED:
                messages = stream.protocols.get((mode, protocol))
                if messages is None:
                    messages = stream.protocols[mode, protocol] = bytearray()
                messages += data[8:size]
                self.messages(t, link, src, dst, stream, mode, protocol, messages)
            del data[:size]

    def messages(self, t, link, src, dst, stream, mode, protocol, data):
        while data:
            try:
                if protocol == BLOCK_FETCH and data.startswith(peers.MSG_BLOCK):
                    _, length, at = peers.head(data, 4)  # a long body: its length first
                    if len(data) < at + length:
                        return
                    block = bytes(data[at:at + length])
                    del data[:at + length]
                    if mode:
                        self.body(t, src, dst, block)
                    continue
                message, end = peers.decode(data)
                del data[:end]
                self.message(t, link, src, dst, stream, mode, protocol, message)
            except peers.Truncated:
                return
            except (ValueError, TypeError, IndexError, KeyError):
                data.clear()
                self.emit(["gap", t, link.id, src])

    def message(self, t, link, src, dst, stream, mode, protocol, message):
        if protocol == CHAIN_SYNC:
            if mode:
                if message[0] == 2:
                    self.header(t, src, message[1])
            elif (hot := message[0] != 7) != stream.hot:
                stream.hot = hot
                self.emit(["h", t, link.id, src, dst, int(hot)])
        elif protocol == KEEP_ALIVE and not mode and not stream.warm:
            stream.warm = True
            self.emit(["w", t, link.id, src, dst])
        elif protocol == TX_SUBMISSION and not mode and message[0] == 3:
            self.emit(["x", t, link.id, src, dst, [transaction_id(e) for e in message[1]]])
        elif protocol == PEER_SHARING and not mode and message[0] == 0:
            self.emit(["q", t, src, dst, message[1]])
        elif protocol == PEER_SHARING and mode and message[0] == 1:
            self.emit(["s", t, src, dst, [shared_address(a) for a in message[1]]])

    def header(self, t, src, content):
        raw = content[1][2]  # [era, #6.24(header)]
        digest = peers.blake2b(raw).hex()
        if (src, digest) not in self.announced:
            self.announced.add((src, digest))
            self.emit(["a", t, src, digest])
        if digest not in self.headers:
            self.headers.add(digest)
            facts = peers.header_info(raw)
            self.emit(["H", digest, facts["slot"], facts["block"], facts["issuer"]])

    def body(self, t, src, dst, block):
        digest = block_hash(block)
        self.emit(["b", t, dst, src, digest])
        if digest not in self.blocks:
            self.blocks.add(digest)
            facts = peers.block_info(block)
            self.emit(["B", digest, facts["slot"], facts["block"], facts["txs"]])

    def flush(self, t):
        if self.totals:
            self.emit(["n", t, [[*key, size] for key, size in self.totals.items()]])
            self.totals.clear()


class Ring:
    """A TPACKET_V3 capture of the node-to-node segments that enter the harness from the nodes
    (not its own): segments with data, and SYN, FIN and RST."""

    BLOCK, BLOCKS = 1 << 20, 128

    def __init__(self):
        sock = self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM,
                                           socket.htons(0x0800))
        sock.setsockopt(263, 10, 2)  # SOL_PACKET, PACKET_VERSION, TPACKET_V3
        sock.setsockopt(263, 5, struct.pack("7I", self.BLOCK, self.BLOCKS, 2048,  # PACKET_RX_RING
                                            self.BLOCK * self.BLOCKS // 2048, 50, 0, 0))
        self.map = mmap.mmap(sock.fileno(), self.BLOCK * self.BLOCKS, mmap.MAP_SHARED,
                             mmap.PROT_READ | mmap.PROT_WRITE)
        self.filter(PORT)
        self.poll, self.index = select.poll(), 0
        self.poll.register(sock, select.POLLIN)

    def filter(self, port):
        """Classic BPF: not outgoing, TCP, from or to `port`, with data or SYN, FIN or RST."""
        def ins(code, jt, jf, k):
            return struct.pack("HBBI", code, jt, jf, k & 0xFFFFFFFF)

        ldh, ldb, ldh_x, ldb_x, ldx_msh = 0x28, 0x30, 0x48, 0x50, 0xB1
        jeq, jgt, jset, ret = 0x15, 0x25, 0x45, 0x06
        program = [
            ins(ldh, 0, 0, -0x1000 + 4), ins(jeq, 0, 1, 4), ins(ret, 0, 0, 0),  # outgoing
            ins(ldb, 0, 0, 9), ins(jeq, 1, 0, 6), ins(ret, 0, 0, 0),  # TCP
            ins(ldx_msh, 0, 0, 0), ins(ldh_x, 0, 0, 0), ins(jeq, 3, 0, port),
            ins(ldh_x, 0, 0, 2), ins(jeq, 1, 0, port), ins(ret, 0, 0, 0),
            ins(ldb_x, 0, 0, 13), ins(jset, 9, 0, 0x07),  # FIN, SYN or RST
            ins(ldb_x, 0, 0, 12), ins(0x54, 0, 0, 0xF0), ins(0x74, 0, 0, 2),  # TCP header
            ins(0x0C, 0, 0, 0), ins(0x07, 0, 0, 0),  # X = IP and TCP headers
            ins(ldh, 0, 0, 2), ins(0x1C, 0, 0, 0), ins(jgt, 1, 0, 0),  # data
            ins(ret, 0, 0, 0), ins(ret, 0, 0, 0x40000)]
        code = ctypes.create_string_buffer(b"".join(program))
        self.socket.setsockopt(socket.SOL_SOCKET, 26,  # SO_ATTACH_FILTER
                               struct.pack("HL", len(program), ctypes.addressof(code)))

    def packets(self, timeout_ms):
        """(time, source, port, destination, port, sequence, flags, data) of what is ready."""
        self.poll.poll(timeout_ms)
        ring = self.map
        while True:
            base = self.index * self.BLOCK
            if not struct.unpack_from("I", ring, base + 8)[0] & 1:  # TP_STATUS_USER
                return
            count, offset = struct.unpack_from("II", ring, base + 12)
            at = base + offset
            for _ in range(count):
                following, seconds, nanos, snap = struct.unpack_from("IIII", ring, at)
                ip = at + struct.unpack_from("H", ring, at + 26)[0]  # tp_net
                head = (ring[ip] & 15) * 4
                total = struct.unpack_from(">H", ring, ip + 2)[0] or snap
                sport, dport, seq = struct.unpack_from(">HHI", ring, ip + head)
                data = (ring[ip + head + 12] >> 4) * 4
                yield (seconds + nanos / 1e9, socket.inet_ntoa(ring[ip + 12:ip + 16]), sport,
                       socket.inet_ntoa(ring[ip + 16:ip + 20]), dport, seq,
                       ring[ip + head + 13], ring[ip + head + data:ip + min(total, snap)])
                at += following
            struct.pack_into("I", ring, base + 8, 0)  # TP_STATUS_KERNEL
            self.index = (self.index + 1) % self.BLOCKS

    def lost(self):
        """Segments dropped since the last call."""
        return struct.unpack("III", self.socket.getsockopt(263, 6, 12))[1]


def capture(path, split, ready, stopping):
    """The capture process: segments to events in `path`."""
    for signum in cluster.SIGNALS:
        signal.signal(signum, signal.SIG_IGN)
    ring = Ring()
    with open(path, "w", buffering=1 << 16) as out:
        def emit(event):
            out.write(json.dumps(event, separators=(",", ":")) + "\n")

        def dropped(t, src, dst):
            a, b = side_of(src), side_of(dst)
            return a and b and a != b and split[0] <= t <= split[1]

        dissector = Dissector(emit, dropped)
        ready.set()
        flushed = time.time()
        while True:
            last = stopping.is_set()
            for packet in ring.packets(100):
                dissector.packet(*packet)
            now = time.time()
            if now - flushed >= 10 or last:
                flushed = now
                dissector.flush(now)
                if lost := ring.lost():
                    emit(["loss", now, lost])
                out.flush()
            if last:
                return


# The harness


class Follower(peers.Observer):
    """An Observer that asks ahead (PIPELINE requests) and knows when it has all that the node
    has."""

    caught_up = False

    def follow(self):
        self.caught_up = False
        with socket.socket(socket.AF_INET) as self.sock:
            self.sock.settimeout(0.5)
            self.sock.connect(self.address)
            self.raw, self.streams, self.pinged = bytearray(), {}, time.monotonic()
            self.send(0, [0, {v: [self.magic, True, 0, False] for v in (14, 15)}])
            if (reply := self.receive(0))[0] != 1:
                raise ValueError(f"handshake refused: {reply}")
            self.send(CHAIN_SYNC, [4, self.points()])
            if (reply := self.receive(CHAIN_SYNC))[0] != 5:
                raise ValueError("no intersection")
            asked = 0
            while True:
                while asked < PIPELINE:
                    self.send(CHAIN_SYNC, [0])
                    asked += 1
                message = self.receive(CHAIN_SYNC)
                if message[0] == 1:  # await reply: the answer to this request comes later
                    self.caught_up = True
                    continue
                asked -= 1
                if message[0] == 2:
                    self.forward(message[1])
                elif message[0] == 3:
                    self.backward(message[1])
                else:
                    raise ValueError(f"unexpected ChainSync message {message[0]}")

    def tip(self):
        with self.lock:
            return self.chain[-1] if self.chain else None


class Zone(threading.Thread):
    """The DNS server of the crowd: an A record per lab name, NXDOMAIN for others."""

    def __init__(self, records):
        super().__init__(daemon=True)
        self.records = records
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((DNS, 53))
        self.start()

    def run(self):
        while True:
            query, client = self.socket.recvfrom(4096)
            end, parts = 12, []
            while size := query[end]:
                parts.append(query[end + 1:end + 1 + size])
                end += 1 + size
            address = self.records.get(b".".join(parts).decode(errors="replace").lower())
            record = b""
            if address and query[end + 1:end + 3] == b"\x00\x01":  # an A query
                record = struct.pack(">HHHIH", 0xC00C, 1, 1, 300, 4) + socket.inet_aton(address)
            header = query[:2] + struct.pack(">5H", 0x8180 if address else 0x8183, 1,
                                             bool(record), 0, 0)
            self.socket.sendto(header + query[12:end + 5] + record, client)


class Silent(threading.Thread):
    """An upstream that answers the handshake and KeepAlive, answers the first RequestNext of
    ChainSync with a rollback to the client's point, then MsgAwaitReply, and never sends a
    header. `links` holds [client address, opened, awaiting since or None, closed or None]."""

    def __init__(self, height):
        super().__init__(daemon=True, name="silent")
        self.height, self.links = height, []
        self.socket = socket.create_server((SILENT, PORT))

    def run(self):
        while True:
            try:
                connection, (address, _) = self.socket.accept()
            except OSError:
                return
            entry = [address, time.time(), None, None]
            self.links.append(entry)
            threading.Thread(target=answer, args=(connection, entry, self.height),
                             daemon=True).start()

    def close(self):
        if self.socket.fileno() >= 0:  # the harness closes twice
            self.socket.shutdown(socket.SHUT_RDWR)
            self.socket.close()


def answer(connection, entry, height):
    """Serve one connection of the silent upstream until the client closes it."""
    data, messages, point, requests = bytearray(), collections.defaultdict(bytearray), b"", 0

    def send(protocol, *items):
        payload = peers.prefix(4, len(items)) + b"".join(items)
        connection.sendall(struct.pack(">IHH", 0, protocol | 0x8000, len(payload)) + payload)

    def tip():
        return peers.prefix(4, 2) + point + peers.encode(height())

    with connection:
        try:
            while got := connection.recv(65536):
                data += got
                while len(data) >= 8 and len(data) >= (size := 8 + int.from_bytes(data[6:8])):
                    protocol = int.from_bytes(data[4:6]) & 0x7FFF
                    buffer = messages[protocol]
                    buffer += data[8:size]
                    del data[:size]
                    while buffer:
                        try:
                            message, end = peers.decode(buffer)
                        except peers.Truncated:
                            break
                        raw = bytes(buffer[:end])
                        del buffer[:end]
                        if protocol == 0 and message[0] == 0:  # propose: accept a version
                            version = max((v for v in message[1] if v <= 14),
                                          default=max(message[1]))
                            send(0, peers.encode(1), peers.encode(version),
                                 peers.prefix(4, 4) + peers.encode(MAGIC) + b"\xf4\x00\xf4")
                        elif protocol == KEEP_ALIVE and message[0] == 0:
                            send(KEEP_ALIVE, peers.encode(1), peers.encode(message[1]))
                        elif protocol == CHAIN_SYNC and message[0] == 4:  # find intersect
                            start, stop = peers.elements(raw)[1]
                            first, last = peers.elements(raw[start:stop])[0]
                            point = raw[start + first:start + last]
                            send(CHAIN_SYNC, peers.encode(5), point, tip())
                        elif protocol == CHAIN_SYNC and message[0] == 0:  # request next
                            requests += 1
                            if requests == 1:
                                send(CHAIN_SYNC, peers.encode(3), point, tip())
                            elif requests == 2:
                                send(CHAIN_SYNC, peers.encode(1))
                                entry[2] = time.time()
        except OSError:
            pass
    entry[3] = time.time()


class Member:
    """A node of the crowd and what the harness knows of it."""

    def __init__(self, spec, number, run):
        self.spec, self.number = spec, number
        self.veth, self.gateway = f"c{number}", f"11.255.{number}.1"
        self.folder = run / "nodes" / spec.name
        self.netns, self.node, self.follower = None, None, None
        self.incarnation, self.up, self.unplugged = 0, False, False
        self.forging = True
        # [from, to or None] spans: the process runs; it runs and holds the reference tip.
        self.ran, self.synced = [], []

    def unsync(self, now):
        if self.synced and self.synced[-1][1] is None:
            self.synced[-1][1] = now

    def down(self, now):
        self.up = False
        self.unsync(now)
        if self.ran and self.ran[-1][1] is None:
            self.ran[-1][1] = now
        self.follower.stop()


class Load(threading.Thread):
    """Payments from one wallet to itself, each to a random running relay."""

    def __init__(self, crowd):
        super().__init__(daemon=True, name="load")
        self.crowd, self.rng = crowd, random.Random(crowd.args.seed + 1)
        self.active, self.stopping = threading.Event(), threading.Event()
        self.every = crowd.args.tx_every
        # A payment can wait in the mempools for a whole stop of the producers, so a coin of an
        # accepted payment is never used again.
        self.payments, self.coins, self.spent = [], {}, set()
        self.refreshed, self.next, self.funded = 0.0, 0.0, False

    def cli(self, *argv):
        return self.crowd.cli(*argv)

    def utxo(self, address):
        producer = self.crowd.reference_producer()
        found = json.loads(self.cli("conway", "query", "utxo", "--address", address,
                                    "--output-json", "--socket-path", producer.folder / "node.socket",
                                    "--testnet-magic", MAGIC))
        return {point: entry["value"]["lovelace"] for point, entry in found.items()}

    def sign(self, out, body, key):
        self.cli("conway", "transaction", "sign", "--tx-body-file", body, "--signing-key-file",
                 key, "--testnet-magic", MAGIC, "--out-file", out)
        text = self.cli("conway", "transaction", "txid", "--output-text", "--tx-file", out).strip()
        return json.loads(text)["txhash"] if text.startswith("{") else text

    def submit(self, signed, member, binary=None):
        argv = [binary or self.crowd.cli_bin, "conway", "transaction", "submit", "--tx-file",
                signed, "--socket-path", member.folder / "node.socket", "--testnet-magic",
                str(MAGIC)]
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            return "timeout", ""
        if result.returncode:
            return "refused", result.stderr.strip()[:500]
        return "accepted", ""

    def fund(self):
        """Split the genesis funds into many outputs of the wallet, so that payments do not wait
        for each other."""
        crowd, folder = self.crowd, self.crowd.run / "wallet"
        folder.mkdir()
        self.folder = folder
        genesis = crowd.run / "testnet/utxo-keys/utxo1"
        source = self.cli("conway", "address", "build", "--payment-verification-key-file",
                          genesis / "utxo.vkey", "--testnet-magic", MAGIC).strip()
        self.cli("conway", "address", "key-gen", "--verification-key-file", folder / "pay.vkey",
                 "--signing-key-file", folder / "pay.skey")
        self.address = self.cli("conway", "address", "build", "--payment-verification-key-file",
                                folder / "pay.vkey", "--testnet-magic", MAGIC).strip()
        shelley = json.loads(crowd.genesis["shelley"][0].read_bytes())["protocolParams"]
        metadata = {"674": {"msg": [f"{i:064x}" for i in range(crowd.args.tx_bytes // 68)]}}
        (folder / "metadata.json").write_text(json.dumps(metadata))
        self.fee = shelley["minFeeA"] * (crowd.args.tx_bytes + 700) + shelley["minFeeB"] + 50_000
        deadline = time.time() + 300
        while True:  # the producers take a moment to open their sockets
            try:
                funds = self.utxo(source)
                break
            except (cluster.Failure, subprocess.TimeoutExpired):
                if self.stopping.wait(2) or time.time() > deadline:
                    raise
        point = max(funds, key=funds.get)
        fee = 3_000_000
        each = (funds[point] - fee) // 200
        amounts = [each] * 199 + [funds[point] - fee - 199 * each]
        outputs = [x for amount in amounts for x in ("--tx-out", f"{self.address}+{amount}")]
        self.cli("conway", "transaction", "build-raw", "--tx-in", point, *outputs, "--fee", fee,
                 "--out-file", folder / "split.body")
        self.sign(folder / "split.signed", folder / "split.body", genesis / "utxo.skey")
        # A block of a losing fork takes the transaction with it, so send it again until the
        # outputs are there; a node refuses it while one of its blocks holds it.
        deadline, sent, detail = time.time() + 600, 0.0, ""
        while not self.stopping.wait(2):
            if time.time() - sent > 60:
                status, detail = self.submit(folder / "split.signed", crowd.reference_producer())
                sent = time.time()
                log(f"the funding transaction was {status}")
            try:
                self.coins = self.utxo(self.address)
            except (cluster.Failure, subprocess.TimeoutExpired):
                continue
            if len(self.coins) >= 200:
                self.funded, self.refreshed = True, time.time()
                log("the wallet is funded")
                return
            if time.time() > deadline:
                raise cluster.Failure(f"the funding transaction reached no block: {detail}")

    def pay(self):
        now = time.time()
        if now - self.refreshed > 20:
            try:
                self.coins, self.refreshed = self.utxo(self.address), now
            except (cluster.Failure, subprocess.TimeoutExpired):
                pass  # the producers are stopped
        free = [c for c in self.coins if c not in self.spent]
        # Relays at the tip: one that is behind refuses a payment that spends new outputs.
        targets = [m for m in self.crowd.relays() if m.up and within(m.synced, now)]
        if not free or not targets:
            return
        point, member = self.rng.choice(free), self.rng.choice(targets)
        folder = self.folder
        self.cli("conway", "transaction", "build-raw", "--tx-in", point, "--tx-out",
                 f"{self.address}+{self.coins[point] - self.fee}", "--fee", self.fee,
                 "--metadata-json-file", folder / "metadata.json", "--out-file", folder / "tx.body")
        txid = self.sign(folder / "tx.signed", folder / "tx.body", folder / "pay.skey")
        status, detail = self.submit(folder / "tx.signed", member, self.crowd.cli_of(member))
        if status == "accepted":
            self.spent.add(point)
        self.payments.append({"id": txid, "input": point, "t": round(now - self.crowd.start, 1),
                              "to": member.spec.name, "kind": member.spec.kind,
                              "side": member.spec.side, "status": status,
                              **({"detail": detail} if detail else {})})

    def run(self):
        while not self.active.wait(1):  # the relays connect the producers, so that no fork
            if self.stopping.is_set():  # keeps the funds
                return
        try:
            self.fund()
        except (cluster.Failure, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
            log(f"no payments: {error}")
            return
        while not self.stopping.wait(0.1):
            if not self.active.is_set() or time.time() < self.next:
                continue
            self.next = time.time() + self.every
            try:
                self.pay()
            except (cluster.Failure, OSError, subprocess.SubprocessError, ValueError,
                    KeyError) as error:
                log(f"payment failed: {str(error)[:300]}")


def endpoint(text):
    """(address, port) of an entry of /proc/net/tcp or tcp6."""
    address, port = text.split(":")
    return socket.inet_ntoa(bytes.fromhex(address[-8:])[::-1]), int(port, 16)


def connected(pid):
    """The peer address of each established node-to-node socket of the process's namespace."""
    out = []
    for table in ("tcp", "tcp6"):
        for line in Path(f"/proc/{pid}/net/{table}").read_text().splitlines()[1:]:
            fields = line.split()
            if fields[3] != "01":
                continue
            (_, port), (peer, peer_port) = endpoint(fields[1]), endpoint(fields[2])
            if PORT in (port, peer_port) and not peer.startswith(HARNESS):
                out.append(peer)
    return out


def resources(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return {"rss": round(int(status.split("VmRSS:")[1].split()[0]) / 1024, 1),
            "cpu": (int(stat[11]) + int(stat[12])) / TICKS,
            "fds": len(os.listdir(f"/proc/{pid}/fd"))}


METRIC_NAMES = {"peerselection_cold": "cold", "peerselection_warm": "warm",
                "peerselection_hot": "hot", "peerselection_knownpeers": "known",
                "peerselection_establishedpeers": "established", "blocknum": "block",
                "slotnum": "slot", "connectionmanager_inboundconns": "inbound",
                "connectionmanager_incomingconns": "inbound",
                "connectionmanager_outboundconns": "outbound",
                "connectionmanager_outgoingconns": "outbound", "marrow_bulk_fetch": "bulk",
                "txsinmempool": "mempool"}


def parse_metrics(text):
    """The metrics of METRIC_NAMES, under one name for each stock and Marrow form."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if line.startswith("#") or len(parts) < 2:
            continue
        name = parts[0].split("{")[0].lower().removeprefix("cardano_node_metrics_")
        name = re.sub(r"_(int|real|counter)$", "", name)
        if key := METRIC_NAMES.get(name):
            try:
                out[key] = float(parts[1])
            except ValueError:
                pass
    return out


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def scrape(ip):
    try:
        with OPENER.open(f"http://{ip}:{METRICS}/metrics", timeout=1.5) as reply:
            return parse_metrics(reply.read().decode(errors="replace"))
    except (OSError, ValueError):
        return {}


def share_of(stake):
    """A stake fraction of `query stake-distribution`, as CLI 10 or 11 writes it."""
    if isinstance(stake, dict):
        stake = stake["numerator"] / stake["denominator"]
    return round(stake, 12)


class Sampler(threading.Thread):
    """Samples every SAMPLE_EVERY seconds apart from the event loop, which they would delay."""

    def __init__(self, crowd):
        super().__init__(daemon=True, name="sampler")
        self.crowd, self.stopping = crowd, threading.Event()

    def run(self):
        due = time.time()
        while not self.stopping.wait(max(0, due - time.time())):
            due = max(due + SAMPLE_EVERY, time.time())
            self.crowd.sample(time.time())


class Crowd(cluster.Cluster):
    def __init__(self, args, run, releases, dingo, entry, apex, settings):
        k, epoch, self.timetable = schedule(args.small, args.cycles)
        args.k, args.epoch, args.f, args.magic, args.conway_epoch = k, epoch, F, MAGIC, 0
        super().__init__(args, run, releases["10.5.3"], entry, apex)
        self.releases, self.dingo = releases, dingo
        self.rng = random.Random(args.seed)
        self.settle = 45 if args.small else 150
        self.specs = layout(args.relays, args.producers, args.seed,
                            max(1, round(args.relays / 12)), 150 if args.small else 300)
        self.by_name = {s.name: s for s in self.specs}
        self.members = {s.name: Member(s, i, run) for i, s in enumerate(self.specs, 1)}
        official = official_settings(settings)
        self.settings = {"producer": PRODUCER_TARGETS,
                         **{style: official[name] for style, name in OFFICIAL.items()}}
        self.out = args.keep.resolve() if args.keep else run / "out"
        self.logs = self.out / "logs"
        self.absent = [m for m in self.members.values() if m.spec.role == "joiner"]
        self.queue, self.order = [], itertools.count()
        self.timeline, self.pending, self.reached = [], {}, []
        self.unplugs = []  # (time, address) of each leaver that disappears without a word
        self.crashes, self.agreements, self.stops, self.samples = [], [], [], []
        self.next_progress = 0.0
        self.capture, self.load, self.sampler = None, None, None
        self.silent = None
        self.pool = concurrent.futures.ThreadPoolExecutor(16)

    def relays(self):
        return [m for m in self.members.values() if m.spec.role != "producer"]

    def forgers(self):
        return [m for m in self.members.values() if m.spec.role == "producer"]

    # The network and the files

    def network(self):
        """A network namespace per node, joined to the harness's by a veth link with delay."""
        sh("ip", "link", "set", "lo", "up")
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
        links = [f"addr add {address}/32 dev lo" for address in (DNS, SILENT)]
        queues, inside = [], []
        for member in self.members.values():
            spec = member.spec
            member.netns = f"/proc/{os.getpid()}/fd/{new_netns()}"
            netem = f"netem delay {spec.delay * 1000:.1f}ms limit " + (
                f"{SLOW_LIMIT} rate {self.args.slow_rate}" if spec.slow else str(NETEM_LIMIT))
            links += [f"link add {member.veth} type veth peer name eth0 netns {member.netns}",
                      f"addr add {member.gateway} peer {spec.ip}/32 dev {member.veth}",
                      f"link set {member.veth} up"]
            queues.append(f"qdisc add dev {member.veth} root {netem}")
            inside.append((member, netem))
        sh("ip", "-batch", "-", text="\n".join(links) + "\n")
        sh("tc", "-batch", "-", text="\n".join(queues) + "\n")

        def join(item):
            member, netem = item
            spec = member.spec
            sh("sh", "-c", f"ip -batch - && tc qdisc add dev eth0 root {netem}", netns=member.netns,
               text=(f"link set lo up\naddr add {spec.ip} peer {member.gateway}/32 dev eth0\n"
                     f"link set eth0 up\nroute add default via {member.gateway} dev eth0\n"))

        with concurrent.futures.ThreadPoolExecutor(8) as pool:  # gone before the capture forks
            list(pool.map(join, inside))

    def make_chain(self):
        """The genesis of cluster.py with unequal stake and the pools' relay registrations."""
        # Node 11 refuses the Apex Conway file: create-testnet-data writes them for all nodes.
        for era in ("alonzo", "conway"):
            self.apex[era] = self.run / f"testnet/{era}-genesis.json"
        self.make_genesis()
        # cluster.py starts 10 s on: too soon for this many nodes.
        self.start = int(time.time()) + GENESIS_LEAD
        byron = self.genesis["byron"][0]
        byron.write_text(json.dumps({**json.loads(byron.read_bytes()), "startTime": self.start}))
        self.genesis["byron"] = byron, self.cli("byron", "genesis", "print-genesis-hash",
                                                "--genesis-json", byron).strip()
        # It writes 297 PlutusV3 costs; node 11.2.4 reads 251, as do the others.
        path = self.genesis["conway"][0]
        conway = json.loads(path.read_bytes())
        conway["plutusV3CostModel"] = conway["plutusV3CostModel"][:251]
        path.write_text(json.dumps(conway, indent=1) + "\n")
        self.genesis["conway"] = path, self.cli("hash", "genesis-file", "--genesis", path).strip()
        path = self.genesis["shelley"][0]
        shelley = json.loads(path.read_bytes())
        shelley["systemStart"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.start))
        ids = {name: pool for pool, name in self.pools.items()}
        order = [ids[f"producer{i + 1}"] for i in range(self.args.producers)]
        weigh(shelley, order, WEIGHTS[:self.args.producers])
        for i, pool in enumerate(order):
            shelley["staking"]["pools"][pool]["relays"] = [
                registration(s) for s in self.specs if s.role == "pool" and s.pool == i]
        path.write_text(json.dumps(shelley, indent=1) + "\n")
        self.genesis["shelley"] = path, self.cli("hash", "genesis-file", "--genesis", path).strip()

    def config_of(self, spec):
        config = self.node_config(False)
        for key in list(config):
            if key.startswith(("TargetNumber", "MaxConcurrency")):
                del config[key]
        config.update(self.settings[spec.style], PeerSharing=spec.role != "producer",
                      ConsensusMode="PraosMode", EnableP2P=spec.style != "vector")
        backends = ["Stdout HumanFormatUncoloured"]
        if spec.kind != "stock-10.1.4":  # which serves no metrics
            backends.append(f"PrometheusSimple {spec.ip} {METRICS}")
        config["TraceOptions"] = {"": {"severity": "Notice", "backends": backends}}
        return config

    def files(self):
        """The configuration and topology of each node, and the profile manifest for Marrow."""
        (self.run / "nodes").mkdir()
        self.logs.mkdir(parents=True, exist_ok=True)
        self.prepare_marrow()
        # The manifest pins relay.json and relay-topology.json as the profile's own files.
        (self.config / "relay.json").write_text(json.dumps(self.node_config(False)) + "\n")
        (self.config / "relay-topology.json").write_text(
            json.dumps(reference.EMPTY_TOPOLOGY) + "\n")
        self.write_manifest()
        for member in self.members.values():
            spec = member.spec
            member.folder.mkdir()
            (self.config / f"{spec.name}.json").write_text(
                json.dumps(self.config_of(spec), indent=1) + "\n")
            (self.config / f"{spec.name}-topology.json").write_text(
                json.dumps(topology_of(spec, self.by_name), indent=1) + "\n")
            if spec.kind == "dingo":
                (member.folder / "dingo.yaml").write_text(
                    reference.DINGO_CONFIG + nodes.DINGO_STRICT + f'metricsBindAddr: "{spec.ip}"\n')

    def command(self, member):
        spec, folder = member.spec, member.folder
        config, topology = (self.config / f"{spec.name}.json",
                            self.config / f"{spec.name}-topology.json")
        database, path = folder / "db", folder / "node.socket"
        env = {"PATH": os.defpath, "HOME": str(folder)}
        if spec.kind.startswith("marrow"):
            env = {**self.marrow_env, "HOME": str(folder), "BLOOD_THREADS": "1"}
        if spec.kind == "marrow-serve":
            argv = [self.marrow_bin, "serve", "--cardano-config", config, "--topology", topology,
                    "--data-dir", database, "--socket-path", path, "--bind-addr", spec.ip,
                    "--port", PORT, "--storage-mode", "core", "--peer-sharing=true",
                    "--metrics-port", METRICS, "--metrics-bind-addr", spec.ip]
        elif spec.kind == "dingo":
            env["GOMAXPROCS"] = "2"
            argv = [self.dingo, "serve", "--config", folder / "dingo.yaml", "--network", "",
                    "--network-magic", MAGIC, "--cardano-config", config, "--topology", topology,
                    "--data-dir", database, "--socket-path", path, "--bind-addr", spec.ip,
                    "--port", PORT, "--storage-mode", "core", "--peer-sharing=true",
                    "--metrics-port", METRICS]
        else:
            binary = self.marrow_bin if spec.kind == "marrow-run" \
                else self.releases[spec.kind.removeprefix("stock-")] / "cardano-node"
            argv = [binary, "run", "--config", config, "--topology", topology, "--database-path",
                    database, "--socket-path", path, "--host-addr", spec.ip, "--port", PORT]
            if spec.role == "producer" and member.forging:
                keys = self.run / f"testnet/pools-keys/pool{spec.pool + 1}"
                argv += ["--shelley-kes-key", keys / "kes.skey", "--shelley-vrf-key",
                         keys / "vrf.skey", "--shelley-operational-certificate",
                         keys / "opcert.cert"]
        wrap = ["nsenter", f"--net={member.netns}", "--", "setpriv", "--ambient-caps=-all",
                "--inh-caps=-all", "--"]
        return wrap + [str(a) for a in argv], env

    # Processes

    def start_member(self, member):
        member.incarnation += 1
        argv, env = self.command(member)
        node = cluster.Node(member.spec.name, member.folder, argv, env)
        node.log = self.logs / f"{member.spec.name}.{member.incarnation}.log"
        node.start()
        member.node, member.up = node, True
        member.ran.append([time.time(), None])
        follower = Follower(member.spec.name, (member.spec.ip, PORT), MAGIC)
        if member.follower:
            follower.chain = member.follower.snapshot()
        member.follower = follower
        follower.start()

    def stop_members(self, members):
        """Stop them together: SIGINT, then SIGKILL after 60 s."""
        now = time.time()
        running = [m for m in members if m.up]
        for member in running:
            member.down(now)
            self.interrupt_recovery(member.spec.name)
            member.node.process.send_signal(signal.SIGINT)
        deadline = time.time() + 60
        for member in running:
            try:
                member.node.process.wait(timeout=max(0.1, deadline - time.time()))
            except subprocess.TimeoutExpired:
                log(f"{member.spec.name} did not stop within 60 s: kill it")
                self.crashes.append({"t": round(now - self.start, 1), "node": member.spec.name,
                                     "kind": member.spec.kind, "what": "did not stop in 60 s"})
                member.node.process.kill()
                member.node.process.wait()

    def interrupt_recovery(self, name):
        if old := self.pending.pop(name, None):
            self.reached.append([old[0], old[1] - self.start, name, None])

    def expect(self, members, event, min_slot=None):
        """The relays must reach the tip after `event`."""
        now = time.time()
        for member in members:
            self.interrupt_recovery(member.spec.name)
            member.unsync(now)
            self.pending[member.spec.name] = event, now, min_slot

    # Watching

    def cli_of(self, member):
        """A cardano-cli that the node answers: node 11 and Dingo's forms need CLI 11."""
        new = member.spec.kind in ("dingo", "marrow-serve", "stock-11.2.4")
        return self.releases[CLI_RELEASE if new else "10.5.3"] / "cardano-cli"

    def reference_producer(self):
        """The running producer of the majority side with the longest chain."""
        best = None
        for member in self.forgers():
            if member.spec.side != 1 or not member.up:
                continue
            tip = member.follower.tip()
            if best is None or (tip and tip["block"] > best[0]):
                best = (tip["block"] if tip else -1), member
        if best is None:
            raise cluster.Failure("no producer of the majority side runs")
        return best[1]

    def reference_tip(self):
        tips = [t for m in self.forgers() if m.spec.side == 1 and m.follower
                and (t := m.follower.tip())]
        return max(tips, key=lambda t: t["block"], default=None)

    def height(self):
        return (self.reference_tip() or {}).get("block", 0)

    def tick(self):
        now = time.time()
        for member in self.members.values():
            if member.up and (status := member.node.process.poll()) is not None:
                tail = member.node.log.read_text(errors="replace").splitlines()[-25:]
                self.crashes.append({"t": round(now - self.start, 1), "node": member.spec.name,
                                     "kind": member.spec.kind, "what": f"exit status {status}",
                                     "log": [line[:400] for line in tail]})
                log(f"{member.spec.name} ({member.spec.kind}) stopped with status {status}")
                member.down(now)
        tip = self.reference_tip()
        for name, (event, since, min_slot) in list(self.pending.items()):
            member = self.members[name]
            follower = member.follower
            mine = follower.tip() if member.up else None
            if (tip and mine and follower.caught_up and mine["hash"] == tip["hash"]
                    and (min_slot is None or tip["slot"] > min_slot)):
                self.reached.append([event, since - self.start, name, round(now - since, 2)])
                member.synced.append([now, None])
                del self.pending[name]
        if now >= self.next_progress:
            self.next_progress = now + 60
            self.progress(now)

    def sample(self, now):
        running = [m for m in self.members.values() if m.up]
        metrics = self.pool.map(scrape, [m.spec.ip for m in running])
        with open(self.out / "samples.jsonl", "a") as out:
            for member, values in zip(running, metrics):
                try:
                    row = resources(member.node.process.pid)
                    row["peers"] = connected(member.node.process.pid)
                except (OSError, IndexError):
                    continue
                row.update(t=round(now, 2), node=member.spec.name,
                           incarnation=member.incarnation, metrics=values)
                self.samples.append(row)
                out.write(json.dumps(row, separators=(",", ":")) + "\n")

    def progress(self, now):
        tip = self.reference_tip()
        relays = [m for m in self.relays() if m.up]
        lagging = collections.Counter()
        for member in relays:
            mine = member.follower.tip()
            if tip and (not mine or tip["block"] - mine["block"] > 1):
                lagging[member.spec.kind] += 1
        line = (f"t {now - self.start:.0f}: tip {tip and tip['block']}, {len(relays)} relays up, "
                f"behind {dict(lagging) or 'none'}, waiting {len(self.pending)}, "
                f"payments {len(self.load.payments) if self.load else 0}, "
                f"crashes {len(self.crashes)}")
        log(line)
        with open(self.out / "progress.txt", "a") as out:
            out.write(line + "\n")

    # Events

    def record(self, event):
        self.timeline.append([round(time.time() - self.start, 1), event])
        log(f"event: {event}")

    def later(self, seconds, event, *args):
        heapq.heappush(self.queue, (time.time() + seconds, next(self.order), event, args))

    def event_start(self):
        members = [m for m in self.relays() if m.spec.role != "joiner"]
        self.rng.shuffle(members)
        self.expect(members, "start")
        for member in members:
            self.start_member(member)

    def event_load(self):
        self.load.active.set()

    def event_drain(self):
        self.load.active.clear()

    def dials_when_young(self, member):
        """Whether a relay finds a peer after a restart with a young tip. It then uses no
        bootstrap peers. While its immutable tip is before useLedgerAfterSlot it has no ledger
        peers either: with no other root it dials nobody, stock 10.1.4, 10.5.3 and 11.2.4 alike."""
        spec = member.spec
        if spec.kind == "dingo" or spec.local or spec.public or not spec.bootstrap:
            return True
        chain = self.reference_producer().follower.snapshot()
        return len(chain) > self.args.k and chain[-1 - self.args.k]["slot"] >= spec.ledger_slot

    def event_restart(self):
        running = [m for m in self.relays() if m.up and self.dials_when_young(m)]
        chosen = self.rng.sample(running, min(len(running), max(3, round(0.16 * self.args.relays))))
        # A stock relay with bootstrap peers restarts too, as the control of a Marrow relay of
        # that shape.
        control = next((m for m in running if m.spec.kind.startswith("stock")
                        and m.spec.style == "cardano" and not m.spec.slow), None)
        if control and control not in chosen:
            chosen.append(control)
        self.stop_members(chosen)
        self.later(10, "back", chosen)

    def event_back(self, members):
        # A restarted follower starts with the old chain. It must show a
        # block that it could not have learned before the stop.
        self.expect(members, "restart", min_slot=int(time.time() - self.start))
        for member in members:
            self.start_member(member)

    def event_churn(self):
        joiners, self.absent = self.absent, []
        running = [m for m in self.relays() if m.up]
        community = [m for m in running if m.spec.role == "community" and not m.spec.slow]
        leavers = self.rng.sample(community, min(len(community),
                                                 max(1, round(0.06 * self.args.relays))))
        if self.args.relays >= 30:  # one registered relay of a pool with two
            doubles = [m for m in running if m.spec.role == "pool" and sum(
                o.spec.role == "pool" and o.spec.pool == m.spec.pool for o in running) > 1]
            if doubles:
                leavers.append(self.rng.choice(doubles))
        for member in leavers[::2]:  # half disappear without a word, half stop
            sh("ip", "link", "set", member.veth, "down")
            member.unplugged = True
            self.unplugs.append((time.time(), member.spec.ip))
        self.stop_members(leavers)
        self.absent = leavers
        self.expect(joiners, "join")
        for member in joiners:
            if member.unplugged:
                sh("ip", "link", "set", member.veth, "up")
                member.unplugged = False
            shutil.rmtree(member.folder / "db", ignore_errors=True)
            member.follower = None
            self.start_member(member)
        self.record(f"left {[m.spec.name for m in leavers]} joined {[m.spec.name for m in joiners]}")

    def event_split(self):
        self.split[0], self.split[1] = time.time(), float("inf")
        sh("iptables", "-A", "FORWARD", "-s", "11.1.0.0/16", "-d", "11.2.0.0/16", "-j", "DROP")
        sh("iptables", "-A", "FORWARD", "-s", "11.2.0.0/16", "-d", "11.1.0.0/16", "-j", "DROP")
        now = time.time()
        for member in self.relays():
            if member.spec.side == 2:
                member.unsync(now)
                self.interrupt_recovery(member.spec.name)

    def event_heal(self):
        sh("iptables", "-F", "FORWARD")
        self.split[1] = time.time()
        self.expect([m for m in self.relays() if m.up], "heal")
        self.later(self.settle, "agree", "after the split")

    def event_stop(self):
        """All producers stop. One starts again without its keys: it stays up, forges nothing and
        is alone, so that what a relay does with its peers without new blocks can show."""
        self.load.every = 150  # a few payments wait for the producers
        self.stops.append([time.time(), None])
        self.stop_members(self.forgers())
        lone = self.members[self.specs[LONE].name]
        lone.forging = False
        self.start_member(lone)

    def event_resume(self):
        self.stops[-1][1] = now = time.time()
        lone = self.members[self.specs[LONE].name]
        self.stop_members([lone])
        lone.forging = True
        for member in self.forgers():
            self.start_member(member)
        self.load.every = self.args.tx_every
        self.expect([m for m in self.relays() if m.up], "resume", min_slot=int(now - self.start))
        self.later(self.settle, "agree", "after the stop")

    def event_agree(self, label):
        self.agreements.append(self.agree(label))

    def quiet(self, seconds, limit=90):
        """Watch until the reference tip stays for `seconds`."""
        deadline, last, since = time.time() + limit, None, time.time()
        while time.time() < deadline:
            self.tick()
            tip = (self.reference_tip() or {}).get("hash")
            if tip != last:
                last, since = tip, time.time()
            elif time.time() - since >= seconds:
                return True
            time.sleep(0.2)
        return False

    def ask(self, member):
        """The tip and the stake distribution that cardano-cli gets from the node."""
        base = [self.cli_of(member), "conway", "query"]
        tail = ["--testnet-magic", str(MAGIC), "--socket-path", member.folder / "node.socket"]
        answer = {}
        for name, query in (("tip", ["tip"]), ("stake", ["stake-distribution", "--output-json"])):
            try:
                result = subprocess.run([*base, *query, *tail], capture_output=True, text=True,
                                        timeout=30)
            except subprocess.TimeoutExpired:
                return {"error": f"{name}: no answer in 30 s"}
            if result.returncode:
                return {"error": f"{name}: {result.stderr.strip()[:500]}"}
            value = json.loads(result.stdout)
            answer[name] = {key: share_of(stake) for key, stake in value.items()} \
                if name == "stake" else {key: value.get(key)
                                         for key in ("hash", "slot", "block", "epoch")}
        return answer

    def agree(self, label):
        """Do all relays hold one chain, and do five of them answer cardano-cli alike?"""
        out = {"label": label, "t": round(time.time() - self.start, 1)}
        for attempt in range(3):
            self.quiet(3)
            tip = self.reference_tip()
            out["sample_s"] = round(time.time() - self.start, 2)
            running = [m for m in self.relays() if m.up]
            tips = {m.spec.name: (m.spec.kind, m.follower.tip()) for m in running}
            out["behind"] = {name: [kind, mine and mine["block"]]
                             for name, (kind, mine) in tips.items()
                             if not mine or mine["hash"] != tip["hash"]}
            five = self.rng.sample(running, min(5, len(running)))
            answers = dict(zip((m.spec.name for m in five), self.pool.map(self.ask, five)))
            if (self.reference_tip() or {}).get("hash") != tip["hash"] and attempt < 2:
                continue
            break
        out.update(tip=[tip["block"], tip["slot"]], relays=len(running),
                   five={m.spec.name: m.spec.kind for m in five})
        distinct = {json.dumps(a, sort_keys=True) for a in answers.values()}
        out["equal"] = len(distinct) == 1 and not any("error" in a for a in answers.values())
        if not out["equal"]:
            out["answers"] = answers
        log(f"{label}: {len(out['behind'])} relays off the reference tip, five relays "
            f"{'agree' if out['equal'] else 'DIFFER'}")
        return out

    # The run

    def drive(self):
        self.queue = [(self.start + at, next(self.order), event, ())
                      for at, event in self.timetable]
        heapq.heapify(self.queue)
        while self.queue:
            at, _, event, args = self.queue[0]
            if time.time() >= at:
                heapq.heappop(self.queue)
                if event == "end":
                    return
                if event not in ("back", "agree"):
                    self.record(event)
                getattr(self, f"event_{event}")(*args)
            self.tick()
            time.sleep(0.2)

    def execute(self):
        self.network()
        self.make_chain()
        self.files()
        self.out.mkdir(parents=True, exist_ok=True)
        context = multiprocessing.get_context("fork")
        self.split = context.Array("d", [0.0, 0.0], lock=False)
        ready, stopping = context.Event(), context.Event()
        self.capture = context.Process(target=capture,
                                       args=(self.out / "events.jsonl", self.split, ready,
                                             stopping))
        self.capture.start()
        self.stopping = stopping
        if not ready.wait(30):
            raise cluster.Failure("the capture did not start")
        Zone({f"{s.name}.crowd.test": s.ip for s in self.specs})
        self.silent = Silent(self.height)
        self.silent.start()
        for member in self.forgers():
            self.start_member(member)
        self.load = Load(self)
        self.load.start()
        self.sampler = Sampler(self)
        self.sampler.start()
        log(f"{len(self.members)} nodes ({len(self.relays())} relays); slot 0 at "
            f"{time.strftime('%T', time.localtime(self.start))}")
        self.drive()
        self.agreements.append(self.agree("at the end"))
        chain = self.reference_producer().follower.snapshot()
        for name in list(self.pending):
            self.interrupt_recovery(name)
        self.load.stopping.set()
        self.load.join(30)
        return chain

    def close(self):
        """Stop every node, then the capture."""
        if self.load:
            self.load.stopping.set()
        if self.sampler:
            self.sampler.stopping.set()
            self.sampler.join(60)
        self.stop_members(list(self.members.values()))
        if self.silent:
            self.silent.close()
        if self.capture and self.capture.pid:
            time.sleep(1)
            self.stopping.set()
            self.capture.join(120)
            if self.capture.is_alive():
                self.capture.kill()

    def keep_files(self):
        target = self.out / "config"
        target.mkdir(exist_ok=True)
        for path in self.config.glob("*.json"):
            shutil.copyfile(path, target / path.name)
        if self.marrow_manifest.is_file():
            shutil.copyfile(self.marrow_manifest, target / "manifest.json")


# The analysis


def read_events(path):
    with open(path) as file:
        for line in file:
            try:
                yield json.loads(line)
            except ValueError:
                return


class Trace:
    """The captured events, indexed."""

    def __init__(self, events):
        self.first, self.facts, self.links, self.ports = {}, {}, {}, {}  # ports: by connection
        self.copies = collections.Counter()  # (receiver, hash)
        self.hot, self.warm, self.txs, self.shares, self.bytes = [], [], [], [], []
        self.requests = collections.Counter()  # PeerSharing requests by sender
        self.lost = self.gaps = 0
        for event in events:
            kind = event[0]
            if kind == "a":
                _, t, src, digest = event
                self.first.setdefault((src, digest), t)
            elif kind == "H":
                _, digest, slot, block, issuer = event
                self.facts.setdefault(digest, {}).update(slot=slot, block=block, issuer=issuer)
            elif kind == "B":
                _, digest, slot, block, txs = event
                self.facts.setdefault(digest, {}).update(slot=slot, block=block, txs=txs)
            elif kind == "b":
                _, t, dst, _, digest = event
                self.copies[dst, digest] += 1
            elif kind == "o":
                _, t, number, client, port, server, _ = event
                self.links[number] = [t, None, client, server]
                self.ports[number] = port
            elif kind == "c":
                if event[2] in self.links:
                    self.links[event[2]][1] = event[1]
            elif kind == "h":
                self.hot.append(event[1:])
            elif kind == "w":
                self.warm.append(event[1:])
            elif kind == "x":
                self.txs.append(event[1:])
            elif kind == "s":
                self.shares.append(event[1:])
            elif kind == "q":
                self.requests[event[2]] += 1
            elif kind == "n":
                self.bytes.append(event[1:])
            elif kind == "loss":
                self.lost += event[2]
            elif kind == "gap":
                self.gaps += 1

    def sessions(self):
        """({address: [(from, to or None, peer)]} of the hot sessions, the same of the warm)."""
        hot, warm, started = collections.defaultdict(list), collections.defaultdict(list), {}
        for t, number, src, dst, on in self.hot:
            if on:
                started.setdefault((number, src), (t, dst))
            elif (number, src) in started:
                since, peer = started.pop((number, src))
                hot[src].append((since, t, peer))
        for (number, src), (since, peer) in started.items():
            hot[src].append((since, self.links.get(number, [0, None])[1], peer))
        for t, number, src, dst in self.warm:
            warm[src].append((t, self.links.get(number, [0, None])[1], dst))
        return hot, warm


def within(intervals, t):
    return any(a <= t and (b is None or t < b) for a, b in intervals)


def peers_at(sessions, t):
    return len({peer for a, b, peer in sessions if a <= t and (b is None or t < b)})


def median(values):
    ordered = sorted(values)
    return ordered[len(ordered) // 2] if ordered else None


def spread(values, digits=0):
    if not values:
        return None
    ordered = sorted(values)

    def at(q):
        return round(ordered[min(len(ordered) - 1, int(q * len(ordered)))], digits)

    return {"n": len(ordered), "p50": at(0.5), "p95": at(0.95), "max": round(ordered[-1], digits),
            "mean": round(sum(ordered) / len(ordered), digits + 1)}


def propagation(trace, chain, synced, delays, producers):
    """For each relay, a row (time, delay, copies of the body) for each block of `chain` that was
    forged while the relay was at the tip: the seconds from a producer's first announcement of
    the block to the relay's own, or None if it never announced it. Times are those at which a
    node sent (the capture minus the delay of its link)."""
    out = {ip: [] for ip in synced}
    for digest in chain:
        made = [trace.first[ip, digest] - delays[ip] for ip in producers
                if (ip, digest) in trace.first]
        if not made:
            continue
        born = min(made)
        for ip, intervals in synced.items():
            if not within(intervals, born):
                continue
            if (ip, digest) in trace.first:
                out[ip].append((born, trace.first[ip, digest] - delays[ip] - born,
                                trace.copies[ip, digest]))
            else:
                out[ip].append((born, None, 0))
    return out


def repeated(txs, abandoned=frozenset()):
    """(sends of one transaction again on one connection, the number of such sends of a
    transaction that was in an abandoned block and so came back to a mempool, sends of one
    transaction to the same peer again on a new connection)."""
    once = collections.Counter((number, src, tx) for _, number, src, _, ids in txs for tx in ids)
    same = {key: n for key, n in once.items() if n > 1 and key[2] not in abandoned}
    rolled = sum(n - 1 for key, n in once.items() if key[2] in abandoned)
    pairs = collections.defaultdict(set)
    for _, number, src, dst, ids in txs:
        for tx in ids:
            pairs[src, dst, tx].add(number)
    return same, rolled, sum(len(numbers) - 1 for numbers in pairs.values())


def undialable(shares, addresses):
    """By sharer: (addresses that it shared, those that nobody can dial), by node: how often a
    node was named with a port that it does not listen on, and examples."""
    total, bad, examples = collections.Counter(), collections.Counter(), []
    ports = collections.Counter()
    for _, src, dst, entries in shares:
        for stock, reverse, port in entries:
            total[src] += 1
            if stock in addresses and port == PORT:
                continue
            bad[src] += 1
            ports[stock] += stock in addresses
            if len(examples) < 20:
                why = "random port" if stock in addresses else (
                    "reversed bytes" if reverse in addresses else
                    "harness" if stock.startswith(HARNESS) else "unknown address")
                examples.append({"from": src, "to": dst, "address": f"{stock}:{port}",
                                 "why": why})
    return total, bad, +ports, examples


def phases(timeline, settle):
    """{phase: [(from, to)]} in seconds after slot 0, around the restarts and the stops of all
    producers. From the 21st minute of a stop the tip is too old for a node with bootstrap
    peers."""
    marks = [(t, name) for t, name in timeline
             if name in ("restart", "churn", "split", "heal", "stop", "resume", "drain")]
    out, stopped = collections.defaultdict(list), 0
    for i, (t, name) in enumerate(marks):
        until = marks[i + 1][0] if i + 1 < len(marks) else t + 600
        if name == "restart":
            out["before a restart"].append((t - 120, t))
            out["after a restart"].append((t + min(60, settle), until))
        elif name == "stop":
            stopped = t
            out["before a stop"].append((t - 120, t))
        elif name == "resume":
            if t - stopped > 1260:
                out["late in a stop"].append((stopped + 1260, t))
            out["after a stop"].append((t + min(120, settle), until))
    return out


def dead_drops(links, unplugs, running):
    """{peer address: [seconds from the unplugging of a node until that peer closed its
    connection to it, or None]}."""
    out = collections.defaultdict(list)
    for at, ip in unplugs:
        for opened, closed, client, server in links.values():
            if ip in (client, server) and opened <= at and (closed is None or closed > at):
                peer = server if client == ip else client
                # A planned stop of the observer is not detection of peer loss.
                if peer in running and within(running[peer], at) and (
                        closed is None or within(running[peer], closed)):
                    out[peer].append(None if closed is None else closed - at)
    return out


def dialed(trace, kinds, resumed):
    """By kind of the relay that opened them: its connections, those from a port that it does not
    listen on, and those that closed within a minute after a time in `resumed`."""
    out = collections.defaultdict(lambda: {"opened": 0, "from_another_port": 0,
                                           "closed_in_the_minute_after_a_stop": 0})
    for number, (_, closed, client, _) in trace.links.items():
        if (kind := kinds.get(client)) is None:
            continue
        got = out[kind]
        got["opened"] += 1
        got["from_another_port"] += trace.ports[number] != PORT
        got["closed_in_the_minute_after_a_stop"] += closed is not None and any(
            a <= closed < a + 60 for a in resumed)
    return dict(out)


def disruptions(timeline, settle):
    """The spans in which the crowd is not steady."""
    out, opened = [], {}
    for t, event in timeline:
        if event in ("start", "restart", "churn"):
            out.append((0 if event == "start" else t, t + settle + (10 if event == "restart" else 0)))
        elif event in ("split", "stop"):
            opened[event] = t
        elif event in ("heal", "resume"):
            out.append((opened.pop({"heal": "split", "resume": "stop"}[event], t), t + settle))
    out += [(t, float("inf")) for t in opened.values()]
    return out


def silent_waits(links, kinds, windows, end):
    """By kind of the relay: how long each wait for the silent upstream lasted until the relay
    closed the connection, and the ages of the waits that still last at `end`. A close inside
    `windows` does not count: a relay without new blocks drops roots for another reason."""
    out = collections.defaultdict(lambda: {"connections": 0, "waits": [], "open": []})
    for address, _, since, closed in links:
        if (kind := kinds.get(address)) is None:
            continue
        got = out[kind]
        got["connections"] += 1
        if since is None:
            continue
        if closed is None or closed >= end:
            got["open"].append(end - since)
        elif not within(windows, closed):
            got["waits"].append(closed - since)
    return out


def lone_relays(nodes_, by_node, lone, stops, start):
    """For each relay with the lone producer as a root: the share of its samples late in the
    stops with a connection to it, and when it first lacked one, in seconds after the stop."""
    producer, out = nodes_[lone]["ip"], {}
    for name, node in nodes_.items():
        trustable = dict(node["local"]).get(lone)
        if trustable is None or node["role"] == "producer":
            continue
        rows = by_node.get(name, [])
        late = [producer in r["peers"] for a, b in stops for r in rows
                if a + 1260 <= r["t"] - start < b]
        gone = [r["t"] - start - a for a, b in stops for r in rows
                if a + 1000 <= r["t"] - start < b and producer not in r["peers"]]
        out[name] = {"kind": node["kind"], "trustable": trustable,
                     "bootstrap": bool(node.get("bootstrap")),
                     "connected_late_in_a_stop": round(sum(late) / len(late), 2) if late else None,
                     "first_without_it_s": round(min(gone)) if gone else None}
    return out


def record_of(crowd, chain):
    """What the analysis takes from a run, besides the samples and the captured events."""
    keys = ("name", "kind", "role", "style", "side", "ip", "pool", "slow", "delay", "local",
            "public", "bootstrap", "silent")
    nodes_ = [{**{key: getattr(m.spec, key) for key in keys}, "ran": m.ran, "synced": m.synced}
              for m in crowd.members.values()]
    args = crowd.args
    return {"args": {key: getattr(args, key) for key in
                     ("seed", "relays", "producers", "k", "epoch", "cycles", "small", "slow_rate")},
            "start": crowd.start, "settle": crowd.settle, "targets": crowd.settings,
            "nodes": nodes_, "timeline": crowd.timeline, "reached": crowd.reached,
            "unplugs": crowd.unplugs, "agreements": crowd.agreements, "crashes": crowd.crashes,
            "lone": crowd.specs[LONE].name,
            "silent": crowd.silent.links if crowd.silent else [],
            "payments": crowd.load.payments if crowd.load else [],
            "chain": [{"hash": b["hash"], "slot": b["slot"]} for b in chain]}


def report_of(record, samples, trace):
    """(the report, the checks) of a finished run."""
    start, chain = record["start"], record["chain"]
    members = {n["name"]: types.SimpleNamespace(
        spec=types.SimpleNamespace(**{k: v for k, v in n.items() if k not in ("ran", "synced")}),
        ran=n["ran"], synced=n["synced"]) for n in record["nodes"]}
    specs = {m.spec.ip: m.spec for m in members.values()}
    addresses = set(specs)
    delays = {ip: spec.delay for ip, spec in specs.items()}
    end = max((s["t"] for s in samples), default=time.time())
    bad = disruptions(record["timeline"], record["settle"])

    def steady(t):
        rel = t - start
        return rel > 0 and t < end - 30 and not any(a <= rel < b for a, b in bad)

    relays = [m for m in members.values() if m.spec.role != "producer"]
    forgers = [m for m in members.values() if m.spec.role == "producer"]
    synced = {m.spec.ip: m.synced for m in relays if m.synced}
    producers = [m.spec.ip for m in forgers]
    hashes = [b["hash"] for b in chain]
    measured = [h for h, b in zip(hashes, chain) if start + b["slot"] < end - 15]
    blocks = propagation(trace, measured, synced, delays, producers)
    hot, warm = trace.sessions()

    # Bytes received in steady spans, and the blocks of the chain in them.
    received = collections.defaultdict(collections.Counter)  # ip: protocol: bytes
    running = {m.spec.ip: m.ran for m in relays}
    spans = []
    for t, rows in trace.bytes:
        if steady(t - 10) and steady(t):
            spans.append((t - 10, t))
            for ip, direction, protocol, size in rows:
                if direction == "rx" and ip in running and within(running[ip], t):
                    received[ip][PROTOCOL_NAMES.get(protocol, protocol)] += size
    steady_slots = [start + b["slot"] for b in chain if any(a < start + b["slot"] <= t for a, t in spans)]
    steady_blocks = {ip: sum(within(periods, t) for t in steady_slots) for ip, periods in running.items()}

    # Peers and resources, by node and incarnation.
    by_node = collections.defaultdict(list)
    for row in samples:
        by_node[row["node"]].append(row)
    per_node = {}
    for member in relays + forgers:
        spec = member.spec
        rows = by_node.get(spec.name, [])
        calm = [r for r in rows if steady(r["t"]) and within(member.ran, r["t"])]
        targets = {**STOCK_TARGETS, **record["targets"][spec.style]}
        node = {"targets": targets,
                "hot": [peers_at(hot.get(spec.ip, []), r["t"]) for r in calm],
                "warm": [peers_at(warm.get(spec.ip, []), r["t"]) for r in calm],
                "sockets": [len(set(r["peers"])) for r in calm],
                "conns_max": max((len(r["peers"]) for r in rows), default=0),
                "metric_hot": [r["metrics"]["hot"] for r in calm if "hot" in r["metrics"]],
                "metric_established": [r["metrics"]["established"] for r in calm
                                       if "established" in r["metrics"]],
                "metric_known": [r["metrics"]["known"] for r in calm if "known" in r["metrics"]],
                "bulk_after": [r["metrics"]["bulk"] for r in calm[-3:] if "bulk" in r["metrics"]]}
        # A local root counts while its process runs.
        held = [(r, members[n]) for r in calm for n, _ in spec.local]
        held = [(r, root.spec.ip) for r, root in held if within(root.ran, r["t"])]
        node["local"] = (sum(ip in r["peers"] for r, ip in held), len(held))
        runs = collections.defaultdict(list)
        for r in rows:
            runs[r["incarnation"]].append(r)
        growth = []
        for incarnation, values in runs.items():
            if len(values) < 24:  # four minutes
                continue
            settled = [v for v in values if v["t"] - values[0]["t"] >= WARM_UP]
            first, last = values[6:12], values[-6:]

            def middle(key, span):
                ordered = sorted(len(v["peers"]) if key == "conns" else v[key] for v in span)
                return ordered[len(ordered) // 2]

            growth.append({"incarnation": incarnation,
                           **{key: [middle(key, first), middle(key, last)]
                              for key in ("rss", "fds", "conns")},
                           "grew": {key: middle(key, last) - middle(key, settled[:6])
                                    for key in ("rss", "fds", "conns")}
                           if len(settled) >= 24 else None,
                           "cpu": (values[-1]["cpu"] - values[0]["cpu"])
                           / max(1, values[-1]["t"] - values[0]["t"])})
        node["growth"] = growth
        node["rss_max"] = max((r["rss"] for r in rows), default=0)
        node["fds_max"] = max((r["fds"] for r in rows), default=0)
        per_node[spec.name] = node

    # Peers before and after the restarts and the stops of all producers, by kind.
    restarted = {name for event, _, name, _ in record["reached"] if event == "restart"}
    held_in = {}  # phase: {node: (peers, hot peers)}
    for phase, spans in phases(record["timeline"], record["settle"]).items():
        held_in[phase] = {}
        for member in relays:
            if phase.endswith("restart") and member.spec.name not in restarted:
                continue
            rows = [r for r in by_node.get(member.spec.name, []) if within(spans, r["t"] - start)]
            if rows:
                held_in[phase][member.spec.name] = (
                    median([len(set(r["peers"])) for r in rows]),
                    median([peers_at(hot.get(member.spec.ip, []), r["t"]) for r in rows]))
    by_phase = {phase: {kind: {"nodes": len(got), "peers": median([p for p, _ in got]),
                               "hot": median([h for _, h in got])}
                        for kind in KINDS
                        if (got := [v for name, v in held_by.items()
                                    if members[name].spec.kind == kind])}
                for phase, held_by in held_in.items()}
    halved = {f"{after} against {before}": sorted(
        name for name, (_, now_hot) in held_in.get(after, {}).items()
        if (old := held_in.get(before, {}).get(name)) and old[1] >= 2 and now_hot < old[1] / 2)
        for before, after in (("before a restart", "after a restart"),
                              ("before a stop", "late in a stop"),
                              ("before a stop", "after a stop"))}

    kind_of = {ip: spec.kind for ip, spec in specs.items()}
    dead = collections.defaultdict(list)  # kind of the peer: seconds until it closed
    for ip, times in dead_drops(trace.links, record["unplugs"], running).items():
        if ip in kind_of:
            dead[kind_of[ip]] += times
    dead_peers = {kind: {"connections": len(times), "still_open": times.count(None),
                         "closed_after_s": spread([t for t in times if t is not None], 1)}
                  for kind, times in dead.items()}

    final = set(hashes)
    on_chain = {tx for h in final for tx in trace.facts.get(h, {}).get("txs", ())}
    anywhere = {tx for facts in trace.facts.values() for tx in facts.get("txs", ())}
    abandoned = {tx for h, facts in trace.facts.items() if h not in final
                 for tx in facts.get("txs", ())}
    same, rolled, across = repeated(trace.txs, abandoned)
    total_shared, bad_shared, wrong_ports, share_examples = undialable(trace.shares, addresses)

    # Payments.
    payments = record["payments"]
    accepted = [p for p in payments if p["status"] == "accepted"]
    missing = [p for p in accepted if p["id"] not in anywhere]
    paid = {"submitted": len(payments), "accepted": len(accepted),
            "refused": [p for p in payments if p["status"] != "accepted"][:20],
            "refused_by_kind": dict(collections.Counter(
                p["kind"] for p in payments if p["status"] != "accepted")),
            "on_chain": sum(p["id"] in on_chain for p in accepted),
            "only_on_an_abandoned_fork": [p for p in accepted
                                          if p["id"] not in on_chain and p["id"] in anywhere][:20],
            "in_no_block": len(missing), "missing": missing[:20],
            "in_no_block_by_kind": dict(collections.Counter(p["kind"] for p in missing))}

    # Time from the event, including the wait for a block after the producers
    # restart. A relay on either side of a split can lose all its roots.
    reach = collections.defaultdict(lambda: collections.defaultdict(list))
    for event, at, name, seconds in record["reached"]:
        spec = members[name].spec
        reach[event][spec.kind].append((seconds, name, round(at)))
    to_tip = {event: {kind: {
        "n": len(values), "never": [f"{name} @{at}" for s, name, at in values if s is None][:12],
        "seconds": spread([s for s, _, _ in values if s is not None], 1)}
        for kind, values in kinds.items()} for event, kinds in reach.items()}

    summary = {}
    for kind in KINDS:
        chosen = [m for m in relays if m.spec.kind == kind]
        rows = [row for m in chosen for row in blocks.get(m.spec.ip, [])]
        regular = [m for m in chosen if not m.spec.slow]
        delay = [d for m in regular for born, d, _ in blocks.get(m.spec.ip, [])
                 if d is not None and steady(born)]
        late = {m.spec.name: [born for born, d, _ in blocks.get(m.spec.ip, [])
                              if d is not None and d > LAG_GOAL] for m in chosen}
        late_steady = [m.spec.name for m in regular if any(map(steady, late[m.spec.name]))]
        slow = [row for m in chosen if m.spec.slow for row in blocks.get(m.spec.ip, [])]
        nodes_ = [per_node[m.spec.name] for m in chosen]

        def ratio(key, target):
            # A legacy Producers file has no targets: the node connects to all of them.
            return median([median(n[key]) / n["targets"][target] for n, m in zip(nodes_, chosen)
                           if n[key] and n["targets"][target] and m.spec.style != "vector"])

        held = [n["local"] for n in nodes_ if n["local"][1]]
        growth = [g for n in nodes_ for g in n["growth"]]
        counted = [m for m in chosen if steady_blocks[m.spec.ip]]
        kilobytes = {m.spec.name: round(sum(received[m.spec.ip].values()) / 1024
                                        / steady_blocks[m.spec.ip], 1) for m in counted}
        summary[kind] = {
            "relays": len(chosen),
            "slow": [m.spec.name for m in chosen if m.spec.slow],
            # Delays of the blocks of the calm spans, and of all blocks while at the tip.
            "delay_ms": spread([1000 * d for d in delay]),
            "delay_ms_all": spread([1000 * d for _, d, _ in rows if d is not None]),
            "delay_ms_slow": spread([1000 * d for _, d, _ in slow if d is not None]),
            "blocks_missed": sum(d is None for _, d, _ in rows),
            "blocks_later_than_5s": sum(d is not None and d > LAG_GOAL for _, d, _ in rows),
            "late_at_s": {name: [round(t - start, 2) for t in times] for name, times in late.items() if times},
            "late_steady_normal": late_steady,
            "relay_blocks_at_tip": len(rows),
            "relay_blocks_while_running": sum(within(m.ran, start + b["slot"])
                                              for m in chosen for b in chain if start + b["slot"] < end - 15),
            "body_copies": spread([c for _, d, c in rows if d is not None], 1),
            "body_copies_slow": spread([c for _, d, c in slow if d is not None], 1),
            "kb_per_block": spread([v for name, v in kilobytes.items()
                                    if not members[name].spec.slow], 1),
            "kb_per_block_slow": spread([v for name, v in kilobytes.items()
                                         if members[name].spec.slow], 1),
            "kb_per_block_by_protocol": {
                name: round(sum(received[m.spec.ip][name] / steady_blocks[m.spec.ip] for m in counted)
                            / len(counted) / 1024, 1) if counted else None
                for name in PROTOCOL_NAMES.values()},
            "share_requests": sum(trace.requests[m.spec.ip] for m in chosen),
            "hot_over_target": ratio("hot", "TargetNumberOfActivePeers"),
            "established_over_target": ratio("sockets", "TargetNumberOfEstablishedPeers"),
            "hot_median": median([median(n["hot"]) for n in nodes_ if n["hot"]]),
            "warm_median": median([median(n["warm"]) for n in nodes_ if n["warm"]]),
            "metric_hot_median": median([median(n["metric_hot"]) for n in nodes_
                                         if n["metric_hot"]]),
            "metric_known_median": median([median(n["metric_known"]) for n in nodes_
                                           if n["metric_known"]]),
            "targets": {m.spec.style: per_node[m.spec.name]["targets"] for m in chosen},
            "bulk_fetch_at_end": [m.spec.name for m in chosen
                                  if any(per_node[m.spec.name]["bulk_after"])],
            "local_roots_held": round(sum(a for a, _ in held) / sum(b for _, b in held), 3)
            if held else None,
            "local_roots_lost": [m.spec.name for m in chosen
                                 if (got := per_node[m.spec.name]["local"])[1]
                                 and got[0] < 0.98 * got[1]],
            "connections_max": max((n["conns_max"] for n in nodes_), default=0),
            "rss_mb": {"max": max((n["rss_max"] for n in nodes_), default=0),
                       "early_late": [median([g["rss"][0] for g in growth]),
                                      median([g["rss"][1] for g in growth])]},
            "fds": {"max": max((n["fds_max"] for n in nodes_), default=0),
                    "early_late": [median([g["fds"][0] for g in growth]),
                                   median([g["fds"][1] for g in growth])]},
            "cpu_percent": round(100 * sum(g["cpu"] for g in growth) / len(growth), 1)
            if growth else None,
            # None: no node ran long enough after its warm-up for a statement.
            "grew": sorted({m.spec.name for m in chosen for g in per_node[m.spec.name]["growth"]
                            if (d := g["grew"]) and (d["rss"] > GROWTH_RSS_MB or d["fds"] > GROWTH_FDS
                                                     or d["conns"] > GROWTH_CONNS)})
            if any(g["grew"] for g in growth) else None,
            "shared_addresses": sum(total_shared[m.spec.ip] for m in chosen),
            "undialable_addresses": sum(bad_shared[m.spec.ip] for m in chosen),
            "tx_sent_again": sum(n - 1 for (_, src, _), n in same.items()
                                 if src in {m.spec.ip for m in chosen}),
        }

    checks = {
        "no node stopped by itself or hung on SIGINT": not record["crashes"],
        "after each split, stop and at the end all relays hold the reference tip":
            all(not a["behind"] for a in record["agreements"]),
        "five random relays give the same tip and stake distribution":
            all(a["equal"] for a in record["agreements"]),
        "at least one payment was accepted": bool(accepted),
        "every accepted payment reached a block": not missing,
        "no relay sent a transaction twice on one connection": not same,
        "every shared address can be dialed": not bad_shared,
        "the capture lost no segment": not trace.lost and not trace.gaps,
    }
    for kind, values in summary.items():
        if not values["relays"]:
            continue
        checks[f"{kind}: every relay reached the tip after each event"] = not any(
            entry[kind]["never"] for entry in to_tip.values() if kind in entry)
        checks[f"{kind}: every relay got every block while at the tip"] = not values["blocks_missed"]
        checks[f"{kind}: steady header delays on normal links stayed within {LAG_GOAL:g} s"] = not values["late_steady_normal"]
        checks[f"{kind}: local roots stayed connected"] = not values["local_roots_lost"]
        if values["grew"] is not None:
            checks[f"{kind}: memory, descriptors and connections did not grow"] = not values["grew"]

    # The two peer faults that need their own actors.
    stops = list(zip([t for t, e in record["timeline"] if e == "stop"],
                     [t for t, e in record["timeline"] if e == "resume"]))
    windows = [(start + a + 1190, start + b + 60) for a, b in stops]
    silent = {kind: {"connections": got["connections"], "dropped_after_s": spread(got["waits"], 1),
                     "still_open": len(got["open"]),
                     "oldest_open_s": round(max(got["open"], default=0))}
              for kind, got in silent_waits(record.get("silent", []), kind_of, windows, end).items()}
    lone = record.get("lone") and lone_relays({n["name"]: n for n in record["nodes"]}, by_node,
                                              record["lone"], stops, start)
    connections = dialed(trace, {ip: spec.kind for ip, spec in specs.items()
                                 if spec.role != "producer"}, [start + b for _, b in stops])

    name_of = {ip: spec.name for ip, spec in specs.items()}
    report = {
        "harness": {**record["args"], "f": F, "seconds": round(end - start)},
        "layout": [{"name": s.name, "kind": s.kind, "role": s.role, "style": s.style,
                    "side": s.side, "ip": s.ip, "pool": s.pool, "slow": s.slow,
                    "delay_ms": round(1000 * s.delay, 1)} for s in specs.values()],
        "timeline": record["timeline"],
        "chain": {"blocks": len(chain), "measured": len(measured),
                  "tip": chain[-1]["hash"] if chain else None},
        "kinds": summary, "time_to_tip": to_tip, "agreements": record["agreements"],
        "peers_by_phase": by_phase, "lost_half_of_the_hot_peers": halved,
        "dead_peers_dropped": dead_peers,
        "silent_upstream": silent, "lone_producer": lone, "connections_by_the_opener": connections,
        "payments": paid,
        "transactions": {"sent_again_on_one_connection": sum(n - 1 for n in same.values()),
                         "sent_again_after_a_rollback": rolled,
                         "sent_again_after_a_reconnect": across,
                         "examples": [{"from": name_of.get(src), "tx": tx, "times": n}
                                      for (_, src, tx), n in list(same.items())[:10]]},
        "sharing": {"shared": sum(total_shared.values()), "undialable": sum(bad_shared.values()),
                    # Nodes named with a port that they do not listen on, by their kind.
                    "wrong_port_by_kind_of_the_named_node": dict(sum(
                        (collections.Counter({kind_of[ip]: n}) for ip, n in wrong_ports.items()),
                        collections.Counter())),
                    "examples": [{**e, "from": name_of.get(e["from"], e["from"])}
                                 for e in share_examples]},
        "crashes": record["crashes"],
        "capture": {"lost": trace.lost, "gaps": trace.gaps},
    }
    return report, checks


def table(report):
    """A short table by node kind."""
    rows = [("kind", "n", "tip s: start/restart/join/heal/resume (p50|max, !never)",
             "normal delay ms p50/p95/max", "miss", "copies mean/max", "KB/blk", "hot/tgt",
             "est/tgt", "local", "conns", "RSS early>late/max", "fds", "cpu%")]
    for kind, v in report["kinds"].items():
        if not v["relays"]:
            continue
        tips = []
        for event in ("start", "restart", "join", "heal", "resume"):
            entry = report["time_to_tip"].get(event, {}).get(kind)
            if not entry:
                tips.append("-")
                continue
            seconds = entry["seconds"]
            never = f"!{len(entry['never'])}" if entry["never"] else ""
            tips.append(f"{seconds['p50']:.0f}|{seconds['max']:.0f}{never}" if seconds else never)
        delay, copies, kb = v["delay_ms"], v["body_copies"], v["kb_per_block"]
        rss = v["rss_mb"]
        rows.append((kind, str(v["relays"]), " / ".join(tips),
                     f"{delay['p50']:.0f}/{delay['p95']:.0f}/{delay['max']:.0f}" if delay else "-",
                     str(v["blocks_missed"]),
                     f"{copies['mean']}/{copies['max']}" if copies else "-",
                     str(kb["p50"]) if kb else "-",
                     f"{v['hot_over_target']:.2f}" if v["hot_over_target"] is not None else "-",
                     f"{v['established_over_target']:.2f}"
                     if v["established_over_target"] is not None else "-",
                     str(v["local_roots_held"]), str(v["connections_max"]),
                     f"{rss['early_late'][0]}>{rss['early_late'][1]}/{rss['max']:.0f}",
                     str(v["fds"]["max"]), str(v["cpu_percent"])))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip()
                     for row in rows)


# Start


def pinned(manifest_profiles=("prime-mainnet", "vector-mainnet", "cardano-mainnet")):
    """(folders of the stock releases, the Dingo binary, {profile: configuration file}), fetched
    once while there is still a network."""
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    releases, settings = {}, {}
    (root / "reference").mkdir(parents=True, exist_ok=True)
    with open(root / "reference/lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for version in STOCK:
            pin = reference.release(manifest, version)
            releases[version] = reference.unpacked(root, f"cardano-node-{version}", pin["url"],
                                                   pin["sha256"],
                                                   ["./bin/cardano-node", "./bin/cardano-cli"])
        dingo = reference.unpacked(root, "dingo-0.103.3", reference.DINGO_URL,
                                   reference.DINGO_SHA256, ["dingo"]) / "dingo"
        for name in manifest_profiles:
            profile = next(p for p in manifest["profiles"] if p["name"] == name)
            settings[name] = dict(reference.profile_files(root, profile))[profile["config"]["path"]]
    return releases, dingo, settings


def inside(args, run):
    """Runs in the private namespaces."""
    libc = ctypes.CDLL(None, use_errno=True)
    # A cap only: each Marrow node keeps up to about 150 MB of write-ahead log and tables.
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=24g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    for path, text in (("/etc/resolv.conf", f"nameserver {DNS}\n"),
                       ("/etc/hosts", "127.0.0.1 localhost\n::1 localhost\n"),
                       ("/etc/nsswitch.conf", "hosts: files dns\n")):
        source = run / path.rsplit("/", 1)[1]
        source.write_text(text)
        if libc.mount(os.fsencode(source), os.fsencode(os.path.realpath(path)), None,
                      ctypes.c_ulong(4096), None):  # MS_BIND
            raise cluster.Failure(f"cannot bind a lab file over {path}")
    os.umask(0o077)  # the node refuses keys that others can read
    _, entry, apex = cluster.pinned_inputs()
    releases, dingo, settings = pinned()
    crowd = Crowd(args, run, releases, dingo, entry, apex, settings)
    report, checks, status = {}, {}, 125
    try:
        chain = crowd.execute()
        crowd.close()
        crowd.keep_files()
        record = record_of(crowd, chain)
        (crowd.out / "record.json").write_text(json.dumps(record) + "\n")
        report, checks = report_of(record, crowd.samples,
                                   Trace(read_events(crowd.out / "events.jsonl")))
        status = 0 if all(checks.values()) else 1
    except cluster.Stop as stop:
        status = 128 + stop.signum
        log(f"stopped by signal {stop.signum}")
    except (cluster.Failure, OSError, subprocess.SubprocessError, ValueError, KeyError,
            IndexError, TypeError, StopIteration) as error:
        report["error"] = f"{type(error).__name__}: {error}"
        log(f"failed: {report['error']}")
        import traceback
        traceback.print_exc()
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        crowd.close()
    report = {**report, "checks": checks, "pass": status == 0}
    if crowd.out.is_dir():
        (crowd.out / "report.json").write_text(json.dumps(report, indent=1) + "\n")
    if status in (0, 1):
        log("\n" + table(report))
        print(json.dumps(report, indent=1), flush=True)
    return status


def analyze(folder):
    """The report of a run again, from the files that --keep left in `folder`."""
    record = json.loads((folder / "record.json").read_bytes())
    report, checks = report_of(record, list(read_events(folder / "samples.jsonl")),
                               Trace(read_events(folder / "events.jsonl")))
    report = {**report, "checks": checks, "pass": all(checks.values())}
    log("\n" + table(report))
    print(json.dumps(report, indent=1))
    return 0 if report["pass"] else 1


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--analyze", type=Path, metavar="DIR",
                        help="only report again from the files that --keep left in DIR")
    parser.add_argument("--small", action="store_true", help="12 relays and 15 minutes")
    parser.add_argument("--relays", type=int, help="relays at the start (default 50, --small 12)")
    parser.add_argument("--producers", type=int, choices=(5, 6),
                        help="default 6 (--small 5)")
    parser.add_argument("--cycles", type=int, default=1, help="hours of events (not --small)")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--slow-rate", default="256kbit", help="of the slow relays (tc rate)")
    parser.add_argument("--tx-every", type=float, default=3.0, help="seconds between payments")
    parser.add_argument("--tx-bytes", type=int, default=3000, help="metadata of each payment")
    parser.add_argument("--keep", type=Path, help="configurations, logs, events and the report")
    args = parser.parse_args(argv)
    if not args.marrow and not args.analyze:
        parser.error("--marrow is required")
    args.relays = args.relays or (12 if args.small else 50)
    args.producers = args.producers or (5 if args.small else 6)
    if args.small:
        args.cycles = 1
    return args


def main(argv):
    args = parse_args(argv)
    if args.analyze:
        return analyze(args.analyze)
    args.marrow = args.marrow.resolve()
    os.environ["PATH"] = f"{os.environ.get('PATH', os.defpath)}:/usr/sbin:/sbin"  # ip, tc, iptables
    if MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(MOUNT_MARK)))
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    pinned()
    mount = tempfile.mkdtemp(prefix="marrow-crowd.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
