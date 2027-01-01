#!/usr/bin/env python3
"""Follow a network with Marrow beside an independent stock node, and judge the record.

    follow.py prepare --network NAME --topology FILE --marrow PATH --stock PATH
                      --marrow-db DIR --stock-db DIR --out DIR [--mode run|serve] [--apis]
                      [--live] [--port-base PORT]
    follow.py observe --out DIR [--state-every SECONDS] [--sample-every SECONDS]
                      [--probe-every SECONDS] [--depth BLOCKS] [--lag-limit SECONDS]
                      [--answer-limit SECONDS] [--fork-limit SECONDS] [--fork-depth BLOCKS]
                      [--tip-age SECONDS]
    follow.py report --out DIR [--days 7] [--epochs 3] [--fault NAME] [--gap-limit SECONDS]
                     [--lag-limit SECONDS] [--fork-limit SECONDS] [--fork-depth BLOCKS]
                     [--note-window SECONDS] [--epoch-grace SECONDS]
    follow.py note --out DIR [--node marrow|stock] TEXT
    follow.py state --out DIR --at SLOT:HASH
    follow.py lab --marrow PATH [--node VERSION] [--topology legacy|p2p] [--mode run|serve]
                  [--apis] [--keep DIR]

prepare takes the configuration and genesis files of the network profile NAME from the Marrow
release at --marrow (share/marrow), writes them and the topology of both nodes into --out, and
prints one JSON object: the command line, log file and a systemd-run command of Marrow, of the
stock node (--stock: the cardano-node binary or its folder) and of the observer. Both nodes get
the peers of --topology and never each other. Both listen on loopback only and take nothing from
others: DiffusionMode InitiatorOnly, no peer sharing, no ledger peers, advertise false. Only the
observer asks them, over their node sockets and loopback metrics and API ports. Without --live,
prepare refuses a topology with an address that is not loopback. Marrow in serve mode reads no
diffusionMode, as Dingo, and dials the peers of a P2P topology duplex: prepare refuses that with
a public peer. A Producers list, as Vector mainnet has, is dialed one way in both modes.

observe attaches to both running nodes and appends JSON lines to files in --out until it gets
SIGINT or SIGTERM. It follows the chain of a node once the node's tip is at most --tip-age old,
not while the node syncs. A later observe goes on with the same record: chain.jsonl (each roll
forward and backward of each node, over node-to-client ChainSync), mempool.jsonl (each
transaction that the mempool of a node holds), samples.jsonl (the tips; each --sample-every the
memory, CPU time, threads, open files and database size of both nodes and of the observer, and
the tips of the data APIs), metrics.jsonl (the Prometheus values), state.jsonl (the state
comparisons), events.jsonl, log.jsonl (the warnings and errors of Marrow's log) and
alerts.jsonl. An alert also goes to
standard error: a node that ended or does not answer, a node without a new block for
--lag-limit while the other has some, a difference of the chains beyond --fork-limit or
--fork-depth, a state answer that differs, three state comparisons in a row that fail.

A state comparison runs each --state-every seconds and after each epoch change. It asks both
nodes at one point --depth blocks below their common tip: the point, block number, system start,
era history and era, the ledger tip, epoch, protocol parameters and updates, the whole UTxO set
by digest, the ledger state (accounts with rewards, stake snapshots, blocks made), the chain
state (nonces, counters), stake distribution and snapshots, pools, the account state and, from
Conway, the governance state. Two answers are equal byte for byte, or in value where two
encodings of one value may differ. The raw answers that differ are kept in diffs/.

report reads only the record and prints one JSON report with a verdict. pass needs: --days of
observation from the first common tip and --epochs epoch changes; no gap in the observation
longer than --gap-limit; no difference of the chains at common heights that lasts longer than
--fork-limit or is deeper than --fork-depth; no state answer that differs; a state comparison in
each epoch (a first or last epoch of less than --epoch-grace in the record needs none); no stop
of a node without a note; no node behind the other for longer than --lag-limit. --fault NAME
changes the record in memory first and must turn the verdict to fail: short (less than --days),
epochs (no epoch change), gap, fork (Marrow stays on a branch of its own), deep-fork (a short
branch of its own, one block deeper than --fork-depth), state (an answer differs), no-state (an
epoch without a comparison), stop (an unplanned stop of Marrow), behind (Marrow too late).

note records a planned action, for example a restart by the operator. The report then counts one
stop of each node (or of --node) that starts within --note-window as planned.

lab proves the tool in a private network of two stock producers (tools/cluster) with epochs of
100 slots and payments: a partition of the producers, a planned restart of Marrow, a restart of
the observer, then a halt and a kill of Marrow. The record before the halt must pass, each fault
in it must fail, and the whole record must fail for the halt and the kill alone.

stdout: JSON. Exit status: 0 pass (prepare, observe and note: done), 1 fail, 125 harness error.
"""

import argparse
import bisect
import collections
import copy
import datetime
import fcntl
import grp
import hashlib
import http.client
import ipaddress
import json
import os
import pwd
import re
import resource
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name)
                for name in ("sync", "reference", "state", "clients", "cluster", "txexercise")]
import cluster  # noqa: E402  the private network of the lab
import matrix  # noqa: E402  the queries of each node release
import n2c  # noqa: E402
import peers  # noqa: E402
import probe  # noqa: E402
import reference  # noqa: E402
import wire  # noqa: E402

SCHEMA = "marrow-follow/1"
REPORT = "marrow-follow-report/1"
NODES = ("marrow", "stock")
# The streams of the record that the report reads; metrics.jsonl is for people.
JUDGED = ("chain", "mempool", "samples", "events", "state", "log", "notes", "alerts")
# The streams that tell until when the observation ran.
OBSERVED = ("chain", "samples", "events", "state")
# The state that a comparison asks, by era query tag of tools/clients: the ledger tip, epoch,
# parameters and updates, stake, UTxO set, genesis, ledger state, chain state, pools, the
# account state and, from Conway, governance.
STATE_TAGS = {0, 1, 3, 4, 5, 7, 11, 12, 13, 16, 19, 20, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
              33, 37}
PORT_BASE = 13700
# The report's limits: seconds, blocks.
LIMITS = {"gap": 600.0, "lag": 300.0, "fork": 120.0, "fork_depth": 5, "note": 600.0,
          "grace": 600.0}
# The recorded chain that the observer keeps in memory; ChainSync resumes from inside it.
KEPT_BLOCKS = 10_000
LOG_LINE = re.compile(r"\S+Z marrow (debug|info|warn|error): (.*)")
TICK = os.sysconf("SC_CLK_TCK")


class Refused(Exception):
    """A request that the tool does not carry out."""


def say(message):
    print(f"follow: {message}", file=sys.stderr, flush=True)


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


# The record


class Writer:
    """Appends records to the streams of an --out folder, each line with one write."""

    def __init__(self, out):
        self.out, self.files, self.lock = out, {}, threading.Lock()

    def __call__(self, stream, record):
        data = (json.dumps(record, separators=(",", ":")) + "\n").encode()
        with self.lock:
            if (fd := self.files.get(stream)) is None:
                fd = os.open(self.out / f"{stream}.jsonl", os.O_RDWR | os.O_APPEND | os.O_CREAT,
                             0o600)
                self.files[stream] = fd
                size = os.fstat(fd).st_size
                if size and os.pread(fd, 1, size - 1) != b"\n":  # a writer was killed mid-line
                    os.write(fd, b"\n")
            while data:
                data = data[os.write(fd, data):]

    def close(self):
        with self.lock:
            for fd in self.files.values():
                os.close(fd)
            self.files.clear()


def records(out, stream):
    """The records of a stream, oldest first; a line that was not written whole is skipped."""
    try:
        file = open(out / f"{stream}.jsonl", "rb")
    except FileNotFoundError:
        return
    with file:
        for line in file:
            if line.endswith(b"\n"):
                try:
                    yield json.loads(line)
                except ValueError:
                    pass


def read_config(out):
    config = json.loads((out / "follow.json").read_bytes())
    if config.get("schema") != SCHEMA:
        raise Refused(f"{out} does not hold a {SCHEMA} record")
    return config


class Record:
    """What observe and note wrote into one folder."""

    def __init__(self, config, **streams):
        self.config = config
        self.streams = {name: list(streams.get(name, ())) for name in JUDGED}


def load(out):
    return Record(read_config(out), **{name: records(out, name) for name in JUDGED})


# The chains


class Chain:
    """One node's chain as its ChainSync tells it: a block at each height from the first one
    recorded to the tip."""

    def __init__(self):
        self.blocks = {}   # height: (hash, slot)
        self.reached = {}  # height: when the tip first was at it or above
        self.tip = None    # the height of the tip; -1 at origin
        self.rolled = 0.0  # when the node last went back

    def start(self, t, height, digest, slot):
        """The node's chain is known to end with this block."""
        self.blocks = {height: (digest, slot)} if digest else {}
        self.reached = {height: t} if digest else {}
        self.tip = height

    def add(self, t, height, digest, slot):
        if self.tip is not None and height <= self.tip:
            self.cut(height - 1)
        self.blocks[height] = digest, slot
        self.tip = height
        self.reached.setdefault(height, t)

    def cut(self, height):
        while self.tip is not None and self.tip > height:
            self.blocks.pop(self.tip, None)
            self.reached.pop(self.tip, None)
            self.tip -= 1
        self.tip = height

    def forget(self, height):
        """Drop what is recorded below `height`."""
        for table in (self.blocks, self.reached):
            for old in [h for h in table if h < height]:
                del table[old]


def differ(a, b, height):
    x, y = a.blocks.get(height), b.blocks.get(height)
    return x is not None and y is not None and x[0] != y[0]


class Chains:
    """Both nodes' chains, from the chain records in order of time: where they differ at common
    heights and how long one node is behind the other."""

    def __init__(self, lag_limit):
        self.chain = {node: Chain() for node in NODES}
        self.lag_limit = lag_limit
        self.run, self.floor, self.last = None, None, None  # observer run, its first record
        self.in_step = None  # when both tips first were the same block
        self.difference = None  # the open one
        self.differences = []  # all of them, also the open one
        self.lags = dict.fromkeys(NODES, 0.0)  # the longest time that each was behind
        self.behind = []  # each time that a node was behind for longer than the limit
        self.late = dict.fromkeys(NODES)  # the open one of each node

    def apply(self, record):
        t, chain = record["t"], self.chain[record["n"]]
        if record["run"] != self.run:
            # What happened between two observer runs is unknown: no lag and no difference
            # spans them.
            if self.difference:
                self.difference["to"] = self.last
                self.difference = None
            self.run, self.floor = record["run"], t
        self.last = t
        self.measure(t)
        if record["k"] == "tip":
            chain.start(t, record["b"], record["h"], record["slot"])
        elif record["k"] == "f":
            chain.add(t, record["b"], record["h"], record["slot"])
        else:
            chain.rolled = t
            chain.cut(record["b"])
        a, b = (self.chain[node] for node in NODES)
        if (self.in_step is None and a.tip == b.tip and a.tip is not None
                and (block := a.blocks.get(a.tip)) is not None and block == b.blocks.get(b.tip)):
            self.in_step = t
        self.compare(t)
        self.measure(t)

    def compare(self, t):
        a, b = (self.chain[node] for node in NODES)
        found = None
        if a.tip is not None and b.tip is not None:
            top = min(a.tip, b.tip)
            if differ(a, b, top):
                low = top
                if self.difference and self.difference["height"] <= top \
                        and differ(a, b, self.difference["height"]):
                    low = self.difference["height"]  # the fork has not moved
                while differ(a, b, low - 1):
                    low -= 1
                found = low, top - low + 1
        if found is None:
            if self.difference:
                self.difference["to"] = t
                self.difference = None
            return
        low, depth = found
        if self.difference is None:
            self.difference = {"from": t, "to": None, "height": low, "slot": a.blocks[low][1],
                               "depth": depth}
            self.differences.append(self.difference)
        self.difference["height"] = low
        self.difference["depth"] = max(self.difference["depth"], depth)

    def measure(self, t):
        """The lag of each node at time t: since when the other has a block above its tip."""
        if self.in_step is None:
            return
        for node, other in (NODES, NODES[::-1]):
            a, b = self.chain[node], self.chain[other]
            since = None
            if a.tip is not None and b.tip is not None and b.tip > a.tip:
                since = b.reached.get(a.tip + 1)
            if since is not None:
                # A node that goes to another branch stands lower for a moment.
                since = max(since, self.floor, a.rolled)
                self.lags[node] = max(self.lags[node], t - since)
            if since is None or t - since <= self.lag_limit:
                self.late[node] = None
                continue
            if (episode := self.late[node]) is None:
                episode = self.late[node] = {"node": node, "from": since, "to": t}
                self.behind.append(episode)
            episode["to"] = t

    def common(self, depth):
        """(height, hash, slot) of the highest block that both chains hold at least `depth`
        blocks below both tips, or None."""
        a, b = (self.chain[node] for node in NODES)
        if a.tip is None or b.tip is None:
            return None
        height = min(a.tip, b.tip) - depth
        while differ(a, b, height):
            height -= 1
        if (block := a.blocks.get(height)) is None or b.blocks.get(height) is None:
            return None
        return height, *block


def era_table(interpreter):
    """[first slot, first epoch, slots per epoch, seconds from the system start, seconds per
    slot] of each era of a GetInterpreter answer, which states picoseconds and milliseconds."""
    return [[start[1], start[2], parameters[0], start[0] / 1e12, parameters[1] / 1000]
            for start, _end, parameters in interpreter]


def era_of(slot, eras):
    return next(era for era in reversed(eras) if era[0] <= slot)


def epoch_of(slot, eras):
    start, epoch, size = era_of(slot, eras)[:3]
    return epoch + (slot - start) // size


def slot_time(slot, eras):
    """Seconds from the system start to a slot."""
    start, _, _, seconds, length = era_of(slot, eras)
    return seconds + (slot - start) * length


def utc_seconds(system_start):
    """The POSIX time of a GetSystemStart answer: [year, day of the year, picoseconds]."""
    year, day, picoseconds = system_start
    first = datetime.datetime(year, 1, 1, tzinfo=datetime.timezone.utc)
    return first.timestamp() + (day - 1) * 86400 + picoseconds / 1e12


# The judge


def percentiles(samples):
    """p50, p95, p99 and maximum of (value, slot) samples."""
    if not samples:
        return None
    ordered = sorted(samples)

    def at(q):
        return round(ordered[min(len(ordered) - 1, int(q * len(ordered)))][0], 3)

    return {"count": len(ordered), "min": round(ordered[0][0], 3), "p50": at(0.5),
            "p95": at(0.95), "p99": at(0.99), "max": round(ordered[-1][0], 3),
            "max_slot": ordered[-1][1]}


def slope(points):
    """The least-squares slope of (x, y) points, or None for fewer than three."""
    if len(points) < 3:
        return None
    mean_x = sum(x for x, _ in points) / len(points)
    mean_y = sum(y for _, y in points) / len(points)
    spread = sum((x - mean_x) ** 2 for x, _ in points)
    return sum((x - mean_x) * (y - mean_y) for x, y in points) / spread if spread else None


def differs(verdict):
    """Whether a comparison verdict of probe.compare counts against Marrow."""
    return verdict not in ("exact", "equivalent") and not verdict.startswith(
        "the source did not answer")


def log_class(line):
    """The message of a log line without what varies between two of its kind."""
    match = LOG_LINE.match(line)
    text = match[2] if match else line
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|\[[0-9a-f:]+\](?::\d+)?", "<address>",
                  text)
    text = re.sub(r"\b[0-9a-f]{8,}\b", "<hex>", text)
    return re.sub(r"\d+", "N", text)[:200]


def process_usage(samples, name, start):
    """Memory, CPU time, threads, open files and database size of one process over the record."""
    lives = {}
    for sample in samples:
        if sample["n"] == name:
            lives.setdefault((sample["pid"], sample["started"]), []).append(sample)
    if not lives:
        return None
    every = [sample for life in lives.values() for sample in life]
    watched = [life for life in ([s for s in life if s["t"] >= start] for life in lives.values())
               if life]
    out = {"restarts": len(lives) - 1,
           "max_rss_mb": round(max(s["peak"] for s in every) / 2**20, 1),
           "threads_max": max(s["threads"] for s in every),
           "open_files_max": max(s["fds"] for s in every)}
    if not watched:
        return out
    longest = max(watched, key=lambda life: life[-1]["t"] - life[0]["t"])
    rise = slope([(s["t"], s["rss"]) for s in longest])
    # A process that started before the observation brings the CPU time of before along.
    cpu = sum(life[-1]["cpu"] - (0 if life[0]["started"] >= start else life[0]["cpu"])
              for life in watched)
    seconds = max(max(s["t"] for life in watched for s in life) - start, 1)
    out.update(rss_slope_mb_per_day=None if rise is None else round(rise * 86400 / 2**20, 2),
               slope_hours=round((longest[-1]["t"] - longest[0]["t"]) / 3600, 3),
               cpu_seconds=round(cpu, 2), cpu_seconds_per_day=round(cpu * 86400 / seconds, 1))
    sizes = [(s["t"], s["db"]) for life in watched for s in life if "db" in s]
    if sizes:
        sizes.sort()
        out["database_mb"] = {"first": round(sizes[0][1] / 2**20, 1),
                              "last": round(sizes[-1][1] / 2**20, 1)}
    return out


def judge(record, days=7.0, epochs=3, limits=None):
    """The report and verdict of a record."""
    limits = {**LIMITS, **(limits or {})}
    failures = []
    streams = record.streams
    chain = sorted(streams["chain"], key=lambda r: r["t"])
    last = max((r["t"] for name in OBSERVED for r in streams[name]), default=0.0)
    chains = Chains(limits["lag"])
    adopted = {node: {} for node in NODES}  # hash: its first roll forward
    had = {node: set() for node in NODES}  # also the block that a node held at the attach
    rollbacks = {node: [] for node in NODES}
    tips = {node: ([], []) for node in NODES}  # times and heights of the tip
    for r in chain:
        node = r["n"]
        before = chains.chain[node].tip
        chains.apply(r)
        if r.get("h"):
            had[node].add(r["h"])
        if r["k"] == "f":
            adopted[node].setdefault(r["h"], r)
        elif r["k"] == "r" and before is not None and before > r["b"]:
            rollbacks[node].append({"at": iso(r["t"]), "slot": r.get("slot"),
                                    "depth": before - r["b"]})
        tips[node][0].append(r["t"])
        tips[node][1].append(chains.chain[node].tip)
    chains.measure(last)
    head = {"schema": REPORT, "network": record.config.get("network"),
            "mode": record.config.get("mode"), "stock": record.config.get("release"),
            "marrow": record.config.get("marrow_version"), "limits": limits,
            "asked": {"days": days, "epochs": epochs}}
    if (start := chains.in_step) is None:
        return {**head, "verdict": "fail",
                "failures": ["the nodes never held the same block at their tips"]}

    # Observation
    answered = [r["t"] for r in streams["samples"]
                if r["k"] == "cycle" and r["t"] >= start and all(r["tips"].get(n) for n in NODES)]
    end = max(answered, default=start)
    observed = (end - start) / 86400
    if observed < days:
        failures.append(f"observed {observed:.4f} days from the first common tip, {days} asked")
    gaps = [(a, b) for a, b in zip([start, *answered], answered) if b - a > limits["gap"]]
    if last - end > limits["gap"]:
        gaps.append((end, last))
    failures += [f"no observation of both nodes for {b - a:.0f} s from {iso(a)}" for a, b in gaps]

    # Epochs and state
    eras = next((e["eras"] for e in reversed(streams["events"]) if e["k"] == "eras"), None)
    first_epoch = latest = None
    spans = {}  # epoch: (first, last) time of its blocks
    if eras is None:
        failures.append("the record has no era history")
    else:
        for r in (r for node in NODES for r in adopted[node].values()):
            if start <= r["t"] <= end:
                epoch = epoch_of(r["slot"], eras)
                first_t, last_t = spans.get(epoch, (r["t"], r["t"]))
                spans[epoch] = min(first_t, r["t"]), max(last_t, r["t"])
        if spans:
            first_epoch, latest = min(spans), max(spans)
    changes = latest - first_epoch if spans else 0
    if changes < epochs:
        failures.append(f"{changes} epoch changes, {epochs} asked")
    compared, equivalent = collections.Counter(), collections.Counter()
    silent = collections.Counter()  # queries that the stock node did not answer
    differing, invalid = [], 0
    for s in streams["state"]:
        if not s.get("valid"):
            invalid += 1
            continue
        epoch = epoch_of(s["slot"], eras) if eras else None
        compared[epoch] += 1
        bad = {name: v for name, v in s["results"].items() if differs(v)}
        equivalent.update(name for name, v in s["results"].items() if v == "equivalent")
        silent.update(name for name, v in s["results"].items()
                      if v.startswith("the source did not answer"))
        if bad:
            differing.append({"at": iso(s["t"]), "slot": s["slot"], "epoch": epoch, "answers": bad})
            failures.append(f"differing state answer at slot {s['slot']} (epoch {epoch}): "
                            + ", ".join(sorted(bad)))
    for epoch in range(first_epoch, latest + 1) if spans else ():
        if compared[epoch]:
            continue
        begin = start if epoch == first_epoch else spans.get(epoch, (None,))[0]
        finish = end if epoch == latest else spans.get(epoch + 1, (None,))[0]
        edge = epoch in (first_epoch, latest) and begin is not None and finish is not None
        if not (edge and finish - begin < limits["grace"]):
            failures.append(f"no state comparison in epoch {epoch}")

    # Chains
    listed = []
    for d in chains.differences:
        seconds = (d["to"] if d["to"] is not None else last) - d["from"]
        listed.append({"at": iso(d["from"]), "seconds": round(seconds, 3), "depth": d["depth"],
                       "slot": d["slot"], "resolved": d["to"] is not None})
        if seconds > limits["fork"] or d["depth"] > limits["fork_depth"]:
            failures.append(f"chain difference of {d['depth']} blocks for {seconds:.0f} s from "
                            f"{iso(d['from'])}, slot {d['slot']}"
                            + ("" if d["to"] is not None else ", not resolved"))
    for episode in chains.behind:
        if episode["to"] >= start:
            failures.append(f"{episode['node']} was behind the other node for "
                            f"{episode['to'] - episode['from']:.0f} s from {iso(episode['from'])}")

    # Stops
    notes = sorted(streams["notes"], key=lambda r: r["t"])
    used, stops = set(), []
    for down in sorted((e for e in streams["events"] if e["k"] == "down"), key=lambda e: e["t"]):
        node = down["n"]
        note = next((i for i, n in enumerate(notes)
                     if (i, node) not in used and n.get("node") in (None, node)
                     and down["seen"] - limits["note"] <= n["t"] <= down["t"]), None)
        stop = {"node": node, "between": [iso(down["seen"]), iso(down["t"])],
                "planned": note is not None}
        if note is None:
            failures.append(f"unplanned stop of {node} between {iso(down['seen'])} and "
                            f"{iso(down['t'])}")
        else:
            used.add((note, node))
            stop["note"] = notes[note]["text"]
        stops.append(stop)

    # Delay of each block, and blocks of one node only
    delays = []
    for digest, mine in adopted["marrow"].items():
        theirs = adopted["stock"].get(digest)
        if theirs and not mine.get("old") and not theirs.get("old") and mine["t"] >= start:
            late = (mine["m"] - theirs["m"] if mine["run"] == theirs["run"]
                    else mine["t"] - theirs["t"])
            delays.append((1000 * late, mine["slot"]))
    blocks = {node: {h for h, r in adopted[node].items() if r["t"] >= start} for node in NODES}
    alone = {}
    for node, other in (NODES, NODES[::-1]):
        # A block of the last lag limit may still be on its way.
        found = [r for h, r in adopted[node].items()
                 if h not in had[other] and start <= r["t"] <= end - limits["lag"]]
        alone[node] = {"count": len(found),
                       "blocks": [{"at": iso(r["t"]), "slot": r["slot"], "height": r["b"],
                                   "hash": r["h"]} for r in found[:20]]}

    # Mempools
    held = {node: {r["id"] for r in streams["mempool"]
                   if r["k"] == "tx" and r["n"] == node and r["t"] >= start} for node in NODES}
    either, both = held["marrow"] | held["stock"], held["marrow"] & held["stock"]
    in_blocks = {tx for r in adopted["stock"].values() if r["t"] >= start
                 for tx in r.get("txs", ())}

    # Data APIs
    apis = {}
    for r in streams["samples"]:
        if r["k"] != "api":
            continue
        api = apis.setdefault(r["api"], {"samples": 0, "errors": 0, "behind_marrow_max_blocks": 0,
                                         "unknown_blocks": 0})
        api["samples"] += 1
        if "error" in r:
            api["errors"] += 1
            continue
        times, heights = tips["marrow"]
        at = bisect.bisect_right(times, r["t"]) - 1
        if at >= 0 and heights[at] is not None:
            api["behind_marrow_max_blocks"] = max(api["behind_marrow_max_blocks"],
                                                  heights[at] - r["b"])
        api["unknown_blocks"] += not any(r["h"] in blocks for blocks in had.values())

    classes = collections.Counter((r["level"], log_class(r["line"])) for r in streams["log"])
    levels = collections.Counter(r["level"] for r in streams["log"])
    samples = [r for r in streams["samples"] if r["k"] == "proc"]
    return {
        **head,
        "verdict": "fail" if failures else "pass",
        "failures": failures,
        "observed": {"from": iso(start), "to": iso(end), "days": round(observed, 5),
                     "warmup_seconds": round(start - chain[0]["t"], 1), "gaps":
                     [{"from": iso(a), "seconds": round(b - a, 1)} for a, b in gaps],
                     "observer_runs": sum(e["k"] == "observer" and e["event"] == "start"
                                          for e in streams["events"])},
        "epochs": {"first": first_epoch, "last": latest, "changes": changes},
        "blocks": {node: len(blocks[node]) for node in NODES} | {
            "both": len(blocks["marrow"] & blocks["stock"]),
            "only_marrow": alone["marrow"], "only_stock": alone["stock"]},
        "forks": {"differences": {"count": len(listed),
                                  "longest_seconds": max((d["seconds"] for d in listed), default=0),
                                  "deepest": max((d["depth"] for d in listed), default=0),
                                  "list": listed[:100]},
                  "rollbacks": {node: {"count": len(rollbacks[node]),
                                       "deepest": max((r["depth"] for r in rollbacks[node]),
                                                      default=0),
                                       "deeper_than_one": [r for r in rollbacks[node]
                                                           if r["depth"] > 1][:50]}
                                for node in NODES}},
        "delay_ms": percentiles(delays),
        "behind_seconds_max": {node: round(chains.lags[node], 1) for node in NODES},
        "state": {"comparisons": sum(compared.values()),
                  "by_epoch": {str(e): n for e, n in sorted(compared.items(), key=str)},
                  "equivalent": dict(equivalent), "differing": differing,
                  "not_answered_by_stock": dict(silent), "invalid": invalid},
        "mempool": {"marrow": len(held["marrow"]), "stock": len(held["stock"]),
                    "both": len(both),
                    "share_seen_by_both": round(len(both) / len(either), 4) if either else None,
                    "in_blocks": len(in_blocks),
                    "in_blocks_in_no_mempool": len(in_blocks - either)},
        "stops": stops,
        "processes": {name: process_usage(samples, name, start) for name in (*NODES, "observer")},
        "apis": apis,
        "log": {"warn": levels["warn"], "error": levels["error"], "stderr": levels["stderr"],
                "classes": [{"level": level, "line": line, "count": n}
                            for (level, line), n in classes.most_common(30)]},
        "alerts": dict(collections.Counter(f"{a['kind']}:{a['node']}" for a in streams["alerts"])),
    }


# Faults


def forged(digest):
    """A hash that no block has."""
    return hashlib.blake2b(b"follow.py fault " + digest.encode(), digest_size=32).hexdigest()


def span(record, limits):
    """(the first common tip, the last time both nodes answered) of a record."""
    chains = Chains(limits["lag"])
    for r in sorted(record.streams["chain"], key=lambda r: r["t"]):
        chains.apply(r)
    start = chains.in_step
    if start is None:
        raise Refused("the record never has a common tip: no fault to add")
    return start, max((r["t"] for r in record.streams["samples"]
                       if r["k"] == "cycle" and all(r["tips"].get(n) for n in NODES)),
                      default=start)


def short(record, start, end, days, limits):
    until = start + 0.9 * days * 86400
    for name, stream in record.streams.items():
        record.streams[name] = [r for r in stream if r["t"] <= until]


def one_epoch(record, start, end, days, limits):
    for r in record.streams["events"]:
        if r["k"] == "eras":
            r["eras"] = [[0, 0, 1 << 62]]


def gap(record, start, end, days, limits):
    middle = (start + end) / 2
    for stream in record.streams.values():
        for r in stream:
            for key in ("t", "seen"):
                if r.get(key, 0) >= middle:
                    r[key] += limits["gap"] + 60


def fork(record, start, end, days, limits):
    middle = (start + end) / 2
    for r in record.streams["chain"]:
        if r["n"] == "marrow" and r["k"] == "f" and r["t"] >= middle:
            r["h"] = forged(r["h"])


def deep_fork(record, start, end, days, limits):
    """At a common tip in the second half, Marrow takes a branch of its own one block deeper
    than the limit and comes back at once."""
    depth = int(limits["fork_depth"]) + 1
    chains = Chains(limits["lag"])
    for r in sorted(record.streams["chain"], key=lambda r: r["t"]):
        chains.apply(r)
        a, b = chains.chain["marrow"], chains.chain["stock"]
        if (r["t"] >= (start + end) / 2 and a.tip is not None and a.tip == b.tip
                and all(h in a.blocks and h in b.blocks and not differ(a, b, h)
                        for h in range(a.tip - depth, a.tip + 1))):
            break
    else:
        raise Refused(f"the record has no common tip with {depth} blocks below it")
    tip = a.tip
    blocks = [(h, *a.blocks[h]) for h in range(tip - depth + 1, tip + 1)]
    base = {"n": "marrow", "run": r["run"], "m": r["m"]}
    back = {**base, "k": "r", "b": tip - depth}
    branch = [{**base, "k": "f", "b": h, "h": forged(digest), "slot": slot, "old": True}
              for h, digest, slot in blocks]
    again = [{**base, "k": "f", "b": h, "h": digest, "slot": slot, "old": True}
             for h, digest, slot in blocks]
    for step, extra in enumerate([back, *branch, back, *again], 1):
        record.streams["chain"].append({**extra, "t": r["t"] + step * 1e-4})


def state_answer(record, start, end, days, limits):
    valid = [s for s in record.streams["state"] if s.get("valid")]
    if not valid:
        raise Refused("the record has no state comparison")
    chosen = valid[len(valid) // 2]
    chosen["results"]["UTxO"] = "different"


def no_state(record, start, end, days, limits):
    """The comparisons of the epoch with the most blocks are lost."""
    eras = next(e["eras"] for e in reversed(record.streams["events"]) if e["k"] == "eras")
    counts = collections.Counter(epoch_of(r["slot"], eras) for r in record.streams["chain"]
                                 if r["k"] == "f" and start <= r["t"] <= end)
    epoch = counts.most_common(1)[0][0]
    record.streams["state"] = [s for s in record.streams["state"]
                               if not (s.get("valid") and epoch_of(s["slot"], eras) == epoch)]


def unplanned_stop(record, start, end, days, limits):
    middle = (start + end) / 2
    record.streams["notes"] = []
    record.streams["events"] += [
        {"k": "down", "n": "marrow", "t": middle, "seen": middle - 1, "pid": 0},
        {"k": "up", "n": "marrow", "t": middle + 1, "pid": 0, "started": middle}]


def late(record, start, end, days, limits):
    middle = (start + end) / 2
    for r in record.streams["chain"]:
        if r["n"] == "marrow" and r["t"] >= middle:
            r["t"] += limits["lag"] + 60
    record.streams["chain"] = [r for r in record.streams["chain"] if r["t"] <= end]


FAULTS = {"short": short, "epochs": one_epoch, "gap": gap, "fork": fork, "deep-fork": deep_fork,
          "state": state_answer, "no-state": no_state, "stop": unplanned_stop, "behind": late}


def inject(record, name, days=7.0, limits=None):
    """A copy of `record` with the fault."""
    limits = {**LIMITS, **(limits or {})}
    broken = Record(record.config, **copy.deepcopy(record.streams))
    FAULTS[name](broken, *span(broken, limits), days, limits)
    return broken


# The observer


def process_stat(pid):
    """(state, CPU seconds, start time) of a process."""
    fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()
    boot = int(re.search(rb"^btime (\d+)", Path("/proc/stat").read_bytes(), re.M)[1])
    return (fields[0].decode(), (int(fields[11]) + int(fields[12])) / TICK,
            boot + int(fields[19]) / TICK)


def process_usage_now(pid):
    state, cpu, started = process_stat(pid)
    status = dict(line.split(":", 1) for line in
                  Path(f"/proc/{pid}/status").read_text().splitlines())
    return {"pid": pid, "started": started, "state": state, "cpu": round(cpu, 2),
            "rss": int(status["VmRSS"].split()[0]) * 1024,
            "peak": int(status["VmHWM"].split()[0]) * 1024,
            "threads": int(status["Threads"]), "fds": len(os.listdir(f"/proc/{pid}/fd"))}


def find_process(argv):
    """(pid, start time) of the process that runs the node of this command line."""
    binary = os.fsencode(argv[0])
    socket_path = os.fsencode(argv[argv.index("--socket-path") + 1])
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            words = Path(f"/proc/{entry}/cmdline").read_bytes().split(b"\0")
            if words[0] != binary or socket_path not in words:
                continue
            state, _, started = process_stat(int(entry))
        except OSError:
            continue
        if state != "Z":
            return int(entry), started
    return None


def disk_bytes(folder):
    total = 0
    for root, _, names in os.walk(folder):
        for name in names:
            try:
                total += os.lstat(os.path.join(root, name)).st_blocks * 512
            except FileNotFoundError:
                pass  # a file that the node just removed
    return total


DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get(port, path):
    with DIRECT.open(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
        return response.read(16 << 20)


def prometheus(port):
    values = {}
    for line in http_get(port, "/metrics").decode(errors="replace").splitlines():
        if line and not line.startswith("#"):
            name, _, value = line.rpartition(" ")
            try:
                values[name] = float(value)
            except ValueError:
                pass
    return values


def api_tip(api, port):
    """The tip that a data API of Marrow serves."""
    if api == "ogmios":
        tip = json.loads(http_get(port, "/health"))["lastKnownTip"]
        if tip == "origin":
            raise ValueError("no block yet")
        return {"slot": tip["slot"], "h": tip["id"], "b": tip["height"]}
    block = json.loads(http_get(port, "/api/v0/blocks/latest"))
    return {"slot": block["slot"], "h": block["hash"], "b": block["height"]}


class Tail:
    """The new lines of a log file, from where the last observer stopped."""

    def __init__(self, path, saved=None):
        self.path = path
        self.inode, self.offset = (saved["inode"], saved["offset"]) if saved else (None, 0)

    def lines(self, limit=4 << 20):
        try:
            with open(self.path, "rb") as file:
                status = os.fstat(file.fileno())
                if status.st_ino != self.inode or status.st_size < self.offset:
                    self.inode, self.offset = status.st_ino, 0  # another file
                file.seek(self.offset)
                data = file.read(limit)
        except FileNotFoundError:
            return []
        end = data.rfind(b"\n") + 1
        if not end and len(data) == limit:
            end = limit  # one line longer than a read
        self.offset += end
        return data[:end].decode(errors="replace").splitlines()


class Follower(peers.Observer):
    """ChainSync of one node's socket into the record, from the recorded chain or the tip."""

    def __init__(self, watch, node, path, magic, version):
        super().__init__(node, str(path), magic)
        self.watch, self.node, self.version = watch, node, version
        self.live = False  # the node has sent all that it had when the session began

    def run(self):
        while not self.stopping.is_set():
            try:
                self.follow()
            except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
                self.watch.session(self.node, f"{type(error).__name__}: {error}")
                self.stopping.wait(1)

    def versions(self):
        return {0x8000 | self.version: [self.magic, False]}

    def intersect(self, protocol):
        self.live = False
        if points := self.watch.points(self.node):
            self.send(protocol, [4, points])
            if self.receive(protocol)[0] == 5:
                self.watch.session(self.node, None)
                return
        self.send(protocol, [4, [[]]])  # origin: the reply names the node's tip
        if (reply := self.receive(protocol))[0] != 5:
            raise ValueError("no intersection with origin")
        point, height = reply[2]
        if point:
            self.send(protocol, [4, [point]])
            if self.receive(protocol)[0] != 5:
                raise ValueError("the tip moved before the intersection")
        self.watch.start_chain(self.node, point, height)
        self.watch.session(self.node, None)

    def at_tip(self):
        self.live = True

    def forward(self, content):
        t, m = time.time(), time.monotonic()
        info = peers.block_info(content[2])
        fields = {"b": info["block"], "slot": info["slot"], "h": info["hash"]}
        if info["txs"]:
            fields["txs"] = info["txs"]
        self.watch.chain_record(self.node, "f", t, m, self.live, **fields)

    def backward(self, point):
        self.watch.back(self.node, time.time(), time.monotonic(), self.live, point)


class Pool(threading.Thread):
    """The transactions that the mempool of one node holds, through LocalTxMonitor."""

    def __init__(self, write, node, path, magic, version, stopping, timeout):
        super().__init__(daemon=True, name=f"pool-{node}")
        self.write, self.node, self.path = write, node, path
        self.magic, self.version, self.stopping, self.timeout = magic, version, stopping, timeout

    def run(self):
        while not self.stopping.is_set():
            try:
                self.watch()
            except (OSError, ValueError, peers.Truncated):
                self.stopping.wait(1)

    def watch(self):
        with wire.Monitor(self.path, self.magic, timeout=self.timeout,
                          versions=(self.version,)) as monitor:
            monitor.acquire()
            held = set()
            while True:
                ids = {wire.txid(tx) for tx in monitor.walk()}
                for tx in ids - held:
                    self.write("mempool", {"k": "tx", "t": time.time(), "n": self.node, "id": tx})
                held = ids
                monitor.await_change()
                while monitor.acquired(0.5) is None:
                    if self.stopping.is_set():
                        return


class Tips(threading.Thread):
    """The tip of one node, asked with a state query every `every` seconds."""

    def __init__(self, node, path, magic, version, stopping, every, timeout):
        super().__init__(daemon=True, name=f"tips-{node}")
        self.watcher = probe.Watcher(Path(path), magic, version, timeout=timeout)
        self.stopping, self.every = stopping, every
        self.last, self.answered = None, time.time()

    def run(self):
        while not self.stopping.is_set():
            sample = self.watcher.sample()
            now = time.time()
            self.last = now, sample
            if sample is not None:
                self.answered = now
            self.stopping.wait(self.every)
        self.watcher.close()


class Watch:
    """observe: the chains, mempools, tips, processes, log and state of both nodes into the
    record."""

    def __init__(self, out, options):
        self.out, self.options = out, options
        self.config = read_config(out)
        self.nodes = self.config["nodes"]
        self.write = Writer(out)
        self.lock = threading.Lock()  # guards the chain model and the order of chain records
        self.stopping = threading.Event()
        self.chains = Chains(options.lag_limit)
        self.run = 1
        self.identity = dict.fromkeys(NODES)  # [pid, start time, last time seen]
        self.eras, self.system_start, self.learned = None, None, 0.0
        self.followers = {}  # node: its ChainSync, from when its tip is recent
        self.compared = None  # (time, epoch) of the last valid state comparison
        self.failed = 0  # the comparisons in a row that gave no result
        self.child, self.retry_at = None, 0.0
        self.unanswered = set()
        self.sessions = dict.fromkeys(NODES)  # whether the ChainSync session is up
        self.active = set()  # the alerts that still hold
        self.resume()
        # The observer saw no block while it did not run.
        self.last_block = dict.fromkeys(NODES, time.time())

    def resume(self):
        """What the record says so far."""
        for r in records(self.out, "chain"):
            self.chains.apply(r)
            if len(self.chains.chain[r["n"]].blocks) > 2 * KEPT_BLOCKS:
                self.chains.chain[r["n"]].forget(r["b"] - KEPT_BLOCKS)
        seen = {}  # node: (pid, the last time that a cycle saw it)
        for r in records(self.out, "samples"):
            if r["k"] == "cycle":
                seen.update({node: (pid, r["t"]) for node, pid in r["pids"].items() if pid})
        tail = None
        for e in records(self.out, "events"):
            if e["k"] == "observer" and e["event"] == "start":
                self.run = e["run"] + 1
            elif e["k"] == "up":
                pid, t = seen.get(e["n"], (None, None))
                self.identity[e["n"]] = [e["pid"], e["started"], t if pid == e["pid"] else e["t"]]
            elif e["k"] == "down":
                self.identity[e["n"]] = None
            elif e["k"] == "eras":
                self.eras, self.system_start = e["eras"], e["system_start"]
            elif e["k"] == "tail":
                tail = e
        for s in records(self.out, "state"):
            if s.get("valid") and self.eras:
                self.compared = s["t"], epoch_of(s["slot"], self.eras)
        self.tail = Tail(self.nodes["marrow"]["log"], tail)

    def alert(self, key, kind, node, text):
        if key in self.active:
            return
        self.active.add(key)
        self.write("alerts", {"k": "alert", "t": time.time(), "kind": kind, "node": node,
                              "text": text})
        say(f"ALERT {kind}{'' if node is None else ' ' + node}: {text}")

    # Called by the followers

    def chain_record(self, node, kind, t, m, live, **fields):
        record = {"k": kind, "t": t, "m": m, "run": self.run, "n": node, **fields}
        if not live:
            record["old"] = True
        with self.lock:
            self.chains.apply(record)
            if kind == "f":
                self.last_block[node] = t
            self.write("chain", record)

    def start_chain(self, node, point, height):
        """The node's tip at the first attach, or where the recorded chain is unknown to it."""
        t = time.time()
        with self.lock:
            resync = self.chains.chain[node].tip is not None
        if resync:
            self.write("events", {"k": "resync", "t": t, "n": node})
        fields = ({"b": height, "slot": point[0], "h": point[1].hex()} if point
                  else {"b": -1, "slot": None, "h": None})
        self.chain_record(node, "tip", t, time.monotonic(), True, **fields)
        with self.lock:
            self.last_block[node] = t

    def back(self, node, t, m, live, point):
        slot, digest = (point[0], point[1].hex()) if point else (None, None)
        with self.lock:
            chain = self.chains.chain[node]
            if not point:
                height = -1
            else:
                lowest = min(chain.blocks, default=chain.tip)
                height = next((h for h in range(chain.tip, lowest - 1, -1)
                               if chain.blocks.get(h, (None,))[0] == digest), lowest - 1)
            if height == chain.tip:
                return  # the roll back to the intersection that starts each session
        self.chain_record(node, "r", t, m, live, b=height, slot=slot, h=digest)

    def points(self, node):
        """The recorded points to resume from: the tip and ever further below it."""
        with self.lock:
            chain = self.chains.chain[node]
            if chain.tip is None:
                return []
            found = [chain.blocks.get(chain.tip - n) for n in (0, *(1 << i for i in range(14)))]
        return [[slot, bytes.fromhex(digest)] for digest, slot in filter(None, found)]

    def session(self, node, error):
        up = error is None
        if self.sessions[node] != up:
            self.sessions[node] = up
            self.write("events", {"k": "session", "t": time.time(), "n": node, "up": up,
                                  **({} if up else {"error": error})})

    # The main loop

    def find(self, node):
        if (known := self.identity[node]) is not None:
            try:
                state, _, started = process_stat(known[0])
                if state != "Z" and abs(started - known[1]) <= 1:
                    return known[0], started
            except OSError:
                pass
        return find_process(self.nodes[node]["argv"])

    def processes(self, now):
        for node in NODES:
            found, known = self.find(node), self.identity[node]
            if known and (found is None or found[0] != known[0] or abs(found[1] - known[1]) > 1):
                self.write("events", {"k": "down", "t": now, "n": node, "pid": known[0],
                                      "seen": known[2]})
                self.alert(f"stopped {node} {known[0]} {known[1]}", "stopped", node,
                           f"process {known[0]} ended")
                self.identity[node] = known = None
                self.unanswered.discard(node)
            if found and known is None:
                self.write("events", {"k": "up", "t": now, "n": node, "pid": found[0],
                                      "started": found[1]})
                self.identity[node] = [*found, now]
                self.tips[node].answered = max(self.tips[node].answered, now)  # it may open
            elif found:
                known[2] = now

    def cycle(self, now):
        tips = {}
        for node in NODES:
            tips[node] = None
            if (asked := self.tips[node].last) and asked[1] is not None \
                    and now - asked[0] <= 2 * self.options.probe_every + 1:
                point, height = asked[1]
                tips[node] = [point[0], point[1].hex(), height] if point else [None, None, 0]
        pids = {node: self.identity[node] and self.identity[node][0] for node in NODES}
        self.write("samples", {"k": "cycle", "t": now, "tips": tips, "pids": pids})
        for node in NODES:
            if self.identity[node] is None:
                continue
            answered = self.tips[node].answered
            if now - answered > self.options.answer_limit:
                if node not in self.unanswered:
                    self.unanswered.add(node)
                    self.write("events", {"k": "unanswered", "t": now, "n": node,
                                          "since": answered})
                    self.alert(f"unanswered {node}", "unanswered", node,
                               f"no answer for {now - answered:.0f} s")
            elif node in self.unanswered:
                self.unanswered.discard(node)
                self.active.discard(f"unanswered {node}")
                self.write("events", {"k": "answered", "t": now, "n": node})

    def watch(self, now):
        with self.lock:
            self.chains.measure(now)
            for chain in self.chains.chain.values():
                if len(chain.blocks) > 2 * KEPT_BLOCKS:
                    chain.forget(chain.tip - KEPT_BLOCKS)
            last, difference = dict(self.last_block), self.chains.difference
        limit = self.options.lag_limit
        for node, other in (NODES, NODES[::-1]):
            if now - last[node] > limit and last[other] > last[node]:
                self.alert(f"stalled {node}", "stalled", node,
                           f"no new block for {now - last[node]:.0f} s, {other} has some")
            else:
                self.active.discard(f"stalled {node}")
        if difference and (now - difference["from"] > self.options.fork_limit
                           or difference["depth"] > self.options.fork_depth):
            self.alert(f"fork {difference['from']}", "fork", None,
                       f"the nodes differ from slot {difference['slot']}: {difference['depth']} "
                       f"blocks for {now - difference['from']:.0f} s")

    def compare(self, now):
        """Start a state comparison when one is due, and record the one that ended."""
        if self.child:
            process, asked, block = self.child
            if process.poll() is None:
                if now - asked > max(600.0, self.options.state_every):
                    process.kill()
                return
            self.child = None
            self.compared_record(process, asked, block)
        if self.unanswered or None in self.identity.values() or not self.eras:
            return
        with self.lock:
            block = self.chains.common(self.options.depth)
            tips = [self.chains.chain[node].tip for node in NODES]
        # A point far below the tip of one node may be gone there: compare later.
        if block is None or abs(tips[0] - tips[1]) > self.options.depth or now < self.retry_at:
            return
        height, digest, slot = block
        if self.compared:
            at, epoch = self.compared
            if now - at < self.options.state_every and epoch_of(slot, self.eras) <= epoch:
                return
        process = subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), "state", "--out", str(self.out),
             "--at", f"{slot}:{digest}"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        self.child = process, now, block

    def compared_record(self, process, asked, block):
        height, digest, slot = block
        with process.stdout:
            output = process.stdout.read()
        try:
            result = json.loads(output)
        except ValueError:
            result = {"error": f"the comparison ended with status {process.returncode}"}
        record = {"k": "state", "t": asked, "slot": slot, "h": digest, "b": height,
                  "valid": "results" in result, **result}
        self.write("state", record)
        if not record["valid"]:
            self.retry_at = time.time() + min(30.0, self.options.state_every)
            self.failed += 1
            if self.failed >= 3:  # else only the report tells, for the epochs without one
                self.alert("comparison", "comparison", None,
                           f"{self.failed} state comparisons in a row failed: {record['error']}")
            return
        self.failed = 0
        self.active.discard("comparison")
        self.compared = asked, epoch_of(slot, self.eras)
        if bad := sorted(name for name, v in result["results"].items() if differs(v)):
            self.alert(f"state {slot}", "state", None,
                       f"different state answers at slot {slot}: {', '.join(bad)}")

    def slot_of_tip(self, node):
        asked = self.tips[node].last
        return asked[1][0][0] if asked and asked[1] and asked[1][0] else None

    def learn_eras(self, now):
        """The era history of the node that is further: a node that syncs knows only the eras
        up to its own tip."""
        node = max(NODES, key=lambda n: self.slot_of_tip(n) or -1)
        if self.identity[node] is None or node in self.unanswered:
            return
        try:
            with n2c.Client(self.nodes[node]["socket"], self.config["magic"],
                            timeout=self.options.answer_limit,
                            version=self.config["version"]) as client:
                eras = era_table(n2c.decode(client.query([0, [2, [0]]])))
                start = utc_seconds(n2c.decode(client.query([1])))
        except (OSError, n2c.Bad):
            return
        self.learned = now
        if (eras, start) != (self.eras, self.system_start):
            self.eras, self.system_start = eras, start
            self.write("events", {"k": "eras", "t": now, "eras": eras, "system_start": start})

    def follow(self, now):
        """Follow each node once its tip is recent: a node that syncs from far behind would put
        the whole chain into the record."""
        for node in NODES:
            slot = self.slot_of_tip(node)
            if node in self.followers or slot is None or not self.eras:
                continue
            if now - self.system_start - slot_time(slot, self.eras) <= self.options.tip_age:
                say(f"following the chain of {node} from slot {slot}")
                self.followers[node] = Follower(self, node, self.nodes[node]["socket"],
                                                self.config["magic"], self.config["version"])
                self.followers[node].start()

    def sample(self, now):
        for node in NODES:
            entry = self.nodes[node]
            if known := self.identity[node]:
                try:
                    sample = process_usage_now(known[0])
                    sample["db"] = disk_bytes(entry["database"])
                    self.write("samples", {"k": "proc", "t": now, "n": node, **sample})
                except (OSError, KeyError, ValueError):
                    pass  # it ended just now
                if port := entry["metrics"]:
                    try:
                        self.write("metrics", {"t": now, "n": node, "values": prometheus(port)})
                    except (OSError, http.client.HTTPException) as error:
                        self.write("metrics", {"t": now, "n": node, "error": str(error)[:200]})
        own = process_usage_now(os.getpid())
        children = resource.getrusage(resource.RUSAGE_CHILDREN)  # the state comparisons
        own["cpu"] = round(own["cpu"] + children.ru_utime + children.ru_stime, 2)
        self.write("samples", {"k": "proc", "t": now, "n": "observer", **own})
        for api in ("ogmios", "blockfrost"):
            if port := self.nodes["marrow"][api]:
                try:
                    tip = api_tip(api, port)
                except (OSError, ValueError, KeyError, TypeError,
                        http.client.HTTPException) as error:
                    tip = {"error": str(error)[:200]}
                self.write("samples", {"k": "api", "t": now, "api": api, **tip})
        self.log_tail(now)
        if now - self.learned >= 3600:  # the history grows at a hard fork only
            self.learn_eras(now)

    def log_tail(self, now):
        before = self.tail.inode, self.tail.offset
        for line in self.tail.lines():
            if match := LOG_LINE.match(line):
                if match[1] in ("warn", "error"):
                    self.write("log", {"k": "log", "t": now, "level": match[1], "line": line})
            elif line.strip():  # a launch note or a message of a crash
                self.write("log", {"k": "log", "t": now, "level": "stderr", "line": line})
        if (self.tail.inode, self.tail.offset) != before:
            self.write("events", {"k": "tail", "t": now, "inode": self.tail.inode,
                                  "offset": self.tail.offset})

    def execute(self):
        options, magic, version = self.options, self.config["magic"], self.config["version"]
        with open(self.out / "observer.lock", "w") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Refused(f"another observer writes the record in {self.out}") from None
            for signum in (signal.SIGINT, signal.SIGTERM):
                signal.signal(signum, lambda *_: self.stopping.set())
            self.write("events", {
                "k": "observer", "event": "start", "t": time.time(), "run": self.run,
                "pid": os.getpid(), "lag_limit": options.lag_limit,
                "answer_limit": options.answer_limit, "state_every": options.state_every,
                "tip_age": options.tip_age})
            self.tips = {node: Tips(node, self.nodes[node]["socket"], magic, version,
                                    self.stopping, options.probe_every, options.answer_limit)
                         for node in NODES}
            pools = [Pool(self.write, node, self.nodes[node]["socket"], magic, version,
                          self.stopping, options.answer_limit) for node in NODES]
            for thread in (*self.tips.values(), *pools):
                thread.start()
            say(f"observing {', '.join(NODES)} into {self.out}, run {self.run}")
            next_cycle = next_sample = time.monotonic()
            while not self.stopping.is_set():
                now = time.time()
                self.processes(now)
                self.cycle(now)
                self.watch(now)
                if len(self.followers) < len(NODES):
                    self.learn_eras(now)
                    self.follow(now)
                self.compare(now)
                if time.monotonic() >= next_sample:
                    next_sample = time.monotonic() + options.sample_every
                    self.sample(now)
                next_cycle = max(next_cycle + options.probe_every, time.monotonic())
                self.stopping.wait(next_cycle - time.monotonic())
            for follower in self.followers.values():
                follower.stop()
            if self.child:
                self.child[0].kill()
                self.child[0].wait()
            for follower in self.followers.values():
                follower.join(5)
            self.write("events", {"k": "observer", "event": "stop", "t": time.time(),
                                  "run": self.run, "pid": os.getpid()})
            self.write.close()


# State comparison


def state_queries(release, version, era):
    """{name: request} of the state that a comparison asks, of the queries that node release
    `release` answers at node-to-client `version` in era `era`."""
    kind = matrix.RELEASES[release]
    chain = {name: [] for name in ("pools", "credentials", "outputs", "addresses", "dreps",
                                   "cold", "hot", "actions")} | {"network": 0}
    out = {"chain point": [3], "block number": [2], "system start": [1],
           "era history": [0, [2, [0]]], "current era": [0, [2, [1]]]}
    for tag, label, body in matrix.arguments(kind, era, chain):
        if tag in STATE_TAGS and label in ("", "all") and matrix.supported(kind, version, era, tag):
            out["UTxO" if tag == 7 else matrix.NAMES[tag]] = [0, [0, [era, body]]]
    return out


def compare_state(config, point, folder):
    """Both nodes' answers at `point`, compared. The raw answers that differ go to `folder`."""
    started = time.monotonic()
    magic, version = config["magic"], config["version"]
    sockets = {node: Path(config["nodes"][node]["socket"]) for node in NODES}
    try:
        with probe.connect(sockets["stock"], magic, version, point) as client:
            era = n2c.decode(client.query([0, [2, [1]]]))
    except (OSError, n2c.Bad) as error:
        return {"error": f"stock: {error}"}
    requests = state_queries(config["release"], version, era)
    answers = {}

    def ask(node):
        answers[node] = probe.ask(sockets[node], magic, version, requests, at=point)

    threads = [threading.Thread(target=ask, args=(node,)) for node in NODES]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    for node in NODES:
        answer = answers[node]["chain point"]
        if isinstance(answer, str) or n2c.decode(answer) != [point[0], point[1]]:
            return {"error": f"{node} did not acquire the point: "
                    f"{answer if isinstance(answer, str) else answer.hex()}"}
    results = probe.compare(answers["stock"], answers["marrow"])
    for name in [name for name, verdict in results.items() if differs(verdict)]:
        folder.mkdir(exist_ok=True)
        for node in NODES:
            answer = answers[node][name]
            if name == "UTxO" and isinstance(answer, dict):  # its bytes were not kept
                try:
                    with probe.connect(sockets[node], magic, version, point) as client:
                        answer = client.query(requests[name])
                except (OSError, n2c.Bad) as error:
                    answer = str(error)
            stem = f"{point[0]}-{re.sub(r'[^A-Za-z0-9]+', '-', name)}-{node}"
            if isinstance(answer, str):
                (folder / f"{stem}.txt").write_text(answer + "\n")
            else:
                (folder / f"{stem}.cbor").write_bytes(answer)
    return {"era": n2c.ERAS[era], "results": results,
            "bytes": {name: len(a) for name, a in answers["stock"].items()
                      if isinstance(a, bytes)},
            "utxo": {node: answers[node]["UTxO"] for node in NODES if "UTxO" in answers[node]},
            "seconds": round(time.monotonic() - started, 2)}


# prepare


def marrow_release(path):
    """(prefix, binary) of a Marrow release: a prefix or its bin/marrow."""
    binary = path / "bin/marrow" if path.is_dir() else path
    if not os.access(binary, os.X_OK):
        raise Refused(f"no marrow executable at {binary}")
    prefix = binary.resolve().parent.parent
    if not (prefix / "share/marrow/manifest.json").is_file():
        raise Refused(f"{prefix} has no share/marrow/manifest.json: give a release bundle")
    return prefix, binary.resolve()


def profile_of(prefix, network):
    """The profile `network` of the release at `prefix` and {path: bytes} of its pinned files."""
    manifest = json.loads((prefix / "share/marrow/manifest.json").read_bytes())
    profile = next((p for p in manifest["profiles"] if p["name"] == network), None)
    if profile is None:
        raise Refused(f"{network} is not a profile of {prefix}: "
                      + ", ".join(p["name"] for p in manifest["profiles"]))
    folder = prefix / "share/marrow/profiles" / network
    files = {}
    for pin in reference.config_pins(profile):
        files[pin["path"]] = data = (folder / pin["path"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != pin["sha256"]:
            raise Refused(f"{folder / pin['path']} is not the pinned file of {network}")
    return profile, files


def stock_release(path):
    """(the cardano-node binary at `path` or in that folder, its release)."""
    for binary in (path, path / "cardano-node", path / "bin/cardano-node"):
        if binary.is_file() and os.access(binary, os.X_OK):
            break
    else:
        raise Refused(f"no cardano-node at {path}")
    text = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=60,
                          check=True).stdout
    match = re.match(r"cardano-node (\d+\.\d+\.\d+)", text)
    if not match or match[1] not in matrix.RELEASES:
        raise Refused(f"no query list for {(text.splitlines() or [binary])[0]}")
    return binary.resolve(), match[1]


def loopback(address):
    if address == "localhost":
        return True
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def followed_topology(raw):
    """(the topology that both nodes get, its access points, whether it is a Producers list).
    Every peer of a root group file becomes a local root that the node only dials."""
    if "Producers" in raw:
        return ({"Producers": raw["Producers"]},
                [(p["addr"], p["port"]) for p in raw["Producers"]], True)
    groups = [dict(group) for group in raw.get("localRoots") or () if group.get("accessPoints")]
    others = [point for root in raw.get("publicRoots") or ()
              for point in root.get("accessPoints") or ()]
    others += raw.get("bootstrapPeers") or ()
    if others:
        groups.append({"accessPoints": others, "trustable": bool(raw.get("bootstrapPeers")),
                       "hotValency": len(others), "warmValency": len(others)})
    for group in groups:
        group.update(advertise=False, diffusionMode="InitiatorOnly")
    return ({"localRoots": groups, "publicRoots": [], "bootstrapPeers": None,
             "useLedgerAfterSlot": -1},
            [(p["address"], p["port"]) for g in groups for p in g["accessPoints"]], False)


def followed_config(source, p2p, metrics_port):
    """The node configuration of a follower from that of the profile: it only dials, shares no
    peers, logs notices and gives its metrics on loopback."""
    settings = {
        "DiffusionMode": "InitiatorOnly", "PeerSharing": False, "EnableP2P": p2p,
        "TurnOnLogging": True, "TurnOnLogMetrics": True, "UseTraceDispatcher": True,
        "TraceOptions": {"": {"backends": ["Stdout HumanFormatUncoloured", "EKGBackend",
                                           f"PrometheusSimple 127.0.0.1 {metrics_port}"],
                              "severity": "Notice"},
                         # The node's default logs each query of the observer.
                         "StateQueryServer": {"severity": "Notice"}}}
    replaced = {*settings, "hasEKG", "hasPrometheus", "minSeverity"}
    text = source.decode()
    if not text.lstrip().startswith("{"):  # YAML; JSON values are YAML too
        return reference.without_keys(text, replaced) + "".join(
            f"{key}: {json.dumps(value)}\n" for key, value in settings.items())
    config = json.loads(text)
    if envelope := config.get("Configuration"):  # the format of node 11, root groups only
        envelope.setdefault("Network", {}).update(DiffusionMode="InitiatorOnly",
                                                  PeerSharing=False)
        tracing = envelope.get("HermodTracing")
        prefix = (tracing if isinstance(tracing, dict) else {}).get("TraceOptionMetricsPrefix",
                                                                   "cardano.node.metrics.")
        envelope["HermodTracing"] = {"TraceOptions": settings["TraceOptions"],
                                     "TraceOptionMetricsPrefix": prefix}
    else:
        config = {**{k: v for k, v in config.items() if k not in replaced}, **settings}
    return json.dumps(config, indent=1) + "\n"


def serve_config(apis, metrics_port, health_port):
    """The dingo.yaml of a follower in serve mode."""
    return (f'storageMode: "{"api" if apis else "core"}"\npeerSharing: false\n'
            f'metricsBindAddr: "127.0.0.1"\nmetricsPort: {metrics_port}\n'
            f"healthPort: {health_port}\n"
            "plugins:\n  api:\n    utxorpc:\n      config:\n        port: 0\n"
            "    mesh:\n      config:\n        port: 0\n")


def unit(name, out, argv, log, restart=False):
    """The systemd-run command that starts argv as a system unit of this user."""
    words = ["systemd-run", f"--unit={name}", f"--uid={pwd.getpwuid(os.getuid()).pw_name}",
             f"--gid={grp.getgrgid(os.getgid()).gr_name}", f"--working-directory={out}",
             f"--setenv=HOME={Path.home()}", "--property=KillSignal=SIGINT",
             "--property=TimeoutStopSec=600", "--property=LimitNOFILE=65536",
             f"--property=StandardOutput=append:{log}", f"--property=StandardError=append:{log}"]
    if restart:
        words += ["--property=Restart=on-failure", "--property=RestartSec=10"]
    return shlex.join([*words, "--", *argv])


def prepare(args):
    out = args.out.resolve()
    if (out / "chain.jsonl").exists():
        raise Refused(f"{out} already holds a record")
    prefix, binary = marrow_release(args.marrow)
    profile, files = profile_of(prefix, args.network)
    stock, release = stock_release(args.stock)
    version = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=60,
                             check=True).stdout.strip()
    topology, points, legacy = followed_topology(json.loads(args.topology.read_bytes()))
    ports = {name: args.port_base + i for i, name in enumerate(
        ("marrow", "stock", "marrow_metrics", "stock_metrics", "health", "ogmios", "blockfrost"))}
    if not points:
        raise Refused(f"{args.topology} names no peer")
    if not args.live and (public := [address for address, _ in points if not loopback(address)]):
        raise Refused(f"{args.topology} names {', '.join(public)}: give --live to follow a live "
                      "network")
    if any(port in ports.values() and (loopback(address) or address in ("0.0.0.0", "::"))
           for address, port in points):
        raise Refused(f"{args.topology} names a port of the followers: neither may be a peer of "
                      "the other")
    if legacy and release.startswith("11."):
        raise Refused("node 11 has no Producers topology")
    if args.marrow_db.resolve() == args.stock_db.resolve():
        raise Refused("each node needs a database of its own")
    if args.mode == "serve" and not legacy and not all(loopback(a) for a, _ in points):
        raise Refused("serve mode reads no diffusionMode, as Dingo, and dials the peers of a P2P "
                      "file duplex, so they could read from Marrow: use --mode run, or the "
                      "Producers file of a legacy network")
    config_folder = out / "config"
    for path, data in files.items():
        (config_folder / path).parent.mkdir(parents=True, exist_ok=True)
        (config_folder / path).write_bytes(data)
    source = profile["config"]["path"]
    configs = {}
    for node in NODES:
        name = config_folder / Path(source).with_name(f"{node}-{Path(source).name}")
        name.write_text(followed_config(files[source], not legacy, ports[f"{node}_metrics"]))
        configs[node] = str(name)
        (out / f"{node}-topology.json").write_text(json.dumps(topology, indent=1) + "\n")
    sockets = {node: str(out / f"{node}.socket") for node in NODES}
    if any(len(os.fsencode(path)) > 107 for path in sockets.values()):
        raise Refused(f"{out} is too long for a Unix socket path")
    databases = {"marrow": str(args.marrow_db.resolve()), "stock": str(args.stock_db.resolve())}
    common = ["--topology", str(out / "marrow-topology.json"), "--socket-path", sockets["marrow"],
              "--port", str(ports["marrow"])]
    if args.mode == "run":
        marrow = [str(binary), "run", "--config", configs["marrow"], "--database-path",
                  databases["marrow"], "--host-addr", "127.0.0.1", *common]
    else:
        dingo = config_folder / "dingo.yaml"
        dingo.write_text(serve_config(args.apis, ports["marrow_metrics"], ports["health"]))
        marrow = [str(binary), "serve", "--config", str(dingo), "--cardano-config",
                  configs["marrow"], "--data-dir", databases["marrow"], "--bind-addr", "127.0.0.1",
                  "--peer-sharing=false", *common]
    if args.apis:
        marrow += ["--ogmios-port", str(ports["ogmios"]), "--blockfrost-port",
                   str(ports["blockfrost"])]
    argvs = {"marrow": marrow, "stock": [
        str(stock), "run", "--config", configs["stock"], "--topology",
        str(out / "stock-topology.json"), "--database-path", databases["stock"], "--socket-path",
        sockets["stock"], "--host-addr", "127.0.0.1", "--port", str(ports["stock"])]}
    nodes = {node: {"argv": argvs[node], "log": str(out / f"{node}.log"), "socket": sockets[node],
                    "database": databases[node], "metrics": ports[f"{node}_metrics"],
                    "ogmios": ports["ogmios"] if args.apis and node == "marrow" else None,
                    "blockfrost": ports["blockfrost"] if args.apis and node == "marrow" else None}
             for node in NODES}
    observer = {"argv": [sys.executable, str(Path(__file__).resolve()), "observe", "--out",
                         str(out)], "log": str(out / "observer.log")}
    config = {"schema": SCHEMA, "network": args.network, "mode": args.mode,
              "magic": profile["network_magic"], "release": release,
              "version": max(matrix.RELEASES[release].versions), "marrow_version": version,
              "nodes": nodes, "observer": observer}
    (out / "follow.json").write_text(json.dumps(config, indent=1) + "\n")
    tag = re.sub(r"[^A-Za-z0-9]+", "-", out.name).strip("-")
    warnings = []
    if release != profile["reference"]["node"]:
        warnings.append(f"the profile {args.network} names cardano-node "
                        f"{profile['reference']['node']}, --stock is {release}")
    print(json.dumps({
        "out": str(out),
        **{role: {"argv": entry["argv"], "log": entry["log"],
                  "systemd_run": unit(f"follow-{tag}-{role}", out, entry["argv"], entry["log"],
                                      restart=role == "observer")}
           for role, entry in [*nodes.items(), ("observer", observer)]},
        "warnings": warnings}, indent=1))
    return 0


# The lab

LAB_MARK = "MARROW_FOLLOW_LAB"
LAB_K, LAB_EPOCH = 6, 100
# The slots of the scenario: payments, the partition, the planned restart of Marrow, the restart
# of the observer, and the end of the record that must pass, in the fifth epoch.
PAYMENTS, PARTITION, RESTART, OBSERVER, CLEAN = 65, 135, 210, 260, 4 * LAB_EPOCH + 10
HALT = 45  # seconds that Marrow stands still: longer than the limits of the lab
OUTPUTS = 180  # payments, one output each
PRODUCER_PORTS = {"producer1": 3001, "producer2": 3002}
# The proxies: between the producers and from both followers to each producer.
PROXIES = {"1to2": (4001, 3002), "2to1": (4002, 3001), "to1": (4101, 3001), "to2": (4102, 3002)}
LAB_LIMITS = {"lag": 25.0, "gap": 60.0, "fork": 60.0, "fork_depth": 5, "note": 60.0,
              "grace": 30.0}
LAB_OBSERVE = ["--lag-limit", "25", "--answer-limit", "10", "--fork-limit", "60", "--fork-depth",
               "5", "--state-every", "30", "--sample-every", "10", "--probe-every", "1",
               "--depth", "3"]
LAB_REPORT = ["--days", "0.004", "--epochs", "4", "--lag-limit", "25", "--gap-limit", "60",
              "--fork-limit", "60", "--fork-depth", "5", "--note-window", "60", "--epoch-grace",
              "30"]
# What the report must say for each fault.
EXPECTED = {"short": "observed", "epochs": "epoch changes", "gap": "no observation",
            "fork": "chain difference", "deep-fork": "chain difference",
            "state": "differing state answer", "no-state": "no state comparison",
            "stop": "unplanned stop", "behind": "was behind"}


def lab_inputs(node):
    """(the folder of the stock tools, their release entry, the genesis files of the lab)."""
    stock, release, apex = cluster.pinned_inputs()
    if node != cluster.NODE_RELEASE:
        import genesis11  # the pinned node 11 release
        stock, release, _ = genesis11.pinned_inputs()
    return stock, release, apex


def tcp_sockets(pid):
    """(listening addresses, (local port, remote port) of each connection) of the TCP sockets
    of a process."""
    inodes = set()
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            if (target := os.readlink(f"/proc/{pid}/fd/{fd}")).startswith("socket:["):
                inodes.add(target[8:-1])
        except FileNotFoundError:
            pass
    listening, connected = set(), []
    for table in ("tcp", "tcp6"):
        for line in Path(f"/proc/{pid}/net/{table}").read_text().splitlines()[1:]:
            fields = line.split()
            if fields[9] not in inodes:
                continue
            host, port = fields[1].split(":")
            words = [bytes.fromhex(host[i:i + 8])[::-1] for i in range(0, len(host), 8)]
            address = str(ipaddress.ip_address(b"".join(words)))
            if fields[3] == "0A":
                listening.add((address, int(port, 16)))
            elif fields[3] == "01":
                connected.append((int(port, 16), int(fields[2].split(":")[1], 16)))
    return listening, connected


class Payments(threading.Thread):
    """A payment every few seconds to both followed nodes, each from an output of its own."""

    def __init__(self, lab):
        super().__init__(daemon=True, name="payments")
        self.lab, self.stopping = lab, threading.Event()
        self.counts = collections.Counter()
        self.error = None

    def run(self):
        try:
            self.pay()
        except (cluster.Failure, OSError, ValueError, KeyError,
                subprocess.SubprocessError) as error:
            self.error = f"{type(error).__name__}: {error}"
            cluster.log(f"payments stopped: {self.error}")

    def pay(self):
        lab, folder = self.lab, self.lab.run / "payments"
        folder.mkdir()
        keys = lab.run / "testnet/utxo-keys/utxo1"
        net = ["--testnet-magic", lab.args.magic]
        address = ["conway", "address", "build", "--payment-verification-key-file"]
        sender = lab.cli(*address, keys / "utxo.vkey", *net).strip()
        lab.cli("conway", "address", "key-gen", "--verification-key-file", folder / "pay.vkey",
                "--signing-key-file", folder / "pay.skey")
        receiver = lab.cli(*address, folder / "pay.vkey", *net).strip()
        query = ["conway", "query", "utxo", "--address", sender, "--output-json",
                 "--socket-path", lab.out / "stock.socket", *net]
        funds = json.loads(lab.cli(*query))
        source = max(funds, key=lambda point: funds[point]["value"]["lovelace"])
        change = funds[source]["value"]["lovelace"] - OUTPUTS * 20_000_000 - 5_000_000
        split = self.sign([source], [(sender, 20_000_000)] * OUTPUTS + [(sender, change)],
                          5_000_000)
        self.submit(split)
        spent = f"{wire.txid(split)}#0"
        deadline = time.monotonic() + 60
        while spent not in json.loads(lab.cli(*query)):
            if time.monotonic() > deadline or self.stopping.wait(1):
                raise cluster.Failure("the split of the funds is in no block after 60 s")
        for index in range(OUTPUTS):
            if self.stopping.wait(2.5):
                return
            self.submit(self.sign([f"{wire.txid(split)}#{index}"],
                                  [(receiver, 5_000_000), (sender, 14_000_000)], 1_000_000))

    def sign(self, inputs, outputs, fee):
        lab, folder = self.lab, self.lab.run / "payments"
        lab.cli("conway", "transaction", "build-raw",
                *[word for point in inputs for word in ("--tx-in", point)],
                *[word for address, amount in outputs
                  for word in ("--tx-out", f"{address}+{amount}")],
                "--fee", fee, "--out-file", folder / "tx.body")
        lab.cli("conway", "transaction", "sign", "--tx-body-file", folder / "tx.body",
                "--signing-key-file", lab.run / "testnet/utxo-keys/utxo1/utxo.skey",
                "--testnet-magic", lab.args.magic, "--out-file", folder / "tx.signed")
        return bytes.fromhex(json.loads((folder / "tx.signed").read_bytes())["cborHex"])

    def submit(self, tx):
        self.counts["payments"] += 1
        for node in NODES:
            try:
                with wire.Submission(self.lab.out / f"{node}.socket", self.lab.args.magic,
                                     timeout=5, versions=(self.lab.version,)) as session:
                    session.submit(tx)
                    answer = session.answer(5)
                self.counts[f"{node} accepted" if answer and answer[0] else f"{node} refused"] += 1
            except (OSError, ValueError):
                self.counts[f"{node} unreachable"] += 1


class Lab(cluster.Cluster):
    """Two stock producers, and Marrow and a stock node that follow them as on a live network."""

    def __init__(self, options, run):
        stock, release, apex = lab_inputs(options.node)
        if options.node != cluster.NODE_RELEASE:  # as clients_flow does for node 11
            apex = {**apex, **{era: run / f"testnet/{era}-genesis.json"
                               for era in ("alonzo", "conway")}}
        args = cluster.parse_args(["--relay", "marrow", "--marrow", str(options.marrow),
                                   "--conway-epoch", "0", "--k", str(LAB_K), "--f", "0.5",
                                   "--epoch", str(LAB_EPOCH), "--no-tx"])
        super().__init__(args, run, stock, release, apex)
        self.options = options
        self.out = run / "out"
        self.version = max(matrix.RELEASES[options.node].versions)
        self.running = {}  # role: a follower or observer process that should run
        self.plan_of, self.listeners, self.partition_facts = None, {}, {}

    def manifest(self):
        document = super().manifest()
        profile = document["profiles"][0]
        profile["reference"]["node"] = self.options.node
        if self.options.topology == "legacy":
            profile["peers"] = "legacy-producers"
        return document

    def build(self):
        self.make_genesis()
        self.prepare_marrow()
        for name, (port, target) in PROXIES.items():
            self.links[name] = peers.Link(port, target, self.args.delay)
        for i, name in enumerate(self.producers, 1):
            keys = self.run / f"testnet/pools-keys/pool{i}"
            self.stock_node(name, PRODUCER_PORTS[name], [PROXIES["1to2" if i == 1 else "2to1"][0]],
                            ["--shelley-kes-key", keys / "kes.skey",
                             "--shelley-vrf-key", keys / "vrf.skey",
                             "--shelley-operational-certificate", keys / "opcert.cert"])
        # The network's own files, as a release ships them.
        targets = [PROXIES["to1"][0], PROXIES["to2"][0]]
        self.write_node("relay", targets)
        if self.options.topology == "legacy":
            (self.config / "relay-topology.json").write_text(json.dumps(
                {"Producers": [{"addr": "127.0.0.1", "port": port, "valency": 1}
                               for port in targets]}, indent=1) + "\n")
        self.write_manifest()
        source = self.options.marrow
        bundle = (source if source.is_dir() else source.parent.parent) / "share/marrow/bundle.json"
        if bundle.is_file():  # the version output names the build from it
            shutil.copyfile(bundle, self.marrow_manifest.with_name(bundle.name))
        profile = self.run / "marrow/share/marrow/profiles" / cluster.PROFILE
        shutil.copytree(self.config, profile)
        argv = [sys.executable, str(Path(__file__).resolve()), "prepare", "--network",
                cluster.PROFILE, "--topology", str(self.config / "relay-topology.json"),
                "--marrow", str(self.run / "marrow"), "--stock", str(self.node_bin),
                "--marrow-db", str(self.run / "marrow-db"), "--stock-db",
                str(self.run / "stock-db"), "--out", str(self.out), "--mode", self.options.mode]
        result = subprocess.run(argv + (["--apis"] if self.options.apis else []),
                                capture_output=True, text=True, timeout=120, env=self.marrow_env)
        if result.returncode:
            raise cluster.Failure(f"prepare: {result.stderr.strip()[-2000:]}")
        self.plan_of = json.loads(result.stdout)

    def start_role(self, role):
        entry = self.plan_of[role]
        argv = entry["argv"] + (LAB_OBSERVE if role == "observer" else [])
        with open(entry["log"], "ab") as log_file:
            self.running[role] = subprocess.Popen(
                argv, cwd=self.out, env=self.marrow_env, stdin=subprocess.DEVNULL,
                stdout=log_file, stderr=subprocess.STDOUT)

    def stop_role(self, role, signum=signal.SIGINT):
        process = self.running.pop(role)
        process.send_signal(signum)
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise cluster.Failure(f"{role} did not stop within 30 s") from None
        return process.returncode

    def check_alive(self):
        super().check_alive()
        for role, process in self.running.items():
            if process.poll() is not None:
                raise cluster.NodeExit(role, process.returncode)

    def until(self, slot):
        self.pause(max(0.0, self.start + slot - time.time()))

    def step(self, message):
        cluster.log(f"lab at slot {time.time() - self.start:.1f}: {message}")

    def partition(self):
        """The producers stop hearing each other and the followers stop hearing producer 2,
        until producer 1's branch has 3 blocks; then producer 1 stands still until the branch of
        producer 2 is 2 blocks longer, and the network heals: the followers switch. 2, because
        producer 1 may forge a block of the current slot when it goes on."""
        for name in ("1to2", "2to1", "to2"):
            self.links[name].mute()
        self.step("partition of the producers; the followers hear producer 1 only")
        one, two = (self.observers[name] for name in self.producers)

        def branches():
            a, b = one.snapshot(), two.snapshot()
            common = cluster.common_prefix(a, b)
            return len(a) - common, len(b) - common, len(a), len(b)

        if not self.wait(lambda: branches()[0] >= 3, 90):
            raise cluster.Failure("producer 1 made no branch of 3 blocks in 90 s")
        process = self.nodes["producer1"].process
        process.send_signal(signal.SIGSTOP)
        try:
            if not self.wait(lambda: branches()[3] >= branches()[2] + 2, 90):
                raise cluster.Failure("producer 2 made no branch 2 blocks longer in 90 s")
            depth, other, _, _ = branches()
            self.step(f"heal: producer 1's branch has {depth} blocks, producer 2's {other}")
            for name in ("to2", "1to2", "2to1"):
                self.links[name].deliver()
        finally:
            process.send_signal(signal.SIGCONT)
        self.partition_facts = {"producer1_branch": depth, "producer2_branch": other}

    def state_records(self):
        return [s for s in records(self.out, "state") if s.get("valid")]

    def check_listeners(self):
        dialed = {PROXIES["to1"][0], PROXIES["to2"][0]}
        for role in NODES:
            listening, connected = tcp_sockets(self.running[role].pid)
            port = PORT_BASE + (0 if role == "marrow" else 1)
            # Serve mode dials a P2P file from its listening port, as Dingo does.
            own = [remote for local, remote in connected if local == port]
            self.listeners[role] = {"listening": sorted(f"{a}:{p}" for a, p in listening),
                                    "dials_from_the_port": sum(r in dialed for r in own),
                                    "inbound_peers": sum(r not in dialed for r in own),
                                    "loopback_only": all(loopback(a) for a, _ in listening)}

    def scenario(self):
        payments = Payments(self)
        try:
            self.until(PAYMENTS)
            payments.start()
            self.until(PARTITION)
            self.partition()
            self.until(RESTART)
            self.step("planned restart of Marrow, with a note")
            subprocess.run([sys.executable, str(Path(__file__).resolve()), "note", "--out",
                            str(self.out), "--node", "marrow", "lab: planned restart of Marrow"],
                           check=True, timeout=60)
            self.stop_role("marrow")
            self.start_role("marrow")
            self.until(OBSERVER)
            self.step("restart of the observer")
            self.stop_role("observer", signal.SIGTERM)
            self.pause(3)
            self.start_role("observer")
            self.until(CLEAN)
            if not self.wait(lambda: any(s["slot"] >= 4 * LAB_EPOCH for s in self.state_records()),
                             90):
                raise cluster.Failure("no state comparison in the fifth epoch")
            self.pause(3)
            self.check_listeners()
            clean = self.run / "clean"
            clean.mkdir()
            for path in [*self.out.glob("*.jsonl"), self.out / "follow.json"]:
                shutil.copyfile(path, clean / path.name)
            self.step(f"halt of Marrow for {HALT} s")
            marrow = self.running["marrow"]
            marrow.send_signal(signal.SIGSTOP)
            try:
                self.pause(HALT)
            finally:
                marrow.send_signal(signal.SIGCONT)
            self.pause(20)
            self.step("kill of Marrow, without a note")
            self.running.pop("marrow")
            marrow.kill()
            marrow.wait()
            self.pause(3)
            self.start_role("marrow")
            self.pause(30)
        finally:
            payments.stopping.set()
            if payments.is_alive():
                payments.join(60)
        self.stop_role("observer", signal.SIGTERM)
        return payments

    def execute(self):
        self.build()
        for name in self.producers:
            self.nodes[name].start()
        for name in self.producers:
            self.listening(name, PRODUCER_PORTS[name])
        for role in (*NODES, "observer"):
            self.start_role(role)
        for name in self.producers:
            self.observers[name] = peers.Observer(name, ("127.0.0.1", PRODUCER_PORTS[name]),
                                                  self.args.magic)
            self.observers[name].start()
        return self.scenario()

    def judged(self, folder, *extra):
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "report", "--out", str(folder),
             *LAB_REPORT, *extra], capture_output=True, text=True, timeout=600)
        if result.returncode not in (0, 1):
            raise cluster.Failure(f"report: {result.stderr.strip()[-2000:]}")
        return result.returncode, json.loads(result.stdout)

    def assess(self, payments):
        clean = self.run / "clean"
        clean_status, clean_report = self.judged(clean)
        faults = {}
        for name in FAULTS:
            status, report = self.judged(clean, "--fault", name)
            faults[name] = {"status": status, "failures": report["failures"][:3]}
        full_status, full = self.judged(self.out)
        halted = [f for f in full["failures"] if f.startswith("marrow was behind")]
        killed = [f for f in full["failures"] if f.startswith("unplanned stop of marrow")]
        state = full.get("state", {})
        checks = {
            "the followers listen on loopback only and take no peer": all(
                entry["loopback_only"] and not entry["inbound_peers"]
                for entry in self.listeners.values()),
            "the record before the halt and the kill passes": clean_status == 0,
            "each fault turns that record to fail": all(
                entry["status"] == 1 and any(EXPECTED[name] in f for f in entry["failures"])
                for name, entry in faults.items()),
            "the whole record fails for the halt and the kill alone": (
                full_status == 1 and bool(halted) and len(killed) == 1
                and len(full["failures"]) == len(halted) + 1),
            "the planned restart is not counted": any(
                s["planned"] and s["node"] == "marrow" for s in full["stops"]),
            "both followers switched branches after the partition": all(
                full["forks"]["rollbacks"][node]["deepest"] >= 2 for node in NODES),
            "four epoch changes with a state comparison in each, none differing": (
                full["epochs"]["changes"] >= 4 and not state["differing"]
                and not any("state" in f for f in full["failures"])),
            "payments were in both mempools": full["mempool"]["both"] >= 20,
            "the observer restart left no gap": (
                not clean_report["observed"]["gaps"]
                and clean_report["observed"]["observer_runs"] >= 2),
            "the halt and the kill raised alerts": (
                ("stalled:marrow" in full["alerts"] or "unanswered:marrow" in full["alerts"])
                and "stopped:marrow" in full["alerts"]),
        }
        return {"harness": {"node": f"cardano-node {self.options.node}",
                            "topology": self.options.topology, "mode": self.options.mode,
                            "apis": self.options.apis, "epoch_slots": LAB_EPOCH, "k": LAB_K,
                            "marrow": full.get("marrow")},
                "checks": checks, "pass": all(checks.values()),
                "partition": self.partition_facts,
                "payments": {**payments.counts, "error": payments.error},
                "listeners": self.listeners, "faults": faults, "clean": clean_report,
                "full": full}

    def keep(self, target, report):
        target.mkdir(parents=True, exist_ok=True)
        if self.out.is_dir():
            shutil.copytree(self.out, target, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("*.socket", "observer.lock"))
        if (self.run / "clean").is_dir():
            shutil.copytree(self.run / "clean", target / "clean", dirs_exist_ok=True)
        for name in self.producers:
            if (log_file := self.run / name / "node.log").is_file():
                shutil.copyfile(log_file, target / f"{name}.log")
        (target / "lab.json").write_text(json.dumps(report, indent=1) + "\n")

    def log_tails(self):
        super().log_tails()
        for path in self.out.glob("*.log"):
            tail = path.read_text(errors="replace").splitlines()[-25:]
            cluster.log(f"end of {path.name}:\n" + "\n".join(tail))

    def close(self):
        for process in self.running.values():
            process.send_signal(signal.SIGCONT)
            process.terminate()
        for process in self.running.values():
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for name in PROXIES:
            self.links.pop(name, None)
        super().close()


def lab_inside(args, run):
    """Runs in the private namespaces."""
    cluster.isolate(run)
    lab = Lab(args, run)
    report, status = {}, 125
    try:
        payments = lab.execute()
        report = lab.assess(payments)
        status = 0 if report["pass"] else 1
    except (cluster.Failure, reference.Failure, n2c.Bad, OSError, ValueError, KeyError,
            subprocess.SubprocessError) as error:
        say(f"lab failed: {type(error).__name__}: {error}")
        traceback.print_exc()
        report = {"error": f"{type(error).__name__}: {error}"}
        lab.log_tails()
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        lab.close()
        if args.keep:
            lab.keep(args.keep.resolve(), report)
    print(json.dumps(report, indent=1), flush=True)
    return status


def run_lab(args, argv):
    if LAB_MARK in os.environ:
        return lab_inside(args, Path(os.environ.pop(LAB_MARK)))
    lab_inputs(args.node)  # fetches the inputs while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-follow.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            raise Refused("cannot make private user, network, mount and pid namespaces")
        return subprocess.run([*cluster.UNSHARE, sys.executable, str(Path(__file__).resolve()),
                               *argv], env={**os.environ, LAB_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


# Commands


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(125, f"{self.prog}: error: {message}\n")


def parse_args(argv):
    parser = Parser(prog="follow.py", description=__doc__,
                    formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    made = commands.add_parser("prepare")
    made.add_argument("--network", required=True)
    for name in ("topology", "marrow", "stock", "marrow-db", "stock-db", "out"):
        made.add_argument(f"--{name}", type=Path, required=True)
    made.add_argument("--mode", choices=("run", "serve"), default="run")
    made.add_argument("--apis", action="store_true")
    made.add_argument("--live", action="store_true")
    made.add_argument("--port-base", type=int, default=PORT_BASE)
    observe = commands.add_parser("observe")
    observe.add_argument("--out", type=Path, required=True)
    observe.add_argument("--state-every", type=float, default=600.0)
    observe.add_argument("--sample-every", type=float, default=60.0)
    observe.add_argument("--probe-every", type=float, default=10.0)
    observe.add_argument("--depth", type=int, default=5)
    observe.add_argument("--lag-limit", type=float, default=LIMITS["lag"])
    observe.add_argument("--answer-limit", type=float, default=60.0)
    observe.add_argument("--fork-limit", type=float, default=LIMITS["fork"])
    observe.add_argument("--fork-depth", type=int, default=LIMITS["fork_depth"])
    observe.add_argument("--tip-age", type=float, default=600.0)
    report = commands.add_parser("report")
    report.add_argument("--out", type=Path, required=True)
    report.add_argument("--days", type=float, default=7.0)
    report.add_argument("--epochs", type=int, default=3)
    report.add_argument("--fault", choices=FAULTS)
    for flag, key in (("gap-limit", "gap"), ("lag-limit", "lag"), ("fork-limit", "fork"),
                      ("fork-depth", "fork_depth"), ("note-window", "note"),
                      ("epoch-grace", "grace")):
        report.add_argument(f"--{flag}", dest=key, type=type(LIMITS[key]), default=LIMITS[key])
    note = commands.add_parser("note")
    note.add_argument("--out", type=Path, required=True)
    note.add_argument("--node", choices=NODES)
    note.add_argument("text")
    state = commands.add_parser("state")
    state.add_argument("--out", type=Path, required=True)
    state.add_argument("--at", required=True)
    lab = commands.add_parser("lab")
    lab.add_argument("--marrow", type=Path, required=True, help="marrow binary or release prefix")
    lab.add_argument("--node", choices=("10.5.3", "11.2.4"), default="10.5.3")
    lab.add_argument("--topology", choices=("legacy", "p2p"))
    lab.add_argument("--mode", choices=("run", "serve"), default="run")
    lab.add_argument("--apis", action="store_true")
    lab.add_argument("--keep", type=Path)
    args = parser.parse_args(argv)
    if args.command == "lab":
        args.topology = args.topology or ("legacy" if args.node.startswith("10.") else "p2p")
        if args.topology == "legacy" and args.node.startswith("11."):
            parser.error("node 11 has no legacy topology")
        args.marrow = args.marrow.resolve()
    return args


def execute(args, argv):
    if args.command == "prepare":
        return prepare(args)
    if args.command == "observe":
        Watch(args.out.resolve(), args).execute()
        return 0
    if args.command == "report":
        record, limits = load(args.out), {key: getattr(args, key) for key in LIMITS}
        if args.fault:
            record = inject(record, args.fault, args.days, limits)
        report = judge(record, args.days, args.epochs, limits)
        if args.fault:
            report = {"fault": args.fault, **report}
        print(json.dumps(report, indent=1))
        return 0 if report["verdict"] == "pass" else 1
    if args.command == "note":
        read_config(args.out)
        Writer(args.out)("notes", {"k": "note", "t": time.time(), "node": args.node,
                                   "text": args.text})
        return 0
    if args.command == "state":
        slot, _, digest = args.at.partition(":")
        out = args.out.resolve()
        print(json.dumps(compare_state(read_config(out), (int(slot), bytes.fromhex(digest)),
                                       out / "diffs")))
        return 0
    return run_lab(args, argv)


def main(argv):
    args = parse_args(argv)
    try:
        return execute(args, argv)
    except (Refused, cluster.Failure) as error:
        say(f"{args.command}: {error}")
        return 125
    except (reference.Failure, n2c.Bad, OSError, ValueError, KeyError,
            subprocess.SubprocessError) as error:
        say(f"{args.command}: {type(error).__name__}: {error}")
        traceback.print_exc()
        return 125


if __name__ == "__main__":
    if sys.argv[1:2] == ["lab"]:
        for signum in cluster.SIGNALS:
            signal.signal(signum, cluster.interrupt)
        try:
            sys.exit(main(sys.argv[1:]))
        except cluster.Stop as stop:
            sys.exit(128 + stop.signum)
    sys.exit(main(sys.argv[1:]))
