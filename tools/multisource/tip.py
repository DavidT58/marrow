"""Near the tip: a stock producer forges on a private network of tools/cluster, and the system
under test follows it over --peers links.

Each link adds its own one-way delay (--delay-ms, and a fifth of it more for each next link),
so that the system has a real choice of peers. With `near-tip-stall`, the first link asked for
each --stall-every'th block sends half of it, holds the rest for --stall-seconds and goes on
with its other protocols. For each block after a warm-up, the facts give the time from the first
header that a link sent on to the system's announcement of the block (it adopted it), and the
bodies that the system asked the links for.
"""
import ctypes
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import cluster
import links
import peers
import reference

PRODUCER_PORT = cluster.RELAY_PORT + 1
MAGIC = 4242
WARMUP = 5  # blocks before the first measured one, while the system starts to follow


class Failure(Exception):
    pass


def stock_binary(version):
    """(the pinned cardano-node of `version`, its manifest release entry)."""
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    entry = next(r for r in manifest["releases"] if r["node"] == version)
    pin = entry["linux_x86_64"]
    folder = reference.unpacked(root, f"cardano-node-{version}", pin["url"], pin["sha256"],
                                ["./bin/cardano-node", "./bin/cardano-cli"])
    return folder / "cardano-node", entry


def namespaced(argv, version):
    """Run the probe `argv` again in private namespaces; its exit status. `None` inside."""
    if cluster.MOUNT_MARK in os.environ:
        mount = os.environ.pop(cluster.MOUNT_MARK)
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.mount(b"tmpfs", os.fsencode(mount), b"tmpfs", 0, b"mode=700,size=4g"):
            raise SystemExit(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
        libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
        os.umask(0o077)  # the node refuses keys that others can read
        tempfile.tempdir = mount
        return None
    cluster.pinned_inputs()  # fetches the inputs while there is still a network
    stock_binary(version)
    mount = tempfile.mkdtemp(prefix="marrow-tip.")
    try:
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(sys.argv[0]), *argv],
                              env={**os.environ, cluster.MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


def serve_argv(binary, config, topology, db, socket, port, links):
    # All independent lab paths share the loopback address.
    return [binary, "serve", "--cardano-config", config, "--topology", topology,
            "--data-dir", db, "--socket-path", socket, "--bind-addr", "127.0.0.1", "--port", str(port),
            "--storage-mode", "core", "--peer-sharing=false", "--max-connections-per-ip", str(links + 1)]


class Network(cluster.Cluster):
    """A stock producer with all the stake, and the system under test as `relay` behind links."""

    def __init__(self, run, marrow, limit, version):
        folder, release, apex = cluster.pinned_inputs()
        options = SimpleNamespace(producers=1, marrow=marrow, k=10, f=0.5, epoch=80, conway_epoch=0,
                                  magic=MAGIC, scenario="baseline")
        super().__init__(options, run, folder, release, apex)
        self.limit, self.version = limit, version
        self.system_node, self.system_release = stock_binary(version)

    def node_config(self, initiator_only):
        return {**super().node_config(initiator_only), "MaxConcurrencyDeadline": self.limit}

    def manifest(self):
        """Marrow stands in for the release under comparison."""
        document = super().manifest()
        document["profiles"][0]["reference"]["node"] = self.version
        if self.system_release != self.release:
            document["releases"].append(self.system_release)
        return document

    def nodes_behind(self, ports, mode):
        keys = self.run / "testnet/pools-keys/pool1"
        self.stock_node("producer1", PRODUCER_PORT, [],
                        ["--shelley-kes-key", keys / "kes.skey",
                         "--shelley-vrf-key", keys / "vrf.skey",
                         "--shelley-operational-certificate", keys / "opcert.cert"])
        if self.args.marrow:
            config, topology = self.write_node("relay", ports)
            if mode == "serve":
                argv = serve_argv(self.marrow_bin, config, topology, self.run / "relay/db",
                                  self.socket("relay"), cluster.RELAY_PORT, len(ports))
            else:
                argv = self.run_argv(self.marrow_bin, "relay", cluster.RELAY_PORT, config, topology)
            self.nodes["relay"] = cluster.Node("relay", self.run / "relay", argv, self.marrow_env)
            self.write_manifest()
        else:
            self.node_bin = self.system_node
            self.stock_node("relay", cluster.RELAY_PORT, ports)


class Record:
    """What the links saw of each block. Thread safe."""

    def __init__(self, every, seconds):
        self.every, self.seconds = every, seconds
        self.lock = threading.Condition()
        self.headers = {}  # hash: (block number, slot, when a link first sent its header on)
        self.asked = Counter()  # hash: requests that named it
        self.sent = Counter()  # hash: bodies sent on in full
        self.bytes = Counter()  # hash: bytes of those bodies
        self.stopped = {}  # hash: the link that stops in the middle of it
        self.held = set()  # blocks whose delayed second half finished its wait

    def header(self, info, at):
        with self.lock:
            number, slot, first = self.headers.get(info["hash"], (info["block"], info["slot"], at))
            self.headers[info["hash"]] = number, slot, min(first, at)

    def request(self, link, first, last):
        with self.lock:
            for block, (number, slot, _) in self.headers.items():
                if first[0] <= slot <= last[0]:
                    if not self.asked[block] and self.every and number > WARMUP \
                            and number % self.every == 0:
                        self.stopped[block] = link
                    self.asked[block] += 1

    def stops(self, link, block):
        with self.lock:
            return self.stopped.get(block) is link

    def body(self, unit):
        with self.lock:
            self.sent[unit.block] += 1
            self.bytes[unit.block] += unit.size
            if unit.seconds:
                self.held.add(unit.block)
                self.lock.notify()

    def drain(self, last, deadline):
        # Another link may have delivered the whole range while this one still holds
        # the first half-block. Each later hold starts only after the preceding one.
        with self.lock:
            wanted = {h for h in self.stopped if self.headers[h][0] <= last}
            if not self.lock.wait_for(lambda: wanted <= self.held, deadline - time.monotonic()):
                missing = sorted(self.headers[h][0] for h in wanted - self.held)
                raise Failure(f"delayed replies did not finish for blocks {missing}")


class Header:
    def __init__(self, data, info):
        self.data, self.info = data, info


class Body:
    """A whole body of `size` message bytes, or with `seconds` the second half of one, held that
    long."""

    def __init__(self, data, block, size, seconds=0):
        self.data, self.block, self.size = data, block, size
        self.seconds, self.until = seconds, None


class TipLink(links.Closing, peers.Link):
    def __init__(self, delay, record):
        self.record = record
        super().__init__(0, PRODUCER_PORT, delay)
        self.port = self.server.getsockname()[1]

    def units(self, header, body, from_target, partial):
        protocol = int.from_bytes(header[4:6]) & 0x7FFF
        read = (peers.BLOCK_FETCH, peers.REMOTE_CHAIN_SYNC) if from_target else (peers.BLOCK_FETCH,)
        if protocol not in read:
            return super().units(header, body, from_target, partial)
        pending = partial.setdefault(protocol, bytearray())
        pending += body
        out = []
        while pending:
            try:
                value, end = peers.decode(pending)
            except peers.Truncated:
                break
            raw = bytes(pending[:end])
            del pending[:end]
            unit = links.segmented(header, raw)
            if not from_target:
                if value[0] == 0:  # MsgRequestRange
                    self.record.request(self, value[1], value[2])
            elif protocol == peers.REMOTE_CHAIN_SYNC and value[0] == 2:  # MsgRollForward
                unit = Header(unit, peers.header_info(value[1][1][2]))
            elif protocol == peers.BLOCK_FETCH and value[0] == 4:  # MsgBlock
                block = peers.block_info(value[1][2])["hash"]
                if self.record.stops(self, block):
                    half = len(raw) // 2
                    out.append((protocol, links.segmented(header, raw[:half])))
                    unit = Body(links.segmented(header, raw[half:]), block, len(raw), self.record.seconds)
                else:
                    unit = Body(unit, block, len(raw))
            out.append((protocol, unit))
        return out

    def verdict(self, stream, unit, from_target):
        if isinstance(unit, Header):
            delay = self.delays.get(peers.REMOTE_CHAIN_SYNC, self.delay)
            self.record.header(unit.info, time.monotonic() + delay)
            return unit.data
        if not isinstance(unit, Body):
            return super().verdict(stream, unit, from_target)
        if unit.seconds and unit.until is None:
            unit.until = time.monotonic() + unit.seconds
            threading.Timer(unit.seconds + 0.01, self.release).start()
        if unit.until and time.monotonic() < unit.until:
            return peers.HOLD
        self.record.body(unit)
        return unit.data


def follow(args, network, record, observer):
    """Wait until the system announced the last measured block."""
    last = WARMUP + args.blocks
    deadline = time.monotonic() + args.timeout
    while not (chain := observer.snapshot()) or chain[-1]["block"] < last:
        network.check_alive()
        if time.monotonic() > deadline:
            height = chain[-1]["block"] if chain else 0
            raise Failure(f"block {height} after {args.timeout:g} s, not {last}")
        time.sleep(0.2)
    if record.every:
        record.drain(last, deadline)
    time.sleep(1)  # allow undelayed copies behind the last hold to arrive, too


def facts_of(args, record, observer):
    last = WARMUP + args.blocks
    measured = {block: value for block, value in record.headers.items() if WARMUP < value[0] <= last}
    clean, stalled, missing = [], [], 0
    for block, (_, slot, sent) in measured.items():
        if not (adopted := observer.adopted.get(block)):
            missing += 1
            continue
        sample = 1000 * (adopted[0] - sent), slot
        (stalled if block in record.held else clean).append(sample)
    plain = [block for block in measured if block not in record.held]
    return {
        "blocks": len(measured), "missing": missing,
        "asked_per_block": round(sum(record.asked[b] for b in plain) / max(1, len(plain)), 3),
        "bodies_per_block": round(sum(record.sent[b] for b in plain) / max(1, len(plain)), 3),
        "bytes_per_block": round(sum(record.bytes[b] for b in plain) / max(1, len(plain))),
        "delay_ms": cluster.spread(clean), "stalled": len(stalled),
        "stalled_delay_ms": cluster.spread(stalled),
    }


def run(args, scenario, stall, system, work):
    """One near-tip run of `system` on a new private network: its facts."""
    folder = work / f"{scenario}-{system.name}"
    folder.mkdir()
    network = Network(folder, None if system.stock else system.binary, args.max_concurrency_deadline,
                      args.stock_release)
    record = Record(args.stall_every if stall else 0, args.stall_seconds)
    paths = [TipLink(args.delay * (1 + i / 5), record) for i in range(args.peers)]
    facts = {"scenario": scenario, "system": system.name, "mode": system.mode}
    observer = None
    problems = []
    try:
        network.make_genesis()
        if network.args.marrow:
            network.prepare_marrow()
        network.nodes_behind([link.port for link in paths], system.mode)
        network.nodes["producer1"].start()
        network.listening("producer1", PRODUCER_PORT)
        network.nodes["relay"].start()
        network.listening("relay", cluster.RELAY_PORT)
        observer = peers.Observer("relay", ("127.0.0.1", cluster.RELAY_PORT), MAGIC)
        observer.start()
        follow(args, network, record, observer)
    except (Failure, cluster.Failure, AssertionError, OSError, subprocess.SubprocessError) as failure:
        problems.append(f"{type(failure).__name__}: {failure}")
    finally:
        if observer:
            observer.stop()
        network.close()
        for link in paths:
            link.close()
    if observer:
        facts.update(facts_of(args, record, observer))
        if facts["blocks"] != args.blocks:
            problems.append(f"measured {facts['blocks']} blocks, expected {args.blocks}")
        if stall:
            expected = (WARMUP + args.blocks) // record.every - WARMUP // record.every
            if facts["stalled"] != expected:
                problems.append(f"observed {facts['stalled']} stalled blocks, expected {expected}")
        if facts["missing"]:
            problems.append(f"{facts['missing']} blocks that the system never announced")
    log = folder / "relay/node.log"
    if log.exists():
        warnings = [line for line in log.read_text(errors="replace").splitlines()
                    if line.partition(" ")[2].startswith(("marrow warn", "marrow error"))]
        facts["warnings"], facts["warning_lines"] = len(warnings), warnings[:5]
        if args.logs:
            (args.logs / f"{scenario}-{system.name}.log").write_bytes(log.read_bytes())
    facts["problems"] = problems
    return facts


COLUMNS = (("scenario", "<15"), ("system", "<12"), ("result", "<7"), ("blocks", ">7"),
           ("asked", ">6"), ("got", ">6"), ("B/blk", ">7"), ("p50 ms", ">7"), ("p95 ms", ">7"), ("max ms", ">7"),
           ("stalled", ">8"), ("s50 ms", ">7"), ("smax ms", ">8"))


def row(facts):
    delay, stalled = facts.get("delay_ms") or {}, facts.get("stalled_delay_ms") or {}
    return (facts["scenario"], facts["system"], "FAIL" if facts["problems"] else "pass",
            facts.get("blocks", "-"), facts.get("asked_per_block", "-"),
            facts.get("bodies_per_block", "-"), facts.get("bytes_per_block", "-"), delay.get("p50", "-"),
            delay.get("p95", "-"),
            delay.get("max", "-"), facts.get("stalled", "-"), stalled.get("p50", "-"),
            stalled.get("max", "-"))


def table(results):
    lines = [" ".join(f"{title:{spec}}" for title, spec in COLUMNS)]
    for facts in results:
        lines.append(" ".join(f"{value!s:{spec}}" for value, (_, spec) in zip(row(facts), COLUMNS)))
    return "\n".join(lines)


def judge(args, results):
    """The last system asks no body of more peers than the limit allows and, against `stock`, is
    no later by more than --require-max-lag-ms."""
    last = args.systems[-1].name
    for facts in results:
        if facts["system"] != last or "asked_per_block" not in facts:
            continue
        limit = args.require_max_duplicate_ratio
        if limit is not None and facts["asked_per_block"] > limit:
            facts["problems"].append(f"asked {facts['asked_per_block']} per block, above {limit}")
        stock = next((s for s in results
                      if s["scenario"] == facts["scenario"] and s["system"] == "stock"), None)
        if args.require_max_lag_ms is None or not stock or stock is facts:
            continue
        for key, part in (("delay_ms", "p95"), ("stalled_delay_ms", "max")):
            own, other = facts.get(key), stock.get(key)
            if own and other and own[part] > other[part] + args.require_max_lag_ms:
                facts["problems"].append(f"{key} {part} {own[part]} ms, stock {other[part]} ms")
