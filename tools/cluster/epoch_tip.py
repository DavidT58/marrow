#!/usr/bin/env python3
"""Block delay through a relay at the tip, over windows of a real chain such as an epoch boundary.

    epoch_tip.py --network cardano-preprod --upstream DIR --relay marrow --binary PATH
        --database DIR --start-chunks 3685 --window 80006100:80007100 --work DIR [--apis]

A stock cardano-node serves the database --upstream: an ImmutableDB past the end of the relay's
database and a ledger state below its tip. The relay under test starts from --database, whose
tip is the last block of the first --start-chunks chunks, and follows the stock node over one
link. The link forwards at once the blocks outside the windows and their leads (--lead slots
before each window). It sends the blocks of a lead one every --drip seconds, so that the relay's
index can catch up, and once that and the downstream follower have them, the window: one header
every --interval seconds, as a producer would, each named as the tip. A stepped wall clock
(stepclock.c) makes each block new when it goes on; the static cardano-node and Dingo run with
the host clock, as they cannot load it (cardano-node in Praos mode, which has no age checks).
The follower records when the header and the body of each window block reach it. With --apis a
poller reads both APIs all the time: each answer must name a block that the link has released.

Everything runs in a private network namespace; nothing reaches a public peer. The relay and the
stock node write into --database and --upstream: give each run copies.

stdout: one JSON report. Exit status: 0 done; 1 an answer named a block that the link had not
released; 125 a block did not arrive or the harness failed.
"""
import argparse
import calendar
import http.client
import json
import mmap
import os
import queue
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / part) for part in ("reference", "sync", "state"))]
import n2c  # noqa: E402
import nodes  # noqa: E402
import peers  # noqa: E402
import reference  # noqa: E402

UPSTREAM, LINK, RELAY, OGMIOS, BLOCKFROST, METRICS = 3101, 3102, 3103, 1337, 3040, 12798
NETNS_MARK = "MARROW_EPOCH_TIP_NETNS"
CHAIN_SYNC = 0x8000 | peers.REMOTE_CHAIN_SYNC  # as the server sends it
SEGMENT = peers.SEGMENT
AGE = 0.2  # seconds: how old the newest block is when the link sends it


class Timeline:
    """The unix time of each slot, from the stock node's era history."""

    def __init__(self, socket_path, magic, version):
        with n2c.Client(socket_path, magic, version=version) as stock:
            year, day, picos = n2c.decode(stock.query([1]))
            self.history = n2c.decode(stock.query([0, [2, [0]]]))
        self.genesis = calendar.timegm((year, 1, 1, 0, 0, 0)) + (day - 1) * 86400 + picos / 1e12

    def time_of(self, slot):
        start, _, params = next(row for row in reversed(self.history) if row[0][1] <= slot)
        return self.genesis + start[0] / 1e12 + (slot - start[1]) * params[1] / 1000


class Clock:
    """The offset of stepclock.c, which only moves forward."""

    def __init__(self, path):
        path.write_bytes(bytes(8))
        with open(path, "r+b") as file:
            self.map = mmap.mmap(file.fileno(), 8)
        self.offset = None

    def set(self, unix):
        offset = int((unix - time.time()) * 1000)
        if self.offset is None or offset > self.offset:
            self.offset = offset
            struct.pack_into("=q", self.map, 0, offset)


class Schedule:
    """When each block goes on: at once outside the windows and their leads; a lead block `drip`
    seconds after the one before until its window is open, then, as the window's blocks,
    `interval` seconds after it."""

    def __init__(self, windows, leads, interval, drip):
        self.windows, self.leads = windows, leads
        self.interval, self.drip = interval, drip
        self.opened = [False] * len(windows)
        self.last = 0.0
        self.changed = threading.Condition()

    def paced(self, slot):
        """The window of a paced block, None for one that goes on at once."""
        return next((i for i, (lead, (_, high)) in enumerate(zip(self.leads, self.windows))
                     if lead <= slot < high), None)

    def open(self, index):
        with self.changed:
            self.opened[index] = True
            self.changed.notify_all()

    def wait(self, slot, index, alive):
        """Block until the block at `slot` of window `index` may go on."""
        with self.changed:
            while alive():
                now = time.monotonic()
                if self.opened[index]:
                    due = self.last + self.interval
                elif slot < self.windows[index][0]:
                    due = self.last + self.drip
                else:
                    due = now + 1
                if now >= due:
                    self.last = now
                    return
                self.changed.wait(min(due - now, 0.5))
        raise ConnectionError("the relay closed the link")


class Link:
    """A proxy from LINK to the stock node that paces the ChainSync headers."""

    def __init__(self, schedule, clock, timeline):
        self.schedule, self.clock, self.timeline = schedule, clock, timeline
        self.released = {}  # header hash: (slot, monotonic time when it went on)
        self.latest = None  # the hash of the newest one
        self.connections = 0
        self.closes = []  # (connection, what closed it)
        self.began = time.monotonic()
        self.server = socket.create_server(("127.0.0.1", LINK))
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            client, _ = self.server.accept()
            self.connections += 1
            number = self.connections
            server = socket.create_connection(("127.0.0.1", UPSTREAM))
            alive = threading.Event()
            alive.set()
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            lock, messages = threading.Lock(), queue.Queue()
            threading.Thread(target=self.up, args=(client, server, alive, number), daemon=True).start()
            threading.Thread(target=self.down, args=(client, server, lock, messages, number), daemon=True).start()
            threading.Thread(target=self.pace, args=(client, lock, messages, alive, number), daemon=True).start()

    def closed(self, number, what):
        self.closes.append((round(time.monotonic() - self.began, 1), number, what))

    def up(self, client, server, alive, number):
        try:
            while data := client.recv(1 << 16):
                server.sendall(data)
            self.closed(number, "the relay closed")
        except OSError as error:
            self.closed(number, f"relay side: {error}")
        alive.clear()
        peers.hang_up(client, server)

    def down(self, client, server, lock, messages, number):
        """Other protocols go on at once; ChainSync messages one by one through pace."""
        pending = bytearray()
        try:
            stream = server.makefile("rb")
            while len(header := stream.read(8)) == 8:
                body = stream.read(int.from_bytes(header[6:8]))
                if int.from_bytes(header[4:6]) != CHAIN_SYNC:
                    with lock:
                        client.sendall(header + body)
                    continue
                pending += body
                while pending:
                    try:
                        end = peers.decode(pending)[1]
                    except peers.Truncated:
                        break
                    messages.put(bytes(pending[:end]))
                    del pending[:end]
            self.closed(number, "the stock node closed")
        except OSError as error:
            self.closed(number, f"stock side: {error}")
        messages.put(None)

    def send(self, client, lock, message):
        with lock:
            for at in range(0, len(message), SEGMENT):
                part = message[at:at + SEGMENT]
                client.sendall(bytes(4) + CHAIN_SYNC.to_bytes(2) + len(part).to_bytes(2) + part)

    def pace(self, client, lock, messages, alive, number):
        awaiting = False  # the relay has MsgAwaitReply for its oldest request
        try:
            while (message := messages.get()) is not None:
                value = peers.decode(message)[0]
                if value[0] != 2:  # not MsgRollForward
                    awaiting = value[0] == 1
                    self.send(client, lock, message)
                    continue
                info = peers.header_info(value[1][1][2])  # [era, #6.24(header)]
                window = self.schedule.paced(info["slot"])
                if window is not None and info["hash"] not in self.released:
                    if not awaiting:  # as a producer at its tip: nothing newer yet
                        self.send(client, lock, b"\x81\x01")
                        awaiting = True
                    self.schedule.wait(info["slot"], window, alive.is_set)
                if window is not None:  # the block is the tip
                    start, end = peers.elements(message)[1]
                    tip = [[info["slot"], bytes.fromhex(info["hash"])], info["block"]]
                    message = peers.prefix(4, 3) + peers.encode(2) + message[start:end] + peers.encode(tip)
                # No header is from the future of the relay's clock.
                self.clock.set(self.timeline.time_of(info["slot"]) + AGE)
                self.released.setdefault(info["hash"], (info["slot"], time.monotonic()))
                self.latest = info["hash"]
                self.send(client, lock, message)
                awaiting = False
        except (OSError, ConnectionError, ValueError) as error:
            self.closed(number, f"pace: {type(error).__name__}: {error}")
        peers.hang_up(client)


class Follower(peers.Observer):
    """A downstream of the relay: headers from `start` on, and the body of each wanted block."""

    def __init__(self, address, magic, start, wanted):
        super().__init__("downstream", address, magic)
        self.start_point, self.wanted = start, wanted
        self.headers, self.bodies = {}, {}  # hash: monotonic time

    def points(self):
        chain = self.snapshot()
        recent = [[b["slot"], bytes.fromhex(b["hash"])] for n, b in enumerate(reversed(chain)) if n in (0, 1, 2, 4, 8)]
        return recent + [list(self.start_point)]

    def forward(self, content):
        now = time.monotonic()
        info = peers.header_info(content[1][2])
        self.headers.setdefault(info["hash"], now)
        if info["hash"] in self.wanted and info["hash"] not in self.bodies:
            point = [info["slot"], bytes.fromhex(info["hash"])]
            self.send(peers.BLOCK_FETCH, [0, point, point])
            if self.receive(peers.BLOCK_FETCH)[0] == 2:  # StartBatch, else NoBlocks
                self.receive(peers.BLOCK_FETCH)
                self.bodies[info["hash"]] = time.monotonic()
                self.receive(peers.BLOCK_FETCH)  # BatchDone
        super().forward(content)


class Poller(threading.Thread):
    """Read both APIs all the time: statuses, latencies and the block that each answer names."""

    def __init__(self, link, start):
        super().__init__(daemon=True)
        self.link, self.start_slot = link, start  # the slot of the relay's tip before the run
        self.counts, self.slowest, self.wrong = {}, {}, []
        self.phase = "catching up"
        self.stopping = threading.Event()

    def ask(self, port, method, path, body=None):
        began = time.monotonic()
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            connection.request(method, path, body, {"Content-Type": "application/json"} if body else {})
            response = connection.getresponse()
            data = response.read()
            status = response.status
        except (OSError, http.client.HTTPException) as error:
            data, status = b"", type(error).__name__
        finally:
            connection.close()
        name = path if body is None else json.loads(body)["method"]
        counts = self.counts.setdefault(name, {}).setdefault(self.phase, {})
        counts[str(status)] = counts.get(str(status), 0) + 1
        key = f"{name} {self.phase}"
        self.slowest[key] = round(max(self.slowest.get(key, 0), time.monotonic() - began), 4)
        return json.loads(data) if status == 200 else None

    def names(self, name, block_hash, slot):
        """An answer must name a block that the relay can have: one from before the run, or one
        that the link released."""
        released = self.link.released.get(block_hash)
        if slot > self.start_slot and (released is None or released[0] != slot):
            self.wrong.append({"answer": name, "slot": slot, "hash": block_hash})

    def run(self):
        turn = 0
        tip = json.dumps({"jsonrpc": "2.0", "method": "queryNetwork/tip"})
        while not self.stopping.wait(0.25):
            if latest := self.ask(BLOCKFROST, "GET", "/api/v0/blocks/latest"):
                self.names("/api/v0/blocks/latest", latest["hash"], latest["slot"])
            if answer := self.ask(OGMIOS, "POST", "/", tip):
                self.names("queryNetwork/tip", answer["result"]["id"], answer["result"]["slot"])
            turn += 1
            if turn % 8 == 0:
                self.ask(BLOCKFROST, "GET", "/api/v0/epochs/latest")
                self.ask(BLOCKFROST, "GET", "/api/v0/network")


def percentiles(values):
    if not values:
        return None
    ordered = sorted(values)
    pick = lambda q: round(ordered[min(len(ordered) - 1, int(q * len(ordered)))] * 1000, 1)
    return {"n": len(ordered), "p50_ms": pick(0.5), "p95_ms": pick(0.95), "max_ms": round(ordered[-1] * 1000, 1)}


def chunk_count(database):
    return 1 + max(int(path.stem) for path in (database / "immutable").glob("*.chunk"))


def blocks_around(immutable, low, high):
    """(slot, hash) of the blocks of the chunks that hold the slots from `low` to `high` and the
    chunk before."""
    chunks = range(max(0, low // reference.CHUNK_SLOTS - 1), high // reference.CHUNK_SLOTS + 1)
    return [(slot, h.hex()) for chunk in chunks
            for (slot, h), _ in reference.chunk_blocks(immutable, chunk)]


def configure(run, profile, files, prometheus, praos):
    """The pinned configuration with quiet tracing and no peer sharing, in run/config."""
    nodes.write_config(run, {"files": files, "config": profile["config"]["path"], "tracing": "quiet",
                             "genesis_mode": True})
    config = run / "config" / profile["config"]["path"]
    text = config.read_text()
    if text.lstrip().startswith("{"):
        value = json.loads(text)
        if praos:
            value["Configuration"].setdefault("Consensus", {})["ConsensusMode"] = "PraosMode"
        if prometheus:
            backends = value["Configuration"]["HermodTracing"]["TraceOptions"][""]["backends"]
            backends.append(f"PrometheusSimple 127.0.0.1 {METRICS}")
        text = json.dumps(value, indent=1)
    elif prometheus:
        text += f"hasPrometheus: ['127.0.0.1', {METRICS}]\n"
    config.write_text(text)
    return config


def relay_command(args, run, config, topology):
    if args.relay == "dingo":
        (run / "dingo.yaml").write_text(reference.DINGO_CONFIG + nodes.DINGO_STRICT + nodes.DINGO_QUIET)
        network = nodes.DINGO_NETWORKS.get(args.network, args.network)
        return [args.binary, "serve", "--config", run / "dingo.yaml", "--network", network,
                "--cardano-config", config, "--data-dir", args.database, "--topology", topology,
                "--bind-addr", "127.0.0.1", "--port", RELAY, "--socket-path", run / "relay.socket",
                "--peer-sharing=false", "--metrics-port", 0, "--health-port", 0]
    command = [args.binary, "run", "--config", config, "--topology", topology,
               "--database-path", args.database, "--socket-path", run / "relay.socket",
               "--host-addr", "127.0.0.1", "--port", RELAY]
    if args.apis:
        command += ["--ogmios-host", "127.0.0.1", "--ogmios-port", OGMIOS,
                    "--blockfrost-host", "127.0.0.1", "--blockfrost-port", BLOCKFROST]
    return command


def metrics():
    connection = http.client.HTTPConnection("127.0.0.1", METRICS, timeout=5)
    try:
        connection.request("GET", "/metrics")
        lines = connection.getresponse().read().decode().splitlines()
    except (OSError, http.client.HTTPException):
        return {}
    finally:
        connection.close()
    wanted = ("marrow_api_", "marrow_blockfrost_", "marrow_blockfetch_", "marrow_commit", "marrow_validat")
    return {line.split()[0]: line.split()[1] for line in lines
            if line.startswith(wanted) and len(line.split()) == 2}


def spawn(argv, log, env=None):
    with open(log, "ab") as out:
        return subprocess.Popen([str(part) for part in argv], stdin=subprocess.DEVNULL, stdout=out,
                                stderr=subprocess.STDOUT, env=env)


def wait_for(what, check, processes, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for name, process in processes:
            if process.poll() is not None:
                raise reference.Failure(f"{name} exited with {process.returncode}")
        if (result := check()) is not None:
            return result
        time.sleep(0.2)
    raise reference.Failure(f"no {what} after {timeout} s")


def latest_block():
    connection = http.client.HTTPConnection("127.0.0.1", BLOCKFROST, timeout=30)
    try:
        connection.request("GET", "/api/v0/blocks/latest")
        response = connection.getresponse()
        data = response.read()
        return json.loads(data)["hash"] if response.status == 200 else None
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def measure(args):
    reference.activate_loopback()
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0")
    manifest = json.loads(reference.MANIFEST.read_bytes())
    profile = next(p for p in manifest["profiles"] if p["name"] == args.network)
    tools, files, _ = reference.inputs(root, manifest, "cardano-node", profile, None, 0,
                                       profile_release=True, tools_only=True)
    version = 23 if tools["node_version"].startswith("11.") else 16
    immutable = args.upstream / "immutable"
    start = reference.expected_tip(immutable, args.start_chunks)
    windows = []  # (blocks of the window, the last block before its lead)
    for low, high in args.window:
        points = blocks_around(immutable, low - args.lead, high)
        inside = [(slot, h) for slot, h in points if low <= slot < high]
        before = [(slot, h) for slot, h in points if slot < low - args.lead and slot > start[0]]
        if not inside or not before:
            raise reference.Failure(f"window {low}:{high} has no blocks, or none before its lead")
        windows.append((inside, before[-1]))
    run = args.work
    run.mkdir(parents=True, exist_ok=True)
    stock_config = configure(run / "stock", profile, files, False, False)
    praos = args.relay == "cardano-node"
    config = configure(run / "relay", profile, files, args.relay != "dingo", praos)
    (run / "empty.json").write_text(json.dumps(nodes.topology(profile["peers"], None)))
    peers_kind = "p2p" if args.relay == "dingo" else profile["peers"]
    (run / "link.json").write_text(json.dumps(nodes.topology(peers_kind, LINK)))
    processes = []
    report = {"network": args.network, "relay": args.relay, "apis": args.apis, "interval": args.interval,
              "binary": reference.sha256(args.binary), "start": [start[0], start[1].hex()]}
    status = 125
    try:
        upstream = spawn([tools["node"], "run", "--config", stock_config, "--topology", run / "empty.json",
                          "--database-path", args.upstream, "--socket-path", run / "up.socket",
                          "--host-addr", "127.0.0.1", "--port", UPSTREAM], run / "upstream.log")
        processes.append(("the stock node", upstream))
        last = reference.expected_tip(immutable, chunk_count(args.upstream))

        def served():
            try:
                with reference.Client(UPSTREAM, profile["network_magic"]) as client:
                    client.find_intersect(last)
                return True
            except (OSError, reference.Failure):
                return None

        wait_for("stock node at its tip", served, processes, args.upstream_timeout)
        print("upstream ready", file=sys.stderr, flush=True)
        timeline = Timeline(run / "up.socket", profile["network_magic"], version)
        clock = Clock(run / "clock")
        env = None
        if args.relay == "marrow":
            library = run / "stepclock.so"
            subprocess.run([os.getenv("CC", "cc"), "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror",
                            HERE / "stepclock.c", "-o", library, "-ldl"], check=True)
            env = dict(os.environ, LD_PRELOAD=str(library), STEPCLOCK=str(run / "clock"))
        low = args.window[0][0]
        clock.set(timeline.time_of(low - args.lead))
        schedule = Schedule(args.window, [low - args.lead for low, _ in args.window], args.interval, args.drip)
        link = Link(schedule, clock, timeline)
        began = time.monotonic()
        relay = spawn(relay_command(args, run, config, run / "link.json"), run / "relay.log", env)
        processes.append(("the relay", relay))

        def listening():
            try:
                socket.create_connection(("127.0.0.1", RELAY), 1).close()
                return True
            except OSError:
                return None

        wait_for("relay listener", listening, processes, args.ready_timeout)
        report["listening_s"] = round(time.monotonic() - began, 1)
        wanted = {h for inside, _ in windows for _, h in inside}
        follower = Follower(("127.0.0.1", RELAY), profile["network_magic"], start, wanted)
        follower.start()
        poller = None
        for index, (inside, before) in enumerate(windows):
            wait_for(f"block before window {index}", lambda: follower.headers.get(before[1]),
                     processes, args.ready_timeout)
            if args.apis:
                # The index is at the relay's tip.
                wait_for(f"Blockfrost at window {index}",
                         lambda: latest_block() == link.latest or None, processes, args.ready_timeout)
                if poller is None:
                    poller = Poller(link, start[0])
                    poller.start()
            report.setdefault("opened_s", []).append(round(time.monotonic() - began, 1))
            print(f"window {index}: open after {report['opened_s'][-1]} s", file=sys.stderr, flush=True)
            schedule.open(index)
            if poller:
                poller.phase = f"window {index}"
            wait_for(f"window {index}", lambda: all(h in follower.bodies for _, h in inside) or None,
                     processes, len(inside) * args.interval + args.ready_timeout)
            if poller:
                poller.phase = "catching up"
        time.sleep(3 * args.interval)
        if poller:
            poller.stopping.set()
            poller.join(30)
        report["metrics"] = metrics()
        report["api"] = poller and {"counts": poller.counts, "slowest_s": poller.slowest,
                                    "wrong": poller.wrong[:20]}
        delays = {"header": [], "body": []}
        for index, (inside, _) in enumerate(windows):
            found = {"header": [], "body": []}
            for slot, h in inside:
                sent = link.released[h][1]
                found["header"].append(follower.headers[h] - sent)
                found["body"].append(follower.bodies[h] - sent)
                report.setdefault("blocks", []).append(
                    {"window": index, "slot": slot, "header_ms": round(found["header"][-1] * 1000, 1),
                     "body_ms": round(found["body"][-1] * 1000, 1)})
            report.setdefault("windows", []).append(
                {"slots": list(args.window[index]), **{k: percentiles(v) for k, v in found.items()}})
            delays["header"] += found["header"]
            delays["body"] += found["body"]
        report["all"] = {k: percentiles(v) for k, v in delays.items()}
        report["connections"] = link.connections
        report["closes"] = link.closes[:40]
        report["rollbacks"] = follower.rollbacks
        report["follower_failures"] = follower.failures[:5]
        follower.stop()
        status = 1 if report["api"] and report["api"]["wrong"] else 0
    finally:
        for name, process in reversed(processes):
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
        for name, process in reversed(processes):
            try:
                process.wait(timeout=120)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        report["relay_exit"] = next((p.returncode for n, p in processes if n == "the relay"), None)
        report["status"] = status
        print(json.dumps(report, indent=1), flush=True)
    return status


def window(text):
    low, high = text.split(":")
    return int(low), int(high)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--network", required=True)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--relay", choices=("marrow", "cardano-node", "dingo"), required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--start-chunks", type=int, required=True)
    parser.add_argument("--window", type=window, action="append", required=True, metavar="FROM:TO")
    parser.add_argument("--lead", type=int, default=1500, help="paced slots before each window")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--drip", type=float, default=5.0)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--apis", action="store_true", help="marrow only: Ogmios and Blockfrost on")
    parser.add_argument("--upstream-timeout", type=float, default=3600)
    parser.add_argument("--ready-timeout", type=float, default=1800)
    args = parser.parse_args(argv)
    args.window.sort()
    if args.apis and args.relay != "marrow":
        parser.error("--apis needs --relay marrow")
    if NETNS_MARK not in os.environ:
        return subprocess.run([*reference.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, NETNS_MARK: "1"}).returncode
    try:
        return measure(args)
    except (reference.Failure, n2c.Bad, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        print(f"epoch_tip: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        return 125


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
