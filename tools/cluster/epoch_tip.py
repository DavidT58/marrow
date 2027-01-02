#!/usr/bin/env python3
"""Block delay through a relay at the tip, over windows of a real chain such as an epoch boundary.

    epoch_tip.py --network cardano-preprod --upstream DIR --relay marrow --binary PATH
        --database DIR --start-chunks 3685 --window 80006100:80007100 --work DIR [--apis | --ogmios-only]
        [--mode serve] [--peers N] [--clients N] [--check-turns]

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
--peers N adds N-1 downstream peers that follow during each window, and --clients N adds N API
clients, in turn: an Ogmios chain follower, a reader of the newest block, one of accounts and one
of addresses (from the blocks before the first window). With --apis the readers ask Blockfrost and
Ogmios. With --ogmios-only they use the built-in Ogmios without a Blockfrost index. With
cardano-node they ask an external Ogmios on its node socket. The clients run in a separate
process. report.windows_s are the monotonic times when each window opened and ended, and
--work/relay.pid names the relay, for a tracer. For Marrow, window_metrics holds cumulative
samples before release and after the last paced block, before the next unpaced burst.
--check-turns checks Marrow's 50 ms limit from launch through the final sample, including the
lead and the unpaced bursts. Only turns in tip mode count. Socket poll sleep does not count.
The window counts include the wait for the last block to reach the readers. A peer or chain
follower must receive every paced block. Polling clients can miss intermediate tips.

Everything runs in a private network namespace; nothing reaches a public peer. The relay and the
stock node write into --database and --upstream: give each run copies.

stdout: one JSON report. Exit status: 0 done; 1 a wrong API answer, or with --check-turns a slow
turn, failed follower, client error or abnormal relay exit; 125 incomplete measurements or a lab failure.
"""
import argparse
import asyncio
import calendar
import http.client
import itertools
import json
import mmap
import multiprocessing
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
sys.path[:0] = [str(HERE), *(str(HERE.parent / part) for part in ("reference", "sync", "state", "clients"))]
import n2c  # noqa: E402
import nodes  # noqa: E402
import ogmios  # noqa: E402
import peers  # noqa: E402
import reference  # noqa: E402
from epoch import bech32_encode  # noqa: E402

UPSTREAM, LINK, RELAY, OGMIOS, BLOCKFROST, METRICS = 3101, 3102, 3103, 1337, 3040, 12798
NETNS_MARK = "MARROW_EPOCH_TIP_NETNS"
CHAIN_SYNC = 0x8000 | peers.REMOTE_CHAIN_SYNC  # as the server sends it
SEGMENT = peers.SEGMENT
AGE = 0.2  # seconds: how old the newest block is when the link sends it
KINDS = ("follow", "latest", "account", "address")  # of the API clients, in turn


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

    def epoch_of(self, slot):
        start, _, params = next(row for row in reversed(self.history) if row[0][1] <= slot)
        return start[2] + (slot - start[1]) // params[0]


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
    `interval` seconds after it. The blocks after a window wait until its measurement is over, so
    that their catch-up does not delay its last block."""

    def __init__(self, windows, leads, interval, drip):
        self.windows, self.leads = windows, leads
        self.interval, self.drip = interval, drip
        self.opened, self.closed = [False] * len(windows), [False] * len(windows)
        self.last = 0.0
        self.changed = threading.Condition()

    def paced(self, slot):
        """The window of a paced block, None for one that goes on at once."""
        return next((i for i, (lead, (_, high)) in enumerate(zip(self.leads, self.windows))
                     if lead <= slot < high), None)

    def held(self, slot):
        """The window after which the block waits, None for one that need not wait."""
        return next((i for i, (_, high) in enumerate(self.windows) if slot >= high and not self.closed[i]), None)

    def open(self, index):
        with self.changed:
            self.opened[index] = True
            self.changed.notify_all()

    def close(self, index):
        with self.changed:
            self.closed[index] = True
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

    def wait_closed(self, index, alive):
        """Block until window `index` is measured."""
        with self.changed:
            while not self.closed[index]:
                if not alive():
                    raise ConnectionError("the relay closed the link")
                self.changed.wait(0.5)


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
                after = self.schedule.held(info["slot"]) if window is None else None
                if (window is not None or after is not None) and info["hash"] not in self.released:
                    if not awaiting:  # as a producer at its tip: nothing newer yet
                        self.send(client, lock, b"\x81\x01")
                        awaiting = True
                    if window is not None:
                        self.schedule.wait(info["slot"], window, alive.is_set)
                    else:
                        self.schedule.wait_closed(after, alive.is_set)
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


def ogmios_follower(point):
    """An Ogmios session whose chain follower is at `point`."""
    session = ogmios.Session(OGMIOS, 120)
    session.frame(1, json.dumps({"jsonrpc": "2.0", "method": "findIntersection",
                                 "params": {"points": [{"slot": point[0], "id": point[1].hex()}]}}).encode())
    if "error" in (answer := session.receive()):
        raise reference.Failure(f"Ogmios found no intersection: {answer['error']}")
    return session


def follow_blocks(session, seen):
    """The time at which each block reaches the chain follower."""
    try:
        while True:
            session.frame(1, b'{"jsonrpc":"2.0","method":"nextBlock"}')
            result = session.receive()["result"]
            if result["direction"] == "forward":
                seen.setdefault(result["block"]["id"], time.monotonic())
    except (OSError, ogmios.ClientError, KeyError, ValueError):
        pass  # closed at the end of the window


def bech32_of(address):
    """The text of a Shelley payment address, and of its reward address if it has a stake part."""
    kind, net = address[0] >> 4, address[0] & 0x0F
    test = "" if net else "_test"
    text = bech32_encode("addr" + test, address)
    if kind >= 4:  # enterprise or pointer: no stake credential
        return text, None
    reward = bytes([(0xF0 if kind & 2 else 0xE0) | net]) + address[29:57]
    return text, bech32_encode("stake" + test, reward)


def blockfrost_call(connection, path, seen=None):
    """One GET of Blockfrost: None, or why it failed. `seen` takes the block that the answer names."""
    def call():
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            data = response.read()
        except (OSError, http.client.HTTPException):
            connection.close()
            raise
        if response.status != 200:
            return f"blockfrost {path.split('/')[3]} {response.status}"
        if seen is not None:
            seen.setdefault(json.loads(data)["hash"], time.monotonic())
    return call


def ogmios_call(session, method, params=None, seen=None):
    """One Ogmios request on `session`: None, or why it failed. `seen` takes the block that the
    answer names."""
    request = json.dumps({"jsonrpc": "2.0", "method": method} | ({"params": params} if params else {})).encode()

    def call():
        session.frame(1, request)
        answer = session.receive()
        if "error" in answer:
            return f"{method} {answer['error']['code']}"
        if seen is not None:
            seen.setdefault(answer["result"]["id"], time.monotonic())
    return call


def reader(kind, turn, apis, targets, seen):
    """(the Ogmios session or None, the calls) of one API client of `kind`. With --apis it asks
    Blockfrost and Ogmios in turn, else only Ogmios."""
    if apis:
        connection = http.client.HTTPConnection("127.0.0.1", BLOCKFROST, timeout=30)
        if kind == "latest":
            return None, [blockfrost_call(connection, "/api/v0/blocks/latest", seen)]
    session = ogmios.Session(OGMIOS, 120)
    if kind == "latest":
        return session, [ogmios_call(session, "queryNetwork/tip", seen=seen)]
    payments, accounts = targets
    if kind == "account" and not accounts:  # the chain names none: the reward accounts of the pools
        pools = session.call("queryLedgerState/stakePools")["result"]
        accounts = [(pool["rewardAccount"], {"keys": [pool["rewardAccount"]]}) for pool in pools.values()]
    items = accounts if kind == "account" else payments
    start = turn % max(len(items), 1)
    calls = []
    for item in items[start:] + items[:start]:
        if kind == "account":
            stake, credential = item
            calls.append(ogmios_call(session, "queryLedgerState/rewardAccountSummaries", credential))
            path = f"/api/v0/accounts/{stake}"
        else:
            calls.append(ogmios_call(session, "queryLedgerState/utxo", {"addresses": [item]}))
            path = f"/api/v0/addresses/{item}/utxos"
        if apis:
            calls.append(blockfrost_call(connection, path))
    return session, calls


def read_in_turn(kind, calls, requests, stopping):
    """One API client: its calls in turn, each 0.2 s after the answer to the one before. Each
    request is recorded as (kind, start, seconds, why it failed or None)."""
    for call in itertools.cycle(calls):
        if stopping.wait(0.2):
            return
        began = time.monotonic()
        try:
            wrong = call()
        except (OSError, http.client.HTTPException, ogmios.ClientError, KeyError, ValueError) as error:
            wrong = type(error).__name__
        if stopping.is_set():
            return
        requests.append((kind, began, time.monotonic() - began, wrong))


def crowd(conn, magic, downstream, api_clients, apis, targets):
    """The other downstream peers and the API clients, in a process of their own so that they do
    not delay the link. ("join", point) from `conn` connects them from that point and answers
    "joined" once all follow; ("leave",) disconnects them and answers with their times;
    ("stop",) ends the process."""
    import inbound_load  # the asyncio node-to-node client

    async def rounds():
        loop = asyncio.get_running_loop()
        while (message := await loop.run_in_executor(None, conn.recv))[0] == "join":
            point = message[1]
            clients = [inbound_load.Client(magic, f"127.1.{i // 250}.{i % 250 + 1}", fetch=True)
                       for i in range(downstream)]
            tasks = [asyncio.create_task(client.run(RELAY, lambda: [point])) for client in clients]
            tasks.append(asyncio.create_task(inbound_load.pings(clients)))
            stopping = threading.Event()
            sessions, threads, followed, polled, requests = [], [], [], [], []
            for index in range(api_clients):
                kind = KINDS[index % len(KINDS)]
                seen = {}
                if kind == "follow":
                    session = await loop.run_in_executor(None, ogmios_follower, point)
                    followed.append(seen)
                    work = threading.Thread(target=follow_blocks, args=(session, seen), daemon=True)
                else:
                    session, calls = await loop.run_in_executor(None, reader, kind, index // len(KINDS),
                                                                apis, targets, seen)
                    if kind == "latest":
                        polled.append(seen)
                    work = threading.Thread(target=read_in_turn, args=(kind, calls, requests, stopping),
                                            daemon=True)
                if session:
                    sessions.append(session)
                threads.append(work)
            for thread in threads:
                thread.start()
            deadline = loop.time() + 120
            while not all(client.intersected for client in clients):
                if loop.time() > deadline or any(client.closed for client in clients):
                    raise reference.Failure("a downstream peer of the crowd did not follow")
                await asyncio.sleep(0.05)
            conn.send("joined")
            await loop.run_in_executor(None, conn.recv)  # leave
            closed = sum(client.closed is not None for client in clients)
            for task in tasks:
                task.cancel()
            for client in clients:
                if client.writer:
                    client.writer.close()
            stopping.set()
            for session in sessions:
                session.socket.shutdown(socket.SHUT_RDWR)
            for thread in threads:
                thread.join(5)
            conn.send({
                "peers": [({h.hex(): t for h, t in reversed(c.headers)}, {h.hex(): t for h, t in c.blocks.items()})
                          for c in clients],
                "followed": followed, "polled": polled, "requests": requests, "closed": closed})

    asyncio.run(rounds())


def read_targets(immutable, before, count, blocks=2000):
    """(payment addresses, accounts) of the outputs of up to `blocks` blocks before slot `before`,
    newest first and at most `count` of each: what the API clients read. An account is (its reward
    address, the parameters of its Ogmios query)."""
    payments, accounts = {}, {}
    for chunk in range(before // reference.CHUNK_SLOTS, -1, -1):
        for (slot, _), block in reversed(list(reference.chunk_blocks(immutable, chunk))):
            if slot >= before:
                continue
            for body in peers.decode(peers.block_parts(block)[1][1])[0]:
                for output in body.get(1, []):
                    address = output[0]
                    if address[0] >> 4 < 8:  # a Shelley payment address
                        text, stake = bech32_of(address)
                        payments[text] = None
                        if stake:
                            accounts[stake] = {"scripts" if address[0] >> 4 & 2 else "keys": [address[29:57].hex()]}
            blocks -= 1
            if blocks == 0 or min(len(payments), len(accounts)) >= count:
                return list(payments)[:count], list(accounts.items())[:count]
    return list(payments)[:count], list(accounts.items())[:count]


class Crowd:
    """The extra peers and API clients of each window, run by [[crowd]] in another process."""

    def __init__(self, magic, downstream, api_clients, apis, targets):
        context = multiprocessing.get_context("fork")
        self.conn, child = context.Pipe()
        self.process = context.Process(target=crowd, args=(child, magic, downstream, api_clients, apis, targets),
                                       daemon=True)
        self.process.start()

    def ask(self, message, timeout=180):
        self.conn.send(message)
        if not self.conn.poll(timeout):
            raise reference.Failure(f"the crowd did not answer {message[0]}")
        return self.conn.recv()

    def stop(self):
        if self.process.is_alive():
            self.conn.send(("stop",))
            self.process.join(10)
        if self.process.is_alive():
            self.process.kill()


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
        # The new tracing reads the backends of TraceOptions, the old one hasPrometheus.
        stdout = 'backends: ["Stdout HumanFormatUncoloured"]'
        both = f'backends: ["Stdout HumanFormatUncoloured", "PrometheusSimple 127.0.0.1 {METRICS}"]'
        text = text.replace(stdout, both) + f"hasPrometheus: ['127.0.0.1', {METRICS}]\n"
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
    if args.mode == "serve":
        command = [args.binary, "serve", "--cardano-config", config, "--data-dir", args.database,
                   "--topology", topology, "--bind-addr", "127.0.0.1", "--port", RELAY,
                   "--socket-path", run / "relay.socket", "--peer-sharing=false",
                   "--metrics-port", METRICS, "--health-port", 0]
        if args.apis or args.ogmios_only:
            command += ["--ogmios-port", OGMIOS]
        if args.apis:
            command += ["--storage-mode", "api", "--blockfrost-port", BLOCKFROST]
        return command
    command = [args.binary, "run", "--config", config, "--topology", topology,
               "--database-path", args.database, "--socket-path", run / "relay.socket",
               "--host-addr", "127.0.0.1", "--port", RELAY]
    if args.apis or args.ogmios_only:
        command += ["--ogmios-host", "127.0.0.1", "--ogmios-port", OGMIOS]
    if args.apis:
        command += ["--blockfrost-host", "127.0.0.1", "--blockfrost-port", BLOCKFROST]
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
    wanted = ("marrow_api_", "marrow_blockfrost_", "marrow_blockfetch_", "marrow_commit", "marrow_validat",
              "marrow_max_", "marrow_bulk_turn", "marrow_tip_turn")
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


def start_ogmios(root, network, run, config, processes, timeout):
    """The pinned external Ogmios of the launch fixture on the node socket of the stock relay."""
    binary = ogmios.binary(root, ogmios.OF_NETWORK[network], False)
    wait_for("relay socket", lambda: (run / "relay.socket").exists() or None, processes, timeout)
    child = spawn([binary, "--node-socket", run / "relay.socket", "--node-config", config,
                   "--host", "127.0.0.1", "--port", OGMIOS], run / "ogmios.log")
    processes.append(("Ogmios", child))

    def connected():
        connection = http.client.HTTPConnection("127.0.0.1", OGMIOS, timeout=5)
        try:
            connection.request("GET", "/health")
            return json.loads(connection.getresponse().read()).get("connectionStatus") == "connected" or None
        except (OSError, http.client.HTTPException, ValueError):
            return None
        finally:
            connection.close()

    wait_for("Ogmios at the relay", connected, processes, timeout)


def delays_of(ranges, windows, spans, link, follower, crowds, timeline):
    """The delays of the window blocks at the measuring peer, with those of the crowd at every peer
    and API client, and the first block of a new epoch."""
    out = {"blocks": [], "windows": [], "boundary": []}
    delays = {"header": [], "body": []}
    every = {"header": [], "body": [], "last_body": []}
    clients = {"followed": [], "polled": []}
    missing = {"peer_headers": 0, "peer_bodies": 0, "followed": 0, "polled": 0}
    for index, (inside, before) in enumerate(windows):
        found = {"header": [], "body": []}
        crowd_times = crowds[index] if crowds else {"peers": [], "followed": [], "polled": []}
        epoch = timeline.epoch_of(before[0])
        for slot, h in inside:
            sent = link.released[h][1]
            found["header"].append(follower.headers[h] - sent)
            found["body"].append(follower.bodies[h] - sent)
            headers, bodies = [found["header"][-1]], [found["body"][-1]]
            for peer_headers, peer_bodies in crowd_times["peers"]:
                if h in peer_headers:
                    headers.append(peer_headers[h] - sent)
                else:
                    missing["peer_headers"] += 1
                if h in peer_bodies:
                    bodies.append(peer_bodies[h] - sent)
                else:
                    missing["peer_bodies"] += 1
            every["header"] += headers
            every["body"] += bodies
            every["last_body"].append(max(bodies))
            for kind in clients:
                for seen in crowd_times[kind]:
                    if h in seen:
                        clients[kind].append(seen[h] - sent)
                    else:
                        missing[kind] += 1
            block = {"window": index, "slot": slot, "header_ms": round(found["header"][-1] * 1000, 1),
                     "body_ms": round(found["body"][-1] * 1000, 1), "sent": round(sent, 4)}
            if len(bodies) > 1:
                block["last_body_ms"] = round(max(bodies) * 1000, 1)
            out["blocks"].append(block)
            if timeline.epoch_of(slot) != epoch:
                epoch = timeline.epoch_of(slot)
                out["boundary"].append(dict(block, epoch=epoch))
        out["windows"].append({"slots": list(ranges[index]), **{k: percentiles(v) for k, v in found.items()}})
        delays["header"] += found["header"]
        delays["body"] += found["body"]
    out["all"] = {k: percentiles(v) for k, v in delays.items()}
    if crowds:
        out["peers"] = {k: percentiles(v) for k, v in every.items()}
        waits, failed = {}, {}
        for (opened, done), result in zip(spans, crowds):  # requests of the windows only
            for kind, began, seconds, wrong in result["requests"]:
                if opened <= began <= done:
                    waits.setdefault(kind, []).append(seconds)
                    if wrong:
                        failed[wrong] = failed.get(wrong, 0) + 1
        out["api_clients"] = {"ogmios_follow": percentiles(clients["followed"]),
                              "latest": percentiles(clients["polled"]),
                              "requests": {kind: percentiles(values) for kind, values in waits.items()},
                              "failed": failed}
        out["crowd_missing"] = missing
        out["crowd_closed"] = sum(result["closed"] for result in crowds)
    return out


def tip_turns(windows, final):
    """Check the cumulative counters. A quiet window cannot hide a slow turn outside it."""
    previous = (0, 0, 0.0)
    labels = None

    def sample(values):
        nonlocal previous, labels
        # `run` has bare names. `serve` adds the chain and network. Require
        # the same single series throughout; keep the raw labels in the report.
        name = "marrow_tip_turns_total"
        series = [key[len(name):] for key in values if key.partition("{")[0] == name]
        if len(series) != 1 or labels is not None and labels != series[0]:
            raise reference.Failure("missing or changed tip turn series")
        labels = series[0]
        count = int(values[name + labels])
        slow = int(values["marrow_tip_turns_over_50ms_total" + labels])
        peak = float(values["marrow_max_tip_turn_seconds" + labels])
        seen, over, high = previous
        if not (count >= seen and 0 <= slow - over <= count - seen and high <= peak < float("inf")
                and (count > seen or peak == high)
                and (count > 0) == (peak > 0) and (slow > 0) == (peak > 0.05)):
            raise reference.Failure("inconsistent tip turn counters")
        previous = count, slow, peak
        return count, slow

    spans = []
    for i, window in enumerate(windows):
        start, before = sample(window["before"])
        end, after = sample(window["after"])
        if end == start:
            raise reference.Failure(f"no measured tip turns in window {i}")
        spans.append({"turns": end - start, "over_50ms": after - before})
    count, slow = sample(final)
    return {"turns": count, "over_50ms": slow, "windows": spans,
            "outside_over_50ms": slow - sum(s["over_50ms"] for s in spans)}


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
    # `serve` takes its metrics port from the command line.
    config = configure(run / "relay", profile, files, args.relay != "dingo" and args.mode == "run", praos)
    (run / "empty.json").write_text(json.dumps(nodes.topology(profile["peers"], None)))
    peers_kind = "p2p" if args.relay == "dingo" else profile["peers"]
    (run / "link.json").write_text(json.dumps(nodes.topology(peers_kind, LINK)))
    processes = []
    report = {"network": args.network, "relay": args.relay, "mode": args.mode, "apis": args.apis,
              "ogmios_only": args.ogmios_only,
              "downstream": args.peers, "clients": args.clients, "interval": args.interval,
              "binary": reference.sha256(args.binary), "start": [start[0], start[1].hex()]}
    # Before any thread starts: the crowd is a fork of this process.
    group = None
    if args.peers > 1 or args.clients:
        targets = read_targets(immutable, args.window[0][0] - args.lead, 40) if args.clients else []
        group = Crowd(profile["network_magic"], args.peers - 1, args.clients, args.apis, targets)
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
        env = dict(os.environ)
        if args.relay == "marrow":
            library = run / "stepclock.so"
            subprocess.run([os.getenv("CC", "cc"), "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror",
                            HERE / "stepclock.c", "-o", library, "-ldl"], check=True)
            env.update(LD_PRELOAD=str(library), STEPCLOCK=str(run / "clock"))
        if args.relay == "dingo" or args.mode == "serve":  # Dingo's default of 100 inbound connections is too few
            env["DINGO_MAX_INBOUND_CONNS"] = str(args.peers + 100)
            env["DINGO_INBOUND_WARM_TARGET"] = str(args.peers + 20)
        low = args.window[0][0]
        clock.set(timeline.time_of(low - args.lead))
        schedule = Schedule(args.window, [low - args.lead for low, _ in args.window], args.interval, args.drip)
        link = Link(schedule, clock, timeline)
        began = time.monotonic()
        relay = spawn(relay_command(args, run, config, run / "link.json"), run / "relay.log", env)
        processes.append(("the relay", relay))
        (run / "relay.pid").write_text(str(relay.pid))

        def listening():
            try:
                socket.create_connection(("127.0.0.1", RELAY), 1).close()
                return True
            except OSError:
                return None

        wait_for("relay listener", listening, processes, args.ready_timeout)
        report["listening_s"] = round(time.monotonic() - began, 1)
        if args.relay == "cardano-node" and args.clients:
            start_ogmios(root, args.network, run, config, processes, args.ready_timeout)
        wanted = {h for inside, _ in windows for _, h in inside}
        follower = Follower(("127.0.0.1", RELAY), profile["network_magic"], start, wanted)
        follower.start()
        poller, crowds = None, []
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
            if group:
                tip = follower.snapshot()[-1]
                group.ask(("join", [tip["slot"], bytes.fromhex(tip["hash"])]))
            if args.relay == "marrow":
                report.setdefault("window_metrics", []).append({"before": metrics()})
            report.setdefault("opened_s", []).append(round(time.monotonic() - began, 1))
            print(f"window {index}: open after {report['opened_s'][-1]} s", file=sys.stderr, flush=True)
            opened = time.monotonic()
            schedule.open(index)
            if poller:
                poller.phase = f"window {index}"
            wait_for(f"window {index}", lambda: all(h in follower.bodies for _, h in inside) or None,
                     processes, len(inside) * args.interval + args.ready_timeout)
            report.setdefault("windows_s", []).append([round(opened, 4), round(time.monotonic(), 4)])
            print(f"window {index}: done", file=sys.stderr, flush=True)
            if poller:
                poller.phase = "catching up"
            time.sleep(args.interval)  # for the last block to reach each peer and client
            if group:
                crowds.append(group.ask(("leave",)))
            if args.relay == "marrow":
                report["window_metrics"][-1]["after"] = metrics()
            schedule.close(index)
        time.sleep(3 * args.interval)
        if poller:
            poller.stopping.set()
            poller.join(30)
        report["metrics"] = metrics()
        report["api"] = poller and {"counts": poller.counts, "slowest_s": poller.slowest,
                                    "wrong": poller.wrong[:20]}
        report.update(delays_of(args.window, windows, report["windows_s"], link, follower, crowds, timeline))
        report["connections"] = link.connections
        report["closes"] = link.closes[:40]
        report["rollbacks"] = follower.rollbacks
        report["follower_failures"] = follower.failures[:5]
        follower.stop()
        failed = bool(report["api"] and report["api"]["wrong"])
        if args.check_turns:
            report["tip_turns"] = tip_turns(report["window_metrics"], report["metrics"])
            failed |= bool(report["tip_turns"]["over_50ms"] or report["follower_failures"])
            if crowds:
                missing = report["crowd_missing"]
                failed |= bool(report["crowd_closed"] or report["api_clients"]["failed"]
                               or missing["peer_headers"] or missing["peer_bodies"] or missing["followed"])
                if not set(KINDS[1:args.clients]).issubset(report["api_clients"]["requests"]):
                    raise reference.Failure("no measured request for an API reader type")
        status = int(failed)
    finally:
        if group:
            group.stop()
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
        if args.check_turns and status == 0 and report["relay_exit"] != 0:
            status = 1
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
    parser.add_argument("--mode", choices=("run", "serve"), default="run", help="marrow only: its launch mode")
    api = parser.add_mutually_exclusive_group()
    api.add_argument("--apis", action="store_true", help="marrow only: Ogmios and Blockfrost on")
    api.add_argument("--ogmios-only", action="store_true", help="use Marrow's Ogmios without Blockfrost")
    parser.add_argument("--peers", type=int, default=1, help="downstream peers, the measuring one included")
    parser.add_argument("--clients", type=int, default=0, help="API clients during each window")
    parser.add_argument("--check-turns", action="store_true", help="require Marrow tip turns of at most 50 ms")
    parser.add_argument("--upstream-timeout", type=float, default=3600)
    parser.add_argument("--ready-timeout", type=float, default=1800)
    args = parser.parse_args(argv)
    args.window.sort()
    if args.check_turns and args.relay != "marrow":
        parser.error("--check-turns needs --relay marrow")
    if args.apis and args.relay != "marrow":
        parser.error("--apis needs --relay marrow")
    if args.mode == "serve" and args.relay != "marrow":
        parser.error("--mode serve needs --relay marrow")
    if args.ogmios_only and (args.relay != "marrow" or args.clients < 1):
        parser.error("--ogmios-only needs --relay marrow and at least one client")
    if args.clients and not (args.apis or args.ogmios_only or args.relay == "cardano-node"):
        parser.error("--clients needs --apis, --ogmios-only or --relay cardano-node")
    if args.peers < 1:
        parser.error("--peers counts the measuring downstream peer")
    if NETNS_MARK not in os.environ:
        return subprocess.run([*reference.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, NETNS_MARK: "1"}).returncode
    try:
        return measure(args)
    except (reference.Failure, n2c.Bad, ogmios.ClientError, OSError, subprocess.SubprocessError, ValueError,
            KeyError) as error:
        print(f"epoch_tip: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        return 125


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
