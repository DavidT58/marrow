#!/usr/bin/env python3
"""Relay propagation on a moving tip while clients read both built-in APIs.

    api_load.py --marrow PATH [--mode run|serve] [--short] [--keep DIR]
    api_load.py --relay stock|dingo [--short] [--keep DIR]

Loopback only, disposable keys on a tmpfs, the pinned cardano-node 11.2.4, Conway from genesis.
A stock block producer forges for the relay under test: Marrow with its built-in Ogmios and
Blockfrost, or one of two controls that must pass the same gates. --relay stock is a stock node
with the external Ogmios 6.15.0, without Blockfrost (tools/clients/check.py --fetch gets Ogmios).
--relay dingo is the pinned Dingo 0.103.3, `dingo serve` in storage mode api with strict
validation and its own Ogmios and Blockfrost, as tools/apilab/paired.py runs it. A stock
downstream node has the relay as its only peer. Node-to-client observers record when each of
the three nodes adopts each block, on one monotonic clock.

Fixed windows alternate between a baseline without any API reader, an Ogmios load and a
Blockfrost load; each round starts with the next one. --short is 2 rounds of 30 s windows,
else 3 rounds of 60 s. A load runs in a process of its own: clients that keep their connection
(Ogmios: WebSocket) and clients that connect for each request (Ogmios: HTTP), each at a fixed
rate, a tip poller, for Ogmios a chain follower, and one slow reader that asks for much at once
and reads little. No transaction and no fork.

Each block forged in a window gives the delays producer to relay, relay to downstream and
producer to downstream. Each answer is compared with the chain that the producer's observer
recorded and with what the stock CLI reads from the downstream node. Wrong: a block that the
producer did not forge, a different field, a tip more than 5 s behind the relay or behind an
earlier answer to the same client, an unexpected status or error. A Blockfrost 429 or 503 and
Ogmios "Node state is not available" count as unavailable, not as answers. Index lag is the
time from the relay observer's adoption of a block to the first answer that shows it.

stdout: one JSON report. Exit status: 0 pass; 1 fail: a wrong answer, a request without any
answer, a block that did not arrive, a rollback, or a block that needed more than --late-ms to
the downstream node in a load window while none did in the baseline; 2 unproven: too few blocks
or answers, a slow reader that never fell behind, or late blocks in the baseline (argparse also
exits 2 for a refused argument); 125 the harness fails.

The fixed performance gate is tools/apilab/workload.py (one chain point, against Dingo). This
run only adds what readers do to propagation while the tip moves. On a build host:

    taskset -c 4,5,12,13 python3 tools/cluster/api_load.py --marrow PATH --short
"""
import argparse
import bisect
import ctypes
from datetime import datetime
import fcntl
import http.client
import itertools
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "apilab")]

import clients_flow  # noqa: E402  first: it puts the other tools on the path
import cluster  # noqa: E402
import forkproof  # noqa: E402
import genesis11  # noqa: E402  the pinned node 11.2.4 release
import ogmios  # noqa: E402
import peers  # noqa: E402
import reference  # noqa: E402
import workload  # noqa: E402  JSON-RPC requests, raw WebSocket messages, CPU time
import paired  # noqa: E402  how the API lab configures Dingo

PRODUCER, RELAY, DOWNSTREAM = 3001, cluster.RELAY_PORT, cluster.READER_PORT
PORTS = {"ogmios": 1337, "blockfrost": 3040}
OGMIOS_VERSION = "6.15.0"  # of the stock control run, for node 11.2.4
MAGIC, K, F, EPOCH = 4242, 30, 0.5, 3600  # one epoch for the default run
SETTLE = 3  # seconds between windows
GRACE = 10  # seconds after the last window for its blocks to arrive
STALE = 5.0  # seconds: a tip further behind the relay than this is wrong
MIN_BLOCKS = 20  # per condition: with fewer, the p95 is the maximum
MIN_ANSWERED = 0.5  # of the requests that a load window offers
TIMEOUT = 10  # seconds for one answer
POLL = 0.05  # seconds between two polls of the tip
SLOW_PACE = 40_000  # bytes a second that the slow reader takes
PIPELINE = 1000  # requests that the slow reader sends at once
UNAVAILABLE = -32000  # Ogmios: "Node state is not available."
FAILURES = (OSError, ValueError, http.client.HTTPException, ogmios.ClientError)
HOPS = ("producer_to_relay", "relay_to_downstream", "producer_to_downstream")
OGMIOS_MIX = (("tip", "queryNetwork/tip"), ("ledgerTip", "queryLedgerState/tip"),
              ("height", "queryNetwork/blockHeight"), ("epoch", "queryLedgerState/epoch"),
              ("startTime", "queryNetwork/startTime"), ("utxo", "queryLedgerState/utxo"),
              ("parameters", "queryLedgerState/protocolParameters"))
BLOCKFROST_MIX = (("latest", "/blocks/latest"), ("block", "/blocks/{hash}"),
                  ("next", "/blocks/{hash}/next?count=5"), ("txs", "/blocks/latest/txs"),
                  ("epoch", "/epochs/latest"), ("genesis", "/genesis"),
                  ("utxos", "/addresses/{address}/utxos"))


# The answers, in the form that Truth compares.

def ogmios_value(kind, result):
    if kind == "utxo":
        return sorted([f"{r['transaction']['id']}#{r['index']}", r["address"], r["value"]]
                      for r in result)
    if kind == "parameters":
        return [result["minFeeCoefficient"], result["minFeeConstant"]["ada"]["lovelace"],
                result["maxBlockBodySize"]["bytes"],
                result["stakeCredentialDeposit"]["ada"]["lovelace"]]
    if kind == "intersect":
        return result["intersection"]
    if kind != "next":
        return result
    if result["direction"] == "backward":
        return ["backward", result["point"]]
    block = result["block"]
    issuer = peers.blake2b(bytes.fromhex(block["issuer"]["verificationKey"]), 28).hex()
    return ["forward", block["id"], block["slot"], block["height"], block["ancestor"],
            [tx["id"] for tx in block.get("transactions", [])], issuer, result["tip"]]


def ogmios_answer(kind, data, status=200):
    """(outcome, value) of one Ogmios reply, JSON text."""
    try:
        reply = json.loads(data)
        if status == 200 and "result" in reply:
            return "ok", ogmios_value(kind, reply["result"])
        if reply["error"]["code"] == UNAVAILABLE:
            return "unavailable", None
    except (KeyError, TypeError, ValueError) as error:
        return "wrong", f"malformed: {type(error).__name__}: {error}: {bytes(data[:300])!r}"
    return "wrong", [status, reply]


def blockfrost_answer(kind, status, data):
    if status in (429, 503):
        return "unavailable", None
    try:
        body = json.loads(data)
        if status != 200:
            return "wrong", [status, body]
        if kind == "utxos":
            return "ok", sorted([f"{r['tx_hash']}#{r['output_index']}", r["address"], r["amount"]]
                                for r in body)
        return "ok", body
    except (KeyError, TypeError, ValueError) as error:
        return "wrong", f"malformed: {type(error).__name__}: {error}: {bytes(data[:300])!r}"


def exchange(connection, method, path, body=None):
    connection.request(method, path, body, {"Content-Type": "application/json"} if body else {})
    response = connection.getresponse()
    return response.status, response.read()


def session_call(session, method, ident, params=None):
    """The reply to one request on an Ogmios WebSocket, not decoded."""
    session.frame(1, workload.rpc(method, ident, params))
    return workload.receive(session)


def read_reply(stream, took):
    """(status, body) of one HTTP reply with a Content-Length or in chunks (Dingo sends large
    replies so), read in pieces; `took` gets the size of each piece."""
    if not (line := stream.readline()):
        raise OSError("the server closed the connection")
    status, length, chunked = int(line.split()[1]), None, False
    while (line := stream.readline()) not in (b"\r\n", b""):
        name, _, value = line.partition(b":")
        if name.lower() == b"content-length":
            length = int(value)
        elif name.lower() == b"transfer-encoding":
            chunked = value.strip().lower() == b"chunked"
    body = bytearray()

    def take(size):
        end = len(body) + size
        while len(body) < end:
            if not (piece := stream.read(min(4096, end - len(body)))):
                raise OSError("closed within a reply")
            body.extend(piece)
            took(len(piece))

    if chunked:
        while size := int(stream.readline().split(b";")[0], 16):
            take(size)
            if stream.readline() != b"\r\n":
                raise ValueError("a chunk without its end")
        while stream.readline() not in (b"\r\n", b""):  # trailers
            pass
    elif length is None:
        raise ValueError("a reply without Content-Length")
    else:
        take(length)
    return status, bytes(body)


class Reading:
    """The clients of one load window, in a process of their own so that they do not delay the
    observers. They record every answer for the parent to judge."""

    def __init__(self, spec):
        self.spec, self.api = spec, spec["api"]
        self.port = PORTS[self.api]
        self.records, self.threads = [], []
        self.slow = {"asked": 0, "read_bytes": 0, "samples": 0, "behind": 0, "send_queue_max": 0}
        self.stop = threading.Event()
        self.blocked = []  # sockets whose reads finish() ends

    def start(self):
        spec, client = self.spec, (self.ogmios_client if self.api == "ogmios"
                                   else self.blockfrost_client)
        count = spec["clients"] + spec["reconnecting"]
        for n in range(count):
            self.spawn(client, n, n < spec["clients"], n / (count * spec["rate"]))
        self.spawn(self.poll)
        if self.api == "ogmios":
            self.spawn(self.follow)
            self.spawn(self.slow_ogmios)
        else:
            self.spawn(self.slow_blockfrost)

    def spawn(self, target, *args):
        self.threads.append(threading.Thread(target=target, args=args, daemon=True))
        self.threads[-1].start()

    def record(self, client, kind, sent, outcome, value):
        self.records.append([client, kind, sent, time.monotonic(), outcome, value])

    def attempt(self, client, kind, ask):
        """Record the outcome of `ask`, or that no answer came; None after a stop."""
        sent = time.monotonic()
        try:
            outcome, value = ask()
        except FAILURES as error:
            if self.stop.is_set():
                return None
            outcome, value = "failed", f"{type(error).__name__}: {error}"
        self.record(client, kind, sent, outcome, value)
        return outcome, value

    def paced(self, interval, offset, turn):
        """turn(0), turn(1), ... not more often than one in every `interval` seconds."""
        begin, n = time.monotonic() + offset, 0
        while not self.stop.wait(max(0, begin + n * interval - time.monotonic())):
            turn(n)
            n = max(n + 1, int((time.monotonic() - begin) / interval))

    def connect(self, timeout=TIMEOUT):
        session = ogmios.Session(self.port, timeout)
        self.blocked.append(session.socket)
        return session

    def ogmios_client(self, number, websocket, offset):
        name = f"{'websocket' if websocket else 'http'}-{number}"
        session = None
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=TIMEOUT)

        def ask(kind, method, ident):
            nonlocal session
            params = {"addresses": [self.spec["address"]]} if kind == "utxo" else None
            if not websocket:
                try:
                    status, data = exchange(connection, "POST", "/",
                                            workload.rpc(method, ident, params))
                finally:
                    connection.close()
                return ogmios_answer(kind, data, status)
            session = session or self.connect()
            try:
                return ogmios_answer(kind, session_call(session, method, ident, params))
            except FAILURES:
                session.socket.close()
                session = None
                raise

        def turn(i):
            kind, method = OGMIOS_MIX[(i + number) % len(OGMIOS_MIX)]
            self.attempt(name, kind, lambda: ask(kind, method, i))

        self.paced(1 / self.spec["rate"], offset, turn)

    def blockfrost_client(self, number, persistent, offset):
        name = f"{'persistent' if persistent else 'reconnecting'}-{number}"
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=TIMEOUT)
        recent = [self.spec["recent"]]  # blocks that /blocks/latest gave

        def ask(kind, path, block):
            try:
                status, data = exchange(connection, "GET", "/api/v0" + path)
            except FAILURES:
                connection.close()
                raise
            if not persistent:
                connection.close()
            outcome, value = blockfrost_answer(kind, status, data)
            return outcome, [block, value] if block and outcome == "ok" else value

        def turn(i):
            kind, template = BLOCKFROST_MIX[(i + number) % len(BLOCKFROST_MIX)]
            block = recent[i % len(recent)] if "{hash}" in template else None
            path = template.format(hash=block, address=self.spec["address"])
            answer = self.attempt(name, kind, lambda: ask(kind, path, block))
            if kind == "latest" and answer and answer[0] == "ok" and isinstance(answer[1], dict):
                recent.append(answer[1].get("hash") or recent[-1])
                del recent[:-8]

        self.paced(1 / self.spec["rate"], offset, turn)

    def poll(self):
        session = None
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=TIMEOUT)

        def ask():
            nonlocal session
            if self.api == "ogmios":
                session = session or self.connect()
                return ogmios_answer("poll", session_call(session, "queryNetwork/tip", 0))
            try:
                return blockfrost_answer("poll", *exchange(connection, "GET",
                                                           "/api/v0/blocks/latest"))
            except FAILURES:
                connection.close()
                raise

        self.paced(POLL, 0, lambda _: self.attempt("poll", "poll", ask))

    def follow(self):
        session = None

        def ask(kind, method, params=None):
            nonlocal session
            session = session or self.connect(3 * TIMEOUT)
            return ogmios_answer(kind, session_call(session, method, kind, params))

        answer = self.attempt("follow", "intersect", lambda: ask(
            "intersect", "findIntersection", {"points": self.spec["points"]}))
        if not answer or answer[0] != "ok":
            return
        while not self.stop.is_set():
            answer = self.attempt("follow", "next", lambda: ask("next", "nextBlock"))
            if not answer or answer[0] in ("failed", "wrong"):
                return
            if answer[0] == "unavailable":
                self.stop.wait(0.1)

    def pace(self, sock, size):
        """Take as long as `size` bytes take at SLOW_PACE, and note whether the server holds
        more for this connection."""
        state = peers.send_queue(self.port, sock.getsockname()[1])
        if state:
            self.slow["samples"] += 1
            self.slow["behind"] += state[1] > 0
            self.slow["send_queue_max"] = max(self.slow["send_queue_max"], state[1])
        self.slow["read_bytes"] += size
        self.stop.wait(size / SLOW_PACE)

    def slow_ogmios(self):
        try:
            session = self.connect(3 * TIMEOUT)
            session.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            sent = time.monotonic()
            for i in range(PIPELINE):
                session.frame(1, workload.rpc("queryLedgerState/protocolParameters", i))
            self.slow["asked"] = PIPELINE
            for i in range(PIPELINE):
                message = workload.receive(session)
                outcome, value = ogmios_answer("parameters", message)
                if outcome == "ok" and json.loads(message).get("id") != i:
                    outcome, value = "wrong", f"reply {i} of the pipeline has another id"
                self.record("slow", "parameters", sent, outcome, value)
                self.pace(session.socket, len(message))
                if self.stop.is_set():
                    break
        except FAILURES as error:
            if not self.stop.is_set():
                self.slow["ended"] = f"{type(error).__name__}: {error}"

    def slow_blockfrost(self):
        first = self.spec["first"]
        request = (f"GET /api/v0/blocks/{first}/next?count=100 HTTP/1.1\r\n"
                   "Host: 127.0.0.1\r\n\r\n").encode()
        try:
            with socket.socket() as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # before connect
                sock.settimeout(3 * TIMEOUT)
                sock.connect(("127.0.0.1", self.port))
                self.blocked.append(sock)
                sent = time.monotonic()
                sock.sendall(request * PIPELINE)
                self.slow["asked"] = PIPELINE
                stream = sock.makefile("rb", buffering=4096)
                while not self.stop.is_set():
                    status, data = read_reply(stream, lambda size: self.pace(sock, size))
                    outcome, value = blockfrost_answer("slowNext", status, data)
                    self.record("slow", "slowNext", sent, outcome,
                                [first, value] if outcome == "ok" else value)
        except FAILURES as error:
            if not self.stop.is_set():
                self.slow["ended"] = f"{type(error).__name__}: {error}"

    def finish(self):
        self.stop.set()
        for sock in self.blocked:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for thread in self.threads:
            thread.join(2 * TIMEOUT)
        usage = resource.getrusage(resource.RUSAGE_SELF)
        return {"records": list(self.records), "slow": self.slow,
                "cpu_s": round(usage.ru_utime + usage.ru_stime, 2)}


def worker():
    reading = Reading(json.loads(sys.stdin.readline()))
    reading.start()
    print(json.dumps({"ready": True}), flush=True)
    sys.stdin.readline()  # "stop", or the end of the parent
    print(json.dumps(reading.finish()), flush=True)
    return 0


def recorded(observer):
    """(chain, {hash: first adoption}, {hash: block bytes}) of an observer."""
    with observer.lock:
        return (list(observer.chain), {h: times[0] for h, times in observer.adopted.items()},
                dict(observer.wire))


class Truth:
    """The producer's chain as its observer recorded it, when it and the relay adopted each
    block, and what the stock CLI reads from the downstream node."""

    def __init__(self, producer, relayed, start, leaders, facts):
        self.chain, made, wire = producer
        self.start, self.leaders, self.facts = start, leaders, facts
        self.index = {b["hash"]: i for i, b in enumerate(self.chain)}
        self.numbers = {b["block"]: i for i, b in enumerate(self.chain)}
        # The header body: [number, slot, previous, issuer, VRF key, VRF result, size, ...].
        self.sizes = [peers.decode(peers.block_parts(wire[b["hash"]])[1][0])[0][0][6]
                      for b in self.chain]
        self.made = [made[b["hash"]] for b in self.chain]
        self.relayed = [relayed.get(b["hash"]) for b in self.chain]
        # Sorted for bisect: when the relay had which block, and when any node had it.
        held = [(t, i) for i, t in enumerate(self.relayed) if t is not None]
        self.held_at, self.held = [t for t, _ in held], [i for _, i in held]
        self.known_at = list(itertools.accumulate(
            (min(p, r) if r else p for p, r in zip(self.made, self.relayed)), max))
        self.last, self.position = {}, {}  # (client, kind): latest tip; client: follower state

    def bounds(self, sent, received):
        """The oldest and the newest block that an answer may give as the tip."""
        at = bisect.bisect_right(self.held_at, sent - STALE) - 1
        newest = bisect.bisect_right(self.known_at, received + 1.0) - 1  # observers lag too
        return self.held[at] if at >= 0 else 0, newest

    def tip(self, key, i, sent, received):
        """What is wrong with block i as the tip that (client, kind) `key` got, or None."""
        oldest, newest = self.bounds(sent, received)
        if i is None:
            return "names a block that the producer did not forge"
        if i > newest:
            return f"names block {i} before any node had it"
        if i < oldest:
            return f"is stale: block {i}, the relay had block {oldest} {STALE} s before"
        if i < self.last.get(key, 0):
            return f"goes back from block {self.last[key]} to block {i}"
        self.last[key] = i
        return None

    def point(self, point):
        i = self.index.get(point["id"])
        return i if i is not None and self.chain[i]["slot"] == point["slot"] else None

    def previous(self, i):
        return self.chain[i - 1]["hash"] if i else None

    def ogmios(self, client, kind, value, sent, received):
        """(what is wrong or None, the tip or followed block that the answer shows)."""
        if kind in ("tip", "ledgerTip", "poll", "height"):
            i = self.numbers.get(value) if kind == "height" else self.point(value)
            return self.tip((client, kind), i, sent, received), i
        if kind == "epoch":
            oldest, newest = self.bounds(sent, received)
            epochs = {b["slot"] // EPOCH for b in self.chain[oldest:newest + 1]}
            return None if value in epochs else f"is not the epoch of the tip ({epochs})", None
        if kind == "startTime":
            same = datetime.fromisoformat(value).timestamp() == self.start
            return None if same else "is not the system start", None
        if kind == "intersect":
            i = self.point(value)
            self.position[client] = [i, value, True]
            return None if i is not None else "is not a block of the producer's", None
        if kind == "next":
            return self.following(client, value, sent, received)
        return None if value == self.facts[kind] else "differs from the stock CLI", None

    def following(self, client, value, sent, received):
        at, intersection, first = self.position[client]
        self.position[client][2] = False
        if value[0] == "backward":
            fine = first and value[1] == intersection
            return None if fine else "rolls back although the chain did not", None
        i = at + 1
        if i >= len(self.chain):
            return "rolls forward past the producer's chain", None
        block = self.chain[i]
        if value[1:7] != [block["hash"], block["slot"], block["block"], self.previous(i),
                          block["txs"], block["issuer"]]:
            return f"is not the producer's block {i}", None
        self.position[client][0] = i
        tip = self.point(value[7])
        if tip is not None and tip < i:
            return "gives a tip before its block", i
        return self.tip((client, "next"), tip, sent, received), i

    def describes(self, body, i, tip):
        """What is wrong with `body` as block i of a chain whose tip is block `tip`."""
        block = self.chain[i]
        expected = {
            "hash": block["hash"], "height": block["block"], "slot": block["slot"],
            "epoch": block["slot"] // EPOCH, "epoch_slot": block["slot"] % EPOCH,
            "time": self.start + block["slot"], "size": self.sizes[i],
            "slot_leader": self.leaders.get(block["issuer"]), "tx_count": len(block["txs"]),
            "next_block": self.chain[i + 1]["hash"] if tip > i else None,
            "confirmations": self.chain[tip]["block"] - block["block"]}
        if i:
            expected["previous_block"] = self.previous(i)
        differ = {key: [body.get(key), want] for key, want in expected.items()
                  if body.get(key) != want}
        return f"differs (answer, chain): {differ}" if differ else None

    def blockfrost(self, client, kind, value, sent, received):
        oldest, newest = self.bounds(sent, received)
        if kind in ("latest", "poll"):
            i = self.index.get(value["hash"])
            return self.tip((client, kind), i, sent, received) or self.describes(value, i, i), i
        if kind in ("block", "next", "slowNext"):
            requested, body = value
            i = self.index[requested]
            if kind == "slowNext":
                oldest = 0  # its replies wait in buffers while the chain goes on
            if kind == "block":
                tip = i + body["confirmations"]  # block numbers are consecutive
            elif body:
                tip = i + 1 + body[0]["confirmations"]
            else:
                tip = i
            if not max(i, oldest) <= tip <= newest:
                return f"answers for a tip at block {tip}, not {oldest} to {newest}", None
            if kind == "block":
                return self.describes(body, i, tip), None
            count = 100 if kind == "slowNext" else 5
            if len(body) != min(count, tip - i):
                return f"gives {len(body)} blocks after block {i} with the tip at {tip}", None
            for n, entry in enumerate(body, i + 1):
                if wrong := self.describes(entry, n, tip):
                    return wrong, None
            return None, None
        if kind == "epoch":
            number = value["epoch"]
            for tip in range(oldest, newest + 1):
                if self.chain[tip]["slot"] // EPOCH != number:
                    continue
                blocks = [b for b in self.chain[:tip + 1] if b["slot"] // EPOCH == number]
                expected = {
                    "start_time": self.start + number * EPOCH,
                    "end_time": self.start + (number + 1) * EPOCH,
                    "first_block_time": self.start + blocks[0]["slot"],
                    "last_block_time": self.start + blocks[-1]["slot"],
                    "block_count": len(blocks), "tx_count": sum(len(b["txs"]) for b in blocks)}
                if all(value.get(key) == want for key, want in expected.items()):
                    return None, None
            return "is not the epoch of a tip of this time", None
        if kind == "txs":
            return None if value == [] else "lists a transaction", None
        if kind == "genesis":
            differ = {key: value.get(key) for key, want in self.facts["genesis"].items()
                      if value.get(key) != want}
            return f"differs from the genesis file: {differ}" if differ else None, None
        return None if value == self.facts[kind] else "differs from the stock CLI", None


def judge(truth, api, records):
    """Totals of the answers to the reading clients and of the slow reader, the first wrong
    answers, and (received, block) of the answers that show a tip or a followed block."""
    check = truth.ogmios if api == "ogmios" else truth.blockfrost
    truth.last.clear()  # each window has clients of its own
    truth.position.clear()
    totals = dict.fromkeys(("sent", "accepted", "unavailable", "wrong", "failed",
                            "slow_accepted"), 0)
    kinds, wrong, shown = {}, [], {"tip": [], "follow": []}
    for client, kind, sent, received, outcome, value in records:
        if outcome == "ok":
            try:
                problem, block = check(client, kind, value, sent, received)
            except (KeyError, TypeError, IndexError, AttributeError, ValueError) as error:
                problem, block = f"is malformed: {error!r}", None
            if problem:
                outcome, value = "wrong", [problem, value]
            elif block is not None:
                shown["follow" if kind == "next" else "tip"].append((received, block))
        if outcome in ("wrong", "failed"):
            totals[outcome] += 1
            if len(wrong) < 5:
                wrong.append({"api": api, "client": client, "kind": kind, "outcome": outcome,
                              "answer": json.dumps(value, default=str)[:600]})
        if client == "slow":
            totals["slow_accepted"] += outcome == "ok"
            continue
        totals["sent"] += 1
        if outcome == "ok":
            totals["accepted"] += 1
            kinds[kind] = kinds.get(kind, 0) + 1
        elif outcome == "unavailable":
            totals["unavailable"] += 1
    return {**totals, "accepted_by_kind": kinds}, wrong, shown


def index_lags(truth, shown, begin, end):
    """(ms, slot) from the relay's adoption of each block of the window to the first answer
    that shows it or a later one, and the number of blocks that none showed."""
    shown = sorted(shown)
    samples, missed, newest, at = [], 0, -1, 0
    for i, adopted in enumerate(truth.relayed):
        if adopted is None or not begin <= adopted < end - 2:  # an answer must still come
            continue
        while newest < i and at < len(shown):
            newest, at = max(newest, shown[at][1]), at + 1
        if newest < i:
            missed += 1
        else:
            samples.append((1000 * (shown[at - 1][0] - adopted), truth.chain[i]["slot"]))
    return samples, missed


class ApiLoad(cluster.Cluster):
    """The producer, the relay under test and a stock node behind it."""

    def __init__(self, args, network, run, stock, release, apex, executable):
        super().__init__(network, run, stock, release, apex)
        # executable: the pinned program of a control, Ogmios beside the stock relay or Dingo.
        self.options, self.executable, self.ogmios = args, executable, None
        self.apis = ("ogmios",) if args.relay == "stock" else ("ogmios", "blockfrost")
        self.windows, self.worker, self.checks = [], None, {}

    def require(self, name, ok, detail=None):
        self.checks[name] = bool(ok)
        cluster.log(f"{'pass' if ok else 'FAIL'}: {name}"
                    + (f": {json.dumps(detail, default=str)[:600]}" if detail and not ok else ""))
        if not ok:
            raise forkproof.Stopped(name)

    # The network

    def prepare_marrow(self):
        super().prepare_marrow()
        if (lib := self.run / "marrow/lib").is_dir():
            self.marrow_env["LD_LIBRARY_PATH"] = f"{lib}:{self.marrow_env['LD_LIBRARY_PATH']}"

    def run_argv(self, binary, name, port, config, topology):
        if binary != self.marrow_bin:
            return super().run_argv(binary, name, port, config, topology)
        if self.options.mode == "serve":
            argv = [binary, "serve", "--cardano-config", config, "--topology", topology,
                    "--data-dir", self.run / name / "db", "--socket-path", self.socket(name),
                    "--bind-addr", "127.0.0.1", "--port", str(port), "--storage-mode", "api",
                    "--peer-sharing=false"]
        else:
            argv = super().run_argv(binary, name, port, config, topology)
        return [*argv, "--ogmios-port", str(PORTS["ogmios"]),
                "--blockfrost-port", str(PORTS["blockfrost"])]

    def dingo_argv(self, config, topology):
        """`dingo serve` with its own Ogmios and Blockfrost, configured as the paired API lab
        configures it. The private chain has no network name, only its magic."""
        folder = self.run / "relay"
        settings = folder / "dingo.yaml"
        settings.write_text(paired.DINGO_API % {**PORTS, "metrics": 0})
        return [str(part) for part in (
            self.executable, "serve", "--config", settings, "--network", "",
            "--network-magic", MAGIC, "--cardano-config", config, "--topology", topology,
            "--data-dir", folder / "db", "--socket-path", self.socket("relay"),
            "--bind-addr", "127.0.0.1", "--port", RELAY, "--peer-sharing=false",
            "--storage-mode", "api")]

    def plan(self):
        keys = self.run / "testnet/pools-keys/pool1"
        self.stock_node("producer1", PRODUCER, [RELAY], [
            "--shelley-kes-key", keys / "kes.skey", "--shelley-vrf-key", keys / "vrf.skey",
            "--shelley-operational-certificate", keys / "opcert.cert"])
        config, topology = self.write_node("relay", [PRODUCER])
        env = {"PATH": os.defpath, "HOME": str(self.run / "relay")}
        if self.options.relay == "marrow":
            argv = self.run_argv(self.marrow_bin, "relay", RELAY, config, topology)
            env = self.marrow_env
        elif self.options.relay == "dingo":
            argv = self.dingo_argv(config, topology)
        else:
            argv = self.run_argv(self.node_bin, "relay", RELAY, config, topology)
        self.nodes["relay"] = cluster.Node("relay", self.run / "relay", argv, env)
        self.stock_node("downstream", DOWNSTREAM, [RELAY])

    def stock_facts(self):
        """What the answers are compared with beside the chain: the stock CLI's answers from
        the downstream node, the pool IDs and the genesis file."""
        net = ["--testnet-magic", MAGIC]
        query = [*net, "--socket-path", self.socket("downstream")]
        address = self.cli("conway", "address", "build", "--payment-verification-key-file",
                           self.run / "testnet/utxo-keys/utxo1/utxo.vkey", *net).strip()
        utxo = json.loads(self.cli("conway", "query", "utxo", "--address", address,
                                   "--output-json", *query))
        self.require("the genesis address holds funds", utxo)
        params = json.loads(self.cli("conway", "query", "protocol-parameters", *query))
        pool, = self.pools  # one producer
        bech32 = self.cli("conway", "stake-pool", "id", "--cold-verification-key-file",
                          self.run / "testnet/pools-keys/pool1/cold.vkey",
                          "--output-bech32").strip()
        self.require("the stock CLI gives the pool ID in bech32", bech32.startswith("pool1"),
                     bech32)
        shelley = json.loads(self.genesis["shelley"][0].read_bytes())
        self.address, self.leaders = address, {pool: bech32}
        self.facts = {
            "utxo": sorted([ref, out["address"], {"ada": {"lovelace": out["value"]["lovelace"]}}]
                           for ref, out in utxo.items()),
            "utxos": sorted([ref, out["address"], [{"unit": "lovelace",
                                                    "quantity": str(out["value"]["lovelace"])}]]
                            for ref, out in utxo.items()),
            "parameters": [params["txFeePerByte"], params["txFeeFixed"],
                           params["maxBlockBodySize"], params["stakeAddressDeposit"]],
            "genesis": {
                "active_slots_coefficient": shelley["activeSlotsCoeff"],
                "update_quorum": shelley["updateQuorum"],
                "max_lovelace_supply": str(shelley["maxLovelaceSupply"]),
                "network_magic": shelley["networkMagic"],
                "epoch_length": shelley["epochLength"], "system_start": self.start,
                "slots_per_kes_period": shelley["slotsPerKESPeriod"],
                "slot_length": shelley["slotLength"],
                "max_kes_evolutions": shelley["maxKESEvolutions"],
                "security_param": shelley["securityParam"]}}

    def follows(self, name, block):
        return block in self.hashes(name)

    def warm_up(self):
        def ready():
            chain = self.hashes("producer1")
            return (len(chain) >= 10 and self.follows("relay", chain[-2])
                    and self.follows("downstream", chain[-2]))
        self.require("the relay and the downstream node follow the producer",
                     self.wait(ready, 120),
                     {name: len(self.hashes(name)) for name in self.nodes})

    def apis_ready(self):
        def shows_tip(ask, key):
            try:
                status, data = ask()
                return status == 200 and key(json.loads(data)) in self.hashes("producer1")[-3:]
            except (*FAILURES, KeyError, TypeError):
                return False

        def request(api, method, path, body=None):
            connection = http.client.HTTPConnection("127.0.0.1", PORTS[api], timeout=TIMEOUT)
            try:
                return exchange(connection, method, path, body)
            finally:
                connection.close()

        ready = {"ogmios": lambda: shows_tip(
            lambda: request("ogmios", "POST", "/", workload.rpc("queryNetwork/tip", 0)),
            lambda reply: reply["result"]["id"]),
            "blockfrost": lambda: shows_tip(
                lambda: request("blockfrost", "GET", "/api/v0/blocks/latest"),
                lambda reply: reply["hash"])}
        for api in self.apis:
            self.require(f"{api} answers with the tip", self.wait(ready[api], 90))

    # The windows

    def start_reading(self, api):
        chain = self.observers["producer1"].snapshot()
        spec = {"api": api, "clients": self.options.clients,
                "reconnecting": self.options.reconnecting, "rate": self.options.rate,
                "address": self.address, "first": chain[0]["hash"], "recent": chain[-2]["hash"],
                "points": [clients_flow.point(b) for b in chain[-2:-8:-1]]}
        self.worker = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "--worker"], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, text=True)
        self.worker.stdin.write(json.dumps(spec) + "\n")
        self.worker.stdin.flush()
        if not self.worker.stdout.readline():
            raise cluster.Failure("the load process did not start")

    def stop_reading(self):
        out, _ = self.worker.communicate("stop\n", timeout=120)
        status, self.worker = self.worker.returncode, None
        if status:
            raise cluster.Failure(f"the load process stopped with status {status}")
        return json.loads(out.splitlines()[-1])

    def window(self, round_, condition):
        if condition != "baseline":
            self.start_reading(condition)
        relay = self.nodes["relay"].process.pid
        pids = [relay] if self.ogmios is None else [relay, self.ogmios.process.pid]
        before, begin, rss = workload.process_times(pids), time.monotonic(), []
        while time.monotonic() < begin + self.options.window:
            self.check_alive()
            rss.append(cluster.rss_mb(relay))
            time.sleep(0.5)
        end, after = time.monotonic(), workload.process_times(pids)
        load = None if condition == "baseline" else self.stop_reading()
        cpu = [workload.cpu_seconds({pid: before[pid]}, after) for pid in pids]
        self.windows.append({
            "round": round_, "condition": condition, "begin": begin, "end": end, "load": load,
            "relay_cpu_s": cpu[0], "relay_rss_mb": max(rss),
            **({"ogmios_cpu_s": cpu[1]} if self.ogmios else {})})
        cluster.log(f"round {round_ + 1}: {condition} done")
        self.pause(SETTLE)

    def execute(self):
        # create-testnet-data writes them; node 11 rejects the Apex Conway file.
        for era in ("alonzo", "conway"):
            self.apex[era] = self.run / f"testnet/{era}-genesis.json"
        self.make_genesis()
        marrow = self.options.relay == "marrow"
        if marrow:
            self.prepare_marrow()
        self.plan()
        if marrow:
            self.write_manifest()
            checked = self.check_config()
            self.require("marrow check-config accepts the generated chain", checked["pass"],
                         checked)
        self.nodes["relay"].start()
        self.listening("relay", RELAY)
        for name in ("producer1", "downstream"):
            self.nodes[name].start()
        for name in self.nodes:
            self.observers[name] = clients_flow.Observer23(name, str(self.socket(name)), MAGIC)
            self.observers[name].start()
        self.warm_up()
        self.stock_facts()
        if self.options.relay == "stock":
            self.ogmios = ogmios.Server(self.executable, self.socket("relay"),
                                        self.config / "relay.json", PORTS["ogmios"],
                                        self.run / "ogmios.log")
        self.apis_ready()
        # In this private network only: small send buffers for new connections, so that the
        # server, not the kernel, holds what the slow reader has not taken.
        Path("/proc/sys/net/ipv4/tcp_wmem").write_text("4096 16384 65536")
        conditions = ["baseline", *self.apis]
        for round_ in range(self.options.rounds):
            turn = round_ % len(conditions)
            for condition in conditions[turn:] + conditions[:turn]:
                self.window(round_, condition)
        self.pause(GRACE)

    def close(self):
        if self.worker and self.worker.poll() is None:
            self.worker.kill()
            self.worker.wait()
        if self.ogmios:
            self.ogmios.stop()
        super().close()

    def keep(self, target, report):
        super().keep(target, report)
        if self.ogmios:
            (target / "ogmios.log").write_bytes(self.ogmios.log.read_bytes())
        if (settings := self.run / "relay/dingo.yaml").is_file():
            shutil.copyfile(settings, target / settings.name)

    # The report

    def report(self):
        producer = recorded(self.observers["producer1"])
        relay = recorded(self.observers["relay"])
        downstream = recorded(self.observers["downstream"])
        truth = Truth(producer, relay[1], self.start, self.leaders, self.facts)
        late_ms, options = self.options.late_ms, self.options
        offered = ((options.clients + options.reconnecting) * options.rate + 1 / POLL
                   ) * options.window
        def empty():
            return {"blocks": 0, "missing": 0, "late": 0, "samples": {hop: [] for hop in HOPS},
                    "lags": {}, "never_shown": {}, "answers": {}, "slow": [], "client_cpu_s": 0.0,
                    "relay_cpu_s": 0.0, "seconds": 0.0, "relay_rss_mb": 0}
        totals, windows, wrong, arrivals = {}, [], [], []
        zero = self.windows[0]["begin"]
        for window in self.windows:
            condition, begin, end = window["condition"], window["begin"], window["end"]
            total = totals[condition] = totals.get(condition) or empty()
            samples, blocks, missing, late = {hop: [] for hop in HOPS}, 0, 0, 0
            for i, block in enumerate(truth.chain):
                made = truth.made[i]
                if not begin <= made < end:
                    continue
                blocks += 1
                relayed, got = truth.relayed[i], downstream[1].get(block["hash"])
                arrivals.append([window["round"] + 1, condition, block["slot"],
                                 round(made - zero, 4),
                                 None if relayed is None else round(1000 * (relayed - made), 1),
                                 None if got is None else round(1000 * (got - made), 1)])
                if relayed is None or got is None:
                    missing += 1
                    continue
                late += 1000 * (got - made) > late_ms
                for hop, ms in zip(HOPS, (relayed - made, got - relayed, got - made)):
                    samples[hop].append((1000 * ms, block["slot"]))
            summary = {"round": window["round"] + 1, "condition": condition, "blocks": blocks,
                       "missing": missing, "late": late,
                       "producer_to_downstream_ms": cluster.spread(
                           samples["producer_to_downstream"]),
                       **{key: window[key] for key in
                          ("relay_cpu_s", "relay_rss_mb", "ogmios_cpu_s") if key in window}}
            for key, value in (("blocks", blocks), ("missing", missing), ("late", late),
                               ("seconds", end - begin), ("relay_cpu_s", window["relay_cpu_s"] or 0)):
                total[key] += value
            total["relay_rss_mb"] = max(total["relay_rss_mb"], window["relay_rss_mb"])
            for hop in HOPS:
                total["samples"][hop] += samples[hop]
            if load := window["load"]:
                answers, bad, shown = judge(truth, condition, load["records"])
                wrong += bad[:max(0, 20 - len(wrong))]
                for key, value in answers.items():
                    if key == "accepted_by_kind":
                        kinds = total["answers"].setdefault(key, {})
                        for kind, n in value.items():
                            kinds[kind] = kinds.get(kind, 0) + n
                    else:
                        total["answers"][key] = total["answers"].get(key, 0) + value
                for source, observed in shown.items():
                    if source == "follow" and condition != "ogmios":
                        continue
                    lag, never = index_lags(truth, observed, begin, end)
                    total["lags"].setdefault(source, []).extend(lag)
                    total["never_shown"][source] = total["never_shown"].get(source, 0) + never
                total["slow"].append(load["slow"])
                total["client_cpu_s"] += load["cpu_s"]
                summary.update(answers=answers, slow_reader=load["slow"],
                               client_cpu_s=load["cpu_s"])
            windows.append(summary)
        return self.verdict(truth, producer, relay, downstream, totals, windows, wrong,
                            arrivals, offered)

    def verdict(self, truth, producer, relay, downstream, totals, windows, wrong, arrivals,
                offered):
        late_ms = self.options.late_ms
        reasons, conditions = [], {}
        for condition, total in totals.items():
            count = sum(w["condition"] == condition for w in self.windows)
            found = {key: total[key] for key in ("blocks", "missing", "late")}
            found.update({f"{hop}_ms": cluster.spread(total["samples"][hop]) for hop in HOPS})
            found.update(relay_cpu_share=round(total["relay_cpu_s"] / total["seconds"], 3),
                         relay_rss_mb_peak=total["relay_rss_mb"])
            if condition != "baseline":
                slow = total["slow"]
                found.update(
                    offered=round(offered * count), **total["answers"],
                    index_lag_ms={k: cluster.spread(v) for k, v in total["lags"].items()},
                    blocks_never_shown=total["never_shown"], slow_reader=slow,
                    client_cpu_s=round(total["client_cpu_s"], 2))
                answers = total["answers"]
                if answers.get("accepted", 0) < MIN_ANSWERED * offered * count:
                    reasons.append(f"{condition}: only {answers.get('accepted', 0)} accepted "
                                   f"answers to {round(offered * count)} offered requests")
                if not all(window["behind"] for window in slow):
                    reasons.append(f"{condition}: the slow reader never fell behind")
                if not all(total["lags"].values()) or not total["lags"]:
                    reasons.append(f"{condition}: no block whose index lag could be seen")
            if total["blocks"] < MIN_BLOCKS:
                reasons.append(f"{condition}: {total['blocks']} blocks, fewer than {MIN_BLOCKS}")
            conditions[condition] = found
        baseline = conditions["baseline"]
        if baseline["late"]:
            reasons.append(f"baseline: {baseline['late']} blocks later than {late_ms} ms "
                           "without a reader: the host is too busy to attribute delays")
        comparison = {}
        for api in self.apis:
            comparison[api] = {
                hop: {key: conditions[api][f"{hop}_ms"][key] - baseline[f"{hop}_ms"][key]
                      for key in ("p50", "p95", "max")}
                for hop in HOPS
                if conditions[api][f"{hop}_ms"] and baseline[f"{hop}_ms"]}
        rollbacks = {name: observer.rollbacks for name, observer in self.observers.items()
                     if observer.rollbacks}
        self.checks["no node rolled back"] = not rollbacks
        self.checks["every relay and downstream block is byte for byte the producer's"] = all(
            data == producer[2].get(h) for observed in (relay, downstream)
            for h, data in observed[2].items())
        self.checks["every block of the windows reached the relay and the downstream node"] = (
            not any(c["missing"] for c in conditions.values()))
        for api in self.apis:
            self.checks[f"{api}: every answer agrees with the chain"] = not conditions[api].get(
                "wrong")
            self.checks[f"{api}: every request of a reading client got an answer"] = (
                not conditions[api].get("failed"))
            if not baseline["late"]:
                self.checks[f"{api}: no block needed over {late_ms} ms under load"] = (
                    not conditions[api]["late"])
        verdict = workload.decide(not all(self.checks.values()), reasons)
        return {"verdict": verdict, "reasons": reasons, "checks": self.checks,
                "chain": {"blocks": len(truth.chain), "rollbacks": rollbacks},
                "conditions": conditions, "load_minus_baseline_ms": comparison,
                "windows": windows, "wrong": wrong,
                "arrivals": {"columns": ["round", "condition", "slot", "producer_s",
                                         "relay_ms", "downstream_ms"], "blocks": arrivals}}


def control_binary(relay):
    """The pinned program of a control run, None for Marrow: Ogmios beside the stock relay, or
    Dingo. Inside the namespaces there is no network: main() has fetched it."""
    if relay == "stock":
        return ogmios.binary(clients_flow.cache(), OGMIOS_VERSION, False)
    if relay == "dingo":
        root = clients_flow.cache()
        with open(root / "reference/lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return reference.unpacked(root, "dingo-0.103.3", reference.DINGO_URL,
                                      reference.DINGO_SHA256, ["dingo"]) / "dingo"
    return None


def inside(args, run):
    """Runs in the private namespaces: loopback only, disposable keys on a tmpfs."""
    isolation = forkproof.isolation()
    if isolation["routes"]:
        cluster.log(f"not a private network namespace: {isolation}")
        return 125
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=2g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL: the nodes get no capabilities
    os.umask(0o077)
    network = argparse.Namespace(
        producers=1, relay=args.relay, marrow=args.marrow, scenario="api-load", k=K, f=F,
        epoch=EPOCH, conway_epoch=0, magic=MAGIC, delay=0, keep=args.keep, tx=False)
    executable = control_binary(args.relay)
    lab = ApiLoad(args, network, run, *cluster.pinned_inputs(), executable)
    header = {
        "relay": args.relay, "mode": args.mode, "node": f"cardano-node {cluster.NODE_RELEASE}",
        "node_release_sha256": lab.release["linux_x86_64"]["sha256"],
        "ogmios": OGMIOS_VERSION if args.relay == "stock" else "built in",
        "rounds": args.rounds, "window_s": args.window, "persistent_clients": args.clients,
        "reconnecting_clients": args.reconnecting, "rate_per_client": args.rate,
        "poll_s": POLL, "slow_reader_bytes_per_s": SLOW_PACE, "late_ms": args.late_ms,
        "stale_s": STALE, "k": K, "f": F, "epoch_slots": EPOCH, "magic": MAGIC,
        "cpus": sorted(os.sched_getaffinity(0)), "isolation": isolation,
        "loadavg_start": os.getloadavg()}
    report, status = {}, 125
    try:
        if args.relay == "marrow":
            header["marrow_sha256"] = reference.sha256(args.binary)
        elif args.relay == "dingo":
            version = subprocess.run([executable, "version"], capture_output=True, text=True,
                                     timeout=30, check=True)
            header.update(dingo_version=version.stdout.strip(),
                          dingo_release_sha256=reference.DINGO_SHA256)
        lab.execute()
        report = {**lab.report(), "loadavg_end": os.getloadavg()}
        status = workload.EXIT[report["verdict"]]
    except forkproof.Stopped:
        status, report = 1, {"verdict": "fail", "checks": lab.checks}
        lab.log_tails()
    except cluster.NodeExit as error:
        cluster.log(str(error))
        lab.log_tails()
        report["error"] = str(error)
        if error.name == "relay":
            status, report["verdict"] = 1, "fail"
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except Exception as error:  # a harness failure still reports what it saw
        cluster.log(f"failed: {traceback.format_exc()}")
        lab.log_tails()
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        lab.close()
    report = {"harness": header, **report, "pass": status == 0, "not_covered": [
        "forks, rollbacks and transactions: the forced-fork and payment harnesses",
        "speed against Dingo at a fixed point: tools/apilab/workload.py",
        "large or deep reads, mempool methods, an epoch boundary",
        *(["Blockfrost and the built-in Ogmios: this is the stock control run"]
          if args.relay == "stock" else [])]}
    if args.keep and lab.config.is_dir():
        lab.keep(args.keep.resolve(), report)
    print(json.dumps(report, indent=1, default=str), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--relay", choices=("marrow", "stock", "dingo"), default="marrow")
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--mode", choices=("run", "serve"), default="run",
                        help="marrow run (default) or marrow serve --storage-mode api")
    parser.add_argument("--short", action="store_true", help="2 rounds of 30 s windows")
    parser.add_argument("--rounds", type=int, help="1 to 10 (default 3, --short 2)")
    parser.add_argument("--window", type=float, help="10 to 600 s (default 60, --short 30)")
    parser.add_argument("--clients", type=int, default=4,
                        help="clients of each load that keep their connection (1 to 16), with "
                        "half as many that reconnect")
    parser.add_argument("--rate", type=float, default=10,
                        help="requests a second of each client (0.1 to 50)")
    parser.add_argument("--late-ms", type=float, default=1000,
                        help="producer to downstream delay that counts as late")
    parser.add_argument("--keep", type=Path,
                        help="copy configurations, manifest, logs and report to DIR (never keys)")
    args = parser.parse_args(argv)
    args.rounds = args.rounds if args.rounds is not None else (2 if args.short else 3)
    args.window = args.window if args.window is not None else (30 if args.short else 60)
    for name, value, least, most in (("--rounds", args.rounds, 1, 10),
                                     ("--window", args.window, 10, 600),
                                     ("--clients", args.clients, 1, 16),
                                     ("--rate", args.rate, 0.1, 50),
                                     ("--late-ms", args.late_ms, 1, 60_000)):
        if not least <= value <= most:
            parser.error(f"{name} must be {least} to {most}")
    args.reconnecting = max(1, args.clients // 2)
    if args.relay == "stock":
        if args.marrow or args.mode != "run":
            parser.error("--relay stock takes no --marrow and only --mode run")
        return args
    if args.relay == "dingo":
        if args.marrow or args.mode != "run":
            parser.error("--relay dingo takes no --marrow and no --mode: it runs dingo serve")
        args.mode = "serve"
        return args
    if not args.marrow:
        parser.error("--relay marrow needs --marrow")
    args.marrow = args.marrow.resolve()
    args.binary = args.marrow / "bin/marrow" if args.marrow.is_dir() else args.marrow
    if not (args.binary.is_file() and os.access(args.binary, os.X_OK)):
        parser.error(f"no marrow executable at {args.binary}")
    return args


def main(argv):
    if argv == ["--worker"]:
        return worker()
    args = parse_args(argv)
    cluster.NODE_RELEASE = genesis11.NODE_RELEASE
    if cluster.MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    # Fetch and check the pinned releases while there is a network; node 11 with db-analyser,
    # so that other harnesses find its complete cache.
    genesis11.pinned_inputs()
    cluster.pinned_inputs()
    control_binary(args.relay)
    mount = tempfile.mkdtemp(prefix="marrow-apiload.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            cluster.log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, cluster.MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
    except (ogmios.ClientError, reference.Failure, OSError) as error:
        cluster.log(f"failed: {error}")
        sys.exit(125)
