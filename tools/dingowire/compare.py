"""The wire probes of the three sockets, their normalized answers and their classes.

Every node-to-client version that any node accepts gets the queries of its release (matrix.py),
acquisitions, the transaction monitor, invalid submissions, restarts after MsgDone and
ChainSync. Replies are compared byte for byte; a refusal, a closed connection or a partial reply
never counts as a match. The stored results hold digests and CBOR shapes or values with long
byte strings cut, and the first difference of replies that differ.

Classes of one probe at one version (S stock, D Dingo, M Marrow):
    same, all-refuse         S, D and M reply alike (all-refuse: with no answer)
    dingo-differs            S = M, D differs       marrow-differs   S = D, M differs
    marrow-follows-dingo     D = M, S differs       all-differ
    without-marrow-*         Marrow refuses the version; *: same or differ (S against D)
    no-stock-*               the stock release refuses the version; D against M
    dingo-only-version       only Dingo accepts the version
"""
import hashlib
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

import wire

matrix = wire.load("clients_matrix", wire.ROOT / "tools/clients/matrix.py")
reference = matrix.reference
utxo = matrix.utxo
n2c = wire.n2c

NODES = ("stock", "dingo", "marrow")
PAIRS = (("stock", "dingo"), ("stock", "marrow"), ("dingo", "marrow"))
TIMEOUT = 5  # seconds for one reply on the tiny frozen chain
IDLE = 2  # seconds of silence that end a result already begun
AWAIT = 2  # seconds that a second mempool acquisition may wait on an unchanged mempool
POOL = ThreadPoolExecutor(3)


def each(nodes, ask):
    """{node: ask(node)}, the nodes asked at once."""
    return dict(zip(nodes, POOL.map(ask, nodes)))


# The releases that write each local version. No pinned release has 21, 22 or 24; Dingo does,
# so they get the queries of node 11.2.4 with the Shelley versions after 20.
matrix.RELEASES["after-20"] = matrix.Release({21: (13, 7), 22: (14, 8), 24: (15, 8)},
                                             matrix.RELEASES["11.2.4"].tags,
                                             {1: 21, 2: 21, 3: 21, 4: 21}, True)


def release_of(version):
    if version <= 15:
        return "10.1.4"
    return "10.5.3" if version <= 20 else "11.2.4" if version == 23 else "after-20"


class Answer(NamedTuple):
    status: str  # ok, closed, timeout, error or waits
    parts: tuple = ()  # the replies, whole
    complete: bool = True

    def key(self):
        return self.status, self.parts, self.complete


def verdict(first, a, second, b):
    """The verdict of two answers; only identical answered replies match."""
    if a.status == b.status == "ok":
        return "match" if a.key() == b.key() else "differ"
    if a.status == "ok":
        return f"only-{first}-answers"
    if b.status == "ok":
        return f"only-{second}-answers"
    return "both-refuse" if a.key() == b.key() else "refuse-differently"


def classify(answers):
    """The class of one probe; `answers` has the nodes that accept the version."""
    keys = {name: answer.key() for name, answer in answers.items()}
    stock, dingo, marrow = (keys.get(name) for name in NODES)
    if stock and dingo and marrow:
        if stock == dingo == marrow:
            return "same" if answers["stock"].status == "ok" else "all-refuse"
        if stock == marrow:
            return "dingo-differs"
        if stock == dingo:
            return "marrow-differs"
        return "marrow-follows-dingo" if dingo == marrow else "all-differ"
    if stock and dingo:
        return "without-marrow-" + ("same" if stock == dingo else "differ")
    if dingo and marrow:
        return "no-stock-" + ("same" if dingo == marrow else "differ")
    return "dingo-only-version" if dingo else "partial"


def shape(data, limit=200):
    """A compact type skeleton of CBOR: u/i integers, b/s strings with their length, arrays
    and maps (`_` indefinite), #tag, T/F/N, runs as x*n."""
    cursor = utxo.Cbor(data)

    def item(depth):
        major, value = cursor.head()
        if major < 2:
            return "ui"[major]
        if major in (2, 3):
            if value is None:
                chunks = []
                while not cursor.brk():
                    chunks.append(item(depth + 1))
                return f"{'bs'[major - 2]}_"
            cursor.take(value)
            return f"{'bs'[major - 2]}{value}"
        if major in (4, 5):
            children = []
            count = None if value is None else value
            while not cursor.brk() if count is None else len(children) < count:
                children.append(item(depth + 1) if major == 4 else
                                f"{item(depth + 1)}:{item(depth + 1)}")
            runs = []
            for child in children:
                if runs and runs[-1][0] == child:
                    runs[-1][1] += 1
                else:
                    runs.append([child, 1])
            text = ",".join(child if n == 1 else f"{child}*{n}" for child, n in runs)
            if depth >= 6:
                text = ".."
            start, end = ("[", "]") if major == 4 else ("{", "}")
            return f"{start}{'_ ' if value is None else ''}{text}{end}"
        if major == 6:
            return f"#{value}({item(depth + 1)})"
        return {20: "F", 21: "T", 22: "N"}.get(value, "f")

    try:
        found = item(0)
        while cursor.at < len(cursor.data):
            found += " +" + item(0)
    except (utxo.Bad, IndexError):
        found = "partial"
    return found if len(found) <= limit else found[:limit] + "..."


def tree(data):
    """The items of `data` as ints, str, bool, None and tuples ("array"|"map"[_], items),
    ("bytes", b), ("tag", number, item) and ("cut",) where a partial reply ends."""
    cursor, broken = utxo.Cbor(data), False

    def item():
        nonlocal broken
        major, value = cursor.head()
        if major < 2:
            return value if major == 0 else -1 - value
        if major in (2, 3):
            if value is None:
                chunks = []
                while not cursor.brk():
                    chunks.append(item())
                return ("chunks", chunks)
            raw = bytes(cursor.take(value))
            return ("bytes", raw) if major == 2 else raw.decode(errors="replace")
        if major in (4, 5):
            children = []
            count = None if value is None else value * (major - 3)
            while not broken and (not cursor.brk() if count is None else len(children) < count):
                try:
                    children.append(item())
                except (utxo.Bad, IndexError):
                    broken = True
                    children.append(("cut",))
            return (("array", "map")[major - 4] + ("_" if value is None else ""), children)
        if major == 6:
            return ("tag", value, item())
        return {20: False, 21: True, 22: None}.get(value, ("simple", value))

    try:
        return item()
    except (utxo.Bad, IndexError):
        return ("cut",)


def render(node, limit=300):
    """A compact text of a tree; long byte strings keep their first 4 bytes."""
    def text(node):
        if isinstance(node, bool) or node is None:
            return {True: "true", False: "false", None: "null"}[node]
        if isinstance(node, str):
            return json.dumps(node)
        if not isinstance(node, tuple):
            return str(node)
        kind = node[0]
        if kind == "bytes":
            raw = node[1]
            return f"h'{raw.hex()}'" if len(raw) <= 8 else f"h'{raw[:4].hex()}..'({len(raw)})"
        if kind == "tag":
            return f"#{node[1]}({text(node[2])})"
        if kind.startswith("array"):
            return "[" + ("_ " if kind.endswith("_") else "") + ",".join(map(text, node[1])) + "]"
        if kind.startswith("map"):
            entries = [f"{text(k)}:{text(v)}" for k, v in zip(node[1][::2], node[1][1::2])]
            return "{" + ("_ " if kind.endswith("_") else "") + ",".join(entries) + "}"
        return "<partial>" if kind == "cut" else str(node[1:])

    found = text(node)
    return found if len(found) <= limit else found[:limit] + "..."


def first_difference(a, b, path="$"):
    """(path, a, b) of the first place where two trees differ, or None."""
    if a == b and type(a) is type(b):
        return None
    if isinstance(a, tuple) and isinstance(b, tuple) and a[0] == b[0]:
        kind = a[0]
        if kind.startswith(("array", "map")):
            for i, (x, y) in enumerate(zip(a[1], b[1])):
                step = f"[{i}]" if kind[0] == "a" else f"{{{i // 2}}}{('.key', '')[i % 2]}"
                if found := first_difference(x, y, path + step):
                    return found
            if len(a[1]) != len(b[1]):
                return path, f"{len(a[1])} items", f"{len(b[1])} items"
            return None
        if kind == "tag" and a[1] == b[1]:
            inner, other = a[2], b[2]
            if a[1] == 24 and inner[0] == other[0] == "bytes":  # embedded CBOR
                inner, other = tree(inner[1]), tree(other[1])
            return first_difference(inner, other, f"{path}#{a[1]}")
    return path, render(a, 120), render(b, 120)


def digest(parts):
    return hashlib.blake2b(b"".join(parts), digest_size=16).hexdigest()


def summary(answer, describe=None):
    found = {"status": answer.status}
    if answer.parts:
        found.update(bytes=sum(map(len, answer.parts)), blake2b=digest(answer.parts))
        if describe:
            found["decoded"] = describe(answer)
        elif sum(map(len, answer.parts)) <= 120:
            found["value"] = " ".join(render(tree(part), 200) for part in answer.parts)
        else:
            found["shape"] = " ".join(shape(part, 160) for part in answer.parts)
    if not answer.complete:
        found["partial"] = True
    return found


def difference(a, b, first, second):
    """Where two answered replies first differ: the reply, the path and both values."""
    for number, (left, right) in enumerate(zip(a.parts, b.parts)):
        if left == right:
            continue
        found = first_difference(tree(left), tree(right))
        if found is None:  # the same values, other bytes
            at = matrix.differ_at(left, right, min(len(left), len(right)))
            at = min(len(left), len(right)) if at is None else at
            return {"reply": number, "encoding_at_byte": at, first: left[at:at + 8].hex(),
                    second: right[at:at + 8].hex()}
        path, one, other = found
        return {"reply": number, "path": path, first: one, second: other}
    if len(a.parts) != len(b.parts):
        return {"replies": {first: len(a.parts), second: len(b.parts)}}
    return {"complete": {first: a.complete, second: b.complete}}


class Results:
    """One row per (group, probe, class, replies), with the versions that share it."""

    def __init__(self):
        self.rows = {}
        self.answered = {}  # {(group, name): {node: versions that answered}}

    def add(self, group, name, version, answers, describe=None):
        answers = {node: answer for node, answer in answers.items() if answer is not None}
        if not answers:
            return
        for node, answer in answers.items():
            if answer.status == "ok" and version is not None:
                self.answered.setdefault((group, name), {}).setdefault(node, []).append(version)
        row = {"group": group, "name": name, "class": classify(answers)}
        pairs = {f"{a}/{b}": verdict(a, answers[a], b, answers[b]) for a, b in PAIRS
                 if a in answers and b in answers}
        same = row["class"] in ("same", "all-refuse")
        if not same:
            row["pairs"] = pairs
        shown = {node: summary(answer, describe) for node, answer in answers.items()}
        if same:
            row["reply"] = next(iter(shown.values()))
        else:
            row.update(shown)
            where = {f"{a}/{b}": difference(answers[a], answers[b], a, b) for a, b in PAIRS
                     if pairs.get(f"{a}/{b}") == "differ"}
            if where:
                row["difference"] = where
        key = json.dumps(row, sort_keys=True)
        self.rows.setdefault(key, (row, []))[1].append(version)

    def list(self):
        return [dict(row, versions=matrix.ranges(versions)) if versions[0] is not None else row
                for row, versions in self.rows.values()]

    def working(self, accepted):
        """{node: {protocol: the versions on which its basic exchange is answered}}."""
        probes = {"chain-sync": ("chainsync", "origin"), "state-query": ("hfc", "GetCurrentEra"),
                  "tx-submission": ("submit", "unknown-input"), "tx-monitor": ("monitor", "sizes"),
                  "tx-monitor-measures": ("monitor", "measures")}
        table = {}
        for node in NODES:
            found = {"accepted": matrix.ranges(accepted[node])}
            for protocol, key in probes.items():
                found[protocol] = matrix.ranges(self.answered.get(key, {}).get(node, []))
            table[node] = found
        return table


# Handshake.

def decoded_handshake(answer):
    message = n2c.decode(answer.parts[0])
    if message[0] == 1:
        return {"accept": message[1] & 0x7FFF, "data": message[2]}
    if message[0] == 3:
        return {"table": {str(v & 0x7FFF): data for v, data in message[1].items()}}
    reason = message[1]
    kind = ("VersionMismatch", "HandshakeDecodeError", "Refused")[reason[0]]
    detail = [v & 0x7FFF for v in reason[1]] if reason[0] == 0 else [reason[1] & 0x7FFF, reason[2]]
    return {"refused": kind, "detail": detail}


def handshake_answer(path, offer):
    with wire.Connection(path, TIMEOUT) as connection:
        reply = connection.handshake(offer)
    return Answer(reply.status, (reply.data,) if reply.data else ())


def handshakes(sockets, magic, results):
    """Returns the versions that each node accepts, proposed one at a time."""
    accepted = {node: [] for node in NODES}
    offers = [(f"v{v}", v, wire.proposal([v], magic)) for v in range(9, 26)]
    offers += [("all-9-25", None, wire.proposal(range(9, 26), magic)),
               ("query-9-25", None, wire.proposal(range(9, 26), magic, True)),
               ("unknown-only", None, wire.proposal([30, 31], magic)),
               ("wrong-magic", None, wire.proposal(range(9, 26), 2))]
    for name, version, offer in offers:
        answers = each(NODES, lambda node: handshake_answer(sockets[node], offer))
        results.add("handshake", name, None, answers, decoded_handshake)
        for node, answer in answers.items():
            if version and answer.status == "ok" and \
                    wire.accepted(wire.Reply("ok", answer.parts[0])) == version:
                accepted[node].append(version)
    return accepted


# LocalStateQuery.

class Link:
    """A connection that holds the point, opened again after a failed query."""

    def __init__(self, path, magic, version, point):
        self.arguments, self.point, self.connection = (path, magic, version), point, None

    def get(self):
        if self.connection is None:
            connection = wire.connect(*self.arguments, timeout=TIMEOUT)
            if connection is None:
                raise reference.Failure(f"{self.arguments[0]} refused {self.arguments[2]}")
            connection.message(wire.STATE_QUERY, [0, self.point])
            reply = connection.receive(wire.STATE_QUERY)
            if reply.data != b"\x81\x01":
                raise reference.Failure(f"{self.arguments[0]} did not acquire: {reply}")
            self.connection = connection
        return self.connection

    def drop(self):
        if self.connection:
            self.connection.close()
        self.connection = None

    def query(self, query):
        connection = self.get()
        try:
            connection.message(wire.STATE_QUERY, [3, query])
            reply = connection.receive(wire.STATE_QUERY, idle=IDLE)
        except OSError:
            reply = wire.Reply("closed")
        answer = Answer(reply.status, (reply.data,) if reply.data else (), reply.complete)
        if reply.status != "ok" or not reply.complete or connection.leftover(wire.STATE_QUERY):
            self.drop()
        return answer


PAUSE = (None, False)  # let the node end a mini-protocol before the next message


def session(path, magic, version, protocol, messages, timeout=TIMEOUT):
    """The answer of a new connection to `messages`: (message, whether it has a reply)."""
    connection = wire.connect(path, magic, version, timeout)
    if connection is None:
        return None
    parts = []
    with connection:
        for message, replies in messages:
            if message is None:
                time.sleep(0.5)
                continue
            try:
                connection.send(protocol, message)
            except OSError:
                return Answer("closed", tuple(parts))
            if not replies:
                continue
            reply = connection.receive(protocol, idle=IDLE)
            if reply.status != "ok" or not reply.complete:
                if reply.data:
                    parts.append(reply.data)
                return Answer(reply.status, tuple(parts), reply.complete)
            parts.append(reply.data)
            if replies == "until-await" and reply.data == b"\x81\x01":  # MsgAwaitReply
                break
    return Answer("ok", tuple(parts))


def acquisitions(version, point, previous, older):
    """matrix.py's acquisitions, and the history at older points."""
    yield from matrix.acquisitions(version, point, previous)
    for name, old in older:
        yield name, [[0, old], [3, [3] if version >= 10 else [1]], [3, [0, [2, [1]]]],
                     [3, [0, [2, [0]]]]]


def acquire_answer(path, magic, version, messages):
    """As matrix.exchange: a query goes only to a held state; MsgRelease has no reply."""
    connection = wire.connect(path, magic, version, TIMEOUT)
    if connection is None:
        return None
    parts, held = [], False
    with connection:
        for message in messages:
            if message[0] == 3 and not held:
                continue
            connection.message(wire.STATE_QUERY, message)
            if message[0] == 5:
                held = False
                continue
            reply = connection.receive(wire.STATE_QUERY, idle=IDLE)
            if reply.data:
                parts.append(reply.data)
            if reply.status != "ok":
                return Answer(reply.status, tuple(parts), reply.complete)
            if message[0] != 3:
                held = reply.data == b"\x81\x01"
    return Answer("ok", tuple(parts))


def decoded_acquisition(answer):
    found = []
    for part in answer.parts:
        if part == b"\x81\x01":
            found.append("Acquired")
        elif part[:2] == b"\x82\x02":
            found.append("Failure " + ("PointTooOld", "PointNotOnChain")[part[2]])
        else:
            found.append(render(tree(part), 120))
    return found


def state_queries(sockets, magic, accepted, facts, results, point, previous, older):
    newest = max(accepted["stock"])

    def open_session():
        return matrix.connect(sockets["stock"], magic, newest, 60, point)

    with open_session() as stock:
        era = n2c.decode(stock.query([0, [2, [1]]]))
    facts["era"] = matrix.ERAS[era]
    chain = matrix.chain_values(open_session, era)
    for version in sorted(set().union(*map(set, accepted.values()))):
        release = matrix.RELEASES[release_of(version)]
        offered = [node for node in NODES if version in accepted[node]]
        for name, messages in acquisitions(version, point, previous, older):
            answers = each(offered, lambda node: acquire_answer(sockets[node], magic, version,
                                                                messages))
            results.add("acquire", name, version, answers, decoded_acquisition)
        links = {node: Link(sockets[node], magic, version, point) for node in offered}
        for probe in matrix.probes(release, version, era, chain, True):
            results.add(probe.group, probe.name, version,
                        each(offered, lambda node: links[node].query(probe.query)))
        for link in links.values():
            link.drop()
    return era


# LocalTxMonitor and LocalTxSubmission.

def message(item):
    return n2c.encode(item)


def monitor_probes(era):
    """(name, [(message, expects a reply)]) of the mempool monitor."""
    acquire = (message([1]), True)
    none = bytes(32)
    yield "sizes", [acquire, (message([9]), True)]
    yield "measures", [acquire, (message([11]), True)]
    yield "next-tx", [acquire, (message([5]), True)]
    yield "has-tx/current-era", [acquire, (message([7, [era, none]]), True)]
    yield "has-tx/next-era", [acquire, (message([7, [era + 1, none]]), True)]
    yield "release-acquire", [acquire, (message([3]), False), acquire, (message([9]), True)]
    yield "sizes-before-acquire", [(message([9]), True)]


def transaction(era, network_id, ttl, inputs=1):
    """An unsigned transaction of `era` (2 Allegra, 6 Conway) that spends outputs that do not
    exist: nothing can accept it."""
    address = bytes([0x60 | network_id]) + bytes(28)
    spent = [[bytes(32), index] for index in range(inputs)]
    body = {0: frozenset(map(tuple, spent)) if era >= 6 else spent,
            1: [[address, 1_000_000]], 2: 200_000, 3: ttl}
    head = b"\x84" if era >= 4 else b"\x83"  # [body, witnesses, (valid,) auxiliary data]
    valid = b"\xf5" if era >= 4 else b""
    return head + message(body) + message({}) + valid + b"\xf6"


def submission(era, tx):
    """MsgSubmitTx [0, [era index, #6.24(bytes)]]."""
    return b"\x82\x00\x82" + message(era) + b"\xd8\x18" + message(tx)


def submission_probes(era, network_id, tip):
    ttl = tip + 10_000
    unknown = submission(era, transaction(era, network_id, ttl))
    yield "unknown-input", [(unknown, True)]
    yield "unknown-input-twice", [(unknown, True), (unknown, True)]
    yield "no-inputs", [(submission(era, transaction(era, network_id, ttl, 0)), True)]
    yield "expired", [(submission(era, transaction(era, network_id, 1)), True)]
    yield "next-era", [(submission(era + 1, transaction(era + 1, network_id, ttl)), True)]
    yield "conway-era", [(submission(6, transaction(6, network_id, ttl)), True)]
    yield "not-a-transaction", [(submission(era, b"\x80"), True)]
    yield "unknown-era-index", [(submission(9, transaction(era, network_id, ttl)), True)]


def decoded_submission(answer):
    return ["accept" if part == b"\x81\x01" else "reject " + render(tree(part[2:]), 300)
            if part[:2] == b"\x82\x02" else render(tree(part), 100) for part in answer.parts]


def decoded_monitor(answer):
    return [render(tree(part), 160) for part in answer.parts]


def mempool(sockets, magic, accepted, results, era, network_id, tip):
    for version in sorted(set().union(*map(set, accepted.values()))):
        offered = [node for node in NODES if version in accepted[node]]
        for name, messages in monitor_probes(era):
            answers = each(offered, lambda node: session(sockets[node], magic, version,
                                                         wire.TX_MONITOR, messages))
            results.add("monitor", name, version, answers, decoded_monitor)

        def awaiting(node):  # MsgAwaitAcquire
            answer = session(sockets[node], magic, version, wire.TX_MONITOR,
                             [(message([1]), True), (message([1]), True)], AWAIT)
            if answer.status == "timeout" and len(answer.parts) == 1:
                return Answer("waits", answer.parts)  # as an empty, unchanged mempool does
            return answer

        results.add("monitor", "await-unchanged", version, each(offered, awaiting),
                    decoded_monitor)
        for name, messages in submission_probes(era, network_id, tip):
            answers = each(offered, lambda node: session(sockets[node], magic, version,
                                                         wire.TX_SUBMISSION, messages))
            results.add("submit", name, version, answers, decoded_submission)
        for name, protocol, messages in restart_probes(era, network_id, tip):
            answers = each(offered, lambda node: session(sockets[node], magic, version,
                                                         protocol, messages))
            results.add("restart", name, version, answers)


def restart_probes(era, network_id, tip):
    """(name, mini-protocol, messages): a client that starts a mini-protocol again after its
    MsgDone on the same connection."""
    again = [PAUSE]
    yield "tx-monitor", wire.TX_MONITOR, [(message([0]), False), *again, (message([1]), True)]
    yield "state-query", wire.STATE_QUERY, [(message([7]), False), *again, (message([8]), True)]
    yield "chain-sync", wire.CHAIN_SYNC, [(message([7]), False), *again,
                                          (message([4, [[]]]), True)]
    unknown = submission(era, transaction(era, network_id, tip + 10_000))
    yield "tx-submission", wire.TX_SUBMISSION, [(b"\x81\x03", False), *again, (unknown, True)]


# ChainSync.

def chain_probes(points, era_starts):
    """(name, the points of MsgFindIntersect, the number of MsgRequestNext)."""
    def at(index):
        return [points[index][0], points[index][1]]

    unknown = [points[-1][0], bytes(32)]
    yield "origin", [[]], 3
    yield "tip", [at(-1)], 2
    yield "tip-minus-3", [at(-4)], 4
    yield "not-on-chain", [unknown], 0
    yield "not-on-chain-then-tip-minus-100", [unknown, at(-101)], 2
    for name, slot, header_hash in era_starts:
        index = points.index((slot, header_hash))
        if index:  # across the boundary into this era
            yield f"into-{name}", [at(index - 1)], 3


def decoded_chain(answer):
    found = []
    for part in answer.parts:
        value = tree(part)[1]
        if value[0] == 2:  # RollForward [block, tip]
            found.append(f"RollForward {len(part)} B, tip {render(value[2], 80)}")
        else:
            found.append(render(tree(part), 100))
    return found


def chain_sync(sockets, magic, accepted, results, points, era_starts):
    for version in sorted(set().union(*map(set, accepted.values()))):
        offered = [node for node in NODES if version in accepted[node]]
        for name, intersect, count in chain_probes(points, era_starts):
            messages = [(message([4, intersect]), True)]
            messages += [(message([0]), "until-await")] * count
            answers = each(offered, lambda node: session(sockets[node], magic, version,
                                                         wire.CHAIN_SYNC, messages))
            results.add("chainsync", name, version, answers, decoded_chain)


def prefix(immutable, chunks):
    """(every block point, the first block point of each era) of the served prefix."""
    points = []
    for chunk in range(chunks):
        points += [point for point, _ in reference.chunk_blocks(immutable, chunk)]
    names = {era: name.lower() for era, name in reference.ERA_NAMES.items()}
    starts = [(names[era], slot, header_hash)
              for era, slot, header_hash in reference.era_starts(immutable, chunks)]
    return points, starts


def wire_probes(sockets, facts):
    """(the result rows, the accepted versions of each node, the era at the tip)."""
    immutable = Path(os.environ["REFERENCE_IMMUTABLE"])
    magic, chunks = facts["magic"], facts["chunks"]
    point = [int(os.environ["REFERENCE_TIP_SLOT"]),
             bytes.fromhex(os.environ["REFERENCE_TIP_HASH"])]
    points, starts = prefix(immutable, chunks)
    older = [(f"first-{name}-block", [slot, header_hash]) for name, slot, header_hash in starts]
    if len(points) > 100:
        older.append(("tip-minus-100", list(points[-101])))
    results = Results()
    accepted = handshakes(sockets, magic, results)
    facts["versions"] = {node: matrix.ranges(accepted[node]) for node in NODES}
    previous = matrix.previous_point(os.environ)
    era = state_queries(sockets, magic, accepted, facts, results, point, previous, older)
    network_id = 1 if facts["network_id"] == "Mainnet" else 0
    mempool(sockets, magic, accepted, results, era, network_id, point[0])
    chain_sync(sockets, magic, accepted, results, points, starts)
    facts["working"] = results.working(accepted)
    return results.list(), accepted, era


def report(rows):
    """Summary lines: counts per group and class, then every row that is not alike."""
    counts = {}
    for row in rows:
        counts.setdefault(row["group"], {}).setdefault(row["class"], set()).add(row["name"])
    lines = []
    for group, classes in counts.items():
        lines.append(f"{group}: " + ", ".join(f"{len(names)} {name}" for name, names
                                              in sorted(classes.items())))
    by_probe = {}
    for row in rows:
        if row["class"] not in ("same", "all-refuse", "dingo-only-version"):
            key = row["group"], row["name"], row["class"]
            by_probe.setdefault(key, []).append(row.get("versions", ""))
    for (group, name, kind), versions in by_probe.items():
        lines.append(f"  {group}/{name} [{','.join(filter(None, versions))}]: {kind}")
    return lines


# What a reader of the results must know about the lab.
CAVEATS = [
    "The stock node holds the whole prefix as immutable, so it acquires only the tip. A running "
    "node keeps the last k blocks volatile, as Dingo and Marrow do here.",
    "Submitted transactions spend outputs that do not exist: no transaction is ever accepted.",
]


def layout(document):
    """JSON with one row of "wire" and "clients" per line: compact, and a diff shows rows."""
    lists = {key: document[key] for key in ("wire", "clients") if key in document}
    head = json.dumps({k: v for k, v in document.items() if k not in lists}, indent=1)
    parts = [head[:-2]]  # without the closing brace
    for key, rows in lists.items():
        lines = ",\n".join("  " + json.dumps(row, separators=(",", ":")) for row in rows)
        parts.append(f' "{key}": [\n{lines}\n ]')
    return ",\n".join(parts) + "\n}\n"


def run(args, facts, sockets, clis, check):
    profile = next(p for p in json.loads(reference.MANIFEST.read_bytes())["profiles"]
                   if p["name"] == facts["network"])
    facts["network_id"] = profile["network_id"]
    rows, accepted, era = wire_probes(sockets, facts)
    check()
    document = {"schema": "marrow-dingowire/1",
                "captured": datetime.now(timezone.utc).strftime("%Y-%m-%d"), **facts,
                "caveats": CAVEATS, "wire": rows}
    if not args.no_clients:
        import clients
        document.update(clients.run(facts, sockets, clis, era))
        check()
    lines = report(rows)
    if "clients" in document:
        lines += clients.report(document["clients"])
    print("\n".join(lines))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(layout(document))
    alike = ("same", "all-refuse")
    every = rows + document.get("clients", [])
    return 0 if every and all(row["class"] in alike for row in every) else 1
