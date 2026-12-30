#!/usr/bin/env python3
"""Compare the LocalStateQuery answers of a node-to-client socket with the stock node.

    python3 tools/reference/reference.py --network NAME --source DIR --chunks N -- \\
        python3 tools/clients/matrix.py [--socket TARGET] [--json FILE]

As the COMMAND of tools/reference/reference.py, the stock node is REFERENCE_SOCKET and
--socket is the target, a node that holds the same prefix. Without --socket the stock node
is probed alone: which questions each version of its release answers.

Every probe is a question that the client code of that release sends (RELEASES names the
ouroboros-consensus sources): the handshake with each version; acquisitions of the fixed
point, origin and points that are not held; the top-level and hard-fork queries; every
query of the current era with arguments from the chain and unknown ones, also wrapped in
GetCBOR; queries for other eras. Both sockets hold the reference tip (--point). Results
are compared byte for byte as they arrive, one result up to --limit MiB. A query that the
stock node refuses is never a match. --boundary adds what a release does not support,
reported apart from the matches.

Verdicts: match, differ, target-refused, target-accepts (only the target answers),
unsupported (both refuse), capped. Without --socket: supported, refused. Boundary probes:
boundary-same or boundary-differ, without --socket as-expected or unexpected.
Exit status: 0 all match (or all supported), 1 not, 2 the run failed.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import socket
import struct
import sys
import time
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path += [str(HERE), str(ROOT / "tools/state"), str(ROOT / "tools/reference")]
import reference  # noqa: E402
import utxo  # noqa: E402


def load(name, path):
    """A module by its file: tools/state/n2c.py and tools/clients/n2c.py share a name."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


n2c = load("state_n2c", ROOT / "tools/state/n2c.py")
NAMES = load("clients_n2c", HERE / "n2c.py").SHELLEY_QUERIES  # era query names by tag

ERAS = ("Byron", "Shelley", "Allegra", "Mary", "Alonzo", "Babbage", "Conway", "Dijkstra")
CONWAY = ERAS.index("Conway")
OFFERS = range(9, 24)  # 9 is the oldest local version of node 10.1.4, 23 the newest of 11.2.4
CONWAY_ONLY = {23, 25, 26, 27, 28, 30, 31, 32, 33, 35, 39}  # no decoder before Conway
TOP = {1: "GetSystemStart", 2: "GetChainBlockNo", 3: "GetChainPoint", 4: "DebugLedgerConfig"}
ANSWERED = ("ok", "mismatch")
HEAD = 4 << 20  # bytes of a stock result kept to name the place of a difference


class Release(NamedTuple):
    versions: dict  # local version: (ShelleyNodeToClientVersion, number of eras enabled)
    tags: dict  # era query tag: [first, end) of the ShelleyNodeToClientVersion that sends it
    top: dict  # top-level query tag: the first local version that has it
    peer_kind: bool  # GetLedgerPeerSnapshot is [34, kind], before [34]


def tags(*groups):
    """{tag: (first, end)} of (tags, first) or (tags, first, end), a later group wins."""
    return {tag: (first, end[0] if end else 99) for group, first, *end in groups for tag in group}


# Versions from supportedNodeToClientVersions of Cardano/Node.hs; queries from Shelley/
# Ledger/Query.hs; top-level queries from Ledger/Query/Version.hs of ouroboros-consensus.
RELEASES = {
    # 358305b09f8f (consensus-cardano 0.20.0.0, consensus 0.21.0.0).
    "10.1.4": Release(
        {9: (4, 5), 10: (4, 5), 11: (5, 5), 12: (5, 5), 13: (5, 6), 14: (6, 6), 15: (7, 6),
         16: (8, 7), 17: (9, 7), 18: (10, 7)},
        tags((range(9), 1), ((10,), 1), ((11, 12, 13), 2), ((14,), 3), ((15, 16, 17), 4),
             ((18,), 5), ((19, 20, 21), 6), ((22,), 7), (range(23, 31), 8), ((31, 32), 9),
             ((33,), 10)),
        {1: 9, 2: 10, 3: 10}, False),
    # 8e3afe103e49 (consensus-cardano 0.25.1.0, consensus 0.27.0.0).
    "10.5.3": Release(
        {16: (8, 7), 17: (9, 7), 18: (10, 7), 19: (11, 7), 20: (12, 7)},
        tags((range(9), 1), ((4,), 1, 12), (range(10, 23), 1), (range(23, 31), 8),
             ((31, 32), 9), ((33,), 10), ((34,), 11), ((35,), 12)),
        {1: 16, 2: 16, 3: 16, 4: 20}, False),
    # 88ae3dbc2038 (consensus 5.5.0.0): every query at its only version; 4, 5 and 21 are gone.
    "11.2.4": Release(
        {23: (15, 8)},
        tags(((0, 1, 2, 3, 6, 7, 8), 1), (range(10, 21), 1), (range(22, 40), 1)),
        {1: 23, 2: 23, 3: 23, 4: 23}, True),
}
RELEASES["10.4.1"] = RELEASES["10.5.3"]  # links 0.25.0.1: the same versions and queries


class Failure(Exception):
    pass


class Unreachable(Failure):
    """A node at `path` gives no session that holds the point."""

    def __init__(self, path, error):
        super().__init__(f"{path}: {error}")
        self.path = path


def decodable(release, version, era, tag):
    """Whether the server decodes era query `tag`; it does not check their version."""
    return (tag in release.tags and era < release.versions[version][1]
            and (tag not in CONWAY_ONLY or era >= CONWAY))


def supported(release, version, era, tag):
    """Whether a client of `release` sends era query `tag` at `version` in `era`."""
    if not decodable(release, version, era, tag):
        return False
    first, end = release.tags[tag]
    return first <= release.versions[version][0] < end


def unsent(release, version, era):
    """{era query tag: why a client of `release` does not send it at `version` in `era`}."""
    reasons = {}
    for tag in range(len(NAMES)):
        if tag != 9 and not supported(release, version, era, tag):  # 9 is GetCBOR
            reasons[tag] = ("not in this release" if tag not in release.tags else
                            "era not enabled at this version"
                            if era >= release.versions[version][1] else
                            "Conway only" if tag in CONWAY_ONLY and era < CONWAY else
                            "not at this version")
    return reasons


class Session(n2c.Client):
    """A node-to-client connection after its handshake, that holds no state yet."""

    def __init__(self, path, proposal, timeout):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(timeout)
        self.received = {n2c.HANDSHAKE: bytearray(), n2c.STATE_QUERY: bytearray()}
        try:
            self.socket.connect(str(path))
            self.send(n2c.HANDSHAKE, proposal)
            self.reply = self.receive(n2c.HANDSHAKE)
        except (OSError, utxo.Bad):
            self.socket.close()
            raise

    def segment(self):
        """The payload of the next LocalStateQuery segment."""
        _, number, size = struct.unpack(">IHH", self.exactly(8))
        if number != 0x8000 | n2c.STATE_QUERY:
            raise utxo.Bad(f"mux segment of protocol {number:#x}")
        return bytes(self.exactly(size))

    def result(self, era, query):
        """The result bytes of an era query, whole."""
        self.send(n2c.STATE_QUERY, [3, [0, [0, [era, query]]]])
        reply = self.receive(n2c.STATE_QUERY)
        if reply[:3] != b"\x82\x04\x81":
            raise utxo.Bad(f"no result of era query {query[0]}: {reply[:32].hex()}")
        return reply[3:]


def proposal(versions, magic, query=False):
    """MsgProposeVersions; the data of a version before 15 is the magic alone."""
    return [0, {v | 0x8000: magic if v < 15 else [magic, query] for v in versions}]


def accepts(reply, version):
    return n2c.decode(reply)[:2] == [1, version | 0x8000]


def connect(path, magic, version, timeout, point=None):
    session = Session(path, proposal([version], magic), timeout)
    try:
        if not accepts(session.reply, version):
            raise utxo.Bad(f"node-to-client {version} refused: {session.reply.hex()}")
        if point is not None:
            session.send(n2c.STATE_QUERY, [0, point])
            if (reply := session.receive(n2c.STATE_QUERY)) != b"\x81\x01":  # MsgAcquired
                raise utxo.Bad(f"the point is not acquired: {reply.hex()}")
    except (OSError, utxo.Bad):
        session.socket.close()
        raise
    return session


class Frame:
    """Finds the end of one CBOR item in a stream, and keeps none of it."""

    def __init__(self):
        self.pending, self.skip, self.head = [1], 0, bytearray()

    def feed(self, data):
        """The number of bytes of `data` that end the item; None if it goes on."""
        pending, at, size = self.pending, 0, len(data)
        while True:
            if self.skip:
                step = min(self.skip, size - at)
                self.skip, at = self.skip - step, at + step
                if self.skip:
                    return None
            while pending and pending[-1] == 0:
                pending.pop()
            if not pending:
                return at
            head = self.head
            if not head:
                if at == size:
                    return None
                head.append(data[at])
                at += 1
            info = head[0] & 31
            need = 1 + (1 << info - 24 if 24 <= info < 28 else 0)
            if len(head) < need:
                step = min(need - len(head), size - at)
                head += data[at:at + step]
                at += step
                if len(head) < need:
                    return None
            self.item(head[0] >> 5, info, head)
            head.clear()

    def item(self, major, info, head):
        if major == 7 and info == 31:
            if not self.pending or self.pending.pop() is not None:
                raise utxo.Bad("stray CBOR break code")
            return
        value = None if info == 31 else info if info < 24 else int.from_bytes(head[1:], "big")
        if self.pending[-1] is not None:
            self.pending[-1] -= 1
        if major in (2, 3):
            if value is None:
                self.pending.append(None)
            else:
                self.skip = value
        elif major in (4, 5):
            self.pending.append(value if major == 4 or value is None else 2 * value)
        elif major == 6:
            self.pending.append(1)


class Stream:
    """One result as it arrives: compared, counted and hashed, not kept. Its bytes are what
    the server sends, which the stock nodes do not always keep to one CBOR item: 10.1.4
    writes GetCurrentPParams at versions 13 and 14 as an array one element longer than its
    header (the last byte counts when it shares the segment), and 10.5.3 ends
    DebugLedgerConfig one element early (the result ends after `idle` seconds of silence)."""

    def __init__(self, session, idle):
        self.session, self.frame, self.envelope = session, Frame(), bytearray()
        self.idle, self.timeout = idle, session.socket.gettimeout()
        self.queue, self.head = bytearray(), bytearray()  # not yet compared; the first bytes
        self.size, self.sha, self.status, self.detail = 0, hashlib.sha256(), None, None
        self.trailing, self.short = 0, False  # bytes after the item; the item ends early

    def fail(self, status, detail):
        self.status, self.detail = status, str(detail)

    def step(self):
        try:
            data = self.session.segment()
            end = self.frame.feed(data)
            if end is not None:
                self.trailing = len(data) - end
            if missing := 2 - len(self.envelope):
                self.envelope += data[:missing]
                data = data[missing:]
                if len(self.envelope) == 2 and self.envelope != b"\x82\x04":  # MsgResult
                    raise utxo.Bad(f"not a result: {bytes(self.envelope + data[:32]).hex()}")
        except TimeoutError as error:
            if self.size:
                self.status, self.short = "ok", True
                return
            return self.fail("timeout", error)
        except (OSError, utxo.Bad) as error:
            closed = isinstance(error, ConnectionError) or "closed" in str(error)
            return self.fail("refused" if closed else "error", error)
        self.queue += data
        self.size += len(data)
        self.sha.update(data)
        if len(self.head) < HEAD:
            self.head += data[:HEAD - len(self.head)]
        if end is not None:
            self.status = "ok"
        self.session.socket.settimeout(self.timeout if self.status else self.idle)

    def summary(self):
        found = {"status": self.status, "bytes": self.size, "sha256": self.sha.hexdigest()}
        if self.detail:
            found["detail"] = self.detail
        if self.trailing:
            found["trailing"] = self.trailing
        if self.short:
            found["short"] = True
        return found


def differ_at(left, right, length):
    """The first offset below `length` where two buffers differ, or None."""
    with memoryview(left)[:length] as a, memoryview(right)[:length] as b:
        if a == b:
            return None
    low, high = 0, length
    while high - low > 1:
        middle = (low + high) // 2
        if left[low:middle] == right[low:middle]:
            low = middle
        else:
            high = middle
    return low


def compare(stock, target, limit):
    """Read the results to their end, or to `limit` bytes, and compare them as they come:
    (offset of the first difference or None, the bytes around it in both). Two whole CBOR
    items differ within their common length; only a result that ends early or goes on
    after its item can be the start of the other."""
    first, around, matched, tail = None, None, 0, b""
    streams = [s for s in (stock, target) if s]
    while live := [s for s in streams if s.status is None]:
        stream = min(live, key=lambda s: s.size)
        stream.step()
        if stream.size > limit:
            for other in live:
                other.status = "capped" if other.status in (None, "ok") else other.status
        alone = target is None or any(s.status not in (None, "ok", "capped") for s in streams)
        if alone or first is not None:
            for other in streams:
                other.queue.clear()
            continue
        common = min(len(stock.queue), len(target.queue))
        at = differ_at(stock.queue, target.queue, common)
        if at is None:
            matched += common
            tail = (tail + stock.queue[max(0, common - 8):common])[-8:]
            del stock.queue[:common], target.queue[:common]
        else:
            first = matched + at
            around = [((tail + s.queue[:at])[-8:] + s.queue[at:at + 24]).hex()
                      for s in (stock, target)]
    if target and first is None and stock.status == target.status == "ok":
        if stock.size != target.size:
            first = matched
            around = [(tail + s.queue[:24]).hex() for s in (stock, target)]
    return first, around


def locate(data, offset):
    """The path of the innermost item of `data` that holds byte `offset`."""
    path, base, view = [], 0, memoryview(data)
    try:
        while True:
            reader = utxo.Cbor(view[base:])
            major, count = reader.head()
            if major == 6:
                path.append(f"#{count}")
                if count == 24 and reader.head()[0] != 2:
                    break
                if offset < base + reader.at:
                    break
                base += reader.at
                continue
            if major not in (4, 5):
                break
            total = None if count is None else count * (2 if major == 5 else 1)
            index, key, found = 0, b"", None
            while not reader.brk() if total is None else index < total:
                start = reader.at
                item = reader.raw()
                if base + start <= offset < base + reader.at:
                    if major == 4:
                        path.append(f"[{index}]")
                    else:
                        part = "key" if index % 2 == 0 else f"value of {key.hex()}"
                        path.append(f"{{{index // 2} {part}}}")
                    found = base + start
                    break
                key = bytes(item[:12])
                index += 1
            if found is None:
                break
            base = found
    except utxo.Bad:
        pass  # past the kept head of a long result
    return "$" + "".join(path)


def verdict(stock, target):
    """The verdict of one query; an unanswered question is never a match."""
    answered = [s.status in ANSWERED + ("capped",) for s in (stock, target) if s]
    if target is None:
        return "supported" if answered[0] else "refused"
    if not answered[0]:
        return "target-accepts" if answered[1] else "unsupported"
    if not answered[1]:
        return "target-refused"
    if "capped" in (stock.status, target.status):
        return "capped"
    return "match" if stock.status == target.status else "differ"


def query_result(links, query, limit, idle):
    """Ask every link the query and compare the answers: the fields of a result."""
    streams = []
    for link in links:
        stream = Stream(link.get(), idle) if link else None
        if stream:
            try:
                stream.session.send(n2c.STATE_QUERY, [3, query])
            except OSError as error:
                stream.fail("refused", error)
        streams.append(stream)
    stock, target = streams
    first, around = compare(stock, target, limit)
    if_current = query[0] == 0 and query[1][0] == 0
    for stream, link in zip(streams, links):
        if not stream:
            continue
        if stream.status == "ok" and if_current and stream.head[:1] == b"\x82":
            stream.status = "mismatch"  # [era of the query, era of the ledger]
        if stream.status not in ANSWERED or stream.trailing or stream.short:
            link.drop()
    found = {"verdict": "differ" if first is not None else verdict(stock, target),
             "reference": stock.summary()}
    if target:
        found["target"] = target.summary()
    if first is not None:
        at = 2 * min(first, 8)  # the windows start up to 8 bytes before the difference
        found.update(offset=first, path=locate(stock.head, first),
                     reference_at=around[0], target_at=around[1],
                     reference_byte=around[0][at:at + 2] or None,
                     target_byte=around[1][at:at + 2] or None)
    return found


class Link:
    """A session that holds the point, opened again after a failed query."""

    def __init__(self, path, magic, version, timeout, point):
        self.arguments, self.session = (path, magic, version, timeout, point), None

    def get(self):
        if self.session is None:
            try:
                self.session = connect(*self.arguments)
            except (OSError, utxo.Bad) as error:
                raise Unreachable(self.arguments[0], error) from error
        return self.session

    def drop(self):
        if self.session:
            self.session.socket.close()
        self.session = None


def acquisitions(version, point, previous):
    """(name, LocalStateQuery messages) of each acquisition probe."""
    unknown = [point[0] if point else 0, bytes(32)]
    ask = [3, [3] if version >= 10 else [1]]  # GetChainPoint, or GetSystemStart
    yield "point", [[0, point], ask]
    yield "volatile", [[8], ask]
    if version >= 16:
        yield "immutable", [[10], ask]
    yield "origin", [[0, []], ask]
    yield "unknown", [[0, unknown], ask]
    if previous:
        yield "previous", [[0, previous], ask]
    immutable = [[11]] if version >= 16 else []
    yield "reacquire", [[0, point], [6, unknown], [0, point], [9], *immutable, [6, point], [5],
                        [8], ask]


def exchange(path, magic, version, timeout, messages):
    """(status, replies) of the messages; a query goes only to a held state."""
    replies, held = [], False
    try:
        with connect(path, magic, version, timeout) as session:
            for message in messages:
                if message[0] == 3 and not held:
                    continue
                session.send(n2c.STATE_QUERY, message)
                if message[0] == 5:  # MsgRelease has no reply
                    held = False
                    continue
                reply = session.receive(n2c.STATE_QUERY)
                replies.append(reply.hex())
                if message[0] != 3:
                    held = reply == b"\x81\x01"
    except TimeoutError:
        return "timeout", replies
    except (OSError, utxo.Bad) as error:
        return f"refused: {error}", replies
    return "ok", replies


class Probe(NamedTuple):
    group: str
    name: str
    query: object  # the query item of MsgQuery
    tag: int = None  # of an era query
    expect: str = "answer"  # what the release's codec does with a boundary probe


class Credential(tuple):
    """(0 key or 1 script, hash) in the ledger's order, script hashes first. Node 11.2.4
    refuses a set that is not in this order, as the golden rewards query has it."""

    def __lt__(self, other):
        return (1 - self[0], self[1]) < (1 - other[0], other[1])


def era_set(items, era):
    """A set as the era encodes it: tag 258 from Conway on, before a sorted array."""
    return frozenset(items) if era >= CONWAY else sorted(set(items))


def arguments(release, era, chain):
    """(tag, argument label, query) of every era query, with values of the chain and
    unknown ones."""
    def held(items):
        return era_set(items, era)

    def credential_list(name):
        return [Credential(c) for c in chain[name]]

    unknown = Credential((0, bytes(28)))
    pools = [*chain["pools"], bytes(28)]
    credentials = [*credential_list("credentials"), unknown]
    outputs = [*chain["outputs"], (bytes(32), 0)]
    addresses = [*chain["addresses"], bytes([0x60 | chain["network"]]) + bytes(28)]
    drep_keys = [*credential_list("dreps"), unknown]
    dreps = [*chain["dreps"], (0, bytes(28)), (2,), (3,)]  # DRep orders keys first
    actions = [*chain["actions"], (bytes(32), 0)]
    cold = [*credential_list("cold"), unknown]
    for tag in (0, 1, 3, 4, 5, 7, 8, 11, 12, 13, 14, 16, 18, 23, 24, 29, 32, 33, 37, 38):
        yield tag, "", [tag]
    yield 2, "amount", [2, frozenset({(0, 10 ** 9)})]
    yield 2, "accounts", [2, frozenset([(0, 10 ** 12), *((1, c) for c in credentials)])]
    for tag, values in ((6, addresses), (10, credentials), (15, outputs)):
        yield tag, "known+unknown", [tag, held(values)]
        yield tag, "empty", [tag, held([])]
    for tag, values in ((17, pools), (22, credentials)):
        yield tag, "known+unknown", [tag, frozenset(values)]
        yield tag, "empty", [tag, frozenset()]
    for tag in (19, 20, 21, 36):  # Maybe (Set pool)
        yield tag, "all", [tag, []]
        yield tag, "known+unknown", [tag, [frozenset(pools)]]
        yield tag, "empty", [tag, [frozenset()]]
    yield 25, "all", [25, frozenset()]
    yield 25, "known+unknown", [25, frozenset(drep_keys)]
    for tag, values in ((26, dreps), (28, credentials), (30, pools), (31, actions), (39, dreps)):
        yield tag, "all", [tag, held([])]
        yield tag, "known+unknown", [tag, held(values)]
    yield 27, "all", [27, frozenset(), frozenset(), held([])]
    yield 27, "filtered", [27, frozenset(cold), frozenset(credential_list("hot")),
                           held([0, 1, 2])]
    yield 35, "known", [35, pools[0]]
    yield 35, "unknown", [35, bytes(28)]
    if release.peer_kind:
        yield 34, "all", [34, 0]
        yield 34, "big", [34, 1]
    else:
        yield 34, "big", [34]


def probes(release, version, era, chain, boundary):
    """The queries of `version` at a ledger in `era`."""
    enabled = release.versions[version][1]
    for tag, name in TOP.items():
        if version >= release.top.get(tag, 99):
            yield Probe("top", name, [tag])
        elif boundary:
            yield Probe("boundary", name, [tag], expect="refusal")
    yield Probe("hfc", "GetInterpreter", [0, [2, [0]]])
    yield Probe("hfc", "GetCurrentEra", [0, [2, [1]]])
    for other in range(max(eras for _, eras in release.versions.values())):
        yield Probe("hfc", f"GetEraStart/{ERAS[other]}", [0, [1, [0], other]])
    if era == 0:
        yield Probe("ledger", "Byron.GetUpdateInterfaceState", [0, [0, [0, 0]]])
    else:
        for tag, label, body in arguments(release, era, chain):
            name = f"{tag}.{NAMES[tag]}" + (f"/{label}" if label else "")
            if supported(release, version, era, tag):
                yield Probe("ledger", name, [0, [0, [era, body]]], tag)
                yield Probe("ledger", name + "+cbor", [0, [0, [era, [9, body]]]], tag)
            elif boundary:
                expect = "answer" if decodable(release, version, era, tag) else "refusal"
                yield Probe("boundary", name, [0, [0, [era, body]]], tag, expect)
        if boundary and decodable(release, version, era, 34):
            other = [34] if release.peer_kind else [34, 0]
            yield Probe("boundary", "34.GetLedgerPeerSnapshot/other-form",
                        [0, [0, [era, other]]], 34, "refusal")
    for other in range(enabled):
        if other != era:
            name, body = ("GetUpdateInterfaceState", 0) if other == 0 else ("GetEpochNo", [1])
            yield Probe("mismatch", f"{ERAS[other]}.{name}", [0, [0, [other, body]]])
    if era < CONWAY < enabled:
        yield Probe("mismatch", "Conway.GetConstitution", [0, [0, [CONWAY, [23]]]], 23)


def children(data):
    """The items of an array, or the keys and values of a map, under any tags."""
    reader = utxo.Cbor(data)
    major, count = reader.head()
    while major == 6:
        major, count = reader.head()
    total = None if count is None else count * (2 if major == 5 else 1)
    found = []
    while not reader.brk() if total is None else len(found) < total:
        found.append(bytes(reader.raw()))
    return found


def first_items(open_session, era, query, count, inside=0):
    """The first `count` entries of the result's array or map (or of its `inside`th first
    child), read no further than needed: keys and values count one entry together."""
    with open_session() as session:
        session.send(n2c.STATE_QUERY, [3, [0, [0, [era, query]]]])
        data = bytearray()
        while True:
            data += session.segment()
            reader = utxo.Cbor(bytes(data))
            try:
                for _ in range(3 + inside):  # [4, [result, ...]], down to the container
                    while reader.head()[0] == 6:
                        pass
                major, total = reader.head()
                while major == 6:
                    major, total = reader.head()
                width = 2 if major == 5 else 1
                wanted = count * width if total is None else min(count, total) * width
                found = []
                while len(found) < wanted and not (total is None and reader.brk()):
                    found.append(bytes(reader.raw()))
                return found
            except utxo.Bad:
                continue  # the entries are not complete yet


def output_address(output):
    """The address of a ledger output, an array or from Babbage a map."""
    parts = children(output)
    if output[0] >> 5 == 4:
        return n2c.decode(parts[0])
    return next(n2c.decode(value) for key, value in zip(parts[::2], parts[1::2])
                if n2c.decode(key) == 0)


def chain_values(open_session, era):
    """Argument values of the chain at the point, from the reference itself."""
    chain = {"network": 0, "pools": [], "credentials": [], "outputs": [], "addresses": [],
             "dreps": [], "cold": [], "hot": [], "actions": []}
    if era == 0:
        return chain
    utxos = first_items(open_session, era, [7], 3)
    for output, value in zip(utxos[::2], utxos[1::2]):
        chain["outputs"].append(tuple(n2c.decode(output)))
        address = output_address(value)
        chain["addresses"].append(address)
        if address[0] >> 4 <= 3:  # a base address with a stake credential
            chain["credentials"].append((address[0] >> 5 & 1, address[29:57]))
        if address[0] >> 4 <= 7:
            chain["network"] = address[0] & 0x0F
    chain["pools"] = sorted(map(n2c.decode, first_items(open_session, era, [16], 2)))
    if chain["pools"]:
        with open_session() as session:
            params = session.result(era, [17, frozenset(chain["pools"])])
        for fields in map(children, children(params)[1::2]):
            account = n2c.decode(fields[5])
            chain["credentials"].append((account[0] >> 4 & 1, account[1:]))
            chain["credentials"] += [(0, n2c.decode(o)) for o in children(fields[6])]
    if era >= CONWAY:
        def keys(entries):
            return [tuple(n2c.decode(key)) for key in entries[0::2]]

        chain["dreps"] = keys(first_items(open_session, era, [25, frozenset()], 2))
        chain["credentials"] += keys(first_items(open_session, era, [28, frozenset()], 2))
        members = first_items(open_session, era, [27, frozenset(), frozenset(), frozenset()],
                              2, inside=1)
        chain["cold"] = keys(members)
        for member in members[1::2]:
            status = n2c.decode(children(member)[0])
            if status[0] == 0:  # an authorised hot key
                chain["hot"].append(tuple(status[1]))
        chain["actions"] = [tuple(n2c.decode(children(proposal_state)[0])) for proposal_state
                            in first_items(open_session, era, [31, frozenset()], 2)]
    for name, values in chain.items():
        if name != "network":
            chain[name] = list(dict.fromkeys(values))[:3]
    return chain


def previous_point(env):
    """The block before the tip of the reference prefix, from its ImmutableDB index."""
    immutable, ready = env.get("REFERENCE_IMMUTABLE"), env.get("REFERENCE_READY")
    if not immutable or not ready:
        return None
    found = []
    for chunk in range(json.loads(Path(ready).read_bytes())["chunks"] - 1, -1, -1):
        entries = reference.index_entries(Path(immutable), chunk)
        found[:0] = [[reference.block_slot(chunk, i, value), digest]
                     for i, (_, digest, value) in enumerate(entries)]
        if len(found) > 1:
            return found[-2]
    return None


def point_argument(text):
    if text == "origin":
        return []
    slot, _, digest = text.partition(":")
    return [int(slot), bytes.fromhex(digest)]


def selected(args, group, name, tag=None):
    if args.group and group not in args.group:
        return False
    if args.only and not re.search(args.only, f"{group}/{name}"):
        return False
    if args.tag and tag not in args.tag:
        return False
    return tag not in args.skip_tag


def handshake_bytes(versions, version, magic):
    """Exact accept, refusal or query-table bytes for a specified server offer."""
    table = proposal(sorted(versions), magic)[1]
    if version is None:
        return n2c.encode([3, table])
    key = 0x8000 | version
    if key in table:
        return n2c.encode([1, key, table[key]])
    return n2c.encode([2, [0, list(table)]])


def serve_verdict(found, versions, version, magic):
    """Check both tables. A different offer is not a byte match with stock."""
    for side, offered in (("reference", set(versions)), ("target", set(versions) | {23})):
        reply = handshake_bytes(offered, version, magic).hex()
        if found[side] != {"status": "ok", "reply": reply}:
            return "differ"
    return "match" if found["target"] == found["reference"] else "serve-offer"


def handshakes(args, stock, magic, release):
    """The handshake results and the versions that each side accepts."""
    offers = [(f"v{v}", v, proposal([v], magic)) for v in OFFERS]
    offers.append(("query", None, proposal(OFFERS, magic, True)))
    results, versions = [], {"reference": [], "target": []}
    for name, version, offer in offers:
        found = {"group": "handshake", "name": name, "query": n2c.encode(offer).hex()}
        for side, path in (("reference", stock), ("target", args.socket)):
            if not path:
                continue
            try:
                with Session(path, offer, args.timeout) as session:
                    found[side] = {"status": "ok", "reply": session.reply.hex()}
                    if version and accepts(session.reply, version):
                        versions[side].append(version)
            except (OSError, utxo.Bad) as error:
                found[side] = {"status": "failed", "reply": str(error)}
        found["verdict"] = (serve_verdict(found, release.versions, version, magic)
                            if args.serve else reply_verdict(found))
        if selected(args, "handshake", name):
            results.append(found)
    return results, versions


def reply_verdict(found):
    """The verdict of replies that are compared whole, handshakes and acquisitions."""
    stock, target = found["reference"], found.get("target")
    if target is None:
        return "supported" if stock["status"] == "ok" else "refused"
    if stock["status"] != "ok":
        return "target-accepts" if target["status"] == "ok" else "unsupported"
    if target["status"] != "ok":
        return "target-refused"
    return "match" if stock == target else "differ"


def acquire_result(args, stock, magic, version, messages):
    found = {"query": b"".join(map(n2c.encode, messages)).hex()}
    for side, path in (("reference", stock), ("target", args.socket)):
        if path:
            status, replies = exchange(path, magic, version, args.timeout, messages)
            found[side] = {"status": status, "replies": replies}
    found["verdict"] = reply_verdict(found)
    return found


def boundary_verdict(found, probe, compared):
    if compared:
        same = found["verdict"] in ("match", "unsupported")
        return "boundary-same" if same else "boundary-differ"
    answered = found["reference"]["status"] in ANSWERED + ("capped",)
    return "as-expected" if answered == (probe.expect == "answer") else "unexpected"


def wait_until(deadline, failure, attempt):
    """Try until it works or the deadline passes."""
    while True:
        try:
            return attempt()
        except (OSError, utxo.Bad) as error:
            if time.monotonic() > deadline:
                raise Failure(f"{failure}: {error}") from error
            time.sleep(1)


def run(args, document):
    env = os.environ
    stock = args.reference or env.get("REFERENCE_SOCKET")
    magic = args.magic if args.magic is not None else env.get("REFERENCE_MAGIC")
    network = env.get("REFERENCE_PROFILE")
    release_name = args.release or env.get("REFERENCE_NODE_RELEASE") or reference.NODE_RELEASES.get(network)
    if not stock or magic is None or not release_name:
        raise Failure("run it through tools/reference/reference.py, or give --reference, "
                      "--magic and --release")
    magic, release = int(magic), RELEASES[release_name]
    document.update(mode="compare" if args.socket else "reference", network=network,
                    release=release_name, magic=magic)
    results = document["results"]

    deadline = time.monotonic() + args.wait
    if args.socket:  # any handshake reply: the target listens
        offer = proposal(range(16, 24), magic, True)
        wait_until(deadline, "the target does not answer",
                   lambda: Session(args.socket, offer, args.timeout).socket.close())
    document["target_mode"] = "serve" if args.serve else "run"
    found, versions = handshakes(args, stock, magic, release)
    results += found
    document["versions"] = versions
    probed = [v for v in versions["reference"] if v in release.versions
              and (not args.socket or v in versions["target"])
              and (not args.version or v in args.version)]
    if not probed:
        raise Failure("no local version to probe on both sides")
    document["probed_versions"] = probed
    newest = max(probed)

    if args.point:
        point = point_argument(args.point)
    elif env.get("REFERENCE_TIP_SLOT"):
        point = [int(env["REFERENCE_TIP_SLOT"]), bytes.fromhex(env["REFERENCE_TIP_HASH"])]
    else:
        with connect(stock, magic, newest, args.timeout) as session:
            session.send(n2c.STATE_QUERY, [8])
            session.receive(n2c.STATE_QUERY)
            point = n2c.decode(session.query([3]))
    document["point"] = {"slot": point[0], "hash": point[1].hex()} if point else "origin"
    if args.socket:
        wait_until(deadline, "the target does not hold the point",
                   lambda: connect(args.socket, magic, newest, args.timeout, point).socket.close())

    def open_session():
        return connect(stock, magic, newest, args.timeout, point)

    with open_session() as session:
        era = n2c.decode(session.query([0, [2, [1]]]))
    document["era"] = ERAS[era]
    chain = chain_values(open_session, era)
    document["arguments"] = {name: [a.hex() if isinstance(a, bytes) else
                                    [x.hex() if isinstance(x, bytes) else x for x in a]
                                    for a in values] if name != "network" else values
                             for name, values in chain.items()}
    previous = previous_point(env)
    limit = args.limit << 20
    boundary = args.boundary or "boundary" in args.group

    for version in probed:
        for name, messages in acquisitions(version, point, previous):
            if selected(args, "acquire", name):
                results.append({"version": version, "group": "acquire", "name": name,
                                **acquire_result(args, stock, magic, version, messages)})
        links = [Link(path, magic, version, args.timeout, point) if path else None
                 for path in (stock, args.socket)]
        if era:
            document.setdefault("unsent", {})[version] = unsent(release, version, era)
        try:
            for probe in probes(release, version, era, chain, boundary):
                if not selected(args, probe.group, probe.name, probe.tag):
                    continue
                found = {"version": version, "group": probe.group, "name": probe.name,
                         "tag": probe.tag, "query": n2c.encode(probe.query).hex(),
                         **query_result(links, probe.query, limit, args.idle)}
                if probe.group == "boundary":
                    found["expect"] = probe.expect
                    found["verdict"] = boundary_verdict(found, probe, bool(args.socket))
                results.append(found)
        except Unreachable as error:  # the target no longer gives a session at the point
            if error.path != args.socket:
                raise
            results.append({"version": version, "group": "session", "name": "target",
                            "verdict": "target-refused",
                            "target": {"status": "failed", "detail": str(error)}})
        for link in links:
            if link:
                link.drop()


def ranges(numbers):
    """1,2,3,5 as 1-3,5."""
    spans = []
    for number in sorted(set(numbers)):
        if spans and number == spans[-1][1] + 1:
            spans[-1][1] = number
        else:
            spans.append([number, number])
    return ",".join(f"{a}" if a == b else f"{a}-{b}" for a, b in spans)


GOOD = ("match", "supported", "boundary-same", "as-expected", "serve-offer")


def describe(entry):
    """One line for a result that is not good, with the bytes of a difference."""
    text = entry["verdict"]
    if "offset" in entry:
        text += (f" at byte {entry['offset']} {entry['path']}, {entry['reference']['bytes']} B "
                 f"against {entry['target']['bytes']} B\n      reference {entry['reference_at']}"
                 f"\n      target    {entry['target_at']}")
        return text
    for side in ("reference", "target"):
        if side in entry:
            found = entry[side]
            detail = found.get("reply") or found.get("replies") or found.get("detail") or ""
            if isinstance(detail, list):
                detail = " ".join(detail)
            size = f" {found['bytes']} B" if found.get("bytes") else ""
            text += f"\n      {side} {found['status']}{size} {detail[:120]}".rstrip()
    return text


def report(document, show):
    """The summary lines of a finished or interrupted run."""
    results = document["results"]
    point = document.get("point")
    if isinstance(point, dict):
        point = f"slot {point['slot']}"
    header = (f"matrix: {document.get('network') or 'private chain'} node "
              f"{document.get('release')}, {document.get('mode')} run")
    lines = [header + (f", {document['era']} at {point}" if "era" in document else "")]
    if versions := document.get("versions"):
        unlisted = set(versions["reference"]) - set(RELEASES[document["release"]].versions)
        lines.append("versions: reference " + ranges(versions["reference"])
                     + (f"; target {ranges(versions['target']) or 'none'}"
                        if document["mode"] == "compare" else "")
                     + (f"; not of this release: {ranges(unlisted)}" if unlisted else ""))
    groups = {}
    for entry in results:
        key = "handshake" if entry["group"] == "handshake" else f"v{entry['version']}"
        counts = groups.setdefault(key, {})
        counts[entry["verdict"]] = counts.get(entry["verdict"], 0) + 1
    for key, counts in groups.items():
        lines.append(f"{key}: " + ", ".join(f"{n} {v}" for v, n in sorted(counts.items())))
    by_tag = {}
    for entry in results:
        if entry.get("tag") is not None and entry["group"] == "ledger":
            row = by_tag.setdefault(entry["tag"], {"name": NAMES[entry["tag"]], "verdicts": {}})
            row["verdicts"][entry["verdict"]] = row["verdicts"].get(entry["verdict"], 0) + 1
    document["by_tag"] = dict(sorted(by_tag.items()))
    if document.get("mode") == "reference":
        answered = {}
        for entry in results:
            if entry.get("tag") is not None and entry["group"] == "ledger" \
                    and entry["verdict"] == "supported":
                answered.setdefault(entry["version"], set()).add(entry["tag"])
        by_tags = {}
        for version, found in answered.items():
            by_tags.setdefault(ranges(found), []).append(version)
        for tags_text, found in by_tags.items():
            lines.append(f"era query tags answered at v{ranges(found)}: {tags_text}")
    elif by_tag:
        equal = [tag for tag, row in by_tag.items() if set(row["verdicts"]) == {"match"}]
        lines.append(f"era query tags equal: {ranges(equal) or 'none'}; not equal: "
                     + (ranges(set(by_tag) - set(equal)) or "none"))
    for field, text in (("trailing", "bytes after the CBOR item"),
                        ("short", "a result that ends before its CBOR item does")):
        quirk = {}
        for entry in results:
            if field in entry.get("reference", {}):
                quirk.setdefault(entry["name"], []).append(entry["version"])
        for name, found in quirk.items():
            lines.append(f"stock sends {text}: {name} v{ranges(found)}")
    problems = {}
    for entry in results:
        if entry["verdict"] in GOOD:
            continue
        name = "" if entry["group"] == "handshake" else entry["name"]
        key = (entry["group"], name, entry["verdict"], entry.get("offset"))
        problems.setdefault(key, []).append(entry)
    for (group, name, _, _), entries in list(problems.items())[:show]:
        versions = [e["version"] for e in entries if "version" in e]
        title = (f"handshake {','.join(e['name'] for e in entries)}" if group == "handshake"
                 else f"{group}/{name}" + (f" v{ranges(versions)}" if versions else ""))
        lines.append(f"  {title}: {describe(entries[0])}")
    if len(problems) > show:
        lines.append(f"  and {len(problems) - show} more (see --json)")
    totals = {}
    for entry in results:
        totals[entry["verdict"]] = totals.get(entry["verdict"], 0) + 1
    document["totals"] = totals
    lines.append(", ".join([f"total: {len(results)} probes",
                            *(f"{n} {v}" for v, n in sorted(totals.items()))]))
    return lines


def numbers(text):
    return [int(part) for part in text.split(",")]


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--socket", help="node-to-client socket of the target")
    parser.add_argument("--serve", action="store_true",
                        help="verify the extended Dingo-mode offer: pinned versions plus 23")
    parser.add_argument("--reference", help="reference socket (default REFERENCE_SOCKET)")
    parser.add_argument("--magic", type=int, help="default REFERENCE_MAGIC")
    parser.add_argument("--release", choices=sorted(RELEASES),
                        help="stock node release (default: that of REFERENCE_PROFILE)")
    parser.add_argument("--point", help="SLOT:HASH or origin (default: the reference tip)")
    parser.add_argument("--version", type=numbers, default=[], help="local versions, e.g. 16,23")
    parser.add_argument("--group", type=lambda t: t.split(","), default=[],
                        help="handshake,acquire,top,hfc,ledger,mismatch,boundary")
    parser.add_argument("--tag", type=numbers, default=[], help="era query tags, e.g. 6,10,15")
    parser.add_argument("--skip-tag", type=numbers, default=[], help="e.g. 7,8,12")
    parser.add_argument("--only", help="regular expression on GROUP/NAME")
    parser.add_argument("--boundary", action="store_true",
                        help="also what the release does not support, reported apart")
    parser.add_argument("--limit", type=int, default=256, help="MiB of one result")
    parser.add_argument("--timeout", type=float, default=300, help="seconds without data")
    parser.add_argument("--idle", type=float, default=30,
                        help="seconds of silence that end a result already begun")
    parser.add_argument("--wait", type=float, default=600,
                        help="seconds for the target to hold the point")
    parser.add_argument("--json", help="write every result there, - for standard output")
    parser.add_argument("--show", type=int, default=40, help="differences in the summary")
    args = parser.parse_args(argv)
    if args.serve and not args.socket:
        parser.error("--serve requires --socket")
    document = {"schema": "marrow-lsq-matrix/1", "results": []}
    status = 0
    try:
        run(args, document)
    except (Failure, OSError, utxo.Bad, KeyError, ValueError) as error:
        print(f"matrix: failed: {error}", file=sys.stderr)
        document["failure"] = str(error)
        status = 2
    out = sys.stderr if args.json == "-" else sys.stdout
    if "mode" in document:
        print("\n".join(report(document, args.show)), file=out)
    if args.json == "-":
        json.dump(document, sys.stdout, indent=1)
        print()
    elif args.json:
        path = Path(args.json)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document, indent=1) + "\n")
    if not status and (not document["results"]
                       or any(e["verdict"] not in GOOD for e in document["results"])):
        status = 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
