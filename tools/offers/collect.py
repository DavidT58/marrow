#!/usr/bin/env python3
"""Record what the pinned cardano-node releases offer and answer on their two protocol sides.

    collect.py [--out DIR] [--work DIR] [PROFILE...]

For each profile of fixtures/profiles/manifest.json this starts the profile's own node release at
origin (empty database) with the pinned configuration and genesis files, in a private user and
network namespace with loopback only. The published topology is replaced by one without any peer.
It then asks both sides for their version table, negotiates each listed version, sends the first
messages of the mini-protocols and tries the refusal paths. A second run with
ExperimentalProtocolsEnabled records the tables that the release does not offer by default. The
request and reply messages go to DIR/<profile>.json (default fixtures/offers), without mux
headers, times or paths, so that two runs write the same bytes. pkg/offercheck verifies them with
the Marrow codecs.

Inputs are read only from $MARROW_CACHE/profiles (scripts/profiles.sh fetches them; the release
archives come from `bash scripts/profiles.sh reference`). Node binaries are unpacked into --work
(default /tmp/marrow-offers), which also holds the node's database while it runs.
"""
import argparse
import concurrent.futures
import ctypes
import fractions
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "reference"))
import reference  # noqa: E402  (the lab's namespace command and configuration rewrite)

MANIFEST = ROOT / "fixtures" / "profiles" / "manifest.json"
NETNS_MARK = "MARROW_OFFERS_NETNS"
FIRST_PORT = 3001  # one port per profile, so that the profiles can run side by side
LIMIT = 64 * 1024  # one recorded message
LOCAL_BIT = 0x8000

# Mini-protocol numbers.
HANDSHAKE, BLOCK_FETCH, TX_SUBMISSION, KEEP_ALIVE = 0, 3, 4, 8
CHAIN_SYNC, LOCAL_CHAIN_SYNC, LOCAL_STATE_QUERY, LOCAL_TX_MONITOR = 2, 5, 7, 9

# The versions whose data pkg/handshake writes (node-to-client numbers carry bit 15 on the wire).
MARROW_PEER = [14, 15]
MARROW_LOCAL = list(range(16, 24))
# LocalTxMonitor GetMeasures and the DebugLedgerConfig query start at this local version.
MEASURES_VERSION = 20

ORIGIN = []
NOWHERE = [1, bytes(32)]  # a point that no chain holds


class Failure(Exception):
    pass


# CBOR for the message boundaries and the handshake tables. The node writes the replies; Marrow's
# own codecs verify them in pkg/offercheck.

class Incomplete(Exception):
    pass


class Indefinite(list):
    """An array that is written with indefinite length, as the reference writes some."""


def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << 8 * size:
            return bytes([major << 5 | info]) + value.to_bytes(size)
    raise ValueError(value)


def encode(item):
    if item is False:
        return b"\xf4"
    if item is True:
        return b"\xf5"
    if item is None:
        return b"\xf6"
    if isinstance(item, int):
        return head(0, item) if item >= 0 else head(1, -1 - item)
    if isinstance(item, bytes):
        return head(2, len(item)) + item
    if isinstance(item, str):
        return head(3, len(item.encode())) + item.encode()
    if isinstance(item, Indefinite):
        return b"\x9f" + b"".join(map(encode, item)) + b"\xff"
    if isinstance(item, list):
        return head(4, len(item)) + b"".join(map(encode, item))
    if isinstance(item, dict):
        return head(5, len(item)) + b"".join(encode(k) + encode(v) for k, v in item.items())
    raise TypeError(item)


def decode(data, at=0):
    """(item, end). Raises Incomplete when the item needs more bytes."""
    if at >= len(data):
        raise Incomplete
    major, info = data[at] >> 5, data[at] & 31
    at += 1
    value = info
    if 24 <= info <= 27:
        size = 1 << (info - 24)
        if at + size > len(data):
            raise Incomplete
        value = int.from_bytes(data[at:at + size])
        at += size
    elif info > 27:
        if info != 31 or major not in (2, 3, 4, 5):
            raise Failure(f"unreadable CBOR head {data[at - 1]:#x}")
        value = None
    if major == 0:
        return value, at
    if major == 1:
        return -1 - value, at
    if major in (2, 3):
        if value is None:
            raise Failure("indefinite string")
        if at + value > len(data):
            raise Incomplete
        chunk = data[at:at + value]
        return (chunk if major == 2 else chunk.decode()), at + value
    if major in (4, 5):
        items = []
        count = None if value is None else value * (1 if major == 4 else 2)
        while True:
            if count is None:
                if at >= len(data):
                    raise Incomplete
                if data[at] == 0xff:
                    at += 1
                    break
            elif len(items) == count:
                break
            item, at = decode(data, at)
            items.append(item)
        if major == 4:
            return items, at
        return dict(zip(items[::2], items[1::2])), at
    if major == 6:
        item, at = decode(data, at)
        return ("tag", value, item), at
    if info in (20, 21):
        return info == 21, at
    if info == 22:
        return None, at
    raise Failure(f"unreadable simple value {info}")


class Closed(Exception):
    """The node closed the connection."""


class Session:
    """One connection. Records each message that it sends and the reply that answers it."""

    def __init__(self, sock):
        self.sock = sock
        self.sock.settimeout(20)
        self.pending = {}
        self.raw = b""
        self.exchanges = []

    def segment(self):
        while len(self.raw) < 8 or len(self.raw) < 8 + int.from_bytes(self.raw[6:8]):
            try:
                chunk = self.sock.recv(65536)
            except ConnectionResetError:
                chunk = b""
            if not chunk:
                if self.raw:
                    raise Failure("the node closed inside a segment")
                raise Closed
            self.raw += chunk
        number = int.from_bytes(self.raw[4:6])
        length = int.from_bytes(self.raw[6:8])
        payload, self.raw = self.raw[8:8 + length], self.raw[8 + length:]
        return number, payload

    def message(self, protocol):
        """The next complete message that the node sends on `protocol`."""
        while True:
            buffered = self.pending.get(protocol, b"")
            if buffered:
                try:
                    _, end = decode(buffered)
                except Incomplete:
                    pass
                else:
                    self.pending[protocol] = buffered[end:]
                    return buffered[:end]
            number, payload = self.segment()
            if not number & 0x8000 or number & 0x7fff != protocol:
                raise Failure(f"unexpected segment of mini-protocol {number & 0x7fff} "
                              f"(responder {bool(number & 0x8000)}) while waiting for {protocol}: "
                              f"{payload.hex()}")
            self.pending[protocol] = self.pending.get(protocol, b"") + payload
            if len(self.pending[protocol]) > LIMIT:
                raise Failure(f"a message of mini-protocol {protocol} is over {LIMIT} bytes")

    def write(self, protocol, data):
        self.sock.sendall(struct.pack(">IHH", 0, protocol, len(data)) + data)

    def turn(self, protocol, message, reply=True):
        """Send `message` (CBOR item or raw bytes) and record the reply, or that none follows."""
        data = message if isinstance(message, bytes) else encode(message)
        self.write(protocol, data)
        record = {"protocol": protocol, "send": data.hex()}
        self.exchanges.append(record)
        if not reply:
            return None
        answer = self.message(protocol)
        record["receive"] = answer.hex()
        return decode(answer)[0]

    def receive(self, protocol):
        """Record one further message of a reply, such as a streamed block."""
        answer = self.message(protocol)
        self.exchanges.append({"protocol": protocol, "receive": answer.hex()})
        return decode(answer)[0]

    def refused(self, protocol, message):
        """Send `message` and require that the node closes without any reply."""
        data = message if isinstance(message, bytes) else encode(message)
        self.write(protocol, data)
        self.exchanges.append({"protocol": protocol, "send": data.hex()})
        try:
            raise Failure(f"the node answered {self.segment()[1].hex()} to {data.hex()}")
        except Closed:
            pass

    def closed(self):
        """Require that the node closes: "closed" at once, or "closed-late" after the about 20 s
        that the legacy (non-P2P) stack holds a connection after a version table."""
        for patience, end in ((5, "closed"), (60, "closed-late")):
            self.sock.settimeout(patience)
            try:
                extra = self.segment()
            except Closed:
                return end
            except TimeoutError:
                continue
            raise Failure(f"the node did not close: {extra}")
        raise Failure("the node did not close")


class Probe:
    """All connections of one profile."""

    def __init__(self, run, magic, port):
        self.run = run
        self.magic = magic
        self.port = port
        self.connections = []

    def open(self, side):
        if side == "node-to-node":
            sock = socket.create_connection(("127.0.0.1", self.port), timeout=20)
        else:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.connect(str(self.run / "node.socket"))
        return Session(sock)

    def record(self, side, name, script, **facts):
        session = self.open(side)
        started = time.monotonic()
        try:
            facts["end"] = script(session) or "open"
        except Closed:
            raise Failure(f"{side} {name}: the node closed early after {session.exchanges}")
        except (Failure, OSError) as error:
            raise Failure(f"{side} {name}: {error} after {session.exchanges}") from error
        finally:
            session.sock.close()
        if time.monotonic() - started > 1:
            print(f"{side} {name} took {time.monotonic() - started:.1f} s", file=sys.stderr, flush=True)
        self.connections.append({"side": side, "name": name, **facts,
                                 "exchanges": session.exchanges})
        return session.exchanges

    def data(self, side, magic=None, initiator_only=True, sharing=0, query=False):
        magic = self.magic if magic is None else magic
        if side == "node-to-node":
            return [magic, initiator_only, sharing, query]
        return [magic, query]

    def number(self, side, version):
        return version if side == "node-to-node" else version | LOCAL_BIT

    def proposal(self, side, versions, **data):
        return [0, {self.number(side, v): self.data(side, **data) for v in versions}]

    def table(self, side, versions, name="query"):
        """The node's own version table: wire number to version data."""
        def script(session):
            answer = session.turn(HANDSHAKE, self.proposal(side, versions, query=True))
            if answer[0] != 3:
                raise Failure(f"no table: {answer}")
            return session.closed()
        exchanges = self.record(side, name, script)
        return decode(bytes.fromhex(exchanges[0]["receive"]))[0][1]

    def answer(self, side, name, message, **facts):
        """One handshake message that the node answers and then closes on (a refusal)."""
        def script(session):
            session.turn(HANDSHAKE, message)
            return session.closed()
        self.record(side, name, script, **facts)

    def silent(self, side, name, message):
        def script(session):
            session.refused(HANDSHAKE, message)
            return "closed"
        self.record(side, name, script)

    def negotiate(self, session, side, versions, **data):
        answer = session.turn(HANDSHAKE, self.proposal(side, versions, **data))
        if answer[0] != 1:
            raise Failure(f"no acceptance: {answer}")
        return answer[1]

    def shaped(self, side, version, table):
        """Version data as the node writes it for `version`: earlier versions have fewer fields."""
        theirs = table[self.number(side, version)]
        if isinstance(theirs, int):
            return self.magic
        ours = self.data(side)
        return ours[:len(theirs)]

    def follow(self, session, protocol):
        """RequestNext until the server has no further block."""
        session.turn(protocol, [0])  # roll back to the intersection
        if session.turn(protocol, [0])[0] == 2:  # the block at the tip
            session.turn(protocol, [0])  # await reply

    def peer_version(self, version, table):
        """The first messages of KeepAlive, ChainSync and BlockFetch."""
        def script(session):
            data = self.shaped("node-to-node", version, table)
            answer = session.turn(HANDSHAKE, [0, {version: data}])
            if answer[0] != 1:
                raise Failure(f"no acceptance: {answer}")
            session.turn(KEEP_ALIVE, [0, 0x1234])
            tip = session.turn(CHAIN_SYNC, [4, Indefinite([ORIGIN])])[2]
            self.follow(session, CHAIN_SYNC)
            session.turn(BLOCK_FETCH, [0, NOWHERE, NOWHERE])  # no blocks
            if tip[0]:  # the genesis epoch boundary block, which the node adds at origin
                session.turn(BLOCK_FETCH, [0, tip[0], tip[0]])
                session.receive(BLOCK_FETCH)  # the block
                session.receive(BLOCK_FETCH)  # batch done
        self.record("node-to-node", f"version-{version}", script, version=version)

    def local_version(self, version, table):
        """The first messages of LocalStateQuery, LocalTxMonitor and local ChainSync. A version
        that Marrow does not offer gets the system start and the chain only."""
        def script(session):
            data = self.shaped("node-to-client", version, table)
            answer = session.turn(HANDSHAKE, [0, {version | LOCAL_BIT: data}])
            if answer[0] != 1:
                raise Failure(f"no acceptance: {answer}")
            session.turn(LOCAL_STATE_QUERY, [8])  # acquire the volatile tip
            session.turn(LOCAL_STATE_QUERY, [3, [1]])  # SystemStart
            if version >= MARROW_LOCAL[0]:
                self.local_state(session, version)
            else:
                session.turn(LOCAL_STATE_QUERY, [5], reply=False)
            session.turn(LOCAL_CHAIN_SYNC, [4, Indefinite([ORIGIN])])
            self.follow(session, LOCAL_CHAIN_SYNC)
        self.record("node-to-client", f"version-{version}", script, version=version)

    def local_state(self, session, version):
        """The rest of LocalStateQuery and one LocalTxMonitor snapshot."""
        session.turn(LOCAL_STATE_QUERY, [3, [3]])  # ChainPoint
        session.turn(LOCAL_STATE_QUERY, [3, [2]])  # ChainBlockNo
        era = session.turn(LOCAL_STATE_QUERY, [3, [0, [2, [1]]]])[1]  # CurrentEra
        session.turn(LOCAL_STATE_QUERY, [3, [0, [2, [0]]]])  # era history
        session.turn(LOCAL_STATE_QUERY, [5], reply=False)
        session.turn(LOCAL_STATE_QUERY, [0, NOWHERE])  # acquire an unknown point
        tx_id = [era, [0, bytes(32)]] if era == 0 else [era, bytes(32)]
        session.turn(LOCAL_TX_MONITOR, [1])  # acquire a mempool snapshot
        session.turn(LOCAL_TX_MONITOR, [9])  # GetSizes
        session.turn(LOCAL_TX_MONITOR, [7, tx_id])  # HasTx
        session.turn(LOCAL_TX_MONITOR, [5])  # NextTx
        if version >= MEASURES_VERSION:
            session.turn(LOCAL_TX_MONITOR, [11])  # GetMeasures
        session.turn(LOCAL_TX_MONITOR, [3], reply=False)

    def gated(self, version):
        """What a version before MEASURES_VERSION does with a message that it does not have."""
        def measures(session):
            self.negotiate(session, "node-to-client", [version])
            session.turn(LOCAL_TX_MONITOR, [1])
            session.refused(LOCAL_TX_MONITOR, [11])
            return "closed"

        def ledger_config(session):
            self.negotiate(session, "node-to-client", [version])
            session.turn(LOCAL_STATE_QUERY, [8])
            session.refused(LOCAL_STATE_QUERY, [3, [4]])
            return "closed"
        self.record("node-to-client", f"measures-{version}", measures, version=version)
        self.record("node-to-client", f"ledger-config-{version}", ledger_config, version=version)

    def submission(self, version, table):
        """Open a TxSubmission2 session: MsgInit now, the node's first request later. Stock
        waits about 60 s before it asks."""
        session = self.open("node-to-node")
        data = self.shaped("node-to-node", version, table)
        if session.turn(HANDSHAKE, [0, {version: data}])[0] != 1:
            raise Failure("no acceptance")
        session.turn(TX_SUBMISSION, [6], reply=False)

        def finish():
            session.sock.settimeout(120)
            session.receive(TX_SUBMISSION)
            session.sock.close()
            self.connections.append({"side": "node-to-node", "name": "tx-submission",
                                     "end": "open", "version": version,
                                     "exchanges": session.exchanges})
        return finish

    def done(self, side, version, table):
        """Whether the connection survives MsgDone of one mini-protocol."""
        def script(session):
            data = self.shaped(side, version, table)
            session.turn(HANDSHAKE, [0, {self.number(side, version): data}])
            if side == "node-to-node":
                session.turn(KEEP_ALIVE, [2], reply=False)
                protocol, then = CHAIN_SYNC, [4, Indefinite([ORIGIN])]
            else:
                session.turn(LOCAL_STATE_QUERY, [7], reply=False)
                protocol, then = LOCAL_TX_MONITOR, [1]
            session.sock.settimeout(3)
            try:
                extra = session.segment()
            except Closed:
                return "closed"
            except TimeoutError:
                session.sock.settimeout(20)
                session.turn(protocol, then)
                return "open"
            raise Failure(f"unexpected {extra} after MsgDone")
        self.record(side, "done", script, version=version)

    def accepted(self, side, name, versions, **data):
        def script(session):
            self.negotiate(session, side, versions, **data)
            return "open"
        self.record(side, name, script)


def profile_versions(table, side):
    """The version numbers of a node's table without the local bit."""
    return [number & ~LOCAL_BIT for number in table] if side == "node-to-client" else list(table)


def refusals(probe, side, versions):
    """Refusal and error paths of one side."""
    top = max(versions)
    other = "node-to-client" if side == "node-to-node" else "node-to-node"
    marrow_other = MARROW_LOCAL if other == "node-to-client" else MARROW_PEER
    probe.answer(side, "wrong-magic", probe.proposal(side, [top], magic=probe.magic + 1))
    probe.answer(side, "wrong-magic-query",
                 probe.proposal(side, [top], magic=probe.magic + 1, query=True))
    probe.answer(side, "unknown-version", probe.proposal(side, [99]))
    # The lowest version that this side of Marrow offers and the node does not.
    marrow = MARROW_PEER if side == "node-to-node" else MARROW_LOCAL
    missing = [v for v in marrow if v not in versions]
    if missing:
        probe.answer(side, "unreleased-version", probe.proposal(side, missing), versions=missing)
    probe.answer(side, "old-version", [0, {probe.number(side, 1): probe.magic}])
    # The first version of this side that the release holds back as experimental.
    later = 16 if side == "node-to-node" else 24
    data = [probe.magic, True, 0, False, False] if side == "node-to-node" else [probe.magic, False]
    probe.answer(side, "experimental-version", [0, {probe.number(side, later): data}])
    bad = [probe.magic, True] if side == "node-to-node" else probe.magic
    probe.answer(side, "bad-data", [0, {probe.number(side, top): bad}])
    probe.answer(side, "other-side", probe.proposal(other, marrow_other))
    probe.silent(side, "not-a-proposal", [1, probe.number(side, top), probe.data(side)])
    probe.silent(side, "not-cbor", b"\xff\xff")


def trace(name, run, magic, port):
    probe = Probe(run, magic, port)
    peers = probe.table("node-to-node", MARROW_PEER)
    peer_versions = profile_versions(peers, "node-to-node")
    print(f"{name}: node-to-node table {peers}", file=sys.stderr, flush=True)
    finish_submission = probe.submission(max(v for v in peer_versions if v in MARROW_PEER), peers)
    for version in peer_versions:
        probe.peer_version(version, peers)
    probe.accepted("node-to-node", "marrow-offer", MARROW_PEER)
    probe.accepted("node-to-node", "duplex", [max(peer_versions)], initiator_only=False)
    probe.accepted("node-to-node", "peer-sharing", [max(peer_versions)], sharing=1)
    probe.done("node-to-node", max(peer_versions), peers)
    refusals(probe, "node-to-node", peer_versions)

    locals_ = probe.table("node-to-client", MARROW_LOCAL)
    local_versions = profile_versions(locals_, "node-to-client")
    print(f"{name}: node-to-client versions {local_versions}, data of the first and the last "
          f"{locals_[local_versions[0] | LOCAL_BIT]} {locals_[local_versions[-1] | LOCAL_BIT]}",
          file=sys.stderr, flush=True)
    for version in local_versions:
        probe.local_version(version, locals_)
    for version in local_versions:
        if MARROW_LOCAL[0] <= version < MEASURES_VERSION:
            probe.gated(version)
    probe.accepted("node-to-client", "marrow-offer", MARROW_LOCAL)
    probe.done("node-to-client", max(local_versions), locals_)
    refusals(probe, "node-to-client", local_versions)
    finish_submission()
    return probe.connections


def experimental(run, magic, port, connections):
    """The tables of the same release with ExperimentalProtocolsEnabled, and the acceptance of
    each version that the released table lacks."""
    released = {}
    for c in connections:
        if c["name"] == "query":
            released[c["side"]] = decode(bytes.fromhex(c["exchanges"][0]["receive"]))[0][1]
    probe = Probe(run, magic, port)
    for side, versions in (("node-to-node", MARROW_PEER), ("node-to-client", MARROW_LOCAL)):
        table = probe.table(side, versions, name="experimental-query")
        for number, data in table.items():
            if number in released[side]:
                continue

            def script(session, number=number, data=data):
                ours = [data[0], True, *data[2:]] if side == "node-to-node" else data
                if session.turn(HANDSHAKE, [0, {number: ours}])[0] != 1:
                    raise Failure(f"no acceptance of {number}")
                if side == "node-to-node":
                    session.turn(KEEP_ALIVE, [0, 0x1234])
            version = number & ~LOCAL_BIT
            probe.record(side, f"experimental-{version}", script, version=version)
    return probe.connections


def verified(path, pin):
    if path.stat().st_size != pin["bytes"] or reference.sha256(path) != pin["sha256"]:
        raise Failure(f"{path} is not the pinned input")
    return path


def node_binary(manifest, cache, work, version):
    release = next(r for r in manifest["releases"] if r["node"] == version)
    pin = release["linux_x86_64"]
    target = work / "bin" / f"{version}-{pin['sha256'][:12]}" / "cardano-node"
    if not target.is_file():
        archive = verified(cache / "releases" / pin["url"].rsplit("/", 1)[1], pin)
        target.parent.mkdir(parents=True, exist_ok=True)
        part = target.with_name("cardano-node.part")
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                if member.name.removeprefix("./") == "bin/cardano-node":
                    with tar.extractfile(member) as source, open(part, "wb") as out:
                        shutil.copyfileobj(source, out, 1 << 20)
                    break
            else:
                raise Failure(f"{archive} has no bin/cardano-node")
        part.chmod(0o755)
        part.replace(target)
    return target, release


def settings(path):
    """What the published configuration says about protocol versions. These caps are not the
    offers of the handshake: the release and ExperimentalProtocolsEnabled decide those."""
    text = path.read_text()
    keys = ("LastKnownBlockVersion-Major", "LastKnownBlockVersion-Minor",
            "MaxKnownMajorProtocolVersion", "MinNodeVersion", "ExperimentalProtocolsEnabled",
            "ConsensusMode", "EnableP2P")
    if path.suffix == ".json":
        parsed = json.loads(text)
        flat = dict(parsed.get("Configuration", {}).get("Consensus", {}))
        flat.update(parsed)
        return {key: flat[key] for key in keys if key in flat}
    found = {}
    for line in text.splitlines():
        key, colon, value = line.partition(":")
        if colon and key in keys:
            value = value.strip()
            if value.lower() in ("true", "false"):
                found[key] = value.lower() == "true"
            else:
                found[key] = int(value) if value.isdigit() else value
    return found


def prepare(run, cache, profile, experimental=False):
    """Copy the pinned configuration into `run` and replace the peers and the monitoring."""
    source = cache / profile["name"]
    pins = [*profile["genesis"].values(), profile["config"]]
    pins += [profile[k] for k in ("checkpoints",) if k in profile]
    config = run / "config"
    inputs = {}
    for pin in pins:
        path = config / pin["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(verified(source / pin["path"], pin), path)
        inputs[pin["path"]] = pin["sha256"]
    published = config / profile["config"]["path"]
    text = published.read_text()
    if published.suffix == ".json":
        parsed = json.loads(text)
        parsed["Configuration"]["HermodTracing"] = {"TraceOptions": {"": {
            "backends": ["Stdout HumanFormatUncoloured"], "severity": "Notice"}}}
        if experimental:
            parsed["Configuration"]["ExperimentalProtocolsEnabled"] = True
        published.write_text(json.dumps(parsed, indent=1))
        p2p, replaced = True, ["Configuration.HermodTracing"]
    else:
        rewritten = reference.lab_config(text)
        if experimental:
            rewritten = "".join(line for line in rewritten.splitlines(keepends=True)
                                if not line.startswith("ExperimentalProtocolsEnabled:"))
            rewritten += "ExperimentalProtocolsEnabled: True\n"
        published.write_text(rewritten)
        p2p = "EnableP2P: True" in text
        replaced = sorted(reference.REPLACED_KEYS)
    # No peers at all. A `bootstrapPeers` key, even empty, turns bootstrap mode on in 10.1.4,
    # which then refuses a topology without a trusted peer.
    topology = ({"localRoots": [], "publicRoots": [], "useLedgerAfterSlot": -1} if p2p
                else {"Producers": []})
    (run / "topology.json").write_text(json.dumps(topology) + "\n")
    lab = {"database": "empty (origin)", "topology": topology, "replaced_config_keys": replaced,
           "published_settings": settings(source / profile["config"]["path"])}
    return published, inputs, lab


def start_node(node, run, config, port):
    """The node shuts down cleanly when the returned pipe end closes."""
    reader, writer = os.pipe()
    with open(run / "node.log", "wb") as out:
        process = subprocess.Popen(
            [node, "run", "--config", config, "--topology", run / "topology.json",
             "--database-path", run / "db", "--socket-path", run / "node.socket",
             "--host-addr", "127.0.0.1", "--port", str(port), "--shutdown-ipc", str(reader)],
            cwd=config.parent, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
            pass_fds=(reader,), start_new_session=True)
    os.close(reader)
    return process, writer


def stop_node(process, writer):
    os.close(writer)
    try:
        process.wait(timeout=60)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def wait_listening(process, run, port, timeout=180):
    deadline = time.monotonic() + timeout
    while True:
        if process.poll() is not None:
            raise Failure(f"the node stopped with status {process.returncode}")
        if (run / "node.socket").exists():
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    return
            except OSError:
                pass
        if time.monotonic() > deadline:
            raise Failure(f"the node did not listen within {timeout} s")
        time.sleep(0.1)


def genesis_facts(run, profile):
    """Values of the pinned genesis files that the node's answers must agree with."""
    config = run / "config"
    byron = json.loads((config / profile["genesis"]["byron"]["path"]).read_text())
    shelley = json.loads((config / profile["genesis"]["shelley"]["path"]).read_text())
    coefficient = fractions.Fraction(str(shelley["activeSlotsCoeff"]))
    return {
        "byron_hash": profile["genesis"]["byron"]["hash"],
        "byron_start_time": byron["startTime"],
        "system_start": shelley["systemStart"],
        "byron_k": byron["protocolConsts"]["k"],
        "byron_slot_ms": int(byron["blockVersionData"]["slotDuration"]),
        "shelley_k": shelley["securityParam"],
        "active_slots_coeff": [coefficient.numerator, coefficient.denominator],
        "shelley_epoch_slots": shelley["epochLength"],
        "shelley_slot_seconds": shelley["slotLength"],
        "hard_fork_epochs": profile["hard_fork_epochs"],
    }


def with_node(binary, cache, profile, work, experimental_config, port, record):
    """Start the node on a fresh database, run record(run) and stop it."""
    run = Path(tempfile.mkdtemp(prefix=f"{profile['name']}.", dir=work))
    process = writer = None
    try:
        config, inputs, lab = prepare(run, cache, profile, experimental_config)
        process, writer = start_node(binary, run, config, port)
        wait_listening(process, run, port)
        result = record(run)
        if process.poll() is not None:
            raise Failure(f"the node stopped with status {process.returncode}")
        return inputs, lab, result
    except (Failure, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        if (run / "node.log").is_file():
            tail = (run / "node.log").read_text(errors="replace").splitlines()[-40:]
            print("\n".join(tail), file=sys.stderr)
        raise Failure(f"{profile['name']}: {error}") from error
    finally:
        if process:
            stop_node(process, writer)
        shutil.rmtree(run)


def capture(manifest, profile, cache, work, port):
    name, version = profile["name"], profile["reference"]["node"]
    binary, release = node_binary(manifest, cache, work, version)
    magic = profile["network_magic"]

    def released(run):
        return trace(name, run, magic, port), genesis_facts(run, profile)

    inputs, lab, (connections, facts) = with_node(binary, cache, profile, work, False, port,
                                                  released)
    *_, more = with_node(binary, cache, profile, work, True, port,
                         lambda run: experimental(run, magic, port, connections))
    source = profile["source"]
    return {
        "schema": "marrow-offers/1",
        "profile": name,
        "network_magic": magic,
        "node": {"release": version, "commit": release["commit"],
                 "archive_sha256": release["linux_x86_64"]["sha256"]},
        "source": {key: source[key] for key in ("repository", "commit", "directory")},
        "inputs_sha256": inputs,
        "lab": lab,
        "genesis": facts,
        "connections": connections + more,
    }


def render(fixture):
    """JSON with one exchange per line."""
    def value(item, indent):
        inner = indent + " "
        if isinstance(item, dict) and item and "protocol" not in item:
            rows = [f"{inner}{json.dumps(k)}: {value(v, inner)}" for k, v in item.items()]
            return "{\n" + ",\n".join(rows) + f"\n{indent}}}"
        if isinstance(item, list) and any(isinstance(i, dict) for i in item):
            return "[\n" + ",\n".join(inner + value(i, inner) for i in item) + f"\n{indent}]"
        return json.dumps(item)
    return value(fixture, "") + "\n"


def main(argv):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=ROOT / "fixtures" / "offers")
    parser.add_argument("--work", type=Path, default=Path("/tmp/marrow-offers"))
    parser.add_argument("profile", nargs="*")
    args = parser.parse_args(argv)
    manifest = json.loads(MANIFEST.read_bytes())
    names = args.profile or [p["name"] for p in manifest["profiles"]]
    cache = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0") / "profiles"
    if os.environ.get(NETNS_MARK) != "1":
        if subprocess.run([*reference.UNSHARE, "true"]).returncode:
            raise Failure("cannot make a private user and network namespace")
        os.execvpe("unshare", [*reference.UNSHARE, "--", sys.executable,
                               os.path.abspath(__file__), *argv],
                   dict(os.environ, **{NETNS_MARK: "1"}))
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    ctypes.CDLL(None).prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL: the node gets none
    args.work.mkdir(parents=True, exist_ok=True)
    args.out.mkdir(parents=True, exist_ok=True)
    profiles = [next(p for p in manifest["profiles"] if p["name"] == name) for name in names]
    for profile in profiles:  # unpack each release once, before the threads share it
        node_binary(manifest, cache, args.work, profile["reference"]["node"])

    def one(job):
        number, profile = job
        started = time.monotonic()
        fixture = capture(manifest, profile, cache, args.work, FIRST_PORT + number)
        text = render(fixture)
        if json.loads(text) != fixture:
            raise Failure("the rendering changes the fixture")
        (args.out / f"{profile['name']}.json").write_text(text)
        return (f"{profile['name']}: node {fixture['node']['release']}, "
                f"{len(fixture['connections'])} connections, {len(text)} bytes, "
                f"{time.monotonic() - started:.1f} s")

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(profiles)) as pool:
        for line in pool.map(one, enumerate(profiles)):
            print(line, flush=True)
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        sys.exit(main(sys.argv[1:]))
    except Failure as error:
        print(f"offers: {error}", file=sys.stderr)
        sys.exit(1)
