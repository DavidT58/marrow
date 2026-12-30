#!/usr/bin/env python3
"""Record what cardano-node 10.1.4 does with the node-to-client versions 9 to 15, and with 16
and 18 for comparison, on a closed Prime chain. Run it as the COMMAND of the reference lab, from
the repository root:

    python3 tools/reference/reference.py --network prime-testnet \\
        --source "$HOME/prime-lab/testnet/src-db" --chunks 2 -- \\
        python3 fixtures/legacyversions/capture.py fixtures/legacyversions/prime-testnet.json

Each connection starts with a handshake. It records each message and the reply, or that the node
closed the connection instead. A connection that the node closes ends its session; the next query
of that version uses a new one. pkg/offercheck checks the handshake and LocalStateQuery sessions
against Marrow. The "monitor", "submit-", "pool-" and "chain" sessions show which versions can use
LocalTxMonitor, LocalTxSubmission and local ChainSync; pkg/poolwire replays the transaction ones.
No key signs anything: the refused transaction is one of fixtures/rejecttx, and the pooled one is
the first payment of the Prime testnet chain (fixtures/admission), which is valid at the tip.
"""
import ast
import hashlib
import json
import os
import socket
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "state"))
import n2c  # noqa: E402

HANDSHAKE, CHAIN_SYNC, SUBMISSION, STATE_QUERY, MONITOR = 0, 5, 6, 7, 9
LOCAL = 0x8000
NOWHERE = [1, bytes(32)]  # a point that no chain holds
ALONZO, BABBAGE, CONWAY, DIJKSTRA = 4, 5, 6, 7


def era_query(era, query):
    return [3, [0, [0, [era, query]]]]


QUERIES = [
    ("system-start", [3, [1]]),
    ("block-number", [3, [2]]),
    ("chain-point", [3, [3]]),
    ("current-era", [3, [0, [2, [1]]]]),
    ("era-history", [3, [0, [2, [0]]]]),
    ("start-babbage", [3, [0, [1, [0], BABBAGE]]]),
    ("start-conway", [3, [0, [1, [0], CONWAY]]]),
    ("alonzo-epoch", era_query(ALONZO, [1])),
    ("babbage-tip", era_query(BABBAGE, [0])),
    ("babbage-epoch", era_query(BABBAGE, [1])),
    ("babbage-parameters", era_query(BABBAGE, [3])),
    ("babbage-reward-info-pools", era_query(BABBAGE, [18])),
    ("babbage-pool-distribution", era_query(BABBAGE, [21, []])),
    ("babbage-stake-deposits", era_query(BABBAGE, [22, frozenset()])),
    ("babbage-account-state", era_query(BABBAGE, [29])),
    ("conway-epoch", era_query(CONWAY, [1])),
    ("babbage-parameters-cbor", era_query(BABBAGE, [9, [3]])),
]


class Closed(Exception):
    pass


class Connection:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(30)
        self.sock.connect(str(path))
        self.buffers = {}
        self.exchanges = []

    def exactly(self, size):
        data = bytearray()
        while len(data) < size:
            chunk = self.sock.recv(size - len(data))
            if not chunk:
                raise Closed
            data += chunk
        return data

    def receive(self, protocol):
        """The next reply: its first item, and whatever follows it in the same segment. Node 10.1.4
        writes some legacy results with a list header one short, so one item is left over."""
        buffer = self.buffers.setdefault(protocol, bytearray())
        scanner = n2c.Scanner()
        while scanner.end(buffer) is None:
            _, number, size = struct.unpack(">IHH", self.exactly(8))
            if not number & LOCAL:
                raise ValueError(f"segment of the initiator side: {number:#x}")
            self.buffers.setdefault(number & ~LOCAL, bytearray()).extend(self.exactly(size))
        message = bytes(buffer)
        buffer.clear()
        return message

    def turn(self, protocol, message, reply=True):
        """Send one message and record its reply. None: the node closed the connection."""
        data = message if isinstance(message, bytes) else n2c.encode(message)
        record = {"protocol": protocol, "send": data.hex()}
        self.exchanges.append(record)
        try:
            self.sock.sendall(struct.pack(">IHH", 0, protocol, len(data)) + data)
            if not reply:
                return b""
            answer = self.receive(protocol)
        except (Closed, ConnectionResetError, BrokenPipeError):
            record["closed"] = True
            return None
        record["receive"] = answer.hex()
        return answer

    def close(self):
        self.sock.close()


def data(magic, version, query=False):
    """The version data of the node: the bare magic before version 15."""
    return magic if version < 15 else [magic, query]


class Capture:
    def __init__(self, path, magic):
        self.path, self.magic, self.sessions = path, magic, []

    def record(self, name, version, connection):
        connection.close()
        self.sessions.append({"name": name, "version": version, "exchanges": connection.exchanges})

    def handshake(self, name, proposal, version=0):
        connection = Connection(self.path)
        connection.turn(HANDSHAKE, [0, proposal])
        self.record(name, version, connection)

    def negotiate(self, version):
        connection = Connection(self.path)
        offered = version | LOCAL
        reply = connection.turn(HANDSHAKE, [0, {offered: data(self.magic, version)}])
        if reply is None or n2c.decode(reply)[:2] != [1, offered]:
            raise ValueError(f"the node refused version {version}: {connection.exchanges}")
        return connection

    def acquired(self, version):
        connection = self.negotiate(version)
        if connection.turn(STATE_QUERY, [8]) != n2c.encode([1]):
            raise ValueError(f"version {version} did not acquire the tip")
        return connection

    def queries(self, version):
        """The queries in one session while the node answers; a new session after a close."""
        connection = self.acquired(version)
        for name, query in QUERIES:
            if connection is None:
                connection = self.acquired(version)
            if connection.turn(STATE_QUERY, query) is None:
                self.record(f"lsq-{name}", version, connection)
                connection = None
        if connection is not None:
            self.record("lsq", version, connection)
        connection = self.acquired(version)
        if connection.turn(STATE_QUERY, [3, [0, [1, [0], DIJKSTRA]]]) is not None:
            raise ValueError("node 10.1.4 answers about an eighth era")
        self.record("lsq-start-dijkstra", version, connection)
        connection = self.negotiate(version)
        connection.turn(STATE_QUERY, [10])  # the immutable tip
        connection.turn(STATE_QUERY, [3, [1]])
        connection.turn(STATE_QUERY, [5], reply=False)
        connection.turn(STATE_QUERY, [0, NOWHERE])
        self.record("lsq-targets", version, connection)

    def monitor(self, version):
        connection = self.negotiate(version)
        if connection.turn(MONITOR, [1]) is not None:
            if connection.turn(MONITOR, [7, [BABBAGE, bytes(32)]]) is not None:
                connection.turn(MONITOR, [5])
                connection.turn(MONITOR, [3], reply=False)
        self.record("monitor", version, connection)

    def submit(self, version, era, tx, name=None):
        connection = self.negotiate(version)
        payload = n2c.head(6, 24) + n2c.head(2, len(tx)) + tx
        connection.turn(SUBMISSION, b"\x82\x00\x82" + n2c.head(0, era) + payload)
        self.record(name or f"submit-era-{era}", version, connection)

    def pooled(self, tx):
        """A real payment of the chain, admitted: what each version can see of it. The pool keeps
        it, so these sessions come last."""
        body = tx[1:1 + n2c.Scanner().end(tx[1:])]
        txid = hashlib.blake2b(body, digest_size=32).digest()
        self.submit(9, ALONZO, tx, name="pool-submit")
        for version, queries in [
            (12, [[9], [7, [ALONZO, txid]], [5]]),
            (13, [[9], [7, [BABBAGE, txid]], [7, [ALONZO, txid]], [5], [5]]),
            (15, [[7, [BABBAGE, txid]], [5]]),
        ]:
            connection = self.negotiate(version)
            connection.turn(MONITOR, [1])
            for query in queries:
                if connection.turn(MONITOR, query) is None:
                    break
            self.record("pool-monitor", version, connection)
        # A second copy spends spent inputs: the node refuses it with a Babbage error.
        self.submit(9, ALONZO, tx, name="pool-duplicate")
        self.submit(13, ALONZO, tx, name="pool-duplicate")

    def follow(self, version):
        """The first blocks of local ChainSync: the genesis boundary block and a Babbage block."""
        connection = self.negotiate(version)
        connection.turn(CHAIN_SYNC, b"\x82\x04\x9f\x80\xff")  # FindIntersect at the origin
        for _ in range(3):
            connection.turn(CHAIN_SYNC, [0])
        self.record("chain", version, connection)


def refused_transaction():
    recorded = json.loads((ROOT / "fixtures/rejecttx/prime-testnet.json").read_text())
    cases = recorded["cases"]
    if isinstance(cases, str):
        cases = ast.literal_eval(cases)
    case = next(case for case in cases if case["name"] == "real-bad-signature")
    return bytes.fromhex(case["tx"])


def main(output):
    ready = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    magic = int(os.environ["REFERENCE_MAGIC"])
    capture = Capture(os.environ["REFERENCE_SOCKET"], magic)
    for version in range(9, 16):
        offered = version | LOCAL
        wrong = [magic, False] if version < 15 else magic
        capture.handshake("handshake-shape", {offered: wrong}, version)
    capture.handshake("handshake-magic", {9 | LOCAL: magic + 1}, 9)
    capture.handshake("handshake-lower", {9 | LOCAL: magic, 14 | LOCAL: magic}, 14)
    capture.handshake("handshake-query", {15 | LOCAL: [magic, True]}, 15)
    capture.handshake("handshake-query", {9 | LOCAL: magic, 14 | LOCAL: magic, 15 | LOCAL: [magic, True]}, 15)
    for version in [*range(9, 17), 18]:
        capture.queries(version)
        capture.monitor(version)
    tx = refused_transaction()
    for version, era in [(9, ALONZO), (9, BABBAGE), (12, BABBAGE), (13, ALONZO), (13, BABBAGE),
                         (15, BABBAGE), (16, BABBAGE)]:
        capture.submit(version, era, tx)
    capture.follow(9)
    capture.pooled((ROOT / "fixtures/admission/prime-testnet-584847.cbor").read_bytes())
    record = {"schema": "marrow-legacyversions/1", "node": ready["node"], "profile": ready["profile"],
              "network_magic": magic, "sessions": capture.sessions}
    Path(output).write_text(json.dumps(record, indent=1) + "\n")
    print(f"{len(capture.sessions)} sessions to {output}", flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
