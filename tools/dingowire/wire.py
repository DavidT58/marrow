"""A node-to-client connection for every local mini-protocol, with bounded reads.

A reply is one complete CBOR item of one mini-protocol. A stock cardano-node 10.x sends one
result (DebugLedgerConfig) that is not a complete item; `receive` returns it with `complete`
false after `idle` seconds of silence. A closed connection, a timeout and a foreign mux
segment are replies of their own: they never look like an empty result."""
import importlib.util
import socket
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for folder in ("tools/state", "tools/clients", "tools/reference"):
    sys.path.append(str(ROOT / folder))


def load(name, path):
    """A module by its file: tools/state/n2c.py and tools/clients/n2c.py share a name."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


n2c = load("state_n2c", ROOT / "tools/state/n2c.py")

HANDSHAKE, CHAIN_SYNC, TX_SUBMISSION, STATE_QUERY, TX_MONITOR = 0, 5, 6, 7, 9
LIMIT = 64 << 20  # bytes of one reply that are kept


class Reply(tuple):
    """(status, bytes, complete): status "ok", "closed", "timeout" or "error"."""

    __slots__ = ()

    def __new__(cls, status, data=b"", complete=True):
        return super().__new__(cls, (status, bytes(data), complete))

    status = property(lambda self: self[0])
    data = property(lambda self: self[1])
    complete = property(lambda self: self[2])


class Connection:
    def __init__(self, path, timeout=30.0):
        self.timeout = timeout
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(timeout)
        self.socket.connect(str(path))
        self.buffers = {}
        self.dead = None  # why the connection cannot be used again

    def close(self):
        self.socket.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def send(self, protocol, payload):
        """One message, in as many SDUs as it needs."""
        for at in range(0, len(payload) or 1, 0xFFFF):
            part = payload[at:at + 0xFFFF]
            self.socket.sendall(struct.pack(">IHH", 0, protocol, len(part)) + part)

    def message(self, protocol, item):
        self.send(protocol, n2c.encode(item))

    def _exactly(self, size, deadline):
        data = bytearray()
        while len(data) < size:
            self.socket.settimeout(max(0.01, deadline - time.monotonic()))
            chunk = self.socket.recv(size - len(data))
            if not chunk:
                raise ConnectionError("closed")
            data += chunk
        return data

    def receive(self, protocol, timeout=None, idle=None):
        """The next message of `protocol`. `idle`: end a message that has begun after this
        many seconds of silence."""
        if self.dead:
            return Reply("closed")
        buffer = self.buffers.setdefault(protocol, bytearray())
        scanner = n2c.Scanner()
        deadline = time.monotonic() + (timeout or self.timeout)
        while True:
            if buffer and (end := scanner.end(buffer)) is not None:
                reply = Reply("ok", buffer[:end])
                del buffer[:end]
                return reply
            quiet = idle if buffer and idle else None
            try:
                try:
                    wait = time.monotonic() + quiet if quiet else deadline
                    header = self._exactly(8, min(wait, deadline))
                except (TimeoutError, socket.timeout):
                    if quiet and time.monotonic() < deadline:
                        reply = Reply("ok", buffer, False)
                        self.dead = "a partial reply"
                        buffer.clear()
                        return reply
                    raise
                _, number, size = struct.unpack(">IHH", bytes(header))
                payload = self._exactly(size, deadline)
            except (TimeoutError, socket.timeout):
                self.dead = "a timeout"
                return Reply("timeout", buffer)
            except OSError:
                self.dead = "closed"
                return Reply("closed", buffer)
            number_of = number & 0x7FFF
            if not number & 0x8000:
                self.dead = "a segment of the initiator"
                return Reply("error", buffer)
            self.buffers.setdefault(number_of, bytearray()).extend(payload)
            if len(self.buffers[number_of]) > LIMIT:
                self.dead = "a reply above the limit"
                return Reply("error", self.buffers[number_of][:64])

    def leftover(self, protocol):
        """Bytes that came with the last message but belong to none."""
        return bytes(self.buffers.get(protocol, b""))

    # Handshake.
    def handshake(self, proposal, timeout=None):
        self.message(HANDSHAKE, proposal)
        return self.receive(HANDSHAKE, timeout)


def proposal(versions, magic, query=False):
    """MsgProposeVersions of the versions; the data of a version before 15 is the magic."""
    return [0, {v | 0x8000: magic if v < 15 else [magic, query] for v in versions}]


def accepted(reply):
    """The version that MsgAcceptVersion names, or None."""
    if reply.status != "ok":
        return None
    message = n2c.decode(reply.data)
    return message[1] & 0x7FFF if message[0] == 1 else None


def connect(path, magic, version, timeout=30.0):
    """A connection with an accepted handshake of `version`, or None."""
    connection = Connection(path, timeout)
    if accepted(connection.handshake(proposal([version], magic))) != version:
        connection.close()
        return None
    return connection
