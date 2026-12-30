"""Test peers of cluster.py: a TCP proxy that delays mux segments, and a chain observer.

The observer speaks just enough of the mini-protocols to follow a node: handshake,
ChainSync (headers node-to-node, blocks node-to-client) and KeepAlive. It reads Babbage
and Conway blocks and validates nothing: the stock nodes judge.
"""

import hashlib
import heapq
import itertools
import socket
import struct
import threading
import time

LOCAL_CHAIN_SYNC, REMOTE_CHAIN_SYNC, BLOCK_FETCH, KEEP_ALIVE = 5, 2, 3, 8
ANNOUNCEMENTS = (b"\x83\x02", b"\x83\x03")  # ChainSync roll forward and roll backward


def blake2b(data, size=32):
    return hashlib.blake2b(data, digest_size=size).digest()


class Truncated(Exception):
    """A CBOR item goes past the end of the data."""


def head(data, at):
    """(major type, argument, next offset) of the CBOR head at `at`; None: indefinite."""
    if at >= len(data):
        raise Truncated
    major, low = data[at] >> 5, data[at] & 31
    at += 1
    if low < 24:
        return major, low, at
    if low == 31 and major in (2, 3, 4, 5, 7):
        return major, None, at
    if low > 27:
        raise ValueError(f"reserved CBOR head {data[at - 1]:#x}")
    size = 1 << (low - 24)
    if at + size > len(data):
        raise Truncated
    return major, int.from_bytes(data[at:at + size]), at + size


def sequence(data, at, count):
    """([(start, value, end)], next offset) of `count` items, or of items up to a break."""
    out = []
    while count is None or len(out) < count:
        if count is None:
            if at >= len(data):
                raise Truncated
            if data[at] == 0xFF:
                return out, at + 1
        value, end = decode(data, at)
        out.append((at, value, end))
        at = end
    return out, at


def decode(data, at=0):
    """(value, next offset) of the CBOR item at `at`. A tag becomes ("tag", number, value)."""
    major, argument, at = head(data, at)
    if major == 0:
        return argument, at
    if major == 1:
        return -1 - argument, at
    if major in (2, 3):
        if argument is None:
            parts, at = sequence(data, at, None)
            return (b"" if major == 2 else "").join(value for _, value, _ in parts), at
        if at + argument > len(data):
            raise Truncated
        raw = bytes(data[at:at + argument])
        return raw if major == 2 else raw.decode(), at + argument
    if major == 4:
        parts, at = sequence(data, at, argument)
        return [value for _, value, _ in parts], at
    if major == 5:
        parts, at = sequence(data, at, None if argument is None else 2 * argument)
        values = [value for _, value, _ in parts]
        return {hashable(values[i]): values[i + 1] for i in range(0, len(values), 2)}, at
    if major == 6:
        value, at = decode(data, at)
        return ("tag", argument, value), at
    return {20: False, 21: True, 22: None, 23: None}.get(argument, argument), at


def hashable(key):
    return tuple(map(hashable, key)) if isinstance(key, list) else key


def elements(data, at=0):
    """(start, end) of each element of the array at `at`."""
    major, argument, first = head(data, at)
    if major != 4:
        raise ValueError("not a CBOR array")
    return [(start, end) for start, _, end in sequence(data, first, argument)[0]]


def prefix(major, number):
    if number < 24:
        return bytes([major << 5 | number])
    low, size = next((low, size) for low, size in ((24, 1), (25, 2), (26, 4), (27, 8))
                     if number < 1 << 8 * size)
    return bytes([major << 5 | low]) + number.to_bytes(size)


def encode(value):
    """CBOR of the booleans, unsigned integers, bytes, lists and maps of the messages."""
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return prefix(0, value)
    if isinstance(value, bytes):
        return prefix(2, len(value)) + value
    if isinstance(value, list):
        return prefix(4, len(value)) + b"".join(map(encode, value))
    return prefix(5, len(value)) + b"".join(encode(k) + encode(v) for k, v in value.items())


def header_info(header):
    """The facts of a header, [[block, slot, previous, issuer key, ...], signature]."""
    body = decode(header)[0][0]
    return {"block": body[0], "slot": body[1], "hash": blake2b(header).hex(),
            "issuer": blake2b(body[3], 28).hex()}


def block_info(wrapped):
    """The facts of a block [era, [header, transaction bodies, ...]] and its transaction ids."""
    outer = elements(wrapped)
    parts = elements(wrapped, outer[1][0])
    start, end = parts[0]
    info = header_info(wrapped[start:end])
    info["era"] = decode(wrapped, outer[0][0])[0]
    info["txs"] = [blake2b(wrapped[a:b]).hex() for a, b in elements(wrapped, parts[1][0])]
    return info


class Observer(threading.Thread):
    """Follow one node from origin and record its chain as it changes.

    `address` is (host, port) for node-to-node, or a socket path for node-to-client."""

    def __init__(self, name, address, magic):
        super().__init__(daemon=True, name=f"observer-{name}")
        self.address, self.magic = address, magic
        self.local = not isinstance(address, tuple)
        self.lock = threading.Lock()
        self.chain = []      # the blocks of the node's current chain, oldest first
        self.blocks = {}     # hash: facts of every block that was ever on its chain
        self.adopted = {}    # hash: each time the node adopted the block
        self.rollbacks = []  # blocks that each rollback removed
        self.switching = None  # (height before a rollback, its time) until it is reached again
        self.switch_seconds = []  # how long each switch took to reach the old height again
        self.failures = []   # why each session ended
        self.stopping = threading.Event()

    def snapshot(self):
        with self.lock:
            return list(self.chain)

    def stop(self):
        self.stopping.set()

    def run(self):
        while not self.stopping.is_set():
            try:
                self.follow()
            except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
                self.failures.append(str(error))  # the node is down or closed the session
                self.stopping.wait(0.5)

    def follow(self):
        with socket.socket(socket.AF_UNIX if self.local else socket.AF_INET) as self.sock:
            self.sock.settimeout(0.5)
            self.sock.connect(self.address)
            self.raw, self.streams, self.pinged = bytearray(), {}, time.monotonic()
            versions = ({0x8000 + v: [self.magic, False] for v in range(16, 20)} if self.local
                        else {v: [self.magic, True, 0, False] for v in (14, 15)})
            self.send(0, [0, versions])
            if (reply := self.receive(0))[0] != 1:
                raise ValueError(f"handshake refused: {reply}")
            protocol = LOCAL_CHAIN_SYNC if self.local else REMOTE_CHAIN_SYNC
            self.send(protocol, [4, self.points()])
            if (reply := self.receive(protocol))[0] != 5:
                raise ValueError("no intersection")
            while True:
                self.send(protocol, [0])
                message = self.receive(protocol)
                if message[0] == 1:  # await reply
                    message = self.receive(protocol)
                if message[0] == 2:
                    self.forward(message[1])
                elif message[0] == 3:
                    self.backward(message[1])
                else:
                    raise ValueError(f"unexpected ChainSync message {message[0]}")

    def points(self):
        """Recent points of the recorded chain, then origin."""
        chain = self.snapshot()
        picked = [chain[-1 - n] for n in (0, 1, 2, 4, 8, 16, 32, 64) if n < len(chain)]
        return [[b["slot"], bytes.fromhex(b["hash"])] for b in picked] + [[]]

    def send(self, protocol, message):
        payload = encode(message)
        self.sock.sendall(struct.pack(">IHH", 0, protocol, len(payload)) + payload)

    def receive(self, protocol):
        """The next message of `protocol`; keeps the session alive while it waits."""
        while True:
            stream = self.streams.setdefault(protocol, bytearray())
            if stream:
                try:
                    message, end = decode(stream)
                except Truncated:
                    pass
                else:
                    del stream[:end]
                    return message
            if self.stopping.is_set():
                raise OSError("stopped")
            if not self.local and time.monotonic() - self.pinged > 10:
                self.send(KEEP_ALIVE, [0, 1])
                self.pinged = time.monotonic()
            try:
                data = self.sock.recv(1 << 16)
            except TimeoutError:
                continue
            if not data:
                raise OSError("connection closed")
            self.raw += data
            while len(self.raw) >= 8 and len(self.raw) >= 8 + (length := int.from_bytes(self.raw[6:8])):
                number = int.from_bytes(self.raw[4:6]) & 0x7FFF
                self.streams.setdefault(number, bytearray()).extend(self.raw[8:8 + length])
                del self.raw[:8 + length]

    def forward(self, content):
        # Node-to-client: a tagged block. Node-to-node: [era, tagged header].
        info = block_info(content[2]) if self.local else header_info(content[1][2])
        now = time.monotonic()
        with self.lock:
            self.chain.append(info)
            self.blocks[info["hash"]] = info
            self.adopted.setdefault(info["hash"], []).append(now)
            if self.switching and len(self.chain) >= self.switching[0]:
                self.switch_seconds.append(now - self.switching[1])
                self.switching = None

    def backward(self, point):
        target = point[1].hex() if point else None
        with self.lock:
            height, depth = len(self.chain), 0
            while self.chain and self.chain[-1]["hash"] != target:
                self.chain.pop()
                depth += 1
            if depth:
                self.rollbacks.append(depth)
                self.switching = self.switching or (height, time.monotonic())


class Link:
    """A TCP proxy to 127.0.0.1:`target` that delays each mux segment by the delay of its
    protocol, keeping the order within a protocol.

    It can hold what the target sends while the connections stay open and the other
    protocols run, so neither side times out on the connection: `mute` holds the new-chain
    announcements (ChainSync roll forward and backward), a partition; `withhold_blocks`
    holds the BlockFetch replies, a peer that announces blocks and never sends them.
    `deliver` sends what was held."""

    def __init__(self, port, target, delay):
        self.target, self.delay = target, delay
        self.delays = {}  # protocol: seconds, instead of `delay`
        self.rule = None  # (protocol, segment body) -> hold it
        self.flushes = []  # one per connection: queue what it held
        self.held = 0      # segments that were held
        self.server = socket.create_server(("127.0.0.1", port))
        threading.Thread(target=self.accept, daemon=True).start()

    def mute(self):
        self.rule = lambda protocol, body: (protocol == REMOTE_CHAIN_SYNC
                                            and body[:2] in ANNOUNCEMENTS)

    def withhold_blocks(self):
        self.rule = lambda protocol, body: protocol == BLOCK_FETCH

    def deliver(self):
        self.rule = None
        for flush in self.flushes:
            flush()

    def accept(self):
        while True:
            client, _ = self.server.accept()
            threading.Thread(target=self.connect, args=(client,), daemon=True).start()

    def connect(self, client):
        """Join `client` to the target, which may still be starting."""
        deadline = time.monotonic() + 5
        while True:
            try:
                server = socket.create_connection(("127.0.0.1", self.target), timeout=5)
                break
            except OSError:
                if time.monotonic() > deadline:
                    client.close()
                    return
                time.sleep(0.1)
        server.settimeout(None)
        self.pump(client, server, from_target=False)
        self.pump(server, client, from_target=True)

    def pump(self, source, sink, from_target):
        """Read segments of `source` into a queue ordered by release time; write to `sink`."""
        queue, held, stopped, ready = [], [], set(), threading.Condition()
        order, last = itertools.count(), {}

        def push(release, data):  # with `ready` held
            heapq.heappush(queue, (release, next(order), data))
            ready.notify()

        def flush():
            with ready:
                stopped.clear()
                while held:
                    push(time.monotonic(), held.pop(0))

        def read():
            try:
                stream = source.makefile("rb")
                while len(header := stream.read(8)) == 8:
                    body = stream.read(int.from_bytes(header[6:8]))
                    protocol = int.from_bytes(header[4:6]) & 0x7FFF
                    with ready:
                        rule = self.rule
                        if from_target and (protocol in stopped or rule and rule(protocol, body)):
                            stopped.add(protocol)  # keep the order within the protocol
                            held.append(header + body)
                            self.held += 1
                            continue
                        release = max(last.get(protocol, 0),
                                      time.monotonic() + self.delays.get(protocol, self.delay))
                        last[protocol] = release
                        push(release, header + body)
            except OSError:
                pass
            with ready:
                push(max(last.values(), default=0), None)

        def write():
            while True:
                with ready:
                    while not queue or queue[0][0] > time.monotonic():
                        ready.wait(queue[0][0] - time.monotonic() if queue else None)
                    data = heapq.heappop(queue)[2]
                if data is None:
                    break
                try:
                    sink.sendall(data)
                except OSError:
                    break
            for end in (source, sink):
                try:
                    end.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        if from_target:
            self.flushes.append(flush)
        threading.Thread(target=read, daemon=True).start()
        threading.Thread(target=write, daemon=True).start()
