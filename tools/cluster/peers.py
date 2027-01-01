"""Test peers of cluster.py: a TCP proxy that delays, holds or changes mux traffic, a chain
observer and a downstream that reads slowly.

The observer speaks just enough of the mini-protocols to follow a node: handshake,
ChainSync (headers node-to-node, blocks node-to-client) and KeepAlive. It reads Babbage
and Conway blocks and validates nothing: the stock nodes judge.
"""

import hashlib
import heapq
import itertools
import select
import socket
import struct
import threading
import time
from pathlib import Path

LOCAL_CHAIN_SYNC, REMOTE_CHAIN_SYNC, BLOCK_FETCH, KEEP_ALIVE = 5, 2, 3, 8
ANNOUNCEMENTS = (b"\x83\x02", b"\x83\x03")  # ChainSync roll forward and roll backward
MSG_BLOCK = b"\x82\x04\xd8\x18"  # BlockFetch [4, #6.24(block)]
SEGMENT = 12288  # the largest mux segment that the nodes send
HOLD = object()  # a verdict of Link: keep the unit, and what follows it on its stream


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


def block_parts(block):
    """(era, [header, transaction bodies, witness sets, ...]) of a block [era, [parts]]."""
    (start, end), (parts, _) = elements(block)
    return block[start:end], [block[a:b] for a, b in elements(block, parts)]


def body_hash(block):
    """What the header of an Alonzo or later block must commit to: the hash of the hashes of
    the body parts."""
    return blake2b(b"".join(map(blake2b, block_parts(block)[1][1:])))


def claimed_body_hash(block):
    """The body hash in the header of a Babbage or Conway block: the header body is [block,
    slot, previous, issuer, VRF key, VRF result, size, body hash, certificate, version]."""
    return decode(block_parts(block)[1][0])[0][0][7]


def altered(block):
    """The Babbage or Conway `block`, which has no transactions, with one synthetic
    transaction in its body. The header stays, and so the identity of the block: its body
    hash no longer matches the body."""
    era, parts = block_parts(block)
    if decode(parts[1])[0] or decode(parts[2])[0]:
        raise ValueError("expected a block without transactions")
    spend = {0: [[bytes(32), 0]], 1: [[b"\x60" + bytes(28), 1_000_000]], 2: 200_000}
    parts[1], parts[2] = encode([spend]), encode([{}])
    return prefix(4, 2) + era + prefix(4, len(parts)) + b"".join(parts)


def frame(protocol, message):
    """One mux segment with `message`, as the initiator sends it."""
    payload = encode(message)
    return struct.pack(">IHH", 0, protocol, len(payload)) + payload


def segments(raw):
    """Take the complete mux segments from `raw`: (mini-protocol, payload) of each."""
    while len(raw) >= 8 and len(raw) >= 8 + (length := int.from_bytes(raw[6:8])):
        yield int.from_bytes(raw[4:6]) & 0x7FFF, raw[8:8 + length]
        del raw[:8 + length]


def send_queue(port, peer):
    """(the connection is established, unsent and unacknowledged bytes) of the loopback socket
    from `port` to `peer`, or None without such a socket."""
    local, remote = f"0100007F:{port:04X}", f"0100007F:{peer:04X}"
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if fields[1] == local and fields[2] == remote:
            return fields[3] == "01", int(fields[4].split(":")[0], 16)
    return None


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
        self.wire = {}       # hash: the bytes of each block (node-to-client only)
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

    def versions(self):
        """The versions that the handshake proposes."""
        return ({0x8000 + v: [self.magic, False] for v in range(16, 20)} if self.local
                else {v: [self.magic, True, 0, False] for v in (14, 15)})

    def intersect(self, protocol):
        """ChainSync FindIntersect, before the first block is asked for."""
        self.send(protocol, [4, self.points()])
        if (reply := self.receive(protocol))[0] != 5:
            raise ValueError("no intersection")

    def at_tip(self):
        """The node has no further block for now (MsgAwaitReply)."""

    def follow(self):
        with socket.socket(socket.AF_UNIX if self.local else socket.AF_INET) as self.sock:
            self.sock.settimeout(0.5)
            self.sock.connect(self.address)
            self.raw, self.streams, self.pinged = bytearray(), {}, time.monotonic()
            self.send(0, [0, self.versions()])
            if (reply := self.receive(0))[0] != 1:
                raise ValueError(f"handshake refused: {reply}")
            protocol = LOCAL_CHAIN_SYNC if self.local else REMOTE_CHAIN_SYNC
            self.intersect(protocol)
            while True:
                self.send(protocol, [0])
                message = self.receive(protocol)
                if message[0] == 1:  # await reply
                    self.at_tip()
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
        self.sock.sendall(frame(protocol, message))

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
            for number, payload in segments(self.raw):
                self.streams.setdefault(number, bytearray()).extend(payload)

    def forward(self, content):
        # Node-to-client: a tagged block. Node-to-node: [era, tagged header].
        info = block_info(content[2]) if self.local else header_info(content[1][2])
        now = time.monotonic()
        with self.lock:
            self.chain.append(info)
            self.blocks[info["hash"]] = info
            if self.local:
                self.wire[info["hash"]] = content[2]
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


def hang_up(*ends):
    for end in ends:
        try:
            end.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class Link:
    """A TCP proxy to 127.0.0.1:`target` that delays each mux segment by the delay of its
    protocol, keeping the order within a protocol.

    It can hold what the target sends while the connections stay open and the other
    protocols run, so neither side times out on the connection: `mute` holds the new-chain
    announcements (ChainSync roll forward and backward), a partition; `withhold_blocks`
    holds the BlockFetch replies, a peer that announces blocks and never sends them.
    `deliver` sends what was held. `down` closes the connections and refuses new ones until
    `up`: an unreachable peer."""

    def __init__(self, port, target, delay):
        self.target, self.delay = target, delay
        self.delays = {}  # protocol: seconds, instead of `delay`
        self.rule = None  # (protocol, segment body) -> hold it
        self.flushes = []  # one per direction of a connection: offer what it holds again
        self.held = 0      # segments or messages that were held
        self.lock = threading.Lock()  # guards `dead` and `live`
        self.dead, self.live = False, {}  # open connections, client socket: target socket
        self.opened = []  # when each connection to the target opened
        self.cut = self.refused = 0  # connections that `down` closed, and refused after it
        self.server = socket.create_server(("127.0.0.1", port))
        threading.Thread(target=self.accept, daemon=True).start()

    def mute(self):
        self.rule = lambda protocol, body: (protocol == REMOTE_CHAIN_SYNC
                                            and body[:2] in ANNOUNCEMENTS)

    def withhold_blocks(self):
        self.rule = lambda protocol, body: protocol == BLOCK_FETCH

    def deliver(self):
        self.rule = None
        self.release()

    def release(self):
        """Offer what is held again; what is still to be held stays."""
        for flush in list(self.flushes):
            flush()

    def down(self):
        with self.lock:
            self.dead = True
            live, self.live = self.live, {}
        self.cut += len(live)
        for client, server in live.items():
            hang_up(client, server)

    def up(self):
        with self.lock:
            self.dead = False

    def accept(self):
        while True:
            client, _ = self.server.accept()
            if self.dead:
                self.refused += 1
                client.close()
            else:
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
        with self.lock:
            if self.dead:
                client.close()
                server.close()
                return
            self.live[client] = server
        self.opened.append(time.monotonic())
        self.pump(client, server, client, from_target=False)
        self.pump(server, client, client, from_target=True)

    def units(self, header, body, from_target, partial):
        """What a received segment adds to its direction: [(stream, unit)]. Units of a stream
        keep their order; the low 15 bits of `stream` are the mini-protocol."""
        return [(int.from_bytes(header[4:6]) & 0x7FFF, header + body)]

    def verdict(self, stream, unit, from_target):
        """HOLD, or the bytes to forward for `unit`."""
        rule = self.rule
        if from_target and rule and rule(stream, unit[8:]):
            return HOLD
        return unit

    def pump(self, source, sink, client, from_target):
        """Read segments of `source` into a queue ordered by release time; write to `sink`."""
        # Do not let a delayed ACK add a second, uncontrolled delay to small
        # mux messages, such as two competing announcements or a keepalive.
        sink.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        queue, held, stopped, ready = [], [], set(), threading.Condition()
        order, last, partial = itertools.count(), {}, {}

        def push(release, data):  # with `ready` held
            heapq.heappush(queue, (release, next(order), data))
            ready.notify()

        def offer(stream, unit, delay):  # with `ready` held
            """Queue `unit`; False: it is held, and so is all that follows on its stream."""
            data = HOLD if stream in stopped else self.verdict(stream, unit, from_target)
            if data is HOLD:
                stopped.add(stream)
                held.append((stream, unit))
                return False
            last[stream] = max(last.get(stream, 0), time.monotonic() + delay)
            push(last[stream], data)
            return True

        def flush():
            with ready:
                stopped.clear()
                waiting = held[:]
                held.clear()
                for stream, unit in waiting:
                    offer(stream, unit, 0)

        def read():
            try:
                received = source.makefile("rb")
                while len(header := received.read(8)) == 8:
                    body = received.read(int.from_bytes(header[6:8]))
                    units = self.units(header, body, from_target, partial)
                    with ready:
                        for stream, unit in units:
                            if not offer(stream, unit, self.delays.get(stream & 0x7FFF, self.delay)):
                                self.held += 1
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
            hang_up(source, sink)
            with self.lock:
                self.live.pop(client, None)

        self.flushes.append(flush)
        threading.Thread(target=read, daemon=True).start()
        threading.Thread(target=write, daemon=True).start()


class MessageLink(Link):
    """A Link that offers each ChainSync and BlockFetch message that a producer serves to the
    relay to the producer's Gate, one by one, so that a single header or block can be held or
    changed. The relay is the client of the connection when `from_target`, else the
    target."""

    GATED = (0x8000 | REMOTE_CHAIN_SYNC, 0x8000 | BLOCK_FETCH)  # responder mode

    def __init__(self, port, target, delay, gate, from_target):
        self.gate, self.from_target = gate, from_target
        super().__init__(port, target, delay)

    def units(self, header, body, from_target, partial):
        number = int.from_bytes(header[4:6])
        if from_target != self.from_target or number not in self.GATED:
            return super().units(header, body, from_target, partial)
        pending = partial.setdefault(number, bytearray())
        pending += body
        units = []
        while pending:
            try:
                end = decode(pending)[1]
            except Truncated:
                break
            units.append((number, (header[:6], bytes(pending[:end]))))
            del pending[:end]
        return units

    def verdict(self, stream, unit, from_target):
        if not isinstance(unit, tuple):
            return super().verdict(stream, unit, from_target)
        head, message = unit
        message = self.gate(stream & 0x7FFF, message)
        if message is HOLD:
            return HOLD
        return b"".join(head + len(part).to_bytes(2) + part
                        for part in (message[i:i + SEGMENT]
                                     for i in range(0, len(message), SEGMENT)))


class Gate:
    """What the MessageLinks of one producer let through to the relay.

    `headers`: the hashes of the headers that it may announce (None: any); a roll back passes
    to the origin or to one of them. `bodies`: whether its BlockFetch replies pass. `alter`:
    the hash of the block that goes out with a changed body."""

    def __init__(self):
        self.headers, self.bodies, self.alter = None, True, None
        self.fetches = 0        # BlockFetch replies offered: the relay asked for blocks
        self.announced = set()  # the hashes of the headers that went to the relay
        self.genuine = None     # the altered block, as the producer sent it
        self.altered_at = []    # when each altered copy went out

    def __call__(self, protocol, message):
        """HOLD, or the message to forward."""
        if protocol == BLOCK_FETCH:
            self.fetches += 1
            if not self.bodies:
                return HOLD
            if self.alter and message.startswith(MSG_BLOCK):
                block = decode(message)[0][1][2]
                if block_info(block)["hash"] == self.alter:
                    self.genuine = block
                    self.altered_at.append(time.monotonic())
                    return MSG_BLOCK + encode(altered(block))
        elif message[:2] in ANNOUNCEMENTS:
            kind, content, _tip = decode(message)[0]
            if kind == 2:  # [era, #6.24(header)]
                point = blake2b(content[1][2]).hex()
            else:  # [] or [slot, hash]
                point = content[1].hex() if content else None
            if self.headers is not None and point is not None and point not in self.headers:
                return HOLD
            if kind == 2:
                self.announced.add(point)
        return message


class SlowReader(threading.Thread):
    """A node-to-node downstream that asks the node on `port` for the blocks `blocks`, the
    range `points`, `copies` times, at most WINDOW requests in flight, and reads little of
    the answers: `rate` bytes a second, or with rate 0 half of the first segment and then
    nothing. It keeps sending KeepAlive. `drain` lets it read all; each block that it gets
    must be the one asked for."""

    WINDOW = 100  # the most BlockFetch requests that the reference client has in flight

    def __init__(self, port, magic, points, blocks, copies, rate):
        super().__init__(daemon=True, name=f"slow-reader-{rate}")
        self.port, self.magic, self.rate = port, magic, rate
        self.points, self.expected, self.copies = points, blocks, copies
        self.local_port = None
        self.received = self.blocks = self.batches = self.mismatched = self.index = 0
        self.requested = self.refused = 0
        self.closed = False  # the node closed the connection
        self.error = None
        self.drain, self.stopping = threading.Event(), threading.Event()

    def run(self):
        try:
            with socket.socket() as sock:
                self.converse(sock)
        except ConnectionError:
            self.closed = True
        except (OSError, ValueError) as error:
            self.error = str(error)

    def converse(self, sock):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # before connect
        sock.settimeout(10)
        sock.connect(("127.0.0.1", self.port))
        self.local_port = sock.getsockname()[1]
        sock.sendall(frame(0, [0, {v: [self.magic, True, 0, False] for v in (14, 15)}]))
        raw, stream = bytearray(), bytearray()
        while not (reply := list(segments(raw))):
            if not (data := sock.recv(4096)):
                raise OSError("closed in the handshake")
            raw += data
        if decode(reply[0][1])[0][0] != 1:
            raise ValueError("handshake refused")
        if self.rate:
            # Arm the responder's idle limit before BlockFetch blocks the socket.
            # During the transfer the next ping can be waiting in unread input.
            sock.sendall(frame(KEEP_ALIVE, [0, 1]))
            while not (reply := list(segments(raw))):
                if not (data := sock.recv(4096)):
                    raise OSError("closed before the first KeepAlive reply")
                raw += data
            if reply[0][0] != KEEP_ALIVE or decode(reply[0][1])[0] != [1, 1]:
                raise ValueError("wrong first KeepAlive reply")
        request, out = frame(BLOCK_FETCH, [0, *self.points]), bytearray()
        sock.setblocking(False)
        pinged = time.monotonic()
        while not self.stopping.is_set():
            more = min(self.copies, self.batches + self.refused + self.WINDOW) - self.requested
            out += request * more
            self.requested += more
            if time.monotonic() - pinged > 10:
                out += frame(KEEP_ALIVE, [0, 1])
                pinged = time.monotonic()
            if self.drain.is_set():
                want = 1 << 16
            elif self.rate:
                want = max(1, self.rate // 10)
            else:  # stop half way through the first segment
                want = 8 + (int.from_bytes(raw[6:8]) // 2 if len(raw) >= 8 else 0) - len(raw)
            readable, writable, _ = select.select([sock] if want else [],
                                                  [sock] if out else [], [], 0.1)
            if writable:
                del out[:sock.send(out)]
            if readable:
                if not (data := sock.recv(want)):
                    self.closed = True
                    return
                self.received += len(data)
                raw += data
                self.take(raw, stream)
                if not self.drain.is_set():
                    time.sleep(0.1)  # the pace of a slow reader

    def take(self, raw, stream):
        """Compare the blocks of the complete BlockFetch replies with those asked for."""
        for protocol, payload in segments(raw):
            if protocol == BLOCK_FETCH:
                stream += payload
        while stream:
            try:
                message, end = decode(stream)
            except Truncated:
                return
            del stream[:end]
            if message[0] == 2:  # MsgStartBatch
                self.index = 0
            elif message[0] == 4:
                self.mismatched += message[1][2] != self.expected[self.index % len(self.expected)]
                self.index += 1
                self.blocks += 1
            elif message[0] == 5:  # MsgBatchDone
                self.batches += 1
                self.mismatched += self.index != len(self.expected)
            else:  # MsgNoBlocks, or not BlockFetch at all
                self.refused += 1
                self.mismatched += 1

    def report(self):
        return {"mode": "trickle" if self.rate else "half a segment",
                "requested_ranges": self.requested, "answered_ranges": self.batches,
                "read_bytes": self.received, "blocks": self.blocks,
                "mismatched": self.mismatched, "closed_by_relay": self.closed, "error": self.error}
