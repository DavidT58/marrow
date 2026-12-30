"""Links between a system under test and one stock peer that count BlockFetch and can fail.

Each link is a `peers.Link` to the same stock node, so what the system gets is what that node
sent, in the order it sent it: a link only delays, paces, holds or closes. All links of a run
report to one Meter.
"""
import socket
import threading
import time
from collections import Counter

import peers
import reference

TICK = 0.05  # seconds between the releases of a paced link


class Chain:
    """The blocks of the served prefix in chain order, from the stock ImmutableDB copy."""

    def __init__(self, immutable, chunks):
        blocks = [entry for chunk in range(chunks)
                  for entry in reference.chunk_blocks(immutable, chunk)]
        self.points = [point for point, _ in blocks]  # (slot, header hash)
        self.positions = {point: i for i, point in enumerate(self.points)}
        self.bodies = {block: i for i, (_, block) in enumerate(blocks)}  # as BlockFetch sends it
        self.size = sum(len(block) for _, block in blocks)


class Meter:
    """What the system asked for and what reached it over all links of one run. Thread safe."""

    def __init__(self, chain):
        self.chain = chain
        self.lock = threading.Lock()
        self.links = {}  # link name: Counter
        self.asked = Counter()  # block position: requests that named it
        self.got = Counter()  # block position: copies sent on to the system
        self.sizes = {}  # block position: bytes of its MsgBlock
        self.first_request = None
        self.progress = None  # when a block was sent on for the first time
        self.last = 0.0  # when a block was sent on
        self.gap = 0.0  # the longest time without a block that the system did not have
        self.errors = []

    def request(self, link, first, last):
        """Record a MsgRequestRange; the number of its blocks."""
        now = time.monotonic()
        positions = self.chain.positions
        with self.lock:
            low, high = positions.get(first), positions.get(last)
            if low is None or high is None or high < low:
                self.errors.append(f"{link}: a range off the chain, slots {first[0]} to {last[0]}")
                return 0
            self.asked.update(range(low, high + 1))
            self.links[link].update(requests=1, requested_blocks=high - low + 1)
            if self.first_request is None:
                self.first_request = self.progress = now
            # When this link was asked first, after the first request of all.
            self.links[link].setdefault("first_request_s", round(now - self.first_request, 3))
            return high - low + 1

    def deliver(self, link, blocks):
        """(position, MsgBlock bytes) of the blocks that a link sends on now."""
        now = time.monotonic()
        with self.lock:
            for position, size in blocks:
                if not self.got[position]:
                    self.gap = max(self.gap, now - self.progress)
                    self.progress = now
                self.got[position] += 1
                self.sizes[position] = size
                self.links[link].update(blocks=1, bytes=size)
            self.last = now

    def unfinished(self):
        """The system did not reach the tip: the time since its last new block is a gap too."""
        with self.lock:
            if self.progress:
                self.gap = max(self.gap, time.monotonic() - self.progress)

    def drain(self, quiet=0.5, limit=5.0):
        """Wait until no block was sent on for `quiet` seconds: the copies already on the way."""
        end = time.monotonic() + limit
        while time.monotonic() < min(end, self.last + quiet):
            time.sleep(0.05)

    def summary(self):
        with self.lock:
            total, unique = sum(self.got.values()), len(self.got)
            return {
                "requests": sum(counts["requests"] for counts in self.links.values()),
                "requested_blocks": sum(self.asked.values()),
                "unique_requested_blocks": len(self.asked),
                "delivered_blocks": total,
                "unique_blocks": unique,
                "duplicate_blocks": total - unique,
                "delivered_bytes": sum(counts["bytes"] for counts in self.links.values()),
                "duplicate_bytes": sum(self.sizes[i] * (n - 1) for i, n in self.got.items()),
                "duplicate_ratio": round(total / unique, 3) if unique else None,
                "longest_gap_seconds": round(self.gap, 3),
                "links": {name: dict(counts) for name, counts in self.links.items()},
            }


class Fault:
    """What one link does with its BlockFetch replies; the first link that is asked for a block,
    or with `every` each link.

    silent  it sends none of them, and its other protocols go on
    slow    it sends them at `rate` bytes a second
    close   it sends half of the first range, then the connection closes and stays refused
    """

    def __init__(self, kind, rate=0, every=False):
        self.kind, self.rate, self.every = kind, rate, every
        self.owner = None
        self.held = 0  # how often a reply was kept back
        self.lock = threading.Lock()
        self.budget = 0  # bytes that a slow link may send now
        self.left = 0  # blocks that a closing link sends before it closes
        self.closing = False
        self.stopped = threading.Event()

    def claim(self, link, count):
        """`link` got a request for `count` blocks: the first link asked has the fault."""
        with self.lock:
            if self.owner:
                return
            self.owner, self.left = link, count // 2
        if self.kind == "slow":
            threading.Thread(target=self.pace, daemon=True).start()

    def applies(self, link):
        return self.every or link is self.owner

    def holds(self, link, reply):
        """Whether `link` keeps `reply` back until its next release."""
        if not self.applies(link):
            return False
        with self.lock:
            if self.kind == "slow" and self.budget > 0:
                self.budget -= len(reply.data)
                return False
            if self.kind == "close" and not self.closing:
                if self.left or not reply.blocks:
                    self.left -= len(reply.blocks)
                    return False
                self.closing = True
                threading.Timer(0.1, link.down).start()  # after what went before arrived
            self.held += 1
            return True

    def pace(self):
        step = self.rate * TICK
        while not self.stopped.wait(TICK):
            with self.lock:
                self.budget = min(self.budget + step, step)
            self.owner.release()


class Reply:
    """A unit of the BlockFetch replies of a link: the bytes to send on and the blocks that
    they complete, as (position, MsgBlock bytes)."""

    __slots__ = ("data", "blocks")

    def __init__(self, data, blocks):
        self.data, self.blocks = data, blocks


class Closing:
    """For a peers.Link: stop listening when the run ends."""

    def accept(self):
        try:
            super().accept()
        except OSError:
            pass  # closed

    def close(self):
        self.down()
        self.server.shutdown(socket.SHUT_RDWR)
        self.server.close()


def segmented(header, message):
    """`message` in mux segments with the time, mode and protocol of `header`."""
    parts = (message[i:i + peers.SEGMENT] for i in range(0, len(message), peers.SEGMENT))
    return b"".join(header[:6] + len(part).to_bytes(2) + part for part in parts)


class BodyLink(Closing, peers.Link):
    """A link to the stock peer that counts the BlockFetch ranges that the system asks for and
    the blocks that it gets, and has the fault of the run if the fault chooses it."""

    def __init__(self, name, target, delay, meter, fault):
        self.name, self.meter, self.fault = name, meter, fault
        meter.links[name] = Counter()
        super().__init__(0, target, delay)
        self.port = self.server.getsockname()[1]

    def units(self, header, body, from_target, partial):
        if int.from_bytes(header[4:6]) & 0x7FFF != peers.BLOCK_FETCH:
            return super().units(header, body, from_target, partial)
        pending = partial.setdefault(peers.BLOCK_FETCH, bytearray())
        pending += body
        messages = []  # (decoded, its bytes)
        while pending:
            try:
                value, end = peers.decode(pending)
            except peers.Truncated:
                break
            messages.append((value, bytes(pending[:end])))
            del pending[:end]
        if not from_target:
            for value, _ in messages:
                if value[0] == 0:  # MsgRequestRange [0, [slot, hash], [slot, hash]]
                    count = self.meter.request(self.name, tuple(value[1]), tuple(value[2]))
                    if self.fault and count:
                        self.fault.claim(self, count)
            return super().units(header, body, from_target, partial)
        # A link with a fault sends single messages, so that it can stop between them. The
        # others send the segments as they came, to add as little work as possible.
        if self.fault and self.fault.applies(self):
            return [(peers.BLOCK_FETCH, Reply(segmented(header, raw), self.blocks_of([(value, raw)])))
                    for value, raw in messages]
        return [(peers.BLOCK_FETCH, Reply(header + body, self.blocks_of(messages)))]

    def blocks_of(self, messages):
        out = []
        for value, raw in messages:
            if value[0] == 4:  # MsgBlock [4, #6.24(block)]
                position = self.meter.chain.bodies.get(value[1][2])
                if position is None:
                    self.meter.errors.append(f"{self.name}: a block that the stock chain lacks")
                else:
                    out.append((position, len(raw)))
        return out

    def verdict(self, stream, unit, from_target):
        if not isinstance(unit, Reply):
            return super().verdict(stream, unit, from_target)
        if self.fault and self.fault.holds(self, unit):
            return peers.HOLD
        if unit.blocks:
            self.meter.deliver(self.name, unit.blocks)
        return unit.data


def header_hash(message):
    """The point hash of the header of a ChainSync RollForward [2, [era, header], tip]."""
    era, header = peers.decode(message)[0][1]
    if era == 0:  # Byron [[subtag, size], #6.24(header)], hashed as [subtag, header]
        (subtag, _), wrapped = header
        return peers.blake2b(bytes([0x82, subtag]) + wrapped[2])
    return peers.blake2b(header[2])


class PrefixLink(Closing, peers.MessageLink):
    """A link that keeps back the first header outside `allowed` and all of ChainSync after it,
    so that the system syncs up to the last allowed block and no further."""

    GATED = (0x8000 | peers.REMOTE_CHAIN_SYNC,)

    def __init__(self, target, delay, allowed):
        self.allowed = allowed
        super().__init__(0, target, delay, self.header_gate, True)
        self.port = self.server.getsockname()[1]

    def header_gate(self, protocol, message):
        if message[:2] == b"\x83\x02" and header_hash(message) not in self.allowed:
            return peers.HOLD  # RollForward
        return message
