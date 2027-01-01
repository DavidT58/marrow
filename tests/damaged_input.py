#!/usr/bin/env python3
"""Damaged input on every protocol of a running relay, with health checks and verdicts.

    damaged_input.py --marrow PATH [--mode run|serve] [--node 10.5.3|11.2.4] [--cases N]
    damaged_input.py --target stock|dingo ...           the same cases against the reference
    damaged_input.py --compare MARROW.jsonl REFERENCE.jsonl
    damaged_input.py --list [--node V]                  the case list, no run
    damaged_input.py --record fixtures/damaged/corpus.json        (samples, from stock)

    --seed S          seed of the case list (default 1)
    --replay N,M      run only these cases of the list, one at a time, and print each exchange
    --only REGEX      run only the groups or templates that match
    --verdicts FILE   one JSON line per case
    --control leak|stop|kill   break a check on purpose: the run must fail
    --keep DIR        configurations and node logs (never keys)

A run uses private user, network, mount and pid namespaces only (tools/cluster), on a tmpfs
with new keys, on the loopback. Nodes of the pinned releases: a stock block producer, the relay
under test, a stock node behind it. The relay has two more kinds of peers in this script: a
scripted upstream on many ports, each a local root of the relay, and clients that connect to
it. The honest producer reaches the relay PRODUCER_DELAY later than the scripted upstream, so
that the relay asks the upstream for a block that the upstream alone announced. Healthy
clients watch the relay all the time: a node-to-client follower, a node-to-node follower, the
stock node behind it, the submitter of small payments and, with the data APIs, an Ogmios chain
follower and a Blockfrost poller.

A case is one damaged message on one connection. Case n of a seed and node release is always the
same damage of the same kind of message: --replay n runs it again. The changes: cut at each CBOR
item boundary and in the middle, another major type, lengths of 2^16, 2^32 and 2^63, an
indefinite item that never ends, 10,000 levels of nesting, longer integer heads, dropped and
doubled items, boundary values, bytes after the end, segment and framing damage, damaged
headers and blocks (for the relay as initiator), damaged HTTP and WebSocket frames, and random
changes from the case seed.

A relay that still waits for the rest of a damaged message gets zero bytes on the same mini
protocol: as many as end the message, and no more than its ingress limit plus 1 KiB. The limits
are those of Marrow's transport: the message limit plus 128 KiB for node to node (pkg/uplink,
protocols) and plus 65,543 bytes for node to client (pkg/serve, profiles). The local state query
of `run` may hold 4 GB there; its zeros stop at 2.5 MB. The mux of cardano-node has ingress limits
too. Closed then: the verdict is `held`, on the level of a close and counted apart. At most four
sends of more than 1 MiB run at a time, so that the memory check stays meaningful. A `sdulen`
case moves the next segment header, so its verdict depends on the clock in that header: the
compare does not count it.

Checks after each group of cases: the relay process is the same and runs; no healthy client has
lost its connection; the relay takes the next block of the honest producer in the usual time, the
block is byte for byte the producer's, and the stock node behind it takes it too. At the end:
memory grew by at most MEMORY_MB, the sockets and the other descriptors are back to their start
numbers, and the idle relay uses no more CPU than at the start.

stdout: one JSON report. Exit status: 0 all checks pass; 1 a check fails; 125 the harness fails.
"""
import argparse
import asyncio
import base64
import collections
import contextlib
import ctypes
import hashlib
import http.client
import json
import math
import os
import queue
import random
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools" / part) for part in ("cluster", "reference", "clients")]
import cluster  # noqa: E402
import minicbor  # noqa: E402
import ogmios  # noqa: E402
import peers  # noqa: E402
import reference  # noqa: E402

FIXTURE = ROOT / "fixtures/damaged/corpus.json"
MAGIC = 4242
K, F, EPOCH = 30, 0.5, 3600  # a block every 2 s on average
PRODUCER, RELAY, DOWNSTREAM, VIA_PRODUCER = 3001, 3000, 3010, 3101
UPSTREAM_BASE = 3200  # the first port of the scripted upstream
OGMIOS_PORT, BLOCKFROST_PORT = 1337, 3040
PRODUCER_DELAY = 0.5  # seconds from the honest producer to the relay
BLOCK_PORTS = 12  # scripted upstream ports that serve block cases
SHARING_PORTS = 16  # those that wait for the relay's PeerSharing request, 300 s after a connect
HANDSHAKE_PORTS = 40  # those that serve handshake cases; the relay backs off after each one
UPSTREAM_PORTS = BLOCK_PORTS + SHARING_PORTS + HANDSHAKE_PORTS + 40  # the rest serve all others
MEMORY_MB = 20
DEPTH = 10_000
CONCURRENCY = 48  # below `serve`'s default of 100 inbound connections with the other clients
CONWAY = 6  # the hard fork combinator index of Conway; in a block its tag is 7
SPLIT = 200  # outputs of one funding transaction


def log(message):
    try:
        print(f"damaged: {message}", file=sys.stderr, flush=True)
    except OSError:
        pass


class Failure(Exception):
    pass


# CBOR ------------------------------------------------------------------------------------------

Item = collections.namedtuple("Item", "start body end major arg parent")


def walk(data):
    """The items of the first CBOR value of `data`, in preorder."""
    items = []

    def visit(at, depth, parent):
        if depth > 64:
            raise ValueError("too deep")
        major, arg, body = peers.head(data, at)
        index = len(items)
        items.append(None)
        if major in (2, 3) and arg is not None:
            end = body + arg
        elif major in (2, 3, 4, 5):
            count = None if arg is None else arg * (2 if major == 5 else 1)
            at_child, n = body, 0
            while (data[at_child] != 0xFF) if count is None else n < count:
                at_child = visit(at_child, depth + 1, index)
                n += 1
            end = at_child + 1 if count is None else at_child
        elif major == 6:
            end = visit(body, depth + 1, index)
        else:
            end = body
        items[index] = Item(at, body, end, major, arg, parent)
        return end

    visit(0, 0, -1)
    return items


def head(major, arg, width=None):
    """A CBOR head with `width` argument bytes (0, 1, 2, 4 or 8; None: the shortest)."""
    if width is None:
        return peers.prefix(major, arg)
    if width == 0:
        return bytes([major << 5 | arg])
    return bytes([major << 5 | {1: 24, 2: 25, 4: 26, 8: 27}[width]]) + arg.to_bytes(width, "big")


def uint(n):
    return head(0, n)


def bstr(data):
    return head(2, len(data)) + data


def array(*parts):
    return head(4, len(parts)) + b"".join(parts)


def indef(parts):
    return b"\x9f" + b"".join(parts) + b"\xff"


def cmap(*pairs):
    return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)


def tag24(data):
    return b"\xd8\x18" + bstr(data)


def point(p):
    return array() if p is None else array(uint(p[0]), bstr(p[1]))


def tip(p, number):
    return array(point(p), uint(number))


TRUE, FALSE, NULL = b"\xf5", b"\xf4", b"\xf6"


def boolean(value):
    return TRUE if value else FALSE


def text(value):
    raw = value.encode()
    return head(3, len(raw)) + raw


def parts(data):
    """The raw elements of the array at the start of `data`."""
    return [data[a:b] for a, b in peers.elements(data)]


def value(data):
    return peers.decode(data)[0]


def blake(data, size=32):
    return hashlib.blake2b(data, digest_size=size).digest()


def flip(data, rng, bits=1):
    out = bytearray(data)
    if not out:
        return b"\x01"
    for _ in range(bits):
        out[rng.randrange(len(out))] ^= 1 << rng.randrange(8)
    return bytes(out)


# Bech32, Ed25519 and transactions --------------------------------------------------------------

def bech32(prefix, data):
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

    def polymod(values):
        chk = 1
        for v in values:
            top = chk >> 25
            chk = (chk & 0x1FFFFFF) << 5 ^ v
            for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
                chk ^= g if (top >> i) & 1 else 0
        return chk

    acc = bits = 0
    five = []
    for byte in data:
        acc, bits = (acc << 8) | byte, bits + 8
        while bits >= 5:
            bits -= 5
            five.append((acc >> bits) & 31)
    if bits:
        five.append((acc << (5 - bits)) & 31)
    expanded = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
    check = polymod(expanded + five + [0] * 6) ^ 1
    return prefix + "1" + "".join(charset[v] for v in five + [(check >> 5 * (5 - i)) & 31 for i in range(6)])


_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, -1, _P) % _P


def _recover_x(y):
    x2 = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    return _P - x if x & 1 else x


_GY = 4 * pow(5, -1, _P) % _P
_G = (_recover_x(_GY), _GY, 1, _recover_x(_GY) * _GY % _P)


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    p, q = (y1 - x1) * (y2 - x2) % _P, (y1 + x1) * (y2 + x2) % _P
    r, s = 2 * t1 * t2 * _D % _P, 2 * z1 * z2 % _P
    e, f, g, h = q - p, s - r, s + r, q + p
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


def _mul(n, point_):
    result = (0, 1, 1, 0)
    while n:
        if n & 1:
            result = _add(result, point_)
        point_ = _add(point_, point_)
        n >>= 1
    return result


def _compress(pt):
    x, y, z, _ = pt
    inverse = pow(z, -1, _P)
    x, y = x * inverse % _P, y * inverse % _P
    return (y | (x & 1) << 255).to_bytes(32, "little")


class Key:
    """An Ed25519 payment key of the private chain, and its enterprise address."""

    def __init__(self, path):
        seed = bytes.fromhex(json.loads(Path(path).read_text())["cborHex"])[-32:]
        digest = hashlib.sha512(seed).digest()
        scalar = int.from_bytes(digest[:32], "little")
        self.scalar = (scalar & ((1 << 254) - 8)) | (1 << 254)
        self.prefix = digest[32:]
        self.vkey = _compress(_mul(self.scalar, _G))
        self.hash = blake(self.vkey, 28)
        self.address = b"\x60" + self.hash  # testnet enterprise address

    def sign(self, message):
        r = int.from_bytes(hashlib.sha512(self.prefix + message).digest(), "little") % _L
        head_ = _compress(_mul(r, _G))
        k = int.from_bytes(hashlib.sha512(head_ + self.vkey + message).digest(), "little") % _L
        return head_ + ((r + k * self.scalar) % _L).to_bytes(32, "little")


def tx_body(inputs, outputs, fee):
    return cmap((uint(0), array(*[array(bstr(i), uint(ix)) for i, ix in inputs])),
                (uint(1), array(*[array(bstr(a), uint(c)) for a, c in outputs])),
                (uint(2), uint(fee)))


def signed_tx(body, key):
    witnesses = cmap((uint(0), array(array(bstr(key.vkey), bstr(key.sign(blake(body)))))))
    return array(body, witnesses, TRUE, NULL)


def tx_id(tx):
    return blake(parts(tx)[0])


# The mux --------------------------------------------------------------------------------------

def sdu(protocol, payload, responder=False, stamp=0, length=None):
    return struct.pack(">IHH", stamp, protocol | (0x8000 if responder else 0),
                       len(payload) if length is None else length) + payload


def frames(protocol, message, responder=False):
    return [sdu(protocol, message[i:i + 12288], responder) for i in range(0, len(message), 12288)] or \
        [sdu(protocol, b"", responder)]

# Marrow's ingress limits of a connection: the message limit of the mini protocol (pkg/exchange,
# pkg/handshake) and 128 KiB of segments node to node (pkg/uplink, SDU_ROOM) or 65,543 bytes node to
# client (pkg/serve). SERVED: the relay answers (a client of this script); DIALED: the relay asks (a
# scripted upstream). The local state query of `run` holds 4 GB; its zeros stop at LARGE.
SMALL, LARGE, PEER_ROOM, LOCAL_ROOM = 65_535, 2_500_000, 131_072, 65_543
SERVED = {0: 5_760, 2: SMALL + PEER_ROOM, 3: SMALL + PEER_ROOM, 4: LARGE + PEER_ROOM, 8: SMALL + PEER_ROOM,
          10: SMALL + PEER_ROOM, 5: SMALL + LOCAL_ROOM, 6: LARGE + LOCAL_ROOM, 7: LARGE, 9: SMALL + LOCAL_ROOM}
DIALED = {0: 5_760, 2: SMALL + PEER_ROOM, 3: LARGE + PEER_ROOM, 4: SMALL + PEER_ROOM, 8: SMALL + PEER_ROOM,
          10: SMALL + PEER_ROOM}


def open_bytes(data):
    """How many zero bytes end the CBOR items of `data`: 0 when they all end or when the bytes are
    not CBOR, None when no zeros end the last one (only a break byte ends an indefinite item)."""
    at, size = 0, len(data)
    while at < size:
        levels = [1]  # items still to come at each level; None: until a break byte
        while levels:
            if at >= size:
                return None if None in levels else at + sum(levels) - size
            first, at = data[at], at + 1
            if first == 0xFF:
                if levels[-1] is not None:
                    return 0
                levels.pop()
            else:
                major, info = first >> 5, first & 31
                if 24 <= info < 28:
                    width = 1 << info - 24
                    arg = int.from_bytes(bytes(data[i] if i < size else 0 for i in range(at, at + width)))
                    at += width
                elif 27 < info < 31 or info == 31 and major not in (2, 3, 4, 5):
                    return 0
                else:
                    arg = None if info == 31 else info
                if levels[-1] is not None:
                    levels[-1] -= 1
                if major == 6:
                    levels.append(1)
                elif arg is None:
                    levels.append(None)
                elif major in (2, 3):
                    at += arg
                elif major in (4, 5):
                    levels.append(arg * (2 if major == 5 else 1))
            while levels and levels[-1] == 0:
                levels.pop()
    return max(0, at - size)


def padding(chunks, protocol, limits):
    """The zero bytes that end the message of `protocol` that `chunks` leave open: 0 when there is
    none or the frames are damaged, the ingress limit and 1 KiB when zeros do not end it within that."""
    raw, payload, at = b"".join(chunks), bytearray(), 0
    while at + 8 <= len(raw):
        size = int.from_bytes(raw[at + 6:at + 8])
        if int.from_bytes(raw[at + 4:at + 6]) & 0x7FFF == protocol:
            payload += raw[at + 8:at + 8 + size]
        at += 8 + size
    if at != len(raw):
        return 0  # a damaged or cut frame: the zeros would be a part of it
    need, limit = open_bytes(payload), limits.get(protocol, SMALL + PEER_ROOM)
    return limit + 1024 if need is None or need > limit else need


class Wire:
    """One mux connection: whole messages of each (mode bit, mini-protocol)."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.raw = bytearray()
        self.partial = {}
        self.ready = collections.deque()
        self.closed = None  # "eof" or "reset"

    def feed(self, data):
        self.raw += data
        while len(self.raw) >= 8:
            size = 8 + int.from_bytes(self.raw[6:8], "big")
            if len(self.raw) < size:
                break
            word = int.from_bytes(self.raw[4:6], "big")
            key = word >> 15, word & 0x7FFF
            buffer = self.partial.setdefault(key, bytearray())
            buffer += self.raw[8:size]
            del self.raw[:size]
            while buffer:
                try:
                    end = minicbor.skip(buffer, 0)
                except (ValueError, IndexError):
                    end = len(buffer)
                if end is None:
                    break
                self.ready.append((*key, bytes(buffer[:end])))
                del buffer[:end]

    async def next(self, timeout):
        """The next whole message as (mode, protocol, bytes), or None on a close or timeout."""
        deadline = time.monotonic() + timeout
        while not self.ready:
            left = deadline - time.monotonic()
            if self.closed or left <= 0:
                return None
            try:
                data = await asyncio.wait_for(self.reader.read(1 << 16), left)
            except asyncio.TimeoutError:
                return None
            except (ConnectionError, OSError):
                self.closed = "reset"
                return None
            if not data:
                self.closed = "eof"
                return None
            self.feed(data)
        return self.ready.popleft()

    async def send(self, chunks):
        """Write the chunks. A peer that closes or stops reading ends the writes."""
        try:
            for chunk in chunks:
                self.writer.write(chunk)
            if self.writer.transport.get_write_buffer_size() > 65536:
                await asyncio.wait_for(self.writer.drain(), 5)
        except (ConnectionError, OSError, asyncio.TimeoutError):
            pass

    async def message(self, protocol, message, responder=False):
        await self.send(frames(protocol, message, responder))

    async def expect(self, protocol, tags, timeout=10):
        """The next message of `protocol` from the peer, whose tag is in `tags`."""
        deadline = time.monotonic() + timeout
        while True:
            got = await self.next(deadline - time.monotonic())
            if got is None:
                raise Setup(f"no reply of protocol {protocol}: {self.closed or 'timeout'}")
            mode, number, message = got
            if number != protocol:
                continue
            if tags is not None and value(message)[0] not in tags:
                raise Setup(f"protocol {protocol} answered {message[:64].hex()}")
            return message

    def close(self):
        try:
            self.writer.close()
        except (ConnectionError, OSError):
            pass


class Setup(Exception):
    """The valid steps before the damage failed."""


async def connect(address):
    if isinstance(address, str):
        return Wire(*await asyncio.open_unix_connection(address))
    return Wire(*await asyncio.open_connection("127.0.0.1", address))


def n2n_proposal(versions, magic, initiator_only=True, sharing=0, query=False):
    data = array(uint(magic), boolean(initiator_only), uint(sharing), boolean(query))
    return array(uint(0), cmap(*[(uint(v), data) for v in versions]))


def n2c_proposal(versions, magic, query=False):
    return array(uint(0), cmap(*[(uint(0x8000 | v), array(uint(magic), boolean(query))) for v in versions]))


async def n2n(versions, magic, port=RELAY, **flags):
    wire = await connect(port)
    await wire.message(0, n2n_proposal(versions, magic, **flags))
    await wire.expect(0, (1,))
    return wire


async def n2c(path, versions, magic):
    wire = await connect(path)
    await wire.message(0, n2c_proposal(versions, magic))
    await wire.expect(0, (1,))
    return wire


# Changes of one message ----------------------------------------------------------------------

NEST = {"array": (b"\x81", b""), "map": (b"\xa1\x00", b""), "tag": (b"\xd8\x18", b""),
        "constr": (b"\xd8\x79\x81", b""), "indefarray": (b"\x9f", b"\xff"),
        "indefmap": (b"\xbf\x00", b"\xff")}


def nested(variant):
    opening, closing = NEST[variant]
    return opening * DEPTH + b"\x00" + closing * DEPTH


def boundaries(items, size):
    return sorted({p for it in items for p in (it.start, it.end) if 0 < p < size})


INT_VALUES = (0, 1, 23, 24, 255, 256, 65535, 65536, 2**31, 2**32 - 1, 2**32, 2**63 - 1, 2**63, 2**64 - 1)


def systematic(sample):
    """Every structural change of one message, as (kind, ...) tuples."""
    items = walk(sample)
    out = [("cut", i) for i in range(len(boundaries(items, len(sample))))]
    for k, it in enumerate(items):
        if it.end - it.start > 1:
            out.append(("cutmid", k))
        out += [("type", k, m) for m in range(8) if m != it.major]
        if it.major < 7:
            out += [("len", k, w) for w in (16, 32, 63)]
            used = it.body - it.start - 1
            out += [("nonmin", k, w) for w in (1, 2, 4, 8) if w > used and it.arg is not None]
            out.append(("tagwrap", k))
        if it.major in (2, 3, 4, 5):
            out.append(("indef", k))
        out.append(("nest", k, "array"))
        if k == 0 or k == len(items) - 1:
            out += [("nest", k, v) for v in NEST if v != "array"]
        if it.major in (0, 1):
            out += [("value", k, v) for v in range(len(INT_VALUES) + 1)]
        if it.major in (2, 3) and it.arg is not None:
            out += [("value", k, v) for v in range(5)]
        if k:
            out += [("drop", k), ("dup", k)]
    out += [("trail", v) for v in range(7)]
    return out


def change_message(data, change, rng):
    """`data` with one change. Structural kinds take an item index modulo the item count."""
    kind = change[0]
    if kind == "trail":
        v = change[1]
        return data + (b"\x00", b"\xff", rng.randbytes(16), data, data[:max(1, len(data) // 2)], b"\x81",
                       b"\x00" * 64)[v]
    if kind in ("flip", "bytes", "insert", "delete", "random", "multi"):
        return random_change(data, kind, rng)
    items = walk(data)
    if kind == "cut":
        bounds = boundaries(items, len(data))
        return data[:bounds[change[1] % len(bounds)]] if bounds else data[:1]
    k = change[1] % len(items)
    it = items[k]
    if kind == "cutmid":
        return data[:(it.start + it.end + 1) // 2]
    if kind == "type":
        major = change[2] if change[2] != it.major else (it.major + 1) % 8
        return data[:it.start] + bytes([major << 5 | data[it.start] & 31]) + data[it.start + 1:]
    if kind == "len":
        arg = {16: 1 << 16, 32: 1 << 32, 63: 1 << 63}[change[2]]
        return data[:it.start] + head(it.major, arg, 4 if change[2] == 16 else 8) + data[it.body:]
    if kind == "nonmin":
        arg = it.arg or 0
        width = change[2]
        if arg >= 1 << 8 * width:
            width = 8
        return data[:it.start] + head(it.major, arg, width) + data[it.body:]
    if kind == "tagwrap":
        return data[:it.start] + head(6, (2, 24, 258, 121)[k % 4]) + data[it.start:]
    if kind == "indef":
        if it.major in (2, 3):
            chunk = data[it.start:it.end] if it.arg is not None else data[it.body:it.end - 1]
            return data[:it.start] + bytes([it.major << 5 | 31]) + chunk + data[it.end:]
        body = data[it.body:it.end if it.arg is not None else it.end - 1]
        return data[:it.start] + bytes([it.major << 5 | 31]) + body + data[it.end:] + b"\x00" * 64
    if kind == "nest":
        return data[:it.start] + nested(change[2]) + data[it.end:]
    if kind == "value":
        v = change[2]
        if it.major in (0, 1):
            if v == len(INT_VALUES):
                return data[:it.start] + head(1, 0) + data[it.end:]
            return data[:it.start] + head(it.major, INT_VALUES[v]) + data[it.end:]
        size = (it.arg or 0)
        size = (size + 1, max(0, size - 1), 0, size * 2 + 1, size + 4096)[v % 5]  # a live item's type may differ
        return data[:it.start] + head(it.major, size) + rng.randbytes(size) + data[it.end:]
    parent = items[it.parent] if it.parent >= 0 else None
    if parent is None or parent.arg is None or parent.major not in (4, 5):
        fixed = data
    else:  # keep the container's own count right
        count = parent.arg - 1 if kind == "drop" else parent.arg + 1
        if parent.major == 5:
            count = parent.arg
        fixed = data[:parent.start] + head(parent.major, max(0, count)) + data[parent.body:]
    shift = len(fixed) - len(data)
    start, end = it.start + shift, it.end + shift
    if kind == "drop":
        return fixed[:start] + fixed[end:]
    if kind == "dup":
        return fixed[:end] + fixed[start:end] + fixed[end:]
    raise ValueError(change)


def random_change(data, kind, rng):
    if kind == "multi":
        for _ in range(rng.randint(2, 5)):
            data = random_change(data, rng.choice(("flip", "bytes", "insert", "delete")), rng)
        return data
    if kind == "random":
        return rng.randbytes(rng.choice((1, 2, 7, 33, 500)))
    if not data:
        return rng.randbytes(4)
    at = rng.randrange(len(data))
    span = rng.randint(1, max(1, min(16, len(data) - at)))
    if kind == "flip":
        return flip(data, rng, rng.randint(1, 4))
    if kind == "bytes":
        return data[:at] + rng.randbytes(span) + data[at + span:]
    if kind == "insert":
        return data[:at] + rng.randbytes(span) + data[at:]
    return data[:at] + data[at + span:]


RANDOM_KINDS = ("flip", "bytes", "insert", "delete", "multi", "multi", "random")

# Changes of the framing ------------------------------------------------------------------------

FRAMING = ([("split", "bytes")] + [("split", "two", i) for i in range(4)] + [("split", "rand", i) for i in range(4)]
           + [("batch", n) for n in (2, 10, 100, 1000)] + [("twice",)]
           + [("empty", w) for w in ("before", "after", "middle")]
           + [("maxsdu", v) for v in ("copies", "garbage", "zeros", "tail")]
           + [("proto", p) for p in (1, 11, 127, 0x7FFF)] + [("otherproto",), ("dir",)]
           + [("sdulen", d) for d in (1, -1)] + [("header", n) for n in (1, 4, 7)]
           + [("midstop", how) for how in ("close", "halfclose", "reset")])


def change_frames(protocol, message, change, rng, other, responder=False):
    """(chunks, the stream stays on a segment boundary, what follows) of a framing change."""
    kind = change[0]
    size = len(message)
    if kind == "split":
        if change[1] == "bytes":
            return [sdu(protocol, message[i:i + 1], responder) for i in range(min(size, 4000))] + \
                (frames(protocol, message[4000:], responder) if size > 4000 else []), True, None
        if change[1] == "two":
            bounds = boundaries(walk(message), size) or [1]
            cut = bounds[change[2] % len(bounds)]
        else:
            cut = rng.randrange(1, max(2, size))
        return frames(protocol, message[:cut], responder) + frames(protocol, message[cut:], responder), True, None
    if kind == "batch":
        count = min(change[1], 65535 // max(1, size))
        return [sdu(protocol, message * max(1, count), responder)], True, None
    if kind == "twice":
        return frames(protocol, message, responder) * 2, True, None
    if kind == "empty":
        empty = sdu(protocol, b"", responder)
        if change[1] == "before":
            return [empty] + frames(protocol, message, responder), True, None
        if change[1] == "after":
            return frames(protocol, message, responder) + [empty], True, None
        half = size // 2
        return [sdu(protocol, message[:half], responder), empty, sdu(protocol, message[half:], responder)], True, None
    if kind == "maxsdu":
        variant = change[1]
        if variant == "copies":
            payload = (message * (65535 // max(1, size) + 1))[:65535]
        elif variant == "garbage":
            payload = rng.randbytes(65535)
        elif variant == "zeros":
            payload = bytes(65535)
        else:
            payload = (message + b"\xff" * 65535)[:65535]
        return [sdu(protocol, payload, responder)], True, None
    if kind == "proto":
        return frames(change[1], message, responder), True, None
    if kind == "otherproto":
        return frames(other, message, responder), True, None
    if kind == "dir":
        return frames(protocol, message, not responder), True, None
    if kind == "sdulen":
        length = max(0, size + change[1])
        return [sdu(protocol, message, responder, length=length)], False, None
    if kind == "header":
        return [sdu(protocol, message, responder)[:change[1]]], False, "halfclose"
    if kind == "midstop":
        return [sdu(protocol, message, responder)[:8 + size // 2]], False, change[1]
    raise ValueError(change)


def random_framing(rng):
    return rng.choice((("split", "rand", rng.randrange(1000)), ("batch", rng.randrange(2, 400)), ("twice",),
                       ("sdulen", rng.choice((2, -2, 7, 30000))), ("proto", rng.randrange(1, 0x7FFF))))


def apply(protocol, message, change, rng, other, responder=False):
    """(chunks, aligned, after) of any change of a mux message."""
    if change[0] in {c[0] for c in FRAMING}:
        return change_frames(protocol, message, change, rng, other, responder)
    return frames(protocol, change_message(message, change, rng), responder), True, None


# The corpus -----------------------------------------------------------------------------------

class Context:
    """The live objects that a case's message is made from. The fixture's context makes the
    samples that the case list counts items in, so that case numbers are the same in every run."""

    def __init__(self, magic, points, number, header, block, tx, address, versions):
        self.magic = magic
        self.points = points  # [(slot, hash)], newest first, at least 3
        self.number = number  # block number of points[0]
        self.header = header  # NtN header: [era index, tag24(header)]
        self._block = block   # [block era tag, block] (the content of the tag24 of MsgBlock), or a maker
        self._tx = tx         # a signed transaction, or a maker: signing costs 5 ms
        self.address = address
        self.versions = versions  # {"n2n": [...], "n2c": [...]}

    @property
    def block(self):
        if callable(self._block):
            self._block = self._block()
        return self._block

    @property
    def tx(self):
        if callable(self._tx):
            self._tx = self._tx()
        return self._tx

    @property
    def tip(self):
        return tip(self.points[0], self.number)

    @property
    def txid(self):
        return tx_id(self.tx)


def fixture_context(versions):
    data = json.loads(FIXTURE.read_bytes())
    return Context(data["magic"], [(s, bytes.fromhex(h)) for s, h in data["points"]], data["number"],
                   bytes.fromhex(data["header"]), bytes.fromhex(data["block"]), bytes.fromhex(data["tx"]),
                   bytes.fromhex(data["address"]), versions)


class Template:
    def __init__(self, name, channel, proto, message, *, setup=None, inner=None, wrap=None, slow=False,
                 sharing=False, utxo=False, weight=1.0, hidden=False):
        self.name, self.channel, self.proto = name, channel, proto
        self.message, self.setup, self.inner, self.wrap = message, setup, inner, wrap
        self.slow, self.sharing, self.utxo, self.weight = slow, sharing, utxo, weight
        self.hidden = hidden  # held cases only, not the list
        self.group = f"{channel}.{name.split('.')[1]}" if channel in ("n2n", "n2c") else channel

    def build(self, ctx):
        if self.inner:
            return self.wrap(ctx, self.inner(ctx))
        return self.message(ctx)


TEMPLATES = {}


def template(*args, **kwargs):
    t = Template(*args, **kwargs)
    TEMPLATES[t.name] = t
    return t


def era_tx(tx):
    return array(uint(CONWAY), tag24(tx))


async def find(wire, ctx, protocol):
    await wire.message(protocol, array(uint(4), indef([point(p) for p in ctx.points[:3]])))
    await wire.expect(protocol, (5,))


def chain_points(ctx):
    return array(uint(4), indef([point(p) for p in ctx.points[:3]] + [point(None)]))


async def acquire(wire, ctx):
    await wire.message(7, array(uint(8)))
    await wire.expect(7, (1,))


async def monitor(wire, ctx):
    await wire.message(9, array(uint(1)))
    await wire.expect(9, (2,))


async def tx_requested(wire, ctx):
    await wire.message(4, array(uint(6)))
    return await wire.expect(4, (0,), 75)


async def txs_requested(wire, ctx):
    await tx_requested(wire, ctx)
    await wire.message(4, array(uint(1), indef([array(array(uint(CONWAY), bstr(ctx.txid)), uint(len(ctx.tx)))])))
    await wire.expect(4, (2,), 75)


def n2n_templates():
    hs = lambda **kw: lambda c: n2n_proposal(c.versions["n2n"], c.magic, **kw)
    template("n2n.handshake.propose", "n2n", 0, hs())
    template("n2n.handshake.duplex", "n2n", 0, hs(initiator_only=False, sharing=1))
    template("n2n.handshake.query", "n2n", 0, hs(query=True))
    template("n2n.handshake.accept", "n2n", 0,
             lambda c: array(uint(1), uint(c.versions["n2n"][-1]), array(uint(c.magic), FALSE, uint(1), FALSE)))
    template("n2n.handshake.refuse", "n2n", 0, lambda c: array(uint(2), array(uint(0), array(uint(14)))))
    cs_find = lambda w, c: find(w, c, 2)
    template("n2n.chainsync.find", "n2n", 2, chain_points)
    template("n2n.chainsync.next", "n2n", 2, lambda c: array(uint(0)), setup=cs_find)
    template("n2n.chainsync.done", "n2n", 2, lambda c: array(uint(7)), setup=cs_find)
    template("n2n.chainsync.await", "n2n", 2, lambda c: array(uint(1)))
    template("n2n.chainsync.rollforward", "n2n", 2, None, inner=lambda c: c.header,
             wrap=lambda c, h: array(uint(2), h, c.tip))
    template("n2n.chainsync.rollbackward", "n2n", 2, lambda c: array(uint(3), point(c.points[1]), c.tip))
    template("n2n.chainsync.intersect", "n2n", 2, lambda c: array(uint(5), point(c.points[1]), c.tip))
    template("n2n.chainsync.notfound", "n2n", 2, lambda c: array(uint(6), c.tip))
    template("n2n.blockfetch.range", "n2n", 3, lambda c: array(uint(0), point(c.points[1]), point(c.points[0])))
    template("n2n.blockfetch.done", "n2n", 3, lambda c: array(uint(1)))
    template("n2n.blockfetch.start", "n2n", 3, lambda c: array(uint(2)))
    template("n2n.blockfetch.block", "n2n", 3, None, inner=lambda c: c.block,
             wrap=lambda c, b: array(uint(4), tag24(b)))
    template("n2n.blockfetch.batchdone", "n2n", 3, lambda c: array(uint(5)))
    template("n2n.keepalive.ping", "n2n", 8, lambda c: array(uint(0), uint(1234)))
    template("n2n.keepalive.done", "n2n", 8, lambda c: array(uint(2)))
    template("n2n.keepalive.response", "n2n", 8, lambda c: array(uint(1), uint(1234)))
    template("n2n.peersharing.request", "n2n", 10, lambda c: array(uint(0), uint(5)), sharing=True)
    template("n2n.peersharing.done", "n2n", 10, lambda c: array(uint(2)), sharing=True)
    template("n2n.peersharing.peers", "n2n", 10,
             lambda c: array(uint(1), array(array(uint(0), uint(0x7F000001), uint(3001)))), sharing=True)
    template("n2n.txsubmission.init", "n2n", 4, lambda c: array(uint(6)))
    template("n2n.txsubmission.requestids", "n2n", 4, lambda c: array(uint(0), TRUE, uint(0), uint(1)))
    template("n2n.txsubmission.requesttxs", "n2n", 4,
             lambda c: array(uint(2), indef([array(uint(CONWAY), bstr(c.txid))])))
    template("n2n.txsubmission.done", "n2n", 4, lambda c: array(uint(4)))
    template("n2n.txsubmission.ids", "n2n", 4,
             lambda c: array(uint(1), indef([array(array(uint(CONWAY), bstr(c.txid)), uint(len(c.tx)))])),
             setup=tx_requested, slow=True, weight=0.3, utxo=True)
    template("n2n.txsubmission.txs", "n2n", 4, None, setup=txs_requested, inner=lambda c: c.tx,
             wrap=lambda c, tx: array(uint(3), indef([era_tx(tx)])), slow=True, utxo=True)


QUERIES = {
    "start": array(uint(1)),
    "blockno": array(uint(2)),
    "point": array(uint(3)),
    "history": array(uint(0), array(uint(2), array(uint(0)))),
    "era": array(uint(0), array(uint(2), array(uint(1)))),
}


def block_query(tag, *args):
    return array(uint(0), array(uint(0), array(uint(CONWAY), array(uint(tag), *args))))


def n2c_templates():
    template("n2c.handshake.propose", "n2c", 0, lambda c: n2c_proposal(c.versions["n2c"], c.magic))
    template("n2c.handshake.query", "n2c", 0, lambda c: n2c_proposal(c.versions["n2c"], c.magic, True))
    template("n2c.handshake.accept", "n2c", 0,
             lambda c: array(uint(1), uint(0x8000 | c.versions["n2c"][-1]), array(uint(c.magic), FALSE)))
    lcs = lambda w, c: find(w, c, 5)
    template("n2c.chainsync.find", "n2c", 5, chain_points)
    template("n2c.chainsync.next", "n2c", 5, lambda c: array(uint(0)), setup=lcs)
    template("n2c.chainsync.done", "n2c", 5, lambda c: array(uint(7)), setup=lcs)
    template("n2c.chainsync.rollforward", "n2c", 5, None, inner=lambda c: c.block,
             wrap=lambda c, b: array(uint(2), tag24(b), c.tip))
    template("n2c.lsq.acquire", "n2c", 7, lambda c: array(uint(8)))
    template("n2c.lsq.acquirepoint", "n2c", 7, lambda c: array(uint(0), point(c.points[1])))
    template("n2c.lsq.acquireimmutable", "n2c", 7, lambda c: array(uint(10)))
    queries = dict(QUERIES)
    queries.update(epoch=block_query(1), params=block_query(3), pools=block_query(16), genesis=block_query(11),
                   ledgertip=block_query(0), stakedist=block_query(5), constitution=block_query(23),
                   govstate=block_query(24), dreps=block_query(25, b"\xd9\x01\x02" + array()),
                   account=block_query(29))
    for name, query in queries.items():
        template(f"n2c.lsq.query-{name}", "n2c", 7, lambda c, q=query: array(uint(3), q), setup=acquire,
                 weight=0.5)
    template("n2c.lsq.query-utxoaddress", "n2c", 7,
             lambda c: array(uint(3), block_query(6, array(bstr(c.address)))), setup=acquire)
    template("n2c.lsq.query-utxotxin", "n2c", 7,
             lambda c: array(uint(3), block_query(15, array(array(bstr(c.txid), uint(0))))), setup=acquire)
    template("n2c.lsq.query-cbor", "n2c", 7, lambda c: array(uint(3), block_query(9, array(uint(3)))), setup=acquire)
    template("n2c.lsq.release", "n2c", 7, lambda c: array(uint(5)), setup=acquire)
    template("n2c.lsq.reacquire", "n2c", 7, lambda c: array(uint(6), point(c.points[1])), setup=acquire)
    template("n2c.lsq.reacquiretip", "n2c", 7, lambda c: array(uint(9)), setup=acquire)
    template("n2c.lsq.reacquireimmutable", "n2c", 7, lambda c: array(uint(11)), setup=acquire)
    template("n2c.lsq.done", "n2c", 7, lambda c: array(uint(7)))
    template("n2c.lsq.acquired", "n2c", 7, lambda c: array(uint(1)))
    template("n2c.lsq.result", "n2c", 7, lambda c: array(uint(4), uint(0)))
    template("n2c.submit.tx", "n2c", 6, None, inner=lambda c: c.tx, wrap=lambda c, tx: array(uint(0), era_tx(tx)),
             utxo=True, weight=8.0)
    template("n2c.submit.done", "n2c", 6, lambda c: array(uint(3)))
    template("n2c.submit.accept", "n2c", 6, lambda c: array(uint(1)))
    template("n2c.monitor.acquire", "n2c", 9, lambda c: array(uint(1)))
    template("n2c.monitor.next", "n2c", 9, lambda c: array(uint(5)), setup=monitor)
    template("n2c.monitor.has", "n2c", 9, lambda c: array(uint(7), array(uint(CONWAY), bstr(c.txid))), setup=monitor)
    template("n2c.monitor.sizes", "n2c", 9, lambda c: array(uint(9)), setup=monitor)
    template("n2c.monitor.measures", "n2c", 9, lambda c: array(uint(11)), setup=monitor)
    template("n2c.monitor.release", "n2c", 9, lambda c: array(uint(3)), setup=monitor)
    template("n2c.monitor.done", "n2c", 9, lambda c: array(uint(0)))
    template("n2c.monitor.acquired", "n2c", 9, lambda c: array(uint(2), uint(1)))


# The data APIs -------------------------------------------------------------------------------

def request(method, path, body=b"", content_type=None, extra=()):
    lines = [f"{method} {path} HTTP/1.1".encode(), b"Host: 127.0.0.1"]
    if content_type:
        lines.append(f"Content-Type: {content_type}".encode())
    if body or method == "POST":
        lines.append(b"Content-Length: %d" % len(body))
    lines += list(extra)
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def rpc(method, params=None, ident=1):
    message = {"jsonrpc": "2.0", "method": method, "id": ident}
    if params is not None:
        message["params"] = params
    return json.dumps(message, separators=(",", ":")).encode()


def ws_point(p):
    return {"slot": p[0], "id": p[1].hex()}


async def ws_find(ws, ctx):
    await ws.text(rpc("findIntersection", {"points": [ws_point(ctx.points[0])]}))
    await ws.reply(10)


async def ws_acquire(ws, ctx):
    await ws.text(rpc("acquireLedgerState", {"point": ws_point(ctx.points[1])}))
    await ws.reply(10)


async def ws_mempool(ws, ctx):
    await ws.text(rpc("acquireMempool"))
    await ws.reply(10)


OGMIOS_CALLS = {
    "tip": lambda c: rpc("queryNetwork/tip"),
    "height": lambda c: rpc("queryNetwork/blockHeight"),
    "genesis": lambda c: rpc("queryNetwork/genesisConfiguration", {"era": "conway"}),
    "epoch": lambda c: rpc("queryLedgerState/epoch"),
    "params": lambda c: rpc("queryLedgerState/protocolParameters"),
    "utxo": lambda c: rpc("queryLedgerState/utxo",
                          {"outputReferences": [{"transaction": {"id": c.txid.hex()}, "index": 0}]}),
    "utxoaddress": lambda c: rpc("queryLedgerState/utxo", {"addresses": [bech32("addr_test", c.address)]}),
    "pools": lambda c: rpc("queryLedgerState/stakePools"),
    "rewards": lambda c: rpc("queryLedgerState/rewardAccountSummaries", {"keys": ["00" * 28]}),
}


def submit_params(tx):
    return {"transaction": {"cbor": tx.hex()}}


def api_templates():
    for name, call in OGMIOS_CALLS.items():
        template(f"ogmios.http.{name}", "ogmios-http", None, lambda c, f=call: request("POST", "/", f(c), "application/json"),
                 weight=0.4)
    template("ogmios.http.health", "ogmios-http", None, lambda c: request("GET", "/health"))
    template("ogmios.http.metrics", "ogmios-http", None, lambda c: request("GET", "/metrics"))
    template("ogmios.http.session", "ogmios-http", None, lambda c: request("POST", "/", rpc("nextBlock"), "application/json"))
    for verb in ("submit", "evaluate"):
        method = f"{verb}Transaction"
        template(f"ogmios.http.{verb}", "ogmios-http", None, None, inner=lambda c: c.tx,
                 wrap=lambda c, tx, m=method: request("POST", "/", rpc(m, submit_params(tx)), "application/json"),
                 utxo=True, weight=2.0)
    for name in ("tip", "params", "utxoaddress"):
        template(f"ogmios.ws.{name}", "ogmios-ws", None, OGMIOS_CALLS[name], weight=0.5)
    template("ogmios.ws.find", "ogmios-ws", None,
             lambda c: rpc("findIntersection", {"points": [ws_point(p) for p in c.points[:3]] + ["origin"]}))
    template("ogmios.ws.next", "ogmios-ws", None, lambda c: rpc("nextBlock"), setup=ws_find)
    template("ogmios.ws.acquire", "ogmios-ws", None, lambda c: rpc("acquireLedgerState", {"point": ws_point(c.points[0])}))
    template("ogmios.ws.query", "ogmios-ws", None, lambda c: rpc("queryLedgerState/epoch"), setup=ws_acquire)
    template("ogmios.ws.release", "ogmios-ws", None, lambda c: rpc("releaseLedgerState"), setup=ws_acquire)
    template("ogmios.ws.mempool", "ogmios-ws", None, lambda c: rpc("acquireMempool"))
    template("ogmios.ws.nexttx", "ogmios-ws", None, lambda c: rpc("nextTransaction", {"fields": "all"}), setup=ws_mempool)
    template("ogmios.ws.hastx", "ogmios-ws", None, lambda c: rpc("hasTransaction", {"id": c.txid.hex()}), setup=ws_mempool)
    template("ogmios.ws.submit", "ogmios-ws", None, None, inner=lambda c: c.tx,
             wrap=lambda c, tx: rpc("submitTransaction", submit_params(tx)), utxo=True, weight=2.0)
    base = "/api/v0"
    paths = {
        "root": lambda c: f"{base}/", "health": lambda c: f"{base}/health",
        "latest": lambda c: f"{base}/blocks/latest", "block": lambda c: f"{base}/blocks/{c.points[1][1].hex()}",
        "number": lambda c: f"{base}/blocks/{c.number}", "slot": lambda c: f"{base}/blocks/slot/{c.points[1][0]}",
        "blocktxs": lambda c: f"{base}/blocks/{c.points[1][1].hex()}/txs",
        "next": lambda c: f"{base}/blocks/{c.points[2][1].hex()}/next?count=3&page=1",
        "tx": lambda c: f"{base}/txs/{c.txid.hex()}", "txutxos": lambda c: f"{base}/txs/{c.txid.hex()}/utxos",
        "address": lambda c: f"{base}/addresses/{bech32('addr_test', c.address)}/utxos?page=1&count=10&order=desc",
        "addresstxs": lambda c: f"{base}/addresses/{bech32('addr_test', c.address)}/transactions?from=1:0&to=100000",
        "params": lambda c: f"{base}/epochs/latest/parameters", "epoch": lambda c: f"{base}/epochs/latest",
        "pools": lambda c: f"{base}/pools?page=1&count=5", "network": lambda c: f"{base}/network",
        "genesis": lambda c: f"{base}/genesis", "account": lambda c: f"{base}/accounts/stake_test1uqehkck0lajq8gr28t9uxnuvgcqrc6070x3k9r8048z8y5gssrtvn",
    }
    for name, path in paths.items():
        template(f"blockfrost.{name}", "blockfrost", None, lambda c, p=path: request("GET", p(c)), weight=0.5)
    template("blockfrost.submit", "blockfrost", None, None, inner=lambda c: c.tx,
             wrap=lambda c, tx: request("POST", f"{base}/tx/submit", tx, "application/cbor"), utxo=True, weight=2.0)
    template("blockfrost.evaluate", "blockfrost", None, None, inner=lambda c: c.tx,
             wrap=lambda c, tx: request("POST", f"{base}/utils/txs/evaluate", tx.hex().encode(), "application/cbor"),
             utxo=True)
    template("blockfrost.evaluateutxos", "blockfrost", None, None, inner=lambda c: c.tx,
             wrap=lambda c, tx: request("POST", f"{base}/utils/txs/evaluate/utxos",
                                        json.dumps({"cbor": tx.hex(), "additionalUtxoSet": []}).encode(),
                                        "application/json"), utxo=True)


# Changes of an HTTP request -----------------------------------------------------------------------

def http_points(data):
    """Positions where a cut is interesting: line ends, words and the middles of both."""
    marks = {0, len(data)}
    end = data.find(b"\r\n\r\n")
    header = data[:end + 4]
    for match in re.finditer(rb"\r\n| |:|\?|&|=|/", header):
        marks |= {match.start(), match.end()}
    body = data[end + 4:]
    for match in re.finditer(rb'[{}\[\]":,]', body[:4096]):
        marks |= {end + 4 + match.start(), end + 4 + match.end()}
    if body:
        marks |= {end + 4 + len(body) // 2, len(data) - 1}
    ordered = sorted(marks)
    middles = {(a + b) // 2 for a, b in zip(ordered, ordered[1:]) if b - a > 1}
    return sorted((marks | middles) - {0, len(data)})


def split_request(data):
    end = data.find(b"\r\n\r\n")
    return data[:end].split(b"\r\n"), data[end + 4:]


def join_request(lines, body):
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def with_length(data, value_):
    lines, body = split_request(data)
    lines = [line for line in lines if not line.lower().startswith(b"content-length:")]
    return join_request(lines + [b"Content-Length: " + value_], body)


def json_change(body, change, rng):
    """A change of the JSON body."""
    kind = change[0]
    if kind == "cut":
        points = [m.end() for m in re.finditer(rb'[{}\[\]":,]', body)] or [1]
        return body[:points[change[1] % len(points)]]
    if kind == "nest":
        return (b"[" * DEPTH + b"]" * DEPTH, b'{"a":' * DEPTH + b"1" + b"}" * DEPTH, b"[" * DEPTH,
                body.replace(b'"params":{', b'"params":{"x":' + b"[" * DEPTH + b"]" * DEPTH + b",", 1))[change[1]]
    if kind == "bignum":
        return re.sub(rb"\b\d+\b", (b"9" * 400, b"18446744073709551616", b"-1", b"1e400", b"9223372036854775808",
                                    b"0.5")[change[1]], body, count=1)
    if kind == "string":
        replacement = (b"\xff\xfe", b"\\u0000", b"\\ud800", b"a" * 70000, b"", b'\\"')[change[1]]
        return re.sub(rb'"([a-zA-Z/]+)"', lambda m: b'"' + replacement + b'"', body, count=1)
    if kind == "shape":
        return (b"[]", b"{}", b"null", b"1", b'""', b"[" + body + b"," + body + b"]", body + body, b"")[change[1]]
    if kind == "duplicate":
        return body.replace(b'"method"', b'"method":"queryNetwork/tip","method"', 1)
    return random_change(body, kind, rng)


JSON_CHANGES = ([("cut", i) for i in range(16)] + [("nest", i) for i in range(4)] + [("bignum", i) for i in range(6)]
                + [("string", i) for i in range(6)] + [("shape", i) for i in range(8)] + [("duplicate",)])


def http_changes(sample):
    lines, body = split_request(sample)
    out = [("hcut", i) for i in range(len(http_points(sample)))]
    out += [("half", i) for i in range(0, len(http_points(sample)), 3)]
    out += [("clen", i) for i in range(10)]
    out += [("headers", n) for n in (1, 10, 100, 500, 2000)]
    out += [("longline", w, n) for w in ("request", "header", "value") for n in (8000, 16384, 70000)]
    out += [("chunk", i) for i in range(14)]
    out += [("method", i) for i in range(6)] + [("version", i) for i in range(6)] + [("path", i) for i in range(12)]
    out += [("pipeline", n) for n in (2, 10, 100)] + [("htrail", i) for i in range(4)]
    out += [("frag", n) for n in (1, 7, 100)] + [("lf", i) for i in range(4)]
    if body and body.startswith(b"{"):
        out += [("json", *c) for c in JSON_CHANGES]
    return out


def http_change(data, change, rng):
    """(bytes to write, pieces, what follows, probe) of one damaged request."""
    kind = change[0]
    lines, body = split_request(data)
    if kind in ("hcut", "half"):
        cut = http_points(data)[change[1] % len(http_points(data))]
        return [data[:cut]], "halfclose" if kind == "half" else "wait", False
    if kind == "clen":
        size = len(body)
        given = (size + 1, size + 100, max(0, size - 1), 2**16, 2**32, 2**63, "abc", "-1", "0x10",
                 f"{size}\r\nContent-Length: {size + 3}")[change[1]]
        return [with_length(data, str(given).encode())], "halfclose" if change[1] < 2 else None, change[1] >= 2
    if kind == "headers":
        extra = [b"X-Lab-%d: %d" % (i, i) for i in range(change[1])]
        return [join_request(lines + extra, body)], None, True
    if kind == "longline":
        size = change[2]
        if change[1] == "request":
            first = lines[0].split(b" ")
            first[1] += b"?q=" + b"a" * size
            return [join_request([b" ".join(first)] + lines[1:], body)], None, True
        if change[1] == "header":
            return [join_request(lines + [b"X" + b"a" * size + b": 1"], body)], None, True
        return [join_request(lines + [b"X-Lab: " + b"a" * size], body)], None, True
    if kind == "chunk":
        base = [line for line in lines if not line.lower().startswith(b"content-length:")]
        base.append(b"Transfer-Encoding: chunked")
        good = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body) if body else b"0\r\n\r\n"
        variants = (good, b"zz\r\n%s\r\n0\r\n\r\n" % body, b"ffffffff\r\n%s" % body, b"ffffffffffffffff\r\n",
                    b"%x\r\n%s0\r\n\r\n" % (len(body), body), b"-1\r\n\r\n", b"%x;%s\r\n%s\r\n0\r\n\r\n" % (
                        len(body), b"e" * 2000, body), b"%x\r\n%s\r\n" % (len(body), body),
                    b"%x\r\n%s\r\n0\r\nX: " % (len(body), body) + b"a" * 20000 + b"\r\n\r\n",
                    b"".join(b"1\r\n%c\r\n" % byte for byte in body[:3000]) + b"0\r\n\r\n",
                    b"100000000\r\n", b"\r\n", good + b"garbage", b"0" * 100 + b"1\r\n")
        return [join_request(base, variants[change[1]])], "halfclose" if change[1] in (2, 3, 7, 10, 13) else None, False
    if kind == "method":
        first = lines[0].split(b" ")
        first[0] = (b"HEAD", b"DELETE", b"PATCH", b"G" * 4000, b"GE T", b"\x00GET")[change[1]]
        return [join_request([b" ".join(first)] + lines[1:], body)], None, True
    if kind == "version":
        first = lines[0].split(b" ")
        first[2] = (b"HTTP/1.0", b"HTTP/2.0", b"HTTP/0.9", b"HTTP/1.11", b"ICY", b"")[change[1]]
        return [join_request([b" ".join(first)] + lines[1:], body)], None, True
    if kind == "path":
        first = lines[0].split(b" ")
        first[1] = (b"*", b"", b"/" * 3000, b"/api/v0/../../etc/passwd", b"/api/v0/%00", b"/api/v0/%zz",
                    b"/api/v0/blocks/" + b"f" * 63, b"/api/v0/blocks/latest?count=999999999999999999999",
                    b"/api/v0/blocks/latest?page=-1", b"/api/v0/txs/" + b"0" * 64, b"http://example.invalid/",
                    b"/api/v0/blocks/" + b"9" * 40)[change[1]]
        return [join_request([b" ".join(first)] + lines[1:], body)], None, True
    if kind == "pipeline":
        return [data * change[1]], None, False
    if kind == "htrail":
        return [data + (b"\r\n\r\n", b"garbage\r\n\r\n", rng.randbytes(64), b"GET /health")[change[1]]], None, False
    if kind == "frag":
        step = max(1, len(data) // change[1]) if change[1] != 1 else 1
        return [data[i:i + step] for i in range(0, len(data), step)][:4000], None, True
    if kind == "lf":
        if change[1] == 0:
            return [data.replace(b"\r\n", b"\n")], "halfclose", False
        if change[1] == 1:
            return [data.replace(b"\r\n", b"\r")], "halfclose", False
        if change[1] == 2:
            return [b"\r\n\r\n" + data], None, True
        return [join_request([lines[0], b" folded: 1"] + lines[1:], body)], None, True
    if kind == "json":
        damaged = json_change(body, change[1:], rng)
        return [with_length(join_request(lines, damaged), str(len(damaged)).encode())], None, True
    if kind in RANDOM_KINDS:
        return [random_change(data, kind, rng)], "halfclose", False
    raise ValueError(change)


# WebSocket ------------------------------------------------------------------------------------

def ws_frame(opcode, payload, fin=True, rsv=0, mask=True, length=None, key=b"\x11\x22\x33\x44"):
    first = (0x80 if fin else 0) | rsv << 4 | opcode
    size = len(payload) if length is None else length
    head_ = bytearray([first])
    bit = 0x80 if mask else 0
    if size < 126:
        head_.append(bit | size)
    elif size < 1 << 16:
        head_ += bytes([bit | 126]) + size.to_bytes(2, "big")
    else:
        head_ += bytes([bit | 127]) + size.to_bytes(8, "big")
    if not mask:
        return bytes(head_) + payload
    repeated = (key * (len(payload) // 4 + 1))[:len(payload)]
    masked = (int.from_bytes(payload, "big") ^ int.from_bytes(repeated, "big")).to_bytes(len(payload), "big")
    return bytes(head_) + key + masked


class WebSocket:
    """A client of the Ogmios listener for one case."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.buffer = bytearray()
        self.closed = None

    async def open(self):
        key = base64.b64encode(os.urandom(16)).decode()
        self.writer.write(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{OGMIOS_PORT}\r\nUpgrade: websocket\r\n"
                          f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
        status, _ = await asyncio.wait_for(read_head(self.reader), 10)
        if status != 101:
            raise Setup(f"no WebSocket upgrade: {status}")

    async def send(self, data):
        try:
            self.writer.write(data)
            await asyncio.wait_for(self.writer.drain(), 5)
        except (ConnectionError, OSError, asyncio.TimeoutError):
            pass

    async def text(self, payload):
        await self.send(ws_frame(1, payload))

    async def frame(self, timeout):
        """(fin, opcode, payload) of the next server frame, or None on close or timeout."""
        deadline = time.monotonic() + timeout
        while True:
            parsed = self.parse()
            if parsed:
                return parsed
            left = deadline - time.monotonic()
            if self.closed or left <= 0:
                return None
            try:
                data = await asyncio.wait_for(self.reader.read(1 << 16), left)
            except asyncio.TimeoutError:
                return None
            except (ConnectionError, OSError):
                self.closed = "reset"
                return None
            if not data:
                self.closed = "eof"
                return None
            self.buffer += data

    def parse(self):
        data = self.buffer
        if len(data) < 2:
            return None
        size, at = data[1] & 0x7F, 2
        if size == 126:
            if len(data) < 4:
                return None
            size, at = int.from_bytes(data[2:4], "big"), 4
        elif size == 127:
            if len(data) < 10:
                return None
            size, at = int.from_bytes(data[2:10], "big"), 10
        if len(data) < at + size:
            return None
        frame = bool(data[0] & 0x80), data[0] & 0x0F, bytes(data[at:at + size])
        del self.buffer[:at + size]
        return frame

    async def reply(self, timeout):
        """The next whole JSON message."""
        message = bytearray()
        while True:
            got = await self.frame(timeout)
            if got is None or got[1] == 8:
                raise Setup(f"no WebSocket reply: {got}")
            fin, opcode, payload = got
            if opcode >= 8:
                continue
            message += payload
            if fin:
                return json.loads(message)


def ws_changes(sample):
    out = [("wcut", i) for i in range(12)] + [("fragment", n) for n in (2, 3, 16, 1000)]
    out += [("fragment-empty",), ("fragment-ping",), ("fragment-ctl",), ("contnostart",), ("newdata",),
            ("finmissing",)]
    out += [("rsv", r) for r in range(1, 8)] + [("opcode", o) for o in (3, 4, 5, 6, 7, 11, 12, 13, 14, 15)]
    out += [("nomask",), ("bigping", 126), ("bigping", 1000), ("ping", 0), ("ping", 125), ("pingflood", 1000),
            ("pong",), ("binary",), ("utf8", 0), ("utf8", 1), ("utf8", 2)]
    out += [("close", c) for c in (1000, 1001, 999, 1004, 1005, 1006, 1015, 2999, 3000, 4999, 5000, 0, 65535)]
    out += [("closeshort",), ("closeutf8",), ("closelong",)]
    out += [("length", w) for w in (16, 32, 63, 64)] + [("shortlength",), ("longlength",), ("unfinished", 0),
                                                        ("unfinished", 1)]
    out += [("json", *c) for c in JSON_CHANGES]
    return out


def ws_change(payload, change, rng):
    """(frames, what follows) of one damaged WebSocket message."""
    kind = change[0]
    whole = ws_frame(1, payload)
    if kind == "wcut":
        cuts = (1, 2, 3, 5, 6, 7, 8, len(whole) // 4, len(whole) // 2, 3 * len(whole) // 4, len(whole) - 2,
                len(whole) - 1)
        return [whole[:cuts[change[1]]]], "wait"
    if kind == "fragment":
        count = min(change[1], max(2, len(payload)))
        step = max(1, len(payload) // count)
        pieces = [payload[i:i + step] for i in range(0, len(payload), step)]
        return [ws_frame(1 if i == 0 else 0, piece, fin=i == len(pieces) - 1) for i, piece in enumerate(pieces)], None
    half = len(payload) // 2
    if kind == "fragment-empty":
        return [ws_frame(1, b"", fin=False), ws_frame(0, payload, fin=False), ws_frame(0, b"")], None
    if kind == "fragment-ping":
        return [ws_frame(1, payload[:half], fin=False), ws_frame(9, b"mid"), ws_frame(0, payload[half:])], None
    if kind == "fragment-ctl":
        return [ws_frame(9, b"x", fin=False), ws_frame(0, b"y")], None
    if kind == "contnostart":
        return [ws_frame(0, payload)], None
    if kind == "newdata":
        return [ws_frame(1, payload[:half], fin=False), ws_frame(1, payload[half:])], None
    if kind == "finmissing":
        return [ws_frame(1, payload, fin=False)], None
    if kind == "rsv":
        return [ws_frame(1, payload, rsv=change[1])], None
    if kind == "opcode":
        return [ws_frame(change[1], payload)], None
    if kind == "nomask":
        return [ws_frame(1, payload, mask=False)], None
    if kind == "bigping":
        return [ws_frame(9, b"p" * change[1])], None
    if kind == "ping":
        return [ws_frame(9, b"p" * change[1]), whole], None
    if kind == "pingflood":
        return [ws_frame(9, b"p" * 100)] * change[1] + [whole], None
    if kind == "pong":
        return [ws_frame(10, b"unasked"), whole], None
    if kind == "binary":
        return [ws_frame(2, payload)], None
    if kind == "utf8":
        bad = (b"\xff" + payload, payload[:half] + b"\xc0\xaf" + payload[half:], payload[:-1] + b"\xed\xa0\x80")
        return [ws_frame(1, bad[change[1]])], None
    if kind == "close":
        return [ws_frame(8, change[1].to_bytes(2, "big") + b"bye")], None
    if kind == "closeshort":
        return [ws_frame(8, b"\x03")], None
    if kind == "closeutf8":
        return [ws_frame(8, b"\x03\xe8\xff")], None
    if kind == "closelong":
        return [ws_frame(8, b"\x03\xe8" + b"r" * 124)], None
    if kind == "length":
        size = {16: 1 << 16, 32: 1 << 32, 63: 1 << 63, 64: (1 << 64) - 1}[change[1]]
        return [ws_frame(1, payload, length=size)], "wait"
    if kind == "shortlength":
        return [ws_frame(1, payload, length=max(0, len(payload) - 3))], "wait"
    if kind == "longlength":
        return [ws_frame(1, payload, length=len(payload) + 3)], "wait"
    if kind == "unfinished":
        return [ws_frame(1, payload, fin=False)] + ([ws_frame(0, b"", fin=False)] * 100 if change[1] else []), "wait"
    if kind == "json":
        return [ws_frame(1, json_change(payload, change[1:], rng))], None
    if kind in RANDOM_KINDS:
        return [random_change(whole, kind, rng)], "wait"
    raise ValueError(change)


async def read_head(reader):
    data = await reader.readuntil(b"\r\n\r\n")
    lines = data.split(b"\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        name, _, val = line.partition(b":")
        headers[name.strip().lower()] = val.strip()
    return status, headers


async def read_response(reader, head_request=False):
    """(status, body, last) of one HTTP response. `last`: the server closes after it."""
    status, headers = await read_head(reader)
    while status == 100:
        status, headers = await read_head(reader)
    last = headers.get(b"connection", b"").lower() == b"close"
    if head_request or status in (101, 204):
        return status, b"", last
    if headers.get(b"transfer-encoding") == b"chunked":
        body = bytearray()
        while True:
            line = await reader.readuntil(b"\r\n")
            size = int(line.split(b";")[0], 16)
            chunk = await reader.readexactly(size + 2)
            if not size:
                return status, bytes(body), last
            body += chunk[:-2]
    if b"content-length" in headers:
        return status, await reader.readexactly(int(headers[b"content-length"])), last
    return status, await reader.read(), True


# Semantic changes of headers and blocks -----------------------------------------------------

HEADER_CHANGES = ("slot+1", "slot-1", "slot+100000", "number+1", "number-1", "prev", "prevorigin", "issuer",
                  "vrfkey", "vrfoutput", "vrfproof", "bodysize", "bodyhash", "hotkey", "counter", "period",
                  "opcertsig", "protocol", "kes", "eraindex", "indefinite", "longint", "extrafield", "shortbody")
BLOCK_CHANGES = ("amount", "fee", "witness", "nowitness", "addtx", "droptx", "duptx", "aux", "invalid",
                 "rehash", "slot", "number", "kes", "eratag", "indefinite", "longtag", "trailing", "indefbodies",
                 "indefwits", "segments", "empty", "older", "newer", "twice", "missing", "extra", "noblocks")


def change_header(wrapped, what, rng):
    """NtN header [era index, tag24(header)] with one semantic change."""
    outer = parts(wrapped)
    era, raw = value(outer[0]), value(outer[1])[2]
    body, signature = parts(raw)
    fields = parts(body)

    def number(i):
        return value(fields[i])

    if what in ("slot+1", "slot-1", "slot+100000"):
        fields[1] = uint(max(0, number(1) + {"slot+1": 1, "slot-1": -1, "slot+100000": 100000}[what]))
    elif what in ("number+1", "number-1"):
        fields[0] = uint(max(0, number(0) + (1 if what == "number+1" else -1)))
    elif what == "prev":
        fields[2] = bstr(flip(value(fields[2]) or bytes(32), rng))
    elif what == "prevorigin":
        fields[2] = NULL
    elif what == "issuer":
        fields[3] = bstr(flip(value(fields[3]), rng))
    elif what == "vrfkey":
        fields[4] = bstr(flip(value(fields[4]), rng))
    elif what in ("vrfoutput", "vrfproof"):
        result = parts(fields[5])
        i = 0 if what == "vrfoutput" else 1
        result[i] = bstr(flip(value(result[i]), rng))
        fields[5] = array(*result)
    elif what == "bodysize":
        fields[6] = uint(number(6) + 1)
    elif what == "bodyhash":
        fields[7] = bstr(flip(value(fields[7]), rng))
    elif what in ("hotkey", "counter", "period", "opcertsig"):
        opcert = parts(fields[8])
        if what == "hotkey":
            opcert[0] = bstr(flip(value(opcert[0]), rng))
        elif what == "counter":
            opcert[1] = uint(value(opcert[1]) + 1)
        elif what == "period":
            opcert[2] = uint(value(opcert[2]) + 1)
        else:
            opcert[3] = bstr(flip(value(opcert[3]), rng))
        fields[8] = array(*opcert)
    elif what == "protocol":
        fields[9] = array(uint(value(fields[9])[0] + 1), uint(0))
    elif what == "kes":
        signature = bstr(flip(value(signature), rng))
    elif what == "eraindex":
        era -= 1
    elif what == "extrafield":
        fields.append(uint(0))
    elif what == "shortbody":
        fields.pop()
    body = indef(fields) if what == "indefinite" else array(*fields)
    if what == "longint":
        body = body[:1] + head(0, value(fields[0]), 8) + body[1 + len(fields[0]):]
    return array(uint(era), tag24(array(body, signature)))


def change_block(block, what, rng, older=None, newer=None):
    """The [era tag, block] of a MsgBlock with one change, or a list of blocks to serve."""
    if what == "older":
        return [older or block]
    if what == "newer":
        return [newer or block]
    if what == "twice":
        return [block, block]
    if what == "missing":
        return []
    if what == "extra":
        return [block, older or block]
    if what == "noblocks":
        return None
    outer = parts(block)
    era = value(outer[0])
    header_, bodies, witnesses, aux, invalid = parts(outer[1])
    bodies_, witnesses_ = parts(bodies), parts(witnesses)
    hbody, signature = parts(header_)
    fields = parts(hbody)
    if what == "amount" and bodies_:
        body = bodies_[0]
        where = body.find(b"\x1a")
        bodies_[0] = body[:where + 4] + bytes([body[where + 4] ^ 1]) + body[where + 5:] if where >= 0 \
            else flip(body, rng)
    elif what == "fee" and bodies_:
        bodies_[0] = bodies_[0].replace(uint(1_000_000), uint(1_000_001), 1)
    elif what == "witness" and witnesses_:
        witnesses_[0] = witnesses_[0][:-3] + flip(witnesses_[0][-3:], rng)
    elif what == "nowitness" and witnesses_:
        witnesses_[0] = cmap()
    elif what == "addtx":
        spare = bodies_[0] if bodies_ else tx_body([(bytes(32), 0)], [(b"\x60" + bytes(28), 1_000_000)], 200_000)
        bodies_.append(spare)
        witnesses_.append(witnesses_[0] if witnesses_ else cmap())
    elif what == "droptx" and bodies_:
        bodies_.pop(0)
        witnesses_.pop(0)
    elif what == "duptx" and bodies_:
        bodies_.append(bodies_[0])
        witnesses_.append(witnesses_[0])
    elif what == "aux":
        aux = cmap((uint(0), cmap((uint(1), uint(2)))))
    elif what == "invalid":
        invalid = array(uint(0))
    elif what == "slot":
        fields[1] = uint(value(fields[1]) + 1)
    elif what == "number":
        fields[0] = uint(value(fields[0]) + 1)
    elif what == "kes":
        signature = bstr(flip(value(signature), rng))
    elif what == "segments":
        aux, invalid = invalid, aux
    elif what == "empty":
        bodies_, witnesses_ = [], []
    elif what not in ("rehash", "eratag", "indefinite", "longtag", "trailing", "indefbodies", "indefwits"):
        bodies_ = [flip(b, rng) for b in bodies_[:1]] + bodies_[1:]
    bodies = indef(bodies_) if what == "indefbodies" else array(*bodies_)
    witnesses = indef(witnesses_) if what == "indefwits" else array(*witnesses_)
    if what == "rehash":
        spare = tx_body([(bytes(32), 0)], [(b"\x60" + bytes(28), 1_000_000)], 200_000)
        bodies, witnesses = array(*bodies_, spare), array(*witnesses_, cmap())
        fields[6] = uint(len(bodies) + len(witnesses) + len(aux) + len(invalid))
        fields[7] = bstr(blake(b"".join(map(blake, (bodies, witnesses, aux, invalid)))))
    header_ = array(array(*fields), signature)
    section = [header_, bodies, witnesses, aux, invalid]
    content = indef(section) if what == "indefinite" else array(*section)
    tag = uint(era - 1) if what == "eratag" else head(0, era, 2) if what == "longtag" else uint(era)
    changed = head(4, 2) + tag + content
    if what == "trailing":
        changed += b"\x00"
    return [changed]


# The upstream templates: what our side of the relay's own connections sends.

UPSTREAM = {
    # name: (trigger, the protocol, a sample message of the fixture context)
    "up.handshake.accept": ("accept", 0, lambda c: array(uint(1), uint(c.versions["n2n"][-1]),
                                                        array(uint(c.magic), FALSE, uint(1), FALSE))),
    "up.handshake.refuse": ("accept", 0, lambda c: array(uint(2), array(uint(0), array(uint(14), uint(15))))),
    "up.handshake.refusereason": ("accept", 0, lambda c: array(uint(2), array(uint(2), uint(14), text("lab")))),
    "up.handshake.decodereason": ("accept", 0, lambda c: array(uint(2), array(uint(1), uint(14), text("lab")))),
    "up.handshake.table": ("accept", 0, lambda c: array(uint(3), cmap((uint(14), array(uint(c.magic), FALSE, uint(1), FALSE))))),
    "up.handshake.propose": ("accept", 0, lambda c: n2n_proposal(c.versions["n2n"], c.magic)),
    "up.keepalive.response": ("keepalive", 8, lambda c: array(uint(1), uint(0))),
    "up.chainsync.intersect": ("intersect", 2, lambda c: array(uint(5), point(c.points[2]), c.tip)),
    "up.chainsync.notfound": ("intersect", 2, lambda c: array(uint(6), c.tip)),
    "up.chainsync.rollbackward": ("rollbackward", 2, lambda c: array(uint(3), point(c.points[2]), c.tip)),
    "up.chainsync.rollforward": ("rollforward", 2, None),
    "up.chainsync.await": ("await", 2, lambda c: array(uint(1))),
    "up.blockfetch.startbatch": ("startbatch", 3, lambda c: array(uint(2))),
    "up.blockfetch.block": ("block", 3, None),
    "up.blockfetch.batchdone": ("batchdone", 3, lambda c: array(uint(5))),
    "up.txsubmission.requestids": ("requestids", 4, lambda c: array(uint(0), TRUE, uint(0), uint(3))),
    "up.txsubmission.requesttxs": ("requesttxs", 4, lambda c: array(uint(2), indef([array(uint(CONWAY), bstr(c.txid))]))),
    "up.peersharing.peers": ("sharing", 10, lambda c: array(uint(1), array(array(uint(0), uint(0x7F000001), uint(3901))))),
    "up.unsolicited.peersharing": ("accepted", 10, lambda c: array(uint(1), array())),
    "up.unsolicited.block": ("accepted", 3, lambda c: array(uint(4), tag24(c.block))),
    "up.unsolicited.rollforward": ("accepted", 2, lambda c: array(uint(2), c.header, c.tip)),
    "up.unsolicited.txids": ("accepted", 4, lambda c: array(uint(1), indef([]))),
}
UPSTREAM_INNER = {"up.chainsync.rollforward": lambda c: c.header, "up.blockfetch.block": lambda c: c.block}
UPSTREAM_GROUP = {name: f"up.{name.split('.')[1]}" for name in UPSTREAM}
BLOCK_TRIGGERS = ("startbatch", "block", "batchdone")
# These cases send their own message, not the honest reply of their trigger.
UPSTREAM_OWN = ("up.handshake.refuse", "up.handshake.refusereason", "up.handshake.decodereason", "up.handshake.table",
                "up.handshake.propose", "up.chainsync.notfound", "up.peersharing.peers")

n2n_templates()
n2c_templates()
api_templates()


def other_protocol(t):
    return {"n2n": {0: 2, 2: 3, 3: 8, 4: 2, 8: 2, 10: 8}, "n2c": {0: 5, 5: 7, 6: 7, 7: 6, 9: 7}}.get(
        t.channel, {}).get(t.proto, 8)


# The case list -----------------------------------------------------------------------------------

class Case:
    __slots__ = ("n", "name", "change", "seed")

    def __init__(self, n, name, change, seed):
        self.n, self.name, self.change, self.seed = n, name, change, seed

    @property
    def upstream(self):
        return self.name in UPSTREAM

    @property
    def group(self):
        return UPSTREAM_GROUP[self.name] if self.upstream else TEMPLATES[self.name].group

    def rng(self):
        return random.Random(f"{self.seed}/{self.n}")

    def describe(self):
        return f"case {self.n}: {self.name} {'/'.join(map(str, self.change))}"


def structural(sample):
    try:
        return systematic(sample)
    except (ValueError, IndexError, peers.Truncated):
        return []


def port_kind(trigger):
    """The kind of scripted upstream port that serves a case of this trigger."""
    if trigger == "accept":
        return "handshake"
    return "block" if trigger in BLOCK_TRIGGERS else "sharing" if trigger == "sharing" else "general"


def case_list(seed, versions, total, initiator):
    """All cases of a seed: every change of every message, then random ones up to `total`."""
    ctx = fixture_context(versions)
    picker = random.Random(seed)
    slow, fast, up = [], [], []
    for name, t in TEMPLATES.items():
        if t.hidden:
            continue
        sample = t.build(ctx)
        if t.channel in ("n2n", "n2c"):
            changes = structural(sample) + FRAMING
        elif t.channel == "ogmios-ws":
            changes = ws_changes(sample)
        else:
            changes = http_changes(sample)
        if t.inner:
            changes += [("inner", *c) for c in structural(t.inner(ctx))]
            if t.utxo:
                changes += [("inner", kind) for kind in RANDOM_KINDS] * 4
        (slow if t.slow else fast).extend((name, c, t.weight) for c in changes)
    for name, (trigger, proto, make) in UPSTREAM.items():
        inner = UPSTREAM_INNER.get(name)
        sample = make(ctx) if make else array(uint(4 if name.endswith("block") else 2),
                                              tag24(ctx.block) if name.endswith("block") else ctx.header)
        changes = structural(sample) + FRAMING
        if inner:
            changes += [("inner", *c) for c in structural(inner(ctx))]
            semantic = BLOCK_CHANGES if name.endswith("block") else HEADER_CHANGES
            changes += [("sem", what) for what in semantic] * 3
        up.extend((name, c, 1.0) for c in changes)

    def sample_of(pool, size):
        if len(pool) <= size:
            return pool
        weights = [p[2] for p in pool]
        keys = [picker.random() ** (1 / w) for w in weights]
        chosen = sorted(range(len(pool)), key=keys.__getitem__, reverse=True)[:size]
        return [pool[i] for i in sorted(chosen)]

    # The upstream cases: a handshake case costs a failed connect, a block case a new block and a
    # sharing case the relay's request, which comes 300 s after a connect. So their share is
    # smaller. Every semantic and framing change stays; the structural ones are sampled.
    pools = collections.defaultdict(list)
    for entry in up:
        pools[port_kind(UPSTREAM[entry[0]][0])].append(entry)
    quota = {"handshake": initiator // 8, "block": initiator // 6, "sharing": 2 * SHARING_PORTS}
    quota["general"] = initiator - sum(quota.values())
    up = []
    for kind, pool in pools.items():
        fixed = [p for p in pool if p[1][0] in ("sem", "trail", "sdulen", "header", "midstop")]
        rest = [p for p in pool if p[1][0] not in ("sem", "trail", "sdulen", "header", "midstop")]
        up += fixed + sample_of(rest, max(0, quota[kind] - len(fixed)))
    slow = sample_of(slow, 96)
    fast = sample_of(fast, total - len(up) - len(slow))
    cases = [(name, change) for name, change, _ in fast + slow + up]
    names = [name for name, _, _ in fast]
    while len(cases) < total:
        name = picker.choice(names)
        t = TEMPLATES[name]
        if t.channel in ("n2n", "n2c"):
            change = picker.choice([(k,) for k in RANDOM_KINDS] + [random_framing(picker)])
        else:
            change = (picker.choice(RANDOM_KINDS),)
        if t.inner and picker.random() < 0.5:
            change = ("inner", picker.choice(RANDOM_KINDS))
        cases.append((name, change))
    return [Case(n, name, change, seed) for n, (name, change) in enumerate(cases)]


# Verdicts -------------------------------------------------------------------------------------

# "held": the relay waited for the rest of a message and refused it once zero bytes ended it.
LEVEL = {"accept": 0, "open": 0, "waiting": 0, "reject": 1, "refused": 2, "closed": 2, "held": 2}
CONSENSUS = re.compile(r"submit|txsubmission\.txs|evaluate|rollforward|blockfetch\.block|up\.")


def short(message):
    try:
        item = value(message)
    except Exception:
        return message[:24].hex()
    if isinstance(item, list) and item and isinstance(item[0], int):
        if len(item) == 1:
            return str(item[0])
        return f"{item[0]}:{message[2:26].hex()}"
    return message[:24].hex()


class Recorder:
    def __init__(self, path):
        self.file = open(path, "w") if path else None
        self.verdicts = collections.Counter()
        self.count = 0
        self.failures = []
        self.by_n = {}

    def add(self, case, verdict, ms, detail=""):
        record = {"n": case.n, "g": case.group, "t": case.name, "c": list(case.change), "r": verdict,
                  "ms": round(ms, 1), "d": detail[:160]}
        self.verdicts[verdict] += 1
        self.count += 1
        self.by_n[case.n] = record
        if self.file:
            self.file.write(json.dumps(record) + "\n")
        if verdict == "error" and len(self.failures) < 50:
            self.failures.append(record)

    def close(self):
        if self.file:
            self.file.close()


# The lab --------------------------------------------------------------------------------------

def honest_link(listen, target, delay):
    """The honest producer's link to the relay, in a process of its own, so that the load of the
    test does not delay it: bytes from the target arrive `delay` later."""
    server = socket.create_server(("127.0.0.1", listen))
    while True:
        client, _ = server.accept()
        try:
            upstream = socket.create_connection(("127.0.0.1", target), timeout=5)
        except OSError:
            client.close()
            continue
        upstream.settimeout(None)
        for sock in (client, upstream):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for source, sink, wait in ((client, upstream, 0.0), (upstream, client, delay)):
            threading.Thread(target=forward, args=(source, sink, wait), daemon=True).start()


def forward(source, sink, delay):
    pending = queue.SimpleQueue()

    def read():
        try:
            while data := source.recv(1 << 16):
                pending.put((time.monotonic() + delay, data))
        except OSError:
            pass
        pending.put((0, None))

    threading.Thread(target=read, daemon=True).start()
    while True:
        at, data = pending.get()
        if data is None:
            break
        if (wait := at - time.monotonic()) > 0:
            time.sleep(wait)
        try:
            sink.sendall(data)
        except OSError:
            break
    peers.hang_up(source, sink)


def connections_to(pid, port):
    """The local ports of the established TCP connections of `pid` to 127.0.0.1:`port`."""
    inodes = set()
    for entry in os.listdir(f"/proc/{pid}/fd"):
        try:
            link = os.readlink(f"/proc/{pid}/fd/{entry}")
        except FileNotFoundError:
            continue
        if link.startswith("socket:["):
            inodes.add(link[8:-1])
    out = set()
    for line in Path(f"/proc/{pid}/net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if fields[2] == f"0100007F:{port:04X}" and fields[3] == "01" and fields[9] in inodes:
            out.add(int(fields[1].split(":")[1], 16))
    return out


class Mirror:
    """The honest producer's chain, followed node-to-node: each header as the producer sends it
    and each block as BlockFetch gives it."""

    def __init__(self, versions):
        self.versions = versions
        self.blocks = []  # {hash, slot, number, header, block, txs, at}
        self.index = {}
        self.event = asyncio.Event()

    async def run(self):
        while True:
            try:
                wire = await n2n(self.versions, MAGIC, PRODUCER)
                break
            except (OSError, Setup):
                await asyncio.sleep(0.2)
        await wire.message(2, array(uint(4), indef([array()])))
        await wire.expect(2, (5,))
        pinged = 0.0
        while True:
            if time.monotonic() - pinged > 20:  # the producer closes a peer that is silent for 97 s
                pinged = time.monotonic()
                await wire.message(8, array(uint(0), uint(1)))
            await wire.message(2, array(uint(0)))
            message = await wire.expect(2, (1, 2, 3), 3600)
            if value(message)[0] == 1:
                message = await wire.expect(2, (2, 3), 3600)
            if value(message)[0] == 3:
                target = value(message)[1]
                while self.blocks and (not target or self.blocks[-1]["hash"] != target[1]):
                    del self.index[self.blocks.pop()["hash"]]
                continue
            header = parts(message)[1]
            raw = value(header)[1][2]
            info = peers.header_info(raw)
            where = [info["slot"], bytes.fromhex(info["hash"])]
            await wire.message(3, array(uint(0), point(where), point(where)))
            await wire.expect(3, (2,), 30)
            block = value(await wire.expect(3, (4,), 30))[1][2]
            await wire.expect(3, (5,), 30)
            self.index[where[1]] = len(self.blocks)
            self.blocks.append({"hash": where[1], "slot": where[0], "number": info["block"], "header": header,
                                "block": block, "at": time.monotonic()})
            self.event.set()

    def at(self, hash_):
        return self.index.get(hash_)


class Follower(peers.Observer):
    """peers.Observer, also for the single node-to-client version 23 of node 11."""

    def __init__(self, name, address, magic, newest):
        super().__init__(name, address, magic)
        self.newest = newest

    def send(self, protocol, message):
        if protocol == 0 and self.local and self.newest == 23:
            message = [0, {0x8000 + 23: [self.magic, False]}]
        super().send(protocol, message)

    def first(self, hash_):
        times = self.adopted.get(hash_.hex())
        return times[0] if times else None


class OgmiosFollower(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.blocks, self.failures, self.stopping = 0, [], threading.Event()

    def run(self):
        while not self.stopping.is_set():
            try:
                with ogmios.Session(OGMIOS_PORT, timeout=60) as session:
                    session.call("findIntersection", {"points": ["origin"]})
                    while not self.stopping.is_set():
                        reply = session.call("nextBlock")
                        if "result" not in reply:
                            raise ogmios.ClientError(f"nextBlock: {reply}")
                        self.blocks += reply["result"]["direction"] == "forward"
            except (ogmios.ClientError, OSError, ValueError, KeyError) as error:
                if not self.stopping.is_set():
                    self.failures.append(f"ogmios follower: {error}")
                    self.stopping.wait(1)


class BlockfrostPoller(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.answers, self.unavailable, self.failures = 0, 0, []
        self.stopping = threading.Event()

    def run(self):
        connection = http.client.HTTPConnection("127.0.0.1", BLOCKFROST_PORT, timeout=30)
        while not self.stopping.wait(1):
            try:
                connection.request("GET", "/api/v0/blocks/latest")
                response = connection.getresponse()
                response.read()
                if response.status == 200:
                    self.answers += 1
                elif response.status in (404, 429, 503):
                    self.unavailable += 1
                else:
                    self.failures.append(f"blockfrost poller: status {response.status}")
            except (OSError, http.client.HTTPException) as error:
                if not self.stopping.is_set():
                    self.failures.append(f"blockfrost poller: {error!r}")
                connection.close()


TICK = os.sysconf("SC_CLK_TCK")


def cpu_ticks(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    return int(fields[11]) + int(fields[12])
def resources(pid, database):
    """Resident memory, open descriptors by kind and CPU seconds of the process."""
    status = Path(f"/proc/{pid}/status").read_text()
    rss, anon, mapped = (int(re.search(rf"^{key}:\s+(\d+)", status, re.MULTILINE).group(1)) / 1024
                         for key in ("VmRSS", "RssAnon", "RssFile"))
    descriptors = collections.Counter()
    for entry in os.listdir(f"/proc/{pid}/fd"):
        try:
            link = os.readlink(f"/proc/{pid}/fd/{entry}")
        except FileNotFoundError:
            continue
        kind = link.split(":")[0] if link.startswith(("socket:", "pipe:", "anon_inode:")) else \
            "database" if link.startswith(str(database)) else "file"
        descriptors[kind] += 1
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    return {"rss_mb": round(rss, 1), "anon_mb": round(anon, 1), "file_mb": round(mapped, 1), "fds": dict(descriptors),
            "cpu_s": (int(fields[11]) + int(fields[12])) / TICK}


DINGO_CONFIG = """\
validateHistorical: true
strictUtxoValidation: true
intersectTip: false
storageMode: api
mithril: {enabled: false}
genesisBootstrap: {enabled: false}
logging: {level: warn}
bindAddr: "127.0.0.1"
healthPort: 0
metricsPort: 0
tokenRegistry: {enabled: false}
plugins:
  api:
    ogmios: {provider: builtin, config: {port: %d}}
    blockfrost: {provider: builtin, config: {host: "127.0.0.1", port: %d}}
    kupo: {provider: builtin, config: {port: 0}}
    mesh: {provider: builtin, config: {port: 0}}
    utxorpc: {provider: builtin, config: {port: 0}}
""" % (OGMIOS_PORT, BLOCKFROST_PORT)


class Lab(cluster.Cluster):
    def __init__(self, options, run, stock, release, apex, program):
        network = argparse.Namespace(producers=1, relay=options.target, marrow=options.marrow,
                                     scenario="damaged", k=K, f=F, epoch=EPOCH, conway_epoch=0, magic=MAGIC,
                                     delay=0, keep=options.keep, tx=False)
        super().__init__(network, run, stock, release, apex)
        self.options, self.program = options, program
        self.versions = {"n2n": [14] if options.node.startswith("10") else [14, 15],
                         "n2c": [16, 17, 18, 19, 20] if options.node.startswith("10") else [23]}
        self.apis = options.target != "stock"
        self.ports = list(range(UPSTREAM_BASE, UPSTREAM_BASE + UPSTREAM_PORTS))
        self.spam = None  # (txid, index, lovelace) that the next small payment spends
        self.pool = []  # one unspent output for each damaged transaction
        self.utxo_of = {}  # case number: its output in the pool
        self.damaged_blocks = []  # (case number, change, the honest block that it damaged)
        self.fires = []  # (when, the upstream case that sent its damaged message), for late blocks
        self.relayed_faults = []  # envelopes that the relay passed on in another form than cardano-node
        self.submit_failures, self.submitted = [], 0
        self.large = asyncio.Semaphore(4)  # sends of more than 1 MiB of zeros at a time

    def node_config(self, initiator_only):
        config = super().node_config(initiator_only)
        # A reference run logs only critical messages. The log level does not change what the node sends.
        severity = "Critical" if self.options.target == "stock" else "Notice"
        config.update(PeerSharing=True, TargetNumberOfRootPeers=150, TargetNumberOfKnownPeers=200,
                      TargetNumberOfEstablishedPeers=150, TargetNumberOfActivePeers=100,
                      TraceOptions={"": {"backends": ["Stdout HumanFormatUncoloured"], "severity": severity}})
        if not self.options.node.startswith("10"):
            config["TxSubmissionInitDelay"] = 0
        return config

    def plan(self):
        keys = self.run / "testnet/pools-keys/pool1"
        self.stock_node("producer1", PRODUCER, [], [
            "--shelley-kes-key", keys / "kes.skey", "--shelley-vrf-key", keys / "vrf.skey",
            "--shelley-operational-certificate", keys / "opcert.cert"])
        config, topology = self.write_node("relay", [])

        def group(ports, advertise):
            return {"accessPoints": [{"address": "127.0.0.1", "port": p} for p in ports], "advertise": advertise,
                    "trustable": not advertise, "hotValency": len(ports), "warmValency": len(ports)}

        topology.write_text(json.dumps({"localRoots": [group([VIA_PRODUCER], False), group(self.ports, True)],
                                        "publicRoots": [], "bootstrapPeers": None, "useLedgerAfterSlot": -1}) + "\n")
        folder = self.run / "relay"
        sock, database = self.socket("relay"), folder / "db"
        self.database = database
        apis = ["--ogmios-port", str(OGMIOS_PORT), "--blockfrost-port", str(BLOCKFROST_PORT)]
        env = {"PATH": os.defpath, "HOME": str(folder)}
        target = self.options.target
        if target == "stock":
            argv = self.run_argv(self.node_bin, "relay", RELAY, config, topology)
        elif target == "dingo":
            (folder / "dingo.yaml").write_text(DINGO_CONFIG)
            argv = [self.program, "serve", "--config", folder / "dingo.yaml", "--network", "",
                    "--network-magic", str(MAGIC), "--cardano-config", config, "--topology", topology,
                    "--data-dir", database, "--socket-path", sock, "--bind-addr", "127.0.0.1",
                    "--port", str(RELAY), "--peer-sharing=true", "--storage-mode", "api"]
        else:
            env = {**self.marrow_env, **dict(item.split("=", 1) for item in self.options.env or ())}
            if self.options.mode == "run":
                argv = self.run_argv(self.marrow_bin, "relay", RELAY, config, topology) + apis
            else:
                argv = [self.marrow_bin, "serve", "--cardano-config", config, "--topology", topology,
                        "--data-dir", database, "--socket-path", sock, "--bind-addr", "127.0.0.1",
                        "--port", str(RELAY), "--storage-mode", "api", "--peer-sharing=true", *apis]
        self.nodes["relay"] = cluster.Node("relay", folder, [str(a) for a in argv], env)
        self.stock_node("downstream", DOWNSTREAM, [RELAY])

    def prepare(self):
        if not self.options.node.startswith("10"):  # node 11 rejects the Apex Conway file
            for era in ("alonzo", "conway"):
                self.apex[era] = self.run / f"testnet/{era}-genesis.json"
        self.make_genesis()
        marrow = self.options.target == "marrow"
        if marrow:
            self.prepare_marrow()
        self.plan()
        if marrow:
            self.write_manifest()
            checked = self.check_config()
            if not checked["pass"]:
                raise Failure(f"marrow check-config: {checked}")

    async def launch(self):
        self.link = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--honest-link",
                                      str(VIA_PRODUCER), str(PRODUCER), str(PRODUCER_DELAY)])
        # The relay dials the upstream as soon as it starts; the listeners open later.
        self.mirror, self.adopted = Mirror(self.versions["n2n"]), -1
        self.upstream = Upstreams(self)
        self.tasks = [asyncio.ensure_future(self.loop_lag())]
        # The producer first: a relay that cannot reach it at first backs off.
        for name, port in (("producer1", PRODUCER), ("relay", RELAY), ("downstream", DOWNSTREAM)):
            self.nodes[name].start()
            await self.listening_port(port, name)
        self.tasks.append(asyncio.ensure_future(self.mirror.run()))
        await self.wait_for(lambda: len(self.mirror.blocks) >= 3, "three producer blocks", 90)
        newest = self.versions["n2c"][-1]
        self.followers = {"client": Follower("client", str(self.socket("relay")), MAGIC, newest),
                          "node": Follower("node", ("127.0.0.1", RELAY), MAGIC, newest),
                          "stock": Follower("stock", str(self.socket("downstream")), MAGIC, newest)}
        for follower in self.followers.values():
            follower.start()
        self.tasks.append(asyncio.ensure_future(self.watch_adoption()))
        started = time.monotonic()

        def stage(what):
            log(f"{what} after {time.monotonic() - started:.1f} s")

        await self.wait_for(lambda: self.adopted_index() >= len(self.mirror.blocks) - 2
                            and len(self.followers["stock"].chain) >= len(self.mirror.blocks) - 2,
                            "the relay and the stock node behind it at the tip", 180)
        stage("the relay and the stock node at the tip")
        await self.upstream.start()
        await self.fund()
        stage(f"{len(self.pool)} outputs funded")
        self.tasks.append(asyncio.ensure_future(self.pay()))
        self.api_clients = []
        if self.apis:
            self.api_clients = [OgmiosFollower(), BlockfrostPoller()]
            await self.wait_for(lambda: self.alive_port(OGMIOS_PORT) and self.alive_port(BLOCKFROST_PORT),
                                "the data API listeners", 60)
            for client in self.api_clients:
                client.start()
            await self.wait_for(lambda: self.api_clients[0].blocks > 3 and self.api_clients[1].answers > 0,
                                "the data APIs at the tip", 120)
            stage("the data APIs at the tip")
        expected = UPSTREAM_PORTS - HANDSHAKE_PORTS
        await self.wait_for(lambda: self.upstream.connected() >= expected,
                            f"the relay's connections to {expected} upstream ports", 180)
        stage(f"{self.upstream.connected()} upstream connections")

    @staticmethod
    def alive_port(port):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return True
        except OSError:
            return False

    async def listening_port(self, port, name):
        deadline = time.monotonic() + 90
        while not self.alive_port(port):
            if (status := self.nodes[name].process.poll()) is not None:
                raise cluster.NodeExit(name, status)
            if time.monotonic() > deadline:
                raise Failure(f"{name} does not listen on port {port}")
            await asyncio.sleep(0.05)

    async def loop_lag(self):
        """How late the lab's own event loop runs: a late one delays its peers and proxies. It also
        keeps the relay's CPU time, so that a late block shows whether the relay was busy."""
        self.lag, self.samples = 0.0, collections.deque(maxlen=3_000)  # the last ten minutes
        while True:
            at = time.monotonic()
            await asyncio.sleep(0.2)
            late = time.monotonic() - at - 0.2
            if late > max(1.0, self.lag):
                log(f"the lab's event loop was {late:.1f} s late")
            self.lag = max(self.lag, late)
            relay = self.nodes.get("relay")
            if relay and relay.process and relay.process.poll() is None:
                pid = relay.process.pid
                ran, waited, _ = Path(f"/proc/{pid}/task/{pid}/schedstat").read_text().split()
                self.samples.append((time.monotonic(), cpu_ticks(pid) / TICK, int(ran) / 1e9, int(waited) / 1e9, late))

    def busy(self, since, until):
        """The relay's CPU seconds, what its first thread ran and waited for a CPU, and the lab's
        worst lag between two times."""
        window = [s for s in self.samples if since <= s[0] <= until + 0.2]
        if len(window) < 2:
            return "no samples"
        (_, cpu, ran, waited, _), (_, cpu_end, ran_end, waited_end, _) = window[0], window[-1]
        return (f"relay CPU {cpu_end - cpu:.1f} s, its first thread ran {ran_end - ran:.1f} s and waited "
                f"{waited_end - waited:.1f} s for a CPU, lab lag {max(s[4] for s in window):.1f} s "
                f"(monotonic {since:.1f} to {until:.1f})")

    def relay_alive(self):
        status = self.nodes["relay"].process.poll()
        if status is not None:
            raise cluster.NodeExit("relay", status)

    async def wait_for(self, ready, what, timeout):
        deadline = time.monotonic() + timeout
        while not ready():
            self.check_alive()
            for task in self.tasks:
                if task.done() and not task.cancelled() and task.exception():
                    raise Failure(f"a lab task failed: {task.exception()!r}")
            if time.monotonic() > deadline:
                mirrored = [(b["slot"], len(tx_ids(b["block"]))) for b in self.mirror.blocks[-8:]]
                raise Failure(f"no {what} within {timeout} s; the producer's last blocks (slot, txs): {mirrored}")
            await asyncio.sleep(0.05)

    def adopted_index(self):
        chain = self.followers["client"].snapshot() if hasattr(self, "followers") else []
        for block in reversed(chain[-4:]):
            i = self.mirror.at(bytes.fromhex(block["hash"]))
            if i is not None:
                return i
        return -1

    async def watch_adoption(self):
        while True:
            i = self.adopted_index()
            if i > self.adopted:
                self.adopted = i
                self.upstream.adopted()
            await asyncio.sleep(0.02)

    def context(self, case=None):
        blocks = self.mirror.blocks
        head_ = max(2, min(self.adopted, len(blocks) - 1))
        recent = blocks[head_ - 2:head_ + 1][::-1]
        txid, index, lovelace = self.pool[self.utxo_of.get(case, 0)] if self.pool else (bytes(32), 0, 10_000_000)

        def tx():
            return signed_tx(tx_body([(txid, index)], [(self.key.address, lovelace - 1_000_000)], 1_000_000), self.key)

        def block():  # the newest block with more than one transaction, for the block changes
            return next((b for i in range(head_, -1, -1) if len(parts(parts((b := blocks[i])["block"])[1])[1]) > 1),
                        blocks[head_])["block"]

        return Context(MAGIC, [(b["slot"], b["hash"]) for b in recent], recent[0]["number"], recent[0]["header"],
                       block, tx, self.key.address, self.versions)

    async def fund(self):
        """Split the genesis funds: an output for each damaged transaction and one for the
        small payments."""
        self.key = Key(self.run / "testnet/utxo-keys/utxo1/utxo.skey")
        query = json.loads(self.cli("conway", "query", "utxo", "--address", bech32("addr_test", self.key.address),
                                    "--output-json", "--testnet-magic", MAGIC, "--socket-path",
                                    self.socket("producer1")))
        source, out = max(query.items(), key=lambda item: item[1]["value"]["lovelace"])
        txid, index = source.split("#")
        spend, funds = (bytes.fromhex(txid), int(index)), out["value"]["lovelace"]
        wire = await n2c(str(self.socket("producer1")), self.versions["n2c"], MAGIC)
        ids = []
        for _ in range((len(self.utxo_of) + 4) // SPLIT + 1):  # four spares for the admission forms
            funds -= 200 * 10_000_000 + 1_000_000
            tx = signed_tx(tx_body([spend], [(self.key.address, 10_000_000)] * 200 + [(self.key.address, funds)],
                                   1_000_000), self.key)
            await wire.message(6, array(uint(0), era_tx(tx)))
            reply = await wire.expect(6, (1, 2), 30)
            if value(reply)[0] != 1:
                raise Failure(f"the producer refused a funding transaction: {reply.hex()}")
            ids.append(tx_id(tx))
            spend = (ids[-1], 200)
        wire.close()
        self.pool = [(i, n, 10_000_000) for i in ids for n in range(200)]
        self.spam = (ids[-1], 200, funds)
        await self.wait_for(lambda: any(ids[-1] in tx_ids(b["block"]) for b in self.mirror.blocks),
                            "the funding transactions in a block", 60)

    async def pay(self):
        """A small payment to the relay every 2 s: the relay must take it and give it to the
        producer."""
        wire = None
        while True:
            await asyncio.sleep(2)
            txid, index, funds = self.spam
            tx = signed_tx(tx_body([(txid, index)], [(self.key.address, funds - 1_000_000)], 1_000_000), self.key)
            try:
                if wire is None:
                    wire = await n2c(str(self.socket("relay")), self.versions["n2c"], MAGIC)
                await wire.message(6, array(uint(0), era_tx(tx)))
                reply = await wire.expect(6, (1, 2), 30)
                if value(reply)[0] != 1:
                    self.submit_failures.append(f"the relay refused a payment: {reply.hex()[:200]}")
                    continue
            except (Setup, OSError) as error:
                self.submit_failures.append(f"payment client: {error}")
                wire = None
                continue
            self.spam = (tx_id(tx), 0, funds - 1_000_000)
            self.submitted += 1

    def downstream_connections(self):
        """The connections of the stock node to the relay: a new one means that it lost one."""
        return connections_to(self.nodes["downstream"].process.pid, RELAY)

    def check_relayed(self, reply):
        """Each transaction of a relayed MsgReplyTxs: `[era, tag24(tx)]` with the shortest heads and
        `tx` a definite list, as every cardano-node writes it."""
        for item in parts(parts(reply)[1]):
            era, wrapped = parts(item)
            tx = value(wrapped[2:])  # the byte string inside the tag
            if len(era) != 1 or item != array(era, tag24(tx)) or tx[0] not in (0x83, 0x84):
                self.relayed_faults.append(item[:24].hex())

    def failures(self):
        """The failures that the healthy clients saw so far."""
        out = [f"{name}: {f}" for name, follower in self.followers.items() for f in follower.failures]
        out += [f for client in self.api_clients for f in client.failures]
        return out + self.submit_failures

    def close(self):
        for task in getattr(self, "tasks", []):
            task.cancel()
        for client in getattr(self, "api_clients", []):
            client.stopping.set()
        for follower in getattr(self, "followers", {}).values():
            follower.stop()
        for node in self.nodes.values():
            node.stop()
        if link := getattr(self, "link", None):
            link.kill()
            link.wait()


def tx_ids(block):
    return [blake(body) for body in parts(parts(parts(block)[1])[1])]


# The scripted upstream ------------------------------------------------------------------------

class Upstreams:
    """The relay's other local roots. Each connection takes the next case of its kind and serves
    the producer's chain honestly until the message that the case damages."""

    def __init__(self, lab):
        self.lab = lab
        self.queues = {kind: collections.deque() for kind in ("general", "block", "sharing", "handshake")}
        self.sessions = set()
        self.retries = collections.Counter()
        self.servers = []
        self.recorded = {}
        self.errors = []  # a failure of the lab's own session code
        self.open = False  # until the cases start, a session offers nothing new
        self.ports = {}
        kinds = ["block"] * BLOCK_PORTS + ["sharing"] * SHARING_PORTS + ["handshake"] * HANDSHAKE_PORTS
        for i, port in enumerate(lab.ports):
            self.ports[port] = kinds[i] if i < len(kinds) else "general"

    async def start(self, handshake=False):
        for port, kind in self.ports.items():
            if (kind == "handshake") == handshake:
                self.servers.append(await asyncio.start_server(
                    lambda r, w, k=kind: self.accept(k, r, w), "127.0.0.1", port))

    async def accept(self, kind, reader, writer):
        session = Session(self, kind, reader, writer)
        self.sessions.add(session)
        try:
            await session.run()
        except Exception as error:  # the lab is at fault: the run fails
            self.errors.append(f"{error!r}")
            log(f"upstream {kind} session: {traceback.format_exc()}")
        finally:
            self.sessions.discard(session)
            writer.close()

    async def serve_headers(self):
        """Announce the chain from here on. Before the cases start, a session stays at the
        relay's tip and announces nothing new, so that the relay validates no header twice."""
        await self.start(handshake=True)
        self.open = True
        self.adopted()

    def connected(self):
        return len(self.sessions)

    def kind_of(self, case):
        return port_kind(UPSTREAM[case.name][0])

    def add(self, case):
        self.queues[self.kind_of(case)].append(case)

    def pending(self):
        return sum(map(len, self.queues.values())) + sum(1 for s in self.sessions if s.case)

    def adopted(self):
        if not self.open:
            return
        for session in self.sessions:
            if session.designated and session.fired is None and self.lab.adopted >= session.limit:
                session.designated = False  # the relay asked another peer: wait for the next block
            if not session.designated:
                session.release(self.lab.adopted)

    async def gate(self):
        """Announce each new block first on one connection with a block case, one after another,
        until the relay has the block from the honest producer."""
        mirror = self.lab.mirror
        while True:
            mirror.event.clear()
            await mirror.event.wait()
            i = len(mirror.blocks) - 1
            until = time.monotonic() + PRODUCER_DELAY + 0.3
            while time.monotonic() < until and self.lab.adopted < i:
                ready = next((s for s in self.sessions if s.ready_for_block(i)), None)
                if ready is None:
                    await asyncio.sleep(0.01)
                    continue
                ready.designated = True
                ready.release(i)
                try:
                    await asyncio.wait_for(ready.finished.wait(), max(0.05, until - time.monotonic()))
                except asyncio.TimeoutError:
                    pass


class Session:
    def __init__(self, upstreams, kind, reader, writer):
        self.up, self.lab, self.kind = upstreams, upstreams.lab, kind
        self.wire = Wire(reader, writer)
        self.wake = asyncio.Event()
        self.finished = asyncio.Event()
        waiting = upstreams.queues[kind]
        self.case = waiting.popleft() if waiting else None
        self.fired, self.sent = None, None
        self.limit = upstreams.lab.adopted if upstreams.open else -1
        self.designated = False
        self.read = None  # index of the last header that the relay got
        self.requests = 0
        self.rollback = False
        self.awaiting = False
        self.acks = 0

    def release(self, i):
        if i > self.limit:
            self.limit = i
            self.wake.set()

    def ready_for_block(self, i):
        return bool(self.case) and self.kind == "block" and self.fired is None and self.awaiting \
            and not self.designated and self.read is not None and self.read < i

    async def pump(self):
        try:
            while data := await self.wire.reader.read(1 << 16):
                self.wire.feed(data)
                self.wake.set()
            self.wire.closed = "eof"
        except (ConnectionError, OSError):
            self.wire.closed = "reset"
        self.wake.set()

    async def message(self):
        while not self.wire.ready:
            if self.wire.closed:
                return None
            self.wake.clear()
            try:
                await asyncio.wait_for(self.wake.wait(), 10)
            except asyncio.TimeoutError:
                return None
        return self.wire.ready.popleft()

    def trigger(self):
        return UPSTREAM[self.case.name][0] if self.case and self.fired is None else None

    async def send(self, protocol, data, trigger=None, extra=None):
        """One of our messages; damaged when the case waits for it."""
        if trigger and self.trigger() == trigger:
            await self.fire(protocol, data, extra)
            return False
        self.up.recorded.setdefault(f"upstream {protocol} {short(data).split(':')[0]}", data)
        await self.wire.message(protocol, data, True)
        return True

    async def fire(self, protocol, data, extra):
        case, ctx = self.case, self.lab.context()
        rng = case.rng()
        change = case.change
        if case.name in UPSTREAM_OWN:
            data = UPSTREAM[case.name][2](ctx)
        inner = UPSTREAM_INNER.get(case.name)
        after = None
        if inner and change[0] in ("sem", "inner"):
            payload = extra
            if case.name.endswith("block"):
                if change[0] == "inner":
                    messages = [array(uint(4), tag24(change_message(payload, change[1:], rng)))]
                else:
                    older = self.lab.mirror.blocks[max(0, self.lab.adopted - 3)]["block"]
                    newer = self.lab.mirror.blocks[-1]["block"]
                    blocks = change_block(payload, change[1], rng, older, newer)
                    messages = [array(uint(5))] if blocks == [] else [array(uint(3))] if blocks is None \
                        else [array(uint(4), tag24(b)) for b in blocks]
                chunks = [f for m in messages for f in frames(protocol, m, True)]
            else:
                header = change_message(payload, change[1:], rng) if change[0] == "inner" \
                    else change_header(payload, change[1], rng)
                chunks = frames(protocol, array(uint(2), header, parts(data)[2]), True)
        else:
            other = {2: 3, 3: 2, 4: 8, 8: 4, 10: 8, 0: 2}[protocol]
            chunks, _, after = apply(protocol, data, change, rng, other, responder=True)
        self.fired = time.monotonic()
        self.lab.fires.append((self.fired, case))
        if UPSTREAM[case.name][0] == "block":
            self.lab.damaged_blocks.append((case.n, case.change, extra))
        await self.wire.send(chunks)
        self.sent = (protocol, chunks) if after is None else None  # zeros can end an open message
        if after == "halfclose":
            self.wire.writer.write_eof()
        elif after == "reset":
            sock = self.wire.writer.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            self.wire.close()
        elif after == "close":
            self.wire.close()

    async def observe(self):
        """What the relay does after the damaged message: close, or go on."""
        after = self.case.change[-1] if self.case.change[0] == "midstop" else None
        if after in ("close", "reset"):
            return "dropped", ""
        deadline = self.fired + 1.5
        replies = []
        while time.monotonic() < deadline:
            while self.wire.ready:
                replies.append(self.wire.ready.popleft())
            if self.wire.closed:
                return "closed", short(replies[-1][2]) if replies else ""
            self.wake.clear()
            try:
                await asyncio.wait_for(self.wake.wait(), deadline - time.monotonic())
            except asyncio.TimeoutError:
                break
        detail = " ".join(f"{p}:{short(m).split(':')[0]}" for _, p, m in replies[:4])
        if self.sent and (zeros := padding(self.sent[1], self.sent[0], DIALED)):
            async with self.lab.large if zeros > 1 << 20 else contextlib.nullcontext():
                await self.wire.send(frames(self.sent[0], bytes(zeros), True))
                deadline = time.monotonic() + 1.5
                while time.monotonic() < deadline and not self.wire.closed:
                    self.wake.clear()
                    try:
                        await asyncio.wait_for(self.wake.wait(), deadline - time.monotonic())
                    except asyncio.TimeoutError:
                        break
            if self.wire.closed:
                return "held", f"closed after {zeros} zeros; {detail}"
            detail = f"open after {zeros} zeros; {detail}"
        if self.sent:
            detail = f"{detail} | sent {b''.join(self.sent[1]).hex()[:400]}"
        return "open", detail

    async def run(self):
        pump = asyncio.ensure_future(self.pump())
        started = time.monotonic()
        lifetime = {"general": 30, "block": 900, "sharing": 420, "handshake": 30}[self.kind]
        try:
            if self.kind == "handshake" and not self.case:
                return  # no case left: a failed connect, after which the relay backs off
            got = await self.message()
            if got is None or got[1] != 0:
                return
            proposal = value(got[2])
            self.up.recorded.setdefault("relay 0 propose", got[2])
            version = max(v for v in proposal[1] if v in (14, 15))
            accept = array(uint(1), uint(version), array(uint(MAGIC), FALSE, uint(1), FALSE))
            if not await self.send(0, accept, "accept"):
                return
            if self.trigger() == "accepted":
                await asyncio.sleep(0.05)
                await self.fire(UPSTREAM[self.case.name][1], UPSTREAM[self.case.name][2](self.lab.context()), None)
                return
            while self.fired is None:
                while self.wire.ready and self.fired is None:
                    await self.handle(self.wire.ready.popleft())
                if self.fired is None:
                    await self.serve()
                if self.wire.closed or self.fired is not None:
                    break
                if self.case and time.monotonic() - started > lifetime:
                    break
                self.wake.clear()
                if not self.wire.ready:
                    try:
                        await asyncio.wait_for(self.wake.wait(), 1)
                    except asyncio.TimeoutError:
                        pass
        except (Setup, ValueError, KeyError, IndexError, TypeError, peers.Truncated) as error:
            log(f"upstream {self.kind}: {error!r}")
        finally:
            try:
                await self.report()
            finally:
                self.finished.set()
                pump.cancel()

    async def report(self):
        case = self.case
        if case is None:
            return
        if self.fired is not None:
            verdict, detail = await self.observe()
            self.lab.recorder.add(case, verdict, (time.monotonic() - self.fired) * 1000, detail)
        elif self.up.retries[case.n] < 2:
            self.up.retries[case.n] += 1
            self.up.add(case)
        else:
            self.lab.recorder.add(case, "untriggered", 0, f"the relay did not reach {UPSTREAM[case.name][0]}")
        self.case = None

    def tip_at(self, i):
        if i < 0:
            return tip(None, 0)
        block = self.lab.mirror.blocks[i]
        return tip((block["slot"], block["hash"]), block["number"])

    async def handle(self, got):
        mode, protocol, data = got
        if mode:
            return
        message = value(data)
        tag = message[0]
        self.up.recorded.setdefault(f"relay {protocol} {tag}", data)
        mirror = self.lab.mirror
        if protocol == 8 and tag == 0:
            await self.send(8, array(uint(1), uint(message[1])), "keepalive")
        elif protocol == 2 and tag == 4:
            known = []
            for p in message[1]:
                i = -1 if not p else mirror.at(p[1])
                if i is not None:
                    known.append(i)
            if not self.up.open:
                self.limit = max([self.limit, *known])  # stay at the relay's tip until the cases start
            found = [i for i in known if i <= self.limit]
            if not found:
                await self.send(2, array(uint(6), self.tip_at(self.limit)))
                return
            # Far enough back that a case has headers to damage and blocks to serve.
            i = found[min(2, len(found) - 1)] if self.case else found[0]
            block = mirror.blocks[i] if i >= 0 else None
            where = point((block["slot"], block["hash"]) if block else None)
            self.read, self.rollback, self.awaiting = i, True, False
            await self.send(2, array(uint(5), where, self.tip_at(self.limit)), "intersect")
        elif protocol == 2 and tag == 0:
            self.requests += 1
        elif protocol == 3 and tag == 0:
            await self.blocks(message[1], message[2])
        elif protocol == 4:
            if tag == 6:
                await self.send(4, array(uint(0), TRUE, uint(0), uint(4)), "requestids")
            elif tag == 1:
                ids = [entry[0] for entry in message[1]]
                self.acks = len(ids)
                if ids:
                    await self.send(4, array(uint(2), indef([array(uint(i[0]), bstr(i[1])) for i in ids])),
                                    "requesttxs")
            elif tag == 3:
                self.lab.check_relayed(data)
                await self.send(4, array(uint(0), TRUE, uint(self.acks), uint(4)), "requestids")
        elif protocol == 10 and tag == 0:
            await self.send(10, array(uint(1), array()), "sharing")

    async def serve(self):
        mirror = self.lab.mirror
        while self.requests and self.fired is None and self.read is not None:
            limit = min(self.limit, len(mirror.blocks) - 1)
            if self.rollback:
                block = mirror.blocks[self.read] if self.read >= 0 else None
                where = point((block["slot"], block["hash"]) if block else None)
                self.rollback, self.requests = False, self.requests - 1
                await self.send(2, array(uint(3), where, self.tip_at(limit)), "rollbackward")
            elif self.read < limit:
                self.read, self.requests, self.awaiting = self.read + 1, self.requests - 1, False
                header = mirror.blocks[self.read]["header"]
                await self.send(2, array(uint(2), header, self.tip_at(limit)), "rollforward", header)
            elif not self.awaiting:
                self.awaiting = True
                await self.send(2, array(uint(1)), "await")
            else:
                break

    async def blocks(self, first, last):
        mirror = self.lab.mirror
        i, j = (mirror.at(p[1]) if p else None for p in (first, last))
        if i is None or j is None or j > self.limit:
            await self.send(3, array(uint(3)))
            return
        if not await self.send(3, array(uint(2)), "startbatch"):
            return
        for k in range(i, j + 1):
            block = mirror.blocks[k]["block"]
            if not await self.send(3, array(uint(4), tag24(block)), "block", block):
                return
        await self.send(3, array(uint(5)), "batchdone")


# The cases that the relay serves ------------------------------------------------------------

PROBES = {"n2n": ((8, array(uint(0), uint(0x5A5A))), (2, array(uint(4), indef([array()])))),
          "n2c": ((9, array(uint(1))), (7, array(uint(8))))}
PROBE_REPLY = {8: lambda m: m == [1, 0x5A5A], 2: lambda m: m[0] in (5, 6), 9: lambda m: m[0] == 2,
               7: lambda m: m[0] == 1}


def used_protocols(chunks):
    out = set()
    for chunk in chunks:
        at = 0
        while at + 8 <= len(chunk):
            out.add(int.from_bytes(chunk[at + 4:at + 6], "big") & 0x7FFF)
            at += 8 + int.from_bytes(chunk[at + 6:at + 8], "big")
    return out


class Runner:
    def __init__(self, lab, recorder):
        self.lab, self.recorder = lab, recorder
        self.grace = 0.03 if lab.options.target == "marrow" else 0.15
        self.leaked = []

    async def run(self, case):
        t = TEMPLATES[case.name]
        hold = case.change[0] == "hold"
        change = case.change[1:] if hold else case.change
        started = time.monotonic()
        cpu = cpu_ticks(self.lab.nodes["relay"].process.pid) if self.lab.options.costs else 0
        try:
            ctx = self.lab.context(case.n)
            rng = case.rng()
            if t.channel in ("n2n", "n2c"):
                verdict, detail = await self.mux(t, ctx, change, rng, hold)
            elif t.channel == "ogmios-ws":
                verdict, detail = await self.websocket(t, ctx, change, rng, hold)
            else:
                port = OGMIOS_PORT if t.channel == "ogmios-http" else BLOCKFROST_PORT
                verdict, detail = await self.http(t, ctx, change, rng, port, hold)
        except Setup as error:
            verdict, detail = "setup", str(error)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError) as error:
            verdict, detail = "error", repr(error)
        except Exception as error:  # the test is at fault: the run fails, but goes on
            where = traceback.extract_tb(error.__traceback__)[-1]
            verdict, detail = "error", f"{error!r} in {where.name}:{where.lineno}"
        self.recorder.add(case, verdict, (time.monotonic() - started) * 1000, detail)
        if self.lab.options.costs:
            spent = cpu_ticks(self.lab.nodes["relay"].process.pid) - cpu
            self.recorder.by_n[case.n]["cpu_ms"] = spent * 1000 // TICK

    def done(self, wire):
        wire.close()

    async def mux(self, t, ctx, change, rng, hold):
        channel = t.channel
        wire = await connect(RELAY if channel == "n2n" else str(self.lab.socket("relay")))
        try:
            if change[0] == "silent":  # nothing to send, or only the handshake
                if t.name.endswith(".idle"):
                    await wire.message(0, t.build(ctx))
                    await wire.expect(0, (1,))
                return await self.observe(wire, channel, None, None, 75)
            if t.proto != 0:
                versions = ctx.versions[channel]
                proposal = n2n_proposal(versions, ctx.magic, sharing=1 if t.sharing else 0) if channel == "n2n" \
                    else n2c_proposal(versions, ctx.magic)
                await wire.message(0, proposal)
                await wire.expect(0, (1,))
                if t.setup:
                    await t.setup(wire, ctx)
            if change[0] == "inner":
                inner = change_message(t.inner(ctx), change[1:], rng)
                chunks, aligned, after = frames(t.proto, t.wrap(ctx, inner)), True, None
            else:
                chunks, aligned, after = apply(t.proto, t.build(ctx), change, rng, other_protocol(t))
            probe = None
            if aligned and not hold:
                used = used_protocols(chunks) | {t.proto}
                probe = next((p for p in PROBES[channel] if p[0] not in used), None)
            if t.proto == 0 or probe is None:
                await wire.send(chunks)
            else:
                await wire.send(chunks + frames(*probe))
            if after == "halfclose":
                wire.writer.write_eof()
            elif after in ("close", "reset"):
                if after == "reset":
                    sock = wire.writer.get_extra_info("socket")
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return "dropped", after
            limit = 75 if hold else (1.5 if aligned else 0.5)
            verdict, detail = await self.observe(wire, channel, t, probe, limit)
            # A relay that waits for the rest of a message refuses it when it is complete or too long:
            # zero bytes end it. A relay that took a complete message gets no zeros.
            if verdict in ("open", "waiting") and not hold and after is None:
                if zeros := padding(chunks, t.proto, SERVED):
                    async with self.lab.large if zeros > 1 << 20 else contextlib.nullcontext():
                        await wire.send(frames(t.proto, bytes(zeros)))
                        then, text = await self.observe(wire, channel, t, None, 1.5)
                    if then == "waiting":
                        detail = f"{verdict} after {zeros} zeros; {detail}"
                    else:
                        verdict = "held" if then in ("closed", "refused") else then
                        detail = f"{then} after {zeros} zeros; {text}"
                detail = f"{detail} | sent {b''.join(chunks).hex()[:400]}"
            return verdict, detail
        finally:
            self.done(wire)

    async def observe(self, wire, channel, t, probe, limit):
        deadline = time.monotonic() + limit
        replies, probed = [], False
        while True:
            got = await wire.next(deadline - time.monotonic())
            if got is None:
                break
            mode, protocol, data = got
            if not mode:
                continue  # the relay's own protocols on a duplex connection
            if probe and protocol == probe[0]:
                try:
                    answered = PROBE_REPLY[protocol](value(data))
                except Exception:
                    answered = False
                if answered and not probed:
                    probed = True
                    deadline = min(deadline, time.monotonic() + self.grace)
                    continue
            replies.append((protocol, data))
            if t and t.proto == 0 and protocol == 0 and probe and data[:2] == b"\x83\x01":
                await wire.send(frames(*probe))
        detail = " ".join(f"{p}:{short(m)}" for p, m in replies[-2:])
        if wire.closed:
            refused = any(p == 0 and m[:2] == b"\x82\x02" for p, m in replies)
            return ("refused" if refused else "closed"), detail
        for protocol, data in replies:
            if t is None or protocol != t.proto:
                continue
            try:
                tag = value(data)[0]
            except Exception:
                continue
            if (channel == "n2c" and protocol == 6 and tag == 1):
                return "accept", detail
            if (channel == "n2c" and protocol in (6, 7) and tag == 2) or (protocol == 3 and tag == 3) or \
                    (protocol in (2, 5) and tag == 6):
                return "reject", detail
        return ("open" if probed else "waiting"), detail

    async def websocket(self, t, ctx, change, rng, hold):
        reader, writer = await asyncio.open_connection("127.0.0.1", OGMIOS_PORT)
        ws = WebSocket(reader, writer)
        try:
            if change[0] == "silent":
                got = await ws.frame(90)
                while got and got[1] != 8:
                    got = await ws.frame(90)
                return ("closed" if got or ws.closed else "open"), str(got)[:80]
            await ws.open()
            if t.setup:
                await t.setup(ws, ctx)
            if change[0] == "inner":
                payload = t.wrap(ctx, change_message(t.inner(ctx), change[1:], rng))
                chunks, after = [ws_frame(1, payload)], None
            else:
                chunks, after = ws_change(t.build(ctx), change, rng)
            for chunk in chunks:
                writer.write(chunk)
            probe = None if after or hold else ws_frame(9, b"probe")
            await ws.send(probe or b"")
            limit = 75 if hold else 3 if t.utxo else 1.5
            if after == "wait" and not hold:
                await asyncio.sleep(0.05)
                writer.write_eof()
                limit = 1.5
            deadline = time.monotonic() + limit
            texts, probed, code = [], False, None
            message = bytearray()
            while True:
                got = await ws.frame(deadline - time.monotonic())
                if got is None:
                    break
                fin, opcode, payload = got
                if opcode == 8:
                    code = int.from_bytes(payload[:2], "big") if len(payload) >= 2 else 0
                    break
                if opcode == 10 and payload == b"probe":
                    probed = True
                    if t.utxo and not texts:
                        continue
                    deadline = min(deadline, time.monotonic() + self.grace)
                elif opcode in (0, 1, 2):
                    message += payload
                    if fin:
                        texts.append(bytes(message))
                        message = bytearray()
                        if probed:
                            deadline = min(deadline, time.monotonic() + self.grace)
            return api_verdict(texts, code, ws.closed, probed)
        finally:
            self.done(writer)

    async def http(self, t, ctx, change, rng, port, hold):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            if change[0] == "silent":
                data = await asyncio.wait_for(reader.read(), 90)  # the relay's idle limit is 75 s
                return "closed", data[:60].decode("latin-1")
            if change[0] == "inner":
                data = t.wrap(ctx, change_message(t.inner(ctx), change[1:], rng))
                pieces, after, probe = [data], None, True
            else:
                pieces, after, probe = http_change(t.build(ctx), change, rng)
            count = change[1] if change[0] == "pipeline" else 1
            if hold:
                after, probe = None, False
            for piece in pieces:
                writer.write(piece)
                if len(pieces) > 1:
                    await asyncio.sleep(0)
            if probe:
                base = "/api/v0" if port == BLOCKFROST_PORT else ""
                writer.write(request("GET", f"{base}/health"))
            try:
                await asyncio.wait_for(writer.drain(), 5)
            except (ConnectionError, OSError, asyncio.TimeoutError):
                pass
            if after == "halfclose":
                writer.write_eof()
            responses, closed = [], False
            limit = 75 if hold else 10 if t.utxo else 2
            if after == "wait":
                limit = 0.2
            deadline = time.monotonic() + limit
            head_only = pieces[0].startswith(b"HEAD ")
            expected = count + (1 if probe else 0)
            while len(responses) < expected:
                try:
                    responses.append(await asyncio.wait_for(read_response(reader, head_only and not responses),
                                                            max(0.01, deadline - time.monotonic())))
                except asyncio.TimeoutError:
                    if after == "wait":
                        after = None
                        writer.write_eof()
                        deadline = time.monotonic() + 1.5
                        continue
                    break
                except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError, IndexError,
                        asyncio.LimitOverrunError):
                    closed = True
                    break
                if responses[-1][2]:
                    break  # the server closes: no probe answer comes
                if len(responses) == 1 and after != "wait":
                    deadline = max(deadline, time.monotonic() + 2)
            if not responses:
                return ("closed" if closed else "waiting"), ""
            status, body, _ = responses[0]
            detail = f"http {status} {len(responses)}/{expected}" + (" closed" if closed else "") + \
                f" {body[:80].decode('latin-1')}"
            if status >= 300:
                return "reject", detail
            return ("reject" if b'"error"' in body[:200] else "accept"), detail
        finally:
            self.done(writer)


def api_verdict(texts, code, closed, probed):
    detail = ""
    for text_ in texts[:1]:
        try:
            reply = json.loads(text_)
            detail = json.dumps(reply.get("error", reply.get("result")))[:100]
            if "error" in reply:
                return "reject", detail
            return "accept", detail
        except (ValueError, AttributeError):
            return "accept", text_[:100].decode("latin-1")
    if code is not None:
        return "closed", f"close {code}"
    if closed:
        return "closed", "eof"
    return ("open" if probed else "waiting"), detail


# The stall cases: damage that waits for more input, held open until the relay gives up.
HOLD_CASES = [("n2n.handshake.propose", ("cutmid", 0)), ("n2n.chainsync.find", ("cutmid", 0)),
              ("n2n.blockfetch.range", ("cutmid", 0)), ("n2n.keepalive.ping", ("cutmid", 0)),
              ("n2n.keepalive.ping", ("header", 4)), ("n2n.keepalive.ping", ("sdulen", 1)),
              ("n2n.chainsync.next", ("len", 0, 16)), ("n2n.txsubmission.init", ("cutmid", 0)),
              ("n2c.handshake.propose", ("cutmid", 0)), ("n2c.lsq.acquire", ("cutmid", 0)),
              ("n2c.submit.tx", ("cutmid", 0)), ("n2c.submit.tx", ("len", 4, 32)),
              ("ogmios.ws.tip", ("wcut", 8)), ("ogmios.http.tip", ("hcut", 3)),
              ("ogmios.http.tip", ("clen", 3)), ("blockfrost.latest", ("hcut", 3))]
SILENT_CASES = [("n2n.silent", "n2n", None), ("n2c.silent", "n2c", None), ("n2n.idle", "n2n", None)]


def held_cases(cases, seed, apis):
    """The stall cases after the list, numbered on."""
    out = []
    n = len(cases)
    for name, change in HOLD_CASES:
        out.append(Case(n, name, ("hold", *change), seed))
        n += 1
    for name in ("n2n.silent", "n2c.silent", "n2n.idle", "ogmios.ws.silent", "ogmios.http.silent", "blockfrost.silent"):
        out.append(Case(n, name, ("silent",), seed))
        n += 1
    return [c for c in out if apis or TEMPLATES[c.name].channel in ("n2n", "n2c")]


template("n2n.silent", "n2n", 0, lambda c: b"", hidden=True)
template("n2c.silent", "n2c", 0, lambda c: b"", hidden=True)
template("n2n.idle", "n2n", 0, lambda c: n2n_proposal(c.versions["n2n"], c.magic), hidden=True)
template("ogmios.ws.silent", "ogmios-ws", None, lambda c: b"", hidden=True)
template("ogmios.http.silent", "ogmios-http", None, lambda c: b"", hidden=True)
template("blockfrost.silent", "blockfrost", None, lambda c: b"", hidden=True)


# The run --------------------------------------------------------------------------------------

class Checks:
    def __init__(self, lab):
        self.lab = lab
        self.results = []
        self.usual = None
        self.seen = 0

    def fail(self, label, what):
        log(f"FAIL after {label}: {what}")
        self.results.append({"after": label, "failure": what})

    async def next_block(self, timeout=60):
        """The delays of the next producer block: to the relay and to the stock node behind it."""
        lab = self.lab
        n = len(lab.mirror.blocks)
        await lab.wait_for(lambda: len(lab.mirror.blocks) > n, "producer block", timeout)
        block = lab.mirror.blocks[n]
        client, stock = lab.followers["client"], lab.followers["stock"]
        await lab.wait_for(lambda: client.first(block["hash"]) and stock.first(block["hash"]),
                           f"block {block['number']} at the relay and the stock node behind it", timeout)
        if other := self.differs(block):
            raise Failure(other)
        return client.first(block["hash"]) - block["at"], stock.first(block["hash"]) - block["at"]

    def differs(self, block):
        """How the block that the local client got differs from the producer's, or None."""
        wire = self.lab.followers["client"].wire.get(block["hash"].hex())
        honest = block["block"]
        if wire is None or wire == honest:
            return None
        cases = [(n, c) for n, c, damaged in self.lab.damaged_blocks if damaged == honest]
        # cardano-node and Marrow serve the block array as they got it, and no hash covers it: an
        # upstream that sent it indefinite can have it served so.
        era, section = parts(honest)
        if wire == array(era, indef(parts(section))) and any(c == ("sem", "indefinite") for _, c in cases):
            return None
        at = next((i for i, (a, b) in enumerate(zip(wire, honest)) if a != b), min(len(wire), len(honest)))
        return (f"block {block['number']} from the relay differs from the producer's: {len(wire)} against "
                f"{len(honest)} bytes, at byte {at} {honest[at:at + 8].hex()} became {wire[at:at + 8].hex()}; "
                f"block cases on it: {cases[:3]}")

    def bad_blocks(self):
        """The blocks since the last check that the relay or the stock node behind it got late or
        changed: a relay that stopped for a time shows here, also when it is well again now."""
        client, stock = self.lab.followers["client"], self.lab.followers["stock"]
        bad = []
        # The newest block of the mirror can still be on its way.
        blocks = self.lab.mirror.blocks[self.checked:-1]
        for block in blocks:
            to_relay, to_stock = client.first(block["hash"]), stock.first(block["hash"])
            delays = (to_relay or time.monotonic()) - block["at"], (to_stock or time.monotonic()) - block["at"]
            if delays[0] > self.usual[0] + 3 or delays[1] > self.usual[1] + 4:
                cases = [(n, c) for n, c, damaged in self.lab.damaged_blocks if damaged == block["block"]]
                around = [f"{case.n} {case.name} {'/'.join(map(str, case.change))} {t - block['at']:+.1f} s"
                          for t, case in self.lab.fires if -20 <= t - block["at"] <= delays[0]]
                bad.append(f"block {block['number']} late: relay {delays[0]:.2f} s, stock {delays[1]:.2f} s; "
                           f"block cases on it: {cases[:3]}; upstream cases near: {around[-6:]}; "
                           f"{self.lab.busy(block['at'], block['at'] + delays[0])}")
            if other := self.differs(block):
                bad.append(other)
        self.checked += len(blocks)
        return bad

    async def measure(self, count=5):
        delays = [await self.next_block() for _ in range(count)]
        self.usual = max(d[0] for d in delays), max(d[1] for d in delays)
        self.seen = len(self.lab.failures())
        self.connections = self.lab.downstream_connections()
        self.checked = len(self.lab.mirror.blocks)
        log(f"usual block delay: relay {self.usual[0]:.2f} s, stock node behind it {self.usual[1]:.2f} s")

    async def check(self, label):
        lab = self.lab
        try:
            lab.relay_alive()
            lab.check_alive()
            delays = await self.next_block()
            if delays[0] > self.usual[0] + 2 or delays[1] > self.usual[1] + 3:
                self.fail(label, f"slow next block: relay {delays[0]:.2f} s, stock {delays[1]:.2f} s")
            if bad := self.bad_blocks():
                self.fail(label, f"{len(bad)} bad blocks: {bad[:3]}")
            failures = lab.failures()[self.seen:]
            self.seen += len(failures)
            if failures:
                self.fail(label, f"healthy clients: {failures[:3]}")
            connections = lab.downstream_connections()
            if connections != self.connections:
                self.fail(label, f"the stock node behind the relay connected again: {self.connections} to {connections}")
                self.connections = connections
        except cluster.NodeExit:
            raise
        except (Failure, cluster.Failure) as error:
            self.fail(label, str(error))


async def idle_cpu(lab, seconds=10):
    pid = lab.nodes["relay"].process.pid
    before = resources(pid, lab.database)["cpu_s"]
    await asyncio.sleep(seconds)
    return round((resources(pid, lab.database)["cpu_s"] - before) / seconds, 3)


async def submit(lab, envelope):
    """accept, reject, closed or silent: what the relay does with one LocalTxSubmission."""
    wire = await n2c(str(lab.socket("relay")), lab.versions["n2c"], MAGIC)
    try:
        await wire.message(6, array(uint(0), envelope))
        got = await wire.next(30)
        if got is None:
            return "closed" if wire.closed else "silent"
        return "accept" if value(got[2])[0] == 1 else "reject"
    finally:
        wire.close()


async def admission(lab, checks):
    """The forms of a transaction that Marrow took before 2026-12-31, which a peer of release 10
    cannot read. Every pinned cardano-node refuses an indefinite anchor or action id; only release
    11 reads an indefinite transaction, and it relays the definite form (Lab.check_relayed). A long
    envelope is no fault. Each form spends an output of its own."""
    def tx(spare, *extra):
        txid, index, lovelace = lab.pool[-spare]
        body = cmap((uint(0), array(array(bstr(txid), uint(index)))),
                    (uint(1), array(array(bstr(lab.key.address), uint(lovelace - 1_000_000)))),
                    (uint(2), uint(1_000_000)), *extra)
        return signed_tx(body, lab.key)

    credential = array(uint(0), bstr(lab.key.hash))
    anchor = indef([text("https://a.invalid"), bstr(bytes(32))])
    registration = array(uint(16), credential, uint(500_000_000), anchor)
    action = indef([bstr(bytes(32)), uint(0)])
    ballots = cmap((array(uint(2), bstr(lab.key.hash)), cmap((action, array(uint(1), NULL)))))
    refused = ("closed", "reject")  # cardano-node closes; Marrow may answer with a rejection
    release_11 = not lab.options.node.startswith("10")
    forms = {
        "long envelope": (b"\x98\x02\x19\x00" + uint(CONWAY) + tag24(tx(1)), ("accept",)),
        "indefinite transaction": (era_tx(indef(parts(tx(2)))), ("accept",) if release_11 else refused),
        "indefinite anchor": (era_tx(tx(3, (uint(4), array(registration)))), refused),
        "indefinite action id": (era_tx(tx(4, (uint(19), ballots))), refused),
    }
    results = {}
    for name, (envelope, expected) in forms.items():
        results[name] = await submit(lab, envelope)
        if lab.options.target == "marrow" and results[name] not in expected:
            checks.fail("admission", f"{name}: {results[name]}, expected {' or '.join(expected)}")
    log(f"admission: {results}")
    return results


async def pooled(cases, limit, run):
    """run(case) for each case, `limit` at a time."""
    queue = iter(cases)

    async def worker():
        for case in queue:
            await run(case)

    await asyncio.gather(*[worker() for _ in range(limit)])


async def execute(lab, options, cases, held, report):
    recorder = Recorder(options.verdicts)
    lab.recorder = recorder
    checks = Checks(lab)
    runner = Runner(lab, recorder)
    await lab.launch()
    await checks.measure()
    if options.target != "dingo":
        report["admission"] = await admission(lab, checks)
    pid = lab.nodes["relay"].process.pid
    start = resources(pid, lab.database)
    start["cpu_per_s"] = await idle_cpu(lab)
    report["start"] = start
    log(f"start: {start}")
    if options.control == "leak":  # connections that stay open: the end check must see them
        runner.leaked = [await n2c(str(lab.socket("relay")), lab.versions["n2c"], MAGIC) for _ in range(3)]
    started = time.monotonic()
    upstream = [c for c in cases if c.upstream]
    local = [c for c in cases if not c.upstream]
    for case in random.Random(options.seed).sample(upstream, len(upstream)):  # the kinds interleaved
        lab.upstream.add(case)
    await lab.upstream.serve_headers()
    for session in list(lab.upstream.sessions):
        session.wire.writer.close()  # the relay dials again: these connections take cases
    gate = asyncio.ensure_future(lab.upstream.gate())
    slow = [c for c in local if TEMPLATES[c.name].slow]
    background = [asyncio.ensure_future(pooled(slow, 32, runner.run)),
                  asyncio.ensure_future(pooled(held, len(held) or 1, runner.run))]
    groups = collections.defaultdict(list)
    for case in local:
        if not TEMPLATES[case.name].slow:
            groups[case.group].append(case)
    after_10000 = None
    passes = []
    for turn in range(options.passes):
        for name, group in sorted(groups.items()):
            begun = time.monotonic()
            if options.control == "stop" and name == sorted(groups)[1]:
                lab.nodes["relay"].process.send_signal(signal.SIGSTOP)
                asyncio.get_running_loop().call_later(8, lab.nodes["relay"].process.send_signal, signal.SIGCONT)
            if options.control == "kill" and name == sorted(groups)[1]:
                lab.nodes["relay"].process.kill()
            # A stock node resets local connections that arrive 48 at a time.
            limit = 1 if options.replay or options.costs else CONCURRENCY if options.target == "marrow" else 16
            await pooled(group, limit, runner.run)
            await checks.check(name)
            upstream_done = sum(1 for r in recorder.by_n.values() if r["t"] in UPSTREAM)
            log(f"{name}: {len(group)} cases in {time.monotonic() - begun:.1f} s; {recorder.count} in all, "
                f"{upstream_done} upstream, {lab.upstream.pending()} upstream to go, "
                f"relay {resources(pid, lab.database)['rss_mb']} MB")
            if after_10000 is None and recorder.count >= 10_000:
                after_10000 = resources(pid, lab.database)
        passes.append({k: v for k, v in resources(pid, lab.database).items() if k.endswith("_mb")})
        log(f"pass {turn + 1} done after {time.monotonic() - started:.0f} s: {passes[-1]}")
    report["passes"] = passes
    deadline = started + options.limit
    last = time.monotonic()
    while lab.upstream.pending() and time.monotonic() < deadline:
        lab.relay_alive()
        await asyncio.sleep(1)
        if time.monotonic() - last > 60:
            last = time.monotonic()
            await checks.check("upstream")
            log(f"upstream: {lab.upstream.pending()} to go, {recorder.count} in all, "
                f"relay {resources(pid, lab.database)['rss_mb']} MB")
            if after_10000 is None and recorder.count >= 10_000:
                after_10000 = resources(pid, lab.database)
    gate.cancel()
    await checks.check("upstream")
    await asyncio.wait_for(asyncio.gather(*background), 300)
    await checks.check("held")
    report["seconds"] = round(time.monotonic() - started, 1)
    if options.hold:  # memory without cases: what the lab's own work costs in the same time
        report["hold"] = []
        for _ in range(math.ceil(options.hold / 30)):
            await asyncio.sleep(30)
            report["hold"].append({k: v for k, v in resources(pid, lab.database).items() if k.endswith("_mb")})
            log(f"hold: {report['hold'][-1]}")
    for queue in lab.upstream.queues.values():
        while queue:
            recorder.add(queue.popleft(), "untriggered", 0, "not reached within the time limit")
    # Quiesce: the relay has its connections to the upstream ports again.
    await asyncio.sleep(3)
    try:
        await lab.wait_for(lambda: lab.upstream.connected() >= UPSTREAM_PORTS - HANDSHAKE_PORTS,
                           "upstream connections", 45)
    except Failure as error:
        log(str(error))
    await asyncio.sleep(5)
    end = resources(pid, lab.database)
    end["cpu_per_s"] = await idle_cpu(lab)
    report.update(after_10000=after_10000, end=end, control_leaked=len(runner.leaked))
    final = Checks(lab)
    # The limits are for the relay under test. A stock control only reports its numbers.
    if options.target != "stock":
        for name, sample in (("after 10,000 cases", after_10000), ("end", end)):
            if sample and sample["rss_mb"] - start["rss_mb"] > MEMORY_MB:
                final.fail(name, f"memory grew from {start['rss_mb']} to {sample['rss_mb']} MB")
        for kind in set(start["fds"]) | set(end["fds"]):
            if kind != "database" and end["fds"].get(kind, 0) > start["fds"].get(kind, 0):
                final.fail("end", f"{kind} descriptors: {start['fds'].get(kind, 0)} at the start, "
                                  f"{end['fds'].get(kind, 0)} at the end")
        if end["cpu_per_s"] > max(2 * start["cpu_per_s"], start["cpu_per_s"] + 0.15):
            final.fail("end", f"CPU when idle: {start['cpu_per_s']} at the start, {end['cpu_per_s']} at the end")
    if options.target == "marrow" and lab.relayed_faults:
        final.fail("end", f"{len(lab.relayed_faults)} relayed envelopes in another form: {lab.relayed_faults[:3]}")
    report["failures"] = checks.results + final.results
    if options.target == "stock":  # a control: its health is recorded, its verdicts are compared
        report["control_health"], report["failures"] = report["failures"], []
    report["cases"] = recorder.count
    report["verdicts"] = dict(recorder.verdicts)
    report["groups"] = dict(collections.Counter(r["g"] for r in recorder.by_n.values()))
    report["errors"] = recorder.failures[:20]
    report["harness_errors"] = lab.upstream.errors[:10]
    report["loop_lag_max_s"] = round(lab.lag, 2)
    report["submitted_payments"] = lab.submitted
    if options.costs:  # the cases that keep the relay busy longest
        by_n = {c.n: c for c in cases}
        for key in ("cpu_ms", "ms"):
            for record in sorted((r for r in recorder.by_n.values() if r["n"] in by_n), key=lambda r: -r.get(key, 0))[:8]:
                log(f"cost {key}: {record.get('cpu_ms')} ms CPU, {record['ms']} ms: "
                    f"{by_n[record['n']].describe()} -> {record['r']} {record['d'][:60]!r}")
    if options.replay:
        for case in cases + held:
            print(case.describe(), json.dumps(recorder.by_n.get(case.n)), file=sys.stderr)
    recorder.close()
    bad = {"error", "setup"} & set(recorder.verdicts)
    return not report["failures"] and not bad and not lab.upstream.errors


async def record(lab, options, report):
    """Against the stock node: keep the live objects and each valid message of the templates,
    with the answer."""
    lab.recorder = Recorder(None)
    await lab.launch()
    await Checks(lab).measure(3)
    await lab.upstream.serve_headers()
    ctx = lab.context(7)
    out = {"source": f"cardano-node {options.node}: a private chain of tests/damaged_input.py", "magic": MAGIC,
           "points": [[s, h.hex()] for s, h in ctx.points], "number": ctx.number, "header": ctx.header.hex(),
           "block": ctx.block.hex(), "tx": ctx.tx.hex(), "address": ctx.address.hex(), "client": {}, "relay": {}}
    for name, t in TEMPLATES.items():
        if t.channel not in ("n2n", "n2c") or t.slow or t.hidden:
            continue
        live = lab.context(7)
        wire = await connect(RELAY if t.channel == "n2n" else str(lab.socket("relay")))
        try:
            if t.proto != 0:
                proposal = n2n_proposal(live.versions["n2n"], MAGIC, sharing=int(t.sharing)) if t.channel == "n2n" \
                    else n2c_proposal(live.versions["n2c"], MAGIC)
                await wire.message(0, proposal)
                await wire.expect(0, (1,))
                if t.setup:
                    await t.setup(wire, live)
            message = t.build(live)
            await wire.message(t.proto, message)
            reply = await wire.next(1)
            while reply and not reply[0]:
                reply = await wire.next(1)
            out["client"][name] = {"sent": message.hex()[:4000],
                                   "reply": reply[2].hex()[:200] if reply else wire.closed or "none"}
        except Setup as error:
            out["client"][name] = {"error": str(error)}
        finally:
            wire.close()
    await asyncio.sleep(12)
    out["relay"] = {name: data.hex()[:4000] for name, data in sorted(lab.upstream.recorded.items())}
    Path(options.record).parent.mkdir(parents=True, exist_ok=True)
    Path(options.record).write_text(json.dumps(out, indent=1) + "\n")
    report["recorded"] = {"client": len(out["client"]), "relay": len(out["relay"])}
    return True


def compare(mine, theirs):
    """The verdict matrix of two runs of the same list."""
    def load(path):
        return {r["n"]: r for r in map(json.loads, open(path))}

    a, b = load(mine), load(theirs)
    counts = collections.Counter()
    differences = collections.defaultdict(list)
    held = collections.Counter()  # counted apart: on the level of a close
    for n in sorted(set(a) & set(b)):
        x, y = a[n], b[n]
        # A sdulen case moves the next segment header: its verdict depends on the clock in it.
        if x["c"][0] == "sdulen" or x["r"] not in LEVEL or y["r"] not in LEVEL:
            counts["not comparable"] += 1
            continue
        lx, ly = LEVEL[x["r"]], LEVEL[y["r"]]
        kind = "same" if lx == ly else "stricter" if lx > ly else "more tolerant"
        counts[kind] += 1
        held["marrow"] += x["r"] == "held"
        held["stock"] += y["r"] == "held"
        if kind != "same":
            change = "/".join(map(str, x["c"][:2] if x["c"][0] in ("inner", "sem") else x["c"][:1]))
            differences[(kind, x["t"], change, x["r"], y["r"])].append(n)
    consensus = {key: ns for key, ns in differences.items() if key[0] == "more tolerant" and CONSENSUS.search(key[1])}
    print(json.dumps({"compared": sum(counts.values()), "counts": dict(counts), "held": dict(held),
                      "more_tolerant_on_consensus_objects": sum(map(len, consensus.values()))}))
    for (kind, name, change, x, y), ns in sorted(differences.items(), key=lambda item: (item[0][0], -len(item[1]))):
        example = a[ns[0]]
        other = b[ns[0]]
        print(f"{kind}\t{name}\t{change}\t{x} / {y}\t{len(ns)}\tcase {ns[0]}: {example['d'][:60]!r} / {other['d'][:60]!r}")


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--target", choices=("marrow", "stock", "dingo"), default="marrow")
    parser.add_argument("--mode", choices=("run", "serve"), default="run")
    parser.add_argument("--node", choices=("10.5.3", "11.2.4"), help="default: 10.5.3 for run, 11.2.4 for serve")
    parser.add_argument("--cases", type=int, default=21000)
    parser.add_argument("--upstream-cases", type=int, default=600)
    parser.add_argument("--limit", type=float, default=780, help="seconds for the upstream cases")
    parser.add_argument("--passes", type=int, default=1, help="run the other cases this many times, for memory")
    parser.add_argument("--hold", type=float, default=0, help="then keep the lab this many seconds, for memory")
    parser.add_argument("--costs", action="store_true", help="one case at a time; the cases that keep the relay busy")
    parser.add_argument("--env", action="append", help="KEY=VALUE for the relay process, for memory trials")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--replay", help="case numbers, comma separated")
    parser.add_argument("--only", help="groups or templates that match this")
    parser.add_argument("--sample", type=int, help="this many of the chosen cases, mixed, by the seed")
    parser.add_argument("--verdicts", type=Path)
    parser.add_argument("--control", choices=("leak", "stop", "kill"))
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--record", type=Path)
    parser.add_argument("--compare", nargs=2, type=Path, metavar=("MARROW", "REFERENCE"))
    args = parser.parse_args(argv)
    if args.record:
        args.target = "stock"
    if args.compare or args.list:
        args.node = args.node or ("11.2.4" if args.mode == "serve" else "10.5.3")
        return args
    if args.target == "dingo":
        args.mode = "serve"
    args.node = args.node or ("11.2.4" if args.mode == "serve" else "10.5.3")
    if args.target == "marrow":
        if not args.marrow:
            parser.error("give --marrow")
        args.marrow = args.marrow.resolve()
    else:
        args.marrow = None
    return args


def chosen(options, apis):
    """The cases of this run: the list, or those of --replay or --only."""
    versions = {"n2n": [14] if options.node.startswith("10") else [14, 15],
                "n2c": [16, 17, 18, 19, 20] if options.node.startswith("10") else [23]}
    cases = case_list(options.seed, versions, options.cases, options.upstream_cases)
    held = held_cases(cases, options.seed, apis=True)
    if not apis:
        cases = [c for c in cases if c.upstream or TEMPLATES[c.name].channel in ("n2n", "n2c")]
        held = [c for c in held if TEMPLATES[c.name].channel in ("n2n", "n2c")]
    if options.replay:
        wanted = {int(n) for n in options.replay.split(",")}
        cases, held = [c for c in cases if c.n in wanted], [c for c in held if c.n in wanted]
    if options.only:
        pattern = re.compile(options.only)
        cases = [c for c in cases if pattern.search(c.name) or pattern.search(c.group)]
        held = [c for c in held if pattern.search(c.name) or pattern.search("held")]
    if options.sample and options.sample < len(cases):
        cases = sorted(random.Random(options.seed).sample(cases, options.sample), key=lambda c: c.n)
    return cases, held


def inside(options, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=3g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
    os.umask(0o077)
    lab = Lab(options, run, *cluster.pinned_inputs(), control_binary(options.target))
    apis = lab.apis
    cases, held = ([], []) if options.record else chosen(options, apis)
    pooled_ = [c.n for c in cases + held if not c.upstream and TEMPLATES[c.name].utxo]
    # Each damaged transaction spends an output of its own: a taken one does not change another
    # verdict.
    lab.utxo_of = {n: i for i, n in enumerate(pooled_ or range(SPLIT))}
    report = {"target": options.target, "mode": options.mode, "node": f"cardano-node {options.node}",
              "seed": options.seed, "cases_of_the_list": options.cases,
              "upstream_of_the_list": options.upstream_cases, "control": options.control, "sample": options.sample,
              "cpus": sorted(os.sched_getaffinity(0))}
    if options.target == "marrow":
        binary = options.marrow / "bin/marrow" if options.marrow.is_dir() else options.marrow
        report["marrow_sha256"] = reference.sha256(binary)
    status = 125
    try:
        lab.prepare()

        async def main_():
            try:
                if options.record:
                    return await record(lab, options, report)
                return await execute(lab, options, cases, held, report)
            finally:
                lab.close()

        status = 0 if asyncio.run(main_()) else 1
    except cluster.NodeExit as error:
        log(str(error))
        lab.log_tails()
        report["error"] = str(error)
        if error.name == "relay":
            status = 1
    except (Failure, cluster.Failure, Setup, OSError, subprocess.SubprocessError, ValueError, KeyError,
            asyncio.TimeoutError) as error:
        report["error"] = f"{type(error).__name__}: {error}"
        log(traceback.format_exc())
        lab.log_tails()
    finally:
        lab.close()
    if options.keep and lab.config.is_dir():
        lab.keep(options.keep.resolve(), report)
    report["pass"] = status == 0
    print(json.dumps(report, indent=1, default=str), flush=True)
    return status


def control_binary(target):
    if target != "dingo":
        return None
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    return reference.unpacked(root, "dingo-0.103.3", reference.DINGO_URL, reference.DINGO_SHA256, ["dingo"]) / "dingo"


def main(argv):
    if argv[:1] == ["--honest-link"]:  # the lab's own subprocess, inside its namespaces
        honest_link(int(argv[1]), int(argv[2]), float(argv[3]))
        return 0
    options = parse_args(argv)
    if options.compare:
        compare(*options.compare)
        return 0
    if options.list:
        cases, held = chosen(options, apis=True)
        for case in cases + held:
            print(case.describe())
        print(f"{len(cases) + len(held)} cases", file=sys.stderr)
        return 0
    cluster.NODE_RELEASE = options.node
    if cluster.MOUNT_MARK in os.environ:
        return inside(options, Path(os.environ.pop(cluster.MOUNT_MARK)))
    cluster.pinned_inputs()  # fetches the inputs while there is still a network
    control_binary(options.target)
    mount = tempfile.mkdtemp(prefix="marrow-damaged.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            log("cannot make private user, network, mount and pid namespaces")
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
