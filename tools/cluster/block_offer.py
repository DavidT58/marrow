#!/usr/bin/env python3
"""Offer one block per case to stock cardano-node releases and to Marrow, on a private chain.

    block_offer.py CASES.json [--marrow PATH] [--forge PATH] [--node VERSION]... [--no-stock]
                   [--mode run|serve]... [--only REGEX] [--names FILE] [--shard K/N]
                   [--upstreams N] [--undecoded S] [--stuck S] [--keep DIR] [--out FILE]
    block_offer.py --build FORGE      build the block maker (pkg/blockoffer) on a build host

Each run makes a new private Conway chain at protocol version 9, 10 or 11 (magic 42, one pool
with disposable keys, active slots coefficient 1, k = 10, one epoch) inside private user,
network, mount and pid namespaces (loopback only, tmpfs). The block maker (pkg/blockoffer)
builds every block offline with `forge` and signs it with the pool's keys. The harness is the
only upstream of the nodes under test: one stock node of each release that supports the
protocol version (--node: a subset) and, with --marrow, `marrow run` and `marrow serve` with the
profile release set to each of them. Each node connects to UPSTREAMS ports of the harness, all
local roots; the harness sends the block of a case on one of them only, so that a refused block
drops one connection.

For case i on the common tip T: the harness offers its block B (a child of T) to each node and
waits for the verdict: "adopted" (the node's node-to-client ChainSync, which serves validated
blocks only, shows B), "refused" (the node's log refuses it), "closed" (the node closes the
connection with no refusal of this block in its log), "undecodable" (cardano-node 10 did not
log the receipt of the block it fetched: it cannot decode it, and can take 300 s to close),
"stuck" (the node fetched B and in --stuck seconds neither adopted nor refused it), "exited"
(the node stops) or "none". After a verdict other than "adopted" the
harness closes that connection; the node connects again after about 10 s. Then every node gets
the two empty blocks C1 (on T) and C2 (on C1), a longer fork that replaces B where a node
adopted it. So every case applies to the same ledger state: the genesis and the setup blocks. A
node that does not adopt C2 is restarted.

CASES.json:
    {"protocol": 9 | 10 | 11,
     "params": {"shelley": {...}, "alonzo": {...}, "conway": {...},    genesis overrides, optional
                "release": {VERSION: {"alonzo": {...}, "conway": {...}}}}
                 (shelley keys are protocol parameters; the others are top-level genesis keys;
                 "release" adds keys for one release only)
     "setup": [CASE, ...],            blocks on the common chain that every node must adopt
     "cases": [CASE, ...]}
CASE:
    {"name": "...",
     "tx": HEX                        one transaction [body, witnesses, is_valid, auxiliary]
     | "txs": [HEX, ...]              several, in this order
     | "segments": [HEX x 4],         the body segments of the block as written: transaction
                                      bodies, witness sets, auxiliary data map, invalid indices
     "forms": {...},                  other encodings of the block array and its wrapper, see
                                      `block_payload`, and "header_outer": [[PATH, FORM], ...]
                                      of the header [body, signature]
     "header": [[PATH, FORM], ...],   other encodings in the header body, see `rewrite`
     "expect": "adopted" | "refused" | {release: ...}}   optional: what each release must do

A transaction that fails phase 2 takes is_valid false (and is then listed as invalid). Test keys
and the genesis outputs are deterministic (`key`, `genesis_input`), so a case generator can sign
transactions without a run: `import block_offer`; see `transaction`.

stdout: a JSON report; stderr: progress. Exit status: 0 all expectations hold and Marrow adopts
exactly what the stock node of the same release adopts; 1 a difference or a node problem; 125
the harness fails.
"""
import argparse
import asyncio
import ctypes
import hashlib
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "reference")]
import cluster  # noqa: E402
import peers  # noqa: E402
import reference  # noqa: E402  the pinned stock releases

ROOT = HERE.parents[1]
MOUNT_MARK = "MARROW_BLOCK_OFFER_RUN"
MAGIC = 42
# The releases and the highest protocol major that each supports.
RELEASES = {"10.1.4": 10, "10.4.1": 10, "10.5.3": 10, "11.2.4": 11}
MIN_PROTOCOL = 9
K, EPOCH = 10, 10_000_000
HISTORY = 1_000_000  # seconds from the system start to the run: every slot of a run is past
UPSTREAMS = 16
CONWAY = 6  # the hard-fork combinator index of Conway; the block tag is 7
PROFILE = "private-offer"
ERAS = ("Byron", "Shelley", "Alonzo", "Conway")
KEYS = 64  # test keys, each with one genesis output
FUNDS = 100_000_000_000  # lovelace of the genesis output of each test key
VERDICT_SECONDS = 30
STUCK_SECONDS = 5.0  # --stuck
# cardano-node 10 logs a block that it decodes within milliseconds of its receipt.
UNDECODED_SECONDS = 0.7
RECEIVED = '"ns":"BlockFetch.Remote.Receive.Block"'
SYNC_SECONDS = 60


def log(message):
    try:
        print(f"block-offer: {message}", file=sys.stderr, flush=True)
    except OSError:
        pass


class Failure(Exception):
    pass


def blake(data, size=32):
    return hashlib.blake2b(data, digest_size=size).digest()


# CBOR ------------------------------------------------------------------------------------------

class Tag:
    def __init__(self, number, value):
        self.number, self.value = number, value


class Raw:
    """Bytes that `enc` copies."""

    def __init__(self, data):
        self.data = data


def head(major, value, width=None):
    """A CBOR head, with `width` argument bytes (1, 2, 4 or 8) or the shortest form."""
    if width is None:
        if value < 24:
            return bytes([major << 5 | value])
        width = next(w for w in (1, 2, 4, 8) if value < 1 << 8 * w)
    return bytes([major << 5 | {1: 24, 2: 25, 4: 26, 8: 27}[width]]) + value.to_bytes(width, "big")


def enc(item):
    """Canonical CBOR of ints (bignums above 2^64), bytes, str, lists, dicts (in their order),
    bools, None, Tag, Raw."""
    if isinstance(item, Raw):
        return item.data
    if isinstance(item, Tag):
        return head(6, item.number) + enc(item.value)
    if isinstance(item, bool):
        return b"\xf5" if item else b"\xf4"
    if item is None:
        return b"\xf6"
    if isinstance(item, int):
        major, value = (0, item) if item >= 0 else (1, -1 - item)
        if value < 1 << 64:
            return head(major, value)
        return head(6, 2 + major) + enc(value.to_bytes((value.bit_length() + 7) // 8, "big"))
    if isinstance(item, bytes):
        return head(2, len(item)) + item
    if isinstance(item, str):
        data = item.encode()
        return head(3, len(data)) + data
    if isinstance(item, (list, tuple)):
        return head(4, len(item)) + b"".join(map(enc, item))
    if isinstance(item, dict):
        return head(5, len(item)) + b"".join(enc(k) + enc(v) for k, v in item.items())
    raise TypeError(item)


def header_of(data, at):
    """(major type, argument or None, offset after the head) of the item at `at`."""
    major, low = data[at] >> 5, data[at] & 31
    at += 1
    if low < 24:
        return major, low, at
    if low == 31 and major in (2, 3, 4, 5, 7):
        return major, None, at
    size = {24: 1, 25: 2, 26: 4, 27: 8}[low]
    return major, int.from_bytes(data[at:at + size], "big"), at + size


def item_end(data, at=0):
    """The offset after the item at `at`, without recursion."""
    open_items = [1]  # items left in each open container; None: until a break
    while open_items:
        left = open_items[-1]
        if left == 0:
            open_items.pop()
            continue
        if left is None:
            if data[at] == 0xFF:
                at += 1
                open_items.pop()
                continue
        else:
            open_items[-1] = left - 1
        major, argument, at = header_of(data, at)
        if major in (2, 3):
            if argument is None:
                open_items.append(None)
            else:
                at += argument
        elif major == 4:
            open_items.append(argument)
        elif major == 5:
            open_items.append(None if argument is None else 2 * argument)
        elif major == 6:
            open_items.append(1)
    if at > len(data):
        raise IndexError("truncated CBOR")
    return at


def children(data, at=0):
    """The (start, end) of the items of the array, map (keys and values) or tag at `at`."""
    major, argument, at = header_of(data, at)
    if major == 6:
        return [(at, item_end(data, at))]
    if major not in (4, 5):
        raise ValueError("not a container")
    out = []
    count = None if argument is None else argument * (2 if major == 5 else 1)
    while (data[at] != 0xFF) if count is None else len(out) < count:
        end = item_end(data, at)
        out.append((at, end))
        at = end
    return out


def items(data):
    """The raw items of the array or map at the start of `data`."""
    return [data[a:b] for a, b in children(data)]


class Item:
    """One CBOR item with every choice of its encoding: `major` 0 to 7, `width` of the head
    argument (0, 1, 2, 4, 8 bytes; None: indefinite), `value` (the integer of 0, 1, 6 and 7; the
    content of a definite string; the [(width, chunk)] of an indefinite one) and `items` (the
    elements of an array, the keys and values of a map, the content of a tag)."""

    __slots__ = ("major", "width", "value", "items")

    def __init__(self, major, width, value=0, items=None):
        self.major, self.width, self.value, self.items = major, width, value, items

    def copy(self):
        value = list(self.value) if isinstance(self.value, list) else self.value
        return Item(self.major, self.width, value, None if self.items is None else [i.copy() for i in self.items])

    def content(self):
        """The bytes of a string."""
        return self.value if self.width is not None else b"".join(chunk for _, chunk in self.value)


def min_width(value):
    return 0 if value < 24 else next(w for w in (1, 2, 4, 8) if value < 1 << 8 * w)


def parse_item(data, at=0):
    """(Item, next offset) of the CBOR item at `at`."""
    byte = data[at]
    major, low = byte >> 5, byte & 31
    at += 1
    if low < 24:
        width, argument = 0, low
    elif low == 31 and major in (2, 3, 4, 5):
        width, argument = None, None
    else:
        width = {24: 1, 25: 2, 26: 4, 27: 8}[low]
        argument = int.from_bytes(data[at:at + width], "big")
        at += width
    if major in (0, 1, 7):
        return Item(major, width, argument), at
    if major in (2, 3):
        if argument is not None:
            return Item(major, width, data[at:at + argument]), at + argument
        chunks = []
        while data[at] != 0xFF:
            chunk, at = parse_item(data, at)
            chunks.append((chunk.width, chunk.value))
        return Item(major, None, chunks), at + 1
    if major == 6:
        child, at = parse_item(data, at)
        return Item(major, width, argument, [child]), at
    out = []
    count = None if argument is None else argument * (2 if major == 5 else 1)
    while (data[at] != 0xFF) if count is None else len(out) < count:
        child, at = parse_item(data, at)
        out.append(child)
    return Item(major, width, None, out), at + (count is None)


def parse_cbor(data):
    item, end = parse_item(data)
    if end != len(data):
        raise ValueError("bytes after the item")
    return item


def argument_head(major, value, width):
    return head(major, value, None if width == 0 else width)


def serialize(item):
    """The bytes of an Item, in its forms."""
    major, width = item.major, item.width
    if major in (0, 1, 6):
        out = argument_head(major, item.value, width)
        return out if major != 6 else out + serialize(item.items[0])
    if major == 7:
        return bytes([0xE0 | item.value]) if width == 0 else \
            bytes([0xE0 | {1: 24, 2: 25, 4: 26, 8: 27}[width]]) + item.value.to_bytes(width, "big")
    if major in (2, 3):
        if width is None:
            return bytes([major << 5 | 31]) + b"".join(
                argument_head(major, len(c), w) + c for w, c in item.value) + b"\xff"
        return argument_head(major, len(item.value), width) + item.value
    body = b"".join(serialize(child) for child in item.items)
    if width is None:
        return bytes([major << 5 | 31]) + body + b"\xff"
    return argument_head(major, len(item.items) // (2 if major == 5 else 1), width) + body


def node_at(root, path):
    """The Item at `path`: child indices, and "cbor" for the CBOR inside a byte string."""
    node = root
    for step in path:
        if step == "cbor":
            node = parse_cbor(node.content())
        else:
            node = node.items[step]
    return node


def mutate(root, path, form):
    """A copy of `root` with the item at `path` in another form (see `rewrite`)."""
    root = root.copy()
    if "cbor" in path:
        at = path.index("cbor")
        holder = node_at(root, path[:at])
        inner = mutate(parse_cbor(holder.content()), path[at + 1:], form)
        holder.width, holder.value = min_width(len(serialize(inner))), serialize(inner)
        return root
    parent = node_at(root, path[:-1]) if path else None
    node = node_at(root, path)
    if form in ("dup", "drop"):
        step = 2 if parent.major == 5 else 1
        first = path[-1] - path[-1] % step
        entry = parent.items[first:first + step]
        if form == "drop":
            del parent.items[first:first + step]
        else:
            parent.items[first + step:first + step] = [i.copy() for i in entry]
        _fit(parent)
        return root
    replacement = _reform(node, form)
    if not path:
        return replacement
    parent.items[path[-1]] = replacement
    return root


def _fit(node):
    """Keep the head of an array or map wide enough for its count."""
    if node.width is not None:
        node.width = max(node.width, min_width(len(node.items) // (2 if node.major == 5 else 1)))


def _reform(node, form):
    major = node.major
    if form in ("w1", "w2", "w4", "w8"):
        width = int(form[1])
        if major == 7 or node.width is None:
            raise ValueError(f"no head argument for {form}")
        argument = node.value if major in (0, 1, 6) else \
            len(node.value) if major in (2, 3) else len(node.items) // (2 if major == 5 else 1)
        if width < min_width(argument):
            raise ValueError(f"the argument does not fit {form}")
        node.width = width
    elif form == "indef":
        if major in (2, 3):
            node.width, node.value = None, [(min_width(len(node.value)), node.value)]
        elif major in (4, 5):
            node.width = None
        else:
            raise ValueError("no indefinite form")
    elif form == "chunks":
        content = node.content()
        cut = len(content) // 2
        if major == 3:  # never split a character
            while cut and content[cut] & 0xC0 == 0x80:
                cut -= 1
        node.width = None
        node.value = [(min_width(len(part)), part) for part in (content[:cut], content[cut:])]
    elif form in ("bignum", "bignum0", "bignumc"):
        if major not in (0, 1):
            raise ValueError("bignum of an integer only")
        content = node.value.to_bytes(max(1, (node.value.bit_length() + 7) // 8), "big")
        if form == "bignum0":
            content = bytes(9 - len(content)) + content if len(content) < 9 else b"\0" + content
        string = Item(2, min_width(len(content)), content)
        if form == "bignumc":
            content = bytes(1) + content
            string = _reform(Item(2, min_width(len(content)), content), "chunks")
        return Item(6, 0, 2 + major, [string])
    elif form == "negate" or form.startswith("scale:"):
        # A fraction (tag 30) with both integers negated, or both multiplied by 2^N.
        if major != 6 or node.value != 30 or node.items[0].major != 4:
            raise ValueError("not a fraction")
        parts = node.items[0].items
        for i, part in enumerate(parts):
            if part.major not in (0, 1):
                raise ValueError("not a fraction of integers")
            number = part.value if part.major == 0 else -1 - part.value
            number = -number if form == "negate" else number << int(form[6:])
            parts[i] = parse_cbor(enc(number))
    elif form in ("trail", "long", "short"):
        if major not in (2, 3):
            raise ValueError("not a string")
        content = node.content()
        content = content[:-1] if form == "short" else content + (b"\0" if form == "trail" else b"\x11" * 32)
        node.width, node.value = min_width(len(content)), content
    elif form.startswith("tag:"):
        return Item(6, min_width(int(form[4:])), int(form[4:]), [node])
    elif form == "untag":
        if major != 6:
            raise ValueError("not a tag")
        return node.items[0]
    elif form == "empty":
        node.items.clear()
        _fit(node)
    elif form == "extra":
        node.items.extend([Item(0, 1, 99), Item(0, 0, 0)] if major == 5 else [Item(0, 0, 0)])
        _fit(node)
    elif form == "swap":
        step = 2 if major == 5 else 1
        node.items[:2 * step] = node.items[step:2 * step] + node.items[:step]
    elif form.startswith("raw:"):
        return parse_cbor(bytes.fromhex(form[4:]))
    else:
        raise ValueError(f"unknown form {form}")
    return node


def rewrite(data, path, form):
    """`data` with the item at `path` in another form:

    "w1" "w2" "w4" "w8"   the head argument in that many bytes
    "indef"    an indefinite array, map or string (a string of one chunk)
    "chunks"   an indefinite string of two chunks
    "bignum" "bignum0" "bignumc"  an integer as a tag 2 or 3 bignum ("bignum0": with leading
               zeros; "bignumc": with a leading zero byte, in chunks)
    "negate" "scale:N"    a fraction with both integers negated, or both times 2^N
    "trail" "long" "short"  a string with one zero byte more, 32 bytes more or one byte less
    "tag:N"    under tag N
    "untag"    a tag's content alone
    "empty"    an empty array or map
    "extra"    one more element (0), or one more entry (99: 0)
    "swap"     the first two elements or entries in the other order
    "dup"      the element or entry at the path twice
    "drop"     the element or entry at the path removed
    "raw:HEX"  these bytes instead of the item
    """
    return serialize(mutate(parse_cbor(data), path, form))


# Ed25519 test keys, genesis outputs and transactions --------------------------------------------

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


def _mul(n, point):
    result = (0, 1, 1, 0)
    while n:
        if n & 1:
            result = _add(result, point)
        point = _add(point, point)
        n >>= 1
    return result


def _compress(point):
    x, y, z, _ = point
    inverse = pow(z, -1, _P)
    x, y = x * inverse % _P, y * inverse % _P
    return (y | (x & 1) << 255).to_bytes(32, "little")


class Key:
    """An Ed25519 key with its hash and its testnet enterprise address."""

    def __init__(self, seed):
        digest = hashlib.sha512(seed).digest()
        scalar = int.from_bytes(digest[:32], "little")
        self.scalar = (scalar & ((1 << 254) - 8)) | (1 << 254)
        self.prefix = digest[32:]
        self.vkey = _compress(_mul(self.scalar, _G))
        self.hash = blake(self.vkey, 28)
        self.address = b"\x60" + self.hash

    def sign(self, message):
        r = int.from_bytes(hashlib.sha512(self.prefix + message).digest(), "little") % _L
        commitment = _compress(_mul(r, _G))
        k = int.from_bytes(hashlib.sha512(commitment + self.vkey + message).digest(), "little") % _L
        return commitment + ((r + k * self.scalar) % _L).to_bytes(32, "little")

    def witness(self, body):
        """The vkey witness [vkey, signature] of the transaction body bytes."""
        return [self.vkey, self.sign(blake(body))]


_KEYS = {}


def key(i):
    """Test key `i`; keys 0 to KEYS-1 have a genesis output."""
    if i not in _KEYS:
        _KEYS[i] = Key(blake(f"marrow block offer key {i}".encode()))
    return _KEYS[i]


def genesis_input(i):
    """(transaction id, index) of the genesis output of key(i): FUNDS lovelace at its address."""
    return blake(key(i).address), 0


def transaction(body, keys=(), witnesses=None, valid=True, auxiliary=None):
    """[body, witness set, is_valid, auxiliary / null]: `body` bytes, the vkey witnesses of
    `keys` and the other entries of `witnesses` (a map of field number to value, or bytes for
    the whole witness set), and auxiliary data bytes."""
    if isinstance(witnesses, bytes):
        witness_set = witnesses
    else:
        entries = dict(witnesses or {})
        if keys:
            entries = {0: Tag(258, [k.witness(body) for k in keys]), **entries}
        witness_set = enc(entries)
    return b"\x84" + body + witness_set + (b"\xf5" if valid else b"\xf4") + \
        (b"\xf6" if auxiliary is None else auxiliary)


def split_tx(tx):
    """(body, witness set, is_valid, auxiliary or None) of a transaction of 3 or 4 items."""
    parts = items(tx)
    valid = True
    if len(parts) == 4:
        if parts[2] not in (b"\xf4", b"\xf5"):
            raise Failure("the validity flag of a transaction is not a boolean")
        valid = parts[2] == b"\xf5"
    elif len(parts) != 3:
        raise Failure("a transaction has 3 or 4 items")
    auxiliary = None if parts[-1] == b"\xf6" else parts[-1]
    return parts[0], parts[1], valid, auxiliary


def segments(txs):
    """The four body segments of a block of these transactions, as cardano-ledger writes them:
    arrays and maps of more than 23 entries have indefinite length."""
    parts = [split_tx(tx) for tx in txs]

    def container(major, count, content):
        if count <= 23:
            return head(major, count) + content
        return bytes([major << 5 | 31]) + content + b"\xff"

    bodies = container(4, len(parts), b"".join(p[0] for p in parts))
    witnesses = container(4, len(parts), b"".join(p[1] for p in parts))
    auxiliary = [(i, p[3]) for i, p in enumerate(parts) if p[3] is not None]
    auxiliary_map = container(5, len(auxiliary), b"".join(enc(i) + data for i, data in auxiliary))
    invalid = [i for i, p in enumerate(parts) if not p[2]]
    return [bodies, witnesses, auxiliary_map, container(4, len(invalid), b"".join(map(enc, invalid)))]


def case_segments(case):
    if "segments" in case:
        return [bytes.fromhex(s) for s in case["segments"]]
    txs = case["txs"] if "txs" in case else [case["tx"]] if "tx" in case else []
    return segments([bytes.fromhex(tx) for tx in txs])


def block_payload(block, forms):
    """The wrapped block [era, [header, s1, s2, s3, s4]] with other encodings:

    "array": "indefinite" | "w1"     the block array [header, ...]
    "era_array": "indefinite"        the [era, block] array
    "era": "w1" | "w2"               the era tag 7
    "trailing": HEX                  bytes after the [era, block] item
    """
    if not forms:
        return block
    inner = block[2:]
    array = forms.get("array")
    if array == "indefinite":
        inner = b"\x9f" + inner[1:] + b"\xff"
    elif array == "w1":
        inner = b"\x98\x05" + inner[1:]
    elif array:
        raise Failure(f"unknown block array form {array}")
    era = head(0, 7, int(forms["era"][1])) if forms.get("era") else b"\x07"
    trailing = bytes.fromhex(forms.get("trailing", ""))
    if forms.get("era_array") == "indefinite":
        return b"\x9f" + era + inner + b"\xff" + trailing
    return b"\x82" + era + inner + trailing


# The chain --------------------------------------------------------------------------------------

class Block:
    def __init__(self, name, number, slot, previous, header, payload, hash_):
        self.name, self.number, self.slot, self.previous = name, number, slot, previous
        self.header, self.payload, self.hash = header, payload, hash_

    def point(self):
        return [self.slot, self.hash]


class Forge:
    """The block maker: one call of pkg/blockoffer for many blocks."""

    def __init__(self, binary, keys, nonce, protocol):
        self.binary, self.keys, self.nonce, self.protocol = binary, keys, nonce, protocol

    def make(self, specs):
        request = {**self.keys, "nonce": self.nonce.hex(), "blocks": [
            {"name": name, "parent": parent, "slot": slot, "number": number, "major": self.protocol, "minor": 0,
             "bodies": s[0].hex(), "witnesses": s[1].hex(), "auxiliary": s[2].hex(), "invalid": s[3].hex(),
             "header_body": body.hex()}
            for name, parent, slot, number, s, body in specs]}
        result = subprocess.run([self.binary], input=json.dumps(request).encode(), capture_output=True,
                                timeout=600)
        if result.returncode:
            raise Failure(f"block maker: {result.stderr.decode(errors='replace')[-2000:]}")
        return json.loads(result.stdout)


def build_chain(forge, setup, cases):
    """(setup blocks, [(case, B, C1, C2)], {hash: block}). Every block is made before the nodes
    start: B on the common tip T, C1 on T and C2 on C1, and the next case builds on C2."""
    specs, meta = [], {}
    slot, number, parent = 1, 0, ""

    def add(name, parent, slot, number, segs, forms=None, body=b""):
        specs.append((name, parent, slot, number, segs, body))
        meta[name] = (number, slot, parent, forms or {})

    empty = [b"\x80", b"\x80", b"\xa0", b"\x80"]
    for i, case in enumerate(setup):
        add(f"s{i}", parent, slot, number, case_segments(case), case.get("forms"))
        parent, slot, number = f"s{i}", slot + 1, number + 1
    for i, case in enumerate(cases):
        add(f"b{i}", parent, slot, number, case_segments(case), case.get("forms"))
        add(f"c{i}", parent, slot + 1, number, empty)
        add(f"d{i}", f"c{i}", slot + 2, number + 1, empty)
        parent, slot, number = f"d{i}", slot + 3, number + 2
    made = {m["name"]: m for m in forge.make(specs)}

    # Variant header bodies are signed on their own: the parents of no other block change.
    again = []
    for i, case in enumerate(cases):
        if case.get("header"):
            body = bytes.fromhex(made[f"b{i}"]["header_body"])
            for path, form in case["header"]:
                body = rewrite(body, path, form)
            name, p, slot_, number_, segs, _ = next(s for s in specs if s[0] == f"b{i}")
            again.append((name, made[p]["hash"] if p else "", slot_, number_, segs, body))
    if again:
        made.update({m["name"]: m for m in forge.make(again)})

    blocks = {}
    for name, (number_, slot_, parent_, forms) in meta.items():
        m = made[name]
        previous = bytes.fromhex(made[parent_]["hash"]) if parent_ else None
        header = bytes.fromhex(m["header"])
        payload = bytes.fromhex(m["block"])
        # Other encodings of the header outside the signed body, which change only its bytes.
        for path, form in forms.get("header_outer", []):
            changed = rewrite(header, path, form)
            payload, header = payload.replace(header, changed, 1), changed
        payload = block_payload(payload, forms)
        hash_ = blake(header)
        blocks[name] = Block(name, number_, slot_, previous, header, payload, hash_)
    by_hash = {b.hash: b for b in blocks.values()}
    return ([blocks[f"s{i}"] for i in range(len(setup))],
            [(case, blocks[f"b{i}"], blocks[f"c{i}"], blocks[f"d{i}"]) for i, case in enumerate(cases)],
            by_hash)


# The mux ----------------------------------------------------------------------------------------

class Mux:
    """One mux connection: whole messages of each (mode bit, mini-protocol)."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.raw = bytearray()
        self.partial = {}
        self.ready = []

    def feed(self, data):
        self.raw += data
        while len(self.raw) >= 8 and len(self.raw) >= 8 + (length := int.from_bytes(self.raw[6:8], "big")):
            word = int.from_bytes(self.raw[4:6], "big")
            key_ = word >> 15, word & 0x7FFF
            buffer = self.partial.setdefault(key_, bytearray())
            buffer += self.raw[8:8 + length]
            del self.raw[:8 + length]
            while buffer:
                try:
                    end = item_end(buffer)
                except (IndexError, KeyError):
                    break
                self.ready.append((*key_, bytes(buffer[:end])))
                del buffer[:end]

    def send(self, protocol, message, responder=True):
        word = protocol | (0x8000 if responder else 0)
        for at in range(0, len(message), 12288):
            part = message[at:at + 12288]
            self.writer.write(struct.pack(">IHH", 0, word, len(part)) + part)

    async def receive(self):
        while not self.ready:
            data = await self.reader.read(1 << 16)
            if not data:
                raise ConnectionError("closed")
            self.feed(data)
        return self.ready.pop(0)


def decode(data):
    return peers.decode(data)[0]


def point_cbor(block):
    return [] if block is None else [block.slot, block.hash]


def tip_cbor(chain):
    last = chain[-1] if chain else None
    return enc([point_cbor(last), last.number if last else 0])


def wrapped_header(block):
    return enc([CONWAY, Tag(24, block.header)])


class Session:
    """One connection of a node to an upstream port: the server side of the protocols."""

    def __init__(self, upstream, reader, writer, port):
        self.up, self.mux, self.port = upstream, Mux(reader, writer), port
        self.client = []  # the blocks of the chain as this node knows it
        self.extra = None  # a case's block, on top of the common chain
        self.requests = 0
        self.awaiting = False
        self.rollback_first = False
        self.ready = False  # the handshake is done
        self.closed = None  # why the connection ended
        self.served = {}  # hash: when the node fetched the block on this connection

    def chain(self):
        main = self.up.main
        if self.extra is not None and self.extra.previous == (main[-1].hash if main else None):
            return main + [self.extra]
        return main

    def synced(self):
        """The node asked for more than the tip of the common chain and waits for it."""
        main = self.up.main
        return (self.awaiting and self.ready and not self.rollback_first and self.extra is None
                and len(self.client) == len(main) and (not main or self.client[-1] is main[-1]))

    def push(self):
        """Answer the pending ChainSync requests as far as there is news."""
        if self.closed:
            return
        chain = self.chain()
        while self.requests:
            common = min(len(self.client), len(chain))
            while common and self.client[common - 1] is not chain[common - 1]:
                common -= 1
            if self.rollback_first:
                self.rollback_first = False
                message = enc([3, point_cbor(self.client[-1] if self.client else None), Raw(tip_cbor(chain))])
            elif len(self.client) > common:
                del self.client[common:]
                message = enc([3, point_cbor(self.client[-1] if self.client else None), Raw(tip_cbor(chain))])
            elif len(chain) > common:
                block = chain[common]
                self.client.append(block)
                message = enc([2, Raw(wrapped_header(block)), Raw(tip_cbor(chain))])
            else:
                if not self.awaiting:
                    self.awaiting = True
                    self.mux.send(2, enc([1]))
                return
            self.awaiting = False
            self.requests -= 1
            self.mux.send(2, message)

    def handle(self, mode, protocol, data):
        if mode:  # the responder side of a duplex peer: we never start a protocol
            return
        message = decode(data)
        tag = message[0]
        if protocol == 0 and tag == 0:
            offered = [v for v in message[1] if v in (14, 15)]
            if not offered:
                raise ConnectionError(f"no common version: {list(message[1])}")
            self.mux.send(0, enc([1, max(offered), [MAGIC, False, 0, False]]))
            self.ready = True
        elif protocol == 2 and tag == 0:
            self.requests += 1
            self.push()
        elif protocol == 2 and tag == 4:
            chain = self.chain()
            heights = {b.hash: i for i, b in enumerate(chain)}
            for point in message[1]:
                if not point:
                    found = []
                elif point[1] in heights:
                    found = chain[:heights[point[1]] + 1]
                else:
                    continue
                self.client = list(found)
                self.rollback_first, self.awaiting = True, False
                self.mux.send(2, enc([5, point_cbor(found[-1] if found else None), Raw(tip_cbor(chain))]))
                return
            self.mux.send(2, enc([6, Raw(tip_cbor(chain))]))
        elif protocol == 3 and tag == 0:
            self.blocks(message[1], message[2])
        elif protocol == 8 and tag == 0:
            self.mux.send(8, enc([1, message[1]]))
        elif protocol == 10 and tag == 0:
            self.mux.send(10, enc([1, []]))

    def blocks(self, first, last):
        first_hash = first[1] if first else None
        block = self.up.by_hash.get(last[1]) if last else None
        path = []
        while block is not None:
            path.append(block)
            if block.hash == first_hash:
                break
            block = self.up.by_hash.get(block.previous) if block.previous else None
        if not path or path[-1].hash != first_hash:
            self.mux.send(3, enc([3]))
            return
        self.mux.send(3, enc([2]))
        for block in reversed(path):
            self.mux.send(3, enc([4, Tag(24, block.payload)]))
            self.served.setdefault(block.hash, time.monotonic())
        self.mux.send(3, enc([5]))

    def close(self):
        self.closed = self.closed or "by the harness"
        self.mux.writer.close()

    async def run(self):
        try:
            while True:
                mode, protocol, data = await self.mux.receive()
                self.handle(mode, protocol, data)
                await self.mux.writer.drain()
        except (ConnectionError, OSError) as error:
            self.closed = self.closed or str(error) or type(error).__name__
        except Exception as error:  # a fault of the harness
            self.closed = f"harness: {error!r}"
            self.up.faults.append(traceback.format_exc())
        finally:
            self.closed = self.closed or "closed"
            self.up.sessions.discard(self)
            self.mux.writer.close()


class Upstream:
    """The upstream ports of one node, which all serve its view of the chain."""

    def __init__(self, by_hash, ports):
        self.by_hash, self.ports = by_hash, ports
        self.main, self.sessions, self.servers = [], set(), []
        self.faults = []
        self.used = {port: 0.0 for port in ports}

    async def start(self):
        for port in self.ports:
            async def accept(reader, writer, port=port):
                session = Session(self, reader, writer, port)
                self.sessions.add(session)
                await session.run()

            self.servers.append(await asyncio.start_server(accept, "127.0.0.1", port))

    def extend(self, blocks):
        self.main.extend(blocks)
        for session in list(self.sessions):
            session.push()

    def pick(self):
        """A connection that waits at the tip, the port that was used longest ago first."""
        synced = [s for s in self.sessions if s.synced()]
        return min(synced, key=lambda s: self.used[s.port], default=None)


class Observer:
    """A node-to-client client of one node, which records the blocks of its chain. Node-to-client
    ChainSync serves only validated blocks (node-to-node ChainSync also announces the header of
    a block before the node validated it)."""

    def __init__(self, path):
        self.path = path
        self.seen = {}  # hash: monotonic time of the first adoption
        self.chain = []
        self.connected = False
        self.failures = []

    async def run(self):
        while True:
            try:
                await self.follow()
            except (ConnectionError, OSError, ValueError, KeyError, IndexError) as error:
                self.connected = False
                self.failures.append(str(error))
                del self.failures[:-20]
                await asyncio.sleep(0.2)

    async def follow(self):
        mux = Mux(*await asyncio.open_unix_connection(str(self.path)))
        try:
            mux.send(0, enc([0, {0x8000 | v: [MAGIC, False] for v in range(16, 24)}]), False)
            mode, protocol, data = await mux.receive()
            if decode(data)[0] != 1:
                raise ValueError(f"handshake refused: {decode(data)}")
            points = [[slot, h] for slot, h in self.chain[-1:-6:-1]] + [[]]
            mux.send(5, enc([4, points]), False)
            self.connected = True
            mux.send(5, enc([0]), False)
            while True:
                mode, protocol, data = await mux.receive()
                if protocol != 5:
                    continue
                message = items(data)
                tag = decode(message[0])
                if tag == 2:
                    wrapped = decode(message[1])[2]
                    header = items(items(wrapped)[1])[0]
                    hash_ = blake(header)
                    self.chain.append((decode(header)[0][1], hash_))
                    self.seen.setdefault(hash_, time.monotonic())
                elif tag == 3:
                    point = decode(message[1])
                    target = point[1] if point else None
                    while self.chain and self.chain[-1][1] != target:
                        self.chain.pop()
                elif tag in (1, 5):
                    continue
                else:
                    raise ValueError(f"ChainSync message {tag}")
                mux.send(5, enc([0]), False)
        finally:
            mux.writer.close()


# The nodes --------------------------------------------------------------------------------------

def hard_forks():
    return {era: 0 for era in cluster.ERAS}


def node_config(genesis, stock, upstreams):
    config = {"Protocol": "Cardano", "RequiresNetworkMagic": "RequiresMagic",
              "LastKnownBlockVersion-Major": 3, "LastKnownBlockVersion-Minor": 0,
              "LastKnownBlockVersion-Alt": 0}
    for era, (path, digest) in genesis.items():
        config[f"{era}GenesisFile"] = str(path)
        config[f"{era}GenesisHash"] = digest
    config.update({f"Test{era}HardForkAtEpoch": epoch for era, epoch in hard_forks().items()})
    targets = {f"TargetNumberOf{kind}Peers": 2 * upstreams for kind in ("Root", "Known", "Established", "Active")}
    config.update({"ConsensusMode": "PraosMode", "EnableP2P": True, "PeerSharing": False,
                   "MaxConcurrencyBulkSync": 2, "MaxConcurrencyDeadline": 2,
                   "TurnOnLogging": True, "TurnOnLogMetrics": False, "UseTraceDispatcher": True,
                   "TraceOptions": {"": {"backends": ["Stdout MachineFormat" if stock else
                                                      "Stdout HumanFormatUncoloured"],
                                         "severity": "Info"}}, **targets})
    return config


def topology(ports):
    points = [{"address": "127.0.0.1", "port": port} for port in ports]
    return {"localRoots": [{"accessPoints": points, "advertise": False, "trustable": True,
                            "hotValency": len(points), "warmValency": len(points)}],
            "publicRoots": [], "bootstrapPeers": None, "useLedgerAfterSlot": -1}


class Node:
    def __init__(self, kind, release, index, run, upstreams):
        self.kind, self.release = kind, release
        self.name = f"{kind}-{release}"
        self.port = 3000 + index
        self.ports = [4000 + 200 * index + j for j in range(upstreams)]
        self.folder = run / self.name
        self.log = self.folder / "node.log"
        self.process = None
        self.restarts = 0
        self.traces_receipt = False  # its log names each block that it decodes

    def start(self):
        with open(self.log, "ab") as out:
            self.process = subprocess.Popen(self.argv, cwd=self.folder, env=self.env,
                                            stdin=subprocess.DEVNULL, stdout=out,
                                            stderr=subprocess.STDOUT)

    def stop(self):
        if self.process is None or self.process.poll() is not None:
            return
        self.process.send_signal(signal.SIGINT)
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()

    def size(self):
        return self.log.stat().st_size

    def lines(self, offset):
        with open(self.log, "rb") as file:
            file.seek(offset)
            return file.read().decode(errors="replace").splitlines()


def shorten(text, limit=600):
    return text if len(text) <= limit else text[:limit // 2] + " ... " + text[-limit // 2:]


WRAPPERS = {"ExtValidationErrorLedger", "ExtValidationErrorHeader", "HardForkLedgerErrorFromEra",
            "HardForkValidationErrFromEra", "HardForkEnvelopeErrFromEra", "WrapLedgerErr", "BBodyError",
            "BlockTransitionError", "ShelleyInBabbageBbodyPredFailure", "LedgersFailure",
            "ShelleyLedgersPredFailure", "LedgerFailure", "Coin", "Mismatch", "Just", "Nothing", "TxId",
            "SafeHash", "TxIx", "KeyHash", "ScriptHash", "KeyHashObj", "ScriptHashObj", "VKey", "Testnet"}


def constructors(text):
    """The first names of a Haskell ledger error below the wrappers of every block error."""
    out = []
    for name in re.findall(r"\b([A-Z][A-Za-z0-9]{2,})\b", text):
        if name not in WRAPPERS and len(name) > 3 and (not out or out[-1] != name):
            out.append(name)
    return out[:5]


def stock_refusal(lines, block):
    """The reason of the line of a stock log that refuses `block`, or None."""
    hex_ = block.hash.hex()
    for line in lines:
        if hex_ not in line or '.InvalidBlock"' not in line:
            continue
        try:
            text = str(json.loads(line)["data"]["error"])
        except (json.JSONDecodeError, KeyError, TypeError):
            text = line
        return " ".join(constructors(text)) or shorten(text)
    return None


def marrow_refusal(lines, block):
    for line in lines:
        if "block refused" in line:
            return shorten(line.split("block refused", 1)[1])
    return None


def complaints(node, lines, port=None):
    """Log lines that tell why a connection (to the upstream `port`) closed."""
    found = []
    words = ("deserialise", "decoderfailure", "decode", "invalid", "refused", "exception", "error", "failed",
             "violation", "malformed")
    for line in lines:
        lower = line.lower()
        if not any(word in lower for word in words):
            continue
        if port is not None and f":{port}" not in line and node.kind == "stock":
            continue
        if node.kind == "stock":
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                found.append(shorten(line, 300))
                continue
            text = json.dumps(entry.get("data"))
            failure = re.search(r"DeserialiseFailure[^)]*?\\?\"([^\"\\]+)", text)
            found.append(failure.group(0)[:200] if failure else shorten(f"{entry.get('ns')}: {text}", 300))
        else:
            found.append(shorten(line, 300))
        if len(found) >= 2:
            break
    return found


# The lab ----------------------------------------------------------------------------------------

class Lab:
    def __init__(self, args, run, spec):
        self.args, self.run, self.spec = args, run, spec
        self.protocol = spec["protocol"]
        if not MIN_PROTOCOL <= self.protocol <= max(RELEASES.values()):
            raise Failure("the protocol version is 9, 10 or 11")
        wanted = args.node or list(RELEASES)
        self.releases = [r for r in wanted if RELEASES[r] >= self.protocol]
        if not self.releases:
            raise Failure("no release supports this protocol version")
        self.kinds = ([] if args.no_stock else ["stock"]) + (args.mode or ["run", "serve"] if args.marrow else [])
        if not self.kinds:
            raise Failure("nothing to test: give --marrow or drop --no-stock")
        only = re.compile(args.only) if args.only else None
        self.cases = [c for c in spec["cases"] if not only or only.search(c["name"])]
        if args.names:
            names = set(args.names.read_text().split())
            self.cases = [c for c in self.cases if c["name"] in names]
        if args.shard:
            part, parts = map(int, args.shard.split("/"))
            self.cases = self.cases[part - 1::parts]
        if not self.cases:
            raise Failure("no case selected")
        if len({c["name"] for c in self.cases}) != len(self.cases):
            raise Failure("case names repeat")
        # The first block shows how each node logs the receipt of a block.
        self.setup = [{"name": "warm-up", "txs": []}, *spec.get("setup", [])]
        self.nodes, self.results = [], {c["name"]: {} for c in self.cases}
        self.upstreams = args.upstreams
        self.problems = []

    def pinned(self):
        cache = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
        manifest = json.loads(reference.MANIFEST.read_bytes())
        out = {}
        (cache / "reference").mkdir(parents=True, exist_ok=True)
        with open(cache / "reference/lock", "w") as lock:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
            for release in {*self.releases, cluster.NODE_RELEASE}:
                entry = next(r for r in manifest["releases"] if r["node"] == release)
                pin = entry["linux_x86_64"]
                folder = reference.unpacked(cache, f"cardano-node-{release}", pin["url"], pin["sha256"],
                                            ["./bin/cardano-node", "./bin/cardano-cli"])
                out[release] = (folder, entry)
            profile = next(p for p in manifest["profiles"] if p["name"] == cluster.APEX_PROFILE)
            files = dict(reference.profile_files(cache, profile))
        self.apex = {era: files[profile["genesis"][era]["path"]] for era in ("shelley", "alonzo", "conway")}
        return out

    def cli(self, *argv):
        binary = self.releases_pinned[cluster.NODE_RELEASE][0] / "cardano-cli"
        result = subprocess.run([binary, *map(str, argv)], capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise Failure(f"cardano-cli {' '.join(map(str, argv[:3]))}: {result.stderr.strip()[-2000:]}")
        return result.stdout

    def make_genesis(self):
        out = self.run / "testnet"
        self.cli("conway", "genesis", "create-testnet-data", "--pools", 1, "--stake-delegators", 1,
                 "--utxo-keys", 1, "--testnet-magic", MAGIC, "--total-supply", 45_000_000_000_000,
                 "--delegated-supply", 10_000_000_000_000, "--out-dir", out)
        start = int(time.time()) - HISTORY
        overrides = self.spec.get("params", {})
        shelley = json.loads((out / "shelley-genesis.json").read_bytes())
        apex = json.loads(self.apex["shelley"].read_bytes())["protocolParams"]
        shelley.update(systemStart=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start)), slotLength=1,
                       epochLength=EPOCH, securityParam=K, activeSlotsCoeff=1, slotsPerKESPeriod=EPOCH,
                       maxKESEvolutions=62,
                       protocolParams={**apex, "protocolVersion": {"major": self.protocol, "minor": 0},
                                       **overrides.get("shelley", {})})
        # The test keys instead of the random key of create-testnet-data.
        delegated = shelley.get("staking", {}).get("stake", {})
        funds = {address: coin for address, coin in shelley["initialFunds"].items()
                 if address[2:58] not in (self.utxo_key_hash(out),)}
        assert delegated, "create-testnet-data delegates the stake of the pool"
        funds.update({key(i).address.hex(): FUNDS for i in range(KEYS)})
        shelley["initialFunds"] = funds
        byron = json.loads((out / "byron-genesis.json").read_bytes())
        byron["protocolConsts"]["k"] = K
        byron["startTime"] = start
        alonzo = json.loads(self.apex["alonzo"].read_bytes())
        alonzo.update(overrides.get("alonzo", {}))
        conway = json.loads(self.apex["conway"].read_bytes())
        # The Apex file has no PlutusV3 model. cardano-node 11.2.4 reads exactly 251 values.
        if not conway.get("plutusV3CostModel"):
            model = json.loads((out / "conway-genesis.json").read_bytes())["plutusV3CostModel"]
            conway["plutusV3CostModel"] = model[:251]
        conway.update(overrides.get("conway", {}))
        self.config = self.run / "config"
        self.config.mkdir()
        documents = dict(zip(ERAS, (byron, shelley, alonzo, conway)))
        shared = {era: self.write_genesis(era, f"{era.lower()}-genesis.json", document)
                  for era, document in documents.items()}
        # Each release reads the shared files, except those that the case file changes for it.
        self.genesis = {}
        for release in self.releases:
            own = overrides.get("release", {}).get(release, {})
            self.genesis[release] = dict(shared)
            for era in ("Alonzo", "Conway"):
                if era.lower() in own:
                    self.genesis[release][era] = self.write_genesis(
                        era, f"{era.lower()}-genesis-{release}.json", {**documents[era], **own[era.lower()]})
        self.nonce = bytes.fromhex(shared["Shelley"][1])
        self.params = shelley["protocolParams"]

    def write_genesis(self, era, name, document):
        """(path, genesis hash) of the genesis file `name` with `document`."""
        path = self.config / name
        path.write_text(json.dumps(document))
        digest = (self.cli("byron", "genesis", "print-genesis-hash", "--genesis-json", path) if era == "Byron" else
                  self.cli("hash", "genesis-file", "--genesis", path)).strip()
        return path, digest

    def utxo_key_hash(self, out):
        """The key hash of create-testnet-data's UTxO key, whose funds the test keys replace."""
        text = self.cli("conway", "address", "key-hash", "--payment-verification-key-file",
                        out / "utxo-keys/utxo1/utxo.vkey")
        return text.strip()

    def make_chain(self):
        keys = self.run / "testnet/pools-keys/pool1"
        forge = Forge(self.args.forge, {"kes": str(keys / "kes.skey"), "vrf": str(keys / "vrf.skey"),
                                        "opcert": str(keys / "opcert.cert")}, self.nonce, self.protocol)
        self.setup_blocks, self.case_blocks, self.by_hash = build_chain(forge, self.setup, self.cases)

    # Nodes

    def make_nodes(self):
        index = 0
        for kind in self.kinds:
            for release in self.releases:
                node = Node(kind, release, index, self.run, self.upstreams)
                index += 1
                node.folder.mkdir()
                if kind == "stock":
                    self.stock_node(node)
                else:
                    self.marrow_node(node)
                self.nodes.append(node)

    def node_files(self, node, stock):
        config = node.folder / "config.json"
        genesis = self.genesis[node.release]
        config.write_text(json.dumps(node_config(genesis, stock, self.upstreams), indent=1) + "\n")
        roots = node.folder / "topology.json"
        roots.write_text(json.dumps(topology(node.ports), indent=1) + "\n")
        return config, roots

    def run_args(self, node, config, roots):
        return ["run", "--config", str(config), "--topology", str(roots), "--database-path",
                str(node.folder / "db"), "--socket-path", str(node.folder / "node.socket"),
                "--host-addr", "127.0.0.1", "--port", str(node.port)]

    def stock_node(self, node):
        config, roots = self.node_files(node, True)
        binary = self.releases_pinned[node.release][0] / "cardano-node"
        node.argv = [str(binary), *self.run_args(node, config, roots)]
        node.env = {"PATH": os.defpath, "HOME": str(node.folder)}

    def marrow_node(self, node):
        config, roots = self.node_files(node, False)
        prefix = node.folder / "rel"
        (prefix / "bin").mkdir(parents=True)
        os.link(self.marrow_copy / "bin/marrow", prefix / "bin/marrow")
        if (self.marrow_copy / "lib").is_dir():
            os.symlink(self.marrow_copy / "lib", prefix / "lib")
        manifest = prefix / "share/marrow/manifest.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps(self.manifest(node.release, config, roots), indent=1) + "\n")
        binary = str(prefix / "bin/marrow")
        if node.kind == "run":
            node.argv = [binary, *self.run_args(node, config, roots)]
        else:
            settings = node.folder / "dingo.yaml"
            settings.write_text("healthPort: 0\nmetricsPort: 0\nprivatePort: 0\n")
            node.argv = [binary, "serve", "--config", str(settings), "--cardano-config", str(config),
                         "--topology", str(roots), "--data-dir", str(node.folder / "db"),
                         "--socket-path", str(node.folder / "node.socket"), "--bind-addr", "127.0.0.1",
                         "--port", str(node.port)]
        libraries = [str(self.marrow_copy / "lib"), os.environ.get("LD_LIBRARY_PATH", "")]
        node.env = {"PATH": os.defpath, "HOME": str(node.folder), "LD_LIBRARY_PATH": ":".join(filter(None, libraries))}

    def manifest(self, release, config, roots):
        def pin(path, digest=None):
            data = path.read_bytes()
            out = {"path": os.path.relpath(path, self.config), "bytes": len(data), "sha256": reference.sha256(path)}
            return out if digest is None else {**out, "hash": digest}

        profile = {
            "name": PROFILE, "network_magic": MAGIC, "network_id": "Testnet", "requires_network_magic": True,
            "hard_fork_epochs": {era.lower(): at for era, at in hard_forks().items()},
            "consensus_mode": "PraosMode", "pbft_signature_threshold": "0.22", "peers": "p2p",
            "reference": {"node": release, "clients": []},
            "source": {"repository": "https://example.invalid/marrow-block-offer", "commit": "0" * 40,
                       "directory": "generated", "license": "Apache-2.0"},
            "genesis": {era.lower(): pin(path, digest) for era, (path, digest) in self.genesis[release].items()},
            "config": pin(config), "topology": pin(roots),
        }
        return {"schema": "marrow-profiles/1", "releases": [self.releases_pinned[release][1]],
                "profiles": [profile]}

    def copy_marrow(self):
        source = self.args.marrow.resolve()
        binary = source / "bin/marrow" if source.is_dir() else source
        if not os.access(binary, os.X_OK):
            raise Failure(f"no marrow executable at {binary}")
        self.marrow_copy = self.run / "marrow"
        (self.marrow_copy / "bin").mkdir(parents=True)
        shutil.copy2(binary, self.marrow_copy / "bin/marrow")
        root = binary.parent.parent
        if (root / "lib/libmarrow_plutus_go.so").is_file() or (root / "lib/libmarrow_plutus.so").is_file():
            shutil.copytree(root / "lib", self.marrow_copy / "lib")
        elif (workspace := root.parent / "pkg/plutus/lib").is_dir():
            shutil.copytree(workspace, self.marrow_copy / "lib")

    # The run

    async def execute(self):
        self.releases_pinned = self.pinned()
        self.make_genesis()
        self.make_chain()
        log(f"{len(self.setup_blocks) + 3 * len(self.case_blocks)} blocks made")
        if self.args.marrow:
            self.copy_marrow()
        self.make_nodes()
        upstreams = {node.name: Upstream(self.by_hash, node.ports) for node in self.nodes}
        observers = {node.name: Observer(node.folder / "node.socket") for node in self.nodes}
        for upstream in upstreams.values():
            await upstream.start()
        for node in self.nodes:
            node.start()
        tasks = [asyncio.ensure_future(observer.run()) for observer in observers.values()]
        try:
            await asyncio.gather(*(self.drive(node, upstreams[node.name], observers[node.name])
                                   for node in self.nodes))
        finally:
            for task in tasks:
                task.cancel()
            for upstream in upstreams.values():
                for fault in upstream.faults[:3]:
                    self.problems.append(f"harness fault: {fault}")
                for server in upstream.servers:
                    server.close()

    async def wait(self, ready, seconds, node):
        """`ready()` once it gives a value, or None after `seconds` or when the node stops."""
        deadline = time.monotonic() + seconds
        while True:
            if (value := ready()) is not None:
                return value
            if node.process.poll() is not None or time.monotonic() > deadline:
                return None
            await asyncio.sleep(0.005)

    async def restart(self, node, upstream, why):
        node.restarts += 1
        self.problems.append(f"{node.name}: restarted ({why}): {complaints(node, node.lines(max(0, node.size() - 20000)))}")
        log(f"{node.name}: restart: {why}")
        if node.restarts > 5:
            raise Failure(f"{node.name} restarted too often")
        node.stop()
        node.start()

    async def sync(self, node, upstream, observer, block):
        """Wait until the node holds `block`, restarting it once if it does not."""
        for attempt in range(2):
            if await self.wait(lambda: True if block.hash in observer.seen else None, SYNC_SECONDS, node):
                return True
            status = node.process.poll()
            await self.restart(node, upstream, f"no block {block.name} at slot {block.slot}" +
                               (f", exit {status}" if status is not None else ""))
        return False

    async def drive(self, node, upstream, observer):
        if not await self.wait(lambda: True if observer.connected and upstream.sessions else None,
                               SYNC_SECONDS, node):
            self.problems.append(f"{node.name}: does not connect: {node.lines(0)[-5:]}")
            return
        for block in self.setup_blocks:
            upstream.extend([block])
            if not await self.sync(node, upstream, observer, block):
                self.problems.append(f"{node.name}: setup block {block.name} not adopted")
                return
        node.traces_receipt = node.kind == "stock" and any(RECEIVED in line for line in node.lines(0))
        done = 0
        for case, b, c, d in self.case_blocks:
            session = await self.wait(upstream.pick, SYNC_SECONDS, node)
            if session is None:
                await self.restart(node, upstream, "no connection waits at the tip")
                session = await self.wait(upstream.pick, SYNC_SECONDS, node)
                if session is None:
                    self.problems.append(f"{node.name}: no connection for case {case['name']}")
                    return
            offset = node.size()
            started = time.monotonic()
            session.extra = b
            upstream.used[session.port] = started
            session.push()
            verdict, reason = await self.verdict(node, session, observer, b, offset)
            self.results[case["name"]][node.name] = {
                "verdict": verdict, "ms": round(1000 * (time.monotonic() - started)),
                **({"reason": reason} if reason else {})}
            session.extra = None
            if verdict != "adopted":
                session.close()
            upstream.extend([c, d])
            if not await self.sync(node, upstream, observer, d):
                self.problems.append(f"{node.name}: does not follow after case {case['name']}")
                return
            done += 1
            if done % 50 == 0:
                log(f"{node.name}: {done}/{len(self.case_blocks)} cases")

    async def verdict(self, node, session, observer, block, offset):
        refusal = stock_refusal if node.kind == "stock" else marrow_refusal
        deadline = time.monotonic() + VERDICT_SECONDS
        closed_at = None
        while True:
            if block.hash in observer.seen:
                return "adopted", ""
            lines = node.lines(offset)
            if (reason := refusal(lines, block)) is not None:
                return "refused", reason
            if node.process.poll() is not None:
                return "exited", f"status {node.process.returncode}: {complaints(node, lines)}"
            now = time.monotonic()
            served = session.served.get(block.hash)
            if session.closed and closed_at is None:
                closed_at = now
            # The log line can come after the connection closes.
            if closed_at is not None and now - closed_at > 0.3:
                return "closed", f"{'after' if served else 'before'} the block fetch: {complaints(node, lines)}"
            if closed_at is None and served is not None:
                hex_ = block.hash.hex()
                undecoded = (node.traces_receipt and now - served > self.args.undecoded
                             and not any(RECEIVED in line and hex_ in line for line in lines))
                if undecoded or now - served > self.args.stuck:
                    session.close()
                    await asyncio.sleep(0.3)
                    if block.hash in observer.seen:
                        return "adopted", ""
                    lines = node.lines(offset)
                    if (reason := refusal(lines, block)) is not None:
                        return "refused", reason
                    return ("undecodable" if undecoded else "stuck"), str(complaints(node, lines, session.port) or "")
            if now > deadline:
                return "none", f"fetched {served is not None}: {complaints(node, lines)}"
            await asyncio.sleep(0.005)

    def report(self):
        mismatches, unexpected = [], []
        for case in self.cases:
            results = self.results[case["name"]]
            expect = case.get("expect")
            for release in self.releases:
                stock = results.get(f"stock-{release}", {}).get("verdict")
                wanted = expect.get(release) if isinstance(expect, dict) else expect
                for kind in self.kinds:
                    got = results.get(f"{kind}-{release}", {}).get("verdict")
                    if got is None:
                        unexpected.append(f"{case['name']}: {kind}-{release} has no verdict")
                        continue
                    if wanted and (got == "adopted") != (wanted == "adopted"):
                        unexpected.append(f"{case['name']}: {kind}-{release} {got}, expected {wanted}")
                    if kind != "stock" and stock and (got == "adopted") != (stock == "adopted"):
                        mismatches.append(f"{case['name']}: {kind}-{release} {got}, stock {stock}")
        return {"protocol": self.protocol, "releases": self.releases, "kinds": self.kinds,
                "params": self.params,
                "cases": [{"name": c["name"], "results": self.results[c["name"]]} for c in self.cases],
                "mismatches": mismatches, "unexpected": unexpected, "problems": self.problems}

    def close(self):
        for node in self.nodes:
            node.stop()

    def keep(self, target):
        target.mkdir(parents=True, exist_ok=True)
        shutil.copytree(self.run / "config", target / "config", dirs_exist_ok=True)
        for node in self.nodes:
            folder = target / node.name
            folder.mkdir(exist_ok=True)
            for name in ("config.json", "topology.json", "node.log", "rel/share/marrow/manifest.json"):
                if (node.folder / name).is_file():
                    shutil.copyfile(node.folder / name, folder / Path(name).name)
        if hasattr(self, "by_hash"):
            (target / "blocks.json").write_text(json.dumps(
                {b.name: {"slot": b.slot, "hash": b.hash.hex(), "header": b.header.hex(),
                          "block": b.payload.hex()} for b in self.by_hash.values()}))


def inside(args, run):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=8g"):
        raise Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
    os.umask(0o077)
    spec = json.loads(args.cases.read_bytes())
    lab = Lab(args, run, spec)
    status, report = 125, None
    try:
        asyncio.run(lab.execute())
        report = lab.report()
        status = 0 if not (report["mismatches"] or report["unexpected"] or report["problems"]) else 1
    except (Failure, cluster.Failure, reference.Failure, OSError, subprocess.SubprocessError, ValueError,
            KeyError, AssertionError) as error:
        log(f"failed: {type(error).__name__}: {error}")
        log(traceback.format_exc())
        for node in lab.nodes:
            if node.log.is_file():
                log(f"--- {node.name}: {node.lines(max(0, node.size() - 3000))[-8:]}")
    finally:
        lab.close()
        if args.keep and (run / "config").is_dir():
            lab.keep(args.keep.resolve())
    if report:
        text = json.dumps(report, indent=1)
        if args.out:
            args.out.write_text(text + "\n")
        print(text, flush=True)
        for line in report["mismatches"] + report["unexpected"] + report["problems"]:
            log(line[:300])
    return status


def build(target):
    """Build the block maker on a build host, in the workspace of this file."""
    env = dict(os.environ)
    for command in (["bash", "scripts/headers.sh", "build"], ["bash", "native/signer/build.sh", "build"]):
        subprocess.run(command, cwd=ROOT, env=env, check=True, stdout=sys.stderr)
    library = ROOT / "pkg/blockoffer/lib"
    library.mkdir(exist_ok=True)
    shutil.copyfile(ROOT / "pkg/signer/lib/libmarrow_signer.a", library / "libmarrow_signer.a")
    subprocess.run(["blood", "--frozen", "build", "blockoffer.main", "-o", str(target.resolve())], cwd=ROOT,
                   env=env, check=True, stdout=sys.stderr)
    return 0


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("cases", type=Path, nargs="?")
    parser.add_argument("--build", type=Path, help="build the block maker to this path and exit")
    parser.add_argument("--forge", type=Path, help="the block maker (default: $MARROW_CACHE/experiments/"
                                                   "BlockOffer-bin/blockoffer)")
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--node", action="append", choices=list(RELEASES), help="releases (default: all)")
    parser.add_argument("--no-stock", action="store_true")
    parser.add_argument("--mode", action="append", choices=("run", "serve"), help="Marrow modes (default: both)")
    parser.add_argument("--only", help="run only the cases whose names match this pattern")
    parser.add_argument("--shard", metavar="K/N", help="run cases K, K+N, K+2N, ... of the selection")
    parser.add_argument("--upstreams", type=int, default=UPSTREAMS, help="upstream connections of each node")
    parser.add_argument("--names", type=Path, help="run only the cases that this file names")
    parser.add_argument("--undecoded", type=float, default=UNDECODED_SECONDS,
                        help="seconds from the block fetch to the verdict \"undecodable\" (cardano-node 10)")
    parser.add_argument("--stuck", type=float, default=STUCK_SECONDS,
                        help="seconds from the block fetch to the verdict \"stuck\"")
    parser.add_argument("--keep", type=Path, help="copy configurations, manifests, logs and blocks to DIR")
    parser.add_argument("--out", type=Path, help="also write the report to FILE")
    args = parser.parse_args(argv)
    if not args.build and not args.cases:
        parser.error("give a case file or --build")
    if args.forge is None:
        cache = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0")
        args.forge = cache / "experiments/BlockOffer-bin/blockoffer"
    return args


def main(argv):
    args = parse_args(argv)
    if args.build:
        return build(args.build)
    if MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(MOUNT_MARK)))
    args.forge = args.forge.resolve()
    if not os.access(args.forge, os.X_OK):
        log(f"no block maker at {args.forge}: build it with --build")
        return 125
    mount = tempfile.mkdtemp(prefix="marrow-offer.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
