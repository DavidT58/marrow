#!/usr/bin/env python3
"""Rebuild the Byron header windows of `pkg/forecast` from a Vector testnet node's ImmutableDB and
its Byron genesis file (Apex-Fusion/vector-docker, public-testnet, Apache-2.0; the profile pins its
SHA-256). No network. Run from the repository root:

    python3 fixtures/forecast/extract.py <testnet-immutable-dir> <byron-genesis.json>

Writes `vector-testnet-byron.cbor`: an array of windows `[name, parent, headers]`. `parent` is the
block before the first header, `[kind, slot, number, hash]`, or null at the origin; `headers` are
`[kind, header]` of consecutive blocks. The script refuses a file that differs from its sources.
"""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENESIS_SHA256 = "91e3d8e72898b9b9b4563ba4a23dbe13cc23d5620639358a630ea6f66ad80031"
# 10k slots of the Byron genesis; also the width of each chunk file.
EPOCH_SLOTS = 21_600


def head(data, at):
    major, info = data[at] >> 5, data[at] & 31
    if info < 24:
        return major, info, at + 1
    if info == 31:
        return major, None, at + 1
    width = 1 << (info - 24)
    return major, int.from_bytes(data[at + 1:at + 1 + width], "big"), at + 1 + width


def skip(data, at):
    major, value, at = head(data, at)
    if value is None:
        while data[at] != 0xFF:
            at = skip(data, at)
        return at + 1
    if major in (2, 3):
        return at + value
    if major == 6:
        return skip(data, at)
    for _ in range(value if major == 4 else 2 * value if major == 5 else 0):
        at = skip(data, at)
    return at


def uint(data, at):
    major, value, _ = head(data, at)
    assert major == 0, "not an unsigned integer"
    return value


def elements(data, at, count):
    """The start offsets of the first `count` items of the array at `at`."""
    major, value, at = head(data, at)
    assert major == 4 and (value is None or value >= count)
    out = []
    for _ in range(count):
        out.append(at)
        at = skip(data, at)
    return out


def block(data, at):
    """(kind, header bytes, slot, number) of the stored block `[kind, block]` at `at`."""
    kind_at, block_at = elements(data, at, 2)
    kind = uint(data, kind_at)
    header_at = elements(data, block_at, 1)[0]
    header = data[header_at:skip(data, header_at)]
    if kind == 0:
        # [magic, previous, proof, [epoch, [difficulty]], attributes]
        consensus = elements(header, 0, 4)[3]
        epoch_at, difficulty = elements(header, consensus, 2)
        return kind, header, uint(header, epoch_at) * EPOCH_SLOTS, uint(header, elements(header, difficulty, 1)[0])
    if kind == 1:
        # [magic, previous, proof, [[epoch, slot], issuer, [difficulty], signature], extra]
        consensus = elements(header, 0, 4)[3]
        slot_id, _, difficulty = elements(header, consensus, 3)
        epoch_at, slot_at = elements(header, slot_id, 2)
        slot = uint(header, epoch_at) * EPOCH_SLOTS + uint(header, slot_at)
        return kind, header, slot, uint(header, elements(header, difficulty, 1)[0])
    body = elements(header, 0, 1)[0]
    number, slot = elements(header, body, 2)
    return kind, header, uint(header, slot), uint(header, number)


def chunk(directory, number):
    data = (Path(directory) / f"{number:05}.chunk").read_bytes()
    out, at = [], 0
    while at < len(data):
        out.append(block(data, at))
        at = skip(data, at)
    return out


def block_hash(kind, header):
    # A Byron header hash covers the two-byte prefix of its block kind.
    prefix = bytes([0x82, kind]) if kind <= 1 else b""
    return hashlib.blake2b(prefix + header, digest_size=32).digest()


def cbor(value):
    def head_of(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for width, info in ((1, 24), (2, 25), (4, 26), (8, 27)):
            if n < 1 << (8 * width):
                return bytes([major << 5 | info]) + n.to_bytes(width, "big")
        raise ValueError(n)
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return head_of(0, value)
    if isinstance(value, bytes):
        return head_of(2, len(value)) + value
    if isinstance(value, str):
        return head_of(3, len(value)) + value.encode()
    return head_of(4, len(value)) + b"".join(cbor(v) for v in value)


def window(name, parent, blocks):
    if parent is not None:
        kind, header, slot, number = parent
        parent = [kind, slot, number, block_hash(kind, header)]
    return [name, parent, [[kind, header] for kind, header, _, _ in blocks]]


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: extract.py <testnet-immutable-dir> <byron-genesis.json>")
    genesis = Path(sys.argv[2]).read_bytes()
    if hashlib.sha256(genesis).hexdigest() != GENESIS_SHA256:
        raise SystemExit("the Byron genesis differs from the profile pin")
    first, second, third = (chunk(sys.argv[1], n) for n in range(3))
    # The chain has a boundary block only at its origin, and the first Shelley block opens chunk 2.
    assert [first[0][0], first[1][0], second[0][0], third[0][0]] == [0, 1, 1, 2]
    windows = [
        window("origin", None, first[:4]),
        window("epoch", first[-3], first[-2:] + second[:2]),
        window("transition", second[-3], second[-2:] + third[:2]),
    ]
    for name, parent, headers in windows:
        print(name, parent and parent[:3], [(kind, len(header)) for kind, header in headers])
    for path, content in ((HERE / "vector-testnet-byron.cbor", cbor(windows)),
                          (HERE / "vector-testnet-byron-genesis.json", genesis)):
        if not path.exists():
            path.write_bytes(content)
        elif path.read_bytes() != content:
            raise SystemExit(f"{path.name} differs from its sources")


if __name__ == "__main__":
    main()
