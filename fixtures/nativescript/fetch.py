#!/usr/bin/env python3
"""Rebuild the transaction samples from the public Vector ImmutableDB chunks.

    python3 fixtures/nativescript/fetch.py <mainnet immutable dir> <testnet immutable dir>

Each `<name>.cbor` is the CBOR array [body, witness set] or [body, witness set, spent body], the
items exactly as the block writes them. The spent body is that of the transaction whose outputs
hold the scripts that the sample spends. Each `<name>.json` records the block, the transaction id
and the script hashes of the witness set, which the chain uses as mint policy ids or payment
credentials. A file that exists must already hold what is read here.
"""
import binascii
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# name: (network, block (chunk, slot, transaction), spent (chunk, slot, transaction) or None)
SAMPLES = {
    "vector-mainnet-babbage-any": ("mainnet", (235, 5083684, 0), (151, 3282448, 0)),
    "vector-mainnet-conway-timelocks": ("mainnet", (1747, 37739684, 0), (1747, 37735473, 0)),
    "vector-testnet-babbage-after": ("testnet", (84, 1833601, 0), None),
    "vector-testnet-babbage-mofn": ("testnet", (528, 11415500, 0), (527, 11404102, 0)),
    "vector-testnet-conway-before": ("testnet", (1029, 22245054, 0), None),
    "vector-testnet-conway-mofn": ("testnet", (934, 20195033, 0), (934, 20194331, 0)),
}


def head(b, at):
    """The major type, argument (None: indefinite) and end of the CBOR head at `at`."""
    major, info = b[at] >> 5, b[at] & 31
    if info < 24:
        return major, info, at + 1
    if info == 31:
        return major, None, at + 1
    size = 1 << (info - 24)
    return major, int.from_bytes(b[at + 1:at + 1 + size], "big"), at + 1 + size


def skip(b, at):
    """The end of the item at `at`."""
    pending = [1]  # items left per open container, None for an indefinite one
    while pending:
        if pending[-1] is None and b[at] == 0xFF:
            pending.pop()
            at += 1
        else:
            if pending[-1] is not None:
                pending[-1] -= 1
            major, value, at = head(b, at)
            if major in (2, 3) and value is not None:
                at += value
            elif major in (2, 3, 4, 5):
                pending.append(value if value is None or major != 5 else 2 * value)
            elif major == 6:
                pending.append(1)
        while pending and pending[-1] == 0:
            pending.pop()
    return at


def items(b, at):
    """The items of the array, or the keys and values of the map, at `at` (a tag is skipped)."""
    major, value, at = head(b, at)
    if major == 6:
        major, value, at = head(b, at)
    count = None if value is None else value * (2 if major == 5 else 1)
    found = []
    while b[at] != 0xFF if count is None else len(found) < count:
        end = skip(b, at)
        found.append(b[at:end])
        at = end
    return found


def fields(b):
    pairs = items(b, 0)
    return {head(k, 0)[1]: v for k, v in zip(pairs[::2], pairs[1::2])}


def transaction(directory, chunk, slot, index):
    """The block at `slot`, checked against the secondary index, and its transaction `index`."""
    rows = list(struct.iter_unpack(">QHHI32sQ", (directory / f"{chunk:05}.secondary").read_bytes()))
    data = (directory / f"{chunk:05}.chunk").read_bytes()
    for i, (offset, header_offset, header_size, crc, header_hash, found) in enumerate(rows):
        if found != slot:
            continue
        block = data[offset:rows[i + 1][0] if i + 1 < len(rows) else len(data)]
        assert binascii.crc32(block) == crc, "chunk checksum"
        header = block[header_offset:header_offset + header_size]
        assert hashlib.blake2b(header, digest_size=32).digest() == header_hash, "header hash"
        _, _, at = head(block, 0)
        _, kind, at = head(block, at)
        segments = items(block, at)
        return kind, header_hash, items(segments[1], 0)[index], items(segments[2], 0)[index]
    raise SystemExit(f"slot {slot} is not in chunk {chunk}")


def keep(path, content):
    if not path.exists():
        path.write_bytes(content)
    elif path.read_bytes() != content:
        raise SystemExit(f"{path.name} differs from its source")


def main():
    directories = {"mainnet": Path(sys.argv[1]), "testnet": Path(sys.argv[2])}
    for name, (network, place, spent) in SAMPLES.items():
        kind, block_hash, body, witnesses = transaction(directories[network], *place)
        parts = [body, witnesses]
        hashes = [hashlib.blake2b(b"\x00" + s, digest_size=28).hexdigest()
                  for s in items(fields(witnesses)[1], 0)]
        used = fields(body).get(9, b"")
        if spent:
            _, _, producer, _ = transaction(directories[network], *spent)
            txid = hashlib.blake2b(producer, digest_size=32).digest()
            assert txid in fields(body)[0], "the spent body is not an input"
            used += producer
            parts.append(producer)
        assert all(bytes.fromhex(h) in used for h in hashes), "a script hash is not used"
        keep(HERE / f"{name}.cbor", bytes([0x80 + len(parts)]) + b"".join(parts))
        chunk, slot, index = place
        facts = {
            "kind": kind,
            "network": f"Vector {network}",
            "chunk": chunk,
            "slot": slot,
            "index": index,
            "block_hash": block_hash.hex(),
            "tx_id": hashlib.blake2b(body, digest_size=32).hexdigest(),
            "scripts": hashes,
        }
        keep(HERE / f"{name}.json", (json.dumps(facts, indent=2) + "\n").encode())


if __name__ == "__main__":
    main()
