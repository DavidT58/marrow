#!/usr/bin/env python3
"""Rebuild the block samples of pkg/witnesses and the facts that its tests compare, from a reading
of the blocks that is independent of the package. Run from the repository root:

    python3 fixtures/witnesses/fetch.py [VECTOR_TESTNET_IMMUTABLE_DIR]

The samples come from the closed chunks of a Vector testnet ImmutableDB; without that directory
they are checked in place. Some facts are read from the samples of fixtures/txseq. A missing
sample or facts file is written, an existing one must match.

The facts of a transaction: its id, the hashes of its verification keys and bootstrap roots, the
required signers of the body, the number of native scripts and data, the language of each Plutus
script, each redeemer's (purpose, index, memory, steps) in key order with the last of a repeated
pointer, and the BLAKE2b-256 of the datum and redeemer field values as written.
"""
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("txseq_fetch", HERE.parent / "txseq" / "fetch.py")
txseq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(txseq)
head, skip, entries, b2b = txseq.head, txseq.skip, txseq.entries, txseq.b2b

# name: (chunk, slot)
OWN = {
    "vector-testnet-babbage-redeemers-1834663": (84, 1834663),
    "vector-testnet-babbage-data-12644992": (585, 12644992),
    "vector-testnet-conway-redeemer-list-20142138": (932, 20142138),
    "vector-testnet-conway-data-21215242": (982, 21215242),
    "vector-testnet-conway-plutus-v2-21824202": (1010, 21824202),
}

# Blocks of fixtures/txseq with witnesses of further kinds.
SHARED = [
    "vector-testnet-shelley-43352",
    "vector-testnet-allegra-160836",
    "vector-testnet-mary-216084",
    "vector-testnet-alonzo-307784",
    "vector-testnet-babbage-13223208",
    "vector-testnet-conway-38586337",
    "preview-conway-4821137",
]


def b2b224(data):
    return hashlib.blake2b(data, digest_size=28).hexdigest()


def content(b, at):
    """The bytes of the definite string at `at`."""
    major, length, start = head(b, at)
    assert major == 2 and length is not None
    return b[start:start + length]


def array(b, at):
    """The item spans of the array at `at`, with or without the set tag."""
    major, value, after = head(b, at)
    if major == 6:
        assert value == 258
        at = after
    return entries(b, at, 4)[0]


def mapping(b, at):
    """The (key, value span) pairs of the map at `at`; keys are unsigned integers."""
    spans = entries(b, at, 5)[0]
    return {head(b, k)[1]: v for (k, _), v in zip(spans[::2], spans[1::2])}


def uint(b, at):
    major, value, _ = head(b, at)
    assert major == 0
    return value


def redeemers(b, at):
    found = []
    major, _, _ = head(b, at)
    if major == 5:
        spans = entries(b, at, 5)[0]
        for (k, _), (v, _) in zip(spans[::2], spans[1::2]):
            pointer, value = array(b, k), array(b, v)
            units = array(b, value[1][0])
            found.append((uint(b, pointer[0][0]), uint(b, pointer[1][0]),
                          uint(b, units[0][0]), uint(b, units[1][0])))
    else:
        for a, _ in array(b, at):
            fields = array(b, a)
            units = array(b, fields[3][0])
            found.append((uint(b, fields[0][0]), uint(b, fields[1][0]),
                          uint(b, units[0][0]), uint(b, units[1][0])))
    by_pointer = {(r[0], r[1]): r for r in found}
    return [list(by_pointer[key]) for key in sorted(by_pointer)]


def transaction(block, body, witnesses):
    a, z = body
    fields = mapping(block, a)
    wits = mapping(block, witnesses[0])
    keys, boots, native, plutus, data, rdmrs = [], {}, 0, [], 0, []
    for key, (v, end) in wits.items():
        if key == 0:
            keys = [b2b224(content(block, array(block, x)[0][0])) for x, _ in array(block, v)]
        elif key == 1:
            native = len(array(block, v))
        elif key == 2:
            for x, _ in array(block, v):
                vkey, _, chain_code, attributes = [content(block, s) for s, _ in array(block, x)]
                preimage = bytes([0x83, 0, 0x82, 0, 0x58, 0x40]) + vkey + chain_code + attributes
                root = hashlib.blake2b(hashlib.sha3_256(preimage).digest(), digest_size=28)
                boots.pop(root.hexdigest(), None)
                boots[root.hexdigest()] = True
        elif key in (3, 6, 7):
            language = {3: 1, 6: 2, 7: 3}[key]
            plutus += [language] * len(array(block, v))
        elif key == 4:
            data = len(array(block, v))
        elif key == 5:
            rdmrs = redeemers(block, v)
        else:
            raise SystemExit(f"unexpected witness field {key}")

    def field(key):
        if key not in wits:
            return ""
        v, end = wits[key]
        return b2b(block[v:end]).hex()

    required = []
    if 14 in fields:
        required = sorted({content(block, x).hex() for x, _ in array(block, fields[14][0])})
    return {
        "id": b2b(block[a:z]).hex(),
        "keys": keys,
        "bootstraps": list(boots),
        "required": required,
        "native": native,
        "plutus": plutus,
        "data": data,
        "redeemers": rdmrs,
        "data_field": field(4),
        "redeemers_field": field(5),
    }


def read(block):
    _, _, at = head(block, 0)
    _, kind, at = head(block, at)
    start = txseq.segments_at(block)
    bodies, witnesses_at = entries(block, start, 4)
    witnesses, _ = entries(block, witnesses_at, 4)
    assert len(bodies) == len(witnesses)
    return kind, [transaction(block, body, wits) for body, wits in zip(bodies, witnesses)]


def main():
    directory = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    blocks = []
    for name, (chunk, slot) in OWN.items():
        path = HERE / f"{name}.cbor"
        if directory is not None:
            txseq.keep(path, txseq.chunk_block(directory, chunk, slot))
        kind, txs = read(path.read_bytes())
        source = f"public Vector testnet, ImmutableDB chunk {chunk:05}, slot {slot}"
        blocks.append({"file": f"witnesses/{name}.cbor", "source": source, "kind": kind, "txs": txs})
    for name in SHARED:
        kind, txs = read((HERE.parent / "txseq" / f"{name}.cbor").read_bytes())
        blocks.append({"file": f"txseq/{name}.cbor", "source": "see fixtures/txseq",
                       "kind": kind, "txs": txs})
    lines = ",\n".join("    " + json.dumps(block) for block in blocks)
    txseq.keep(HERE / "facts.json", f'{{"blocks": [\n{lines}\n]}}\n'.encode())


if __name__ == "__main__":
    main()
