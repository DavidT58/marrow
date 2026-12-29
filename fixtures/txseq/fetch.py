#!/usr/bin/env python3
"""Rebuild the block samples from their sources and compare their recorded facts with a reading
of the blocks that is independent of pkg/txseq. Run from the repository root:

    python3 fixtures/txseq/fetch.py [VECTOR_TESTNET_IMMUTABLE_DIR]

The Vector samples come from the closed chunks of a Vector testnet ImmutableDB. Without that
directory they are checked in place. The preview sample is always fetched from its pinned source.
A missing sample or facts file is written; an existing one must match.
"""
import binascii
import hashlib
import json
import struct
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent

# name: (chunk, slot, a later block (chunk, slot) that spends the first transaction, or None)
VECTOR = {
    "vector-testnet-shelley-43200": (2, 43200, None),
    "vector-testnet-shelley-43352": (2, 43352, (2, 43876)),
    "vector-testnet-allegra-160836": (7, 160836, (10, 216084)),
    "vector-testnet-mary-216084": (10, 216084, (14, 307784)),
    "vector-testnet-alonzo-307784": (14, 307784, (17, 386032)),
    "vector-testnet-babbage-13223208": (612, 13223208, (612, 13233401)),
    "vector-testnet-conway-21244087": (983, 21244087, (983, 21244090)),
    "vector-testnet-conway-38586337": (1786, 38586337, (1786, 38586351)),
}

# pallas test data (Apache-2.0), hex text of the wrapped block. Its test
# pallas-traverse/tests/deep_metadata.rs records the block number, slot and hash.
PALLAS = "https://raw.githubusercontent.com/txpipe/pallas/ea497d5657eb4753fd2d5dda6517cf76306a47c5"
PREVIEW = {
    "preview-conway-4821137": {
        "path": "test_data/preview-4821137.block",
        "block_number": 4821137,
        "slot": 127055999,
        "block_hash": "e5a2152e974d69023be7e7bb8e96141e65d28c2473836285ef06f4575833cb87",
    },
}


def b2b(data):
    return hashlib.blake2b(data, digest_size=32).digest()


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


def entries(b, at, major):
    """The (start, end) of each item of the array, or each key and value of the map, at `at`,
    and the end of the container."""
    found, value, at = head(b, at)
    assert found == major, f"major type {found}, expected {major}"
    per = 2 if major == 5 else 1
    spans = []
    while (b[at] != 0xFF) if value is None else (len(spans) < value * per):
        end = skip(b, at)
        spans.append((at, end))
        at = end
    return spans, at + 1 if value is None else at


def read(block):
    """The facts of a wrapped Shelley-to-Conway block, checked against its header."""
    _, _, at = head(block, 0)
    _, kind, at = head(block, at)
    _, length, at = head(block, at)
    start = segments_at(block)
    header = (at, start)
    _, _, at_body = head(block, at)
    fields, _ = entries(block, at_body, 4)
    size_at = 7 if kind <= 5 else 6
    block_number = head(block, fields[0][0])[1]
    slot = head(block, fields[1][0])[1]
    body_size = head(block, fields[size_at][0])[1]
    body_hash = block[fields[size_at + 1][1] - 32:fields[size_at + 1][1]]

    bodies, witnesses_at = entries(block, start, 4)
    witnesses, aux_at = entries(block, witnesses_at, 4)
    pairs, invalid_at = entries(block, aux_at, 5)
    invalid, end = entries(block, invalid_at, 4) if kind >= 5 else ([], invalid_at)
    cuts = [start, witnesses_at, aux_at, invalid_at] + ([end] if kind >= 5 else [])
    assert end - start == body_size, "body size"
    assert b2b(b"".join(b2b(block[a:z]) for a, z in zip(cuts, cuts[1:]))) == body_hash, "body hash"
    assert end + (length is None) == len(block), "trailing bytes"
    assert len(bodies) == len(witnesses), "witness count"

    aux = {head(block, key[0])[1]: block[val[0]:val[1]] for key, val in zip(pairs[::2], pairs[1::2])}
    failed = [head(block, a)[1] for a, _ in invalid]
    ids, digest = [], b""
    for i, ((a, z), (c, d)) in enumerate(zip(bodies, witnesses)):
        ids.append(b2b(block[a:z]).hex())
        digest += b2b(block[a:z]) + b2b(block[c:d]) + b2b(aux.get(i, b"")) + bytes([i not in failed])
    return {
        "kind": kind,
        "block_number": block_number,
        "slot": slot,
        "block_hash": b2b(block[header[0]:header[1]]).hex(),
        "tx_ids": ids,
        "aux_txs": sorted(aux),
        "invalid_txs": failed,
        "segments_digest": b2b(digest).hex(),
    }


def chunk_block(directory, chunk, slot):
    """The block at `slot` of an ImmutableDB chunk, checked against its secondary index."""
    index = (directory / f"{chunk:05}.secondary").read_bytes()
    data = (directory / f"{chunk:05}.chunk").read_bytes()
    entry = list(struct.iter_unpack(">QHHI32sQ", index))
    for i, (offset, header_offset, header_size, crc, header_hash, found) in enumerate(entry):
        if found != slot:
            continue
        block = data[offset:entry[i + 1][0] if i + 1 < len(entry) else len(data)]
        assert binascii.crc32(block) == crc, "chunk checksum"
        assert b2b(block[header_offset:header_offset + header_size]) == header_hash, "header hash"
        return block
    raise SystemExit(f"slot {slot} is not in chunk {chunk}")


def spends(block, txid):
    """Whether an input of a transaction of `block` refers to the transaction `txid`."""
    bodies, _ = entries(block, segments_at(block), 4)
    for start, _ in bodies:
        fields, _ = entries(block, start, 5)
        for key, value in zip(fields[::2], fields[1::2]):
            if head(block, key[0])[1] != 0:  # inputs
                continue
            major, _, tagged = head(block, value[0])
            inputs, _ = entries(block, tagged if major == 6 else value[0], 4)
            for at, _ in inputs:
                _, _, txid_at = head(block, head(block, at)[2])
                if block[txid_at:txid_at + 32].hex() == txid:
                    return True
    return False


def segments_at(block):
    """The offset of the first segment: after the wrapper, the block array head and the header."""
    _, _, at = head(block, 0)
    _, _, at = head(block, at)
    _, _, at = head(block, at)
    return skip(block, at)


def keep(path, content):
    if not path.exists():
        path.write_bytes(content)
    elif path.read_bytes() != content:
        raise SystemExit(f"{path.name} differs from its source")


def write_facts(name, facts, source):
    text = json.dumps({**facts, **source}, indent=2) + "\n"
    keep(HERE / f"{name}.json", text.encode())


def main():
    directory = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    for name, (chunk, slot, spent) in VECTOR.items():
        path = HERE / f"{name}.cbor"
        if directory is not None:
            keep(path, chunk_block(directory, chunk, slot))
        facts = read(path.read_bytes())
        assert facts["slot"] == slot, name
        source = {"source": f"public Vector testnet, ImmutableDB chunk {chunk:05}"}
        if spent is not None:
            source["first_tx_spent_in_slot"] = spent[1]
            if directory is not None:
                assert spends(chunk_block(directory, *spent), facts["tx_ids"][0]), f"{name}: spend"
        write_facts(name, facts, source)
    for name, sample in PREVIEW.items():
        url = f"{PALLAS}/{sample['path']}"
        with urllib.request.urlopen(url, timeout=60) as response:
            block = bytes.fromhex(response.read().decode().strip())
        keep(HERE / f"{name}.cbor", block)
        facts = read(block)
        for field in ("block_number", "slot", "block_hash"):
            assert facts[field] == sample[field], f"{name}: {field}"
        write_facts(name, facts, {"source": url, "license": "Apache-2.0"})


if __name__ == "__main__":
    main()
