#!/usr/bin/env python3
"""Check the built immutablecheck executable against real ImmutableDB directories.

    python3 tests/immutable.py <immutablecheck-binary> <immutable-dir> [<immutable-dir> ...]

A directory is the `immutable` folder of a stopped cardano-node (or Dingo) database. It is only
read. In each one the harness takes chunks 0 and 1, the last Byron chunk, the first Shelley
chunk, the first Babbage chunk and the last chunk. For every block it compares what the binary
returns with its own parse of the files, and checks the recorded header hash with BLAKE2b. It
looks up single points, and damages copies of chunks 0 and 1 in a temporary directory to check
that the reader refuses them.
"""
import bisect
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from collections import namedtuple
from pathlib import Path

# Ten Byron security parameters (k = 2160), as on the Vector and the public Cardano networks.
CHUNK_SLOTS = 21600
# Block offset, header offset, header size, CRC-32, header hash, slot or epoch number.
ENTRY = struct.Struct(">QHHI32sQ")
PARTS = ("chunk", "primary", "secondary")
BYRON, SHELLEY, BABBAGE = 1, 2, 6  # era tags of a block on disk; tag 0 is an epoch boundary block

Block = namedtuple("Block", "line position rel slot ebb offset end digest era")


def name(number, part):
    return f"{number:05d}.{part}"


def parse(directory, number):
    """An independent parse of one chunk, with the line that the binary prints for each block."""
    chunk, primary, secondary = ((directory / name(number, part)).read_bytes() for part in PARTS)
    offsets = struct.unpack(f">{(len(primary) - 1) // 4}I", primary[1:])
    filled = [rel for rel in range(len(offsets) - 1) if offsets[rel + 1] != offsets[rel]]
    records = [ENTRY.unpack_from(secondary, offsets[rel]) for rel in filled]
    ends = [record[0] for record in records[1:]] + [len(chunk)]
    blocks = []
    for position, (rel, record, end) in enumerate(zip(filled, records, ends)):
        offset, header_offset, header_size, crc, digest, marker = record
        ebb = rel == 0
        slot = number * CHUNK_SLOTS if ebb else number * CHUNK_SLOTS + rel - 1
        block = chunk[offset:end]
        header = block[header_offset : header_offset + header_size]
        era = block[1]
        preimage = bytes([0x82, era]) + header if era <= BYRON else header
        assert block[0] == 0x82 and marker == (number if ebb else slot), (number, position)
        assert zlib.crc32(block) == crc, (number, position)
        assert hashlib.blake2b(preimage, digest_size=32).digest() == digest, (number, position)
        line = (
            f"{number} {position} {slot} {str(ebb).lower()} {offset} {end - offset} {header_offset} "
            f"{header_size} {crc} {zlib.crc32(header)} {digest.hex()}"
        )
        blocks.append(Block(line, position, rel, slot, ebb, offset, end, digest, era))
    return blocks


class Harness:
    def __init__(self, binary):
        self.binary = binary
        self.passed = 0

    def run(self, *arguments):
        return subprocess.run(
            [self.binary, *map(str, arguments)], capture_output=True, text=True, timeout=120, check=False
        )

    def check(self, label, done, status, lines, error=""):
        printed = done.stdout.splitlines()
        if done.returncode != status or printed != lines or error not in done.stderr:
            differing = next((pair for pair in zip(printed, lines) if pair[0] != pair[1]), None)
            raise SystemExit(
                f"FAIL {label}: status {done.returncode}, {len(printed)} lines of {len(lines)}, "
                f"first difference {differing}, stderr {done.stderr!r}"
            )
        self.passed += 1

    def walk(self, label, directory, first, last, lines):
        self.check(label, self.run("walk", directory, CHUNK_SLOTS, first, last), 0, lines)

    def find(self, label, directory, slot, digest, lines):
        status, error = (0, "") if lines else (1, "no block at that point")
        self.check(label, self.run("find", directory, CHUNK_SLOTS, slot, digest.hex()), status, lines, error)


def era_of_chunk(directory, number):
    with (directory / name(number, "chunk")).open("rb") as file:
        return file.read(2)[1]


def first_chunk_of(directory, chunks, era):
    """The index in `chunks` of the first chunk whose first block is of `era` or a later era. Eras
    do not go back."""
    return bisect.bisect_left(chunks, True, key=lambda number: era_of_chunk(directory, number) >= era)


def check_reads(harness, directory):
    # The chunk of an epoch without blocks is empty.
    filled = sorted(int(path.stem) for path in directory.glob("*.chunk") if path.stat().st_size)
    last = filled[-1]
    at = first_chunk_of(directory, filled, SHELLEY)
    byron, shelley = filled[at - 1], filled[at]
    babbage = filled[first_chunk_of(directory, filled, BABBAGE)]
    selected = sorted({0, 1, byron, shelley, babbage, last})
    before = [(directory / name(n, p)).stat().st_mtime_ns for n in selected for p in PARTS]
    chunks = {number: parse(directory, number) for number in selected}
    for number, blocks in chunks.items():
        harness.walk(f"chunk {number}", directory, number, number, [block.line for block in blocks])
        eras = sorted({block.era for block in blocks})
        print(f"ok chunk {number}: {len(blocks)} blocks, era tags {eras}, slots {blocks[0].slot}..{blocks[-1].slot}")
    assert {block.era for block in chunks[byron]} == {BYRON}
    assert {block.era for block in chunks[shelley]} == {SHELLEY}
    assert {block.era for block in chunks[babbage]} == {BABBAGE}

    transition = chunks[byron] + chunks[shelley]
    assert all(one.slot < two.slot for one, two in zip(transition, transition[1:]))
    harness.walk("Byron to Shelley", directory, byron, shelley, [block.line for block in transition])

    # Chunk 0 begins with the epoch boundary block of epoch 0, at slot 0.
    ebb, after = chunks[0][0], chunks[0][1]
    assert ebb.ebb and ebb.slot == 0 and not after.ebb
    picked = [ebb, after, chunks[shelley][0], chunks[babbage][len(chunks[babbage]) // 2], chunks[last][-1]]
    for block in picked:
        harness.find(f"point at slot {block.slot}", directory, block.slot, block.digest, [block.line])
    wrong = bytes([picked[3].digest[0] ^ 1]) + picked[3].digest[1:]
    harness.find("wrong hash", directory, picked[3].slot, wrong, [])
    taken = {block.slot for block in chunks[babbage]}
    # A slot without a block after the first one; a chunk can hold a single block.
    empty = next(slot for slot in range(chunks[babbage][0].slot + 1, (babbage + 1) * CHUNK_SLOTS) if slot not in taken)
    harness.find("empty slot", directory, empty, picked[3].digest, [])
    harness.find("slot after the store", directory, (last + 1) * CHUNK_SLOTS, picked[3].digest, [])
    assert before == [(directory / name(n, p)).stat().st_mtime_ns for n in selected for p in PARTS]
    print(f"ok points: {len(picked)} found through the index alone, 3 absent points")


def check_refusals(harness, directory):
    with tempfile.TemporaryDirectory(prefix="marrow-immutable-") as temporary:
        store = Path(temporary)
        for number in (0, 1):
            for part in PARTS:
                shutil.copyfile(directory / name(number, part), store / name(number, part))
        zero, one = parse(store, 0), parse(store, 1)
        both = [block.line for block in zero + one]
        harness.walk("copy", store, 0, 1, both)

        def data(number, part):
            return (store / name(number, part)).read_bytes()

        def apply(changes):
            """Writes `changes` (file name: new bytes, or None to delete) and returns the undo."""
            undo = {}
            for file, content in changes.items():
                path = store / file
                # A FIFO that a case made is not a file: reading it would block.
                undo[file] = path.read_bytes() if path.is_file() else None
                path.unlink(missing_ok=True)
                if content is not None:
                    path.write_bytes(content)
            return undo

        def refused(label, chunk, fault, changes, printed=None):
            """A walk of chunks 0 and 1 stops at the bad chunk and prints no line of it."""
            if printed is None:
                printed = [block.line for block in zero] if chunk == 1 else []
            undo = apply(changes)
            done = harness.run("walk", store, CHUNK_SLOTS, 0, 1)
            harness.check(label, done, 1, printed, f"immutablecheck: refused chunk {chunk}: {fault}\n")
            apply(undo)
            print(f"ok refused {label}: {done.stderr.strip()}")

        def refused_point(label, chunk, fault, block, changes):
            """A single block lookup is refused too."""
            undo = apply(changes)
            done = harness.run("find", store, CHUNK_SLOTS, block.slot, block.digest.hex())
            harness.check(label, done, 1, [], f"immutablecheck: refused chunk {chunk}: {fault}\n")
            apply(undo)
            print(f"ok refused {label}: {done.stderr.strip()}")

        def refused_special(label, fault, file, make):
            """Like `refused` for a chunk 1 file that `make` creates at its path."""
            undo = apply({file: None})
            make(store / file)
            refused(label, 1, fault, {})
            apply(undo)

        def sparse(path):
            with path.open("wb") as file:
                file.truncate(600 << 20)

        def accepted(label, changes, lines):
            undo = apply(changes)
            harness.walk(label, store, 0, 1, lines)
            apply(undo)
            print(f"ok accepted {label}: {len(lines)} blocks")

        def field(number, part, at, value):
            content = data(number, part)
            return content[:at] + value + content[at + len(value) :]

        def entry(number, position, at, value):
            return {name(number, "secondary"): field(number, "secondary", position * ENTRY.size + at, value)}

        def missing(number, *parts):
            return {name(number, part): None for part in parts}

        last = len(one) - 1
        middle = one[len(one) // 2]
        chunk = data(1, "chunk")
        for part in PARTS:
            fault = f"Fault.Missing {{ part: Part.{part.title()} }}"
            refused(f"missing {part}", 1, fault, missing(1, part), [])
        refused("gap before chunk 1", 0, "Fault.Missing { part: Part.Chunk }", missing(0, *PARTS))

        refused("chunk cut by one byte", 1, f"Fault.Checksum {{ entry: {last} }}", {name(1, "chunk"): chunk[:-1]})
        refused(
            "chunk without its last block",
            1,
            f"Fault.BlockOffset {{ entry: {last} }}",
            {name(1, "chunk"): chunk[: one[last].offset]},
        )
        refused(
            "chunk cut in the middle of a block",
            1,
            f"Fault.BlockOffset {{ entry: {middle.position} }}",
            {name(1, "chunk"): chunk[: middle.offset + 1]},
        )
        refused("chunk with a tail", 1, f"Fault.Checksum {{ entry: {last} }}", {name(1, "chunk"): chunk + b"\x00"})
        flipped = field(1, "chunk", middle.end - 1, bytes([chunk[middle.end - 1] ^ 1]))
        bad_crc = f"Fault.Checksum {{ entry: {middle.position} }}"
        refused("flipped bit in a block", 1, bad_crc, {name(1, "chunk"): flipped})
        refused_point("flipped bit, single block", 1, bad_crc, middle, {name(1, "chunk"): flipped})

        primary = data(0, "primary")
        for label, fault, content in (
            ("primary version 2", "PrimaryVersion", b"\x02" + primary[1:]),
            ("empty primary", "PrimaryVersion", b""),
            ("primary cut by two bytes", "PrimaryLayout", primary[:-2]),
            ("earlier chunk without its last slot", "Unfinished", primary[:-4]),
        ):
            refused(label, 0, f"Fault.{fault}", {name(0, "primary"): content})
        # The offset after the first block of chunk 1 is 56; 57 is not a record boundary.
        offset_at = 1 + 4 * (one[0].rel + 1)
        refused("primary offset off by one", 1, "Fault.PrimaryLayout", {name(1, "primary"): field(1, "primary", offset_at, struct.pack(">I", 57))})

        secondary = data(1, "secondary")
        refused("secondary without its last record", 1, "Fault.SecondaryLength", {name(1, "secondary"): secondary[: -ENTRY.size]})
        refused("secondary with an extra record", 1, "Fault.SecondaryLength", {name(1, "secondary"): secondary + secondary[-ENTRY.size :]})
        position = middle.position
        refused(
            "block offset not increasing",
            1,
            f"Fault.BlockOffset {{ entry: {position - 1} }}",
            entry(1, position, 0, struct.pack(">Q", one[position - 1].offset)),
        )
        refused("header past its block", 1, f"Fault.HeaderSpan {{ entry: {position} }}", entry(1, position, 10, b"\xff\xff"))
        refused("changed CRC", 1, f"Fault.Checksum {{ entry: {position} }}", entry(1, position, 12, b"\x00\x00\x00\x00"))
        refused("slot off by one", 1, f"Fault.Slot {{ entry: {position} }}", entry(1, position, 48, struct.pack(">Q", middle.slot + 1)))
        refused("epoch of the boundary block", 0, "Fault.Slot { entry: 0 }", entry(0, 0, 48, struct.pack(">Q", 1)))

        refused_special("600 MiB chunk file", "Fault.Rejected { part: Part.Chunk }", name(1, "chunk"), sparse)
        undo = apply({name(1, "chunk"): None})
        sparse(store / name(1, "chunk"))
        refused_point("600 MiB chunk file, single block", 1, "Fault.Rejected { part: Part.Chunk }", middle, {})
        apply(undo)
        refused("oversized primary", 1, "Fault.Rejected { part: Part.Primary }", {name(1, "primary"): bytes(100_000)})
        refused("oversized secondary", 1, "Fault.Rejected { part: Part.Secondary }", {name(1, "secondary"): bytes(2_000_000)})
        refused_special("chunk that is a FIFO", "Fault.Rejected { part: Part.Chunk }", name(1, "chunk"), os.mkfifo)

        # A valid partial last chunk: the first blocks of chunk 1, and only their records.
        keep = len(one) // 3
        cut = {
            name(1, "chunk"): chunk[: one[keep].offset],
            name(1, "primary"): data(1, "primary")[: 1 + 4 * (one[keep - 1].rel + 2)],
            name(1, "secondary"): secondary[: keep * ENTRY.size],
        }
        accepted("partial last chunk", cut, [block.line for block in zero + one[:keep]])
        fresh = {name(1, "chunk"): b"", name(1, "primary"): b"\x01" + bytes(4), name(1, "secondary"): b""}
        accepted("empty last chunk", fresh, [block.line for block in zero])
        harness.walk("copy after the cases", store, 0, 1, both)

    with tempfile.TemporaryDirectory(prefix="marrow-immutable-") as empty:
        done = harness.run("walk", empty, CHUNK_SLOTS, 0, 0)
        harness.check("empty directory", done, 1, [], "immutablecheck: refused chunk 0: Fault.NoChunks\n")
        print(f"ok refused empty directory: {done.stderr.strip()}")


def main():
    if len(sys.argv) < 3:
        raise SystemExit("usage: python3 tests/immutable.py <immutablecheck-binary> <immutable-dir> [<immutable-dir> ...]")
    sys.stdout.reconfigure(line_buffering=True)
    harness = Harness(sys.argv[1])
    for number, directory in enumerate(map(Path, sys.argv[2:]), 1):
        print(f"store {number}")
        check_reads(harness, directory)
        check_refusals(harness, directory)
    print(f"ok {harness.passed} checks")


if __name__ == "__main__":
    main()
