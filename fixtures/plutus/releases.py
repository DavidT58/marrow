#!/usr/bin/env python3
"""Regenerate releases.json: FLAT programs where the decoders of the pinned releases can
differ, or that are rare, with the verdict of each release's official uplc executable.

usage: releases.py UPLC_DIR > releases.json
UPLC_DIR holds uplc-1.36.0.0/uplc, uplc-1.45.0.0/uplc and uplc-1.71.0.0/uplc, the
uplc-x86_64-linux-ghc96 assets of the IntersectMBO/plutus releases of those versions (they
decode as cardano-node 10.1.4, 10.4.1 and 10.5.3, and 11.2.4).
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

RELEASES = {"136": "1.36.0.0", "145": "1.45.0.0", "171": "1.71.0.0"}


class Bits:
    """A FLAT bit writer."""

    def __init__(self):
        self.value, self.length = 0, 0

    def add(self, value, width):
        self.value = (self.value << width) | value
        self.length += width
        return self

    def filler(self):
        pad = 8 - self.length % 8
        return self.add(1, pad)

    def natural(self, value):
        while value >= 0x80:
            self.add(0x80 | value & 0x7F, 8)
            value >>= 7
        return self.add(value, 8)

    def chunks(self, content, size=255):
        self.filler()
        for start in range(0, len(content), size):
            chunk = content[start:start + size]
            self.add(len(chunk), 8)
            for byte in chunk:
                self.add(byte, 8)
        return self.add(0, 8)

    def done(self):
        self.filler()
        return self.value.to_bytes(self.length // 8, "big")


def program(version=(1, 1, 0)):
    bits = Bits()
    for number in version:
        bits.natural(number)
    return bits


def constant(tags, bits=None):
    bits = bits or program()
    bits.add(4, 4)
    for tag in tags:
        bits.add(1, 1).add(tag, 4)
    return bits.add(0, 1)


def data(content, trailing=b""):
    return constant([8]).chunks(content + trailing).done()


def value_of(entries):
    """A Value constant: [(currency, [(token, quantity)])] in the given order."""
    bits = constant([13])
    for currency, tokens in entries:
        bits.add(1, 1).chunks(currency)
        for token, quantity in tokens:
            bits.add(1, 1).chunks(token).natural(2 * quantity if quantity >= 0 else -2 * quantity - 1)
        bits.add(0, 1)
    return bits.add(0, 1).done()


def handmade():
    """(name, program) pairs that the textual form cannot express."""
    yield "version 2^64.0.0", program((2**64, 0, 0)).add(6, 4).done()
    yield "version 0.0.0", program((0, 0, 0)).add(6, 4).done()
    yield "version with zero groups", Bits().add(0x81, 8).add(0, 8).add(1, 8).add(0, 8).add(6, 4).done()
    yield "constr in 1.0.0", program((1, 0, 0)).add(8, 4).natural(0).add(0, 1).done()
    yield "case in 1.0.99", program((1, 0, 99)).add(9, 4).add(6, 4).add(0, 1).done()
    yield "constr tag of ten groups", program().add(8, 4).natural(2**64 - 1).add(0, 1).done()
    yield "variable index of eleven groups", program().add(0, 4).add(0x80, 8).add(0x80, 8).add(0x80, 8)\
        .add(0x80, 8).add(0x80, 8).add(0x80, 8).add(0x80, 8).add(0x80, 8).add(0x80, 8).add(0x80, 8).add(0, 8).done()
    yield "term tag 10", program().add(10, 4).done()
    unit = constant([3]).done()
    yield "a zero byte before the end filler", unit[:-1] + bytes([unit[-1] & 0xFE, 1])
    yield "a byte after the program", unit + b"\x00"
    yield "no end filler", program().add(6, 4).add(0, 4).value.to_bytes(4, "big")
    yield "bytestring of short chunks", constant([1]).chunks(bytes(range(9)), size=2).done()
    truncated = constant([1]).chunks(b"abc").done()
    yield "bytestring past the end", truncated[:-4]
    yield "string with a surrogate", constant([2]).chunks(b"\xed\xa0\x80").done()
    yield "string split inside a character", constant([2]).chunks("\u00e9".encode(), size=1).done()
    yield "a value of bls12_381_G1", constant([9]).done()
    yield "an empty list of bls12_381_MlResult", constant([7, 5, 11]).add(0, 1).done()
    yield "a pair with a bls12_381_G2", constant([7, 7, 6, 10, 3]).done()
    yield "list of list without its argument", constant([7, 5, 5]).add(0, 1).done()
    yield "list applied to nothing", constant([5]).add(0, 1).done()
    yield "pair applied once", constant([7, 6, 0]).add(0, 1).done()
    yield "integer applied to integer", constant([7, 0, 0]).add(0, 1).done()
    yield "unknown constant type 14", constant([14]).done()
    yield "array of 1.45 with two chunks", constant([7, 12, 4]).add(1, 8).add(1, 1).add(1, 8).add(0, 1)\
        .add(0, 8).done()
    yield "data with trailing bytes", data(b"\x01", b"\xff\xff")
    yield "data of 65 bytes", data(b"\x58\x41" + b"a" * 65)
    yield "data of chunks of 64 bytes", data(b"\x5f\x58\x40" + b"a" * 64 + b"\x41b\xff")
    yield "data bignum", data(b"\xc2\x49\x01" + bytes(8))
    yield "data bignum of a long tag head", data(b"\xd8\x02\x41\x01")
    yield "data constr of tag 102", data(b"\xd8\x66\x82\x1b\xff\xff\xff\xff\xff\xff\xff\xff\x80")
    yield "data constr of tag 102, indefinite", data(b"\xd8\x66\x9f\x00\x9f\x01\xff\xff")
    yield "data constr of tag 102 with three items", data(b"\xd8\x66\x83\x00\x80\x00")
    yield "data constr of a long tag head", data(b"\xda\x00\x00\x00\x79\x80")
    yield "data of tag 1401", data(b"\xd9\x05\x79\xa0")
    yield "data map with a break after a key", data(b"\xbf\x00\xff")
    yield "data text string", data(b"\x61a")
    yield "data float", data(b"\xf9\x00\x00")
    yield "data reserved head", data(b"\x1c")
    yield "data empty", data(b"")
    yield "value empty", value_of([])
    yield "value of two currencies", value_of([(b"a", [(b"", 1)]), (b"b", [(b"x", -(2**127))])])
    yield "value of unsorted currencies", value_of([(b"b", [(b"x", 1)]), (b"a", [(b"x", 1)])])
    yield "value of a repeated token", value_of([(b"a", [(b"x", 1), (b"x", 2)])])
    yield "value of an empty currency map", value_of([(b"a", [])])
    yield "value of a zero quantity", value_of([(b"a", [(b"x", 0)])])
    yield "value quantity 2^127", value_of([(b"a", [(b"x", 2**127)])])
    yield "value key of 33 bytes", value_of([(bytes(33), [(b"x", 1)])])


TEXTUAL = [
    "(con (array integer) [])", "(con (array integer) [1, 2, 3])", "(con (array (array bool)) [[True, False], []])",
    "(con (list (array unit)) [[()], []])", "(con (pair (array integer) bytestring) ([7], #00ff))",
    "(con (list (pair unit (pair unit unit))) [((), ((), ())), ((), ((), ()))])",
    "(con (list (pair (pair bool unit) unit)) [((True, ()), ())])",
    "(con value [])", "(con value [(#aa, [(#bb, 5)])])",
    "(constr 1 (con integer -170141183460469231731687303715884105729) (builtin addInteger))",
    "(case (constr 0) (lam x x))", "(con data (List [I -1, B #00, Constr 1000000000000 [Map []]]))",
]


def encode(uplc, text, folder):
    source = folder / "program.uplc"
    source.write_text(f"(program 1.1.0 {text})")
    target = folder / "program.flat"
    done = subprocess.run([uplc, "convert", "-i", source, "--if", "textual", "--of", "flat", "-o", target],
                          capture_output=True)
    return target.read_bytes() if done.returncode == 0 else None


def decodes(uplc, flat, folder):
    source = folder / "check.flat"
    source.write_bytes(flat)
    done = subprocess.run([uplc, "convert", "-i", source, "--if", "flat", "--of", "textual"], capture_output=True)
    return done.returncode == 0


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    binaries = {key: Path(sys.argv[1]) / f"uplc-{version}/uplc" for key, version in RELEASES.items()}
    cases = []
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        for text in TEXTUAL:
            for release, uplc in binaries.items():
                flat = encode(uplc, text, folder)
                if flat is not None and not any(case["flat"] == flat.hex() for case in cases):
                    cases.append({"name": f"{text} as plutus {RELEASES[release]} writes it", "flat": flat.hex()})
        cases.extend({"name": name, "flat": flat.hex()} for name, flat in handmade())
        for case in cases:
            flat = bytes.fromhex(case["flat"])
            case["decodes"] = {release: decodes(uplc, flat, folder) for release, uplc in binaries.items()}
    print(json.dumps({"releases": RELEASES, "cases": cases}, indent=1))


if __name__ == "__main__":
    main()
